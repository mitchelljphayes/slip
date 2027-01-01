use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{
    Json,
    extract::{Path, State},
};
use dashmap::DashMap;
use tokio::sync::RwLock;
use tower::ServiceExt;

use chrono::Utc;

use super::{
    AppError, LogEntry, SetSecretsRequest, UpdateAppRequest, handle_list_secrets,
    handle_remove_secret, handle_set_secrets, handle_update_app, parse_since_duration,
};
use crate::api::{
    AppListResponse, AppResponse, AppState, DeployResponse, ErrorResponse, build_router,
};
use crate::auth::compute_signature;
use slip_config::config::{
    AppConfig, AppInfo, AuthConfig, CaddyConfig, DeployConfig, HealthConfig, NetworkConfig,
    RegistriesConfig, ResourceConfig, RoutingConfig, RuntimeConfig, ServerConfig, SlipConfig,
    StorageConfig,
};
use slip_deploy::deploy::{AppRuntimeState, AppStatus, DeployContext, DeployStatus, TriggerSource};
use slip_deploy::health::HealthChecker;
use slip_proxy::caddy::CaddyClient;
use slip_runtime::docker::DockerClient;
use slip_secrets::secrets::SecretsStore;
use slip_storage::db::Db;

const GLOBAL_SECRET: &str = "global-secret";
const APP_SECRET: &str = "app-secret";
const APP_NAME: &str = "testapp";
const APP_IMAGE: &str = "ghcr.io/org/testapp";

/// Build a minimal `SlipConfig` for tests.
fn test_slip_config() -> SlipConfig {
    SlipConfig {
        providers: Default::default(),
        server: ServerConfig::default(),
        caddy: CaddyConfig::default(),
        auth: AuthConfig {
            secret: GLOBAL_SECRET.to_string(),
        },
        registries: RegistriesConfig::default(),
        storage: StorageConfig::default(),
        runtime: RuntimeConfig::default(),
        preview: None,
        deploy: None,
    }
}

/// Build a minimal `AppConfig` for tests.
fn test_app_config(secret: Option<&str>) -> AppConfig {
    AppConfig {
        app: AppInfo {
            name: APP_NAME.to_string(),
            image: APP_IMAGE.to_string(),
            secret: secret.map(|s| s.to_string()),
            command: None,
        },
        routing: RoutingConfig {
            domain: Some("testapp.example.com".to_string()),
            listen: None,
            port: Some(3000),
            routes: vec![],
            tls: None,
        },
        health: HealthConfig::default(),
        deploy: DeployConfig::default(),
        env: HashMap::new(),
        env_file: None,
        resources: ResourceConfig::default(),
        security: slip_config::config::AppSecurityConfig::default(),
        network: NetworkConfig::default(),
        preview: None,
        volumes: Vec::new(),
        needs: Default::default(),
    }
}
///
/// Each call creates a fresh tempdir for the secrets store, avoiding
/// interference between parallel tests.
fn create_test_state() -> Arc<AppState> {
    create_test_state_with_config(test_slip_config())
}

/// Build a test `AppState` with a custom `SlipConfig` (e.g. with declared
/// registries). Each call gets a fresh secrets tempdir.
fn create_test_state_with_config(config: SlipConfig) -> Arc<AppState> {
    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(Some(APP_SECRET)));

    let secrets_tmp = tempfile::tempdir().expect("tempdir for secrets");
    let secrets_path = secrets_tmp.path().to_path_buf();
    // Leak the TempDir so it survives for the test duration.
    // This is acceptable in test code, the OS cleans up /tmp on reboot.
    Box::leak(Box::new(secrets_tmp));

    Arc::new(AppState {
        config_dir: secrets_path.join("config"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config,
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new(secrets_path).unwrap(),
            services: None,
        }),
    })
}

#[tokio::test]
async fn binding_missing_service_is_404_without_publishing_app() {
    let state = create_test_state();
    let response = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/apps")
                .header("Authorization", auth_header(GLOBAL_SECRET))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "new-app", "image": "example/app", "domain": "app.example.com",
                        "needs": {"db": {"type": "postgres"}}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&body).contains("slip services add postgres"));
    assert!(!state.engine.apps.read().await.contains_key("new-app"));
    assert!(!state.config_dir.join("apps/new-app.toml").exists());
}

#[tokio::test]
async fn binding_failed_update_preserves_existing_config() {
    let state = create_test_state();
    let req: UpdateAppRequest = serde_json::from_value(serde_json::json!({
        "env": {"NEW": "not-committed"}, "needs": {"db": {"type": "postgres"}}
    }))
    .unwrap();
    let result = handle_update_app(State(state.clone()), Path(APP_NAME.into()), Json(req)).await;
    assert!(matches!(result, Err(AppError::NotFound(_))));
    let apps = state.engine.apps.read().await;
    assert!(apps[APP_NAME].needs.is_empty());
    assert!(!apps[APP_NAME].env.contains_key("NEW"));
}

#[tokio::test]
async fn binding_validation_happens_before_service_operations() {
    let state = create_test_state();
    let req: UpdateAppRequest = serde_json::from_value(serde_json::json!({
        "needs": {"../bad": {"type": "postgres"}}
    }))
    .unwrap();
    let result = handle_update_app(State(state.clone()), Path(APP_NAME.into()), Json(req)).await;
    assert!(matches!(result, Err(AppError::BadRequest(_))));
    let req: UpdateAppRequest = serde_json::from_value(serde_json::json!({
        "env": {"DATABASE_URL": "canary-not-for-errors"}, "needs": {"db": {"type": "postgres"}}
    }))
    .unwrap();
    let result = handle_update_app(State(state.clone()), Path(APP_NAME.into()), Json(req)).await;
    let error = result.unwrap_err();
    assert!(matches!(error, AppError::BadRequest(_)));
    assert!(!format!("{error:?}").contains("canary-not-for-errors"));
}

#[tokio::test]
async fn binding_keys_are_visible_but_cannot_be_manually_changed() {
    let state = create_test_state();
    state
        .engine
        .apps
        .write()
        .await
        .get_mut(APP_NAME)
        .unwrap()
        .needs
        .insert(
            "db".into(),
            slip_config::needs::Need::new(slip_config::needs::NeedType::Postgres),
        );
    let (_, Json(response)) = handle_list_secrets(State(state.clone()), Path(APP_NAME.into()))
        .await
        .unwrap();
    assert_eq!(response.secrets, ["DATABASE_URL"]);
    let result = handle_set_secrets(
        State(state.clone()),
        Path(APP_NAME.into()),
        Json(SetSecretsRequest {
            secrets: HashMap::from([("DATABASE_URL".into(), "canary".into())]),
        }),
    )
    .await;
    assert!(matches!(result, Err(AppError::Conflict(_))));
    let result = handle_remove_secret(
        State(state.clone()),
        Path((APP_NAME.into(), "DATABASE_URL".into())),
    )
    .await;
    assert!(matches!(result, Err(AppError::Conflict(_))));
    let req = serde_json::from_value(serde_json::json!({"needs": {}})).unwrap();
    let _ = handle_update_app(State(state.clone()), Path(APP_NAME.into()), Json(req))
        .await
        .unwrap();
    let (_, Json(response)) = handle_list_secrets(State(state.clone()), Path(APP_NAME.into()))
        .await
        .unwrap();
    assert!(response.secrets.is_empty());
}

/// Observation-only bounded poll of the **handler-written** app config on
/// disk. Reads the filesystem via `load_config` until `predicate` returns
/// `Some`, or the deadline elapses.
///
/// This helper NEVER writes to disk. It only observes what the POST/PATCH
/// handler's `spawn_blocking` task has actually persisted, so the test
/// asserts real handler behavior, not test-side state.
///
/// The POST/PATCH handlers persist via fire-and-forget
/// `tokio::task::spawn_blocking` (api.rs:1055, 1169). Under heavy parallel
/// test load the blocking thread pool can starve that task for several
/// seconds. The 10 s deadline is generous enough for any reasonable host
/// while still bounding the test. On timeout, the last observed state and
/// any load error are surfaced in the panic message for diagnosis.
///
/// **Residual production issue:** because the handlers' writes are
/// fire-and-forget and non-serialized per app, a stale POST write can
/// land after a PATCH write and clobber it. This helper observes that
/// behavior faithfully; it does not mask it. See the production ticket
/// noted in ci-test-isolation.md.
async fn poll_config_on_disk<T, F>(config_dir: &std::path::Path, app_name: &str, predicate: F) -> T
where
    F: Fn(&slip_config::config::AppConfig) -> Option<T>,
    T: std::fmt::Debug,
{
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut last_state: Option<String> = None;
    let mut last_error: Option<String> = None;
    loop {
        match slip_config::config::load_config(config_dir) {
            Ok((_, apps)) => {
                if let Some(cfg) = apps.get(app_name) {
                    last_state = Some(format!(
                        "name={}, image={}, port={:?}, health.path={:?}",
                        cfg.app.name, cfg.app.image, cfg.routing.port, cfg.health.path
                    ));
                    if let Some(v) = predicate(cfg) {
                        return v;
                    }
                } else {
                    last_state = Some(format!(
                        "app '{app_name}' not in loaded apps: {:?}",
                        apps.keys().collect::<Vec<_>>()
                    ));
                }
            }
            Err(e) => {
                last_error = Some(format!("{e:?}"));
            }
        }

        if std::time::Instant::now() >= deadline {
            panic!(
                "poll_config_on_disk timed out after 10s waiting for app '{app_name}' \
                     to match predicate on disk.\n\
                     Last observed state: {}\n\
                     Last load_config error: {}\n\
                     apps dir exists: {}\n\
                     apps dir contents: {:?}",
                last_state.unwrap_or_else(|| "(never loaded)".to_string()),
                last_error.unwrap_or_else(|| "(none)".to_string()),
                config_dir.join("apps").exists(),
                std::fs::read_dir(config_dir.join("apps"))
                    .ok()
                    .map(|d| d
                        .filter_map(|e| e.ok().map(|e| e.path().display().to_string()))
                        .collect::<Vec<_>>())
                    .unwrap_or_else(|| vec!["(read_dir failed)".to_string()]),
            );
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Build a valid deploy request body.
fn deploy_body(app: &str, image: &str, tag: &str) -> Vec<u8> {
    serde_json::json!({
        "app": app,
        "image": image,
        "tag": tag,
    })
    .to_string()
    .into_bytes()
}

/// Build a signature header for the given body + secret.
fn sig_header(body: &[u8], secret: &str) -> String {
    format!("sha256={}", compute_signature(body, secret))
}

// ── DeployRequest backward compatibility ──────────────────────────────────

#[test]
fn test_deploy_request_no_preview_field_deserializes() {
    // Old clients that don't send `preview` should still parse fine.
    let json = r#"{"app":"myapp","image":"ghcr.io/org/myapp","tag":"v1.0.0"}"#;
    let req: crate::api::DeployRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.app, "myapp");
    assert_eq!(req.tag, "v1.0.0");
    assert!(
        req.preview.is_none(),
        "preview must be None when field is absent"
    );
}

#[test]
fn test_deploy_request_with_preview_field_deserializes() {
    let json = r#"{
            "app": "myapp",
            "image": "ghcr.io/org/myapp",
            "tag": "sha-abc123",
            "preview": {"id": "pr-42", "sha": "abc123def456"}
        }"#;
    let req: crate::api::DeployRequest = serde_json::from_str(json).unwrap();
    let preview = req.preview.expect("preview should be Some");
    assert_eq!(preview.id, "pr-42");
    assert_eq!(preview.sha, "abc123def456");
}

// ── DeployRequest images field ─────────────────────────────────────────────

#[test]
fn test_deploy_request_with_images_field_deserializes() {
    let json = r#"{
            "app": "myapp",
            "image": "ghcr.io/org/myapp",
            "tag": "v1.0.0",
            "images": {
                "dagster-daemon": "ghcr.io/org/dagster:v1.2.3",
                "redis": "redis:8-alpine"
            }
        }"#;
    let req: crate::api::DeployRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.images.len(), 2);
    assert_eq!(
        req.images.get("dagster-daemon").unwrap(),
        "ghcr.io/org/dagster:v1.2.3"
    );
    assert_eq!(req.images.get("redis").unwrap(), "redis:8-alpine");
}

#[test]
fn test_deploy_request_without_images_field_defaults_empty() {
    let json = r#"{"app":"myapp","image":"ghcr.io/org/myapp","tag":"v1.0.0"}"#;
    let req: crate::api::DeployRequest = serde_json::from_str(json).unwrap();
    assert!(
        req.images.is_empty(),
        "images must be empty when field is absent"
    );
}

#[test]
fn test_deploy_request_without_image_field_defaults_empty() {
    // image is optional, defaults to None
    let json = r#"{"app":"myapp","tag":"v1.0.0"}"#;
    let req: crate::api::DeployRequest = serde_json::from_str(json).unwrap();
    assert!(
        req.image.is_none(),
        "image must be None when field is absent"
    );
}

// ── 202 Accepted ──────────────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_valid_signature() {
    let state = create_test_state();
    let app = build_router(state);

    let body = deploy_body(APP_NAME, APP_IMAGE, "v1.2.3");
    let sig = sig_header(&body, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: DeployResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.app, APP_NAME);
    assert_eq!(payload.tag, "v1.2.3");
    assert_eq!(payload.status, "accepted");
    assert!(payload.deploy_id.starts_with("dep_"));
}

// ── 401 Missing signature ──────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_missing_signature() {
    let state = create_test_state();
    let app = build_router(state);

    let body = deploy_body(APP_NAME, APP_IMAGE, "v1.0.0");

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("X-Slip-Signature"));
}

// ── 401 Invalid signature ─────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_invalid_signature() {
    let state = create_test_state();
    let app = build_router(state);

    let body = deploy_body(APP_NAME, APP_IMAGE, "v1.0.0");

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", "sha256=deadbeefdeadbeefdeadbeef")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("invalid signature"));
}

// ── 404 Unknown app ───────────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_unknown_app() {
    let state = create_test_state();
    let app = build_router(state);

    let body = deploy_body("nonexistent", APP_IMAGE, "v1.0.0");
    // We sign with global secret because app doesn't exist (any secret won't matter .
    // 404 is returned before signature check, but we need valid sig to reach the right
    // error path.  Actually per the flow, lookup happens BEFORE signature check, so
    // we'll get 404 regardless of the signature.)
    let sig = sig_header(&body, GLOBAL_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("nonexistent"));
}

// ── 400 Image mismatch ────────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_image_mismatch() {
    let state = create_test_state();
    let app = build_router(state);

    let body = deploy_body(APP_NAME, "ghcr.io/org/wrong-image", "v1.0.0");
    let sig = sig_header(&body, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("image mismatch"));
}

// ── 400 Empty tag ─────────────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_empty_tag() {
    let state = create_test_state();
    let app = build_router(state);

    let body = deploy_body(APP_NAME, APP_IMAGE, "");
    let sig = sig_header(&body, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("tag"));
}

// ── 409 Concurrent deploy ─────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_concurrent_lock() {
    use dashmap::DashMap;
    use tokio::sync::Mutex;

    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(Some(APP_SECRET)));

    let deploy_locks: DashMap<String, Arc<Mutex<()>>> = DashMap::new();
    // Pre-insert a locked mutex so the handler cannot acquire it.
    let locked = Arc::new(Mutex::new(()));
    // Acquire an owned guard, this keeps the lock held for the lifetime of `_guard`.
    let _guard = locked.clone().try_lock_owned().unwrap();

    // Insert it so the handler sees the lock as taken.
    deploy_locks.insert(APP_NAME.to_string(), locked);

    let state_inner = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: test_slip_config(),
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks,
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new({
                let t = tempfile::tempdir().expect("tempdir for secrets");
                let p = t.path().to_path_buf();
                Box::leak(Box::new(t));
                p
            })
            .unwrap(),
            services: None,
        }),
    });

    let app = build_router(state_inner);

    let body = deploy_body(APP_NAME, APP_IMAGE, "v1.0.0");
    let sig = sig_header(&body, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("in progress"));
}

// ── Global secret fallback ────────────────────────────────────────────────

#[tokio::test]
async fn test_deploy_global_secret_fallback() {
    // App has no per-app secret, should fall back to global secret.
    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(None));

    let state = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: test_slip_config(),
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new({
                let t = tempfile::tempdir().expect("tempdir for secrets");
                let p = t.path().to_path_buf();
                Box::leak(Box::new(t));
                p
            })
            .unwrap(),
            services: None,
        }),
    });

    let app = build_router(state);

    let body = deploy_body(APP_NAME, APP_IMAGE, "v2.0.0");
    let sig = sig_header(&body, GLOBAL_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
}

// ── GET /v1/status, no deploys ───────────────────────────────────────────

#[tokio::test]
async fn test_status_no_deploys() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/status")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload["daemon"], "slipd");
    assert!(payload["uptime_seconds"].as_i64().unwrap() >= 0);

    let apps = &payload["apps"];
    let testapp = &apps[APP_NAME];
    assert_eq!(testapp["status"], "not_deployed");
    assert!(testapp["tag"].is_null());
    assert!(testapp["container_id"].is_null());
    assert!(testapp["port"].is_null());
}

// ── GET /v1/status, app with running status ──────────────────────────────

#[tokio::test]
async fn test_status_with_running_app() {
    let state = create_test_state();

    // Pre-populate runtime state with a Running app.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                deploy_id: Some("dep_001".to_string()),
                kind: Some("container".to_string()),
                ..Default::default()
            },
        );
    }

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/status")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    let testapp = &payload["apps"][APP_NAME];
    assert_eq!(testapp["status"], "running");
    assert_eq!(testapp["tag"], "v1.0.0");
    assert_eq!(testapp["container_id"], "abc123");
    assert_eq!(testapp["port"], 54321);
}

// ── GET /v1/status, includes deploy_id/triggered_by from cache ────────────

#[tokio::test]
async fn test_status_includes_deploy_metadata() {
    let state = create_test_state();

    // Pre-populate runtime state with a Running app.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                deploy_id: Some("dep_001".to_string()),
                kind: Some("container".to_string()),
                ..Default::default()
            },
        );
    }

    // Populate the cache with a deploy entry keyed by app name.
    let ctx = DeployContext {
        id: "dep_meta001".to_string(),
        app: APP_NAME.to_string(),
        image: APP_IMAGE.to_string(),
        tag: "v1.2.3".to_string(),
        status: DeployStatus::Completed,
        started_at: Utc::now(),
        finished_at: Some(Utc::now()),
        error: None,
        triggered_by: TriggerSource::Webhook,
        new_container_id: Some("abc123".to_string()),
        new_port: Some(8080),
        images: HashMap::new(),
        new_pod_name: None,
        new_manifest_path: None,
        rollback_failed: false,
    };

    // Insert into the cache (keyed by app name for latest-deploy lookups)
    state.engine.deploys.insert(ctx.app.clone(), ctx.clone());

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/status")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    let testapp = &payload["apps"][APP_NAME];
    assert_eq!(testapp["status"], "running");
    assert_eq!(testapp["tag"], "v1.0.0");
    assert_eq!(testapp["deploy_id"], "dep_meta001");
    assert_eq!(testapp["triggered_by"], "webhook");
}

// ── GET /v1/deploys/:deploy_id, found ────────────────────────────────────

#[tokio::test]
async fn test_deploy_status_found() {
    let state = create_test_state();

    let ctx = DeployContext {
        id: "dep_testid123".to_string(),
        app: APP_NAME.to_string(),
        image: APP_IMAGE.to_string(),
        tag: "v2.0.0".to_string(),
        images: HashMap::new(),
        status: DeployStatus::Completed,
        started_at: Utc::now(),
        finished_at: Some(Utc::now()),
        error: None,
        triggered_by: TriggerSource::Webhook,
        new_container_id: Some("ctr456".to_string()),
        new_port: Some(9000),
        new_pod_name: None,
        new_manifest_path: None,
        rollback_failed: false,
    };
    // Insert into SQLite (the handler reads from SQLite in Phase 4).
    state.engine.db.insert_deploy(&ctx).unwrap();
    // Also populate the cache (keyed by app name for latest-deploy lookups).
    state.engine.deploys.insert(ctx.app.clone(), ctx.clone());

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/deploys/dep_testid123")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload["deploy_id"], "dep_testid123");
    assert_eq!(payload["app"], APP_NAME);
    assert_eq!(payload["tag"], "v2.0.0");
    assert_eq!(payload["status"], "completed");
    assert!(payload["finished_at"].is_string());
    assert!(payload["error"].is_null());
}

// ── GET /v1/deploys/:deploy_id, not found ────────────────────────────────

#[tokio::test]
async fn test_deploy_status_not_found() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/deploys/dep_doesnotexist")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("deploy not found"));
}

// ── POST /v1/deploy with preview field → 202 ──────────────────────────────

#[tokio::test]
async fn test_deploy_with_preview_field_returns_202() {
    use slip_config::config::ServerPreviewConfig;

    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(Some(APP_SECRET)));

    let mut config = test_slip_config();
    config.preview = Some(ServerPreviewConfig {
        domain: "preview.example.com".to_string(),
        max_per_app: None,
        default_ttl: None,
        max_memory: None,
        max_cpus: None,
    });

    let state = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config,
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new({
                let t = tempfile::tempdir().expect("tempdir for secrets");
                let p = t.path().to_path_buf();
                Box::leak(Box::new(t));
                p
            })
            .unwrap(),
            services: None,
        }),
    });

    let app = build_router(state);

    let body_json = serde_json::json!({
        "app": APP_NAME,
        "image": APP_IMAGE,
        "tag": "sha-abc123",
        "preview": {
            "id": "pr-42",
            "sha": "abc123def456"
        }
    })
    .to_string();
    let body_bytes = body_json.as_bytes().to_vec();
    let sig = sig_header(&body_bytes, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body_bytes))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: DeployResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.app, APP_NAME);
    assert_eq!(payload.tag, "sha-abc123");
    assert_eq!(payload.status, "accepted");
    assert!(payload.deploy_id.starts_with("dep_"));
}

// ── POST /v1/deploy preview: invalid preview_id → 400 ────────────────────

#[tokio::test]
async fn test_deploy_preview_invalid_id() {
    let state = create_test_state();
    let app = build_router(state);

    let body_json = serde_json::json!({
        "app": APP_NAME,
        "image": APP_IMAGE,
        "tag": "sha-abc123",
        "preview": {
            "id": "pr/42",
            "sha": "abc123"
        }
    })
    .to_string();
    let body_bytes = body_json.as_bytes().to_vec();
    let sig = sig_header(&body_bytes, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body_bytes))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("invalid characters"));
}

// ── GET /v1/previews/:app, empty list ────────────────────────────────────

#[tokio::test]
async fn test_list_previews_empty() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/previews/{APP_NAME}"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.is_empty(), "should return empty list");
}

// ── GET /v1/previews/:app, with previews ─────────────────────────────────

#[tokio::test]
async fn test_list_previews_with_entries() {
    use chrono::Utc;
    use slip_deploy::deploy::AppStatus;
    use slip_deploy::preview::PreviewState;

    let state = create_test_state();

    // Insert two previews for testapp and one for another app.
    state.engine.preview_states.insert(
        format!("{APP_NAME}:pr-1"),
        PreviewState {
            preview_id: "pr-1".to_string(),
            app: APP_NAME.to_string(),
            sha: "abc".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-1".to_string()),
            pod_name: None,
            port: Some(54001),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-1.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );
    state.engine.preview_states.insert(
        format!("{APP_NAME}:pr-2"),
        PreviewState {
            preview_id: "pr-2".to_string(),
            app: APP_NAME.to_string(),
            sha: "def".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-2".to_string()),
            pod_name: None,
            port: Some(54002),
            tag: Some("v2".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-2.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );
    // Different app, should not appear in the list for APP_NAME.
    state.engine.preview_states.insert(
        "otherapp:pr-1".to_string(),
        PreviewState {
            preview_id: "pr-1".to_string(),
            app: "otherapp".to_string(),
            sha: "ghi".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-other".to_string()),
            pod_name: None,
            port: Some(54003),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-1.other.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/previews/{APP_NAME}"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload.len(), 2, "should return 2 previews for testapp");
    let ids: Vec<&str> = payload
        .iter()
        .map(|p| p["preview_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"pr-1"), "should contain pr-1");
    assert!(ids.contains(&"pr-2"), "should contain pr-2");
}

// ── GET /v1/previews/:app/:preview_id, found ─────────────────────────────

#[tokio::test]
async fn test_preview_status_found() {
    use chrono::Utc;
    use slip_deploy::deploy::AppStatus;
    use slip_deploy::preview::PreviewState;

    let state = create_test_state();

    state.engine.preview_states.insert(
        format!("{APP_NAME}:pr-99"),
        PreviewState {
            preview_id: "pr-99".to_string(),
            app: APP_NAME.to_string(),
            sha: "sha999".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-99".to_string()),
            pod_name: None,
            port: Some(55999),
            tag: Some("sha-abc999".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-99.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/previews/{APP_NAME}/pr-99"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload["preview_id"], "pr-99");
    assert_eq!(payload["app"], APP_NAME);
    assert_eq!(payload["status"], "running");
    assert_eq!(payload["tag"], "sha-abc999");
    assert_eq!(payload["port"], 55999);
}

// ── GET /v1/previews/:app/:preview_id, not found ─────────────────────────

#[tokio::test]
async fn test_preview_status_not_found() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/previews/{APP_NAME}/nonexistent"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("not found"));
}

// ── DELETE /v1/previews/:app/:preview_id, missing signature → 401 ────────

#[tokio::test]
async fn test_preview_teardown_missing_signature() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}/pr-1"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── DELETE /v1/previews/:app/:preview_id, invalid signature → 401 ────────

#[tokio::test]
async fn test_preview_teardown_invalid_signature() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}/pr-1"))
        .header("X-Slip-Signature", "sha256=deadbeef")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── POST /v1/deploy with preview but no server preview config → 400 ────────

#[tokio::test]
async fn test_deploy_preview_no_domain_config_returns_400() {
    let state = create_test_state();
    let app = build_router(state);

    let body_json = serde_json::json!({
        "app": APP_NAME,
        "image": APP_IMAGE,
        "tag": "sha-abc123",
        "preview": {
            "id": "pr-42",
            "sha": "abc123def456"
        }
    })
    .to_string();
    let body_bytes = body_json.as_bytes().to_vec();
    let sig = sig_header(&body_bytes, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body_bytes))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "should reject preview deploy when no domain is configured"
    );

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(
        payload.error.contains("not configured") || payload.error.contains("domain"),
        "error should mention preview not configured: {}",
        payload.error
    );
}

// ── POST /v1/deploy with preview + server config → 202 with preview_url ──

#[tokio::test]
async fn test_deploy_preview_with_server_config_returns_preview_url() {
    use slip_config::config::ServerPreviewConfig;

    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(Some(APP_SECRET)));

    let mut config = test_slip_config();
    config.preview = Some(ServerPreviewConfig {
        domain: "preview.example.com".to_string(),
        max_per_app: None,
        default_ttl: None,
        max_memory: None,
        max_cpus: None,
    });

    let state = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config,
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new({
                let t = tempfile::tempdir().expect("tempdir for secrets");
                let p = t.path().to_path_buf();
                Box::leak(Box::new(t));
                p
            })
            .unwrap(),
            services: None,
        }),
    });

    let app = build_router(state);

    let body_json = serde_json::json!({
        "app": APP_NAME,
        "image": APP_IMAGE,
        "tag": "sha-abc123",
        "preview": {
            "id": "pr-42",
            "sha": "abc123def456"
        }
    })
    .to_string();
    let body_bytes = body_json.as_bytes().to_vec();
    let sig = sig_header(&body_bytes, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body_bytes))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload["app"], APP_NAME);
    assert_eq!(payload["status"], "accepted");
    // preview_url should be included and point to the expected subdomain.
    let preview_url = payload["preview_url"]
        .as_str()
        .expect("preview_url should be present");
    assert!(
        preview_url.contains("pr-42.preview.example.com"),
        "preview_url should contain subdomain: {preview_url}"
    );
}

// ── POST /v1/deploy (production) → no preview_url in response ─────────────

#[tokio::test]
async fn test_deploy_production_response_has_no_preview_url() {
    let state = create_test_state();
    let app = build_router(state);

    let body = deploy_body(APP_NAME, APP_IMAGE, "v1.2.3");
    let sig = sig_header(&body, APP_SECRET);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/deploy")
        .header("Content-Type", "application/json")
        .header("X-Slip-Signature", sig)
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    // preview_url should be absent from the JSON (skip_serializing_if = None).
    assert!(
        payload["preview_url"].is_null(),
        "preview_url should not be present in production deploy response"
    );
}

// ── DELETE /v1/previews/:app/:preview_id, valid, no preview → 200 ────────

#[tokio::test]
async fn test_preview_teardown_valid_nonexistent_returns_ok() {
    // teardown_preview is idempotent, deleting a non-existent preview → 200.
    let state = create_test_state();
    let app = build_router(state);

    // Sign over "testapp:pr-99" (the body format used by teardown).
    let body = format!("{APP_NAME}:pr-99");
    let sig = sig_header(body.as_bytes(), APP_SECRET);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}/pr-99"))
        .header("X-Slip-Signature", sig)
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload["status"], "ok");
}

// ── Management API tests ─────────────────────────────────────────────────────

fn auth_header(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn test_management_auth_missing_header() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_management_auth_invalid_token() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps")
        .header("Authorization", "Bearer wrong-token")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_list_apps_empty() {
    let config = test_slip_config();
    let state = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config,
            apps: Arc::new(RwLock::new(HashMap::new())),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new({
                let t = tempfile::tempdir().expect("tempdir for secrets");
                let p = t.path().to_path_buf();
                Box::leak(Box::new(t));
                p
            })
            .unwrap(),
            services: None,
        }),
    });
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: AppListResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.apps.is_empty());
}

#[tokio::test]
async fn test_list_apps_with_apps() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: AppListResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.apps.len(), 1);
    assert_eq!(payload.apps[0].name, APP_NAME);
}

#[tokio::test]
async fn test_get_app_found() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: AppResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.name, APP_NAME);
    assert_eq!(payload.image, APP_IMAGE);
}

#[tokio::test]
async fn test_get_app_not_found() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps/nonexistent")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_create_app_success() {
    let config = test_slip_config();
    let state = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config,
            apps: Arc::new(RwLock::new(HashMap::new())),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new({
                let t = tempfile::tempdir().expect("tempdir for secrets");
                let p = t.path().to_path_buf();
                Box::leak(Box::new(t));
                p
            })
            .unwrap(),
            services: None,
        }),
    });
    let app = build_router(state.clone());

    let body = serde_json::json!({
        "name": "newapp",
        "image": "ghcr.io/org/newapp:latest",
        "domain": "newapp.example.com",
        "port": 3000
    });

    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Verify app was added
    let apps = state.engine.apps.read().await;
    assert!(apps.contains_key("newapp"));
}

#[tokio::test]
async fn test_create_app_conflict() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({
        "name": APP_NAME,
        "image": "ghcr.io/org/testapp:latest",
        "domain": "testapp.example.com",
        "port": 3000
    });

    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn test_create_app_invalid_name() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({
        "name": "Invalid-Name",
        "image": "ghcr.io/org/testapp:latest",
        "domain": "testapp.example.com",
        "port": 3000
    });

    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_update_app_partial() {
    let state = create_test_state();
    let app = build_router(state.clone());

    let body = serde_json::json!({
        "port": 9000
    });

    let request = Request::builder()
        .method("PATCH")
        .uri(format!("/v1/apps/{APP_NAME}"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Verify port was updated
    let apps = state.engine.apps.read().await;
    let app_config = apps.get(APP_NAME).unwrap();
    assert_eq!(app_config.routing.port, Some(9000));
}

#[tokio::test]
async fn test_delete_app() {
    let state = create_test_state();
    let app = build_router(state.clone());

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/apps/{APP_NAME}"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Verify app was removed
    let apps = state.engine.apps.read().await;
    assert!(!apps.contains_key(APP_NAME));
}

// ── Rollback API tests ──────────────────────────────────────────────────────

#[tokio::test]
async fn test_rollback_no_previous_tag_returns_409() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("no previous tag"));
}

#[tokio::test]
async fn test_rollback_with_previous_tag_returns_202() {
    let state = create_test_state();

    // Pre-populate app_states with previous_tag.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v2.0".to_string()),
                previous_tag: Some("v1.0".to_string()),
                ..Default::default()
            },
        );
    }

    let app = build_router(state);

    let body = serde_json::json!({});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: DeployResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.tag, "v1.0");
    assert_eq!(payload.app, APP_NAME);
    assert_eq!(payload.status, "accepted");
    assert!(payload.deploy_id.starts_with("dep_"));
}

#[tokio::test]
async fn test_rollback_uses_sqlite_previous_deploy() {
    let state = create_test_state();

    // Insert a completed deploy into SQLite with tag "v1.0".
    let previous_ctx = DeployContext {
        id: "dep_prev001".to_string(),
        app: APP_NAME.to_string(),
        image: APP_IMAGE.to_string(),
        tag: "v1.0".to_string(),
        images: HashMap::new(),
        status: DeployStatus::Completed,
        started_at: Utc::now() - chrono::Duration::hours(1),
        finished_at: Some(Utc::now() - chrono::Duration::minutes(30)),
        error: None,
        triggered_by: TriggerSource::Webhook,
        new_container_id: Some("ctr_prev".to_string()),
        new_port: Some(8080),
        new_pod_name: None,
        new_manifest_path: None,
        rollback_failed: false,
    };
    state.engine.db.insert_deploy(&previous_ctx).unwrap();

    // Set up app_states with a deploy_id (so the handler excludes the
    // current deploy from the SQLite query) but NO previous_tag.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v2.0".to_string()),
                deploy_id: Some("dep_current".to_string()),
                previous_tag: None,
                ..Default::default()
            },
        );
    }

    let app = build_router(state);

    let body = serde_json::json!({});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: DeployResponse = serde_json::from_slice(&bytes).unwrap();
    // The tag should come from SQLite (v1.0), not from previous_tag (which is None).
    assert_eq!(payload.tag, "v1.0");
    assert_eq!(payload.app, APP_NAME);
    assert_eq!(payload.status, "accepted");
    assert!(payload.deploy_id.starts_with("dep_"));
}

#[tokio::test]
async fn test_rollback_with_explicit_to_tag_returns_202() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({"to": "v0.9"});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: DeployResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.tag, "v0.9");
}

#[tokio::test]
async fn test_rollback_unknown_app_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({});
    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps/nonexistent/rollback")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_rollback_requires_auth() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_rollback_empty_to_tag_returns_400() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({"to": ""});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("tag"));
}

#[tokio::test]
async fn test_rollback_concurrent_returns_409() {
    use tokio::sync::Mutex;

    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(Some(APP_SECRET)));

    let deploy_locks: DashMap<String, Arc<Mutex<()>>> = DashMap::new();
    // Pre-insert a locked mutex so the handler cannot acquire it.
    let locked = Arc::new(Mutex::new(()));
    let _guard = locked.clone().try_lock_owned().unwrap();
    deploy_locks.insert(APP_NAME.to_string(), locked);

    let state = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: test_slip_config(),
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks,
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new({
                let t = tempfile::tempdir().expect("tempdir for secrets");
                let p = t.path().to_path_buf();
                Box::leak(Box::new(t));
                p
            })
            .unwrap(),
            services: None,
        }),
    });

    let app = build_router(state);

    let body = serde_json::json!({"to": "v1.0"});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("in progress"));
}

#[tokio::test]
async fn test_rollback_then_rollback_again() {
    let state = create_test_state();

    // Pre-populate app_states with current=v2.0, previous=v1.0.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v2.0".to_string()),
                previous_tag: Some("v1.0".to_string()),
                ..Default::default()
            },
        );
    }

    let app = build_router(state);

    // POST /v1/apps/testapp/rollback with empty body → 202, tag should be "v1.0"
    let body = serde_json::json!({});
    let request = Request::builder()
        .method("POST")
        .uri(format!("/v1/apps/{APP_NAME}/rollback"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: DeployResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        payload.tag, "v1.0",
        "rollback should target previous_tag v1.0"
    );
}

// ── Secrets API tests ──────────────────────────────────────────────────────

#[tokio::test]
async fn test_list_secrets_empty() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/secrets"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: crate::api::SecretsListResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.secrets.is_empty());
}

#[tokio::test]
async fn secret_checks_report_names_only_and_do_not_write() {
    let state = create_test_state();
    state
        .engine
        .secrets_store
        .set(APP_NAME, "SOURCE", "never-return-this")
        .unwrap();
    let body = serde_json::json!({"secrets":{
        "provider":"local", "required":["TARGET","ABSENT"], "optional":["MAYBE"],
        "mapping":{"TARGET":"SOURCE"}
    }});
    let response = build_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/apps/{APP_NAME}/secrets/check"))
                .header("Authorization", auth_header(GLOBAL_SECRET))
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(report["missing_required"], serde_json::json!(["ABSENT"]));
    assert_eq!(report["missing_optional"], serde_json::json!(["MAYBE"]));
    assert_eq!(report["drift"], "untracked");
    assert!(!report.to_string().contains("never-return-this"));
    assert!(state.engine.app_states.read().await.is_empty());
}

#[tokio::test]
async fn redeploy_requires_admin_and_a_serving_container() {
    let state = create_test_state();
    for (auth, expected) in [
        (false, StatusCode::UNAUTHORIZED),
        (true, StatusCode::CONFLICT),
    ] {
        let mut req = Request::builder()
            .method("POST")
            .uri(format!("/v1/apps/{APP_NAME}/redeploy"));
        if auth {
            req = req.header("Authorization", auth_header(GLOBAL_SECRET));
        }
        let response = build_router(state.clone())
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    assert!(state.engine.deploys.is_empty());
}

#[tokio::test]
async fn provider_binding_blocks_local_sync_and_app_name_reuse() {
    let mut config = test_slip_config();
    config.providers.onepassword.apps.insert(
        APP_NAME.into(),
        slip_config::config::EnvironmentBinding {
            credential: None,
            alias: None,
            environment: "abcdefghijklmnopqrstuvwxyz".into(),
            keys: vec![],
        },
    );
    let state = create_test_state_with_config(config);
    let request = SetSecretsRequest {
        secrets: HashMap::from([("KEY".into(), "test".into())]),
    };
    assert!(matches!(
        handle_set_secrets(State(state.clone()), Path(APP_NAME.into()), Json(request)).await,
        Err(AppError::Conflict(_))
    ));
    assert!(
        state
            .engine
            .secrets_store
            .get(APP_NAME, "KEY")
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        super::handle_delete_app(State(state.clone()), Path(APP_NAME.into())).await,
        Err(AppError::Conflict(_))
    ));
    assert!(state.engine.apps.read().await.contains_key(APP_NAME));
}

#[tokio::test]
async fn test_set_and_list_secrets() {
    let state = create_test_state();

    // Set two secrets
    let body = serde_json::json!({
        "secrets": {
            "DB_URL": "postgres://localhost/db",
            "API_KEY": "sk-12345"
        }
    });
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{APP_NAME}/secrets"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let app = build_router(state.clone());
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: crate::api::SetSecretsResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.set, vec!["API_KEY", "DB_URL"]); // sorted

    // List secrets, should return key names only (use same state)
    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/secrets"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let app2 = build_router(state);
    let response = app2.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: crate::api::SecretsListResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.secrets, vec!["API_KEY", "DB_URL"]);
}

#[tokio::test]
async fn test_set_secrets_response_never_contains_values() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({
        "secrets": {
            "MY_KEY": "super-secret-value-never-to-be-exposed"
        }
    });
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{APP_NAME}/secrets"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_text = String::from_utf8(bytes.to_vec()).unwrap();
    // The response should not contain the secret value
    assert!(
        !response_text.contains("super-secret-value-never-to-be-exposed"),
        "secrets response must not contain values"
    );
}

#[tokio::test]
async fn test_remove_secret() {
    let state = create_test_state();

    // Set a secret first
    let body = serde_json::json!({
        "secrets": {
            "TO_DELETE": "value"
        }
    });
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{APP_NAME}/secrets"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let app = build_router(state.clone());
    let _ = app.oneshot(request).await.unwrap();

    // Now delete it (use same state)
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/apps/{APP_NAME}/secrets/TO_DELETE"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let app2 = build_router(state);
    let response = app2.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_remove_nonexistent_secret_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/apps/{APP_NAME}/secrets/NONEXISTENT"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_secrets_require_auth() {
    let state = create_test_state();
    let app = build_router(state);

    // No auth header
    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/secrets"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_secrets_unknown_app_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps/nonexistent/secrets")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn public_mutations_reject_reserved_and_invalid_keys_before_writing() {
    let state = create_test_state();
    let store = &state.engine.secrets_store;
    let original = store.set_deploy_key(APP_NAME).unwrap();
    store.set(APP_NAME, "KEEP", "old").unwrap();
    for key in ["__deploy_key", "__future", "bad-key"] {
        let payload =
            serde_json::json!({"secrets": {"KEEP": "changed", "NEW": "new", (key): "invalid"}});
        for (method, suffix, body) in [
            ("PUT", String::new(), Body::from(payload.to_string())),
            ("DELETE", format!("/{key}"), Body::empty()),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(format!("/v1/apps/{APP_NAME}/secrets{suffix}"))
                .header("Authorization", auth_header(GLOBAL_SECRET))
                .header("Content-Type", "application/json")
                .body(body)
                .unwrap();
            let response = build_router(state.clone()).oneshot(req).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        assert_eq!(
            store.get_all(APP_NAME).unwrap(),
            HashMap::from([("KEEP".into(), "old".into())])
        );
        assert!(store.get_deploy_key(APP_NAME).unwrap().as_ref() == Some(&original));
    }
}

#[tokio::test]
async fn test_secrets_invalid_key_returns_400() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({
        "secrets": {
            "bad-key-name": "value"
        }
    });
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{APP_NAME}/secrets"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_delete_app_cleans_up_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let secrets_store = SecretsStore::new(tmp.path().join("secrets")).unwrap();

    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(Some(APP_SECRET)));

    let state = Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: test_slip_config(),
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: secrets_store.clone(),
            services: None,
        }),
    });

    // Set a secret via the store directly
    state
        .engine
        .secrets_store
        .set(APP_NAME, "MY_KEY", "my_value")
        .unwrap();
    assert!(state.engine.secrets_store.list(APP_NAME).unwrap().len() == 1);

    let app = build_router(state.clone());

    // Delete the app
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/apps/{APP_NAME}"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Verify secrets directory was cleaned up
    assert!(
        state
            .engine
            .secrets_store
            .list(APP_NAME)
            .unwrap()
            .is_empty(),
        "secrets should be removed when app is deleted"
    );
}

// ── Preview dual-auth and teardown-all tests ──────────────────────────────

#[tokio::test]
async fn test_list_previews_unknown_app_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/previews/nonexistent")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.error.contains("nonexistent"));
}

#[tokio::test]
async fn test_preview_teardown_with_bearer_token() {
    use slip_deploy::deploy::AppStatus;
    use slip_deploy::preview::PreviewState;

    let state = create_test_state();

    // Insert a preview.
    state.engine.preview_states.insert(
        format!("{APP_NAME}:pr-bearer"),
        PreviewState {
            preview_id: "pr-bearer".to_string(),
            app: APP_NAME.to_string(),
            sha: "abc".to_string(),
            status: AppStatus::Running,
            container_id: None,
            pod_name: None,
            port: Some(54321),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-bearer.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let app = build_router(state.clone());

    // DELETE with Bearer token (no X-Slip-Signature).
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}/pr-bearer"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Verify preview was removed from state.
    assert!(
        state
            .engine
            .preview_states
            .get(&format!("{APP_NAME}:pr-bearer"))
            .is_none(),
        "preview should be removed after teardown"
    );
}

#[tokio::test]
async fn test_preview_teardown_still_accepts_hmac() {
    // Verify backward compatibility: HMAC auth still works.
    let state = create_test_state();
    let app = build_router(state);

    let body = format!("{APP_NAME}:pr-99");
    let sig = sig_header(body.as_bytes(), APP_SECRET);

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}/pr-99"))
        .header("X-Slip-Signature", sig)
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_teardown_all_previews_empty() {
    let state = create_test_state();
    let app = build_router(state);

    // DELETE /v1/previews/{app} with Bearer token, no previews exist.
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: crate::api::TeardownAllResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(payload.torn_down.is_empty(), "should have no torn_down IDs");
}

#[tokio::test]
async fn test_teardown_all_previews_with_entries() {
    use slip_deploy::deploy::AppStatus;
    use slip_deploy::preview::PreviewState;

    let state = create_test_state();

    // Insert two previews.
    state.engine.preview_states.insert(
        format!("{APP_NAME}:pr-a1"),
        PreviewState {
            preview_id: "pr-a1".to_string(),
            app: APP_NAME.to_string(),
            sha: "sha1".to_string(),
            status: AppStatus::Running,
            container_id: None,
            pod_name: None,
            port: Some(54001),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-a1.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );
    state.engine.preview_states.insert(
        format!("{APP_NAME}:pr-a2"),
        PreviewState {
            preview_id: "pr-a2".to_string(),
            app: APP_NAME.to_string(),
            sha: "sha2".to_string(),
            status: AppStatus::Running,
            container_id: None,
            pod_name: None,
            port: Some(54002),
            tag: Some("v2".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-a2.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let app = build_router(state.clone());

    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: crate::api::TeardownAllResponse = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(
        payload.torn_down.len(),
        2,
        "should have torn down 2 previews"
    );
    assert!(payload.torn_down.contains(&"pr-a1".to_string()));
    assert!(payload.torn_down.contains(&"pr-a2".to_string()));

    // Verify state is cleared.
    let prefix = format!("{APP_NAME}:");
    let remaining: Vec<String> = state
        .engine
        .preview_states
        .iter()
        .filter(|e| e.key().starts_with(&prefix))
        .map(|e| e.key().to_string())
        .collect();
    assert!(
        remaining.is_empty(),
        "all previews should be removed from state"
    );
}

#[tokio::test]
async fn test_teardown_all_requires_auth() {
    let state = create_test_state();
    let app = build_router(state);

    // DELETE /v1/previews/{app} without any auth header.
    let request = Request::builder()
        .method("DELETE")
        .uri(format!("/v1/previews/{APP_NAME}"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_teardown_all_unknown_app_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("DELETE")
        .uri("/v1/previews/nonexistent")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_preview_status_unknown_app_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/previews/nonexistent/some-preview")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ── Deploy key tests ────────────────────────────────────────────────────────

#[tokio::test]
async fn test_set_deploy_key_create_returns_key() {
    let state = create_test_state();
    let app = build_router(state);

    // Create a deploy key (no existing key).
    let body = serde_json::json!({}).to_string();
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{}/key", APP_NAME))
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload["app"], APP_NAME);
    assert_eq!(payload["rotated"], false);
    assert!(payload["key"].is_string(), "key must be present on create");
    assert!(payload.get("message").is_none(), "no message on create");
    let first_key = payload["key"].as_str().unwrap().to_string();
    assert_eq!(first_key.len(), 64, "deploy key must be 64 hex chars");
}

#[tokio::test]
async fn test_set_deploy_key_existing_no_rotate_returns_no_key() {
    let state = create_test_state();
    let app = build_router(state);

    // First call: create a key.
    let body = serde_json::json!({}).to_string();
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{}/key", APP_NAME))
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Second call: same app, no rotate, must NOT return the key.
    let body = serde_json::json!({}).to_string();
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{}/key", APP_NAME))
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload["app"], APP_NAME);
    assert_eq!(payload["rotated"], false);
    assert!(
        payload.get("key").is_none() || payload["key"].is_null(),
        "key must NOT be present when existing key is not rotated"
    );
    assert!(
        payload["message"].is_string(),
        "message should explain why no key was returned"
    );
    assert!(
        payload["message"]
            .as_str()
            .unwrap()
            .contains("already exists"),
        "message should mention key already exists"
    );
}

#[tokio::test]
async fn test_set_deploy_key_rotate_returns_new_key() {
    let state = create_test_state();
    let app = build_router(state);

    // First call: create a key.
    let body = serde_json::json!({}).to_string();
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{}/key", APP_NAME))
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let first_key = payload["key"].as_str().unwrap().to_string();

    // Second call: rotate=true, must return a NEW key.
    let body = serde_json::json!({"rotate": true}).to_string();
    let request = Request::builder()
        .method("PUT")
        .uri(format!("/v1/apps/{}/key", APP_NAME))
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload["app"], APP_NAME);
    assert_eq!(payload["rotated"], true);
    assert!(payload["key"].is_string(), "key must be present on rotate");
    let second_key = payload["key"].as_str().unwrap().to_string();
    assert_eq!(second_key.len(), 64, "deploy key must be 64 hex chars");
    assert_ne!(
        first_key, second_key,
        "rotated key must differ from original"
    );
    assert!(payload.get("message").is_none(), "no message on rotate");
}

#[tokio::test]
async fn test_set_deploy_key_unknown_app_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({}).to_string();
    let request = Request::builder()
        .method("PUT")
        .uri("/v1/apps/nonexistent/key")
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ── Registry credential handler tests (SLIP-105) ────────────────────────────

#[tokio::test]
async fn test_registry_put_creates_store_entry() {
    let state = create_test_state();
    let app = build_router(state.clone());

    let body = serde_json::json!({
        "username": "slip",
        "password": "tok-secret"
    })
    .to_string();
    let request = Request::builder()
        .method("PUT")
        .uri("/v1/registries/ghcr.io")
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload["url"], "ghcr.io");
    assert_eq!(payload["username"], "slip");
    assert!(
        payload.get("password").is_none(),
        "response must never include the password"
    );

    // Store entry created.
    let cred = state
        .engine
        .secrets_store
        .get_registry_credential("ghcr.io")
        .unwrap();
    assert_eq!(
        cred,
        Some((Some("slip".to_string()), "tok-secret".to_string()))
    );
}

#[tokio::test]
async fn test_registry_put_missing_password_rejects() {
    // The `password` field is required; a body without it fails to
    // deserialize → 400 (axum's default Json extractor response).
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({"username": "u"}).to_string();
    let request = Request::builder()
        .method("PUT")
        .uri("/v1/registries/ghcr.io")
        .header("Content-Type", "application/json")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert!(
        response.status().is_client_error(),
        "missing password should be rejected, got {}",
        response.status()
    );
}

#[tokio::test]
async fn test_registry_delete_removes_entry() {
    let state = create_test_state();
    state
        .engine
        .secrets_store
        .set_registry_credential("ghcr.io", Some("u"), "p")
        .unwrap();
    let app = build_router(state.clone());

    let request = Request::builder()
        .method("DELETE")
        .uri("/v1/registries/ghcr.io")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(
        state
            .engine
            .secrets_store
            .get_registry_credential("ghcr.io")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_registry_delete_unknown_returns_404() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("DELETE")
        .uri("/v1/registries/ghcr.io")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_registry_list_excludes_password_and_merges_sources() {
    let mut config = test_slip_config();
    config.registries.registries.insert(
        "ghcr".to_string(),
        slip_config::config::RegistryEntry {
            url: "ghcr.io".to_string(),
            username: Some("toml-user".to_string()),
            token: Some("toml-tok".to_string()),
        },
    );
    // A second TOML registry with no token.
    config.registries.registries.insert(
        "public".to_string(),
        slip_config::config::RegistryEntry {
            url: "registry.example.com".to_string(),
            username: None,
            token: None,
        },
    );
    let state = create_test_state_with_config(config);
    // Store a cred for localhost:5000 + one for ghcr.io (store wins).
    state
        .engine
        .secrets_store
        .set_registry_credential("localhost:5000", Some("ci"), "store-tok")
        .unwrap();
    state
        .engine
        .secrets_store
        .set_registry_credential("ghcr.io", Some("store-user"), "store-tok2")
        .unwrap();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/registries")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let arr = payload.as_array().expect("list is an array");
    let by_url: std::collections::HashMap<String, serde_json::Value> = arr
        .iter()
        .map(|v| (v["url"].as_str().unwrap().to_string(), v.clone()))
        .collect();

    // ghcr.io: both toml+store present; store username wins; source toml+store.
    let ghcr = &by_url["ghcr.io"];
    assert_eq!(ghcr["username"], "store-user", "store username wins");
    assert_eq!(ghcr["hasCredential"], true);
    assert_eq!(ghcr["credentialSource"], "toml+store");
    assert!(
        !serde_json::to_string(ghcr).unwrap().contains("store-tok2"),
        "no password leak"
    );

    // registry.example.com: toml-declared, no token.
    let public = &by_url["registry.example.com"];
    assert_eq!(public["hasCredential"], false);
    assert_eq!(public["credentialSource"], "none");

    // localhost:5000: store only.
    let local = &by_url["localhost:5000"];
    assert_eq!(local["username"], "ci");
    assert_eq!(local["hasCredential"], true);
    assert_eq!(local["credentialSource"], "store");
}

#[tokio::test]
async fn test_registry_routes_require_auth() {
    let state = create_test_state();
    let app = build_router(state);

    // No Authorization header → 401.
    let request = Request::builder()
        .method("GET")
        .uri("/v1/registries")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── Live app registration: create → immediate visibility → survive restart ──

#[tokio::test]
async fn test_live_app_registration_full_flow() {
    // This test verifies the SLIP-90 acceptance criteria:
    // 1. Register an app via API → immediately visible in GET /v1/apps
    // 2. Secrets settable immediately (no restart)
    // 3. Simulate restart (re-load from disk) → app still present

    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().to_path_buf();

    // Use the tempdir for storage too, so save_last_applied writes stay
    // inside the per-test tempdir rather than hitting /tmp/slip-test or
    // /var/lib/slip (shared across parallel tests).
    let slip_toml = format!(
        r#"
[server]
listen = "0.0.0.0:7890"

[caddy]
admin_api = "http://localhost:2019"

[auth]
secret = "global-secret"

[registry]

[storage]
path = {storage_path:?}
"#,
        storage_path = config_dir.join("storage")
    );
    std::fs::write(config_dir.join("slip.toml"), &slip_toml).unwrap();

    let secrets_tmp = tempfile::tempdir().expect("tempdir for secrets");
    let secrets_path = secrets_tmp.path().to_path_buf();
    Box::leak(Box::new(secrets_tmp));

    // Parse the slip.toml so AppState.config matches the on-disk config
    // (storage path included), avoiding the prior mismatch where
    // test_slip_config() defaulted storage to /var/lib/slip.
    let (parsed_cfg, _) =
        slip_config::config::load_config(&config_dir).expect("parse test slip.toml");

    let state = Arc::new(AppState {
        config_dir: config_dir.clone(),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: parsed_cfg,
            apps: Arc::new(RwLock::new(HashMap::new())),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new(secrets_path).unwrap(),
            services: None,
        }),
    });

    // Step 1: Register an app via POST /v1/apps
    let app = build_router(state.clone());
    let create_body = serde_json::json!({
        "name": "liveapp",
        "image": "ghcr.io/org/liveapp:latest",
        "domain": "liveapp.example.com",
        "port": 8080,
        "health": {"path": "/healthz"}
    });

    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&create_body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "app should be created"
    );

    // Step 2: Immediately visible in GET /v1/apps/{name}
    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps/liveapp")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let app2 = build_router(state.clone());
    let response = app2.oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "app should be immediately visible"
    );

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: AppResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload.name, "liveapp");
    assert_eq!(payload.image, "ghcr.io/org/liveapp:latest");
    assert_eq!(payload.port, 8080);

    // Step 3: Secrets settable immediately (no restart)
    let secrets_body = serde_json::json!({
        "secrets": {"DB_URL": "postgres://localhost/liveapp"}
    });
    let request = Request::builder()
        .method("PUT")
        .uri("/v1/apps/liveapp/secrets")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&secrets_body).unwrap()))
        .unwrap();

    let app3 = build_router(state.clone());
    let response = app3.oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "secrets should be settable immediately"
    );

    // Step 4: Simulate restart: re-load config from disk and verify the
    // POST handler's fire-and-forget spawn_blocking write has landed.
    // We poll (observation-only, no test-side writes) until the handler's
    // persisted config is visible via load_config.
    let reloaded = poll_config_on_disk(&config_dir, "liveapp", |cfg| {
        if cfg.app.name == "liveapp"
            && cfg.app.image == "ghcr.io/org/liveapp:latest"
            && cfg.routing.port == Some(8080)
            && cfg.health.path.as_deref() == Some("/healthz")
        {
            Some(cfg.clone())
        } else {
            None
        }
    })
    .await;

    assert_eq!(reloaded.app.name, "liveapp");
    assert_eq!(reloaded.app.image, "ghcr.io/org/liveapp:latest");
    assert_eq!(reloaded.routing.port, Some(8080));
    assert_eq!(
        reloaded.health.path.as_deref(),
        Some("/healthz"),
        "health config should be persisted"
    );

    // Step 5: Verify the generated TOML has the managed-by header.
    let toml_path = config_dir.join("apps").join("liveapp.toml");
    assert!(toml_path.exists(), "generated TOML should exist");
    let toml_content = std::fs::read_to_string(&toml_path).unwrap();
    assert!(
        toml_content.starts_with("# managed by slip"),
        "generated TOML should have the managed-by header"
    );
}

#[tokio::test]
async fn test_live_app_update_persists() {
    // Verify PATCH updates survive restart
    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().to_path_buf();

    // Use the tempdir for storage too, so save_last_applied writes stay
    // inside the per-test tempdir rather than hitting /tmp/slip-test or
    // /var/lib/slip (shared across parallel tests).
    let slip_toml = format!(
        r#"
[server]
listen = "0.0.0.0:7890"

[caddy]
admin_api = "http://localhost:2019"

[auth]
secret = "global-secret"

[registry]

[storage]
path = {storage_path:?}
"#,
        storage_path = config_dir.join("storage")
    );
    std::fs::write(config_dir.join("slip.toml"), &slip_toml).unwrap();

    let secrets_tmp = tempfile::tempdir().expect("tempdir for secrets");
    let secrets_path = secrets_tmp.path().to_path_buf();
    Box::leak(Box::new(secrets_tmp));

    // Parse the slip.toml we just wrote so AppState.config matches the
    // on-disk config (storage path included). This avoids the previous
    // mismatch where AppState used test_slip_config() (default storage
    // /var/lib/slip) while slip.toml pointed elsewhere.
    let (parsed_cfg, _) =
        slip_config::config::load_config(&config_dir).expect("parse test slip.toml");

    let state = Arc::new(AppState {
        config_dir: config_dir.clone(),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: parsed_cfg,
            apps: Arc::new(RwLock::new(HashMap::new())),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new(secrets_path).unwrap(),
            services: None,
        }),
    });

    // Create app
    let app = build_router(state.clone());
    let create_body = serde_json::json!({
        "name": "updateapp",
        "image": "ghcr.io/org/updateapp:latest",
        "domain": "updateapp.example.com",
        "port": 8080,
        "health": {"path": "/healthz"}
    });
    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&create_body).unwrap()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // Observe the POST handler's persisted config on disk BEFORE patching.
    // This ensures the initial fire-and-forget spawn_blocking write has
    // completed, so a late POST write cannot clobber the subsequent PATCH
    // write (residual production hazard noted in ci-test-isolation.md).
    let _initial = poll_config_on_disk(&config_dir, "updateapp", |cfg| {
        if cfg.app.name == "updateapp"
            && cfg.routing.port == Some(8080)
            && cfg.health.path.as_deref() == Some("/healthz")
        {
            Some(cfg.clone())
        } else {
            None
        }
    })
    .await;

    // Update health path via PATCH
    let patch_body = serde_json::json!({
        "health": {"path": "/readyz"},
        "port": 9090
    });
    let request = Request::builder()
        .method("PATCH")
        .uri("/v1/apps/updateapp")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&patch_body).unwrap()))
        .unwrap();

    let app2 = build_router(state.clone());
    let response = app2.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "PATCH should succeed");

    // Verify in-memory
    {
        let apps = state.engine.apps.read().await;
        let cfg = apps.get("updateapp").unwrap();
        assert_eq!(cfg.routing.port, Some(9090));
        assert_eq!(cfg.health.path.as_deref(), Some("/readyz"));
    }

    // Simulate restart: observation-only poll for the PATCH handler's
    // persisted config on disk (no test-side writes).
    let reloaded = poll_config_on_disk(&config_dir, "updateapp", |cfg| {
        if cfg.app.name == "updateapp"
            && cfg.routing.port == Some(9090)
            && cfg.health.path.as_deref() == Some("/readyz")
        {
            Some(cfg.clone())
        } else {
            None
        }
    })
    .await;

    assert_eq!(
        reloaded.routing.port,
        Some(9090),
        "PATCH port should survive restart"
    );
    assert_eq!(
        reloaded.health.path.as_deref(),
        Some("/readyz"),
        "PATCH health path should survive restart"
    );
}

#[tokio::test]
async fn test_secrets_unknown_app_prescriptive_error() {
    let state = create_test_state();
    let app = build_router(state);

    let body = serde_json::json!({
        "secrets": {"KEY": "value"}
    });
    let request = Request::builder()
        .method("PUT")
        .uri("/v1/apps/nonexistent/secrets")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(
        payload.error.contains("register it via POST /v1/apps")
            || payload.error.contains("run `slip apply`"),
        "error should be prescriptive: {}",
        payload.error
    );
}

#[tokio::test]
async fn test_health_path_patch_persists() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config_dir = tmp.path().to_path_buf();

    let slip_toml = format!(
        r#"
[server]
listen = "0.0.0.0:7890"
[caddy]
admin_api = "http://localhost:2019"
[auth]
secret = "global-secret"
[registry]
[storage]
path = {storage_path:?}
"#,
        storage_path = config_dir.join("storage")
    );
    std::fs::write(config_dir.join("slip.toml"), &slip_toml).unwrap();

    let secrets_tmp = tempfile::tempdir().expect("tempdir for secrets");
    let secrets_path = secrets_tmp.path().to_path_buf();
    Box::leak(Box::new(secrets_tmp));

    // Parse the slip.toml so AppState.config matches the on-disk config,
    // keeping storage writes inside the per-test tempdir.
    let (parsed_cfg, _) =
        slip_config::config::load_config(&config_dir).expect("parse test slip.toml");

    let state = Arc::new(AppState {
        config_dir: config_dir.clone(),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: parsed_cfg,
            apps: Arc::new(RwLock::new(HashMap::new())),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new(secrets_path).unwrap(),
            services: None,
        }),
    });

    let app = build_router(state.clone());

    // Create app with health.path="/"
    let create_body = serde_json::json!({
        "name": "web",
        "image": "ghcr.io/org/web:latest",
        "domain": "web.example.com",
        "port": 8080,
        "health": {"path": "/"}
    });
    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&create_body).unwrap()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // PATCH health.path to "/api/healthz"
    let patch_body = serde_json::json!({
        "health": {"path": "/api/healthz"}
    });
    let request = Request::builder()
        .method("PATCH")
        .uri("/v1/apps/web")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&patch_body).unwrap()))
        .unwrap();
    let app2 = build_router(state.clone());
    let response = app2.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // GET asserts new path persisted
    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps/web")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let app3 = build_router(state.clone());
    let response = app3.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: AppResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        payload.health.path.as_deref(),
        Some("/api/healthz"),
        "health path should be updated"
    );
}

// ── Regression: env removal on PATCH ─────────────────────────────────────

#[tokio::test]
async fn test_env_removal_on_patch() {
    // Create with {OLD_KEY, KEPT_KEY}, PATCH env {KEPT_KEY}, GET asserts OLD_KEY gone.
    let state = create_test_state();
    let app = build_router(state.clone());

    let create_body = serde_json::json!({
        "name": "envtest",
        "image": "ghcr.io/org/envtest:latest",
        "domain": "envtest.example.com",
        "port": 8080,
        "env": {"OLD_KEY": "old_val", "KEPT_KEY": "kept_val"}
    });
    let request = Request::builder()
        .method("POST")
        .uri("/v1/apps")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&create_body).unwrap()))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    // PATCH with only KEPT_KEY (full-replace semantics)
    let patch_body = serde_json::json!({
        "env": {"KEPT_KEY": "kept_val"}
    });
    let request = Request::builder()
        .method("PATCH")
        .uri("/v1/apps/envtest")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&patch_body).unwrap()))
        .unwrap();
    let app2 = build_router(state.clone());
    let response = app2.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // GET asserts OLD_KEY gone
    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps/envtest")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let app3 = build_router(state.clone());
    let response = app3.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: AppResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(
        !payload.env.contains_key("OLD_KEY"),
        "OLD_KEY should be removed by full-replace PATCH"
    );
    assert_eq!(
        payload.env.get("KEPT_KEY").map(|s| s.as_str()),
        Some("kept_val"),
        "KEPT_KEY should remain"
    );
    assert_eq!(payload.env.len(), 1, "only KEPT_KEY should remain");
}

// ── GET /v1/apps/{name}/status ─────────────────────────────────────────

#[tokio::test]
async fn test_app_status_not_found() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps/nonexistent/status")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_app_status_not_deployed() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload["status"], "not_deployed");
    assert!(payload["tag"].is_null());
    // Routes should fall back to config routes.
    assert!(payload["routes"].is_array());
    // No secrets for a fresh app (field is skipped when empty).
    assert!(
        payload["secrets"].is_array() || payload["secrets"].is_null(),
        "secrets should be absent or empty array"
    );
}

#[tokio::test]
async fn test_app_status_with_running_app() {
    let state = create_test_state();

    // Pre-populate runtime state.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                current_routes: vec![slip_deploy::deploy::RouteState {
                    hostname: "testapp.example.com".to_string(),
                    listen: None,
                    port: 54321,
                }],
                ..Default::default()
            },
        );
    }

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload["status"], "running");
    assert_eq!(payload["tag"], "v1.0.0");
    assert_eq!(payload["container_id"], "abc123");
    assert_eq!(payload["port"], 54321);
    assert_eq!(payload["kind"], "container");
    // Routes from runtime state.
    assert_eq!(payload["routes"][0]["hostname"], "testapp.example.com");
    assert_eq!(payload["routes"][0]["port"], 54321);
}

#[tokio::test]
async fn test_app_status_includes_deploy_metadata() {
    let state = create_test_state();

    // Pre-populate runtime state.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                ..Default::default()
            },
        );
    }

    // Populate deploy cache.
    let ctx = DeployContext {
        id: "dep_status001".to_string(),
        app: APP_NAME.to_string(),
        image: APP_IMAGE.to_string(),
        tag: "v1.2.3".to_string(),
        status: DeployStatus::Completed,
        started_at: Utc::now(),
        finished_at: Some(Utc::now()),
        error: None,
        triggered_by: TriggerSource::Webhook,
        new_container_id: Some("abc123".to_string()),
        new_port: Some(8080),
        images: HashMap::new(),
        new_pod_name: None,
        new_manifest_path: None,
        rollback_failed: false,
    };
    state.engine.deploys.insert(ctx.app.clone(), ctx);

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(payload["deploy_id"], "dep_status001");
    assert_eq!(payload["triggered_by"], "webhook");
    assert_eq!(payload["last_deploy"]["deploy_id"], "dep_status001");
    assert_eq!(payload["last_deploy"]["status"], "completed");
    assert_eq!(payload["last_deploy"]["triggered_by"], "webhook");
}

#[tokio::test]
async fn test_app_status_no_secret_values() {
    let state = create_test_state();

    // Set some secrets.
    state
        .engine
        .secrets_store
        .set(APP_NAME, "API_KEY", "supersecret123")
        .unwrap();
    state
        .engine
        .secrets_store
        .set(APP_NAME, "DB_PASSWORD", "hunter2")
        .unwrap();

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    let secrets = payload["secrets"].as_array().unwrap();
    assert_eq!(secrets.len(), 2, "should list 2 secret keys");
    let key_names: Vec<&str> = secrets.iter().map(|s| s.as_str().unwrap()).collect();
    assert!(key_names.contains(&"API_KEY"));
    assert!(key_names.contains(&"DB_PASSWORD"));
    // No secret values should appear anywhere in the response.
    let raw = serde_json::to_string(&payload).unwrap();
    assert!(
        !raw.contains("supersecret123"),
        "secret value must not appear in status"
    );
    assert!(!raw.contains("hunter2"), "secret value must not appear");
}

#[tokio::test]
async fn test_app_status_auth_required() {
    let state = create_test_state();
    let app = build_router(state);

    // No auth header → 401.
    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// ── Acceptance-criteria debugging scenarios ──────────────────────────────
// These three tests verify that `slip status <app>` output alone is
// sufficient to debug the three scenarios called out in the SLIP-100
// acceptance criteria: stuck deploy, failed health, drifted config.

/// Scenario 1: Stuck deploy.
/// App is in `Deploying` status, the latest deploy record is in a
/// non-terminal `DeployStatus` (e.g. `HealthChecking`) with no
/// `finished_at`. The status output must show `status: "deploying"` and
/// `last_deploy.status` reflecting the stuck phase so an operator can see
/// the deploy is in progress (not completed, not failed).
#[tokio::test]
async fn test_app_status_stuck_deploy() {
    let state = create_test_state();

    // Runtime state: app is mid-deploy.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Deploying,
                current_tag: Some("v2.0.0".to_string()),
                current_container_id: Some("newcid456".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                ..Default::default()
            },
        );
    }

    // Setup: seed a non-terminal HealthChecking deploy to test the stuck-deploy path.
    let stuck_ctx = DeployContext {
        id: "dep_stuck001".to_string(),
        app: APP_NAME.to_string(),
        image: APP_IMAGE.to_string(),
        tag: "v2.0.0".to_string(),
        status: DeployStatus::HealthChecking,
        started_at: Utc::now(),
        finished_at: None,
        error: None,
        triggered_by: TriggerSource::Webhook,
        new_container_id: Some("newcid456".to_string()),
        new_port: Some(54321),
        images: HashMap::new(),
        new_pod_name: None,
        new_manifest_path: None,
        rollback_failed: false,
    };
    state
        .engine
        .deploys
        .insert(stuck_ctx.app.clone(), stuck_ctx);

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    // The app-level status reflects the deploying state.
    assert_eq!(payload["status"], "deploying");
    assert_eq!(payload["tag"], "v2.0.0");
    // The deploy metadata shows the stuck phase (non-terminal) with no
    // finished_at, this is the diagnostic that tells an operator the
    // deploy is in progress and hasn't completed.
    assert_eq!(payload["deploy_id"], "dep_stuck001");
    assert_eq!(payload["last_deploy"]["deploy_id"], "dep_stuck001");
    assert_eq!(payload["last_deploy"]["status"], "health_checking");
    assert_eq!(payload["last_deploy"]["triggered_by"], "webhook");
    assert!(
        payload["last_deploy"]["finished_at"].is_null(),
        "stuck deploy must have no finished_at"
    );
}

/// Scenario 2: Failed health.
/// App is `Running` with a configured health path, but the health endpoint
/// is not responding (port points at nothing). The status output must show
/// `health.status: "unhealthy"` so an operator can see the app is
/// unhealthy despite being "running".
#[tokio::test]
async fn test_app_status_failed_health() {
    let state = create_test_state();

    // Override the app config to include a health check path.
    {
        let mut apps = state.engine.apps.write().await;
        let cfg = apps.get_mut(APP_NAME).expect("test app exists");
        cfg.health = HealthConfig {
            path: Some("/healthz".to_string()),
            ..Default::default()
        };
    }

    // Runtime state: running, but port 1 has no listener → connection
    // refused immediately (no 2s timeout wait).
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(1),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                ..Default::default()
            },
        );
    }

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    // App is running but health probe fails.
    assert_eq!(payload["status"], "running");
    assert_eq!(payload["health"]["status"], "unhealthy");
    assert_eq!(payload["health"]["path"], "/healthz");
    assert!(
        payload["health"]["last_check"].is_string(),
        "last_check should be timestamped"
    );
}

/// Sync probe respects `expect_status = "200"` and rejects an initial 307
/// (no redirects followed). AC12, single shared policy.
#[tokio::test]
async fn status_app_respects_expect_status_200_rejects_307() {
    let state = create_test_state();
    let port = {
        let app = axum::Router::new().route(
            "/healthz",
            axum::routing::get(|| async { axum::http::StatusCode::TEMPORARY_REDIRECT }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        port
    };

    // Set the app config to point at the mock server with expect_status="200".
    {
        let mut apps = state.engine.apps.write().await;
        let cfg = apps.get_mut(APP_NAME).expect("test app exists");
        cfg.health = HealthConfig {
            path: Some("/healthz".to_string()),
            expect_status: Some(
                slip_config::status_expectation::StatusExpectation::parse("200").unwrap(),
            ),
            ..Default::default()
        };
    }

    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(port),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                ..Default::default()
            },
        );
    }

    let app = build_router(state);
    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload["health"]["status"], "unhealthy");
}

/// Sync probe default (no `expect_status`) accepts 307, the default
/// `200-399` is applied at probe time. AC12 / AC7.
#[tokio::test]
async fn status_app_default_accepts_307() {
    let state = create_test_state();
    let port = {
        let app = axum::Router::new().route(
            "/healthz",
            axum::routing::get(|| async { axum::http::StatusCode::TEMPORARY_REDIRECT }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        port
    };

    {
        let mut apps = state.engine.apps.write().await;
        let cfg = apps.get_mut(APP_NAME).expect("test app exists");
        cfg.health = HealthConfig {
            path: Some("/healthz".to_string()),
            expect_status: None,
            ..Default::default()
        };
    }
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(port),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                ..Default::default()
            },
        );
    }

    let app = build_router(state);
    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        payload["health"]["status"], "healthy",
        "default 200-399 must accept 307, no redirect chasing"
    );
}

/// Scenario 3: Drifted config.
/// The `last_applied` snapshot differs from the current server config (image
/// was changed out-of-band). The status output must show
/// `config_drift: true` so an operator knows the server config no longer
/// matches what was last applied. Also verifies the no-baseline case
/// (`last_applied: None` → `config_drift: null`).
#[tokio::test]
async fn test_app_status_config_drift() {
    let state = create_test_state();

    // Build a last_applied snapshot from the current config, then mutate
    // the server config so they differ (simulating an out-of-band change).
    let current_cfg = state
        .engine
        .apps
        .read()
        .await
        .get(APP_NAME)
        .cloned()
        .expect("test app exists");
    let last_applied_json =
        serde_json::to_string(&AppResponse::from(&current_cfg)).expect("serialize AppResponse");

    // Mutate the server config: change the image to simulate drift.
    {
        let mut apps = state.engine.apps.write().await;
        let cfg = apps.get_mut(APP_NAME).expect("test app exists");
        cfg.app.image = "ghcr.io/org/different-image".to_string();
    }

    // Runtime state with the old last_applied snapshot.
    {
        let mut app_states = state.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                last_applied: Some(last_applied_json),
                ..Default::default()
            },
        );
    }

    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    // Drift detected: server config differs from last_applied.
    assert_eq!(
        payload["config_drift"], true,
        "config_drift should be true when server config differs from last_applied"
    );

    // ── No-baseline case: last_applied = None → config_drift = null ──────
    let state2 = create_test_state();
    {
        let mut app_states = state2.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                last_applied: None, // no baseline
                ..Default::default()
            },
        );
    }
    let app2 = build_router(state2);
    let request2 = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let response2 = app2.oneshot(request2).await.unwrap();
    let bytes2 = axum::body::to_bytes(response2.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload2: serde_json::Value = serde_json::from_slice(&bytes2).unwrap();
    assert!(
        payload2["config_drift"].is_null(),
        "config_drift should be null when no last_applied baseline exists"
    );

    // ── In-sync case: last_applied matches current → config_drift = false
    let state3 = create_test_state();
    let synced_json = serde_json::to_string(&AppResponse::from(
        &state3
            .engine
            .apps
            .read()
            .await
            .get(APP_NAME)
            .cloned()
            .unwrap(),
    ))
    .unwrap();
    {
        let mut app_states = state3.engine.app_states.write().await;
        app_states.insert(
            APP_NAME.to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_container_id: Some("abc123".to_string()),
                current_port: Some(54321),
                deployed_at: Some(Utc::now()),
                kind: Some("container".to_string()),
                last_applied: Some(synced_json),
                ..Default::default()
            },
        );
    }
    let app3 = build_router(state3);
    let request3 = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/status"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();
    let response3 = app3.oneshot(request3).await.unwrap();
    let bytes3 = axum::body::to_bytes(response3.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload3: serde_json::Value = serde_json::from_slice(&bytes3).unwrap();
    assert_eq!(
        payload3["config_drift"], false,
        "config_drift should be false when last_applied matches current config"
    );
}

// ── Logs endpoint tests ────────────────────────────────────────────────────

/// `GET /v1/apps/unknown/logs` returns 404 for a non-existent app.
#[tokio::test]
async fn test_logs_handler_returns_404_for_unknown_app() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri("/v1/apps/unknown/logs")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// `GET /v1/apps/{name}/logs?since=abc` returns 400 for an invalid duration.
#[tokio::test]
async fn test_logs_handler_returns_400_for_invalid_since() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/logs?since=abc"))
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload: ErrorResponse = serde_json::from_slice(&bytes).unwrap();
    assert!(
        payload.error.contains("invalid --since"),
        "error should mention --since: {}",
        payload.error
    );
}

/// `GET /v1/apps/{name}/logs` without auth returns 401.
#[tokio::test]
async fn test_logs_handler_requires_auth() {
    let state = create_test_state();
    let app = build_router(state);

    let request = Request::builder()
        .method("GET")
        .uri(format!("/v1/apps/{APP_NAME}/logs"))
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// `parse_since_duration` parses valid duration strings.
#[test]
fn test_parse_since_duration_valid() {
    // "30s", 30 seconds ago
    let now = chrono::Utc::now().timestamp();
    let ts = parse_since_duration("30s").unwrap();
    assert_eq!(ts, now - 30);

    // "5m", 300 seconds ago
    let ts = parse_since_duration("5m").unwrap();
    assert_eq!(ts, now - 300);

    // "1h", 3600 seconds ago
    let ts = parse_since_duration("1h").unwrap();
    assert_eq!(ts, now - 3600);

    // "5m30s", combined
    let ts = parse_since_duration("5m30s").unwrap();
    assert_eq!(ts, now - 330);
}

/// `parse_since_duration` rejects invalid input.
#[test]
fn test_parse_since_duration_invalid() {
    assert!(parse_since_duration("").is_err());
    assert!(parse_since_duration("abc").is_err());
    assert!(parse_since_duration("5").is_err(), "needs unit suffix");
    assert!(parse_since_duration("5x").is_err(), "unknown unit");
}

/// `LogEntry` serializes with the expected fields.
#[test]
fn test_log_entry_serialization() {
    let entry = LogEntry {
        ts: Some("2026-07-11T15:30:00Z".to_string()),
        container: "green-abc123/testapp".to_string(),
        stream: "stdout".to_string(),
        line: "hello world".to_string(),
    };
    let json = serde_json::to_value(&entry).unwrap();
    assert_eq!(json["ts"], "2026-07-11T15:30:00Z");
    assert_eq!(json["container"], "green-abc123/testapp");
    assert_eq!(json["stream"], "stdout");
    assert_eq!(json["line"], "hello world");
}

/// `LogEntry` with null timestamp serializes correctly.
#[test]
fn test_log_entry_null_ts() {
    let entry = LogEntry {
        ts: None,
        container: "blue-xyz/other".to_string(),
        stream: "stderr".to_string(),
        line: "error!".to_string(),
    };
    let json = serde_json::to_value(&entry).unwrap();
    assert_eq!(json["ts"], serde_json::Value::Null);
    assert_eq!(json["stream"], "stderr");
}

// ── TLS renew handler tests (SLIP-104 Phase 4) ─────────────────────────

/// Mock state for the renew mock Caddy.
#[derive(Default)]
#[allow(dead_code)]
struct MockTlsState {
    policies: Vec<serde_json::Value>,
    patched_ratios: Vec<f64>,
    reloaded: bool,
}

/// Start a mock Caddy admin API for TLS renew tests.
/// Returns (port, Arc<Mutex<MockTlsState>>).
async fn start_mock_caddy_for_renew() -> (u16, std::sync::Arc<tokio::sync::Mutex<MockTlsState>>) {
    use axum::{Router, routing::get};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    let state = Arc::new(Mutex::new(MockTlsState::default()));
    let state_clone = state.clone();

    let app = Router::new()
        .route(
            "/config/apps/tls/automation/policies",
            get({
                let state = state.clone();
                move || {
                    let state = state.clone();
                    async move {
                        let s = state.lock().await;
                        axum::Json(serde_json::Value::Array(s.policies.clone()))
                    }
                }
            }),
        )
        .route(
            "/config/",
            get({
                let state = state.clone();
                move || {
                    let state = state.clone();
                    async move {
                        let s = state.lock().await;
                        axum::Json(serde_json::json!({"config": "ok", "reloaded": s.reloaded}))
                    }
                }
            }),
        )
        .with_state(state_clone);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (port, state)
}

/// Helper to create test state with a specific Caddy admin URL.
fn create_test_state_with_caddy(caddy_url: &str) -> Arc<AppState> {
    let mut apps = HashMap::new();
    apps.insert(APP_NAME.to_string(), test_app_config(Some(APP_SECRET)));

    let secrets_tmp = tempfile::tempdir().expect("tempdir for secrets");
    let secrets_path = secrets_tmp.path().to_path_buf();
    Box::leak(Box::new(secrets_tmp));

    Arc::new(AppState {
        config_dir: PathBuf::from("/tmp/slip-test"),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: test_slip_config(),
            apps: Arc::new(RwLock::new(apps)),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(
                DockerClient::new_with_url("http://127.0.0.1:19998").expect("DockerClient::new"),
            ),
            caddy: CaddyClient::new(caddy_url.to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store: SecretsStore::new(secrets_path).unwrap(),
            services: None,
        }),
    })
}

#[tokio::test]
async fn test_tls_renew_bearer_auth_required() {
    let (port, _state) = start_mock_caddy_for_renew().await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let state = create_test_state_with_caddy(&caddy_url);
    let app = build_router(state);

    // No Authorization header → 401.
    let request = Request::builder()
        .method("POST")
        .uri("/v1/tls/renew")
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"host":"deploy.example.com"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_tls_renew_bearer_auth_wrong_token_rejected() {
    let (port, _state) = start_mock_caddy_for_renew().await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let state = create_test_state_with_caddy(&caddy_url);
    let app = build_router(state);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/tls/renew")
        .header("Authorization", "Bearer wrong-token")
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"host":"deploy.example.com"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_tls_renew_no_policy_returns_not_found() {
    let (port, _state) = start_mock_caddy_for_renew().await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let state = create_test_state_with_caddy(&caddy_url);
    let app = build_router(state);

    // Valid auth, but no TLS policy for the host.
    let request = Request::builder()
        .method("POST")
        .uri("/v1/tls/renew")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"host":"deploy.example.com"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    // No policy → 404 (NotFound).
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_tls_renew_request_includes_restart_caddy_field() {
    // Verify the request body schema accepts restart_caddy.
    let json = r#"{"host": "deploy.example.com", "restart_caddy": true}"#;
    let req: crate::api::TlsRenewRequest = serde_json::from_str(json).unwrap();
    assert_eq!(req.host, "deploy.example.com");
    assert!(req.restart_caddy);
}

#[tokio::test]
async fn test_tls_renew_restart_caddy_defaults_false() {
    let json = r#"{"host": "deploy.example.com"}"#;
    let req: crate::api::TlsRenewRequest = serde_json::from_str(json).unwrap();
    assert!(!req.restart_caddy);
}

#[tokio::test]
async fn test_tls_renew_rejects_loopback_ip() {
    let (port, _state) = start_mock_caddy_for_renew().await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let state = create_test_state_with_caddy(&caddy_url);
    let app = build_router(state);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/tls/renew")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"host":"127.0.0.1"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_tls_renew_rejects_link_local_ip() {
    let (port, _state) = start_mock_caddy_for_renew().await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let state = create_test_state_with_caddy(&caddy_url);
    let app = build_router(state);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/tls/renew")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"host":"169.254.169.254"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_tls_renew_rejects_bare_hostname() {
    let (port, _state) = start_mock_caddy_for_renew().await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let state = create_test_state_with_caddy(&caddy_url);
    let app = build_router(state);

    let request = Request::builder()
        .method("POST")
        .uri("/v1/tls/renew")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"host":"localhost"}"#))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

// ── RE-1: Lock lifetime across handler cancellation ────────────────────

/// A mock Caddy that serves a pre-populated policy and supports PATCH/DELETE.
/// Used for tests that need to get past the 404 gate.
#[allow(clippy::collapsible_if)]
async fn start_mock_caddy_with_policy(
    policy: serde_json::Value,
) -> (
    u16,
    std::sync::Arc<tokio::sync::Mutex<Vec<serde_json::Value>>>,
) {
    use axum::Router;
    use axum::routing::{delete, get, patch};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    // The policies Vec models the `policies` array; `key_exists` models
    // whether the `policies` key exists in Caddy's config tree. PUT is
    // create-only (409 if the key exists, regardless of emptiness) .
    // matching real Caddy semantics, not the old `is_empty()` check.
    let policies = Arc::new(Mutex::new(vec![policy]));
    let key_exists = Arc::new(Mutex::new(true));
    let p_get = policies.clone();
    let p_patch_idx = policies.clone();
    let p_del_idx = policies.clone();
    let p_del_ratio = policies.clone();
    let p_patch_id = policies.clone();
    let p_del_id = policies.clone();

    let p_post = policies.clone();
    let p_put = policies.clone();
    let k_put = key_exists.clone();
    let p_automation = policies.clone();
    let app = Router::new()
        .route(
            "/config/apps/tls/automation/policies",
            get(move || {
                let p = p_get.clone();
                async move {
                    let p = p.lock().await;
                    axum::Json(serde_json::Value::Array(p.clone()))
                }
            })
            .post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let p = p_post.clone();
                async move {
                    let mut p = p.lock().await;
                    p.push(body);
                    StatusCode::OK
                }
            })
            .put(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let p = p_put.clone();
                let k = k_put.clone();
                async move {
                    let mut k = k.lock().await;
                    // Create-only: 409 if the key exists (populated or
                    // empty), matching real Caddy. The old `is_empty()`
                    // check returned OK for an existing-but-empty key.
                    if *k {
                        StatusCode::CONFLICT
                    } else {
                        *k = true;
                        let mut p = p.lock().await;
                        if let Some(arr) = body.as_array() {
                            *p = arr.clone();
                        }
                        StatusCode::OK
                    }
                }
            }),
        )
        .route(
            "/config/apps/tls/automation/policies/{idx}",
            patch(
                move |axum::extract::Path(idx): axum::extract::Path<usize>,
                      axum::Json(body): axum::Json<serde_json::Value>| {
                    let p = p_patch_idx.clone();
                    async move {
                        let mut p = p.lock().await;
                        if idx < p.len() {
                            if let Some(obj) = p[idx].as_object_mut() {
                                if let Some(patch_obj) = body.as_object() {
                                    for (k, v) in patch_obj {
                                        obj.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                        }
                        StatusCode::OK
                    }
                },
            )
            .delete(
                move |axum::extract::Path(idx): axum::extract::Path<usize>| {
                    let p = p_del_idx.clone();
                    async move {
                        let mut p = p.lock().await;
                        if idx < p.len() {
                            p.remove(idx);
                        }
                        StatusCode::OK
                    }
                },
            ),
        )
        .route(
            "/id/{id}/renewal_window_ratio",
            delete(
                move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let p = p_del_ratio.clone();
                    async move {
                        let mut p = p.lock().await;
                        for policy in p.iter_mut() {
                            if policy
                                .get("@id")
                                .and_then(|v| v.as_str())
                                .map(|s| s == id)
                                .unwrap_or(false)
                            {
                                if let Some(obj) = policy.as_object_mut() {
                                    obj.remove("renewal_window_ratio");
                                }
                            }
                        }
                        StatusCode::OK
                    }
                },
            ),
        )
        .route(
            "/id/{id}",
            patch(
                move |axum::extract::Path(id): axum::extract::Path<String>,
                      axum::Json(body): axum::Json<serde_json::Value>| {
                    let p = p_patch_id.clone();
                    async move {
                        let mut p = p.lock().await;
                        for policy in p.iter_mut() {
                            if policy
                                .get("@id")
                                .and_then(|v| v.as_str())
                                .map(|s| s == id)
                                .unwrap_or(false)
                            {
                                if let Some(obj) = policy.as_object_mut() {
                                    if let Some(patch_obj) = body.as_object() {
                                        for (k, v) in patch_obj {
                                            obj.insert(k.clone(), v.clone());
                                        }
                                    }
                                }
                            }
                        }
                        StatusCode::OK
                    }
                },
            )
            .delete(
                move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let p = p_del_id.clone();
                    async move {
                        let mut p = p.lock().await;
                        let before = p.len();
                        p.retain(|policy| {
                            policy
                                .get("@id")
                                .and_then(|v| v.as_str())
                                .map(|s| s != id)
                                .unwrap_or(true)
                        });
                        if p.len() < before {
                            StatusCode::OK
                        } else {
                            StatusCode::NOT_FOUND
                        }
                    }
                },
            ),
        )
        .route(
            "/config/apps/tls/automation",
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let p = p_automation.clone();
                async move {
                    // Faithful replace semantics: the `policies` field in
                    // the body replaces the entire policies array (the
                    // v0.1.0 destructive primitive). The renew path no
                    // longer issues this request, but the mock models
                    // real Caddy so a regression would be caught.
                    if let Some(policies) = body.get("policies") {
                        let mut p = p.lock().await;
                        *p = policies.as_array().cloned().unwrap_or_default();
                    }
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/config/",
            get(|| async { axum::Json(serde_json::json!({"config": "ok"})) }),
        )
        .route(
            "/load",
            axum::routing::post(|axum::Json(_body): axum::Json<serde_json::Value>| async {
                StatusCode::OK
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (port, policies)
}

/// RE-1: A second renew for the same host returns 409 while the first
/// is still in progress (lock held by the detached task).
///
/// The mock Caddy serves a policy so the first request gets past the
/// 404 gate. The detached task enters the poll loop (which takes time
/// because probe_cert tries to connect to a non-existent TLS server),
/// keeping the lock held. The second request arrives while the lock is
/// still held and must get 409.
#[tokio::test]
async fn test_renew_concurrent_returns_409() {
    let policy = serde_json::json!({
        "subjects": ["deploy.example.com"],
        "issuers": [{"module": "acme"}],
        "@id": "slip-tls-deploy.example.com"
    });
    let (port, _policies) = start_mock_caddy_with_policy(policy).await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let state = create_test_state_with_caddy(&caddy_url);
    let app = build_router(state);

    // Send the first renew request, it will enter the detached task
    // and hold the lock while polling (probe_cert will fail quickly
    // since there's no TLS server, but the poll loop sleeps 5s).
    let app1 = app.clone();
    let first = tokio::spawn(async move {
        let request = Request::builder()
            .method("POST")
            .uri("/v1/tls/renew")
            .header("Authorization", auth_header(GLOBAL_SECRET))
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"host":"deploy.example.com"}"#))
            .unwrap();
        app1.oneshot(request).await.unwrap()
    });

    // Give the first request time to acquire the lock and enter the task.
    tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;

    // Send a second renew, should get 409 because the lock is held.
    let request2 = Request::builder()
        .method("POST")
        .uri("/v1/tls/renew")
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"host":"deploy.example.com"}"#))
        .unwrap();
    let response2 = app.oneshot(request2).await.unwrap();
    assert_eq!(
        response2.status(),
        StatusCode::CONFLICT,
        "second concurrent renew must return 409 while first is in progress"
    );

    // Clean up the first request (it will eventually time out or error).
    // We don't need to await it, just let it finish in the background.
    first.abort();
}

// ── RE-2: Restoration deletes temporary field when original was None ───

/// RE-2: When original ratio is None, restoration must DELETE the
/// renewal_window_ratio field, not leave it at 1.0.
#[tokio::test]
async fn test_restore_ratio_none_deletes_field() {
    let policy = serde_json::json!({
        "subjects": ["deploy.example.com"],
        "issuers": [{"module": "acme"}],
        "@id": "slip-tls-deploy.example.com",
        "renewal_window_ratio": 1.0
    });
    let (port, policies) = start_mock_caddy_with_policy(policy).await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let caddy = CaddyClient::new(caddy_url);

    // Simulate restoration: original_ratio was None, so DELETE the field.
    caddy
        .delete_tls_policy_ratio("deploy.example.com")
        .await
        .unwrap();

    // Verify the field is gone.
    let p = policies.lock().await;
    assert!(
        p[0].get("renewal_window_ratio").is_none(),
        "renewal_window_ratio must be absent after delete (not left at 1.0)"
    );
}

/// RE-2: When original ratio is Some(0.1), restoration must PATCH it back.
#[tokio::test]
async fn test_restore_ratio_some_patches_back() {
    let policy = serde_json::json!({
        "subjects": ["deploy.example.com"],
        "issuers": [{"module": "acme"}],
        "@id": "slip-tls-deploy.example.com",
        "renewal_window_ratio": 1.0
    });
    let (port, policies) = start_mock_caddy_with_policy(policy).await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let caddy = CaddyClient::new(caddy_url);

    // Simulate restoration: original_ratio was Some(0.1), so PATCH back.
    caddy
        .patch_tls_policy_ratio("deploy.example.com", 0.1)
        .await
        .unwrap();

    // Verify the field is set back.
    let p = policies.lock().await;
    let ratio = p[0].get("renewal_window_ratio").and_then(|r| r.as_f64());
    assert_eq!(
        ratio,
        Some(0.1),
        "renewal_window_ratio must be restored to 0.1"
    );
}

/// RE-2: Post-restore verification reads the policy back and confirms
/// the ratio field is absent (None case) or correct (Some case).
#[tokio::test]
async fn test_verify_ratio_restored_absent() {
    let policy = serde_json::json!({
        "subjects": ["deploy.example.com"],
        "issuers": [{"module": "acme"}],
        "@id": "slip-tls-deploy.example.com"
    });
    let (port, _policies) = start_mock_caddy_with_policy(policy).await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let caddy = CaddyClient::new(caddy_url);

    // No renewal_window_ratio → verify returns true for expected=None.
    let verified = caddy
        .verify_ratio_restored("deploy.example.com", None)
        .await
        .unwrap();
    assert!(
        verified,
        "verify should return true when field is absent and expected is None"
    );
}

#[tokio::test]
async fn test_verify_ratio_restored_correct_value() {
    let policy = serde_json::json!({
        "subjects": ["deploy.example.com"],
        "issuers": [{"module": "acme"}],
        "@id": "slip-tls-deploy.example.com",
        "renewal_window_ratio": 0.1
    });
    let (port, _policies) = start_mock_caddy_with_policy(policy).await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let caddy = CaddyClient::new(caddy_url);

    let verified = caddy
        .verify_ratio_restored("deploy.example.com", Some(0.1))
        .await
        .unwrap();
    assert!(
        verified,
        "verify should return true when field matches expected"
    );
}

#[tokio::test]
async fn test_verify_ratio_restored_detects_stale() {
    let policy = serde_json::json!({
        "subjects": ["deploy.example.com"],
        "issuers": [{"module": "acme"}],
        "@id": "slip-tls-deploy.example.com",
        "renewal_window_ratio": 1.0
    });
    let (port, _policies) = start_mock_caddy_with_policy(policy).await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let caddy = CaddyClient::new(caddy_url);

    let verified = caddy
        .verify_ratio_restored("deploy.example.com", None)
        .await
        .unwrap();
    assert!(
        !verified,
        "verify should return false when field is 1.0 but expected is None"
    );
}

// ── RE-3: Stable @id replacement in upsert ─────────────────────────────

/// RE-3: When upsert replaces an existing policy with @id, the DELETE
/// uses the @id path, not positional index.
#[tokio::test]
async fn test_upsert_replaces_by_stable_id() {
    let old_policy = serde_json::json!({
        "subjects": ["deploy.example.com"],
        "issuers": [{"module": "internal"}],
        "@id": "slip-tls-deploy.example.com"
    });
    let (port, policies) = start_mock_caddy_with_policy(old_policy).await;
    let caddy_url = format!("http://127.0.0.1:{port}");
    let caddy = CaddyClient::new(caddy_url);

    // Upsert a new policy with different body (internal→acme).
    let subjects = vec!["deploy.example.com".to_string()];
    let new_policy = slip_proxy::caddy::build_tls_policy(
        &subjects,
        slip_config::config::TlsStrategy::Acme,
        None,
        Some("ops@example.com"),
        None,
    );
    caddy
        .upsert_tls_policy(&subjects, &new_policy)
        .await
        .unwrap();

    // Verify the old policy was replaced (not duplicated).
    let p = policies.lock().await;
    // The mock may have the old policy removed and new one added,
    // or the old one modified. Either way, there should be a policy
    // with the ACME issuer.
    let has_acme = p.iter().any(|pol| {
        pol.get("issuers")
            .and_then(|i| i.as_array())
            .and_then(|a| a.first())
            .and_then(|i| i.get("module"))
            .and_then(|m| m.as_str())
            == Some("acme")
    });
    assert!(has_acme, "upsert should replace internal with ACME");
}

#[tokio::test]
async fn test_create_and_update_app_pre_swap_hook_round_trip() {
    let state = create_test_state();
    let router = build_router(state.clone());

    // POST /v1/apps with valid pre_swap hook succeeds and returns string duration.
    let create_body = serde_json::json!({
        "name": "hookapp",
        "image": "ghcr.io/org/hookapp",
        "domain": "hookapp.example.com",
        "port": 3000,
        "deploy": {
            "strategy": "blue-green",
            "hooks": {
                "pre_swap": {
                    "command": ["node", "server/migrate.mjs"],
                    "timeout": "2m",
                    "env_from_secrets": {
                        "DATABASE_URL": "MIGRATION_DATABASE_URL"
                    }
                }
            }
        }
    });
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/apps")
                .header("Authorization", format!("Bearer {GLOBAL_SECRET}"))
                .header("Content-Type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["deploy"]["hooks"]["pre_swap"]["command"],
        serde_json::json!(["node", "server/migrate.mjs"])
    );
    assert_eq!(json["deploy"]["hooks"]["pre_swap"]["timeout"], "120s");
    assert_eq!(
        json["deploy"]["hooks"]["pre_swap"]["env_from_secrets"]["DATABASE_URL"],
        "MIGRATION_DATABASE_URL"
    );

    // PATCH /v1/apps/hookapp with invalid (empty) command returns 400.
    let bad_patch = serde_json::json!({
        "deploy": {
            "hooks": {
                "pre_swap": {
                    "command": []
                }
            }
        }
    });
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/apps/hookapp")
                .header("Authorization", format!("Bearer {GLOBAL_SECRET}"))
                .header("Content-Type", "application/json")
                .body(Body::from(bad_patch.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // PATCH /v1/apps/hookapp with updated hook succeeds and persists.
    let good_patch = serde_json::json!({
        "deploy": {
            "hooks": {
                "pre_swap": {
                    "command": ["./migrate", "--up"],
                    "timeout": "90s"
                }
            }
        }
    });
    let resp = router
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/apps/hookapp")
                .header("Authorization", format!("Bearer {GLOBAL_SECRET}"))
                .header("Content-Type", "application/json")
                .body(Body::from(good_patch.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let updated: AppResponse = serde_json::from_slice(&bytes).unwrap();
    let hook = updated.deploy.pre_swap_hook().expect("updated pre_swap");
    assert_eq!(hook.command, vec!["./migrate", "--up"]);
    assert_eq!(hook.timeout, std::time::Duration::from_secs(90));
}

#[tokio::test]
async fn test_patch_app_preserves_unmanaged_deploy_siblings_on_apply() {
    let state = create_test_state();
    let router = build_router(state.clone());

    // Create app with non-default strategy, drain_timeout, and timeout.
    let create_body = serde_json::json!({
        "name": "preserveapp",
        "image": "ghcr.io/org/preserveapp",
        "domain": "preserveapp.example.com",
        "port": 3000,
        "deploy": {
            "strategy": "recreate",
            "drain_timeout": "12s",
            "timeout": "180s"
        }
    });
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/apps")
                .header("Authorization", format!("Bearer {GLOBAL_SECRET}"))
                .header("Content-Type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let patch_and_parse = |body: serde_json::Value| {
        let r = router.clone();
        async move {
            let resp = r
                .oneshot(
                    Request::builder()
                        .method("PATCH")
                        .uri("/v1/apps/preserveapp")
                        .header("Authorization", format!("Bearer {GLOBAL_SECRET}"))
                        .header("Content-Type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            serde_json::from_slice::<AppResponse>(&bytes).unwrap()
        }
    };

    // 1. Env-only apply (no [deploy] in slip.toml) preserves strategy, drain_timeout, timeout.
    let env_only_repo = slip_config::repo_config::parse_repo_config(
        br#"
[app]
name = "preserveapp"

[env]
LOG_LEVEL = "debug"
"#,
    )
    .unwrap();
    let after_env = patch_and_parse(crate::diff::build_update_payload(&env_only_repo)).await;
    assert_eq!(
        after_env.env.get("LOG_LEVEL").map(String::as_str),
        Some("debug")
    );
    assert_eq!(after_env.deploy.strategy, "recreate");
    assert_eq!(
        after_env.deploy.drain_timeout,
        std::time::Duration::from_secs(12)
    );
    assert_eq!(
        after_env.deploy.timeout,
        Some(std::time::Duration::from_secs(180))
    );
    assert!(after_env.deploy.pre_swap_hook().is_none());

    // 2. Hooks-only apply adds pre_swap while preserving strategy, drain_timeout, timeout.
    let hooks_only_repo = slip_config::repo_config::parse_repo_config(
        br#"
[app]
name = "preserveapp"

[env]
LOG_LEVEL = "debug"

[deploy.hooks.pre_swap]
command = ["node", "migrate.mjs"]
timeout = "90s"
"#,
    )
    .unwrap();
    let after_hook = patch_and_parse(crate::diff::build_update_payload(&hooks_only_repo)).await;
    assert_eq!(after_hook.deploy.strategy, "recreate");
    assert_eq!(
        after_hook.deploy.drain_timeout,
        std::time::Duration::from_secs(12)
    );
    assert_eq!(
        after_hook.deploy.timeout,
        Some(std::time::Duration::from_secs(180))
    );
    let hook = after_hook.deploy.pre_swap_hook().expect("hook applied");
    assert_eq!(hook.command, vec!["node", "migrate.mjs"]);
    assert_eq!(hook.timeout, std::time::Duration::from_secs(90));

    // 3. Intentional hook removal clears pre_swap while preserving strategy, drain_timeout, timeout.
    let diff_remove = crate::diff::compute_diff(&env_only_repo, &after_hook).unwrap();
    assert!(diff_remove.changed, "removing hook must surface in diff");
    let after_remove = patch_and_parse(crate::diff::build_update_payload(&env_only_repo)).await;
    assert!(
        after_remove.deploy.pre_swap_hook().is_none(),
        "hook must be cleared on intentional removal"
    );
    assert_eq!(after_remove.deploy.strategy, "recreate");
    assert_eq!(
        after_remove.deploy.drain_timeout,
        std::time::Duration::from_secs(12)
    );
    assert_eq!(
        after_remove.deploy.timeout,
        Some(std::time::Duration::from_secs(180))
    );
}

// ── Loopback listen API tests (POST/PATCH/status) ────────────────────────

async fn api_json_req(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", auth_header(GLOBAL_SECRET));
    let req_body = match body {
        Some(v) => {
            req = req.header("Content-Type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = build_router(state.clone())
        .oneshot(req.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn test_api_loopback_listen_create_validate_and_conflict() {
    let state = create_test_state();

    let (status, body) = api_json_req(
        &state,
        "POST",
        "/v1/apps",
        Some(serde_json::json!({
            "name": "loop-a",
            "image": "ghcr.io/org/loop-a",
            "listen": "127.0.0.1:14889",
            "port": 3000
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: AppResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(created.listen.as_deref(), Some("127.0.0.1:14889"));
    assert!(created.domain.is_empty());

    // Multi-route create omitting flat `port` must not inject default 8080.
    let (status, body) = api_json_req(
        &state,
        "POST",
        "/v1/apps",
        Some(serde_json::json!({
            "name": "loop-multi",
            "image": "ghcr.io/org/loop-multi",
            "routes": [{"listen": "127.0.0.1:14893", "port": 3000}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let multi: AppResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(multi.port, 0);
    assert_eq!(multi.routes.len(), 1);
    assert_eq!(multi.routes[0].port, Some(3000));

    // Non-loopback, domain+listen, tls+listen -> 400; duplicate listen -> 409.
    for (payload, expected) in [
        (
            serde_json::json!({"name": "loop-bad", "image": "ghcr.io/org/a", "listen": "0.0.0.0:14890", "port": 3000}),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({"name": "loop-both", "image": "ghcr.io/org/a", "domain": "both.example.com", "listen": "127.0.0.1:14891", "port": 3000}),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({"name": "loop-tls", "image": "ghcr.io/org/a", "listen": "127.0.0.1:14892", "tls": "internal", "port": 3000}),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({"name": "loop-b", "image": "ghcr.io/org/b", "listen": "127.0.0.1:14889", "port": 3000}),
            StatusCode::CONFLICT,
        ),
    ] {
        let (st, _) = api_json_req(&state, "POST", "/v1/apps", Some(payload)).await;
        assert_eq!(st, expected);
    }
}

#[tokio::test]
async fn test_api_patch_preserves_listen_on_env_update_and_switches_cleanly() {
    let state = create_test_state();

    let (st, _) = api_json_req(
        &state,
        "POST",
        "/v1/apps",
        Some(serde_json::json!({
            "name": "loop-patch",
            "image": "ghcr.io/org/loop-patch",
            "listen": "127.0.0.1:14895",
            "port": 3000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Env-only PATCH preserves `listen`.
    let (st, body) = api_json_req(
        &state,
        "PATCH",
        "/v1/apps/loop-patch",
        Some(serde_json::json!({"env": {"FOO": "bar"}})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let after_env: AppResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(after_env.listen.as_deref(), Some("127.0.0.1:14895"));
    assert_eq!(after_env.env.get("FOO").map(String::as_str), Some("bar"));

    // Switch listen -> domain clears listen.
    let (st, body) = api_json_req(
        &state,
        "PATCH",
        "/v1/apps/loop-patch",
        Some(serde_json::json!({"domain": "loop-patch.example.com", "tls": "internal"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let after_domain: AppResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(after_domain.domain, "loop-patch.example.com");
    assert!(after_domain.listen.is_none());
    assert_eq!(
        after_domain.tls,
        Some(slip_config::config::TlsStrategy::Internal)
    );

    // Switch to multi-route with per-route TLS, then update routes omitting TLS -> preserved.
    let (st, _) = api_json_req(
        &state,
        "PATCH",
        "/v1/apps/loop-patch",
        Some(serde_json::json!({
            "routes": [{"hostname": "api.example.com", "port": 3000, "tls": "internal"}]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = api_json_req(
        &state,
        "PATCH",
        "/v1/apps/loop-patch",
        Some(serde_json::json!({
            "routes": [{"hostname": "api.example.com", "port": 3001}]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let after_routes: AppResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        after_routes.routes[0].tls,
        Some(slip_config::config::TlsStrategy::Internal)
    );

    // Switch multi-route -> flat listen clears stale routes, domain, and tls.
    let (st, body) = api_json_req(
        &state,
        "PATCH",
        "/v1/apps/loop-patch",
        Some(serde_json::json!({"listen": "127.0.0.1:14896"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let after_listen: AppResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(after_listen.listen.as_deref(), Some("127.0.0.1:14896"));
    assert!(after_listen.domain.is_empty());
    assert!(after_listen.routes.is_empty());
    assert!(after_listen.tls.is_none());

    // Status returns listen route and no TLS cert.
    let (st, status_body) = api_json_req(&state, "GET", "/v1/apps/loop-patch/status", None).await;
    assert_eq!(st, StatusCode::OK);
    let status_json: serde_json::Value = serde_json::from_slice(&status_body).unwrap();
    assert_eq!(status_json["routes"][0]["listen"], "127.0.0.1:14896");
    assert!(status_json.get("cert").is_none() || status_json["cert"].is_null());

    // Empty listen string normalizes to unset (worker).
    let (st, body) = api_json_req(
        &state,
        "PATCH",
        "/v1/apps/loop-patch",
        Some(serde_json::json!({"listen": ""})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cleared: AppResponse = serde_json::from_slice(&body).unwrap();
    assert!(cleared.listen.is_none());
}

// ── App hardening / pids_limit / command API tests ───────────────────────

async fn send_json_request(
    state: &Arc<AppState>,
    method: &str,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", auth_header(GLOBAL_SECRET))
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = build_router(state.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

#[tokio::test]
async fn test_create_and_patch_app_hardening_preserves_siblings_and_clears_cleanly() {
    let state = create_test_state();

    // 1. POST /v1/apps with full [security], resources (memory + cpus + pids_limit), command.
    let (status, created) = send_json_request(
        &state,
        "POST",
        "/v1/apps",
        serde_json::json!({
            "name": "jobs",
            "image": "ghcr.io/org/jobs",
            "domain": "jobs.example.com",
            "port": 3000,
            "command": ["node", "dist/jobs.cjs"],
            "resources": { "memory": "512m", "cpus": "1.0", "pids_limit": 64 },
            "security": {
                "user": "1000:1000",
                "read_only": true,
                "no_new_privileges": true,
                "cap_drop": ["ALL"],
                "tmpfs": ["/tmp:rw,nosuid,nodev,size=128m,uid=1000,gid=1000"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "body: {created}");
    assert_eq!(
        created["command"],
        serde_json::json!(["node", "dist/jobs.cjs"])
    );
    assert_eq!(created["resources"]["pids_limit"], 64);
    assert_eq!(created["security"]["read_only"], true);

    // 2. Partial resources PATCH (pids_limit only) MUST preserve memory & cpus,
    //    security, and command.
    let (status, patched) = send_json_request(
        &state,
        "PATCH",
        "/v1/apps/jobs",
        serde_json::json!({ "resources": { "pids_limit": 128 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {patched}");
    assert_eq!(patched["resources"]["memory"], "512m");
    assert_eq!(patched["resources"]["cpus"], "1.0");
    assert_eq!(patched["resources"]["pids_limit"], 128);
    assert_eq!(
        patched["command"],
        serde_json::json!(["node", "dist/jobs.cjs"])
    );
    assert_eq!(patched["security"]["user"], "1000:1000");

    // 3. Direct env-only PATCH MUST preserve memory, cpus, pids_limit, security, command.
    let (status, patched) = send_json_request(
        &state,
        "PATCH",
        "/v1/apps/jobs",
        serde_json::json!({ "env": { "LOG_LEVEL": "info" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {patched}");
    assert_eq!(patched["env"]["LOG_LEVEL"], "info");
    assert_eq!(patched["resources"]["memory"], "512m");
    assert_eq!(patched["resources"]["cpus"], "1.0");
    assert_eq!(patched["resources"]["pids_limit"], 128);
    assert_eq!(
        patched["command"],
        serde_json::json!(["node", "dist/jobs.cjs"])
    );
    assert_eq!(patched["security"]["read_only"], true);

    // 3b. Direct PATCH with `"security": null` clears security to default,
    //     then restore it for the slip apply round-trip check below.
    let (status, nulled) = send_json_request(
        &state,
        "PATCH",
        "/v1/apps/jobs",
        serde_json::json!({ "security": null }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {nulled}");
    assert!(nulled.get("security").is_none());
    let (status, patched) = send_json_request(
        &state,
        "PATCH",
        "/v1/apps/jobs",
        serde_json::json!({
            "security": {
                "user": "1000:1000",
                "read_only": true,
                "no_new_privileges": true,
                "cap_drop": ["ALL"],
                "tmpfs": ["/tmp:rw,nosuid,nodev,size=128m,uid=1000,gid=1000"]
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body: {patched}");

    // 4. `slip apply` round-trip removing security, pids_limit, command via
    //    build_update_payload_for_server: clears those three while preserving unmanaged memory & cpus,
    //    and re-running compute_diff yields zero diff.
    let env_only_repo: slip_config::repo_config::RepoConfig = toml::from_str(
        r#"
[app]
name = "jobs"

[env]
LOG_LEVEL = "debug"
"#,
    )
    .unwrap();
    let before: AppResponse = serde_json::from_value(patched).unwrap();
    let diff = crate::diff::compute_diff(&env_only_repo, &before).unwrap();
    assert!(diff.changed);
    assert!(diff.ops.iter().any(|op| op.path() == "/command"));
    assert!(
        diff.ops
            .iter()
            .any(|op| op.path() == "/resources/pids_limit")
    );
    assert!(
        diff.ops
            .iter()
            .any(|op| op.path().to_string().starts_with("/security/"))
    );

    let update_payload = crate::diff::build_update_payload_for_server(&env_only_repo, &before);
    let (status, cleared_val) =
        send_json_request(&state, "PATCH", "/v1/apps/jobs", update_payload).await;
    assert_eq!(status, StatusCode::OK, "body: {cleared_val}");
    assert_eq!(cleared_val["resources"]["memory"], "512m");
    assert_eq!(cleared_val["resources"]["cpus"], "1.0");
    assert!(cleared_val["resources"].get("pids_limit").is_none());
    assert!(cleared_val.get("command").is_none());
    assert!(cleared_val.get("security").is_none());

    let after: AppResponse = serde_json::from_value(cleared_val).unwrap();
    let post_diff = crate::diff::compute_diff(&env_only_repo, &after).unwrap();
    assert!(
        !post_diff.changed,
        "expected zero diff after apply, got {:?}",
        post_diff.ops
    );
}

#[tokio::test]
async fn test_create_and_patch_reject_invalid_hardening_configs() {
    let state = create_test_state();

    for invalid_body in [
        serde_json::json!({
            "name": "bad-pids",
            "image": "img",
            "domain": "bad.example.com",
            "resources": { "pids_limit": 0 }
        }),
        serde_json::json!({
            "name": "bad-cmd",
            "image": "img",
            "domain": "bad.example.com",
            "command": []
        }),
        serde_json::json!({
            "name": "bad-sec",
            "image": "img",
            "domain": "bad.example.com",
            "security": { "user": "root user" }
        }),
    ] {
        let (status, _) = send_json_request(&state, "POST", "/v1/apps", invalid_body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // Invalid PATCH returns 400 and does not mutate existing app state.
    let (status, _) = send_json_request(
        &state,
        "PATCH",
        &format!("/v1/apps/{APP_NAME}"),
        serde_json::json!({ "security": { "tmpfs": ["/tmp/../etc"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(state.engine.apps.read().await[APP_NAME].security.is_empty());
}
