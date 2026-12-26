//! Real Docker daemon integration tests for `DockerClient::run_oneshot` and
//! pre-swap hook execution.
//!
//! Marked `#[ignore]` so `cargo test --workspace` stays hermetic without a
//! Docker daemon. Run explicitly with:
//! `cargo test -p slip-api --test oneshot_docker -- --ignored --test-threads=1`

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use dashmap::DashMap;
use slip_api::AppState;
use slip_api::build_router;
use slip_config::AppConfig;
use slip_config::AppInfo;
use slip_config::AuthConfig;
use slip_config::CaddyConfig;
use slip_config::DeployConfig;
use slip_config::DeployHooksConfig;
use slip_config::HealthConfig;
use slip_config::NetworkConfig;
use slip_config::PreSwapHookConfig;
use slip_config::ResourceConfig;
use slip_config::RoutingConfig;
use slip_config::RuntimeConfig;
use slip_config::ServerConfig;
use slip_config::ServerDeployConfig;
use slip_config::SlipConfig;
use slip_config::StorageConfig;
use slip_config::TlsStrategy;
use slip_core::DeployContext;
use slip_core::DeployStatus;
use slip_core::TriggerSource;
use slip_deploy::HealthChecker;
use slip_deploy::execute_deploy;
use slip_proxy::CaddyClient;
use slip_runtime::DockerClient;
use slip_runtime::OneShotResult;
use slip_runtime::OneShotSpec;
use slip_runtime::RuntimeBackend;
use slip_secrets::SecretsStore;
use slip_storage::Db;
use tokio::sync::RwLock;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;

const TEST_IMAGE: &str = "docker.io/library/alpine";
const TEST_TAG: &str = "latest";
const TEST_SECRET: &str = "oneshot-test-auth-secret";

struct LogCaptureLayer(Arc<Mutex<Vec<String>>>);

struct FieldVisitor(String);

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        let _ = write!(self.0, "{}={:?} ", field.name(), value);
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        use std::fmt::Write;
        let _ = write!(self.0, "{}={} ", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCaptureLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut visitor = FieldVisitor(String::new());
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.0);
    }
}

fn unique_app(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        ulid::Ulid::new().to_string()[..8].to_lowercase()
    )
}

fn base_spec(
    app_name: &str,
    command: Vec<&str>,
    env_vars: Vec<&str>,
    timeout: Duration,
) -> OneShotSpec {
    OneShotSpec {
        app_name: app_name.to_string(),
        hook_name: "pre_swap".to_string(),
        image: TEST_IMAGE.to_string(),
        tag: TEST_TAG.to_string(),
        command: command.into_iter().map(str::to_string).collect(),
        env_vars: env_vars.into_iter().map(str::to_string).collect(),
        network: "bridge".to_string(),
        resources: ResourceConfig::default(),
        volumes: Vec::new(),
        timeout,
        container_id_slot: Some(Arc::new(Mutex::new(None))),
    }
}

fn build_deploy_state(
    tmp: &tempfile::TempDir,
    runtime: Arc<dyn RuntimeBackend>,
    app_name: &str,
    hook: PreSwapHookConfig,
    deploy_timeout: Duration,
) -> Arc<AppState> {
    let config = SlipConfig {
        providers: Default::default(),
        server: ServerConfig::default(),
        auth: AuthConfig {
            secret: TEST_SECRET.to_string(),
        },
        caddy: CaddyConfig::default(),
        runtime: RuntimeConfig::default(),
        registries: Default::default(),
        deploy: Some(ServerDeployConfig {
            timeout: deploy_timeout,
            preview_timeout: deploy_timeout,
            domain: None,
            tls: TlsStrategy::Acme,
        }),
        preview: None,
        storage: StorageConfig {
            path: tmp.path().to_path_buf(),
        },
    };

    let app_config = AppConfig {
        app: AppInfo {
            name: app_name.to_string(),
            image: TEST_IMAGE.to_string(),
            secret: None,
            command: None,
        },
        routing: RoutingConfig {
            domain: Some(format!("{app_name}.example.test")),
            listen: None,
            port: Some(8080),
            routes: vec![],
            tls: None,
        },
        health: HealthConfig::default(),
        deploy: DeployConfig {
            strategy: "blue-green".to_string(),
            drain_timeout: Duration::from_secs(1),
            timeout: Some(deploy_timeout),
            hooks: Some(DeployHooksConfig {
                pre_swap: Some(hook),
            }),
        },
        env: HashMap::new(),
        env_file: None,
        resources: ResourceConfig::default(),
        security: slip_config::AppSecurityConfig::default(),
        network: NetworkConfig {
            name: "bridge".to_string(),
        },
        preview: None,
        volumes: vec![],
        needs: BTreeMap::new(),
    };

    let secrets_store = SecretsStore::new(tmp.path().join("secrets")).expect("secrets store");

    Arc::new(AppState {
        config_dir: tmp.path().to_path_buf(),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config,
            apps: Arc::new(RwLock::new(HashMap::from([(
                app_name.to_string(),
                app_config,
            )]))),
            deploy_locks: DashMap::new(),
            runtime,
            caddy: CaddyClient::new("http://127.0.0.1:1".to_string()),
            health: HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().expect("in-memory db"),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            secrets_store,
            services: None,
        }),
    })
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with docker.io/library/alpine:latest"]
async fn docker_oneshot_success_and_cleanup() {
    let client = DockerClient::new().expect("connect to docker daemon");
    client
        .pull_image(TEST_IMAGE, TEST_TAG, None)
        .await
        .expect("pull alpine");
    let app = unique_app("oneshot-ok");
    let spec = base_spec(
        &app,
        vec![
            "sh",
            "-c",
            "test \"$DATABASE_URL\" = \"postgres://mig@db/app\"",
        ],
        vec!["DATABASE_URL=postgres://mig@db/app"],
        Duration::from_secs(30),
    );

    let result = client.run_oneshot(&spec).await.expect("run_oneshot");
    assert_eq!(result, OneShotResult::Succeeded);

    assert!(spec.container_id_slot.unwrap().lock().unwrap().is_none());
    let remaining = client.list_by_label("slip.hook_app", &app).await.unwrap();
    assert!(
        remaining.is_empty(),
        "hook container must be removed: {remaining:?}"
    );
    let app_labeled = client.list_by_label("slip.app", &app).await.unwrap();
    assert!(app_labeled.is_empty());
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with docker.io/library/alpine:latest"]
async fn docker_oneshot_failure_omits_secret_and_cleans_up() {
    const SENTINEL: &str = "SENTINEL_HOOK_SECRET_DO_NOT_LEAK";

    let client = Arc::new(DockerClient::new().expect("connect to docker daemon"));
    client
        .pull_image(TEST_IMAGE, TEST_TAG, None)
        .await
        .expect("pull alpine");

    let tmp = tempfile::tempdir().unwrap();
    let app = unique_app("oneshot-fail");
    let hook = PreSwapHookConfig {
        command: vec![
            "sh".to_string(),
            "-c".to_string(),
            "printf '%s\\n' \"$DATABASE_URL\"; printf '%s\\n' \"$DATABASE_URL\" >&2; exit 42"
                .to_string(),
        ],
        timeout: Duration::from_secs(30),
        env_from_secrets: BTreeMap::from([(
            "DATABASE_URL".to_string(),
            "MIGRATION_DATABASE_URL".to_string(),
        )]),
    };
    let state = build_deploy_state(&tmp, client.clone(), &app, hook, Duration::from_secs(60));
    state
        .engine
        .secrets_store
        .set(
            &app,
            "MIGRATION_DATABASE_URL",
            &format!("postgres://migrator:{SENTINEL}@pg/app"),
        )
        .unwrap();

    let captured_logs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(LogCaptureLayer(captured_logs.clone()));
    let dispatch = tracing::Dispatch::new(subscriber);
    let _guard = tracing::dispatcher::set_default(&dispatch);
    tracing::callsite::rebuild_interest_cache();
    let deploy_id = format!("dpl_{}", ulid::Ulid::new());
    let ctx = DeployContext::new(
        deploy_id.clone(),
        app.clone(),
        TEST_IMAGE.to_string(),
        TEST_TAG.to_string(),
        TriggerSource::Cli,
    );

    execute_deploy(state.engine.clone(), ctx)
        .with_subscriber(dispatch.clone())
        .await;

    // 1. Live deploy status carries actionable exit code and omits sentinel.
    let live = state.engine.deploys.get(&app).expect("deploy recorded");
    assert_eq!(live.status, DeployStatus::Failed);
    let err = live.error.as_deref().unwrap_or("");
    assert!(err.starts_with("[hook_failed]"), "got: {err}");
    assert!(err.contains("code 42"), "got: {err}");
    assert!(
        !err.contains(SENTINEL),
        "sentinel leaked into status: {err}"
    );

    // 2. HTTP deploy status endpoint must not expose sentinel.
    let router = build_router(state.clone());
    let resp = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/deploys/{deploy_id}"))
                .header("Authorization", format!("Bearer {TEST_SECRET}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body_text = String::from_utf8_lossy(&body);
    assert!(body_text.contains("[hook_failed]"), "body: {body_text}");
    assert!(
        !body_text.contains(SENTINEL),
        "sentinel leaked into HTTP status: {body_text}"
    );

    // 3. Persisted SQLite deploy history must not expose sentinel.
    let stored = state
        .engine
        .db
        .get_deploy(&deploy_id)
        .expect("db query")
        .expect("deploy persisted");
    let stored_err = stored.error.as_deref().unwrap_or("");
    assert!(
        stored_err.starts_with("[hook_failed]"),
        "stored: {stored_err}"
    );
    assert!(
        !stored_err.contains(SENTINEL),
        "sentinel leaked into sqlite: {stored_err}"
    );

    // 4. Captured tracing logs must not expose sentinel.
    let logs = captured_logs.lock().unwrap().join("\n");
    assert!(logs.contains("[hook_failed]"), "logs: {logs}");
    assert!(
        !logs.contains(SENTINEL),
        "sentinel leaked into tracing logs: {logs}"
    );

    let remaining = client.list_by_label("slip.hook_app", &app).await.unwrap();
    assert!(
        remaining.is_empty(),
        "failed hook container must be removed: {remaining:?}"
    );
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with docker.io/library/alpine:latest"]
async fn docker_oneshot_timeout_stops_and_removes_container() {
    let client = DockerClient::new().expect("connect to docker daemon");
    client
        .pull_image(TEST_IMAGE, TEST_TAG, None)
        .await
        .expect("pull alpine");
    let app = unique_app("oneshot-to");
    let spec = base_spec(
        &app,
        vec!["sleep", "60"],
        vec![],
        Duration::from_millis(600),
    );

    let result = client.run_oneshot(&spec).await.expect("run_oneshot");
    assert_eq!(
        result,
        OneShotResult::TimedOut {
            duration: Duration::from_millis(600)
        }
    );

    assert!(spec.container_id_slot.unwrap().lock().unwrap().is_none());
    let remaining = client.list_by_label("slip.hook_app", &app).await.unwrap();
    assert!(
        remaining.is_empty(),
        "timed-out hook container must be stopped and removed: {remaining:?}"
    );
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with docker.io/library/alpine:latest"]
async fn docker_outer_deploy_timeout_cancels_and_removes_hook() {
    let client = Arc::new(DockerClient::new().expect("connect to docker daemon"));
    client
        .pull_image(TEST_IMAGE, TEST_TAG, None)
        .await
        .expect("pre-pull alpine");

    let tmp = tempfile::tempdir().unwrap();
    let app = unique_app("oneshot-cancel");
    let hook = PreSwapHookConfig {
        command: vec!["sleep".to_string(), "120".to_string()],
        timeout: Duration::from_secs(60),
        env_from_secrets: BTreeMap::new(),
    };
    let state = build_deploy_state(&tmp, client.clone(), &app, hook, Duration::from_secs(6));
    let ctx = DeployContext::new(
        format!("dpl_{}", ulid::Ulid::new()),
        app.clone(),
        TEST_IMAGE.to_string(),
        TEST_TAG.to_string(),
        TriggerSource::Cli,
    );

    execute_deploy(state.engine.clone(), ctx).await;

    let recorded = state.engine.deploys.get(&app).expect("deploy recorded");
    assert_eq!(recorded.status, DeployStatus::Failed);
    let err = recorded.error.as_deref().unwrap_or("");
    assert!(err.starts_with("[hook_timeout]"), "got: {err}");

    let remaining = client.list_by_label("slip.hook_app", &app).await.unwrap();
    assert!(
        remaining.is_empty(),
        "cancelled hook container must not keep running after deploy failure: {remaining:?}"
    );
}
