//! HTTP API types, router, and handlers for slipd.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Json, body::Bytes};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use futures_util::StreamExt;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::auth::{resolve_secret, verify_signature};
use slip_config::config::AppConfig;
use slip_deploy::deploy::{DeployContext, TriggerSource};
use slip_deploy::preview::{
    PreviewDeployContext, PreviewState, execute_preview_deploy, resolve_preview_domain,
    teardown_preview,
};
use slip_proxy::caddy::CaddyClient;
use slip_runtime::runtime::ContainerInfo;
use slip_secrets::secrets::validate_secret_key;

mod operations;

pub use slip_protocol::*;

fn default_app_port() -> u16 {
    8080
}

/// Validate tag format (non-empty, valid charset for Docker container names).
fn validate_tag(tag: &str) -> Result<(), AppError> {
    if tag.is_empty() {
        return Err(AppError::BadRequest("tag must not be empty".to_string()));
    }
    // Docker container names must match [a-zA-Z0-9][a-zA-Z0-9_.-]*
    // We use the tag in the container name, so validate it here.
    if !tag
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(AppError::BadRequest(
            "tag contains invalid characters (allowed: alphanumeric, -, _, .)".to_string(),
        ));
    }
    Ok(())
}

fn service_error_to_response(
    e: &slip_services::services::ServiceError,
) -> (StatusCode, ServiceErrorResponse) {
    // Sanitize at the API boundary: never pass raw runtime/DB text to clients.
    // Use closed messages and per-cause remedies. Internal detail stays in logs.
    let (status, code, message, remedy) = match e {
        slip_services::services::ServiceError::UnknownProvider(p) => (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("unknown provider '{p}'"),
            Some("supported providers: postgres".to_string()),
        ),
        slip_services::services::ServiceError::InvalidVersion(_) => (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid version".to_string(),
            Some("use a supported major version (e.g. 18)".to_string()),
        ),
        slip_services::services::ServiceError::InvalidName(_) => (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid service name".to_string(),
            Some("use a lowercase DNS label (1-63 chars, no __ or --)".to_string()),
        ),
        // Conflict: sanitize: the internal message may contain repo error text.
        // Classify by checking for known conflict patterns to give the right remedy.
        slip_services::services::ServiceError::Conflict(msg) => {
            if msg.contains("generation") {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "generation mismatch — the service was modified concurrently".to_string(),
                    Some(
                        "re-read the service status and retry with the current generation"
                            .to_string(),
                    ),
                )
            } else if msg.contains("already exists") {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "a service with this name already exists with a different spec".to_string(),
                    Some(
                        "remove the existing service first: `slip services rm <name>`".to_string(),
                    ),
                )
            } else if msg.contains("active bindings") {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "service has active bindings from applications".to_string(),
                    Some("use --force to override (data and secrets will be retained)".to_string()),
                )
            } else {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "service state conflict".to_string(),
                    Some("re-read the service status and retry".to_string()),
                )
            }
        }
        slip_services::services::ServiceError::ConcurrentModification => (
            StatusCode::CONFLICT,
            "conflict",
            "concurrent modification detected".to_string(),
            Some("retry the operation".to_string()),
        ),
        slip_services::services::ServiceError::ContainerNotFound => (
            StatusCode::NOT_FOUND,
            "not_found",
            "service not found".to_string(),
            Some("the service may have been removed; run `slip services list`".to_string()),
        ),
        // Blocked: sanitize: the reason may contain runtime error text.
        slip_services::services::ServiceError::Blocked(_, reason) => {
            // Classify the blocked reason for a useful remedy.
            if reason.contains("rootful") {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "service operation blocked: runtime is not rootful".to_string(),
                    Some(
                        "ensure slipd is running with a rootful Podman/Docker runtime".to_string(),
                    ),
                )
            } else if reason.contains("ownership") || reason.contains("mismatch") {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "service operation blocked: ownership verification failed".to_string(),
                    Some("the container may have been tampered with; check slipd logs".to_string()),
                )
            } else if reason.contains("storage") || reason.contains("linux") {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "service operation blocked: storage not available".to_string(),
                    Some("ensure the service storage path exists and is accessible".to_string()),
                )
            } else {
                (
                    StatusCode::CONFLICT,
                    "conflict",
                    "service operation blocked".to_string(),
                    Some("check slipd logs for details".to_string()),
                )
            }
        }
        slip_services::services::ServiceError::ReadinessFailed(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "readiness_timeout",
            "service readiness check failed".to_string(),
            Some("check container logs and health".to_string()),
        ),
        slip_services::services::ServiceError::ProvisionFailed(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "provision_failed",
            "service provisioning failed".to_string(),
            Some("check slipd logs for details".to_string()),
        ),
        slip_services::services::ServiceError::ForeignContainer => (
            StatusCode::CONFLICT,
            "conflict",
            "foreign container exists with the same name".to_string(),
            Some("remove the foreign container manually".to_string()),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "internal error".to_string(),
            None,
        ),
    };
    (
        status,
        ServiceErrorResponse {
            error: ServiceErrorBody {
                code: code.to_string(),
                message,
                remedy,
            },
        },
    )
}

fn service_unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("cache-control", "no-store")],
        axum::Json(ServiceErrorResponse {
            error: ServiceErrorBody {
                code: "internal".to_string(),
                message: "service framework is not configured on this server".to_string(),
                remedy: Some("ensure slipd is running with a rootful runtime".to_string()),
            },
        }),
    )
        .into_response()
}

// ─── App error ────────────────────────────────────────────────────────────────

/// Typed errors returned from handlers; each variant maps to an HTTP status.
#[derive(Debug)]
pub enum AppError {
    BadRequest(String),
    Unauthorized(String),
    NotFound(String),
    Conflict(String),
    Internal(String),
    /// TLS renewal was not proven by certificate probe (exit 5 / DEPLOY_FAILED).
    RenewNotProven(String),
    /// TLS renewal timed out waiting for cert proof (exit 6 / TIMEOUT).
    RenewTimeout(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
            AppError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg),
            AppError::NotFound(msg) => (StatusCode::NOT_FOUND, msg),
            AppError::Conflict(msg) => (StatusCode::CONFLICT, msg),
            AppError::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg),
            // 502 Bad Gateway, Caddy/storage failure that prevents completion.
            AppError::RenewNotProven(msg) => (StatusCode::from_u16(502).unwrap(), msg),
            // 504 Gateway Timeout, renewal timed out.
            AppError::RenewTimeout(msg) => (StatusCode::from_u16(504).unwrap(), msg),
        };
        (status, Json(ErrorResponse { error: message })).into_response()
    }
}

impl From<slip_services::services::bindings::BindingError> for AppError {
    fn from(error: slip_services::services::bindings::BindingError) -> Self {
        use slip_services::services::bindings::BindingError;
        let message = error.to_string();
        match error {
            BindingError::MissingService(_) => Self::NotFound(message),
            BindingError::Invalid(_) => Self::BadRequest(message),
            BindingError::Conflict(_) => Self::Conflict(message),
            BindingError::Provision | BindingError::Store => Self::Internal(message),
        }
    }
}

pub struct AppState {
    pub engine: Arc<slip_deploy::DeploymentEngine>,
    pub config_dir: PathBuf,
    pub started_at: DateTime<Utc>,
    pub renew_locks: DashMap<String, Arc<Mutex<()>>>,
}

// ─── Router ───────────────────────────────────────────────────────────────────

/// Build the axum router with all API routes and shared state.
pub fn build_router(state: Arc<AppState>) -> axum::Router {
    // Management routes (require Bearer token auth)
    let management_routes = axum::Router::new()
        .route(
            "/v1/apps",
            axum::routing::post(handle_create_app).get(handle_list_apps),
        )
        .route(
            "/v1/apps/{name}",
            axum::routing::get(handle_get_app)
                .patch(handle_update_app)
                .delete(handle_delete_app),
        )
        .route(
            "/v1/apps/{name}/rollback",
            axum::routing::post(handle_rollback),
        )
        .route(
            "/v1/apps/{name}/redeploy",
            axum::routing::post(operations::redeploy),
        )
        .route(
            "/v1/apps/{name}/secrets/check",
            axum::routing::post(operations::check).delete(operations::delete_check_key),
        )
        .route(
            "/v1/apps/{name}/secrets",
            axum::routing::get(handle_list_secrets).put(handle_set_secrets),
        )
        .route(
            "/v1/apps/{name}/secrets/{key}",
            axum::routing::delete(handle_remove_secret),
        )
        .route(
            "/v1/apps/{name}/key",
            axum::routing::put(handle_set_deploy_key),
        )
        .route(
            "/v1/apps/{name}/status",
            axum::routing::get(handle_app_status),
        )
        .route("/v1/apps/{name}/logs", axum::routing::get(handle_app_logs))
        .route("/v1/tls/renew", axum::routing::post(handle_tls_renew))
        .route("/v1/registries", axum::routing::get(handle_list_registries))
        .route(
            "/v1/registries/{url}",
            axum::routing::put(handle_set_registry_credential)
                .delete(handle_remove_registry_credential),
        )
        .route(
            "/v1/services",
            axum::routing::post(handle_create_service).get(handle_list_services),
        )
        .route(
            "/v1/services/{name}",
            axum::routing::get(handle_get_service).delete(handle_delete_service),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            management_auth,
        ));

    // Public routes (HMAC auth per-endpoint)
    axum::Router::new()
        .route("/v1/deploy", axum::routing::post(handle_deploy))
        .route("/v1/status", axum::routing::get(handle_status))
        .route(
            "/v1/deploys/{deploy_id}",
            axum::routing::get(handle_deploy_status),
        )
        .route(
            "/v1/previews/{app}",
            axum::routing::get(handle_list_previews).delete(handle_preview_teardown_all),
        )
        .route(
            "/v1/previews/{app}/{preview_id}",
            axum::routing::get(handle_preview_status).delete(handle_preview_teardown),
        )
        .merge(management_routes)
        .layer(DefaultBodyLimit::max(64 * 1024)) // 64 KiB limit
        .with_state(state)
}

// ─── Management auth middleware ────────────────────────────────────────────────

use axum::middleware::Next;

/// Middleware that validates Bearer token against the auth secret.
async fn management_auth(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: Next,
) -> Result<Response, AppError> {
    let auth_header = request
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::Unauthorized("missing Authorization header".to_string()))?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| AppError::Unauthorized("invalid Authorization header format".to_string()))?;

    // Constant-time comparison to prevent timing attacks
    let expected = &state.engine.config.auth.secret;
    if !constant_time_eq(token, expected) {
        return Err(AppError::Unauthorized("invalid token".to_string()));
    }

    Ok(next.run(request).await)
}

/// Constant-time string comparison.
fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Verify authentication for preview endpoints.
///
/// Accepts either token. First, `Authorization: Bearer {token}`, validated
/// against the management auth secret. Second, `X-Slip-Signature`,
/// HMAC-SHA256 validated against the app's secret (or global fallback).
///
/// The `hmac_body` parameter is the data to verify the HMAC signature over
/// (e.g. `format!("{app}:{preview_id}")` for single teardown,
/// `format!("{app}:*")` for teardown-all).
async fn verify_preview_auth(
    headers: &axum::http::HeaderMap,
    state: &AppState,
    app: &str,
    hmac_body: &str,
) -> Result<(), AppError> {
    // 1. Try Bearer token first.
    if let Some(auth_header) = headers.get("Authorization").and_then(|v| v.to_str().ok())
        && let Some(token) = auth_header.strip_prefix("Bearer ")
        && constant_time_eq(token, &state.engine.config.auth.secret)
    {
        return Ok(());
    }

    // 2. Fall back to HMAC signature.
    if let Some(sig_header) = headers
        .get("X-Slip-Signature")
        .and_then(|v| v.to_str().ok())
    {
        let app_cfg = state
            .engine
            .apps
            .read()
            .await
            .get(app)
            .cloned()
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "unknown app: {app}, register it via POST /v1/apps or run `slip apply`"
                ))
            })?;

        let secret = resolve_secret(
            app_cfg.app.secret.as_deref(),
            &state.engine.config.auth.secret,
            &state.engine.secrets_store,
            app,
        );

        if verify_signature(sig_header, hmac_body.as_bytes(), &secret) {
            return Ok(());
        }

        warn!(app = %app, "preview auth rejected: invalid HMAC signature");
        return Err(AppError::Unauthorized("invalid signature".to_string()));
    }

    Err(AppError::Unauthorized(
        "missing Authorization or X-Slip-Signature header".to_string(),
    ))
}

// ─── Management API handlers ───────────────────────────────────────────────────

/// Validate app name format.
///
/// Rules:
/// - Lowercase alphanumeric and hyphens only
/// - No leading or trailing hyphen
/// - 1-63 characters (DNS label limit)
fn validate_app_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() {
        return Err(AppError::BadRequest("app name cannot be empty".to_string()));
    }
    if name.len() > 63 {
        return Err(AppError::BadRequest(
            "app name must be 63 characters or less".to_string(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(AppError::BadRequest(
            "app name must contain only lowercase letters, digits, and hyphens".to_string(),
        ));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(AppError::BadRequest(
            "app name cannot start or end with a hyphen".to_string(),
        ));
    }
    Ok(())
}

fn lock_app(state: &AppState, name: &str) -> Result<tokio::sync::OwnedMutexGuard<()>, AppError> {
    state.engine.try_lock_app(name).map_err(|_| {
        AppError::Conflict(format!(
            "deployment or update in progress for '{name}'; wait for it to finish and retry"
        ))
    })
}

async fn prepare_bindings<'a>(
    state: &'a AppState,
    app: &AppConfig,
) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, AppError> {
    slip_config::needs::validate_needs(&app.needs, &app.env)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    if let Some(services) = &state.engine.services {
        return Ok(Some(services.bind(app, &state.engine.secrets_store).await?));
    }
    if let Some(need) = app.needs.values().next() {
        return Err(
            slip_services::services::bindings::BindingError::MissingService(
                need.r#type.to_string(),
            )
            .into(),
        );
    }
    Ok(None)
}

/// Persist before publishing. Awaiting writes under the app lock prevents an
/// earlier apply's background write from restoring a detached binding on disk.
async fn persist_app(state: &AppState, app: &AppConfig) -> Result<(), AppError> {
    let config_dir = state.config_dir.clone();
    let app = app.clone();
    let state_dir = state.engine.config.storage.path.join("state");
    tokio::task::spawn_blocking(move || {
        slip_config::config::write_app_config(&config_dir, &app)
            .map_err(|_| AppError::Internal("failed to persist app config — check server config directory permissions and retry `slip apply`".into()))?;
        if let Err(e) = slip_storage::save_last_applied(&state_dir, &app.app.name, &AppResponse::from(&app)) {
            warn!(error = %e, "failed to save last_applied state");
        }
        Ok(())
    }).await.map_err(|_| AppError::Internal("app config writer failed — retry `slip apply`".into()))?
}

fn validate_app_runtime_config(app: &AppConfig) -> Result<(), AppError> {
    slip_config::config::validate_app_command(app.app.command.as_deref())
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    slip_config::config::validate_resource_config(&app.resources)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    slip_config::config::validate_security_config(&app.security)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    Ok(())
}

async fn handle_create_app(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateAppRequest>,
) -> Result<(StatusCode, Json<AppResponse>), AppError> {
    // Validate name format
    validate_app_name(&req.name)?;
    let _app_guard = lock_app(&state, &req.name)?;
    if state.engine.apps.read().await.contains_key(&req.name) {
        return Err(AppError::Conflict(format!(
            "app '{}' already exists",
            req.name
        )));
    }

    // Build AppConfig from request
    let routes = req.routes.unwrap_or_default();
    let port = match req.port {
        Some(p) => Some(p),
        None if routes.is_empty() => Some(default_app_port()),
        None => None,
    };
    let app_config = AppConfig {
        app: slip_config::config::AppInfo {
            name: req.name.clone(),
            image: req.image.clone(),
            secret: req.secret,
            command: req.command,
        },
        routing: slip_config::config::RoutingConfig {
            domain: req.domain.filter(|d| !d.is_empty()),
            listen: req.listen.filter(|l| !l.is_empty()),
            port,
            routes,
            tls: req.tls,
        },
        health: req.health.unwrap_or_default(),
        deploy: req.deploy.unwrap_or_default(),
        env: req.env,
        env_file: None,
        resources: req.resources.unwrap_or_default(),
        security: req.security.unwrap_or_default(),
        network: req.network.unwrap_or_default(),
        preview: req.preview,
        volumes: req.volumes.unwrap_or_default(),
        needs: req.needs,
    };

    if let Some(hook) = app_config.deploy.pre_swap_hook() {
        slip_config::config::validate_pre_swap_hook(hook)
            .map_err(|e| AppError::BadRequest(e.to_string()))?;
    }

    // Validate routing (loopback listen addresses, mutual exclusion, TLS conflicts,
    // and cross-app listen address uniqueness).
    slip_config::config::validate_app_routing(&req.name, &app_config.routing)
        .map_err(|e| AppError::BadRequest(e.to_string()))?;
    {
        let apps = state.engine.apps.read().await;
        slip_config::config::validate_unique_listen_addrs(
            &req.name,
            &app_config.routing,
            apps.iter().map(|(k, v)| (k.as_str(), v)),
        )
        .map_err(|e| AppError::Conflict(e.to_string()))?;
    }

    validate_app_runtime_config(&app_config)?;
    let _bindings_lease = prepare_bindings(&state, &app_config).await?;
    {
        let mut apps = state.engine.apps.write().await;
        slip_config::config::validate_unique_listen_addrs(
            &req.name,
            &app_config.routing,
            apps.iter().map(|(k, v)| (k.as_str(), v)),
        )
        .map_err(|e| AppError::Conflict(e.to_string()))?;
        persist_app(&state, &app_config).await?;
        apps.insert(req.name.clone(), app_config.clone());
    }
    let app_response = AppResponse::from(&app_config);

    info!(app = %req.name, "app created");

    Ok((StatusCode::CREATED, Json(app_response)))
}

/// `GET /v1/apps`, List all apps.
async fn handle_list_apps(
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, Json<AppListResponse>), AppError> {
    let apps = state.engine.apps.read().await;
    let app_list: Vec<AppResponse> = apps.values().map(AppResponse::from).collect();
    Ok((StatusCode::OK, Json(AppListResponse { apps: app_list })))
}

/// `GET /v1/apps/{name}`, Get a specific app.
async fn handle_get_app(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<AppResponse>), AppError> {
    let apps = state.engine.apps.read().await;
    let app_config = apps.get(&name).ok_or_else(|| {
        AppError::NotFound(format!(
            "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
            name
        ))
    })?;
    Ok((StatusCode::OK, Json(AppResponse::from(app_config))))
}

/// `PATCH /v1/apps/{name}`, Update an app.
async fn handle_update_app(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(req): Json<UpdateAppRequest>,
) -> Result<(StatusCode, Json<AppResponse>), AppError> {
    // Get existing config and merge updates
    let _app_guard = lock_app(&state, &name)?;
    let updated_config = {
        let apps = state.engine.apps.read().await;
        let existing = apps
            .get(&name)
            .ok_or_else(|| {
                AppError::NotFound(format!(
                    "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                    name
                ))
            })?
            .clone();

        let mut updated = existing.clone();

        // Merge updates (only update fields that are Some; preserve omitted sibling fields)
        if let Some(image) = req.image {
            updated.app.image = image;
        }
        if let Some(command) = req.command {
            updated.app.command = command;
        }
        let req_routes_provided = req.routes.is_some();
        match (req.domain, req.listen) {
            (Some(domain), Some(listen)) => {
                let norm_domain = (!domain.is_empty()).then_some(domain);
                let norm_listen = (!listen.is_empty()).then_some(listen);
                if norm_domain.is_some() && norm_listen.is_some() {
                    // Both provided in the same request: preserve both so validation fails closed.
                    updated.routing.domain = norm_domain;
                    updated.routing.listen = norm_listen;
                } else if let Some(d) = norm_domain {
                    updated.routing.domain = Some(d);
                    updated.routing.listen = None;
                    if !req_routes_provided {
                        updated.routing.routes.clear();
                    }
                } else if let Some(l) = norm_listen {
                    updated.routing.listen = Some(l);
                    updated.routing.domain = None;
                    if !req_routes_provided {
                        updated.routing.routes.clear();
                    }
                    if req.tls.is_none() && existing.routing.listen.is_none() {
                        updated.routing.tls = None;
                    }
                } else {
                    updated.routing.domain = None;
                    updated.routing.listen = None;
                }
            }
            (Some(domain), None) => {
                let normalized = (!domain.is_empty()).then_some(domain);
                if normalized.is_some() {
                    updated.routing.listen = None;
                    if !req_routes_provided {
                        updated.routing.routes.clear();
                    }
                }
                updated.routing.domain = normalized;
            }
            (None, Some(listen)) => {
                let normalized = (!listen.is_empty()).then_some(listen);
                if normalized.is_some() {
                    updated.routing.domain = None;
                    if !req_routes_provided {
                        updated.routing.routes.clear();
                    }
                    if req.tls.is_none() && existing.routing.listen.is_none() {
                        // Switching from domain to listen clears stale domain TLS setting.
                        updated.routing.tls = None;
                    }
                }
                updated.routing.listen = normalized;
            }
            (None, None) => {}
        }
        if let Some(port) = req.port {
            updated.routing.port = Some(port);
        }
        if let Some(secret) = req.secret {
            updated.app.secret = Some(secret);
        }
        if let Some(env) = req.env {
            updated.env = env;
        }
        if let Some(needs) = req.needs {
            updated.needs = needs;
        }
        if let Some(resources) = req.resources {
            if let Some(memory) = resources.memory {
                updated.resources.memory = memory;
            }
            if let Some(cpus) = resources.cpus {
                updated.resources.cpus = cpus;
            }
            if let Some(pids_limit) = resources.pids_limit {
                updated.resources.pids_limit = pids_limit;
            }
        }
        if let Some(security) = req.security {
            updated.security = security.unwrap_or_default();
        }
        if let Some(network) = req.network {
            updated.network = network;
        }
        if let Some(health) = req.health {
            updated.health = health;
        }
        if let Some(deploy) = req.deploy {
            deploy.apply_to(&mut updated.deploy);
        }
        if let Some(preview) = req.preview {
            updated.preview = Some(preview);
        }
        if let Some(volumes) = req.volumes {
            updated.volumes = volumes;
        }
        if let Some(mut routes) = req.routes {
            if !routes.is_empty() {
                for r in &mut routes {
                    if r.listen.is_none()
                        && r.tls.is_none()
                        && let Some(ref host) = r.hostname
                        && let Some(prev) = existing
                            .routing
                            .routes
                            .iter()
                            .find(|p| p.hostname.as_deref() == Some(host.as_str()))
                    {
                        r.tls = prev.tls;
                    }
                }
                if req.tls.is_none() && routes.iter().any(|r| r.listen.is_some()) {
                    updated.routing.tls = None;
                }
                updated.routing.domain = None;
                updated.routing.listen = None;
            }
            updated.routing.routes = routes;
        }
        if let Some(tls) = req.tls {
            updated.routing.tls = Some(tls);
        }

        // Validate updated routing and cross-app listen address uniqueness.
        slip_config::config::validate_app_routing(&name, &updated.routing)
            .map_err(|e| AppError::BadRequest(e.to_string()))?;
        slip_config::config::validate_unique_listen_addrs(
            &name,
            &updated.routing,
            apps.iter().map(|(k, v)| (k.as_str(), v)),
        )
        .map_err(|e| AppError::Conflict(e.to_string()))?;

        updated
    };

    if let Some(hook) = updated_config.deploy.pre_swap_hook() {
        slip_config::config::validate_pre_swap_hook(hook)
            .map_err(|e| AppError::BadRequest(e.to_string()))?;
    }
    validate_app_runtime_config(&updated_config)?;
    let _bindings_lease = prepare_bindings(&state, &updated_config).await?;
    {
        let mut apps = state.engine.apps.write().await;
        slip_config::config::validate_unique_listen_addrs(
            &name,
            &updated_config.routing,
            apps.iter().map(|(k, v)| (k.as_str(), v)),
        )
        .map_err(|e| AppError::Conflict(e.to_string()))?;
        persist_app(&state, &updated_config).await?;
        apps.insert(name.clone(), updated_config.clone());
    }
    let app_response = AppResponse::from(&updated_config);

    info!(app = %name, "app updated");

    Ok((StatusCode::OK, Json(app_response)))
}

/// `DELETE /v1/apps/{name}`, Delete an app.
async fn handle_delete_app(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let _app_guard = lock_app(&state, &name)?;
    if state
        .engine
        .config
        .providers
        .onepassword
        .apps
        .contains_key(&name)
        || state
            .engine
            .config
            .providers
            .onepassword
            .previews
            .contains_key(&name)
    {
        return Err(AppError::Conflict(
            "remove the daemon 1Password binding and restart slipd before deleting this app".into(),
        ));
    }
    // Remove from apps map (capture configured route count before removal).
    let configured_route_count = {
        let mut apps = state.engine.apps.write().await;
        let removed = apps.remove(&name).ok_or_else(|| {
            AppError::NotFound(format!(
                "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                name
            ))
        })?;
        removed.routing.effective_routes().len()
    };

    // Full teardown: stop container, remove Caddy route, clean up state
    // Get runtime state if exists
    if let Some(app_state) = state.engine.app_states.read().await.get(&name).cloned() {
        // Stop container if running
        if let Some(ref container_id) = app_state.current_container_id
            && let Err(e) = state.engine.runtime.stop_and_remove(container_id).await
        {
            warn!(app = %name, container_id = %container_id, error = %e, "failed to stop container during app deletion");
        }
        // Stop pod if running
        if let (Some(ref _pod_name), Some(manifest)) =
            (app_state.current_pod_name, &app_state.current_manifest_path)
            && let Err(e) = state.engine.runtime.teardown_pod(manifest).await
        {
            warn!(app = %name, error = %e, "failed to teardown pod during app deletion");
        }
    }

    // Route removal needs the count that the reconcile loop would re-add;
    // take the max of runtime routes, configured routes, and 1.
    let runtime_route_count = state
        .engine
        .app_states
        .read()
        .await
        .get(&name)
        .map(|s| s.current_routes.len())
        .unwrap_or(0);
    let route_count = runtime_route_count.max(configured_route_count).max(1);
    if let Err(e) = state.engine.caddy.remove_routes(&name, route_count).await {
        warn!(app = %name, error = %e, "failed to remove Caddy routes during app deletion");
    }

    // Keep the lock entry: removing it while held permits a second lock for
    // the same app to race retained credential writes during re-registration.

    // Remove app state
    state.engine.app_states.write().await.remove(&name);

    // Remove secrets
    if let Err(e) = state.engine.secrets_store.remove_all(&name) {
        warn!(app = %name, error = %e, "failed to remove secrets during app deletion");
    }

    // Best-effort cleanup: config file is not needed after app deletion.
    let config_dir = state.config_dir.clone();
    let name_clone = name.clone();
    tokio::task::spawn_blocking(move || {
        if let Err(e) = slip_config::config::delete_app_config(&config_dir, &name_clone) {
            warn!(app = %name_clone, error = %e, "failed to delete app config file");
        }
    })
    .await
    .map_err(|_| {
        AppError::Internal(
            "app config cleanup failed — check server config before re-registering the app".into(),
        )
    })?;

    info!(app = %name, "app deleted");

    Ok((StatusCode::OK, Json(serde_json::json!({"status": "ok"}))))
}

/// `POST /v1/apps/{name}/rollback`, Roll back to the previous version.
async fn handle_rollback(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(req): Json<RollbackRequest>,
) -> Result<(StatusCode, Json<DeployResponse>), AppError> {
    // Look up app config.
    let app_cfg = state
        .engine
        .apps
        .read()
        .await
        .get(&name)
        .cloned()
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                name
            ))
        })?;

    let guard = lock_app(&state, &name)?;
    // Resolve target tag.
    let target_tag = match req.to {
        Some(ref tag) => {
            validate_tag(tag)?;
            tag.clone()
        }
        None => {
            // First, try to find the previous successful deploy from SQLite.
            let current_deploy_id = state
                .engine
                .app_states
                .read()
                .await
                .get(&name)
                .and_then(|s| s.deploy_id.clone())
                .unwrap_or_default();
            let db = state.engine.db.clone();
            let name_clone = name.clone();
            let previous_from_db: Option<String> = tokio::task::spawn_blocking(move || {
                match db.get_previous_successful_deploy(&name_clone, &current_deploy_id) {
                    Ok(Some(ctx)) => Some(ctx.tag),
                    _ => None,
                }
            })
            .await
            .unwrap_or(None);

            if let Some(tag) = previous_from_db {
                tag
            } else {
                // Fall back to previous_tag from runtime state (backward compat).
                let app_states = state.engine.app_states.read().await;
                let previous_tag = app_states.get(&name).and_then(|s| s.previous_tag.clone());
                drop(app_states);
                match previous_tag {
                    Some(tag) => tag,
                    None => {
                        return Err(AppError::Conflict(
                            "no previous tag to roll back to".to_string(),
                        ));
                    }
                }
            }
        }
    };

    let ctx = DeployContext::new(
        operations::new_id(),
        name,
        app_cfg.app.image,
        target_tag,
        TriggerSource::Rollback,
    );
    Ok(operations::launch(state, guard, ctx))
}

// ─── Secrets handlers ─────────────────────────────────────────────────────────

/// `GET /v1/apps/{name}/secrets`, List secret key names for an app.
///
/// Values are never returned.
async fn handle_list_secrets(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<SecretsListResponse>), AppError> {
    // Verify app exists
    {
        let apps = state.engine.apps.read().await;
        if !apps.contains_key(&name) {
            return Err(AppError::NotFound(format!(
                "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                name
            )));
        }
    }

    let apps = state.engine.apps.read().await;
    let app = apps
        .get(&name)
        .ok_or_else(|| AppError::NotFound(format!("app '{name}' not found — run `slip apply`")))?;
    let keys = slip_services::services::bindings::secret_keys(&state.engine.secrets_store, app)?;

    Ok((StatusCode::OK, Json(SecretsListResponse { secrets: keys })))
}

/// `PUT /v1/apps/{name}/secrets`, Set (bulk) secrets for an app.
///
/// Each key name is validated. Values are stored but never returned in the
/// response, only the list of keys that were set.
async fn handle_set_secrets(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(req): Json<SetSecretsRequest>,
) -> Result<(StatusCode, Json<SetSecretsResponse>), AppError> {
    let _app_guard = lock_app(&state, &name)?;
    // Verify app exists
    {
        let apps = state.engine.apps.read().await;
        if !apps.contains_key(&name) {
            return Err(AppError::NotFound(format!(
                "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                name
            )));
        }
    }

    if state
        .engine
        .config
        .providers
        .onepassword
        .apps
        .contains_key(&name)
    {
        return Err(AppError::Conflict(
            "this app reads secrets from 1Password; update the Environment instead".into(),
        ));
    }
    // Validate all key names before writing any
    let app = state
        .engine
        .apps
        .read()
        .await
        .get(&name)
        .cloned()
        .expect("app exists under app lock");
    for key in req.secrets.keys() {
        validate_public_secret(&app, key)?;
    }

    state
        .engine
        .secrets_store
        .set_batch(&name, &req.secrets)
        .map_err(|e| AppError::Internal(format!("failed to set secrets: {e}")))?;
    let mut set_keys: Vec<_> = req.secrets.into_keys().collect();
    set_keys.sort();

    info!(
        app = %name,
        key_count = set_keys.len(),
        "secrets updated"
    );

    Ok((StatusCode::OK, Json(SetSecretsResponse { set: set_keys })))
}

/// `DELETE /v1/apps/{name}/secrets/{key}`, Remove a single secret.
async fn handle_remove_secret(
    State(state): State<Arc<AppState>>,
    Path((name, key)): Path<(String, String)>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let _app_guard = lock_app(&state, &name)?;
    // Verify app exists
    {
        let apps = state.engine.apps.read().await;
        if !apps.contains_key(&name) {
            return Err(AppError::NotFound(format!(
                "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                name
            )));
        }
    }

    let app = state
        .engine
        .apps
        .read()
        .await
        .get(&name)
        .cloned()
        .expect("app exists under app lock");
    validate_public_secret(&app, &key)?;
    let existed = state
        .engine
        .secrets_store
        .remove(&name, &key)
        .map_err(|e| AppError::Internal(format!("failed to remove secret: {e}")))?;

    if !existed {
        return Err(AppError::NotFound(format!(
            "secret '{}' not found for app '{}'",
            key, name
        )));
    }

    info!(app = %name, key = %key, "secret removed");

    Ok((StatusCode::OK, Json(serde_json::json!({"status": "ok"}))))
}

fn validate_public_secret(app: &AppConfig, key: &str) -> Result<(), AppError> {
    validate_secret_key(key)
        .map_err(|msg| AppError::BadRequest(format!("invalid secret key '{key}': {msg}")))?;
    if key.starts_with("__") {
        return Err(AppError::BadRequest(
            "secret keys starting with '__' are reserved — choose a different key".into(),
        ));
    }
    if app
        .needs
        .iter()
        .any(|(alias, need)| need.env_keys(alias).iter().any(|k| k == key))
    {
        return Err(AppError::Conflict(format!(
            "secret '{key}' is managed by a service binding — remove the need from slip.toml and run `slip apply` to detach it"
        )));
    }
    Ok(())
}

/// `PUT /v1/apps/{name}/key`, Generate or rotate a per-app deploy key.
///
/// The key is stored in the secrets store (not in app TOML) with 0o600 perms.
/// It is returned **once** in the response body.  The caller is responsible
/// for saving it (e.g. into CI secrets).
///
/// Admin-token gated (via the management auth middleware).
async fn handle_set_deploy_key(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(req): Json<SetDeployKeyRequest>,
) -> Result<(StatusCode, Json<SetDeployKeyResponse>), AppError> {
    // Verify app exists
    {
        let apps = state.engine.apps.read().await;
        if !apps.contains_key(&name) {
            return Err(AppError::NotFound(format!(
                "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                name
            )));
        }
    }

    // Check if a deploy key already exists.
    let existing = state
        .engine
        .secrets_store
        .get_deploy_key(&name)
        .map_err(|e| AppError::Internal(format!("failed to read deploy key: {e}")))?;

    let (key, rotated, message) = match existing {
        Some(_) if req.rotate => {
            // Rotate: generate a new key, replacing the old one.
            let new_key = state
                .engine
                .secrets_store
                .set_deploy_key(&name)
                .map_err(|e| AppError::Internal(format!("failed to set deploy key: {e}")))?;
            (Some(new_key), true, None)
        }
        Some(_) => {
            // Key exists but rotate not requested, do not reveal the key.
            (
                None,
                false,
                Some("deploy key already exists, pass rotate=true to rotate it".to_string()),
            )
        }
        None => {
            // No existing key, create one.
            let new_key = state
                .engine
                .secrets_store
                .set_deploy_key(&name)
                .map_err(|e| AppError::Internal(format!("failed to set deploy key: {e}")))?;
            (Some(new_key), false, None)
        }
    };

    info!(
        app = %name,
        rotated = rotated,
        "deploy key set"
    );

    Ok((
        StatusCode::OK,
        Json(SetDeployKeyResponse {
            app: name,
            key,
            rotated,
            message,
        }),
    ))
}

// ─── Registry credential handlers (SLIP-105) ─────────────────────────────────

/// `PUT /v1/registries/{url}`, store (or rotate) a registry credential.
///
/// The `{url}` path segment is host[:port] (no scheme, no path). The
/// password is written to the secrets store under the synthetic `__registry`
/// namespace (0o600); the `{url, username}` is recorded in the sidecar index.
/// The response never includes the password.
///
/// Admin-token gated (management auth middleware).
async fn handle_set_registry_credential(
    State(state): State<Arc<AppState>>,
    Path(url): Path<String>,
    Json(req): Json<SetRegistryCredRequest>,
) -> Result<(StatusCode, Json<SetRegistryCredResponse>), AppError> {
    // Validate URL via normalize (rejects path components / bad shape).
    let normalized = slip_config::config::normalize_registry_url(&url).map_err(|e| {
        AppError::BadRequest(format!(
            "invalid registry url '{url}', {e}. \
             Use host[:port] only (e.g. ghcr.io). See `slip registry login --help`."
        ))
    })?;

    state
        .engine
        .secrets_store
        .set_registry_credential(&normalized, req.username.as_deref(), &req.password)
        .map_err(|e| AppError::Internal(format!("failed to store registry credential: {e}")))?;

    info!(registry = %normalized, "registry credential set");

    Ok((
        StatusCode::OK,
        Json(SetRegistryCredResponse {
            url: normalized,
            username: req.username,
        }),
    ))
}

/// `DELETE /v1/registries/{url}`, remove a stored registry credential.
///
/// 404 if no credential is stored for the (normalized) URL.
async fn handle_remove_registry_credential(
    State(state): State<Arc<AppState>>,
    Path(url): Path<String>,
) -> Result<StatusCode, AppError> {
    let normalized = slip_config::config::normalize_registry_url(&url)
        .map_err(|e| AppError::BadRequest(format!("invalid registry url '{url}', {e}")))?;
    let removed = state
        .engine
        .secrets_store
        .remove_registry_credential(&normalized)
        .map_err(|e| AppError::Internal(format!("failed to remove registry credential: {e}")))?;
    if removed {
        info!(registry = %normalized, "registry credential removed");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound(format!(
            "no credential stored for registry '{normalized}', \
             run `slip registry list` to see stored registries"
        )))
    }
}

/// `GET /v1/registries`, list all known registries (TOML-declared + store).
///
/// Merges the two sources. Never includes password/token material.
async fn handle_list_registries(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<RegistryListResponse>>, AppError> {
    // Store creds (public metadata only).
    let store_entries = state
        .engine
        .secrets_store
        .list_registry_credentials()
        .map_err(|e| AppError::Internal(format!("failed to list registry credentials: {e}")))?;
    let store_map: std::collections::HashMap<String, Option<String>> = store_entries
        .iter()
        .map(|e| (e.url.clone(), e.username.clone()))
        .collect();

    // TOML-declared registries.
    let toml_map: std::collections::HashMap<String, (Option<String>, bool)> = state
        .engine
        .config
        .registries
        .registries
        .values()
        .map(|e| {
            let has_token = e.token.is_some();
            (e.url.clone(), (e.username.clone(), has_token))
        })
        .collect();

    // Merge: union of urls.
    let mut urls: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    urls.extend(store_map.keys().cloned());
    urls.extend(toml_map.keys().cloned());

    let out: Vec<RegistryListResponse> = urls
        .iter()
        .map(|url| {
            let in_store = store_map.contains_key(url);
            let toml_entry = toml_map.get(url);
            let toml_has_token = toml_entry.is_some_and(|(_, has)| *has);
            let username = store_map
                .get(url)
                .cloned()
                .flatten()
                .or_else(|| toml_entry.and_then(|(u, _)| u.clone()));
            let has_credential = in_store || toml_has_token;
            let credential_source = match (in_store, toml_has_token) {
                (true, true) => "toml+store".to_string(),
                (true, false) => "store".to_string(),
                (false, true) => "toml".to_string(),
                (false, false) => "none".to_string(),
            };
            RegistryListResponse {
                url: url.clone(),
                username,
                has_credential,
                credential_source,
            }
        })
        .collect();

    Ok(Json(out))
}

// ─── Deploy handler ───────────────────────────────────────────────────────────

/// `POST /v1/deploy`
///
/// Flow:
/// 1. Read raw body bytes
/// 2. Require `X-Slip-Signature` header (401 if missing)
/// 3. Parse JSON body → get app name
/// 4. Look up app config (404 if unknown)
/// 5. Resolve HMAC secret (per-app or global)
/// 6. Verify HMAC (401 if invalid)
/// 7. Validate image matches config (400 if mismatch)
/// 8. Validate tag is non-empty (400)
/// 9. Acquire per-app deploy lock (409 if locked)
/// 10. Generate deploy_id and respond 202
/// 11. Spawn placeholder task that logs and releases the lock
async fn handle_deploy(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<DeployResponse>), AppError> {
    // 2. Require X-Slip-Signature header.
    let sig_header = headers
        .get("X-Slip-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::Unauthorized("missing X-Slip-Signature header".to_string()))?;

    // 3. Parse JSON body to obtain the app name (we still need raw bytes for HMAC).
    let request: DeployRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::BadRequest(format!("invalid JSON: {e}")))?;

    // 4. Look up app config.
    let app_cfg = state
        .engine
        .apps
        .read()
        .await
        .get(&request.app)
        .cloned()
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "unknown app: {}, register it via POST /v1/apps or run `slip apply`",
                request.app
            ))
        })?;

    // 5. Resolve HMAC secret (deploy key → app TOML → global fallback).
    let secret = resolve_secret(
        app_cfg.app.secret.as_deref(),
        &state.engine.config.auth.secret,
        &state.engine.secrets_store,
        &request.app,
    );

    // 6. Verify HMAC signature.
    if !verify_signature(sig_header, &body, &secret) {
        warn!(app = %request.app, "deploy rejected: invalid signature");
        return Err(AppError::Unauthorized("invalid signature".to_string()));
    }

    if request.preview.is_some()
        && !state
            .engine
            .config
            .providers
            .onepassword
            .previews
            .contains_key(&request.app)
        && state
            .engine
            .config
            .providers
            .onepassword
            .apps
            .contains_key(&request.app)
    {
        return Err(AppError::BadRequest(
            "previews cannot use a production 1Password binding; register a separate preview app"
                .into(),
        ));
    }
    if !app_cfg.needs.is_empty() {
        if request.preview.is_some() {
            return Err(AppError::BadRequest("preview service bindings are not yet implemented — deploy a separately registered app with its own needs instead".into()));
        }
        match &state.engine.services {
            Some(services) => {
                services
                    .check_needs(&app_cfg, &state.engine.secrets_store)
                    .await?
            }
            None => {
                return Err(
                    slip_services::services::bindings::BindingError::MissingService(
                        app_cfg
                            .needs
                            .values()
                            .next()
                            .expect("nonempty needs")
                            .r#type
                            .to_string(),
                    )
                    .into(),
                );
            }
        }
    }

    // 7. Resolve image (optional in request, fall back to app config).
    let resolved_image = request
        .image
        .clone()
        .unwrap_or_else(|| app_cfg.app.image.clone());

    // 7b. Validate image matches config (only if explicitly provided).
    if let Some(ref req_image) = request.image
        && *req_image != app_cfg.app.image
    {
        return Err(AppError::BadRequest(format!(
            "image mismatch: expected '{}', got '{}'",
            app_cfg.app.image, req_image
        )));
    }

    // 8. Validate tag format.
    validate_tag(&request.tag)?;

    // ── Preview deploy path ──────────────────────────────────────────────────
    if let Some(ref preview_info) = request.preview {
        // Validate preview ID format (same charset as tags).
        if preview_info.id.is_empty() {
            return Err(AppError::BadRequest(
                "preview.id must not be empty".to_string(),
            ));
        }
        if !preview_info
            .id
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(AppError::BadRequest(
                "preview.id contains invalid characters (allowed: alphanumeric, -, _, .)"
                    .to_string(),
            ));
        }

        // Pre-flight: verify preview domain is configured (server or app level).
        // This gives a fast 400 before spawning any background task.
        let preview_url = match resolve_preview_domain(
            &preview_info.id,
            &request.app,
            &state.engine.config.preview,
            &app_cfg.preview,
        ) {
            Ok(domain) => Some(format!("https://{domain}")),
            Err(_) => {
                return Err(AppError::BadRequest(
                        "preview deployments not configured for this server: set [preview].domain in slip.toml".to_string(),
                    ));
            }
        };

        // Acquire per-preview deploy lock (allows concurrent preview deploys).
        let preview_lock_key = format!("{}:{}", request.app, preview_info.id);
        let lock = {
            let lock_entry = state
                .engine
                .preview_locks
                .entry(preview_lock_key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())));
            lock_entry.clone()
        };

        let guard = lock.try_lock_owned().map_err(|_| {
            AppError::Conflict(format!(
                "preview deploy already in progress for '{}/{}'",
                request.app, preview_info.id
            ))
        })?;

        // Generate deploy_id.
        let deploy_id = format!("dep_{}", ulid::Ulid::new().to_string().to_lowercase());

        info!(
            deploy_id = %deploy_id,
            app = %request.app,
            tag = %request.tag,
            preview_id = %preview_info.id,
            "preview deploy accepted"
        );

        let response = DeployResponse {
            deploy_id: deploy_id.clone(),
            app: request.app.clone(),
            tag: request.tag.clone(),
            status: "accepted".to_string(),
            preview_url,
        };

        let preview_ctx = PreviewDeployContext {
            deploy_id,
            app_name: request.app.clone(),
            image: resolved_image.clone(),
            tag: request.tag.clone(),
            preview_id: preview_info.id.clone(),
            sha: preview_info.sha.clone(),
            images: request.images.clone(),
        };

        let state_clone = state.clone();
        tokio::spawn(async move {
            let _guard = guard;
            execute_preview_deploy(state_clone.engine.clone(), preview_ctx).await;
        });

        return Ok((StatusCode::ACCEPTED, Json(response)));
    }

    let guard = lock_app(&state, &request.app)?;
    let mut ctx = DeployContext::new(
        operations::new_id(),
        request.app,
        resolved_image,
        request.tag,
        TriggerSource::Webhook,
    );
    ctx.images = request.images;
    Ok(operations::launch(state, guard, ctx))
}

/// `GET /v1/deploys/:deploy_id`
///
/// Returns the current state of a specific deploy by ID, or 404 if not found.
async fn handle_deploy_status(
    State(state): State<Arc<AppState>>,
    Path(deploy_id): Path<String>,
) -> Result<(StatusCode, Json<DeployStatusResponse>), AppError> {
    let db = state.engine.db.clone();
    let deploy_id_clone = deploy_id.clone();
    let ctx = tokio::task::spawn_blocking(move || db.get_deploy(&deploy_id_clone))
        .await
        .map_err(|e| AppError::Internal(format!("task join error: {e}")))?
        .map_err(|e| {
            tracing::error!(deploy_id = %deploy_id, error = %e, "database error reading deploy");
            AppError::Internal("database error".to_string())
        })?
        .ok_or_else(|| AppError::NotFound("deploy not found".to_string()))?;

    let status_str = match ctx.status {
        slip_deploy::deploy::DeployStatus::Accepted => "accepted",
        slip_deploy::deploy::DeployStatus::Pulling => "pulling",
        slip_deploy::deploy::DeployStatus::Configuring => "configuring",
        slip_deploy::deploy::DeployStatus::RunningHook => "running_hook",
        slip_deploy::deploy::DeployStatus::Starting => "starting",
        slip_deploy::deploy::DeployStatus::HealthChecking => "health_checking",
        slip_deploy::deploy::DeployStatus::Switching => "switching",
        slip_deploy::deploy::DeployStatus::StoppingOld => "stopping_old",
        slip_deploy::deploy::DeployStatus::RemovingRoute => "removing_route",
        slip_deploy::deploy::DeployStatus::RestartingOld => "restarting_old",
        slip_deploy::deploy::DeployStatus::Completed => "completed",
        slip_deploy::deploy::DeployStatus::Failed => "failed",
    };

    let response = DeployStatusResponse {
        deploy_id: ctx.id.clone(),
        app: ctx.app.clone(),
        tag: ctx.tag.clone(),
        status: status_str.to_string(),
        started_at: ctx.started_at,
        finished_at: ctx.finished_at,
        error: ctx.error.clone(),
    };

    Ok((StatusCode::OK, Json(response)))
}

mod tls;
use tls::handle_tls_renew;

mod services;
use services::{
    handle_create_service, handle_delete_service, handle_get_service, handle_list_services,
};

mod previews;
use previews::{
    handle_list_previews, handle_preview_status, handle_preview_teardown,
    handle_preview_teardown_all,
};

mod status;
#[cfg(test)]
use status::parse_since_duration;
use status::{handle_app_logs, handle_app_status, handle_status};

#[cfg(test)]
mod tests;
