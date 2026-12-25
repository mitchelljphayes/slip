//! Periodic Caddy reconcile loop, self-heals routes, deploy-webhook, and TLS
//! after a Caddy restart, reload, or missed webhook.
//!
//! This is a **safety net**, not the primary update path. Deploys still push
//! routes immediately via the webhook handler. The loop catches Caddy
//! restarts, missed webhooks, and drift by re-applying all slip-owned Caddy
//! state on a fixed interval using the existing idempotent
//! `bootstrap`/`bootstrap_deploy`/`configure_tls`/`set_routes` methods.
//!
//! Key properties:
//! - **Collect-and-continue**: a failed route does not prevent subsequent
//!   routes from being applied (fixes the fail-fast bug at `caddy.rs:475`).
//! - **Per-route retry with backoff**: each route gets exponential backoff +
//!   jitter via `backon` before being reported as failed.
//! - **Structured per-route logging**: every failure carries `app` and
//!   `route_id` tracing fields (fixes HE #6).
//! - **No locks held during I/O**: state is snapshotted under a short-lived
//!   read lock, then the lock is dropped before any Caddy API call.
//! - **Bounded**: `backon`'s `max_times` + `total_delay` bound each route's
//!   retry; the loop itself is bounded by the shutdown signal.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use backon::{ExponentialBuilder, Retryable};
use tokio::sync::oneshot;
use tokio::time::{MissedTickBehavior, interval};

use crate::api::AppState;
use crate::caddy::{CaddyClient, Route};
use crate::config::AppConfig;
use crate::config::{CaddyTlsConfig, ServerDeployConfig, ServerPreviewConfig, TlsStrategy};
use crate::deploy::{AppRuntimeState, AppStatus};
use crate::doctor::CommandRunner;

/// Per-tick summary reported by [`reconcile_tick`] / [`reconcile_app_routes`].
#[derive(Debug, Default)]
pub struct ReconcileSummary {
    pub routes_total: usize,
    pub routes_ok: usize,
    pub routes_failed: usize,
    pub failures: Vec<RouteFailure>,
}

/// A single route that failed to reconcile after all retries.
#[derive(Debug)]
pub struct RouteFailure {
    pub app: String,
    pub route_id: String,
    pub error: String,
}

/// Lightweight context holding the subset of daemon state that a reconcile
/// tick reads. Built from [`AppState`] for the live loop, or constructed
/// directly in tests.
///
/// This keeps the per-tick logic testable without a full `AppState` (which
/// requires a container runtime, SQLite DB, secrets store, etc.).
#[derive(Clone)]
pub struct ReconcileContext {
    pub caddy: CaddyClient,
    /// Snapshot of app runtime states (only `Running` apps produce routes).
    pub app_states: HashMap<String, AppRuntimeState>,
    /// Snapshot of app configs (for domain lookup on the single-route path).
    pub apps: HashMap<String, AppConfig>,
    /// Server-level preview config (for TLS re-apply).
    pub preview: Option<ServerPreviewConfig>,
    /// Caddy TLS config (for preview wildcard cert re-apply).
    pub caddy_tls: Option<CaddyTlsConfig>,
    /// Server-level deploy config (for deploy-webhook route re-apply).
    pub deploy: Option<ServerDeployConfig>,
    /// The address slipd listens on (upstream for the deploy-webhook route).
    pub listen_addr: String,
    /// Resolved ACME email (top-level `[caddy] acme_email` or `[caddy.tls].email` fallback).
    pub acme_email: Option<String>,
    /// ACME CA URL override (None = production LE).
    pub acme_ca: Option<String>,
    /// Service controller for managed-service ensure (SLIP-106 Part 3).
    pub services: Option<Arc<crate::services::ServiceController>>,
}

impl ReconcileContext {
    /// Build a context from the live [`AppState`], snapshotting the
    /// lock-protected maps under short-lived read locks.
    pub async fn from_state(state: &AppState) -> Self {
        let app_states = state.app_states.read().await.clone();
        let apps = state.apps.read().await.clone();
        Self {
            caddy: state.caddy.clone(),
            app_states,
            apps,
            preview: state.config.preview.clone(),
            caddy_tls: state.config.caddy.tls.clone(),
            deploy: state.config.deploy.clone(),
            listen_addr: state.config.server.listen.to_string(),
            acme_email: crate::config::resolve_acme_email(&state.config),
            acme_ca: state.config.caddy.acme_ca.clone(),
            services: state.services.clone(),
        }
    }
}

/// Build the default backoff for a single route's retry.
///
/// 500ms min, 5s max, 3 retries, jitter, 15s total cap.
pub fn default_backoff() -> ExponentialBuilder {
    ExponentialBuilder::default()
        .with_min_delay(Duration::from_millis(500))
        .with_max_delay(Duration::from_secs(5))
        .with_max_times(3)
        .with_jitter()
        .with_total_delay(Some(Duration::from_secs(15)))
}

/// The background reconcile loop. Spawn once at startup; cancel via the
/// `shutdown` oneshot receiver.
///
/// Modeled on `preview_reaper` but with a shutdown signal + interval. The
/// first tick fires after `interval_dur` (startup reconcile already ran
/// before the loop spawns, so we don't consume the first tick eagerly).
pub async fn reconcile_loop(
    state: Arc<AppState>,
    shutdown: oneshot::Receiver<()>,
    interval_dur: Duration,
) {
    let mut ticker = interval(interval_dur);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut shutdown = shutdown;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let summary = run_reconcile(&state).await;
                if summary.routes_failed == 0 {
                    tracing::debug!(
                        routes = summary.routes_total,
                        "reconcile tick ok"
                    );
                } else {
                    tracing::warn!(
                        ok = summary.routes_ok,
                        failed = summary.routes_failed,
                        total = summary.routes_total,
                        "reconcile tick completed with partial failures"
                    );
                }
            }
            _ = &mut shutdown => {
                tracing::info!("reconcile loop shutting down");
                break;
            }
        }
    }
}

/// One reconcile tick against the live [`AppState`].
///
/// Snapshots state under short-lived read locks (dropped before any I/O),
/// re-applies infrastructure idempotently (bootstrap, deploy-webhook, TLS),
/// then re-applies each app route with retry + collect-and-continue.
pub async fn run_reconcile(state: &AppState) -> ReconcileSummary {
    let ctx = ReconcileContext::from_state(state).await;
    reconcile_tick(&ctx, &default_backoff()).await
}

/// Returns `true` if slip needs its `:443` `slip` Caddy HTTP server block.
///
/// When `[deploy].domain` is unset, `[preview]` is unset, and every configured
/// app routes exclusively via loopback `routing.listen` (or is a worker), slip
/// skips claiming `:443` so it can coexist cleanly with an existing Caddyfile
/// on `:443`.
pub fn needs_https_server(
    deploy: Option<&ServerDeployConfig>,
    preview: Option<&ServerPreviewConfig>,
    apps: &HashMap<String, AppConfig>,
) -> bool {
    if deploy
        .and_then(|d| d.domain.as_deref())
        .is_some_and(|d| !d.is_empty())
        || preview.is_some()
    {
        return true;
    }
    apps.values().any(|app| {
        app.routing
            .effective_routes()
            .iter()
            .any(|r| r.hostname.as_deref().is_some_and(|h| !h.is_empty()))
    })
}

/// One reconcile tick against an explicit [`ReconcileContext`].
///
/// This is the core per-tick logic, extracted so tests (and the chaos
/// integration test) can drive it without a full `AppState`.
pub async fn reconcile_tick(
    ctx: &ReconcileContext,
    backoff: &ExponentialBuilder,
) -> ReconcileSummary {
    // ── 0. Service ensure (SLIP-106 Part 3), before apps ───────────────────
    // Services may be dependencies of apps; ensure they converge first.
    // Bounded by half the interval, collect-and-continue.
    if let Some(ctrl) = &ctx.services {
        let svc_budget = Duration::from_secs(30);
        ctrl.ensure_all(svc_budget).await;
    }

    // ── 1. Re-apply infrastructure idempotently (collect-and-continue) ──────
    // These are cheap no-ops when the state already matches (GET-then-apply).
    // Skip claiming :443 when only loopback listen routes (or workers) exist.
    if needs_https_server(ctx.deploy.as_ref(), ctx.preview.as_ref(), &ctx.apps)
        && let Err(e) = ctx.caddy.bootstrap().await
    {
        tracing::warn!(error = %e, "reconcile: bootstrap failed (will retry next tick)");
    }

    if let Some(deploy_cfg) = &ctx.deploy
        && let Err(e) = ctx
            .caddy
            .bootstrap_deploy(
                deploy_cfg.domain.as_deref(),
                &deploy_cfg.tls,
                &ctx.listen_addr,
                ctx.acme_email.as_deref(),
                ctx.caddy_tls.as_ref(),
                ctx.acme_ca.as_deref(),
            )
            .await
    {
        tracing::warn!(error = %e, "reconcile: bootstrap_deploy failed (will retry next tick)");
    }

    if let (Some(preview_cfg), Some(tls_cfg)) = (&ctx.preview, &ctx.caddy_tls)
        && let Err(e) = ctx.caddy.configure_tls(&preview_cfg.domain, tls_cfg).await
    {
        tracing::warn!(error = %e, "reconcile: configure_tls failed (will retry next tick)");
    }

    // ── 2. Re-apply app routes with retry + collect-and-continue ────────────
    let summary = reconcile_app_routes(&ctx.caddy, &ctx.app_states, &ctx.apps, backoff).await;

    // ── 3. Re-apply per-app TLS policies (SLIP-104 Phase 3) ─────────────────
    reconcile_app_tls(&ctx.caddy, &ctx.app_states, &ctx.apps, ctx).await;

    summary
}

/// Re-apply every running app's Caddy routes, retrying each route with
/// exponential backoff. Collects failures without aborting (fixes the
/// fail-fast bug in `CaddyClient::reconcile`).
///
/// Preserves per-app route slot indices (`0..n`) for multi-route apps and
/// supports both `:443` hostname routes and loopback `routing.listen` servers.
///
/// Both the live loop ([`run_reconcile`]) and startup (see `slipd::main`)
/// call this. Each failure is logged with `app` and `route_id` tracing
/// fields and recorded in the returned [`ReconcileSummary`].
/// Collect per-route reconciliation entries for all running apps, preserving
/// each app's slot index (`0..n`).
pub(crate) fn collect_running_app_routes(
    states: &HashMap<String, AppRuntimeState>,
    app_configs: &HashMap<String, AppConfig>,
) -> Vec<(String, usize, Route)> {
    let parse_listen =
        |app_name: &str, raw: Option<&str>| -> Option<Option<std::net::SocketAddr>> {
            match raw {
                Some(l) => match crate::config::parse_loopback_listen_addr(l) {
                    Ok(addr) => Some(Some(addr)),
                    Err(e) => {
                        tracing::warn!(
                            app = %app_name,
                            listen = %l,
                            error = %e,
                            "invalid listen address, skipping route"
                        );
                        None
                    }
                },
                None => Some(None),
            }
        };

    states
        .iter()
        .filter_map(|(app_name, state)| {
            if state.status != AppStatus::Running {
                return None;
            }
            let app_routes: Vec<(String, usize, Route)> = if !state.current_routes.is_empty() {
                state
                    .current_routes
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, r)| {
                        let listen = parse_listen(app_name, r.listen.as_deref())?;
                        Some((
                            app_name.clone(),
                            idx,
                            Route {
                                hostname: r.hostname.clone(),
                                listen,
                                port: r.port,
                            },
                        ))
                    })
                    .collect()
            } else {
                let port = state.current_port?;
                let Some(config) = app_configs.get(app_name) else {
                    tracing::warn!(
                        app = %app_name,
                        "no config found for running app, skipping route reconciliation"
                    );
                    return None;
                };
                config
                    .routing
                    .effective_routes()
                    .into_iter()
                    .enumerate()
                    .filter_map(|(idx, r)| {
                        let listen = parse_listen(app_name, r.listen.as_deref())?;
                        Some((
                            app_name.clone(),
                            idx,
                            Route {
                                hostname: r.hostname.unwrap_or_default(),
                                listen,
                                port,
                            },
                        ))
                    })
                    .collect()
            };
            Some(app_routes)
        })
        .flatten()
        .collect()
}

pub async fn reconcile_app_routes(
    caddy: &CaddyClient,
    states: &HashMap<String, AppRuntimeState>,
    app_configs: &HashMap<String, AppConfig>,
    backoff: &ExponentialBuilder,
) -> ReconcileSummary {
    let routes = collect_running_app_routes(states, app_configs);

    let mut summary = ReconcileSummary {
        routes_total: routes.len(),
        ..Default::default()
    };

    if routes.is_empty() {
        tracing::debug!("no running apps to reconcile");
        return summary;
    }

    tracing::info!(route_count = routes.len(), "reconciling caddy routes");

    for (app_name, idx, route) in &routes {
        let route_id = if route.listen.is_some() {
            format!("slip-listen-{app_name}-{idx}")
        } else {
            format!("slip-{app_name}-{idx}")
        };

        let _span = tracing::info_span!(
            "reconcile_route",
            app = %app_name,
            route_id = %route_id,
        );

        match reconcile_route_with_retry(caddy, app_name, *idx, route, backoff).await {
            Ok(()) => {
                summary.routes_ok += 1;
            }
            Err(err) => {
                tracing::warn!(
                    app = %app_name,
                    route_id = %route_id,
                    error = %err,
                    "route reconcile failed after retries"
                );
                summary.routes_failed += 1;
                summary.failures.push(RouteFailure {
                    app: app_name.clone(),
                    route_id,
                    error: err,
                });
            }
        }
    }

    summary
}

/// Re-apply a single route at slot `index` with exponential backoff retry.
///
/// Uses `backon`'s `Retryable` trait on an async closure that calls
/// `set_route_at`. Returns `Err(String)` after all retries are exhausted.
async fn reconcile_route_with_retry(
    caddy: &CaddyClient,
    app_name: &str,
    index: usize,
    route: &Route,
    backoff: &ExponentialBuilder,
) -> Result<(), String> {
    let result = (|| async { caddy.set_route_at(app_name, index, route).await })
        .retry(*backoff)
        .await;
    match result {
        Ok(()) => Ok(()),
        Err(e) => Err(format!("{e}")),
    }
}

/// Re-apply per-app TLS automation policies based on routing config.
///
/// For each running app's route, resolves the effective `TlsStrategy`
/// (explicit `routing.tls` / `RouteEntry.tls` > auto-internal classification
/// for non-public absent-TLS > leave untouched for public absent-TLS) and
/// upserts the TLS policy. DNS-01 strategies are preflighted via
/// `has_dns_provider`; Tailscale strategies via `preflight_tailscale`.
///
/// Failures are logged and skipped (collect-and-continue), matching the
/// route reconcile pattern.
async fn reconcile_app_tls(
    caddy: &CaddyClient,
    states: &HashMap<String, AppRuntimeState>,
    app_configs: &HashMap<String, AppConfig>,
    ctx: &ReconcileContext,
) {
    for (app_name, state) in states {
        if state.status != AppStatus::Running {
            continue;
        }
        let Some(config) = app_configs.get(app_name) else {
            continue;
        };

        for route in config.routing.effective_routes() {
            // Loopback `listen` routes are plaintext HTTP; skip TLS policies.
            if route.listen.is_some() {
                continue;
            }
            let Some(ref host) = route.hostname else {
                continue;
            };
            if host.is_empty() {
                continue;
            }
            // Route-level tls override > routing-level tls > None (classify).
            let explicit = route.tls.or(config.routing.tls);
            let decision = crate::caddy::resolve_route_tls(host, explicit);

            match decision {
                crate::caddy::RouteTlsDecision::LeaveDefault => {
                    // Public host, no explicit TLS, leave Caddy's default.
                }
                crate::caddy::RouteTlsDecision::Apply(strategy) => {
                    let subjects = vec![host.clone()];
                    let dns_config = ctx.caddy_tls.as_ref();
                    let policy = crate::caddy::build_tls_policy(
                        &subjects,
                        strategy,
                        dns_config,
                        ctx.acme_email.as_deref(),
                        ctx.acme_ca.as_deref(),
                    );

                    // Preflight for DNS-01: check cloudflare plugin.
                    if strategy == TlsStrategy::CloudflareDns01 {
                        match caddy.has_dns_provider("cloudflare").await {
                            Ok(true) => {}
                            Ok(false) => {
                                tracing::warn!(
                                    app = %app_name,
                                    host = %host,
                                    "cloudflare DNS plugin not found in running Caddy, \
                                     DNS-01 policy NOT applied; \
                                     remedy: build a Caddy binary with the DNS plugin: \
                                     `xcaddy build --with github.com/caddy-dns/cloudflare` \
                                     and replace the system caddy binary, then restart caddy"
                                );
                                continue;
                            }
                            Err(e) => {
                                tracing::warn!(
                                    app = %app_name,
                                    host = %host,
                                    error = %e,
                                    "failed to verify cloudflare DNS plugin presence \
                                     (both GET /modules/ and caddy list-modules failed), \
                                     DNS-01 policy NOT applied; \
                                     remedy: ensure caddy is installed and reachable, \
                                     then rebuild with: \
                                     xcaddy build --with github.com/caddy-dns/cloudflare"
                                );
                                continue;
                            }
                        }
                    }

                    // Preflight for Tailscale: check prerequisites.
                    // The preflight shells out to systemctl/tailscale (blocking
                    // calls inside an async function). Run in a spawned task
                    // with tokio::time::timeout so blocking shells don't stall
                    // the reconcile executor thread (SEC-9 fix).
                    if strategy == TlsStrategy::Tailscale {
                        let runner = RealCommandRunner;
                        let caddy_clone = caddy.clone();
                        let host_clone = host.clone();
                        let preflight_handle = tokio::spawn(async move {
                            crate::tailscale::preflight_tailscale(
                                &runner,
                                &caddy_clone,
                                &host_clone,
                            )
                            .await
                        });
                        let preflight_result = tokio::time::timeout(
                            std::time::Duration::from_secs(15),
                            preflight_handle,
                        )
                        .await;
                        match preflight_result {
                            Ok(Ok(Ok(_))) => {}
                            Ok(Ok(Err(e))) => {
                                tracing::warn!(
                                    app = %app_name,
                                    host = %host,
                                    check = e.check,
                                    remedy = %e.remedy,
                                    "Tailscale preflight failed, policy not applied"
                                );
                                continue;
                            }
                            Ok(Err(e)) => {
                                tracing::warn!(
                                    app = %app_name,
                                    host = %host,
                                    error = %e,
                                    "Tailscale preflight task panicked, policy not applied"
                                );
                                continue;
                            }
                            Err(_) => {
                                tracing::warn!(
                                    app = %app_name,
                                    host = %host,
                                    "Tailscale preflight timed out (15s), policy not applied"
                                );
                                continue;
                            }
                        }
                    }

                    if let Err(e) = caddy.upsert_tls_policy(&subjects, &policy).await {
                        tracing::warn!(
                            app = %app_name,
                            host = %host,
                            strategy = %strategy,
                            error = %e,
                            "failed to upsert TLS policy (will retry next tick)"
                        );
                    }
                }
            }
        }
    }
}

/// Real command runner that shells out via `std::process::Command`.
struct RealCommandRunner;

impl CommandRunner for RealCommandRunner {
    fn run(&self, cmd: &str, args: &[&str]) -> std::io::Result<crate::doctor::CommandOutput> {
        let output = std::process::Command::new(cmd).args(args).output()?;
        Ok(crate::doctor::CommandOutput {
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            status: output.status.code().unwrap_or(-1),
        })
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::Mutex;

    type MockState = Arc<Mutex<HashMap<String, serde_json::Value>>>;

    /// Build a mock AppConfig for a single-route app with the given domain.
    fn app_config(domain: &str) -> AppConfig {
        use crate::config::{
            AppInfo, DeployConfig, HealthConfig, NetworkConfig, ResourceConfig, RoutingConfig,
        };
        AppConfig {
            app: AppInfo {
                name: "test-app".to_string(),
                image: "nginx".to_string(),
                secret: None,
                command: None,
            },
            routing: RoutingConfig {
                domain: Some(domain.to_string()),
                listen: None,
                port: Some(80),
                routes: vec![],
                tls: None,
            },
            health: HealthConfig::default(),
            deploy: DeployConfig::default(),
            env: HashMap::new(),
            env_file: None,
            resources: ResourceConfig::default(),
            security: Default::default(),
            network: NetworkConfig::default(),
            preview: None,
            volumes: vec![],
            needs: Default::default(),
        }
    }

    /// Running app state with a single route on the given port.
    fn running_state(port: u16) -> AppRuntimeState {
        AppRuntimeState {
            status: AppStatus::Running,
            current_port: Some(port),
            ..Default::default()
        }
    }

    // ── Mock Caddy (in-process axum server) ──────────────────────────────────

    async fn start_mock_caddy() -> (u16, MockState) {
        use axum::{
            Router,
            extract::{Path, State},
            http::StatusCode,
            routing::{get, post},
        };

        async fn mock_get_server(State(s): State<MockState>) -> StatusCode {
            let map = s.lock().await;
            if map.contains_key("__server__") {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        async fn mock_get_config(
            State(s): State<MockState>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            let map = s.lock().await;
            let mut servers = serde_json::Map::new();
            if let Some(server) = map.get("__server__") {
                servers.insert("slip".to_string(), server.clone());
            }
            for (k, v) in map.iter() {
                if let Some(name) = k.strip_prefix("srv:") {
                    servers.insert(name.to_string(), v.clone());
                }
            }
            if servers.is_empty() {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({"admin": {"listen": "localhost:2019"}})),
                )
            } else {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "apps": {"http": {"servers": servers}}
                    })),
                )
            }
        }

        async fn mock_load_config(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            if let Some(servers) = body
                .pointer("/apps/http/servers")
                .and_then(|v| v.as_object())
            {
                let mut map = s.lock().await;
                for (name, val) in servers {
                    let key = if name == "slip" {
                        "__server__".to_string()
                    } else {
                        format!("srv:{name}")
                    };
                    map.insert(key, val.clone());
                }
            }
            StatusCode::OK
        }

        async fn mock_get_named_server(
            State(s): State<MockState>,
            Path(name): Path<String>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            let key = if name == "slip" {
                "__server__".to_string()
            } else {
                format!("srv:{name}")
            };
            let map = s.lock().await;
            if let Some(v) = map.get(&key) {
                (StatusCode::OK, axum::Json(v.clone()))
            } else {
                (StatusCode::NOT_FOUND, axum::Json(serde_json::json!(null)))
            }
        }

        async fn mock_upsert_named_server(
            State(s): State<MockState>,
            Path(name): Path<String>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let key = if name == "slip" {
                "__server__".to_string()
            } else {
                format!("srv:{name}")
            };
            s.lock().await.insert(key, body);
            StatusCode::OK
        }

        async fn mock_delete_named_server(
            State(s): State<MockState>,
            Path(name): Path<String>,
        ) -> StatusCode {
            let key = if name == "slip" {
                "__server__".to_string()
            } else {
                format!("srv:{name}")
            };
            if s.lock().await.remove(&key).is_some() {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        async fn mock_create_server(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            map.insert("__server__".to_string(), body);
            StatusCode::OK
        }

        async fn mock_add_route(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let id = body
                .get("@id")
                .and_then(|v| v.as_str())
                .unwrap_or("__unknown__")
                .to_string();
            let mut map = s.lock().await;
            map.insert(id, body);
            StatusCode::OK
        }

        async fn mock_patch_route(
            State(s): State<MockState>,
            Path(id): Path<String>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if let std::collections::hash_map::Entry::Occupied(mut e) = map.entry(id.clone()) {
                e.insert(body);
                return StatusCode::OK;
            }
            if let Some(srv) = map.get_mut(&format!("srv:{id}")) {
                srv["routes"] = serde_json::json!([body]);
                return StatusCode::OK;
            }
            // Element-scoped PATCH on TLS policies by @id.
            if let Some(policies) = map.get_mut("__tls_policies__")
                && let Some(arr) = policies.as_array_mut()
            {
                for p in arr.iter_mut() {
                    if p.get("@id").and_then(|v| v.as_str()) == Some(&id) {
                        *p = body;
                        return StatusCode::OK;
                    }
                }
            }
            StatusCode::NOT_FOUND
        }

        async fn mock_delete_route(
            State(s): State<MockState>,
            Path(id): Path<String>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if map.remove(&id).is_some() {
                return StatusCode::OK;
            }
            // Element-scoped DELETE on TLS policies by @id.
            if let Some(policies) = map.get_mut("__tls_policies__")
                && let Some(arr) = policies.as_array_mut()
            {
                let before = arr.len();
                arr.retain(|p| p.get("@id").and_then(|v| v.as_str()) != Some(&id));
                if arr.len() < before {
                    return StatusCode::OK;
                }
            }
            StatusCode::NOT_FOUND
        }

        async fn mock_get_route(
            State(s): State<MockState>,
            Path(id): Path<String>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            let map = s.lock().await;
            if let Some(route) = map.get(&id) {
                (StatusCode::OK, axum::Json(route.clone()))
            } else {
                (StatusCode::NOT_FOUND, axum::Json(serde_json::json!(null)))
            }
        }

        async fn mock_get_tls_policies(
            State(s): State<MockState>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            let map = s.lock().await;
            if let Some(policies) = map.get("__tls_policies__") {
                (StatusCode::OK, axum::Json(policies.clone()))
            } else {
                // Real Caddy wraps the missing-intermediate traversal error
                // as HTTP 400 (not 404). The production code treats any
                // non-success GET as "absent → empty".
                (StatusCode::BAD_REQUEST, axum::Json(serde_json::json!(null)))
            }
        }

        async fn mock_add_tls_policy(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            // Real Caddy does NOT auto-create intermediate map keys for
            // POST. If the `policies` key is absent (no PUT created it
            // first), POST into the missing intermediate returns 500.
            if !map.contains_key("__tls_policies__") {
                return StatusCode::INTERNAL_SERVER_ERROR;
            }
            let policies = map
                .entry("__tls_policies__".to_string())
                .or_insert(serde_json::json!([]));
            if let Some(arr) = policies.as_array_mut() {
                arr.push(body);
            }
            StatusCode::OK
        }

        /// Create-only PUT on the policies array (409 if exists).
        async fn mock_put_tls_policies(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if map.contains_key("__tls_policies__") {
                StatusCode::CONFLICT
            } else {
                map.insert("__tls_policies__".to_string(), body);
                StatusCode::OK
            }
        }

        /// Faithful `POST /config/apps/tls/automation`, replaces the
        /// `policies` sub-key (the v0.1.0 destructive primitive).
        async fn mock_post_tls_automation(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if let Some(policies) = body.get("policies") {
                map.insert("__tls_policies__".to_string(), policies.clone());
            }
            StatusCode::OK
        }

        let state: MockState = Arc::new(Mutex::new(HashMap::new()));
        let app = Router::new()
            .route("/config/", get(mock_get_config))
            .route("/load", post(mock_load_config))
            .route(
                "/config/apps/http/servers/slip",
                get(mock_get_server).post(mock_create_server),
            )
            .route(
                "/config/apps/http/servers/{name}",
                get(mock_get_named_server)
                    .put(mock_upsert_named_server)
                    .patch(mock_upsert_named_server)
                    .delete(mock_delete_named_server),
            )
            .route(
                "/config/apps/http/servers/slip/routes",
                post(mock_add_route),
            )
            .route(
                "/id/{id}",
                get(mock_get_route)
                    .patch(mock_patch_route)
                    .delete(mock_delete_route),
            )
            .route(
                "/config/apps/tls/automation/policies",
                get(mock_get_tls_policies)
                    .post(mock_add_tls_policy)
                    .put(mock_put_tls_policies),
            )
            .route(
                "/config/apps/tls/automation",
                post(mock_post_tls_automation),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (port, state)
    }

    /// Mock Caddy where `POST .../slip/routes` (the fallback path when PATCH
    /// 404s) fails for a configurable number of calls, then succeeds.
    async fn start_mock_caddy_flaky(fail_count: u32) -> (u16, MockState, Arc<AtomicU32>) {
        use axum::{
            Router,
            extract::{Path, State},
            http::StatusCode,
            routing::{get, patch, post},
        };

        /// Combined state: (route map, fail_count, call_count)
        type FlakyState = (MockState, u32, Arc<AtomicU32>);

        async fn mock_get_server(State((s, _, _)): State<FlakyState>) -> StatusCode {
            let map = s.lock().await;
            if map.contains_key("__server__") {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        async fn mock_get_config(
            State((s, _, _)): State<FlakyState>,
        ) -> (StatusCode, axum::Json<serde_json::Value>) {
            let map = s.lock().await;
            if let Some(server) = map.get("__server__") {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({
                        "apps": {"http": {"servers": {"slip": server}}}
                    })),
                )
            } else {
                (
                    StatusCode::OK,
                    axum::Json(serde_json::json!({"admin": {"listen": "localhost:2019"}})),
                )
            }
        }

        async fn mock_load_config(
            State((s, _, _)): State<FlakyState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            if let Some(server) = body.pointer("/apps/http/servers/slip") {
                s.lock()
                    .await
                    .insert("__server__".to_string(), server.clone());
            }
            StatusCode::OK
        }

        async fn mock_create_server(
            State((s, _, _)): State<FlakyState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            map.insert("__server__".to_string(), body);
            StatusCode::OK
        }

        // Flaky add: fails (502) for the first `fail_count` calls, then 200.
        async fn mock_add_route_flaky(
            State((s, fail_count, call_count)): State<FlakyState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let n = call_count.fetch_add(1, Ordering::SeqCst);
            if n < fail_count {
                return StatusCode::BAD_GATEWAY;
            }
            let id = body
                .get("@id")
                .and_then(|v| v.as_str())
                .unwrap_or("__unknown__")
                .to_string();
            let mut map = s.lock().await;
            map.insert(id, body);
            StatusCode::OK
        }

        async fn mock_patch_route(
            State((s, _, _)): State<FlakyState>,
            Path(id): Path<String>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if let std::collections::hash_map::Entry::Occupied(mut e) = map.entry(id) {
                e.insert(body);
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        async fn mock_delete_route(
            State((s, _, _)): State<FlakyState>,
            Path(id): Path<String>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if map.remove(&id).is_some() {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        let state: MockState = Arc::new(Mutex::new(HashMap::new()));
        let call_count = Arc::new(AtomicU32::new(0));
        let app = Router::new()
            .route("/config/", get(mock_get_config))
            .route("/load", post(mock_load_config))
            .route(
                "/config/apps/http/servers/slip",
                get(mock_get_server).post(mock_create_server),
            )
            .route(
                "/config/apps/http/servers/slip/routes",
                post(mock_add_route_flaky),
            )
            .route(
                "/id/{id}",
                patch(mock_patch_route).delete(mock_delete_route),
            )
            .with_state((state.clone(), fail_count, call_count.clone()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (port, state, call_count)
    }

    // ── Tests ────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn reconcile_reapplies_routes_after_drift() {
        let (port, state) = start_mock_caddy().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        let mut apps = HashMap::new();
        apps.insert("test-app".to_string(), app_config("test.example.com"));
        let mut states = HashMap::new();
        states.insert("test-app".to_string(), running_state(8080));

        let backoff = default_backoff();
        let summary = reconcile_app_routes(&caddy, &states, &apps, &backoff).await;
        assert_eq!(summary.routes_total, 1);
        assert_eq!(summary.routes_failed, 0);

        // Route exists.
        {
            let map = state.lock().await;
            assert!(map.contains_key("slip-test-app-0"));
        }

        // Simulate drift: delete the route.
        caddy.remove_routes("test-app", 1).await.unwrap();
        {
            let map = state.lock().await;
            assert!(!map.contains_key("slip-test-app-0"));
        }

        // Reconcile again, route should be restored.
        let summary2 = reconcile_app_routes(&caddy, &states, &apps, &backoff).await;
        assert_eq!(summary2.routes_failed, 0);
        let map = state.lock().await;
        assert!(
            map.contains_key("slip-test-app-0"),
            "route should be restored after drift"
        );
    }

    #[tokio::test]
    async fn reconcile_continues_on_partial_failure() {
        // Use the flaky mock with a high fail_count so routes always fail.
        let (port, _state, _calls) = start_mock_caddy_flaky(1000).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        // Two apps; both will fail (502). Assert we collect both failures
        // rather than aborting on the first.
        let mut apps = HashMap::new();
        apps.insert("app-a".to_string(), app_config("a.example.com"));
        apps.insert("app-b".to_string(), app_config("b.example.com"));
        let mut states = HashMap::new();
        states.insert("app-a".to_string(), running_state(8080));
        states.insert("app-b".to_string(), running_state(8081));

        // Short backoff so the test is fast.
        let backoff = ExponentialBuilder::default()
            .with_min_delay(Duration::from_millis(1))
            .with_max_times(1);

        let summary = reconcile_app_routes(&caddy, &states, &apps, &backoff).await;
        assert_eq!(summary.routes_total, 2);
        assert_eq!(summary.routes_failed, 2, "both routes should fail");
        assert_eq!(summary.routes_ok, 0);
        assert_eq!(
            summary.failures.len(),
            2,
            "both failures collected (no fail-fast)"
        );
        // Each failure carries app + route_id.
        let apps_failed: Vec<&str> = summary.failures.iter().map(|f| f.app.as_str()).collect();
        assert!(apps_failed.contains(&"app-a"));
        assert!(apps_failed.contains(&"app-b"));
    }

    #[tokio::test]
    async fn reconcile_retries_then_succeeds() {
        // Fail the first 2 attempts, then succeed on the 3rd.
        let (port, state, calls) = start_mock_caddy_flaky(2).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        let mut apps = HashMap::new();
        apps.insert("test-app".to_string(), app_config("test.example.com"));
        let mut states = HashMap::new();
        states.insert("test-app".to_string(), running_state(8080));

        // Short backoff so the test is fast; allow up to 3 retries.
        let backoff = ExponentialBuilder::default()
            .with_min_delay(Duration::from_millis(1))
            .with_max_delay(Duration::from_millis(10))
            .with_max_times(3);

        let summary = reconcile_app_routes(&caddy, &states, &apps, &backoff).await;
        assert_eq!(summary.routes_total, 1);
        assert_eq!(
            summary.routes_failed, 0,
            "route should succeed after retries"
        );
        assert_eq!(summary.routes_ok, 1);

        // Route exists in mock state.
        let map = state.lock().await;
        assert!(map.contains_key("slip-test-app-0"));

        // The flaky handler was called 3 times (2 failures + 1 success).
        assert!(calls.load(Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    async fn reconcile_reapplies_deploy_webhook() {
        let (port, _state) = start_mock_caddy().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        // Configure deploy-webhook via bootstrap_deploy.
        caddy
            .bootstrap_deploy(
                Some("deploy.example.com"),
                &TlsStrategy::Internal,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .unwrap();

        // Build a context with the deploy config so reconcile_tick re-applies it.
        let ctx = ReconcileContext {
            caddy: caddy.clone(),
            app_states: HashMap::new(),
            apps: HashMap::new(),
            preview: None,
            caddy_tls: None,
            deploy: Some(ServerDeployConfig {
                domain: Some("deploy.example.com".to_string()),
                tls: TlsStrategy::Internal,
                ..Default::default()
            }),
            listen_addr: "127.0.0.1:7890".to_string(),
            acme_email: None,
            acme_ca: None,
            services: None,
        };

        // Verify the webhook route exists after bootstrap_deploy.
        let http = reqwest::Client::new();
        let resp = http
            .get(format!("http://127.0.0.1:{port}/id/slip-deploy-webhook"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "deploy-webhook route should exist after bootstrap"
        );

        // Simulate Caddy restart wiping the route: delete it directly by id.
        let del = http
            .delete(format!("http://127.0.0.1:{port}/id/slip-deploy-webhook"))
            .send()
            .await
            .unwrap();
        assert!(del.status().is_success(), "delete should succeed");
        let resp2 = http
            .get(format!("http://127.0.0.1:{port}/id/slip-deploy-webhook"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp2.status(),
            404,
            "deploy-webhook route gone after delete"
        );

        // Run a reconcile tick, it should re-apply the deploy-webhook route.
        let backoff = default_backoff();
        reconcile_tick(&ctx, &backoff).await;

        let resp3 = http
            .get(format!("http://127.0.0.1:{port}/id/slip-deploy-webhook"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp3.status(),
            200,
            "deploy-webhook route should be restored by reconcile_tick"
        );
    }

    #[tokio::test]
    async fn reconcile_loop_shuts_down_on_signal() {
        // Use a mock caddy so the loop's first tick doesn't error out.
        let (port, _state) = start_mock_caddy().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        // Build a minimal AppState-like context. We can't easily construct a
        // full AppState in a unit test, so we test reconcile_loop's shutdown
        // behavior via a lightweight wrapper: spawn a loop that ticks every
        // 100ms and send the shutdown signal.
        //
        // Since reconcile_loop needs Arc<AppState>, we instead verify the
        // shutdown-select pattern directly with a no-op body.
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let mut ticker = interval(Duration::from_millis(100));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut shutdown = rx;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        // no-op tick
                    }
                    _ = &mut shutdown => {
                        break;
                    }
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(()).unwrap();

        let result = tokio::time::timeout(Duration::from_secs(1), handle).await;
        assert!(result.is_ok(), "loop should shut down within 1s of signal");
    }

    #[tokio::test]
    async fn reconcile_app_routes_logs_app_and_route_id_on_failure() {
        // The summary's RouteFailure must carry app + route_id.
        let (port, _state, _calls) = start_mock_caddy_flaky(1000).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        let mut apps = HashMap::new();
        apps.insert("myapp".to_string(), app_config("myapp.example.com"));
        let mut states = HashMap::new();
        states.insert("myapp".to_string(), running_state(8080));

        let backoff = ExponentialBuilder::default()
            .with_min_delay(Duration::from_millis(1))
            .with_max_times(0); // no retries, fail immediately

        let summary = reconcile_app_routes(&caddy, &states, &apps, &backoff).await;
        assert_eq!(summary.failures.len(), 1);
        let f = &summary.failures[0];
        assert_eq!(f.app, "myapp");
        assert_eq!(f.route_id, "slip-myapp-0");
        assert!(
            !f.error.is_empty(),
            "failure error message should be non-empty"
        );
    }

    // ── SLIP-125: foreign TLS policy preservation across reconcile cycles ──

    /// A foreign DNS-01 policy no `slip-tls-*` `@id`).
    fn foreign_dns01_policy() -> serde_json::Value {
        serde_json::json!({
            "subjects": ["api.example.com"],
            "issuers": [{
                "module": "acme",
                "ca": "https://acme-v02.api.letsencrypt.org/directory",
                "challenges": {
                    "dns": {
                        "provider": {"name": "cloudflare", "api_token": "{env.CF_TOKEN}"}
                    }
                }
            }]
        })
    }

    /// A foreign Tailscale `get_certificate` policy.
    fn foreign_tailscale_policy() -> serde_json::Value {
        serde_json::json!({
            "subjects": ["arrakeen.abyssinian-lime.ts.net"],
            "get_certificate": [{"via": "tailscale"}]
        })
    }

    /// Snapshot the current `__tls_policies__` array from the mock.
    async fn snapshot_policies(state: &MockState) -> Vec<serde_json::Value> {
        state
            .lock()
            .await
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .cloned()
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn reconcile_preserves_foreign_tls_policies_across_two_cycles() {
        // Pre-seed Caddy with foreign DNS-01 + Tailscale policies, then run
        // two reconcile ticks. The foreign policies must survive both
        // cycles byte-for-byte; Slip's own policies must converge and stay
        // stable (no duplicates).
        let (port, state) = start_mock_caddy().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        // Seed foreign policies.
        let foreign_dns01 = foreign_dns01_policy();
        let foreign_ts = foreign_tailscale_policy();
        state.lock().await.insert(
            "__tls_policies__".to_string(),
            serde_json::json!([foreign_dns01.clone(), foreign_ts.clone()]),
        );

        // Build a context with a deploy config (Internal TLS) so reconcile
        // re-applies the deploy policy each tick.
        let ctx = ReconcileContext {
            caddy: caddy.clone(),
            app_states: HashMap::new(),
            apps: HashMap::new(),
            preview: None,
            caddy_tls: None,
            deploy: Some(ServerDeployConfig {
                domain: Some("deploy.example.com".to_string()),
                tls: TlsStrategy::Internal,
                ..Default::default()
            }),
            listen_addr: "127.0.0.1:7890".to_string(),
            acme_email: None,
            acme_ca: None,
            services: None,
        };
        let backoff = default_backoff();

        // ── Cycle 1 ──
        reconcile_tick(&ctx, &backoff).await;
        let after_1 = snapshot_policies(&state).await;
        assert_eq!(after_1.len(), 3, "2 foreign + 1 slip after cycle 1");
        // Foreign policies unchanged in order.
        assert_eq!(&after_1[0], &foreign_dns01, "DNS-01 survives cycle 1");
        assert_eq!(&after_1[1], &foreign_ts, "Tailscale survives cycle 1");
        assert_eq!(
            after_1[2]["@id"].as_str(),
            Some("slip-tls-deploy.example.com"),
            "Slip policy converged in cycle 1"
        );

        // ── Cycle 2 ──
        reconcile_tick(&ctx, &backoff).await;
        let after_2 = snapshot_policies(&state).await;
        assert_eq!(
            after_2.len(),
            3,
            "no new duplicates after cycle 2, Slip policies converge idempotently"
        );
        assert_eq!(&after_2[0], &foreign_dns01, "DNS-01 survives cycle 2");
        assert_eq!(&after_2[1], &foreign_ts, "Tailscale survives cycle 2");
        assert_eq!(
            after_2[2]["@id"].as_str(),
            Some("slip-tls-deploy.example.com"),
            "Slip policy stable across cycle 2"
        );
        assert_eq!(
            after_2[2]["issuers"][0]["module"].as_str(),
            Some("internal"),
            "Slip policy body stable across cycle 2"
        );
    }

    #[tokio::test]
    async fn reconcile_preserves_deploy_tailscale_policy_across_cycles() {
        // `[deploy] tls = "tailscale"`: the deploy-ingress Tailscale policy
        // is Slip-owned (`slip-tls-<ts-host>`). It must remain present and
        // stable across reconcile cycles, another app's reconciliation
        // cannot remove it. A foreign policy for a different subject must
        // also survive.
        let (port, state) = start_mock_caddy().await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        // Seed a foreign DNS-01 policy (different subject).
        let foreign_dns01 = foreign_dns01_policy();
        state.lock().await.insert(
            "__tls_policies__".to_string(),
            serde_json::json!([foreign_dns01.clone()]),
        );

        let deploy_host = "arrakeen.abyssinian-lime.ts.net";
        let ctx = ReconcileContext {
            caddy: caddy.clone(),
            app_states: HashMap::new(),
            apps: HashMap::new(),
            preview: None,
            caddy_tls: None,
            deploy: Some(ServerDeployConfig {
                domain: Some(deploy_host.to_string()),
                tls: TlsStrategy::Tailscale,
                ..Default::default()
            }),
            listen_addr: "127.0.0.1:7890".to_string(),
            acme_email: None,
            acme_ca: None,
            services: None,
        };
        let backoff = default_backoff();

        // ── Cycle 1 ──
        reconcile_tick(&ctx, &backoff).await;
        let after_1 = snapshot_policies(&state).await;
        assert_eq!(after_1.len(), 2, "foreign + tailscale deploy");
        assert_eq!(&after_1[0], &foreign_dns01, "foreign DNS-01 preserved");
        assert_eq!(
            after_1[1]["@id"].as_str(),
            Some("slip-tls-arrakeen.abyssinian-lime.ts.net"),
            "Tailscale deploy policy carries stable @id"
        );
        assert_eq!(
            after_1[1]["get_certificate"][0]["via"].as_str(),
            Some("tailscale"),
            "Tailscale get_certificate remains present"
        );

        // ── Cycle 2 ──
        reconcile_tick(&ctx, &backoff).await;
        let after_2 = snapshot_policies(&state).await;
        assert_eq!(after_2.len(), 2, "no duplicates after cycle 2");
        assert_eq!(&after_2[0], &foreign_dns01, "foreign still preserved");
        assert_eq!(
            after_2[1]["get_certificate"][0]["via"].as_str(),
            Some("tailscale"),
            "Tailscale get_certificate still present after cycle 2"
        );
        assert!(
            after_2[1].get("issuers").is_none(),
            "Tailscale policy still has no issuers after cycle 2"
        );
    }

    #[tokio::test]
    async fn reconcile_loopback_routes_preserves_indices_and_skips_tls_and_443_bootstrap() {
        let (port, mock_state) = start_mock_caddy().await;
        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let mut cfg = app_config("unused");
        cfg.app.name = "loopapp".to_string();
        cfg.routing = crate::config::RoutingConfig {
            domain: None,
            listen: None,
            port: None,
            routes: vec![
                crate::config::RouteEntry {
                    hostname: None,
                    listen: Some("127.0.0.1:14889".to_string()),
                    port: Some(3000),
                    tls: None,
                },
                crate::config::RouteEntry {
                    hostname: None,
                    listen: Some("[::1]:14890".to_string()),
                    port: Some(3001),
                    tls: None,
                },
            ],
            tls: None,
        };
        let mut apps = HashMap::new();
        apps.insert("loopapp".to_string(), cfg);

        let mut app_states = HashMap::new();
        app_states.insert(
            "loopapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_port: Some(41000),
                current_routes: vec![
                    crate::deploy::RouteState {
                        hostname: String::new(),
                        listen: Some("127.0.0.1:14889".to_string()),
                        port: 41000,
                    },
                    crate::deploy::RouteState {
                        hostname: String::new(),
                        listen: Some("[::1]:14890".to_string()),
                        port: 41001,
                    },
                ],
                ..Default::default()
            },
        );

        let ctx = ReconcileContext {
            caddy,
            app_states,
            apps,
            preview: None,
            caddy_tls: None,
            deploy: None,
            listen_addr: "127.0.0.1:7890".to_string(),
            acme_email: None,
            acme_ca: None,
            services: None,
        };

        let summary = reconcile_tick(&ctx, &default_backoff()).await;
        assert_eq!(summary.routes_total, 2);
        assert_eq!(summary.routes_ok, 2);
        assert_eq!(summary.routes_failed, 0);

        let map = mock_state.lock().await;
        assert!(
            !map.contains_key("__server__"),
            "reconcile must skip :443 bootstrap when only loopback routes exist"
        );
        assert!(
            !map.contains_key("__tls_policies__"),
            "reconcile_app_tls must never emit TLS policies for loopback routes"
        );
        assert_eq!(
            map["srv:slip-listen-loopapp-0"]["listen"],
            serde_json::json!(["127.0.0.1:14889"])
        );
        assert_eq!(
            map["srv:slip-listen-loopapp-0"]["automatic_https"]["disable"],
            serde_json::json!(true)
        );
        assert_eq!(
            map["srv:slip-listen-loopapp-1"]["listen"],
            serde_json::json!(["[::1]:14890"])
        );
    }
}
