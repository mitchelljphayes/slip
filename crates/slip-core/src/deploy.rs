//! Deploy orchestrator — the state machine that coordinates a full blue-green deploy.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::api::AppState;
use crate::caddy::ReverseProxy;
use crate::config::{AppConfig, SlipConfig};
use crate::db::Db;
use crate::error::HealthError;
use crate::health::HealthCheck;
use crate::runtime::{ContainerStartOptions, OneShotResult, OneShotSpec, RuntimeBackend};
use crate::state;

/// Format a [`HealthError`] into a SLIP-91 terminal-tagged reason string.
///
/// - `UnexpectedStatus` → `[health_unexpected_status] health check failed:
///   expected {expected}, got {actual} at {url} after {attempts} attempts`.
///   Carries no response bodies or headers (SLIP-103 D6).
/// - `Unhealthy` → `[health_check_failed] health check failed: {e}` (existing
///   behavior — transport/timeout failures, no response ever received).
///
/// Exit code stays 5 (`output::DEPLOY_FAILED`).
pub fn format_health_reason(e: &HealthError) -> String {
    match e {
        HealthError::UnexpectedStatus {
            expected,
            actual,
            url,
            attempts,
        } => format!(
            "[health_unexpected_status] health check failed: expected {expected}, \
             got {actual} at {url} after {attempts} attempts"
        ),
        HealthError::Unhealthy { .. } => {
            format!("[health_check_failed] health check failed: {e}")
        }
    }
}

// ─── Status types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployStatus {
    Accepted,
    Pulling,
    /// Extracting and merging repo config from the image.
    Configuring,
    /// Running the one-shot pre-swap deploy hook.
    RunningHook,
    Starting,
    HealthChecking,
    Switching,
    /// Recreate: stopping old container (downtime begins).
    StoppingOld,
    /// Recreate: removing Caddy route during downtime.
    RemovingRoute,
    /// Recreate: rollback — restarting old container.
    RestartingOld,
    Completed,
    Failed,
}

impl<'de> serde::Deserialize<'de> for DeployStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "accepted" => Ok(Self::Accepted),
            "pulling" => Ok(Self::Pulling),
            "configuring" => Ok(Self::Configuring),
            "running_hook" => Ok(Self::RunningHook),
            "starting" => Ok(Self::Starting),
            "health_checking" => Ok(Self::HealthChecking),
            "switching" => Ok(Self::Switching),
            "stopping_old" => Ok(Self::StoppingOld),
            "removing_route" => Ok(Self::RemovingRoute),
            "restarting_old" => Ok(Self::RestartingOld),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            // Unknown variants from older persisted state map to Failed
            _ => Ok(Self::Failed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerSource {
    Webhook,
    Cli,
    Rollback,
}

// ─── Deploy context ───────────────────────────────────────────────────────────

/// All data describing a single deploy attempt.
#[derive(Debug, Clone, Serialize)]
pub struct DeployContext {
    pub id: String,
    pub app: String,
    pub image: String,
    pub tag: String,
    /// Optional per-container image overrides: container_name → full image reference.
    #[serde(default)]
    pub images: HashMap<String, String>,
    pub status: DeployStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub triggered_by: TriggerSource,
    pub new_container_id: Option<String>,
    pub new_port: Option<u16>,
    /// Pod name created during pod deploys (None for container deploys).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_pod_name: Option<String>,
    /// Path to the rendered manifest written during pod deploys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_manifest_path: Option<PathBuf>,
    /// Set when rollback cannot restore the previous workload or its routes.
    #[serde(default)]
    pub rollback_failed: bool,
}

impl DeployContext {
    pub fn new(
        id: String,
        app: String,
        image: String,
        tag: String,
        triggered_by: TriggerSource,
    ) -> Self {
        Self {
            id,
            app,
            image,
            tag,
            images: HashMap::new(),
            status: DeployStatus::Accepted,
            started_at: Utc::now(),
            finished_at: None,
            error: None,
            triggered_by,
            new_container_id: None,
            new_port: None,
            new_pod_name: None,
            new_manifest_path: None,
            rollback_failed: false,
        }
    }

    /// Mark the deploy as failed, recording the error message and finish time.
    pub fn fail(&mut self, error: &str) {
        self.status = DeployStatus::Failed;
        self.finished_at = Some(Utc::now());
        self.error = Some(error.to_string());
        tracing::error!(
            deploy_id = %self.id,
            app = %self.app,
            error = error,
            "deploy failed"
        );
    }
}

// ─── Timeout resolution ────────────────────────────────────────────────────────

/// Resolve the effective deploy timeout for a production deploy.
///
/// Resolution order:
/// 1. Per-app `DeployConfig.timeout` (if `Some`)
/// 2. Server-level `[deploy].timeout` (if `Some`)
/// 3. Hardcoded default of 10 minutes
pub(crate) fn resolve_deploy_timeout(
    config: &crate::config::SlipConfig,
    app_config: &crate::config::DeployConfig,
) -> std::time::Duration {
    app_config
        .timeout
        .or_else(|| config.deploy.as_ref().map(|d| d.timeout))
        .unwrap_or_else(|| std::time::Duration::from_secs(600))
}

/// Resolve the effective deploy timeout for a preview deploy.
///
/// Resolution order:
/// 1. Per-app `DeployConfig.timeout` (if `Some`)
/// 2. Server-level `[deploy].preview_timeout` (if `Some`)
/// 3. Hardcoded default of 10 minutes
pub(crate) fn resolve_preview_timeout(
    config: &crate::config::SlipConfig,
    app_config: &crate::config::DeployConfig,
) -> std::time::Duration {
    app_config
        .timeout
        .or_else(|| config.deploy.as_ref().map(|d| d.preview_timeout))
        .unwrap_or_else(|| std::time::Duration::from_secs(600))
}

/// Format a duration for error messages, e.g. "10m0s".
pub(crate) fn format_duration(dur: std::time::Duration) -> String {
    let total_secs = dur.as_secs();
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    format!("{mins}m{secs}s")
}

// ─── App runtime state
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteState {
    pub hostname: String,
    pub listen: Option<String>,
    pub port: u16,
}

/// Convert a resolved hostname/listen target and host port into a Caddy `Route`
/// and matching `RouteState`.
fn build_caddy_route(
    hostname: Option<&str>,
    listen: Option<&str>,
    host_port: u16,
) -> Result<(crate::caddy::Route, RouteState), String> {
    if let Some(listen_str) = listen.filter(|l| !l.is_empty()) {
        let addr =
            crate::config::parse_loopback_listen_addr(listen_str).map_err(|e| e.to_string())?;
        Ok((
            crate::caddy::Route::listen(addr, host_port),
            RouteState {
                hostname: String::new(),
                listen: Some(addr.to_string()),
                port: host_port,
            },
        ))
    } else {
        let host = hostname.unwrap_or_default().to_string();
        Ok((
            crate::caddy::Route::hostname(host.clone(), host_port),
            RouteState {
                hostname: host,
                listen: None,
                port: host_port,
            },
        ))
    }
}

/// Build the Caddy routes and corresponding `RouteState` list for a container deploy.
fn build_container_routes(
    effective_config: &AppConfig,
    merged: &Option<crate::merge::MergedConfig>,
    host_port: u16,
) -> Result<(Vec<crate::caddy::Route>, Vec<RouteState>), String> {
    let mut caddy_routes = Vec::new();
    let mut route_states = Vec::new();

    if let Some(m) = merged {
        for r in &m.routes {
            if r.kind == "worker" {
                continue;
            }
            let (cr, rs) =
                build_caddy_route(r.hostname.as_deref(), r.listen.as_deref(), host_port)?;
            caddy_routes.push(cr);
            route_states.push(rs);
        }
    } else {
        for r in effective_config.routing.effective_routes() {
            let (cr, rs) =
                build_caddy_route(r.hostname.as_deref(), r.listen.as_deref(), host_port)?;
            caddy_routes.push(cr);
            route_states.push(rs);
        }
    }

    Ok((caddy_routes, route_states))
}

/// Resolve the container port for single-container deploys (`merged.routes`,
/// `[[routing.routes]]`, or flat `[routing] port`).
fn resolve_container_port(
    effective_config: &AppConfig,
    merged: &Option<crate::merge::MergedConfig>,
    is_worker: bool,
) -> u16 {
    if is_worker {
        return 0;
    }
    merged
        .as_ref()
        .and_then(|m| {
            m.routes
                .iter()
                .find(|r| r.kind != "worker" && r.port > 0)
                .map(|r| r.port)
        })
        .or_else(|| {
            effective_config
                .routing
                .routes
                .iter()
                .find_map(|r| r.port.filter(|&p| p > 0))
        })
        .or(effective_config.routing.port)
        .unwrap_or(0)
}

/// Runtime state for a single deployed app (current/previous container, port, etc.).
#[derive(Debug, Clone, Default)]
pub struct AppRuntimeState {
    pub status: AppStatus,
    pub current_tag: Option<String>,
    pub previous_tag: Option<String>,
    pub current_container_id: Option<String>,
    pub previous_container_id: Option<String>,
    pub current_port: Option<u16>,
    /// All current routes for this app (multi-route support).
    pub current_routes: Vec<RouteState>,
    pub deployed_at: Option<DateTime<Utc>>,
    pub deploy_id: Option<String>,
    /// Current pod name (for pod-mode deploys).
    pub current_pod_name: Option<String>,
    /// Path to the rendered manifest for the current pod (for pod-mode deploys).
    pub current_manifest_path: Option<PathBuf>,
    /// App kind: "container", "pod", or "worker".
    pub kind: Option<String>,
    /// The last applied config JSON (from `slip apply`), for drift detection.
    /// `None` when no apply has been recorded. Not serialized (only persisted
    /// via `PersistedAppState`).
    pub last_applied: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub enum AppStatus {
    #[default]
    NotDeployed,
    Running,
    Deploying,
    Failed,
}

// ─── Shared deploy state (subset of AppState) ────────────────────────────────

/// The parts of [`AppState`] that the deploy orchestrator needs, extracted so
/// the inner function can be tested with mock dependencies.
pub(crate) struct DeploySharedState<'a> {
    pub config: &'a SlipConfig,
    pub apps: &'a RwLock<HashMap<String, AppConfig>>,
    pub app_states: &'a RwLock<HashMap<String, AppRuntimeState>>,
    pub deploys: &'a DashMap<String, DeployContext>,
    /// Persistent deploy-history database. `Db` is `Arc`-backed, so cloning is cheap.
    pub db: Db,
    /// Merged registry table (TOML + store creds), built fresh per-deploy so
    /// `slip registry login` takes effect without a daemon restart. Resolved
    /// per-image at each pull via [`crate::registry::resolve_registry_credential`].
    pub registries: Vec<crate::registry::ResolvedRegistry>,
    pub secrets_store: Option<&'a crate::secrets::SecretsStore>,
    pub services: Option<&'a crate::services::ServiceController>,
    /// Tracks the running one-shot hook container ID so an outer deploy timeout
    /// can stop and remove it if the rollout is cancelled mid-flight.
    pub active_hook_container: Arc<std::sync::Mutex<Option<String>>>,
}

// ─── Core orchestrator ────────────────────────────────────────────────────────

/// Execute a full blue-green deploy.
///
/// This function is designed to be called inside a `tokio::spawn`. It drives
/// the deploy state machine through: Pull → Start → Health Check → Switch →
/// Drain Old → Complete (or Fail at any step).
///
/// The deploy deadline covers the rollout through the proxy switch. Recovery
/// and retirement run separately while the caller still holds the deploy lock.
pub async fn execute_deploy(state: Arc<AppState>, mut ctx: DeployContext) {
    let shared = DeploySharedState {
        config: &state.config,
        apps: &state.apps,
        app_states: &state.app_states,
        deploys: &state.deploys,
        db: state.db.clone(),
        registries: crate::registry::merged_registry_table(&state.config, &state.secrets_store),
        secrets_store: Some(&state.secrets_store),
        services: state.services.as_deref(),
        active_hook_container: Arc::new(std::sync::Mutex::new(None)),
    };

    execute_deploy_inner(
        shared,
        state.runtime.as_ref(),
        &state.caddy,
        &state.health,
        &mut ctx,
    )
    .await;
}

async fn check_new_worker(
    runtime: &dyn RuntimeBackend,
    id: &str,
) -> Result<bool, crate::error::RuntimeError> {
    // Give immediate exits time to surface. Check restart history too, since
    // the next process may already be running when we inspect it.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    runtime.worker_started_cleanly(id).await
}

async fn image_config(
    runtime: &dyn RuntimeBackend,
    image: &str,
    tag: &str,
    server: &AppConfig,
) -> Result<Option<crate::merge::MergedConfig>, String> {
    let bytes = match runtime.extract_file(image, tag, "/slip/slip.toml").await {
        Ok(Some(bytes)) => bytes,
        Ok(None) | Err(crate::error::RuntimeError::Unsupported(_)) => return Ok(None),
        Err(e) => {
            return Err(format!(
                "[config_extract_failed] failed to extract config from image: {e}"
            ));
        }
    };
    let repo = crate::repo_config::parse_repo_config(&bytes)
        .map_err(|e| format!("[config_parse_failed] failed to parse repo config: {e}"))?;
    if repo.app.name != server.app.name {
        return Err(format!(
            "[config_mismatch] repo config app name '{}' does not match deploy app '{}'",
            repo.app.name, server.app.name
        ));
    }
    crate::merge::merge_config(server, &repo)
        .map(Some)
        .map_err(|e| format!("[config_merge_failed] config merge failed: {e}"))
}

struct RecreateRecovery {
    server: AppConfig,
    env: Vec<String>,
    stop_confirmed: bool,
}

pub(crate) async fn execute_deploy_inner(
    shared: DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    caddy: &dyn ReverseProxy,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
) {
    let timeout_dur = shared
        .apps
        .read()
        .await
        .get(&ctx.app)
        .map(|cfg| resolve_deploy_timeout(shared.config, &cfg.deploy))
        .unwrap_or_else(|| std::time::Duration::from_secs(600));
    let previous = shared
        .app_states
        .read()
        .await
        .get(&ctx.app)
        .cloned()
        .unwrap_or_default();
    let mut plan = RolloutPlan {
        old_route_count: previous
            .current_routes
            .len()
            .max(usize::from(previous.current_port.is_some())),
        ..Default::default()
    };
    let result = tokio::time::timeout(
        timeout_dur,
        rollout(
            &shared,
            runtime,
            caddy,
            health,
            ctx,
            &mut plan,
            async |binding: &crate::config::EnvironmentBinding| {
                crate::onepassword::read(&binding.environment, &binding.keys).await
            },
        ),
    )
    .await;

    // Never remove a workload identified as both serving and candidate.
    let same_container = previous.current_container_id == ctx.new_container_id;
    let same_manifest = previous.current_manifest_path == ctx.new_manifest_path;
    if result.is_err() {
        let msg = if ctx.status == DeployStatus::RunningHook {
            format!(
                "[hook_timeout] deploy timed out after {} while running pre_swap hook",
                format_duration(timeout_dur)
            )
        } else {
            format!(
                "[health_check_timeout] deploy timed out after {} during {:?}",
                format_duration(timeout_dur),
                ctx.status
            )
        };
        ctx.fail(&msg);

        // Clean up any orphaned hook container that was still running when the
        // deploy timeout cancelled the rollout.
        let hook = shared
            .active_hook_container
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(id) = hook {
            tracing::warn!(
                container = %id,
                app = %ctx.app,
                "deploy timed out; cleaning up orphaned pre_swap hook container"
            );
            remove_workload(
                runtime,
                &ctx.app,
                Some(&id),
                None,
                std::time::Duration::ZERO,
                timeout_dur,
            )
            .await;
        }
    }
    if ctx.status != DeployStatus::Failed {
        // No cancellation point between the proxy switch and leaving the
        // timeout. Only the previous workload is eligible for retirement.
        let snapshot = {
            let mut states = shared.app_states.write().await;
            let app = states.entry(ctx.app.clone()).or_default();
            app.previous_tag = app.current_tag.take();
            app.previous_container_id = app.current_container_id.take();
            app.current_tag = Some(ctx.tag.clone());
            app.current_container_id = ctx.new_container_id.clone();
            app.current_port = ctx.new_port;
            app.current_routes = plan.routes;
            app.current_pod_name = ctx.new_pod_name.clone();
            app.current_manifest_path = ctx.new_manifest_path.clone();
            app.deployed_at = Some(Utc::now());
            app.deploy_id = Some(ctx.id.clone());
            app.status = AppStatus::Running;
            app.kind = plan.kind;
            app.clone()
        };
        if let Err(e) = state::save_app_state(
            &shared.config.storage.path.join("state"),
            &ctx.app,
            &snapshot,
        ) {
            ctx.fail(&format!("[state_save_failed] new workload is live but state could not be saved: {e}; check storage before restarting"));
            record_deploy(&shared, ctx);
            return;
        }
        // Slot cleanup is post-switch. A stalled proxy must never send the
        // serving workload through candidate cleanup.
        if !snapshot.current_routes.is_empty()
            && plan.old_route_count > snapshot.current_routes.len()
        {
            let prune = caddy.remove_route_range(
                &ctx.app,
                snapshot.current_routes.len(),
                plan.old_route_count,
            );
            if !matches!(tokio::time::timeout(timeout_dur, prune).await, Ok(Ok(()))) {
                ctx.fail("[route_cleanup_failed] new workload is live; check obsolete proxy routes before retiring the old workload");
                record_deploy(&shared, ctx);
                return;
            }
        }
        remove_workload(
            runtime,
            &ctx.app,
            previous
                .current_container_id
                .as_deref()
                .filter(|_| !same_container),
            previous
                .current_manifest_path
                .as_deref()
                .filter(|_| !same_manifest),
            plan.drain,
            timeout_dur,
        )
        .await;
        // Clients use completion to check that only the replacement is running.
        // Drain outside the rollout deadline, but inside the deploy lifecycle.
        ctx.status = DeployStatus::Completed;
        ctx.finished_at = Some(Utc::now());
        record_deploy(&shared, ctx);
        return;
    }
    // A cancelled proxy write may already have reached Caddy. Restore the
    // actual old targets, including distinct per-container pod ports.
    if plan.switch_attempted && plan.recovery.is_none() && !previous.current_routes.is_empty() {
        let restore = restore_routes(caddy, &ctx.app, &previous.current_routes);
        if !matches!(tokio::time::timeout(timeout_dur, restore).await, Ok(Ok(()))) {
            ctx.rollback_failed = true;
            ctx.fail(&format!(
                "{}; [rollback_failed] could not confirm previous proxy routes",
                ctx.error.as_deref().unwrap_or_default()
            ));
        }
    }
    let candidate_manifest = ctx.new_manifest_path.as_deref().filter(|_| !same_manifest);
    if remove_workload(
        runtime,
        &ctx.app,
        ctx.new_container_id.as_deref().filter(|_| !same_container),
        candidate_manifest,
        std::time::Duration::ZERO,
        timeout_dur,
    )
    .await
        && let Some(path) = candidate_manifest
        && let Err(e) = std::fs::remove_file(path)
    {
        tracing::warn!(app = %ctx.app, error = %e, "failed to remove candidate manifest");
    }
    if let Some(recovery) = plan.recovery {
        rollback_recreate_container(&shared, runtime, caddy, health, ctx, previous, recovery).await;
    } else if let Some(app) = shared.app_states.write().await.get_mut(&ctx.app) {
        app.status = if previous.status == AppStatus::Running && !ctx.rollback_failed {
            AppStatus::Running
        } else {
            AppStatus::Failed
        };
    }
    record_deploy(&shared, ctx);
}

/// Give cleanup its own budget after draining so a stalled runtime cannot
/// indefinitely hold the deploy lock or prevent a recreate rollback.
async fn remove_workload(
    runtime: &dyn RuntimeBackend,
    app: &str,
    id: Option<&str>,
    manifest: Option<&std::path::Path>,
    drain: std::time::Duration,
    timeout: std::time::Duration,
) -> bool {
    if manifest.is_none() && id.is_none() {
        return true;
    }
    if !drain.is_zero() {
        tokio::time::sleep(drain).await;
    }
    let removal = async {
        if let Some(path) = manifest {
            runtime.teardown_pod(path).await?;
        } else if let Some(id) = id {
            runtime.stop_and_remove(id).await?;
        }
        Ok::<_, crate::error::RuntimeError>(())
    };
    // Docker and Podman allow 10s for graceful stop before issuing removal.
    // A short rollout deadline must not cancel cleanup between these calls.
    let cleanup_timeout = timeout.max(std::time::Duration::from_secs(30));
    match tokio::time::timeout(cleanup_timeout, removal).await {
        Ok(Ok(())) => return true,
        Ok(Err(e)) => tracing::warn!(app, error = %e, "workload cleanup failed"),
        Err(_) => tracing::warn!(app, "workload cleanup timed out"),
    }
    false
}

#[derive(Default)]
struct RolloutPlan {
    recovery: Option<RecreateRecovery>,
    old_route_count: usize,
    switch_attempted: bool,
    caddy_routes: Vec<crate::caddy::Route>,
    routes: Vec<RouteState>,
    kind: Option<String>,
    drain: std::time::Duration,
}

/// The final await must be the switch: after it succeeds cleanup must never
/// treat this workload as an uncommitted candidate.
async fn rollout(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    caddy: &dyn ReverseProxy,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
    plan: &mut RolloutPlan,
    read_environment: impl AsyncFnOnce(
        &crate::config::EnvironmentBinding,
    ) -> Result<BTreeMap<String, String>, String>,
) {
    let app_name = ctx.app.clone();
    let app_config = match shared.apps.read().await.get(&app_name) {
        Some(cfg) => cfg.clone(),
        None => {
            ctx.fail(&format!(
                "[app_not_found] app '{}' not found in config",
                app_name
            ));
            return;
        }
    };

    // Keep a working release visible while preparing its replacement.
    {
        let mut states = shared.app_states.write().await;
        if let Some(app_state) = states.get_mut(&app_name)
            && app_state.status != AppStatus::Running
        {
            app_state.status = AppStatus::Deploying;
        }
    }

    // ── PULL ─────────────────────────────────────────────────────────────────
    ctx.status = DeployStatus::Pulling;
    record_deploy(shared, ctx);
    tracing::info!(
        app = %app_name,
        tag = %ctx.tag,
        deploy_id = %ctx.id,
        "pulling image"
    );

    if let Err(e) = runtime
        .pull_image(
            &ctx.image,
            &ctx.tag,
            crate::registry::resolve_registry_credential(&ctx.image, &shared.registries),
        )
        .await
    {
        ctx.fail(&format!("[pull_failed] image pull failed: {e}"));
        return;
    }

    // Pull sidecar images from ctx.images (if any).
    for (container_name, full_ref) in &ctx.images {
        let (sidecar_image, sidecar_tag) = parse_image_ref(full_ref);
        tracing::info!(
            app = %app_name,
            container = %container_name,
            image = %sidecar_image,
            tag = %sidecar_tag,
            "pulling sidecar image"
        );
        if let Err(e) = runtime
            .pull_image(
                sidecar_image,
                sidecar_tag,
                crate::registry::resolve_registry_credential(full_ref, &shared.registries),
            )
            .await
        {
            ctx.fail(&format!(
                "[pull_failed] sidecar image pull failed for '{container_name}': {e}"
            ));
            return;
        }
    }

    // ── EXTRACT + MERGE CONFIG ────────────────────────────────────────────────
    ctx.status = DeployStatus::Configuring;
    record_deploy(shared, ctx);

    let merged = match image_config(runtime, &ctx.image, &ctx.tag, &app_config).await {
        Ok(merged) => merged,
        Err(e) => {
            ctx.fail(&e);
            return;
        }
    };

    // Use merged config if available, otherwise fall back to server-only config.
    let effective_config = match &merged {
        Some(m) => m.app.clone(),
        None => app_config.clone(),
    };

    let is_pod = merged.as_ref().is_some_and(|m| m.kind == "pod");
    let binding = shared.config.providers.onepassword.apps.get(&app_name);
    let secrets = if let Some(binding) = binding {
        if is_pod {
            ctx.fail("[secrets_read_failed] 1Password is unavailable for pods because rendered manifests persist on disk; remove the provider binding");
            return;
        }
        let values = match read_environment(binding).await {
            Ok(values) => values,
            Err(reason) => {
                ctx.fail(&format!("[secrets_read_failed] {reason}"));
                return;
            }
        };
        for (alias, need) in &effective_config.needs {
            for key in need.env_keys(alias) {
                if values.contains_key(&key)
                    || effective_config
                        .deploy
                        .pre_swap_hook()
                        .is_some_and(|hook| hook.env_from_secrets.contains_key(&key))
                {
                    ctx.fail(&format!("[binding_failed] '{key}' is managed by need '{alias}'; remove the conflicting 1Password key or hook mapping"));
                    return;
                }
            }
        }
        values.into_iter().collect()
    } else {
        match local_secrets(shared.secrets_store, &app_name) {
            Ok(values) => values,
            Err(reason) => {
                ctx.fail(reason);
                return;
            }
        }
    };
    let mut env_vars = match app_environment(&effective_config, &secrets, &app_name) {
        Ok(vars) => vars,
        Err(reason) => {
            ctx.fail(reason);
            return;
        }
    };

    // Reconcile before starting (or stopping, for recreate) any app container.
    // Only the applied server declarations are authoritative, never stale image
    // needs. Credentials stay in the secrets store, outside public config/env.
    let binding_env = async {
        if effective_config.needs.is_empty() {
            return Ok(HashMap::new());
        }
        let services = shared.services.ok_or_else(|| {
            crate::services::bindings::BindingError::MissingService(
                effective_config
                    .needs
                    .values()
                    .next()
                    .expect("nonempty needs")
                    .r#type
                    .to_string(),
            )
        })?;
        let store = shared
            .secrets_store
            .ok_or(crate::services::bindings::BindingError::Store)?;
        let _lease = services.bind(&effective_config, store).await?;
        crate::services::bindings::env(store, &effective_config)
    }
    .await;
    let binding_env = match binding_env {
        Ok(env) => env,
        Err(error) => {
            ctx.fail(&format!("[binding_failed] {error}"));
            return;
        }
    };

    // ── STRATEGY DISPATCH ────────────────────────────────────────────────────
    // Binding keys have already been checked against manual env and secrets.
    for (key, value) in binding_env {
        let prefix = format!("{key}=");
        env_vars.retain(|entry| !entry.starts_with(&prefix));
        env_vars.push(format!("{key}={value}"));
    }

    let is_worker = merged.as_ref().is_some_and(|m| m.kind == "worker");

    // ── ROUTING GUARD ─────────────────────────────────────────────────────────
    // HTTP (non-worker) apps must have a valid, reachable route.
    if !is_worker {
        if let Err(e) = crate::config::validate_app_routing(&app_name, &effective_config.routing) {
            ctx.fail(&format!("[routing_invalid] {e}"));
            return;
        }
        let has_routes = !effective_config.routing.routes.is_empty();
        let has_domain = effective_config
            .routing
            .domain
            .as_ref()
            .is_some_and(|d| !d.is_empty());
        let has_listen = effective_config
            .routing
            .listen
            .as_ref()
            .is_some_and(|l| !l.is_empty());
        let has_port = effective_config.routing.port.is_some_and(|p| p > 0)
            || merged
                .as_ref()
                .is_some_and(|m| m.routes.iter().any(|r| r.kind != "worker" && r.port > 0));
        if !(has_routes || ((has_domain || has_listen) && has_port)) {
            ctx.fail(
                "[routing_missing] HTTP app requires routing.domain/listen+port or [[routing.routes]]",
            );
            return;
        }
    }

    enum Strategy {
        BlueGreen,
        Recreate,
    }
    let strategy = match effective_config.deploy.strategy.as_str() {
        "blue-green" => Strategy::BlueGreen,
        "recreate" => Strategy::Recreate,
        other => {
            ctx.fail(&format!(
                "[unknown_strategy] unknown deploy strategy: {other}"
            ));
            return;
        }
    };

    // ── PRE-SWAP HOOK ────────────────────────────────────────────────────────
    // Runs before starting the new container (blue-green), before stopping the
    // old container (recreate), and before deploy_pod (pod). Skipped on rollback.
    if let Some(hook) = effective_config.deploy.pre_swap_hook() {
        if ctx.triggered_by == TriggerSource::Rollback {
            tracing::info!(
                app = %app_name,
                deploy_id = %ctx.id,
                "skipping pre_swap hook on rollback"
            );
        } else if !run_pre_swap_hook(
            shared,
            runtime,
            ctx,
            &effective_config,
            hook,
            &merged,
            &env_vars,
            &secrets,
            &app_name,
        )
        .await
        {
            return;
        }
    }

    plan.kind = merged.as_ref().map(|m| m.kind.clone());
    plan.drain = effective_config.deploy.drain_timeout;
    if is_pod {
        if matches!(strategy, Strategy::Recreate) {
            tracing::warn!(app = %app_name, "recreate strategy not yet implemented for pods, falling back to blue-green");
        }
        execute_blue_green_deploy_pod(
            shared,
            runtime,
            health,
            ctx,
            &effective_config,
            &merged,
            &env_vars,
            &app_name,
            plan,
        )
        .await;
    } else {
        if matches!(strategy, Strategy::Recreate) {
            plan.drain = std::time::Duration::ZERO;
            let (old_id, route_count) = shared
                .app_states
                .read()
                .await
                .get(&app_name)
                .map(|app| (app.current_container_id.clone(), app.current_routes.len()))
                .unwrap_or_default();
            if let Some(id) = old_id {
                ctx.status = DeployStatus::StoppingOld;
                record_deploy(shared, ctx);
                plan.recovery = Some(RecreateRecovery {
                    server: app_config,
                    env: env_vars.clone(),
                    stop_confirmed: false,
                });
                if let Err(e) = runtime.stop_container(&id).await {
                    plan.recovery = None;
                    ctx.fail(&format!(
                        "[container_stop_failed] failed to stop old container: {e}"
                    ));
                    return;
                }
                if let Some(recovery) = &mut plan.recovery {
                    recovery.stop_confirmed = true;
                }
                if let Some(app) = shared.app_states.write().await.get_mut(&app_name) {
                    app.status = AppStatus::Deploying;
                }
            }
            ctx.status = DeployStatus::RemovingRoute;
            record_deploy(shared, ctx);
            if let Err(e) = caddy.remove_routes(&app_name, route_count.max(1)).await {
                tracing::warn!(app = %app_name, error = %e, "failed to remove caddy route");
            }
        }
        start_container_candidate(
            shared,
            runtime,
            health,
            ctx,
            &effective_config,
            &merged,
            &env_vars,
            &app_name,
            is_worker,
        )
        .await;
        if ctx.status != DeployStatus::Failed
            && let Some(port) = ctx.new_port
        {
            match build_container_routes(&effective_config, &merged, port) {
                Ok(pair) => (plan.caddy_routes, plan.routes) = pair,
                Err(e) => ctx.fail(&format!("[routing_invalid] {e}")),
            }
        }
    }
    if ctx.status == DeployStatus::Failed {
        return;
    }
    ctx.status = DeployStatus::Switching;
    record_deploy(shared, ctx);
    plan.switch_attempted = true;
    let switch = if !plan.caddy_routes.is_empty() {
        caddy.set_routes(&app_name, &plan.caddy_routes).await
    } else if plan.old_route_count > 0 {
        caddy.remove_routes(&app_name, plan.old_route_count).await
    } else {
        Ok(())
    };
    if let Err(e) = switch {
        ctx.fail(&format!(
            "[route_update_failed] caddy route update failed: {e}"
        ));
    }
}

async fn restore_routes(
    caddy: &dyn ReverseProxy,
    app: &str,
    routes: &[RouteState],
) -> Result<(), String> {
    if routes.is_empty() {
        return Ok(());
    }
    let routes = routes
        .iter()
        .map(|r| {
            build_caddy_route(Some(&r.hostname), r.listen.as_deref(), r.port).map(|pair| pair.0)
        })
        .collect::<Result<Vec<_>, _>>()?;
    caddy
        .set_routes(app, &routes)
        .await
        .map_err(|e| e.to_string())
}

// ─── Pre-swap hook execution ──────────────────────────────────────────────────

/// Build the environment vector for a pre-swap hook container.
///
/// Starts with the resolved app environment (including service bindings, minus
/// hook-only secret keys) and overlays each `TARGET_ENV = "SECRET_KEY"` entry
/// from the deploy snapshot. Fails closed with `[hook_secret_missing]` if any
/// referenced secret key is absent.
fn resolve_hook_env_vars(
    base_env: &[String],
    hook: &crate::config::PreSwapHookConfig,
    secrets: &HashMap<String, String>,
    app_name: &str,
    provider: bool,
) -> Result<Vec<String>, String> {
    let mut hook_env = base_env.to_vec();
    for (target_env, secret_key) in &hook.env_from_secrets {
        let secret_val = secrets.get(secret_key).ok_or_else(|| {
            let remedy = if provider {
                "check the 1Password Environment and configured keys".to_string()
            } else {
                format!("run `slip secrets set {app_name} {secret_key}=<value>`")
            };
            format!("[hook_secret_missing] pre_swap hook secret '{secret_key}' (mapped to '{target_env}') is not set for app '{app_name}'; {remedy} and retry")
        })?;

        let prefix = format!("{target_env}=");
        hook_env.retain(|entry| !entry.starts_with(&prefix));
        hook_env.push(format!("{target_env}={secret_val}"));
    }

    Ok(hook_env)
}

/// Execute the configured `pre_swap` one-shot hook using the deployed image.
///
/// Returns `true` if the hook exited with status 0, or `false` if it failed
/// (after recording the failure on `ctx` and app state).
#[allow(clippy::too_many_arguments)]
async fn run_pre_swap_hook(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    ctx: &mut DeployContext,
    effective_config: &AppConfig,
    hook: &crate::config::PreSwapHookConfig,
    merged: &Option<crate::merge::MergedConfig>,
    app_env_vars: &[String],
    secrets: &HashMap<String, String>,
    app_name: &str,
) -> bool {
    let provider = shared
        .config
        .providers
        .onepassword
        .apps
        .contains_key(app_name);
    let hook_env = match resolve_hook_env_vars(app_env_vars, hook, secrets, app_name, provider) {
        Ok(env) => env,
        Err(reason) => {
            ctx.fail(&reason);
            return false;
        }
    };

    ctx.status = DeployStatus::RunningHook;
    record_deploy(shared, ctx);
    tracing::info!(
        app = %app_name,
        deploy_id = %ctx.id,
        image = %ctx.image,
        tag = %ctx.tag,
        timeout = ?hook.timeout,
        "running pre_swap hook"
    );

    let spec = OneShotSpec {
        app_name: app_name.to_string(),
        hook_name: "pre_swap".to_string(),
        image: ctx.image.clone(),
        tag: ctx.tag.clone(),
        command: hook.command.clone(),
        env_vars: hook_env,
        network: effective_config.network.name.clone(),
        resources: effective_config.resources.clone(),
        volumes: deployment_volumes(effective_config, merged.as_ref()),
        timeout: hook.timeout,
        container_id_slot: Some(shared.active_hook_container.clone()),
    };

    match runtime.run_oneshot(&spec).await {
        Ok(OneShotResult::Succeeded) => {
            tracing::info!(
                app = %app_name,
                deploy_id = %ctx.id,
                "pre_swap hook succeeded"
            );
            true
        }
        Ok(OneShotResult::Failed { exit_code }) => {
            // Omit raw container output so migration tools printing connection
            // strings or passwords cannot leak credentials into status, DB, or logs.
            let reason = format!(
                "[hook_failed] pre_swap hook exited with code {exit_code} \
                 (hook output is omitted to prevent credential exposure)"
            );
            ctx.fail(&reason);
            false
        }
        Ok(OneShotResult::TimedOut { duration }) => {
            let reason = format!(
                "[hook_timeout] pre_swap hook timed out after {}",
                format_duration(duration)
            );
            ctx.fail(&reason);
            false
        }
        Err(_) if provider => {
            ctx.fail("[hook_failed] pre_swap hook failed to run; check the hook command and container runtime");
            false
        }
        Err(e) => {
            ctx.fail(&format!("[hook_failed] pre_swap hook failed to run: {e}"));
            false
        }
    }
}

fn deployment_volumes(
    config: &AppConfig,
    merged: Option<&crate::merge::MergedConfig>,
) -> Vec<crate::merge::MergedVolume> {
    if let Some(merged) = merged {
        return merged.volumes.clone();
    }
    config
        .volumes
        .iter()
        .map(|v| crate::merge::MergedVolume {
            host_path: v.host_path.clone(),
            mount_path: v.mount_path.clone(),
            read_only: v.read_only,
        })
        .collect()
}

/// Both strategies start and check the candidate before publishing its routes.
#[allow(clippy::too_many_arguments)]
async fn start_container_candidate(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
    effective_config: &AppConfig,
    merged: &Option<crate::merge::MergedConfig>,
    env_vars: &[String],
    app_name: &str,
    is_worker: bool,
) {
    // ── START NEW ────────────────────────────────────────────────────────────
    ctx.status = DeployStatus::Starting;
    record_deploy(shared, ctx);

    // ── CONTAINER DEPLOY FLOW ─────────────────────────────────────────

    let container_volumes = deployment_volumes(effective_config, merged.as_ref());

    match runtime
        .create_and_start(ContainerStartOptions {
            app_name,
            image: &ctx.image,
            tag: &ctx.tag,
            container_port: resolve_container_port(effective_config, merged, is_worker),
            env_vars,
            network: &effective_config.network.name,
            resources: &effective_config.resources,
            volumes: &container_volumes,
            security: &effective_config.security,
            command: effective_config.app.command.as_deref(),
            restart_unless_stopped: true,
        })
        .await
    {
        Ok((container_id, port)) => {
            ctx.new_container_id = Some(container_id);
            if !is_worker {
                ctx.new_port = Some(port);
            }
            // Workers: current_port stays None
        }
        Err(_)
            if shared
                .config
                .providers
                .onepassword
                .apps
                .contains_key(app_name) =>
        {
            ctx.fail("[container_start_failed] container start failed; check the image and container runtime");
            return;
        }
        Err(e) => {
            ctx.fail(&format!(
                "[container_start_failed] container start failed: {e}"
            ));
            return;
        }
    }

    // ── HEALTH CHECK ─────────────────────────────────────────────────
    ctx.status = DeployStatus::HealthChecking;
    record_deploy(shared, ctx);

    if is_worker {
        if let Some(ref id) = ctx.new_container_id {
            match check_new_worker(runtime, id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!(app = %app_name, container_id = %id, "worker container not running after start");
                    ctx.fail("[container_exited] worker container exited during start");
                }
                Err(e) => {
                    tracing::error!(app = %app_name, error = %e, "failed to verify worker container state");
                    ctx.fail(&format!(
                        "[container_state_failed] worker container state check failed: {e}"
                    ));
                }
            }
        }
    } else {
        let new_port = match ctx.new_port {
            Some(port) => port,
            None => {
                ctx.fail("[internal_error] internal error: port not set after container start");
                return;
            }
        };

        if let Err(e) = health.check(new_port, &effective_config.health).await {
            tracing::error!(app = %app_name, error = %e, "health check failed");
            ctx.fail(&format_health_reason(&e));
            return;
        }

        // Verify container is still running after health check wait
        // (container could have crashed during start_period wait)
        if let Some(ref id) = ctx.new_container_id {
            match runtime.container_is_running(id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!(app = %app_name, container_id = %id, "container not running after health check");
                    ctx.fail("[container_exited] container exited during health check");
                }
                Err(e) => {
                    tracing::error!(app = %app_name, error = %e, "failed to verify container state");
                    ctx.fail(&format!(
                        "[container_state_failed] container state check failed: {e}"
                    ));
                }
            }
        }
    }
}

// ─── Blue-green deploy: pod path ───────────────────────────────────────────────

/// Prepare a pod and discover its healthy HTTP routes.
#[allow(clippy::too_many_arguments)]
async fn execute_blue_green_deploy_pod(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
    effective_config: &AppConfig,
    merged: &Option<crate::merge::MergedConfig>,
    env_vars: &[String],
    app_name: &str,
    plan: &mut RolloutPlan,
) {
    // ── START NEW ────────────────────────────────────────────────────────────
    ctx.status = DeployStatus::Starting;
    record_deploy(shared, ctx);

    // Get the merged config — required for pod deploys.
    let merged_cfg = merged.as_ref().expect("merged is Some when is_pod is true");

    // Get the manifest path from repo config.
    let manifest_in_image = match &merged_cfg.manifest {
        Some(p) => p.clone(),
        None => {
            ctx.fail(
                "[manifest_missing] pod deploy requires [app].manifest in repo config (slip.toml)",
            );
            return;
        }
    };

    // Extract pod.yaml (or custom path) from the image.
    let manifest_bytes = match runtime
        .extract_file(&ctx.image, &ctx.tag, &manifest_in_image)
        .await
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            ctx.fail(&format!(
                "[manifest_not_found] manifest '{manifest_in_image}' not found in image"
            ));
            return;
        }
        Err(e) => {
            ctx.fail(&format!(
                "[manifest_extract_failed] failed to extract manifest from image: {e}"
            ));
            return;
        }
    };

    if let Err(error) =
        crate::services::bindings::validate_pod_env(&manifest_bytes, effective_config)
    {
        ctx.fail(&format!("[binding_failed] {error}"));
        return;
    }

    // Generate a unique pod suffix from a ULID fragment.
    // The leading ULID characters are a timestamp shared by rapid retries.
    let pod_suffix = ulid::Ulid::new().to_string()[18..].to_lowercase();
    let pod_name = format!("{app_name}-{pod_suffix}");

    // Render the manifest with deploy-time transformations.
    let has_workers = merged_cfg.routes.iter().any(|r| r.kind == "worker");
    let render_ctx = crate::manifest::RenderContext {
        app_name: app_name.to_string(),
        tag: ctx.tag.clone(),
        primary_image: effective_config.app.image.clone(),
        pod_suffix: pod_suffix.clone(),
        env_vars: env_vars.to_vec(),
        image_overrides: ctx.images.clone(),
        volumes: merged_cfg.volumes.clone(),
        has_workers,
    };

    let rendered_yaml = match crate::manifest::render_manifest(&manifest_bytes, &render_ctx) {
        Ok(yaml) => yaml,
        Err(e) => {
            ctx.fail(&format!(
                "[manifest_render_failed] failed to render manifest: {e}"
            ));
            return;
        }
    };

    // Write rendered manifest to storage dir.
    let manifests_dir = shared.config.storage.path.join("manifests");
    if let Err(e) = std::fs::create_dir_all(&manifests_dir) {
        ctx.fail(&format!(
            "[manifest_dir_failed] failed to create manifests directory: {e}"
        ));
        return;
    }
    let manifest_path = manifests_dir.join(format!("{app_name}-{}.yaml", ctx.id));
    // Rendered manifests contain app secrets, including binding credentials.
    // Create them privately, never with the process umask's usual 0644 mode.
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let write_result = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&manifest_path)
        .and_then(|mut file| file.write_all(rendered_yaml.as_bytes()));
    if let Err(e) = write_result {
        ctx.fail(&format!(
            "[manifest_write_failed] failed to write manifest file: {e}"
        ));
        return;
    }

    // A timeout during kube play can leave a partially created pod.
    ctx.new_pod_name = Some(pod_name.clone());
    ctx.new_manifest_path = Some(manifest_path.clone());
    if let Err(e) = runtime.deploy_pod(&manifest_path, &pod_name).await {
        ctx.fail(&format!("[pod_deploy_failed] pod deploy failed: {e}"));
        return;
    }

    // ── PER-CONTAINER HEALTH CHECK (pod) ──────────────────────────────
    ctx.status = DeployStatus::HealthChecking;
    record_deploy(shared, ctx);

    // Iterate over routes and check per-container health.
    let mut any_http_failure = false;
    // Track the last health-check error so the deploy reason can carry the
    // structured `health_unexpected_status` detail when applicable.
    let mut last_http_error: Option<HealthError> = None;

    for route in &merged_cfg.routes {
        let container = route.container.as_deref().unwrap_or("web");
        let container_port = route.port;

        if route.kind == "worker" {
            // Worker containers: check container_is_running, warn on failure
            let container_name = format!("{pod_name}-{container}");
            tracing::info!(
                app = app_name,
                container = %container,
                container_name = %container_name,
                "checking worker container"
            );
            match runtime.container_is_running(&container_name).await {
                Ok(true) => {
                    tracing::info!(
                        app = app_name,
                        container = %container,
                        "worker container is running"
                    );
                }
                Ok(false) => {
                    tracing::warn!(
                        app = app_name,
                        container = %container,
                        "worker container is not running (will be restarted by restartPolicy)"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        app = app_name,
                        container = %container,
                        error = %e,
                        "failed to check worker container state (non-fatal)"
                    );
                }
            }
        } else {
            // HTTP containers: discover port and health check
            match runtime
                .pod_container_port(&pod_name, container, container_port)
                .await
            {
                Ok(host_port) => {
                    tracing::info!(
                        app = app_name,
                        container = %container,
                        host_port = host_port,
                        "checking HTTP container health"
                    );
                    if let Err(e) = health.check(host_port, &effective_config.health).await {
                        tracing::error!(
                            app = app_name,
                            container = %container,
                            error = %e,
                            "HTTP health check failed"
                        );
                        last_http_error = Some(e);
                        any_http_failure = true;
                    } else {
                        match build_caddy_route(
                            route.hostname.as_deref(),
                            route.listen.as_deref(),
                            host_port,
                        ) {
                            Ok((proxy, state)) => {
                                plan.caddy_routes.push(proxy);
                                plan.routes.push(state);
                            }
                            Err(e) => {
                                ctx.fail(&format!("[routing_invalid] {e}"));
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(
                        app = app_name,
                        container = %container,
                        error = %e,
                        "failed to get container port"
                    );
                    any_http_failure = true;
                }
            }
        }
    }

    // If any HTTP container failed, tear down and fail the deploy.
    if any_http_failure {
        let reason = match &last_http_error {
            Some(e) => format_health_reason(e),
            None => "[health_check_failed] health check failed for one or more HTTP containers"
                .to_string(),
        };
        ctx.fail(&reason);
        return;
    }

    // Record the first HTTP route port for backward compat.
    ctx.new_port = plan.routes.first().map(|r| r.port);
}

// ─── Recreate rollback ────────────────────────────────────────────────────────

/// Rollback a failed recreate deploy.
///
/// Tier 1: restart old container, restore route.
/// Tier 2: create fresh container from previous_tag.
/// Tier 3: mark rollback_failed, log catastrophic error.
async fn rollback_recreate_container(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    caddy: &dyn ReverseProxy,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
    mut previous: AppRuntimeState,
    mut recovery: RecreateRecovery,
) {
    let app_name = ctx.app.clone();
    let server = &recovery.server;
    let worker = previous.kind.as_deref() == Some("worker");
    let reason = ctx.error.take().unwrap_or_default();
    ctx.finished_at = None;
    ctx.status = DeployStatus::RestartingOld;
    record_deploy(shared, ctx);

    // ── TIER 1: Restart old container ───────────────────────────────────────
    if let Some(old_id) = &previous.current_container_id {
        tracing::info!(
            app = app_name,
            old_id = %old_id,
            "Tier 1 rollback: restarting old container"
        );

        // A timeout while stopping can leave the old container running.
        // Starting an already-running container can itself return an error.
        if runtime.start_container(old_id).await.is_ok()
            || (!recovery.stop_confirmed
                && runtime.container_is_running(old_id).await.unwrap_or(false))
        {
            // Re-discover port (may have changed after restart)
            if !worker {
                previous.current_port = runtime
                    .inspect_container_port(old_id, resolve_container_port(server, &None, false))
                    .await
                    .ok()
                    .filter(|port| *port != 0)
                    .or(previous.current_port);
            }
            restore_serving_state(
                shared,
                caddy,
                ctx,
                previous,
                server,
                format!("{reason}; [rollback_tier1] old container restarted (Tier 1 rollback)"),
            )
            .await;
            return;
        }

        tracing::warn!(
            app = app_name,
            old_id = %old_id,
            "Tier 1 rollback failed: old container would not restart"
        );
    }

    // ── TIER 2: Create from previous_tag ────────────────────────────────────
    if let Some(prev_tag) = &previous.current_tag {
        tracing::info!(
            app = app_name,
            previous_tag = %prev_tag,
            "Tier 2 rollback: creating container from previous_tag"
        );

        let merged = match image_config(runtime, &ctx.image, prev_tag, server).await {
            Ok(merged) => merged,
            Err(error) => {
                ctx.rollback_failed = true;
                ctx.fail(&format!(
                    "{reason}; [rollback_failed] cannot resolve previous image config: {error}"
                ));
                shared
                    .app_states
                    .write()
                    .await
                    .entry(app_name)
                    .or_default()
                    .status = AppStatus::Failed;
                return;
            }
        };
        let effective_config = merged.as_ref().map_or(server, |m| &m.app);
        let worker = merged.as_ref().map_or(worker, |m| m.kind == "worker");
        let volumes = deployment_volumes(effective_config, merged.as_ref());
        // The previous image can scope additional keys to its own hook.
        if let Some(hook) = effective_config.deploy.pre_swap_hook() {
            recovery.env.retain(|entry| {
                !entry.split_once('=').is_some_and(|(key, _)| {
                    hook.env_from_secrets.values().any(|source| source == key)
                })
            });
        }
        match runtime
            .create_and_start(ContainerStartOptions {
                app_name: &app_name,
                image: &ctx.image,
                tag: prev_tag,
                container_port: resolve_container_port(effective_config, &merged, worker),
                env_vars: &recovery.env,
                network: &effective_config.network.name,
                resources: &effective_config.resources,
                volumes: &volumes,
                security: &effective_config.security,
                command: effective_config.app.command.as_deref(),
                restart_unless_stopped: true,
            })
            .await
        {
            Ok((fallback_id, fallback_port)) => {
                // Health check the fallback container
                let timeout = resolve_deploy_timeout(shared.config, &server.deploy);
                let fallback_healthy = tokio::time::timeout(timeout, async {
                    if worker {
                        check_new_worker(runtime, &fallback_id)
                            .await
                            .unwrap_or(false)
                    } else if effective_config.health.path.is_some() {
                        health
                            .check(fallback_port, &effective_config.health)
                            .await
                            .is_ok()
                    } else {
                        true
                    }
                })
                .await
                .unwrap_or(false);

                if fallback_healthy {
                    if let Some(merged) = &merged {
                        previous.kind = Some(merged.kind.clone());
                    }
                    previous.current_container_id = Some(fallback_id);
                    previous.current_port = (!worker).then_some(fallback_port);
                    restore_serving_state(shared, caddy, ctx, previous, effective_config,
                        format!("{reason}; [rollback_tier2] fallback from previous tag (Tier 2 rollback)")).await;
                    return;
                }

                // Fallback container unhealthy — clean it up
                remove_workload(
                    runtime,
                    &app_name,
                    Some(&fallback_id),
                    None,
                    std::time::Duration::ZERO,
                    timeout,
                )
                .await;
                tracing::warn!(
                    app = app_name,
                    "Tier 2 rollback failed: fallback container unhealthy"
                );
            }
            Err(_) => {
                tracing::warn!(
                    app = app_name,
                    "Tier 2 rollback failed: could not create fallback container"
                );
            }
        }
    }

    // ── TIER 3: Catastrophic failure ────────────────────────────────────────
    ctx.rollback_failed = true;
    tracing::error!(
        app = app_name,
        "App {} is DOWN. New container failed health check AND old container cannot be restarted. Manual intervention required.",
        app_name,
    );
    ctx.fail(&format!(
        "{reason}; [rollback_failed] deploy failed, rollback failed — manual intervention required"
    ));
    shared
        .app_states
        .write()
        .await
        .entry(app_name)
        .or_default()
        .status = AppStatus::Failed;
}

async fn restore_serving_state(
    shared: &DeploySharedState<'_>,
    caddy: &dyn ReverseProxy,
    ctx: &mut DeployContext,
    mut previous: AppRuntimeState,
    config: &AppConfig,
    reason: String,
) {
    if previous.kind.as_deref() == Some("worker") {
        previous.current_port = None;
        previous.current_routes.clear();
    } else if let Some(port) = previous.current_port.filter(|port| *port != 0) {
        if previous.current_routes.is_empty() {
            match build_container_routes(config, &None, port) {
                Ok((_, routes)) => previous.current_routes = routes,
                Err(_) => ctx.rollback_failed = true,
            }
        }
        for route in &mut previous.current_routes {
            route.port = port;
        }
    } else {
        ctx.rollback_failed = true;
    }
    if let Err(e) = restore_routes(caddy, &ctx.app, &previous.current_routes).await {
        tracing::error!(app = %ctx.app, error = %e, "failed to restore routes");
        ctx.rollback_failed = true;
    }
    if ctx.rollback_failed {
        previous.status = AppStatus::Failed;
        ctx.fail(&format!(
            "{reason}; [rollback_failed] could not restore routing; check proxy and port mapping"
        ));
    } else {
        previous.status = AppStatus::Running;
        if let Err(e) = state::save_app_state(
            &shared.config.storage.path.join("state"),
            &ctx.app,
            &previous,
        ) {
            ctx.fail(&format!("{reason}; [state_save_failed] restored workload is live but state could not be saved: {e}; check storage before restarting"));
        } else {
            ctx.fail(&reason);
        }
    }
    shared
        .app_states
        .write()
        .await
        .insert(ctx.app.clone(), previous);
}

// ─── Private helpers ──────────────────────────────────────────────────────────

/// Parse a full image reference into (image_base, tag).
///
/// Handles both `registry/image:tag` and `registry/image@sha256:...` formats.
/// For digest references, the tag portion is the full digest string.
///
/// Examples:
/// - `"ghcr.io/org/app:v1.2.3"` → `("ghcr.io/org/app", "v1.2.3")`
/// - `"redis:7-alpine"` → `("redis", "7-alpine")`
/// - `"ghcr.io/org/app@sha256:abc123"` → `("ghcr.io/org/app", "sha256:abc123")`
fn parse_image_ref(full_ref: &str) -> (&str, &str) {
    // Check for digest reference first (@sha256:...)
    if let Some(at_pos) = full_ref.rfind('@') {
        let image = &full_ref[..at_pos];
        let tag = &full_ref[at_pos + 1..];
        return (image, tag);
    }
    // Standard tag reference (image:tag)
    if let Some(colon_pos) = full_ref.rfind(':') {
        let image = &full_ref[..colon_pos];
        let tag = &full_ref[colon_pos + 1..];
        return (image, tag);
    }
    // No tag — use "latest"
    (full_ref, "latest")
}

/// Record (insert/update) a deploy context: persist to SQLite and update the
/// in-memory cache.
///
/// The cache is keyed by app name and stores only the latest deploy per app.
/// SQLite is the source of truth for `GET /v1/deploys/{id}` (per-deploy history),
/// so every state transition during a deploy must be persisted here — not just
/// the initial "accepted" write done by the API handler.
///
/// The SQLite write is synchronous (the `Db` mutex is held briefly for a fast
/// local WAL write). Failures are logged but non-fatal — deploy history is
/// best-effort and must never block or fail a deploy.
pub(crate) fn record_deploy(shared: &DeploySharedState, ctx: &DeployContext) {
    // Update the in-memory cache (latest deploy per app).
    shared.deploys.insert(ctx.app.clone(), ctx.clone());

    // Persist to SQLite (best-effort).
    if let Err(e) = shared.db.insert_deploy(ctx) {
        tracing::error!(
            deploy_id = %ctx.id,
            app = %ctx.app,
            error = %e,
            "failed to persist deploy to SQLite"
        );
    }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// Merge env vars from app config `[env]` section + optional env_file on disk
/// + secrets from the SecretsStore (if provided).
///
/// Secrets take precedence over env vars: if both define `DB_URL`, the secret
/// value wins. A warning is logged when a secret shadows an env key.
pub(crate) fn resolve_env_vars_for_app(
    app_config: &AppConfig,
    secrets_store: Option<&crate::secrets::SecretsStore>,
    app_name: &str,
) -> Result<Vec<String>, &'static str> {
    let secrets = local_secrets(secrets_store, app_name)?;
    app_environment(app_config, &secrets, app_name)
}

fn local_secrets(
    secrets_store: Option<&crate::secrets::SecretsStore>,
    app_name: &str,
) -> Result<HashMap<String, String>, &'static str> {
    let Some(store) = secrets_store else {
        return Ok(HashMap::new());
    };
    store.get_all(app_name).map_err(|_| {
        "[secrets_read_failed] cannot read app secrets; check storage, permissions and UTF-8 encoding"
    })
}

fn app_environment(
    app_config: &AppConfig,
    secrets: &HashMap<String, String>,
    app_name: &str,
) -> Result<Vec<String>, &'static str> {
    let mut vars: Vec<String> = app_config
        .env
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    // Read env_file if configured
    if let Some(ref env_file) = app_config.env_file {
        let contents = std::fs::read_to_string(&env_file.path).map_err(|_| {
            "[env_file_read_failed] cannot read configured env file; check path, permissions and UTF-8 encoding"
        })?;
        for line in contents.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                vars.push(line.to_string());
            }
        }
    }

    // Keys referenced as source secrets in [deploy.hooks.pre_swap].env_from_secrets
    // are scoped to the one-shot hook container and excluded from the long-lived app.
    let hook_only_secret_keys: std::collections::HashSet<&str> = app_config
        .deploy
        .pre_swap_hook()
        .map(|h| h.env_from_secrets.values().map(String::as_str).collect())
        .unwrap_or_default();

    // Inject secrets — they override env vars with matching keys
    let mut injected_count = 0usize;
    for (key, value) in secrets {
        if hook_only_secret_keys.contains(key.as_str()) {
            continue;
        }
        if app_config.env.contains_key(key) {
            tracing::warn!(
                app = app_name,
                key = %key,
                "secret overrides env var"
            );
        }
        let prefix = format!("{key}=");
        vars.retain(|v| !v.starts_with(&prefix));
        vars.push(format!("{key}={value}"));
        injected_count += 1;
    }
    if injected_count > 0 {
        tracing::info!(
            app = app_name,
            secret_count = injected_count,
            "injected secrets into env vars"
        );
    }
    Ok(vars)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use dashmap::DashMap;
    use tokio::sync::RwLock;

    use super::*;
    use crate::caddy::{ReverseProxy, Route};
    use crate::config::{
        AppConfig, AppInfo, AuthConfig, CaddyConfig, DeployConfig, HealthConfig, RegistriesConfig,
        ResourceConfig, RoutingConfig, ServerConfig, SlipConfig, StorageConfig,
    };
    use crate::error::{CaddyError, HealthError, RuntimeError};
    use crate::health::HealthCheck;
    use crate::runtime::{RegistryCredentials, RuntimeBackend};

    // ── Mock: RuntimeBackend ──────────────────────────────────────────────────

    type RecordedStart = (String, Option<Vec<String>>, bool);

    /// Configurable mock for `RuntimeBackend`.
    struct MockDocker {
        /// Whether `pull_image` should succeed.
        pull_ok: bool,
        /// If true, `pull_image` returns a future that never completes (for timeout tests).
        hung: bool,
        /// If true, `container_is_running` returns a future that never completes
        /// (for timeout tests after container start).
        hung_container_check: bool,
        /// Container ID + port returned by `create_and_start`.
        container_id: String,
        container_port: u16,
        /// Tracks how many times `stop_and_remove` was called.
        stop_count: Arc<AtomicU32>,
        removal_delay: Duration,
        removed: Mutex<Vec<String>>,
        torn_down: Mutex<Vec<PathBuf>>,
        /// Tracks how many times `stop_container` (stop only) was called.
        stop_only_count: Arc<AtomicU32>,
        /// Tracks how many times `start_container` was called.
        start_count: Arc<AtomicU32>,
        /// Whether `start_container` should succeed (for rollback failure tests).
        start_ok: bool,
        /// Whether `stop_container` should succeed.
        stop_ok: bool,
        /// Port returned by `inspect_container_port` / after restart.
        restart_port: Option<u16>,
        /// Result returned by `extract_file` for `/slip/slip.toml`:
        /// - `Ok(Some(bytes))` → file found with content
        /// - `Ok(None)` → file not found
        /// - `Err(e)` → extraction error (including Unsupported)
        extract_result: Result<Option<Vec<u8>>, RuntimeError>,
        /// Optional result returned by `extract_file` for manifest paths.
        /// When `Some`, the mock is in "pod support" mode:
        ///   - `/slip/slip.toml` calls return `extract_result`
        ///   - all other paths return `manifest_extract_result`
        manifest_extract_result: Option<Result<Option<Vec<u8>>, RuntimeError>>,
        /// Port returned by `pod_container_port` (None = Unsupported).
        pod_port: Option<u16>,
        /// Tracks how many times `teardown_pod` was called.
        teardown_count: Arc<AtomicU32>,
        /// Ordered log of method calls for ordering assertions.
        call_log: Arc<Mutex<Vec<String>>>,
        /// Credentials passed to each `pull_image` call, in call order:
        /// `Some(creds)` for a resolved cred, `None` for an anonymous pull.
        /// Used by the two-registry integration test to assert per-image
        /// resolver wiring (SLIP-105 review #4). Existing tests ignore it.
        pulled_credentials: Arc<Mutex<Vec<Option<RegistryCredentials>>>>,
        /// Result returned by `run_oneshot` (defaults to `Ok(OneShotResult::Succeeded)`).
        oneshot_result: Result<OneShotResult, RuntimeError>,
        /// If true, `run_oneshot` populates `container_id_slot` with `"mock-hook-container-id"`
        /// and sleeps forever (for outer deploy timeout cleanup tests).
        hung_oneshot: bool,
        /// Captured `OneShotSpec`s passed to `run_oneshot`.
        recorded_oneshot_specs: Arc<Mutex<Vec<OneShotSpec>>>,
        /// Captured env vars passed to `create_and_start`.
        recorded_app_env: Arc<Mutex<Vec<Vec<String>>>>,
        worker_restarted: bool,
        previous_config: Option<Vec<u8>>,
        starts: Mutex<Vec<RecordedStart>>,
    }

    impl MockDocker {
        fn new() -> Self {
            Self {
                pull_ok: true,
                hung: false,
                hung_container_check: false,
                container_id: "mock-container-id".to_string(),
                container_port: 54321,
                stop_count: Arc::new(AtomicU32::new(0)),
                removal_delay: Duration::ZERO,
                removed: Mutex::default(),
                torn_down: Mutex::default(),
                stop_only_count: Arc::new(AtomicU32::new(0)),
                start_count: Arc::new(AtomicU32::new(0)),
                start_ok: true,
                stop_ok: true,
                restart_port: None,
                // Default: extract_file returns Unsupported (same as the trait default)
                extract_result: Err(RuntimeError::Unsupported(
                    "mock does not implement extract_file".to_string(),
                )),
                manifest_extract_result: None,
                pod_port: None,
                teardown_count: Arc::new(AtomicU32::new(0)),
                call_log: Arc::new(Mutex::new(Vec::new())),
                pulled_credentials: Arc::new(Mutex::new(Vec::new())),
                oneshot_result: Ok(OneShotResult::Succeeded),
                hung_oneshot: false,
                recorded_oneshot_specs: Arc::new(Mutex::new(Vec::new())),
                recorded_app_env: Arc::new(Mutex::new(Vec::new())),
                worker_restarted: false,
                previous_config: None,
                starts: Mutex::new(Vec::new()),
            }
        }

        fn failing_pull() -> Self {
            Self {
                pull_ok: false,
                ..Self::new()
            }
        }

        /// Create a mock where `pull_image` never completes (sleeps forever).
        /// Used with `#[tokio::test(start_paused = true)]` to test deploy timeouts.
        fn hung_pull() -> Self {
            Self {
                hung: true,
                ..Self::new()
            }
        }

        fn with_repo_config(bytes: Vec<u8>) -> Self {
            Self {
                extract_result: Ok(Some(bytes)),
                ..Self::new()
            }
        }

        fn with_no_repo_config() -> Self {
            Self {
                extract_result: Ok(None),
                ..Self::new()
            }
        }

        fn with_extract_error(e: RuntimeError) -> Self {
            Self {
                extract_result: Err(e),
                ..Self::new()
            }
        }

        /// Create a mock with pod support.
        ///
        /// - `slip_toml_bytes`: returned when `/slip/slip.toml` is extracted
        /// - `manifest_bytes`: returned when the manifest path is extracted
        /// - `pod_port`: returned by `pod_container_port`
        fn with_pod_support(
            slip_toml_bytes: Vec<u8>,
            manifest_bytes: Vec<u8>,
            pod_port: u16,
        ) -> Self {
            Self {
                extract_result: Ok(Some(slip_toml_bytes)),
                manifest_extract_result: Some(Ok(Some(manifest_bytes))),
                pod_port: Some(pod_port),
                ..Self::new()
            }
        }

        fn stop_count(&self) -> Arc<AtomicU32> {
            self.stop_count.clone()
        }

        #[allow(dead_code)]
        fn stop_only_count(&self) -> Arc<AtomicU32> {
            self.stop_only_count.clone()
        }

        #[allow(dead_code)]
        fn start_count(&self) -> Arc<AtomicU32> {
            self.start_count.clone()
        }

        fn teardown_count(&self) -> Arc<AtomicU32> {
            self.teardown_count.clone()
        }

        fn call_log(&self) -> Arc<Mutex<Vec<String>>> {
            self.call_log.clone()
        }

        /// Accessor for the credentials recorded by each `pull_image` call
        /// (SLIP-105 review #4). Each entry is `Some(creds)` for a resolved
        /// cred or `None` for an anonymous pull, in call order.
        fn pulled_credentials(&self) -> Arc<Mutex<Vec<Option<RegistryCredentials>>>> {
            self.pulled_credentials.clone()
        }
    }

    fn clone_runtime_error(e: &RuntimeError) -> RuntimeError {
        match e {
            RuntimeError::Unsupported(msg) => RuntimeError::Unsupported(msg.clone()),
            RuntimeError::Connection(msg) => RuntimeError::Connection(msg.clone()),
            RuntimeError::PullFailed(msg) => RuntimeError::PullFailed(msg.clone()),
            RuntimeError::ContainerError(msg) => RuntimeError::ContainerError(msg.clone()),
            RuntimeError::NetworkError(msg) => RuntimeError::NetworkError(msg.clone()),
            RuntimeError::ContainerNotRunning(msg) => {
                RuntimeError::ContainerNotRunning(msg.clone())
            }
            RuntimeError::NoPortAssigned => RuntimeError::NoPortAssigned,
            RuntimeError::ExecFailed(msg) => RuntimeError::ExecFailed(msg.clone()),
        }
    }

    impl RuntimeBackend for MockDocker {
        fn name(&self) -> &str {
            "mock"
        }

        fn ping(
            &self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + '_>,
        > {
            Box::pin(async { Ok(()) })
        }

        fn ensure_network<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(()) })
        }

        fn pull_image<'a>(
            &'a self,
            _image: &'a str,
            _tag: &'a str,
            credentials: Option<RegistryCredentials>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            self.call_log.lock().unwrap().push("pull_image".to_string());
            // Record the resolved credentials for the two-registry integration
            // test (SLIP-105 review #4). Cloning is cheap (two Strings). Existing
            // tests don't read this, so their behaviour is unchanged.
            self.pulled_credentials
                .lock()
                .unwrap()
                .push(credentials.clone());
            if self.hung {
                // Return a future that never completes (sleeps forever).
                // Under `start_paused = true`, this will cause the timeout to fire.
                return Box::pin(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(u64::MAX)).await;
                    Ok(())
                });
            }
            let result = if self.pull_ok {
                Ok(())
            } else {
                Err(RuntimeError::PullFailed("mock pull failure".to_string()))
            };
            Box::pin(async move { result })
        }

        fn create_and_start<'a>(
            &'a self,
            opts: ContainerStartOptions<'a>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(String, u16), RuntimeError>> + Send + 'a>,
        > {
            self.call_log
                .lock()
                .unwrap()
                .push("create_and_start".to_string());
            self.recorded_app_env
                .lock()
                .unwrap()
                .push(opts.env_vars.to_vec());
            self.starts.lock().unwrap().push((
                opts.tag.to_owned(),
                opts.command.map(<[String]>::to_vec),
                opts.security.read_only,
            ));
            let id = if matches!(opts.tag, "old" | "previous") {
                "fallback-id".into()
            } else {
                self.container_id.clone()
            };
            let result = Ok((id, self.container_port));
            Box::pin(async move { result })
        }

        fn stop_and_remove<'a>(
            &'a self,
            container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            self.call_log
                .lock()
                .unwrap()
                .push("stop_and_remove".to_string());
            Box::pin(async move {
                if !self.removal_delay.is_zero() {
                    tokio::time::sleep(self.removal_delay).await;
                }
                self.removed.lock().unwrap().push(container_id.to_owned());
                self.stop_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn stop_container<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            self.call_log
                .lock()
                .unwrap()
                .push("stop_container".to_string());
            self.stop_only_count.fetch_add(1, Ordering::SeqCst);
            let ok = self.stop_ok;
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    Err(RuntimeError::ContainerError(
                        "mock stop_container failure".to_string(),
                    ))
                }
            })
        }

        fn start_container<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            self.call_log
                .lock()
                .unwrap()
                .push("start_container".to_string());
            self.start_count.fetch_add(1, Ordering::SeqCst);
            let ok = self.start_ok;
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    Err(RuntimeError::ContainerError(
                        "mock start_container failure".to_string(),
                    ))
                }
            })
        }

        fn inspect_container_port<'a>(
            &'a self,
            _container_id: &'a str,
            _container_port: u16,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>,
        > {
            let port = self.restart_port.unwrap_or(self.container_port);
            Box::pin(async move { Ok(port) })
        }

        fn worker_started_cleanly<'a>(
            &'a self,
            id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>,
        > {
            if self.worker_restarted {
                return Box::pin(async { Ok(false) });
            }
            self.container_is_running(id)
        }

        fn container_is_running<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>,
        > {
            if self.hung_container_check {
                // Return a future that never completes (sleeps forever).
                // Under `start_paused = true`, this will cause the timeout to fire
                // after the container has been created.
                return Box::pin(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(u64::MAX)).await;
                    Ok(true)
                });
            }
            // Mock containers are always running unless explicitly set otherwise
            Box::pin(async { Ok(true) })
        }

        fn container_exists<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(true) })
        }

        fn extract_file<'a>(
            &'a self,
            _image: &'a str,
            tag: &'a str,
            path: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Option<Vec<u8>>, RuntimeError>> + Send + 'a,
            >,
        > {
            if tag == "previous" {
                return Box::pin(async move { Ok(self.previous_config.clone()) });
            }
            // When in pod-support mode, route /slip/slip.toml to extract_result
            // and all other paths (e.g. the manifest) to manifest_extract_result.
            let result = if let Some(ref manifest_result) = self.manifest_extract_result
                && path != "/slip/slip.toml"
            {
                // Manifest extraction path
                match manifest_result {
                    Ok(opt) => Ok(opt.clone()),
                    Err(e) => Err(clone_runtime_error(e)),
                }
            } else {
                // slip.toml or default path
                match &self.extract_result {
                    Ok(opt) => Ok(opt.clone()),
                    Err(e) => Err(clone_runtime_error(e)),
                }
            };
            Box::pin(async move { result })
        }

        fn deploy_pod<'a>(
            &'a self,
            _manifest: &'a std::path::Path,
            _name: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<crate::runtime::PodInfo, RuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            self.call_log.lock().unwrap().push("deploy_pod".to_string());
            if self.pod_port.is_some() {
                let info = crate::runtime::PodInfo {
                    name: _name.to_string(),
                    containers: vec!["web".to_string()],
                };
                Box::pin(async move { Ok(info) })
            } else {
                Box::pin(async {
                    Err(RuntimeError::Unsupported(
                        "pod operations require Podman".to_string(),
                    ))
                })
            }
        }

        fn teardown_pod<'a>(
            &'a self,
            manifest: &'a std::path::Path,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            if self.pod_port.is_some() {
                self.torn_down.lock().unwrap().push(manifest.to_path_buf());
                self.teardown_count.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            } else {
                Box::pin(async {
                    Err(RuntimeError::Unsupported(
                        "pod operations require Podman".to_string(),
                    ))
                })
            }
        }

        fn pod_container_port<'a>(
            &'a self,
            _pod: &'a str,
            _container: &'a str,
            _container_port: u16,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>,
        > {
            let result = match self.pod_port {
                Some(port) => Ok(port),
                None => Err(RuntimeError::Unsupported(
                    "pod operations require Podman".to_string(),
                )),
            };
            Box::pin(async move { result })
        }

        fn list_by_label<'a>(
            &'a self,
            _label_key: &'a str,
            _label_value: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Vec<crate::runtime::ContainerInfo>, RuntimeError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move { Ok(Vec::new()) })
        }

        fn container_logs<'a>(
            &'a self,
            _container_id: &'a str,
            _since: Option<i64>,
            _follow: bool,
        ) -> std::pin::Pin<
            Box<
                dyn futures_util::Stream<Item = Result<crate::runtime::LogStreamItem, RuntimeError>>
                    + Send
                    + 'a,
            >,
        > {
            // The deploy tests don't exercise log streaming; return an empty stream.
            Box::pin(futures_util::stream::empty())
        }

        fn run_oneshot<'a>(
            &'a self,
            spec: &'a OneShotSpec,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<OneShotResult, RuntimeError>> + Send + 'a>,
        > {
            self.call_log
                .lock()
                .unwrap()
                .push("run_oneshot".to_string());
            self.recorded_oneshot_specs
                .lock()
                .unwrap()
                .push(spec.clone());
            if self.hung_oneshot {
                if let Some(ref slot) = spec.container_id_slot
                    && let Ok(mut guard) = slot.lock()
                {
                    *guard = Some("mock-hook-container-id".to_string());
                }
                return Box::pin(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(u64::MAX)).await;
                    Ok(OneShotResult::Succeeded)
                });
            }
            let result = match &self.oneshot_result {
                Ok(res) => Ok(res.clone()),
                Err(e) => Err(clone_runtime_error(e)),
            };
            Box::pin(async move { result })
        }
    }

    // ── Mock: ReverseProxy ────────────────────────────────────────────────────

    type RecordedRoutes = Arc<std::sync::Mutex<Vec<(String, Vec<Route>)>>>;
    type RecordedRemovals = Arc<std::sync::Mutex<Vec<(String, usize, usize)>>>;

    struct MockCaddy {
        ok: bool,
        fail_first_switch: bool,
        recorded_routes: RecordedRoutes,
        removed_ranges: RecordedRemovals,
    }

    impl MockCaddy {
        fn success() -> Self {
            Self {
                ok: true,
                fail_first_switch: false,
                recorded_routes: Arc::new(std::sync::Mutex::new(Vec::new())),
                removed_ranges: Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }

        fn failing() -> Self {
            Self {
                ok: false,
                fail_first_switch: false,
                recorded_routes: Arc::new(std::sync::Mutex::new(Vec::new())),
                removed_ranges: Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }

        fn recorded_routes(&self) -> Vec<(String, Vec<Route>)> {
            self.recorded_routes.lock().unwrap().clone()
        }

        fn removed_ranges(&self) -> Vec<(String, usize, usize)> {
            self.removed_ranges.lock().unwrap().clone()
        }
    }

    impl ReverseProxy for MockCaddy {
        fn set_route<'a>(
            &'a self,
            _app_name: &'a str,
            _domain: &'a str,
            _upstream_port: u16,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            let result = if self.ok {
                Ok(())
            } else {
                Err(CaddyError::RouteUpdateFailed(
                    "mock caddy failure".to_string(),
                ))
            };
            Box::pin(async move { result })
        }

        fn remove_route<'a>(
            &'a self,
            _app_name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }

        fn set_routes<'a>(
            &'a self,
            app_name: &'a str,
            routes: &'a [Route],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            self.recorded_routes
                .lock()
                .unwrap()
                .push((app_name.to_string(), routes.to_vec()));
            let result = if self.ok
                && !(self.fail_first_switch && self.recorded_routes.lock().unwrap().len() == 1)
            {
                Ok(())
            } else {
                Err(CaddyError::RouteUpdateFailed(
                    "mock caddy failure".to_string(),
                ))
            };
            Box::pin(async move { result })
        }

        fn remove_routes<'a>(
            &'a self,
            app_name: &'a str,
            route_count: usize,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            self.removed_ranges
                .lock()
                .unwrap()
                .push((app_name.to_string(), 0, route_count));
            Box::pin(async { Ok(()) })
        }

        fn remove_route_range<'a>(
            &'a self,
            app_name: &'a str,
            start: usize,
            end: usize,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            self.removed_ranges
                .lock()
                .unwrap()
                .push((app_name.to_string(), start, end));
            Box::pin(async { Ok(()) })
        }
    }

    // ── Mock: HealthCheck ─────────────────────────────────────────────────────

    struct MockHealth {
        ok: bool,
        /// If true, `check` returns a future that never completes (for timeout tests).
        hung: bool,
        /// When `ok == false`, return this error variant instead of the default
        /// `Unhealthy` (used to exercise the `health_unexpected_status` reason).
        unexpected_status: bool,
    }

    impl MockHealth {
        fn passing() -> Self {
            Self {
                ok: true,
                hung: false,
                unexpected_status: false,
            }
        }

        fn failing() -> Self {
            Self {
                ok: false,
                hung: false,
                unexpected_status: false,
            }
        }

        /// Return `HealthError::UnexpectedStatus` from `check` — used to
        /// exercise the `[health_unexpected_status]` deploy reason tag.
        fn unexpected_status() -> Self {
            Self {
                ok: false,
                hung: false,
                unexpected_status: true,
            }
        }
    }

    impl HealthCheck for MockHealth {
        fn check<'a>(
            &'a self,
            _host_port: u16,
            _config: &'a HealthConfig,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), HealthError>> + Send + 'a>>
        {
            if self.hung {
                // Return a future that never completes (sleeps forever).
                // Under `start_paused = true`, this will cause the timeout to fire.
                return Box::pin(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(u64::MAX)).await;
                    Ok(())
                });
            }
            let result = if self.ok {
                Ok(())
            } else if self.unexpected_status {
                Err(HealthError::UnexpectedStatus {
                    expected: "200".to_string(),
                    actual: 307,
                    url: "http://127.0.0.1:54321/health".to_string(),
                    attempts: 3,
                })
            } else {
                Err(HealthError::Unhealthy {
                    retries: 3,
                    url: "http://127.0.0.1:54321/health".to_string(),
                })
            };
            Box::pin(async move { result })
        }
    }

    // ── Test helpers ──────────────────────────────────────────────────────────

    fn test_slip_config(storage_path: std::path::PathBuf) -> SlipConfig {
        SlipConfig {
            providers: Default::default(),
            server: ServerConfig::default(),
            caddy: CaddyConfig::default(),
            auth: AuthConfig {
                secret: "test-secret".to_string(),
            },
            registries: RegistriesConfig::default(),
            storage: StorageConfig { path: storage_path },
            runtime: crate::config::RuntimeConfig::default(),
            preview: None,
            deploy: None,
        }
    }

    fn test_app_config() -> AppConfig {
        AppConfig {
            app: AppInfo {
                name: "testapp".to_string(),
                image: "ghcr.io/org/testapp".to_string(),
                secret: None,
                command: None,
            },
            routing: RoutingConfig {
                domain: Some("testapp.example.com".to_string()),
                listen: None,
                port: Some(3000),
                routes: vec![],
                tls: None,
            },
            health: HealthConfig {
                // No health path — check always passes without any HTTP call.
                path: None,
                interval: Duration::from_millis(1),
                timeout: Duration::from_millis(10),
                retries: 1,
                start_period: Duration::ZERO,
                expect_status: None,
            },
            deploy: DeployConfig {
                strategy: "blue-green".to_string(),
                // Zero drain timeout so tests don't sleep.
                drain_timeout: Duration::ZERO,
                timeout: None,
                hooks: None,
            },
            env: HashMap::new(),
            env_file: None,
            resources: ResourceConfig::default(),
            security: crate::config::AppSecurityConfig::default(),
            network: crate::config::NetworkConfig::default(),
            preview: None,
            volumes: Vec::new(),
            needs: Default::default(),
        }
    }

    fn test_deploy_ctx() -> DeployContext {
        DeployContext::new(
            "dep_test001".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        )
    }

    /// Build a `DeploySharedState` backed by real in-memory structures.
    fn make_shared<'a>(
        config: &'a SlipConfig,
        apps: &'a RwLock<HashMap<String, AppConfig>>,
        app_states: &'a RwLock<HashMap<String, AppRuntimeState>>,
        deploys: &'a DashMap<String, DeployContext>,
    ) -> DeploySharedState<'a> {
        DeploySharedState {
            config,
            apps,
            app_states,
            deploys,
            db: Db::open_in_memory().expect("in-memory db for tests"),
            registries: Vec::new(),
            secrets_store: None,
            services: None,
            active_hook_container: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Build a `DeploySharedState` with an externally-owned `Db` (e.g. for
    /// asserting SQLite persistence after the deploy completes).
    fn make_shared_with_db<'a>(
        config: &'a SlipConfig,
        apps: &'a RwLock<HashMap<String, AppConfig>>,
        app_states: &'a RwLock<HashMap<String, AppRuntimeState>>,
        deploys: &'a DashMap<String, DeployContext>,
        db: Db,
    ) -> DeploySharedState<'a> {
        DeploySharedState {
            config,
            apps,
            app_states,
            deploys,
            db,
            registries: Vec::new(),
            secrets_store: None,
            services: None,
            active_hook_container: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// Build a `DeploySharedState` with a populated merged-registry table
    /// (for the two-registry integration test, SLIP-105 review #4).
    fn make_shared_with_registries<'a>(
        config: &'a SlipConfig,
        apps: &'a RwLock<HashMap<String, AppConfig>>,
        app_states: &'a RwLock<HashMap<String, AppRuntimeState>>,
        deploys: &'a DashMap<String, DeployContext>,
        registries: Vec<crate::registry::ResolvedRegistry>,
    ) -> DeploySharedState<'a> {
        DeploySharedState {
            config,
            apps,
            app_states,
            deploys,
            db: Db::open_in_memory().expect("in-memory db for tests"),
            registries,
            secrets_store: None,
            services: None,
            active_hook_container: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    /// Happy path: pull → start → health → switch → complete.
    #[tokio::test]
    async fn test_happy_path_full_deploy() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = test_deploy_ctx();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Deploy should be recorded as Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.finished_at.is_some());
        assert!(recorded.error.is_none());

        // App runtime state should show Running with the new container.
        let states = app_states.read().await;
        let app = states.get("testapp").expect("app state should exist");
        assert_eq!(app.status, AppStatus::Running);
        assert_eq!(app.current_tag.as_deref(), Some("v1.0.0"));
        assert_eq!(
            app.current_container_id.as_deref(),
            Some("mock-container-id")
        );
        assert_eq!(app.current_port, Some(54321));
    }

    /// SLIP-105 review #4: deploy-level two-registry integration test.
    ///
    /// Proves `execute_deploy_inner` calls `resolve_registry_credential`
    /// per-image and passes the resolved cred to `pull_image`: a main image
    /// on ghcr.io + a sidecar on localhost:5000 receive distinct correct
    /// creds in one deploy cycle. This is the CI-verifiable proof of the
    /// ticket's #1 acceptance criterion ("two registries in one deploy cycle")
    /// at the wiring level (not just the resolver unit level).
    #[tokio::test]
    async fn test_two_registries_one_deploy_cycle_distinct_creds() {
        use crate::registry::{RegistryCredSource, ResolvedRegistry};

        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());

        // App: main image on ghcr.io, sidecar on localhost:5000.
        let mut app = test_app_config();
        app.app.image = "ghcr.io/me/mainapp".to_string();
        let apps_map = HashMap::from([("testapp".to_string(), app)]);
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps_map);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        // Merged registry table: two registries, distinct creds.
        let registries = vec![
            ResolvedRegistry {
                url: "ghcr.io".to_string(),
                username: Some("ghcr-user".to_string()),
                password: "ghcr-tok".to_string(),
                source: RegistryCredSource::Toml,
            },
            ResolvedRegistry {
                url: "localhost:5000".to_string(),
                username: Some("ci".to_string()),
                password: "local-tok".to_string(),
                source: RegistryCredSource::Toml,
            },
        ];

        let docker = MockDocker::new();
        let cred_log = docker.pulled_credentials();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        // Deploy context: main image on ghcr.io + a sidecar on localhost:5000.
        let mut ctx = DeployContext::new(
            "dep_two_reg_001".to_string(),
            "testapp".to_string(),
            "ghcr.io/me/mainapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        );
        ctx.images.insert(
            "sidecar".to_string(),
            "localhost:5000/internal/svc:latest".to_string(),
        );

        execute_deploy_inner(
            make_shared_with_registries(&config, &apps, &app_states, &deploys, registries),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // The deploy should complete (the mock pull never fails).
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(
            recorded.status,
            DeployStatus::Completed,
            "deploy should complete: {:?}",
            recorded.error
        );

        // Two pull_image calls: main (ghcr.io) then sidecar (localhost:5000).
        let pulls = cred_log.lock().unwrap();
        assert_eq!(pulls.len(), 2, "expected exactly two pull_image calls");

        // Main image pull received the ghcr.io cred.
        let main_cred = pulls[0].as_ref().expect("main pull should have a cred");
        assert_eq!(main_cred.username, "ghcr-user");
        assert_eq!(main_cred.password, "ghcr-tok");

        // Sidecar pull received the localhost:5000 cred — distinct from main.
        let side_cred = pulls[1].as_ref().expect("sidecar pull should have a cred");
        assert_eq!(side_cred.username, "ci");
        assert_eq!(side_cred.password, "local-tok");

        assert_ne!(
            main_cred.password, side_cred.password,
            "distinct creds per image in one deploy cycle"
        );
    }

    /// First deploy: no old container to stop — `stop_and_remove` for old
    /// container should never be called.
    #[tokio::test]
    async fn test_first_deploy_no_old_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // `stop_and_remove` should not have been called (no old container).
        assert_eq!(stop_count.load(Ordering::SeqCst), 0);

        // Status should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
    }

    /// Subsequent deploy: an old container exists and should be stopped after
    /// the new one is live.
    #[tokio::test]
    async fn test_subsequent_deploy_stops_old_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with an existing container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-container-id".to_string()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // `stop_and_remove` should have been called exactly once (old container).
        assert_eq!(stop_count.load(Ordering::SeqCst), 1);

        // New container should now be current.
        let states = app_states.read().await;
        let app = states.get("testapp").unwrap();
        assert_eq!(
            app.current_container_id.as_deref(),
            Some("mock-container-id")
        );
        assert_eq!(
            app.previous_container_id.as_deref(),
            Some("old-container-id")
        );
    }

    /// Health check failure: new container should be stopped, deploy recorded
    /// as Failed.
    #[tokio::test]
    async fn test_health_check_failure_stops_new_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::failing(); // health check always fails

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // New container should have been stopped (rollback).
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "new container should be stopped"
        );

        // Deploy should be Failed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("health check failed")
        );

        // App runtime state should NOT have been updated to the new container.
        let states = app_states.read().await;
        assert!(
            states.get("testapp").is_none(),
            "app state should not have been set"
        );
    }

    /// `HealthError::UnexpectedStatus` propagates as the
    /// `[health_unexpected_status]` SLIP-91 terminal tag (AC11). Exit code
    /// stays 5 (DEPLOY_FAILED) — unchanged by this test, exercised in CLI tests.
    #[tokio::test]
    async fn test_health_unexpected_status_propagates_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::unexpected_status();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // New container should have been stopped (rollback).
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "new container should be stopped"
        );

        // Deploy should be Failed and the error must carry the new tag.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        let err = recorded.error.as_deref().unwrap_or("");
        assert!(
            err.contains("[health_unexpected_status]"),
            "must carry health_unexpected_status tag, got: {err}"
        );
        // Structured detail (no bodies/headers).
        assert!(err.contains("expected 200"), "must carry expected: {err}");
        assert!(err.contains("got 307"), "must carry actual: {err}");
        assert!(
            err.contains("after 3 attempts"),
            "must carry attempts: {err}"
        );
        assert!(
            !err.contains("body") && !err.contains("header"),
            "must not leak bodies or headers: {err}"
        );
    }

    /// Image pull failure: deploy should fail early without starting a container.
    #[tokio::test]
    async fn test_image_pull_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::failing_pull();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // No containers should have been started or stopped.
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            0,
            "no container stop should occur"
        );

        // Deploy should be Failed with a pull error.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("image pull failed")
        );

        // App state should be untouched.
        let states = app_states.read().await;
        assert!(states.get("testapp").is_none());
    }

    /// Caddy route update failure: new container should be stopped, old
    /// container should remain, deploy recorded as Failed.
    #[tokio::test]
    async fn test_caddy_route_failure_stops_new_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate with an old container to verify it is NOT stopped.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-container-keep".to_string()),
                current_port: Some(50001),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::failing(); // Caddy always fails
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // New container should have been stopped (rollback), but only once.
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "only new container should be stopped"
        );

        // Deploy should be Failed with a caddy error.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("caddy route update failed")
        );

        // Old container should still be current (state not updated).
        let states = app_states.read().await;
        let app = states.get("testapp").unwrap();
        assert_eq!(
            app.current_container_id.as_deref(),
            Some("old-container-keep"),
            "old container should be preserved"
        );
    }

    // ── Config extraction integration tests ───────────────────────────────────

    fn valid_repo_config_bytes(app_name: &str) -> Vec<u8> {
        format!(
            r#"
[app]
name = "{app_name}"
kind = "container"

[health]
path = "/healthz"

[defaults.resources]
memory = "256m"
"#
        )
        .into_bytes()
    }

    /// Deploy with a valid repo config in the image: merged config should be used.
    #[tokio::test]
    async fn test_deploy_with_repo_config_uses_merged_config() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        // Server config has no health path
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::with_repo_config(valid_repo_config_bytes("testapp"));
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = test_deploy_ctx();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Deploy should succeed even with a repo config present
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());
    }

    /// Deploy with no repo config in the image: server config used (backwards compat).
    #[tokio::test]
    async fn test_deploy_without_repo_config_uses_server_config() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        // extract_file returns None (file not found in image)
        let docker = MockDocker::with_no_repo_config();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = test_deploy_ctx();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Deploy should succeed using server config only
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());
    }

    /// Deploy with invalid TOML in the repo config: deploy fails with parse error.
    #[tokio::test]
    async fn test_deploy_with_invalid_repo_config_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        // extract_file returns Some(invalid TOML bytes)
        let docker = MockDocker::with_repo_config(b"[app\ninvalid toml!!!".to_vec());
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to parse repo config")
        );
    }

    /// Deploy with `extract_file` returning `Unsupported`: deploy continues
    /// with server config (backwards compat for runtimes without extraction).
    #[tokio::test]
    async fn test_deploy_with_unsupported_extract_file_continues() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        // MockDocker::new() returns Unsupported by default
        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = test_deploy_ctx();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Should complete successfully using server config
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());
    }

    /// Deploy where `extract_file` returns a non-Unsupported error: deploy fails.
    #[tokio::test]
    async fn test_deploy_with_extract_file_fatal_error_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        // A connection error — not Unsupported — should abort the deploy
        let docker = MockDocker::with_extract_error(RuntimeError::Connection(
            "network unreachable".to_string(),
        ));
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to extract config from image")
        );
    }

    /// Deploy where repo config's app name doesn't match the deploy app: fails.
    #[tokio::test]
    async fn test_deploy_repo_config_name_mismatch_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        // Repo config has a different app name
        let docker = MockDocker::with_repo_config(valid_repo_config_bytes("differentapp"));
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("does not match deploy app")
        );
    }

    // ── Pod deploy helpers ────────────────────────────────────────────────────

    /// A minimal Kubernetes Pod YAML suitable for pod deploy tests.
    const POD_YAML_FIXTURE: &str = r#"apiVersion: v1
kind: Pod
metadata:
  name: testapp
  labels:
    app: testapp
spec:
  containers:
    - name: web
      image: ghcr.io/org/testapp:latest
      ports:
        - containerPort: 3000
          hostPort: 3000
"#;

    /// Build a pod-kind repo config TOML for `app_name`, pointing to `pod.yaml`.
    fn pod_repo_config_bytes(app_name: &str) -> Vec<u8> {
        format!(
            r#"
[app]
name = "{app_name}"
kind = "pod"
manifest = "/slip/pod.yaml"

[routing]
container = "web"

[health]
path = "/health"
"#
        )
        .into_bytes()
    }

    /// A `DeployContext` for pod tests (same app, different deploy id).
    fn pod_deploy_ctx() -> DeployContext {
        DeployContext::new(
            "dep_pod001".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v2.0.0".to_string(),
            TriggerSource::Webhook,
        )
    }

    // ── Pod deploy tests ──────────────────────────────────────────────────────

    /// Happy-path pod blue-green deploy: should complete, record pod name, and
    /// set `current_pod_name` + `current_port` on the app state.
    #[tokio::test]
    async fn test_pod_deploy_happy_path() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::with_pod_support(
            pod_repo_config_bytes("testapp"),
            POD_YAML_FIXTURE.as_bytes().to_vec(),
            44444,
        );
        let teardown_count = docker.teardown_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = pod_deploy_ctx();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Deploy should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());
        assert!(recorded.new_pod_name.is_some(), "pod name should be set");
        assert!(
            recorded.new_manifest_path.is_some(),
            "manifest path should be set"
        );
        assert_eq!(recorded.new_port, Some(44444));

        // App state should have pod fields set.
        let states = app_states.read().await;
        let app = states.get("testapp").expect("app state should exist");
        assert_eq!(app.status, AppStatus::Running);
        assert_eq!(app.current_tag.as_deref(), Some("v2.0.0"));
        assert!(
            app.current_pod_name.is_some(),
            "current_pod_name should be set"
        );
        assert!(
            app.current_manifest_path.is_some(),
            "current_manifest_path should be set"
        );
        assert_eq!(app.current_port, Some(44444));
        // No teardown of old pod since this is a first deploy.
        assert_eq!(teardown_count.load(Ordering::SeqCst), 0);
    }

    /// Pod deploy health failure: new pod should be torn down, deploy fails.
    #[tokio::test]
    async fn test_pod_deploy_health_failure_tears_down_new_pod() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::with_pod_support(
            pod_repo_config_bytes("testapp"),
            POD_YAML_FIXTURE.as_bytes().to_vec(),
            44444,
        );
        let teardown_count = docker.teardown_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::failing(); // health check fails

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut pod_deploy_ctx(),
        )
        .await;

        // Deploy should be Failed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("health check failed")
        );

        // New pod should have been torn down.
        assert_eq!(
            teardown_count.load(Ordering::SeqCst),
            1,
            "new pod should be torn down on health failure"
        );

        // App state should not have been updated.
        let states = app_states.read().await;
        assert!(
            states.get("testapp").is_none(),
            "app state should not have been set on failure"
        );
    }

    /// Pod deploy: kind=pod but repo config has no `manifest` field → fails.
    #[tokio::test]
    async fn test_pod_deploy_missing_manifest_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        // Repo config is pod kind but has no manifest path.
        let no_manifest_toml = br#"
[app]
name = "testapp"
kind = "pod"

[routing]
container = "web"
"#
        .to_vec();

        let docker = MockDocker::with_pod_support(
            no_manifest_toml,
            POD_YAML_FIXTURE.as_bytes().to_vec(),
            44444,
        );
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut pod_deploy_ctx(),
        )
        .await;

        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded.error.as_deref().unwrap_or("").contains("manifest"),
            "error should mention manifest: {:?}",
            recorded.error
        );
    }

    /// First pod deploy with no old pod: teardown should NOT be called.
    #[tokio::test]
    async fn test_pod_first_deploy_no_old_pod() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        // No pre-existing pod state.
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::with_pod_support(
            pod_repo_config_bytes("testapp"),
            POD_YAML_FIXTURE.as_bytes().to_vec(),
            55555,
        );
        let teardown_count = docker.teardown_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut pod_deploy_ctx(),
        )
        .await;

        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        // teardown_pod should NOT have been called (no old pod).
        assert_eq!(
            teardown_count.load(Ordering::SeqCst),
            0,
            "teardown_pod should not be called on first pod deploy"
        );
    }

    /// Subsequent pod deploy: old pod manifest should be torn down after new pod is live.
    #[tokio::test]
    async fn test_pod_subsequent_deploy_tears_down_old_pod() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with an existing pod.
        let old_manifest_path = tmp.path().join("manifests").join("testapp-old.yaml");
        std::fs::create_dir_all(old_manifest_path.parent().unwrap()).unwrap();
        std::fs::write(&old_manifest_path, b"old manifest content").unwrap();

        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1.0.0".to_string()),
                current_pod_name: Some("testapp-oldpod".to_string()),
                current_manifest_path: Some(old_manifest_path.clone()),
                current_port: Some(40000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::with_pod_support(
            pod_repo_config_bytes("testapp"),
            POD_YAML_FIXTURE.as_bytes().to_vec(),
            55556,
        );
        let teardown_count = docker.teardown_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut pod_deploy_ctx(),
        )
        .await;

        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);

        // teardown_pod should have been called exactly once (old pod).
        assert_eq!(
            teardown_count.load(Ordering::SeqCst),
            1,
            "old pod should be torn down after successful deploy"
        );

        // New pod should now be current.
        let states = app_states.read().await;
        let app = states.get("testapp").unwrap();
        assert_eq!(app.current_port, Some(55556));
        assert!(app.current_pod_name.is_some());
        // New pod name should be different from old.
        assert_ne!(
            app.current_pod_name.as_deref(),
            Some("testapp-oldpod"),
            "new pod should have a different name"
        );
    }

    // ── Rollback deploy tests ────────────────────────────────────────────────

    /// Deploy with TriggerSource::Rollback should complete and record the
    /// correct trigger source.
    #[tokio::test]
    async fn test_rollback_deploy_uses_trigger_source() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        let mut ctx = DeployContext::new(
            "dep_rollback001".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Rollback,
        );

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Deploy should complete successfully.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());
        // Verify trigger source is Rollback.
        assert_eq!(recorded.triggered_by, TriggerSource::Rollback);
    }

    /// Rollback should flip current_tag ↔ previous_tag.
    /// Pre-populate with current=v2.0, previous=v1.0, then deploy v1.0 (rollback).
    /// After deploy: current=v1.0, previous=v2.0.
    #[tokio::test]
    async fn test_rollback_updates_previous_tag() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with current=v2.0, previous=v1.0.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v2.0".to_string()),
                previous_tag: Some("v1.0".to_string()),
                current_container_id: Some("old-container".to_string()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        // Deploy v1.0 — simulating a rollback.
        let mut ctx = DeployContext::new(
            "dep_rollback002".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0".to_string(),
            TriggerSource::Rollback,
        );

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // After rollback deploy: current_tag=v1.0, previous_tag=v2.0.
        let states = app_states.read().await;
        let app = states.get("testapp").expect("app state should exist");
        assert_eq!(app.current_tag.as_deref(), Some("v1.0"));
        assert_eq!(app.previous_tag.as_deref(), Some("v2.0"));
    }

    // ── Secrets injection tests ────────────────────────────────────────────────

    #[test]
    fn test_resolve_env_vars_without_secrets() {
        let app_config = AppConfig {
            app: AppInfo {
                name: "testapp".to_string(),
                image: "ghcr.io/org/testapp".to_string(),
                secret: None,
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
            env: HashMap::from([
                ("KEY_A".to_string(), "val_a".to_string()),
                ("KEY_B".to_string(), "val_b".to_string()),
            ]),
            env_file: None,
            resources: ResourceConfig::default(),
            security: crate::config::AppSecurityConfig::default(),
            network: crate::config::NetworkConfig::default(),
            preview: None,
            volumes: Vec::new(),
            needs: Default::default(),
        };

        let vars = resolve_env_vars_for_app(&app_config, None, "testapp").unwrap();
        assert_eq!(vars.len(), 2);
        assert!(vars.contains(&"KEY_A=val_a".to_string()));
        assert!(vars.contains(&"KEY_B=val_b".to_string()));
    }

    #[test]
    fn test_resolve_env_vars_with_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::secrets::SecretsStore::new(tmp.path().join("secrets")).unwrap();
        store
            .set("testapp", "DB_URL", "postgres://secret/db")
            .unwrap();
        store.set("testapp", "API_KEY", "sk-secret").unwrap();

        let app_config = AppConfig {
            app: AppInfo {
                name: "testapp".to_string(),
                image: "ghcr.io/org/testapp".to_string(),
                secret: None,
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
            env: HashMap::from([("KEY_A".to_string(), "val_a".to_string())]),
            env_file: None,
            resources: ResourceConfig::default(),
            security: crate::config::AppSecurityConfig::default(),
            network: crate::config::NetworkConfig::default(),
            preview: None,
            volumes: Vec::new(),
            needs: Default::default(),
        };

        let vars = resolve_env_vars_for_app(&app_config, Some(&store), "testapp").unwrap();
        assert_eq!(vars.len(), 3);
        assert!(vars.contains(&"KEY_A=val_a".to_string()));
        assert!(vars.contains(&"DB_URL=postgres://secret/db".to_string()));
        assert!(vars.contains(&"API_KEY=sk-secret".to_string()));
    }

    #[test]
    fn test_secrets_override_env() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::secrets::SecretsStore::new(tmp.path().join("secrets")).unwrap();
        // Secret with the same key as an env var
        store.set("testapp", "DB_URL", "secret-value").unwrap();

        let app_config = AppConfig {
            app: AppInfo {
                name: "testapp".to_string(),
                image: "ghcr.io/org/testapp".to_string(),
                secret: None,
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
            env: HashMap::from([("DB_URL".to_string(), "env-value".to_string())]),
            env_file: None,
            resources: ResourceConfig::default(),
            security: crate::config::AppSecurityConfig::default(),
            network: crate::config::NetworkConfig::default(),
            preview: None,
            volumes: Vec::new(),
            needs: Default::default(),
        };

        let vars = resolve_env_vars_for_app(&app_config, Some(&store), "testapp").unwrap();
        // Only one entry for DB_URL, and it should be the secret value
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0], "DB_URL=secret-value");
    }

    #[test]
    fn test_deploy_without_secrets_still_works() {
        // No secrets store → same behavior as before
        let app_config = AppConfig {
            app: AppInfo {
                name: "testapp".to_string(),
                image: "ghcr.io/org/testapp".to_string(),
                secret: None,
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
            env: HashMap::from([("KEY_A".to_string(), "val_a".to_string())]),
            env_file: None,
            resources: ResourceConfig::default(),
            security: crate::config::AppSecurityConfig::default(),
            network: crate::config::NetworkConfig::default(),
            preview: None,
            volumes: Vec::new(),
            needs: Default::default(),
        };

        let vars = resolve_env_vars_for_app(&app_config, None, "testapp").unwrap();
        assert_eq!(vars, vec!["KEY_A=val_a"]);
    }

    // ── parse_image_ref tests ──────────────────────────────────────────────────

    #[test]
    fn parse_image_ref_standard_tag() {
        let (image, tag) = parse_image_ref("ghcr.io/org/app:v1.2.3");
        assert_eq!(image, "ghcr.io/org/app");
        assert_eq!(tag, "v1.2.3");
    }

    #[test]
    fn parse_image_ref_digest() {
        let (image, tag) = parse_image_ref("ghcr.io/org/app@sha256:abc123def456");
        assert_eq!(image, "ghcr.io/org/app");
        assert_eq!(tag, "sha256:abc123def456");
    }

    #[test]
    fn parse_image_ref_no_tag_defaults_latest() {
        let (image, tag) = parse_image_ref("ghcr.io/org/app");
        assert_eq!(image, "ghcr.io/org/app");
        assert_eq!(tag, "latest");
    }

    #[test]
    fn parse_image_ref_short_name() {
        let (image, tag) = parse_image_ref("redis:7-alpine");
        assert_eq!(image, "redis");
        assert_eq!(tag, "7-alpine");
    }

    #[test]
    fn parse_image_ref_registry_with_port() {
        // registry:5000 is a port, not a tag
        let (image, tag) = parse_image_ref("registry:5000/img:v1");
        assert_eq!(image, "registry:5000/img");
        assert_eq!(tag, "v1");
    }

    // ── Recreate strategy tests ───────────────────────────────────────────────

    fn recreate_app_config() -> AppConfig {
        AppConfig {
            deploy: DeployConfig {
                strategy: "recreate".to_string(),
                drain_timeout: Duration::ZERO,
                timeout: None,
                hooks: None,
            },
            ..test_app_config()
        }
    }

    /// Happy path: recreate with old container.
    /// Verify: stop_container called on old BEFORE create_and_start,
    /// remove_route called, health check passes, set_route called,
    /// stop_and_remove called on old (cleanup), status=Completed.
    #[tokio::test]
    async fn test_recreate_happy_path_full_deploy() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), recreate_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with an existing container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-container-id".to_string()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_only_count = docker.stop_only_count();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // stop_container should have been called on old (stop only, not remove)
        assert_eq!(
            stop_only_count.load(Ordering::SeqCst),
            1,
            "stop_container should be called on old container"
        );

        // stop_and_remove should have been called on old (cleanup after success)
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "stop_and_remove should be called on old container (cleanup)"
        );

        // Status should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());

        // New container should be current.
        let states = app_states.read().await;
        let app = states.get("testapp").unwrap();
        assert_eq!(
            app.current_container_id.as_deref(),
            Some("mock-container-id")
        );
        assert_eq!(
            app.previous_container_id.as_deref(),
            Some("old-container-id")
        );
    }

    /// First deploy with recreate: no old container to stop.
    /// Verify: stop_container NOT called, create_and_start called,
    /// stop_and_remove NOT called (no old to clean up), status=Completed.
    #[tokio::test]
    async fn test_recreate_first_deploy_no_old_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), recreate_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_only_count = docker.stop_only_count();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // stop_container should NOT have been called (no old container).
        assert_eq!(stop_only_count.load(Ordering::SeqCst), 0);
        // stop_and_remove should NOT have been called (no old to clean up).
        assert_eq!(stop_count.load(Ordering::SeqCst), 0);

        // Status should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn restarting_worker_never_replaces_old_worker() {
        for strategy in ["blue-green", "recreate"] {
            let tmp = tempfile::tempdir().unwrap();
            let config = test_slip_config(tmp.path().to_path_buf());
            let mut app = test_app_config();
            app.deploy.strategy = strategy.into();
            app.routing.domain = None;
            app.routing.port = None;
            let apps = RwLock::new(HashMap::from([("testapp".into(), app)]));
            let states = RwLock::new(HashMap::from([(
                "testapp".into(),
                AppRuntimeState {
                    current_container_id: Some("old".into()),
                    current_tag: Some("previous".into()),
                    ..Default::default()
                },
            )]));
            let deploys = DashMap::new();
            let docker = MockDocker {
                worker_restarted: true,
                ..MockDocker::with_repo_config(b"[app]\nname='testapp'\nkind='worker'".to_vec())
            };
            let mut ctx = test_deploy_ctx();
            execute_deploy_inner(
                make_shared(&config, &apps, &states, &deploys),
                &docker,
                &MockCaddy::success(),
                &MockHealth::passing(),
                &mut ctx,
            )
            .await;
            assert_eq!(ctx.status, DeployStatus::Failed);
            assert_eq!(
                states.read().await["testapp"]
                    .current_container_id
                    .as_deref(),
                Some("old")
            );
            assert_eq!(docker.stop_count.load(Ordering::SeqCst), 1);
            assert_eq!(
                docker.start_count.load(Ordering::SeqCst),
                u32::from(strategy == "recreate")
            );
        }
    }

    #[tokio::test]
    async fn tier_two_resolves_command_and_security_from_previous_image() {
        for previous_command in [None, Some("old-server")] {
            let tmp = tempfile::tempdir().unwrap();
            let config = test_slip_config(tmp.path().to_path_buf());
            let apps = RwLock::new(HashMap::from([("testapp".into(), recreate_app_config())]));
            let states = RwLock::new(HashMap::from([(
                "testapp".into(),
                AppRuntimeState {
                    current_container_id: Some("old".into()),
                    current_tag: Some("previous".into()),
                    ..Default::default()
                },
            )]));
            let deploys = DashMap::new();
            let store = crate::secrets::SecretsStore::new(tmp.path().join("secrets")).unwrap();
            store.set("testapp", "ADMIN", "scoped").unwrap();
            let mut shared = make_shared(&config, &apps, &states, &deploys);
            shared.secrets_store = Some(&store);
            let docker = MockDocker {
                start_ok: false,
                previous_config: previous_command.map(|cmd| format!("[app]\nname='testapp'\ncommand=['{cmd}']\n[deploy.hooks.pre_swap]\ncommand=['migrate']\nenv_from_secrets={{ URL='ADMIN' }}").into_bytes()),
                ..MockDocker::with_repo_config(b"[app]\nname='testapp'\ncommand=['new-server']\n[security]\nread_only=true\n[health]\npath='/new'".to_vec())
            };
            let mut ctx = test_deploy_ctx();
            execute_deploy_inner(
                shared,
                &docker,
                &MockCaddy::success(),
                &MockHealth::failing(),
                &mut ctx,
            )
            .await;
            assert!(
                ctx.error.as_deref().unwrap().contains("[rollback_tier2]"),
                "{:?}",
                ctx.error
            );
            let env = docker.recorded_app_env.lock().unwrap();
            assert_eq!(env[0], ["ADMIN=scoped"]);
            assert_eq!(env[1].is_empty(), previous_command.is_some());
            assert_eq!(
                *docker.starts.lock().unwrap(),
                vec![
                    ("v1.0.0".into(), Some(vec!["new-server".into()]), true),
                    (
                        "previous".into(),
                        previous_command.map(|cmd| vec![cmd.into()]),
                        false
                    ),
                ]
            );
        }
    }

    /// Recreate with health check failure: old container should be restarted.
    #[tokio::test]
    async fn test_recreate_health_check_failure_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), recreate_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with an existing container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-container-id".to_string()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_only_count = docker.stop_only_count();
        let start_count = docker.start_count();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::failing(); // health check always fails

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // stop_container should have been called on old.
        assert_eq!(stop_only_count.load(Ordering::SeqCst), 1);

        // start_container should have been called (Tier 1 rollback).
        assert_eq!(start_count.load(Ordering::SeqCst), 1);

        // stop_and_remove should have been called on new container (cleanup).
        assert_eq!(stop_count.load(Ordering::SeqCst), 1);

        // Status should be Failed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Tier 1 rollback"),
            "error should mention Tier 1 rollback: {:?}",
            recorded.error
        );
        assert!(!recorded.rollback_failed);
    }

    /// Recreate: old container won't stop → deploy fails immediately.
    #[tokio::test]
    async fn test_recreate_old_container_wont_stop() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), recreate_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with an existing container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-container-id".to_string()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker {
            stop_ok: false, // stop_container fails
            ..MockDocker::new()
        };
        let stop_only_count = docker.stop_only_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // stop_container should have been attempted.
        assert_eq!(stop_only_count.load(Ordering::SeqCst), 1);

        // Deploy should be Failed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed to stop old container")
        );
    }

    /// Recreate with no health check path: health check skipped, deploy completes.
    #[tokio::test]
    async fn test_recreate_no_health_check_path() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        // Use default app config which has health.path = None
        apps.insert("testapp".to_string(), recreate_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with an existing container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-container-id".to_string()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_only_count = docker.stop_only_count();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // stop_container should have been called on old.
        assert_eq!(stop_only_count.load(Ordering::SeqCst), 1);
        // stop_and_remove should have been called on old (cleanup).
        assert_eq!(stop_count.load(Ordering::SeqCst), 1);

        // Status should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());
    }

    /// Explicit blue-green strategy should behave exactly as before.
    #[tokio::test]
    async fn test_blue_green_unchanged_with_strategy_field() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        // Explicitly set strategy = "blue-green"
        let mut app_cfg = test_app_config();
        app_cfg.deploy.strategy = "blue-green".to_string();
        apps.insert("testapp".to_string(), app_cfg);
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Pre-populate app state with an existing container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-container-id".to_string()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // stop_and_remove should have been called exactly once (old container, after new is live).
        assert_eq!(stop_count.load(Ordering::SeqCst), 1);

        // Status should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
        assert!(recorded.error.is_none());

        // New container should be current.
        let states = app_states.read().await;
        let app = states.get("testapp").unwrap();
        assert_eq!(
            app.current_container_id.as_deref(),
            Some("mock-container-id")
        );
    }

    // ── Call-log ordering tests ───────────────────────────────────────────────

    /// Recreate strategy: stop_container before create_and_start.
    #[tokio::test]
    async fn test_recreate_stops_old_before_starting_new() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut app_config = test_app_config();
        app_config.deploy.strategy = "recreate".to_string();
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), app_config);
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Seed app_states with a prior running container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-ctr".into()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let call_log = docker.call_log();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // Assert ordering: stop_container before create_and_start.
        let log = call_log.lock().unwrap();
        let stop_idx = log.iter().position(|s| s == "stop_container");
        let create_idx = log.iter().position(|s| s == "create_and_start");
        assert!(stop_idx.is_some(), "stop_container should have been called");
        assert!(
            create_idx.is_some(),
            "create_and_start should have been called"
        );
        assert!(
            stop_idx.unwrap() < create_idx.unwrap(),
            "stop_container should be called before create_and_start in recreate strategy"
        );

        // Final status should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
    }

    /// Blue-green strategy: create_and_start before stop_and_remove.
    #[tokio::test]
    async fn test_blue_green_starts_new_before_stopping_old() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);

        // Seed app_states with a prior running container.
        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v0.9.0".to_string()),
                current_container_id: Some("old-ctr".into()),
                current_port: Some(50000),
                ..Default::default()
            },
        );
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let call_log = docker.call_log();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // Assert ordering: create_and_start before stop_and_remove.
        let log = call_log.lock().unwrap();
        let create_idx = log.iter().position(|s| s == "create_and_start");
        let stop_remove_idx = log.iter().position(|s| s == "stop_and_remove");
        assert!(
            create_idx.is_some(),
            "create_and_start should have been called"
        );
        assert!(
            stop_remove_idx.is_some(),
            "stop_and_remove should have been called"
        );
        assert!(
            create_idx.unwrap() < stop_remove_idx.unwrap(),
            "create_and_start should be called before stop_and_remove in blue-green strategy"
        );

        // Final status should be Completed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Completed);
    }

    // ── SQLite persistence tests ─────────────────────────────────────────────

    /// Deploy with MockHealth::passing persists Completed status to SQLite.
    #[tokio::test]
    async fn test_deploy_persists_final_status_to_sqlite() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();
        let db = Db::open_in_memory().unwrap();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = test_deploy_ctx();

        execute_deploy_inner(
            make_shared_with_db(&config, &apps, &app_states, &deploys, db.clone()),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Assert the deploy was persisted to SQLite with Completed status.
        let stored = db
            .get_deploy("dep_test001")
            .unwrap()
            .expect("deploy must be in SQLite");
        assert_eq!(stored.status, DeployStatus::Completed);
        assert!(
            stored.finished_at.is_some(),
            "finished_at should be set for a completed deploy"
        );
    }

    /// Deploy with MockHealth::failing persists Failed status to SQLite.
    #[tokio::test]
    async fn test_failed_deploy_persists_failed_status_to_sqlite() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();
        let db = Db::open_in_memory().unwrap();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::failing();
        let mut ctx = test_deploy_ctx();

        execute_deploy_inner(
            make_shared_with_db(&config, &apps, &app_states, &deploys, db.clone()),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        // Assert the deploy was persisted to SQLite with Failed status.
        let stored = db
            .get_deploy("dep_test001")
            .unwrap()
            .expect("deploy must be in SQLite");
        assert_eq!(stored.status, DeployStatus::Failed);
        assert!(
            stored.finished_at.is_some(),
            "finished_at should be set for a failed deploy"
        );
    }

    // ── Routing guard test ───────────────────────────────────────────────────

    /// HTTP (non-worker) app without routing must fail deploy with a clear error
    /// and NO create_and_start call.
    #[tokio::test]
    async fn test_http_app_without_routing_fails_deploy() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut app_config = test_app_config();
        // Remove routing: no domain, no port, no routes.
        app_config.routing = RoutingConfig {
            domain: None,
            listen: None,
            port: None,
            routes: vec![],
            tls: None,
        };
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), app_config);
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let call_log = docker.call_log();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut test_deploy_ctx(),
        )
        .await;

        // Deploy should be Failed.
        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("HTTP app requires routing"),
            "error should mention missing routing: {:?}",
            recorded.error
        );

        // No create_and_start should have been called.
        let log = call_log.lock().unwrap();
        assert!(
            !log.contains(&"create_and_start".to_string()),
            "create_and_start should NOT be called for app without routing: {:?}",
            *log
        );
    }

    // ── Deploy timeout tests ──────────────────────────────────────────────────

    fn serving_app(pod: bool) -> AppRuntimeState {
        AppRuntimeState {
            status: AppStatus::Running,
            current_tag: Some("old".into()),
            deploy_id: Some("old-deploy".into()),
            current_container_id: (!pod).then(|| "old-id".into()),
            current_pod_name: pod.then(|| "old-pod".into()),
            current_manifest_path: pod.then(|| "old.yaml".into()),
            current_port: Some(50000),
            current_routes: ["old.example.com", "alias.example.com"]
                .into_iter()
                .map(|hostname| RouteState {
                    hostname: hostname.into(),
                    listen: None,
                    port: 50000,
                })
                .collect(),
            ..Default::default()
        }
    }

    fn candidate_runtime(pod: bool) -> MockDocker {
        if pod {
            MockDocker::with_pod_support(
                pod_repo_config_bytes("testapp"),
                POD_YAML_FIXTURE.as_bytes().to_vec(),
                44444,
            )
        } else {
            MockDocker::new()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deploy_deadline_during_drain_only_retires_previous_workload() {
        for pod in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let config = test_slip_config(tmp.path().into());
            let mut app = test_app_config();
            app.deploy.timeout = Some(Duration::from_secs(1));
            app.deploy.drain_timeout = Duration::from_secs(30);
            let apps = RwLock::new(HashMap::from([("testapp".into(), app)]));
            let states = RwLock::new(HashMap::from([("testapp".into(), serving_app(pod))]));
            let deploys = DashMap::new();
            let runtime = candidate_runtime(pod);
            let mut ctx = test_deploy_ctx();
            let shared = make_shared(&config, &apps, &states, &deploys);
            let db = shared.db.clone();
            {
                let caddy = MockCaddy::success();
                let health = MockHealth::passing();
                let mut deploy = std::pin::pin!(execute_deploy_inner(
                    shared, &runtime, &caddy, &health, &mut ctx,
                ));
                assert!(
                    tokio::time::timeout(Duration::from_secs(2), &mut deploy)
                        .await
                        .is_err()
                );
                let in_progress = deploys.get("testapp").unwrap().clone();
                assert_eq!(in_progress.status, DeployStatus::Switching);
                assert!(in_progress.finished_at.is_none());
                let stored = db.get_deploy(&in_progress.id).unwrap().unwrap();
                assert_eq!(stored.status, DeployStatus::Switching);
                assert!(stored.finished_at.is_none());
                assert_eq!(states.read().await["testapp"].status, AppStatus::Running);
                assert!(runtime.removed.lock().unwrap().is_empty());
                assert!(runtime.torn_down.lock().unwrap().is_empty());
                deploy.await;
            }
            assert_eq!(ctx.status, DeployStatus::Completed);
            assert_eq!(
                db.get_deploy(&ctx.id).unwrap().unwrap().status,
                DeployStatus::Completed
            );
            let saved = state::load_app_states(&tmp.path().join("state")).unwrap();
            assert_eq!(saved["testapp"].current_tag.as_ref(), Some(&ctx.tag));
            assert_eq!(states.read().await["testapp"].status, AppStatus::Running);
            if pod {
                assert_eq!(
                    *runtime.torn_down.lock().unwrap(),
                    [PathBuf::from("old.yaml")]
                );
                assert!(ctx.new_manifest_path.unwrap().exists());
            } else {
                assert_eq!(*runtime.removed.lock().unwrap(), ["old-id"]);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn recreate_timeout_restores_and_persists_previous_routes() {
        for restart in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let config = test_slip_config(tmp.path().into());
            let mut app = recreate_app_config();
            app.deploy.timeout = Some(Duration::from_secs(1));
            let apps = RwLock::new(HashMap::from([("testapp".into(), app)]));
            let states = RwLock::new(HashMap::from([("testapp".into(), serving_app(false))]));
            let deploys = DashMap::new();
            let runtime = MockDocker {
                start_ok: restart,
                restart_port: Some(55001),
                ..MockDocker::new()
            };
            let caddy = MockCaddy::success();
            let mut ctx = test_deploy_ctx();
            let health = MockHealth {
                hung: true,
                ..MockHealth::passing()
            };
            execute_deploy_inner(
                make_shared(&config, &apps, &states, &deploys),
                &runtime,
                &caddy,
                &health,
                &mut ctx,
            )
            .await;
            assert_eq!(ctx.status, DeployStatus::Failed);
            assert!(ctx.error.unwrap().contains("[health_check_timeout]"));
            assert!(!ctx.rollback_failed);
            assert_eq!(*runtime.removed.lock().unwrap(), ["mock-container-id"]);
            let port = if restart {
                55001
            } else {
                runtime.container_port
            };
            let id = if restart { "old-id" } else { "fallback-id" };
            let saved = state::load_app_states(&tmp.path().join("state")).unwrap();
            let memory = states.read().await;
            assert_eq!(memory["testapp"].deploy_id.as_deref(), Some("old-deploy"));
            for app in [&memory["testapp"], &saved["testapp"]] {
                assert_eq!(app.status, AppStatus::Running);
                assert_eq!(app.current_tag.as_deref(), Some("old"));
                assert_eq!(app.current_container_id.as_deref(), Some(id));
                assert_eq!(app.current_port, Some(port));
                assert_eq!(app.current_routes.len(), 2);
                assert!(app.current_routes.iter().all(|r| r.port == port));
            }
            let routes = &caddy.recorded_routes()[0].1;
            assert_eq!(routes.len(), 2);
            assert_eq!(routes[0].hostname, "old.example.com");
            assert_eq!(routes[1].hostname, "alias.example.com");
            assert!(routes.iter().all(|r| r.port == port));
        }
    }

    #[tokio::test]
    async fn failed_switch_restores_saved_listeners_and_upstream_ports() {
        for (pod, recreate, restart) in [
            (true, false, false),
            (false, false, false),
            (false, true, true),
            (false, true, false),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let config = test_slip_config(tmp.path().into());
            let mut app = if recreate {
                recreate_app_config()
            } else {
                test_app_config()
            };
            app.routing.domain = None;
            app.routing.listen = Some("127.0.0.1:14999".into());
            let apps = RwLock::new(HashMap::from([("testapp".into(), app)]));
            let mut old = serving_app(pod);
            for (i, addr) in ["127.0.0.1:14889", "[::1]:14890"].into_iter().enumerate() {
                old.current_routes[i] = RouteState {
                    hostname: String::new(),
                    listen: Some(addr.into()),
                    port: if pod { 50000 + i as u16 } else { 50000 },
                };
            }
            let mut expected = old.current_routes.clone();
            let states = RwLock::new(HashMap::from([("testapp".into(), old)]));
            let deploys = DashMap::new();
            let runtime = MockDocker {
                start_ok: restart,
                restart_port: Some(55001),
                ..candidate_runtime(pod)
            };
            let caddy = MockCaddy {
                fail_first_switch: true,
                ..MockCaddy::success()
            };
            let mut ctx = test_deploy_ctx();
            execute_deploy_inner(
                make_shared(&config, &apps, &states, &deploys),
                &runtime,
                &caddy,
                &MockHealth::passing(),
                &mut ctx,
            )
            .await;
            assert_eq!(ctx.status, DeployStatus::Failed);
            assert!(!ctx.rollback_failed, "{:?}", ctx.error);
            if recreate {
                for route in &mut expected {
                    route.port = if restart {
                        55001
                    } else {
                        runtime.container_port
                    };
                }
                let saved = state::load_app_states(&tmp.path().join("state")).unwrap();
                assert_eq!(saved["testapp"].current_routes, expected);
            }
            let calls = caddy.recorded_routes();
            assert_eq!(calls.len(), 2);
            assert_eq!(
                calls[0].1[0].listen,
                Some("127.0.0.1:14999".parse().unwrap())
            );
            assert_eq!(
                calls[1].1,
                [
                    Route::listen("127.0.0.1:14889".parse().unwrap(), expected[0].port),
                    Route::listen("[::1]:14890".parse().unwrap(), expected[1].port),
                ]
            );
            let states = states.read().await;
            assert_eq!(states["testapp"].status, AppStatus::Running);
            assert_eq!(states["testapp"].current_routes, expected);
            if pod {
                assert_eq!(
                    *runtime.torn_down.lock().unwrap(),
                    [ctx.new_manifest_path.unwrap()]
                );
            } else {
                assert_eq!(*runtime.removed.lock().unwrap(), ["mock-container-id"]);
            }
        }
    }

    #[tokio::test]
    async fn recreate_route_restore_failure_does_not_claim_app_is_serving() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().into());
        let apps = RwLock::new(HashMap::from([("testapp".into(), recreate_app_config())]));
        let states = RwLock::new(HashMap::from([("testapp".into(), serving_app(false))]));
        let deploys = DashMap::new();
        let mut ctx = test_deploy_ctx();
        execute_deploy_inner(
            make_shared(&config, &apps, &states, &deploys),
            &MockDocker::new(),
            &MockCaddy::failing(),
            &MockHealth::failing(),
            &mut ctx,
        )
        .await;
        assert!(ctx.rollback_failed);
        assert_eq!(ctx.status, DeployStatus::Failed);
        assert_eq!(states.read().await["testapp"].status, AppStatus::Failed);
        assert!(!tmp.path().join("state/testapp.json").exists());
    }

    #[tokio::test(start_paused = true)]
    async fn pod_timeout_removes_only_candidate_and_keeps_serving_state() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().into());
        let apps = RwLock::new(HashMap::from([("testapp".into(), test_app_config())]));
        let states = RwLock::new(HashMap::from([("testapp".into(), serving_app(true))]));
        let deploys = DashMap::new();
        let runtime = candidate_runtime(true);
        let mut ctx = pod_deploy_ctx();
        let health = MockHealth {
            hung: true,
            ..MockHealth::passing()
        };
        execute_deploy_inner(
            make_shared(&config, &apps, &states, &deploys),
            &runtime,
            &MockCaddy::success(),
            &health,
            &mut ctx,
        )
        .await;
        assert_eq!(ctx.status, DeployStatus::Failed);
        let manifest = ctx.new_manifest_path.unwrap();
        assert!(!manifest.exists());
        assert_eq!(*runtime.torn_down.lock().unwrap(), [manifest]);
        let states = states.read().await;
        assert_eq!(
            states["testapp"].current_pod_name.as_deref(),
            Some("old-pod")
        );
        assert_eq!(states["testapp"].status, AppStatus::Running);
    }

    #[tokio::test]
    async fn failed_state_save_keeps_previous_workload_and_live_candidate() {
        for (pod, app) in [
            (false, test_app_config()),
            (true, test_app_config()),
            (false, recreate_app_config()),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            std::fs::write(tmp.path().join("state"), "block directory creation").unwrap();
            let config = test_slip_config(tmp.path().into());
            let apps = RwLock::new(HashMap::from([("testapp".into(), app)]));
            let states = RwLock::new(HashMap::from([("testapp".into(), serving_app(pod))]));
            let deploys = DashMap::new();
            let runtime = candidate_runtime(pod);
            let mut ctx = test_deploy_ctx();
            execute_deploy_inner(
                make_shared(&config, &apps, &states, &deploys),
                &runtime,
                &MockCaddy::success(),
                &MockHealth::passing(),
                &mut ctx,
            )
            .await;
            assert_eq!(ctx.status, DeployStatus::Failed);
            assert!(ctx.error.unwrap().contains("[state_save_failed]"));
            assert!(runtime.torn_down.lock().unwrap().is_empty());
            assert!(runtime.removed.lock().unwrap().is_empty());
            let states = states.read().await;
            assert_eq!(states["testapp"].status, AppStatus::Running);
            assert_eq!(states["testapp"].current_tag.as_ref(), Some(&ctx.tag));
        }
    }

    /// Build an `AppState` with a mock runtime for timeout tests.
    /// Uses a 1-second server-level deploy timeout so the test completes quickly
    /// under `start_paused = true`.
    fn make_timeout_test_state(docker: MockDocker, timeout_secs: u64) -> Arc<crate::api::AppState> {
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());

        let secrets_tmp = tempfile::tempdir().expect("tempdir for secrets");
        let secrets_path = secrets_tmp.path().to_path_buf();
        Box::leak(Box::new(secrets_tmp));

        let mut config = test_slip_config(tempfile::tempdir().unwrap().path().to_path_buf());
        config.deploy = Some(crate::config::ServerDeployConfig {
            timeout: Duration::from_secs(timeout_secs),
            preview_timeout: Duration::from_secs(timeout_secs),
            ..Default::default()
        });

        Arc::new(crate::api::AppState {
            config,
            apps: Arc::new(RwLock::new(apps)),
            config_dir: std::path::PathBuf::from("/tmp/slip-test"),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(docker),
            caddy: crate::caddy::CaddyClient::new("http://127.0.0.1:19999".to_string()),
            health: crate::health::HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: crate::db::Db::open_in_memory().unwrap(),
            started_at: chrono::Utc::now(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            renew_locks: DashMap::new(),
            secrets_store: crate::secrets::SecretsStore::new(secrets_path).unwrap(),
            services: None,
        })
    }

    /// A hung pull should time out and record the deploy as Failed.
    #[tokio::test(start_paused = true)]
    async fn test_deploy_timeout_fires_and_records_failure() {
        let docker = MockDocker::hung_pull();
        let state = make_timeout_test_state(docker, 1);

        // Acquire the deploy lock (simulates what the API handler does).
        let lock = state
            .deploy_locks
            .entry("testapp".to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let guard = lock
            .clone()
            .try_lock_owned()
            .expect("lock should be available");

        let ctx = DeployContext::new(
            "dep_timeout001".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        );

        execute_deploy(state.clone(), ctx).await;

        // The deploy should be recorded as Failed with a timeout error.
        let recorded = state.deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("timed out"),
            "error should mention 'timed out': {:?}",
            recorded.error
        );

        // App runtime state should be Failed.
        let app_states = state.app_states.read().await;
        if let Some(app_state) = app_states.get("testapp") {
            assert_eq!(app_state.status, AppStatus::Failed);
        }

        // The lock guard should still be held (we haven't dropped it yet).
        // Drop it and verify the lock is re-acquirable.
        drop(guard);
        let reacquired = lock.try_lock();
        assert!(
            reacquired.is_ok(),
            "deploy lock should be re-acquirable after timeout"
        );
    }

    /// After a timeout, the deploy lock must be released so a new deploy can start.
    #[tokio::test(start_paused = true)]
    async fn test_deploy_timeout_releases_lock() {
        let docker = MockDocker::hung_pull();
        let state = make_timeout_test_state(docker, 1);

        let lock = state
            .deploy_locks
            .entry("testapp".to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let guard = lock
            .clone()
            .try_lock_owned()
            .expect("lock should be available");

        let ctx = DeployContext::new(
            "dep_timeout002".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        );

        execute_deploy(state.clone(), ctx).await;

        // Drop the guard that was moved into the spawn (simulated by the wrapper).
        drop(guard);

        // The lock should now be re-acquirable.
        let reacquired = lock.try_lock();
        assert!(
            reacquired.is_ok(),
            "deploy lock must be re-acquirable after timeout completes"
        );
    }

    /// A fast deploy (non-hung mock) should succeed even under a timeout.
    /// Uses `execute_deploy_inner` directly (like all other tests) since the
    /// wrapper `execute_deploy` uses real Caddy/Health clients from AppState.
    #[tokio::test(start_paused = true)]
    async fn test_fast_deploy_succeeds_under_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = test_slip_config(tmp.path().to_path_buf());
        config.deploy = Some(crate::config::ServerDeployConfig {
            timeout: Duration::from_secs(600),
            preview_timeout: Duration::from_secs(600),
            ..Default::default()
        });
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), test_app_config());
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = test_deploy_ctx();

        // Wrap the inner call in a timeout to verify it completes before the deadline.
        let result = tokio::time::timeout(
            Duration::from_secs(600),
            execute_deploy_inner(
                make_shared(&config, &apps, &app_states, &deploys),
                &docker,
                &caddy,
                &health,
                &mut ctx,
            ),
        )
        .await;

        assert!(
            result.is_ok(),
            "inner deploy should complete before timeout"
        );

        let recorded = deploys.get("testapp").unwrap();
        assert_eq!(
            recorded.status,
            DeployStatus::Completed,
            "fast deploy should complete: {:?}",
            recorded.error
        );
    }

    /// A deploy whose health check hangs (never returns) should time out, clean up
    /// the orphaned new container, and record the deploy as Failed with a
    /// health_check_timeout reason.
    #[tokio::test(start_paused = true)]
    async fn test_deploy_timeout_cleans_up_orphaned_container() {
        let docker = MockDocker {
            // Pull succeeds, create_and_start succeeds, but container_is_running
            // hangs forever — simulating a container that never becomes healthy.
            hung_container_check: true,
            ..MockDocker::new()
        };
        let stop_count = docker.stop_count();
        let call_log = docker.call_log();
        let state = make_timeout_test_state(docker, 1);

        // Acquire the deploy lock (simulates what the API handler does).
        let lock = state
            .deploy_locks
            .entry("testapp".to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let guard = lock
            .clone()
            .try_lock_owned()
            .expect("lock should be available");

        let ctx = DeployContext::new(
            "dep_timeout_cleanup001".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        );

        execute_deploy(state.clone(), ctx).await;

        // The deploy should be recorded as Failed with a health_check_timeout reason.
        let recorded = state.deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .contains("health_check_timeout"),
            "error should contain 'health_check_timeout': {:?}",
            recorded.error
        );

        // stop_and_remove should have been called exactly once (the orphaned new container).
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "orphaned new container should be stopped and removed"
        );

        // The call log should show: pull_image, create_and_start, then stop_and_remove.
        // No stop_and_remove for an old container (there was none).
        {
            let log = call_log.lock().unwrap();
            let create_idx = log.iter().position(|s| s == "create_and_start");
            let stop_remove_idx = log.iter().position(|s| s == "stop_and_remove");
            assert!(
                create_idx.is_some(),
                "create_and_start should have been called"
            );
            assert!(
                stop_remove_idx.is_some(),
                "stop_and_remove should have been called for cleanup"
            );
            assert!(
                create_idx.unwrap() < stop_remove_idx.unwrap(),
                "stop_and_remove should come after create_and_start"
            );
        } // drop log guard before await

        // App runtime state should be Failed.
        let app_states = state.app_states.read().await;
        if let Some(app_state) = app_states.get("testapp") {
            assert_eq!(app_state.status, AppStatus::Failed);
        }

        // The lock guard should still be held (we haven't dropped it yet).
        drop(guard);
        let reacquired = lock.try_lock();
        assert!(
            reacquired.is_ok(),
            "deploy lock should be re-acquirable after timeout"
        );
    }

    /// A deploy that times out with an existing old container: the old container
    /// should NOT be stopped — only the orphaned new container is cleaned up.
    #[tokio::test(start_paused = true)]
    async fn test_deploy_timeout_does_not_stop_old_container() {
        let docker = MockDocker {
            hung_container_check: true,
            ..MockDocker::new()
        };
        let stop_count = docker.stop_count();
        let call_log = docker.call_log();
        let state = make_timeout_test_state(docker, 1);

        // Pre-populate app state with an existing old container.
        {
            let mut states = state.app_states.write().await;
            states.insert(
                "testapp".to_string(),
                AppRuntimeState {
                    status: AppStatus::Running,
                    current_tag: Some("v0.9.0".to_string()),
                    current_container_id: Some("old-container-id".to_string()),
                    current_port: Some(50000),
                    ..Default::default()
                },
            );
        }

        // Acquire the deploy lock.
        let lock = state
            .deploy_locks
            .entry("testapp".to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone();
        let guard = lock
            .clone()
            .try_lock_owned()
            .expect("lock should be available");

        let ctx = DeployContext::new(
            "dep_timeout_old001".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        );

        execute_deploy(state.clone(), ctx).await;

        // The deploy should be Failed.
        let recorded = state.deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);

        // stop_and_remove should have been called exactly once (the orphaned new container).
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "only the orphaned new container should be stopped"
        );

        // Verify call ordering: create_and_start before stop_and_remove.
        {
            let log = call_log.lock().unwrap();
            let create_idx = log.iter().position(|s| s == "create_and_start");
            let stop_remove_idx = log.iter().position(|s| s == "stop_and_remove");
            assert!(create_idx.is_some());
            assert!(stop_remove_idx.is_some());
            assert!(
                create_idx.unwrap() < stop_remove_idx.unwrap(),
                "stop_and_remove should come after create_and_start"
            );
        } // drop log guard before await

        // The old container should still be current in app state.
        let app_states = state.app_states.read().await;
        let app = app_states.get("testapp").unwrap();
        assert_eq!(
            app.current_container_id.as_deref(),
            Some("old-container-id"),
            "old container should be preserved"
        );
        assert_eq!(app.status, AppStatus::Running);

        drop(guard);
    }

    // ── Pre-swap hook tests ──────────────────────────────────────────────────

    fn hook_cfg(
        command: &[&str],
        timeout: Duration,
        env_from_secrets: &[(&str, &str)],
    ) -> crate::config::PreSwapHookConfig {
        crate::config::PreSwapHookConfig {
            command: command.iter().map(|s| (*s).to_string()).collect(),
            timeout,
            env_from_secrets: env_from_secrets
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        }
    }

    fn running_old_state() -> AppRuntimeState {
        AppRuntimeState {
            status: AppStatus::Running,
            current_tag: Some("v0.9.0".to_string()),
            current_container_id: Some("old-container-id".to_string()),
            current_port: Some(12345),
            ..Default::default()
        }
    }

    struct HookHarness {
        _tmp: tempfile::TempDir,
        config: SlipConfig,
        apps: RwLock<HashMap<String, AppConfig>>,
        app_states: RwLock<HashMap<String, AppRuntimeState>>,
        deploys: DashMap<String, DeployContext>,
        secrets: crate::secrets::SecretsStore,
    }

    impl HookHarness {
        fn new(app: AppConfig, initial_state: Option<AppRuntimeState>) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let config = test_slip_config(tmp.path().to_path_buf());
            let secrets = crate::secrets::SecretsStore::new(tmp.path().join("secrets")).unwrap();
            let mut states = HashMap::new();
            if let Some(st) = initial_state {
                states.insert("testapp".to_string(), st);
            }
            Self {
                _tmp: tmp,
                config,
                apps: RwLock::new(HashMap::from([("testapp".to_string(), app)])),
                app_states: RwLock::new(states),
                deploys: DashMap::new(),
                secrets,
            }
        }

        async fn run(&self, docker: &MockDocker, mut ctx: DeployContext) -> DeployContext {
            let mut shared = make_shared(&self.config, &self.apps, &self.app_states, &self.deploys);
            shared.secrets_store = Some(&self.secrets);
            execute_deploy_inner(
                shared,
                docker,
                &MockCaddy::success(),
                &MockHealth::passing(),
                &mut ctx,
            )
            .await;
            ctx
        }

        async fn provider_rollout(
            &mut self,
            docker: &MockDocker,
            read: impl AsyncFnOnce(
                &crate::config::EnvironmentBinding,
            ) -> Result<BTreeMap<String, String>, String>,
        ) -> DeployContext {
            self.config.providers.onepassword.apps.insert(
                "testapp".into(),
                crate::config::EnvironmentBinding {
                    environment: "a".repeat(26),
                    keys: vec![],
                },
            );
            let mut shared = make_shared(&self.config, &self.apps, &self.app_states, &self.deploys);
            shared.secrets_store = Some(&self.secrets);
            let mut ctx = test_deploy_ctx();
            rollout(
                &shared,
                docker,
                &MockCaddy::success(),
                &MockHealth::passing(),
                &mut ctx,
                &mut RolloutPlan::default(),
                read,
            )
            .await;
            ctx
        }
    }

    #[tokio::test]
    async fn provider_snapshot_replaces_local_secrets_and_scopes_hook_credentials() {
        let mut app = recreate_app_config();
        app.env.insert("URL".into(), "configured".into());
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("env");
        std::fs::write(&path, "URL=file\nKEEP=file\n").unwrap();
        app.env_file = Some(crate::config::EnvFileConfig { path });
        app.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(hook_cfg(
                &["migrate"],
                Duration::from_secs(60),
                &[("URL", "ADMIN")],
            )),
        });
        let mut h = HookHarness::new(app, Some(running_old_state()));
        h.secrets.set("testapp", "ADMIN", "local").unwrap();
        h.secrets.set("testapp", "LOCAL", "unused").unwrap();
        let docker = MockDocker::new();
        let ctx = h
            .provider_rollout(&docker, async |_| {
                Ok(BTreeMap::from([
                    ("URL".into(), "runtime=value".into()),
                    ("ADMIN".into(), "migration".into()),
                ]))
            })
            .await;
        assert_eq!(ctx.status, DeployStatus::Switching);
        assert_eq!(
            docker.recorded_app_env.lock().unwrap()[0],
            ["KEEP=file", "URL=runtime=value"]
        );
        assert_eq!(
            docker.recorded_oneshot_specs.lock().unwrap()[0].env_vars,
            ["KEEP=file", "URL=migration"]
        );
        assert_eq!(
            h.secrets.get("testapp", "ADMIN").unwrap().as_deref(),
            Some("local")
        );
    }

    #[tokio::test]
    async fn provider_failures_leave_recreate_running_without_local_fallback() {
        for (result, expected) in [
            (
                Err("check 1Password access".into()),
                "[secrets_read_failed]",
            ),
            (
                Ok(BTreeMap::from([("URL".into(), "private".into())])),
                "[hook_secret_missing]",
            ),
            (
                Ok(BTreeMap::from([("DATABASE_URL".into(), "private".into())])),
                "[binding_failed]",
            ),
            (
                Ok(BTreeMap::from([("ADMIN".into(), "private".into())])),
                "[hook_failed]",
            ),
        ] {
            let mut app = recreate_app_config();
            app.deploy.hooks = Some(crate::config::DeployHooksConfig {
                pre_swap: Some(hook_cfg(
                    &["migrate"],
                    Duration::from_secs(60),
                    &[("URL", "ADMIN")],
                )),
            });
            if expected == "[binding_failed]" {
                app.needs.insert(
                    "db".into(),
                    crate::needs::Need::new(crate::needs::NeedType::Postgres),
                );
            }
            let mut h = HookHarness::new(app, Some(running_old_state()));
            h.secrets.set("testapp", "ADMIN", "local").unwrap();
            let mut docker = MockDocker::new();
            docker.oneshot_result = Err(RuntimeError::ContainerError("URL=private".into()));
            let ctx = h.provider_rollout(&docker, async move |_| result).await;
            assert_eq!(ctx.status, DeployStatus::Failed);
            let error = ctx.error.unwrap();
            assert!(error.starts_with(expected), "{error}");
            assert!(!error.contains("private"));
            if expected == "[binding_failed]" {
                assert!(error.contains("DATABASE_URL"));
            }
            assert_eq!(docker.stop_only_count().load(Ordering::SeqCst), 0);
            assert!(docker.recorded_app_env.lock().unwrap().is_empty());
            assert_eq!(
                docker.recorded_oneshot_specs.lock().unwrap().len(),
                usize::from(expected == "[hook_failed]")
            );
            assert_eq!(
                h.app_states.read().await["testapp"].status,
                AppStatus::Running
            );
        }
    }

    #[tokio::test]
    async fn provider_rejects_pods_before_reading_secrets() {
        let docker = MockDocker::with_pod_support(
            b"[app]\nname='testapp'\nkind='pod'\nmanifest='pod.yaml'\n[routing]\nport=3000\ncontainer='web'".to_vec(),
            vec![], 40001,
        );
        let mut h = HookHarness::new(test_app_config(), None);
        let ctx = h
            .provider_rollout(&docker, async |_| panic!("provider called for pod"))
            .await;
        assert_eq!(ctx.status, DeployStatus::Failed);
        assert!(ctx.error.unwrap().contains("manifests"));
        assert!(ctx.new_manifest_path.is_none());
    }

    #[test]
    fn test_secret_scoping_and_missing_secret_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let store = crate::secrets::SecretsStore::new(tmp.path().join("secrets")).unwrap();
        store
            .set("testapp", "DATABASE_URL", "postgres://app:app_pw@pg/db")
            .unwrap();
        store
            .set(
                "testapp",
                "MIGRATION_DATABASE_URL",
                "postgres://migrator:mig_pw@pg/db",
            )
            .unwrap();
        store.set("testapp", "API_KEY", "runtime-api-key").unwrap();

        let hook = hook_cfg(
            &["node", "server/migrate.mjs"],
            Duration::from_secs(120),
            &[("DATABASE_URL", "MIGRATION_DATABASE_URL")],
        );
        let mut app = test_app_config();
        app.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(hook.clone()),
        });

        let app_env = resolve_env_vars_for_app(&app, Some(&store), "testapp").unwrap();
        assert!(app_env.contains(&"DATABASE_URL=postgres://app:app_pw@pg/db".to_string()));
        assert!(app_env.contains(&"API_KEY=runtime-api-key".to_string()));
        assert!(
            !app_env
                .iter()
                .any(|e| e.starts_with("MIGRATION_DATABASE_URL=") || e.contains("mig_pw")),
            "hook-only secret must never enter app env: {app_env:?}"
        );

        let mut secrets = store.get_all("testapp").unwrap();
        let hook_env = resolve_hook_env_vars(&app_env, &hook, &secrets, "testapp", false).unwrap();
        assert!(hook_env.contains(&"DATABASE_URL=postgres://migrator:mig_pw@pg/db".to_string()));
        assert!(!hook_env.contains(&"DATABASE_URL=postgres://app:app_pw@pg/db".to_string()));
        assert!(hook_env.contains(&"API_KEY=runtime-api-key".to_string()));
        assert!(
            !hook_env
                .iter()
                .any(|e| e.starts_with("MIGRATION_DATABASE_URL="))
        );

        secrets.remove("MIGRATION_DATABASE_URL");
        let err = resolve_hook_env_vars(&app_env, &hook, &secrets, "testapp", false).unwrap_err();
        assert!(err.starts_with("[hook_secret_missing]"), "got: {err}");
        assert!(err.contains("slip secrets set testapp MIGRATION_DATABASE_URL=<value>"));
        assert!(!err.contains("app_pw"));
    }

    #[tokio::test]
    async fn test_pre_swap_hook_blue_green_pass_fail_timeout_and_missing_secret() {
        let hook = hook_cfg(
            &["node", "server/migrate.mjs"],
            Duration::from_secs(120),
            &[("DATABASE_URL", "MIGRATION_DATABASE_URL")],
        );
        let mut app = test_app_config();
        app.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(hook),
        });

        // 1. Missing secret aborts before any container starts.
        let h_missing = HookHarness::new(app.clone(), None);
        let docker = MockDocker::new();
        let ctx = h_missing.run(&docker, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Failed);
        assert!(
            ctx.error
                .as_deref()
                .unwrap_or("")
                .starts_with("[hook_secret_missing]")
        );
        assert!(
            !docker
                .call_log()
                .lock()
                .unwrap()
                .contains(&"run_oneshot".to_string())
        );
        assert!(
            !docker
                .call_log()
                .lock()
                .unwrap()
                .contains(&"create_and_start".to_string())
        );

        // 2. Passing hook runs before create_and_start with scoped credentials.
        let h_ok = HookHarness::new(app.clone(), None);
        h_ok.secrets
            .set("testapp", "DATABASE_URL", "postgres://app:app_pw@pg/db")
            .unwrap();
        h_ok.secrets
            .set(
                "testapp",
                "MIGRATION_DATABASE_URL",
                "postgres://migrator:mig_pw@pg/db",
            )
            .unwrap();
        let docker = MockDocker::new();
        let ctx = h_ok.run(&docker, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Completed);
        {
            let log = docker.call_log();
            let log = log.lock().unwrap();
            assert!(
                log.iter().position(|s| s == "run_oneshot").unwrap()
                    < log.iter().position(|s| s == "create_and_start").unwrap()
            );
        }
        let spec = docker.recorded_oneshot_specs.lock().unwrap()[0].clone();
        assert_eq!(spec.image, "ghcr.io/org/testapp");
        assert_eq!(spec.tag, "v1.0.0");
        assert!(
            spec.env_vars
                .contains(&"DATABASE_URL=postgres://migrator:mig_pw@pg/db".to_string())
        );
        let runtime_env = docker.recorded_app_env.lock().unwrap()[0].clone();
        assert!(runtime_env.contains(&"DATABASE_URL=postgres://app:app_pw@pg/db".to_string()));
        assert!(!runtime_env.iter().any(|e| e.contains("mig_pw")));

        // 3. Non-zero exit aborts before start and preserves old container.
        let h_fail = HookHarness::new(app.clone(), Some(running_old_state()));
        h_fail
            .secrets
            .set("testapp", "MIGRATION_DATABASE_URL", "postgres://mig@pg/db")
            .unwrap();
        let mut docker = MockDocker::new();
        docker.oneshot_result = Ok(OneShotResult::Failed { exit_code: 2 });
        let ctx = h_fail.run(&docker, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Failed);
        let err = ctx.error.as_deref().unwrap_or("");
        assert!(
            err.starts_with("[hook_failed]") && err.contains("code 2"),
            "unexpected hook failure error: {err}"
        );
        assert!(
            !docker
                .call_log()
                .lock()
                .unwrap()
                .contains(&"create_and_start".to_string())
        );
        assert_eq!(
            h_fail.app_states.read().await["testapp"]
                .current_container_id
                .as_deref(),
            Some("old-container-id")
        );

        // 4. Timeout aborts before start with [hook_timeout].
        let mut docker = MockDocker::new();
        docker.oneshot_result = Ok(OneShotResult::TimedOut {
            duration: Duration::from_secs(120),
        });
        let ctx = h_fail.run(&docker, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Failed);
        let err = ctx.error.as_deref().unwrap_or("");
        assert!(err.starts_with("[hook_timeout]") && err.contains("2m0s"));
        assert!(
            !docker
                .call_log()
                .lock()
                .unwrap()
                .contains(&"create_and_start".to_string())
        );
    }

    #[tokio::test]
    async fn recreate_fails_before_stop_on_unreadable_environment() {
        for missing_file in [true, false] {
            let mut app = recreate_app_config();
            app.app.command = Some(vec!["serve".into()]);
            let tmp = tempfile::tempdir().unwrap();
            if missing_file {
                app.env_file = Some(crate::config::EnvFileConfig {
                    path: tmp.path().join("missing"),
                });
            }
            let h = HookHarness::new(app, Some(running_old_state()));
            if !missing_file {
                h.secrets.set("testapp", "BAD", "before").unwrap();
                std::fs::write(h._tmp.path().join("secrets/testapp/BAD"), [0xff]).unwrap();
            }
            let docker = MockDocker::new();
            let ctx = h.run(&docker, test_deploy_ctx()).await;
            assert_eq!(ctx.status, DeployStatus::Failed);
            let reason = if missing_file {
                "[env_file_read_failed]"
            } else {
                "[secrets_read_failed]"
            };
            assert!(ctx.error.unwrap().starts_with(reason));
            assert!(!ctx.rollback_failed);
            let states = h.app_states.read().await;
            let current = &states["testapp"];
            assert_eq!(current.status, AppStatus::Running);
            assert_eq!(
                current.current_container_id.as_deref(),
                Some("old-container-id")
            );
            assert_eq!(current.current_tag.as_deref(), Some("v0.9.0"));
            assert_eq!(docker.stop_only_count().load(Ordering::SeqCst), 0);
            assert_eq!(docker.stop_count().load(Ordering::SeqCst), 0);
            assert!(
                !docker
                    .call_log()
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|s| s == "create_and_start")
            );
        }
    }

    #[tokio::test]
    async fn test_pre_swap_hook_recreate_runs_before_stopping_old() {
        let mut app = recreate_app_config();
        app.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(hook_cfg(&["./migrate"], Duration::from_secs(60), &[])),
        });

        // Passing hook executes strictly before stop_container.
        let h_ok = HookHarness::new(app.clone(), Some(running_old_state()));
        let docker = MockDocker::new();
        let ctx = h_ok.run(&docker, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Completed);
        {
            let log = docker.call_log();
            let log = log.lock().unwrap();
            assert!(
                log.iter().position(|s| s == "run_oneshot").unwrap()
                    < log.iter().position(|s| s == "stop_container").unwrap()
            );
        }

        // Failing hook leaves the old container untouched (zero downtime).
        let h_fail = HookHarness::new(app, Some(running_old_state()));
        let mut docker = MockDocker::new();
        docker.oneshot_result = Ok(OneShotResult::Failed { exit_code: 1 });
        let ctx = h_fail.run(&docker, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Failed);
        let log = docker.call_log();
        let log = log.lock().unwrap();
        assert!(log.contains(&"run_oneshot".to_string()));
        assert!(!log.contains(&"stop_container".to_string()));
        assert!(!log.contains(&"create_and_start".to_string()));
    }

    #[tokio::test]
    async fn test_pre_swap_hook_pod_runs_before_deploy_pod() {
        let slip_toml = br#"
[app]
name = "testapp"
kind = "pod"
manifest = "pod.yaml"

[routing]
port = 3000
container = "web"

[deploy.hooks.pre_swap]
command = ["node", "migrate.mjs"]
"#;
        let pod_yaml = br#"
apiVersion: v1
kind: Pod
metadata:
  name: testapp
spec:
  containers:
    - name: web
      image: ghcr.io/org/testapp:latest
      ports:
        - containerPort: 3000
"#;

        let h = HookHarness::new(test_app_config(), None);
        let docker = MockDocker::with_pod_support(slip_toml.to_vec(), pod_yaml.to_vec(), 40001);
        let ctx = h.run(&docker, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Completed);
        {
            let log = docker.call_log();
            let log = log.lock().unwrap();
            assert!(
                log.iter().position(|s| s == "run_oneshot").unwrap()
                    < log.iter().position(|s| s == "deploy_pod").unwrap()
            );
        }

        let mut docker_fail =
            MockDocker::with_pod_support(slip_toml.to_vec(), pod_yaml.to_vec(), 40001);
        docker_fail.oneshot_result = Ok(OneShotResult::Failed { exit_code: 1 });
        let ctx = h.run(&docker_fail, test_deploy_ctx()).await;
        assert_eq!(ctx.status, DeployStatus::Failed);
        assert!(
            ctx.error
                .as_deref()
                .unwrap_or("")
                .starts_with("[hook_failed]")
        );
        assert!(
            !docker_fail
                .call_log()
                .lock()
                .unwrap()
                .contains(&"deploy_pod".to_string())
        );
    }

    #[tokio::test]
    async fn test_pre_swap_hook_skipped_on_rollback() {
        let mut app = test_app_config();
        app.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(hook_cfg(
                &["./migrate"],
                Duration::from_secs(60),
                &[("DATABASE_URL", "MIGRATION_DATABASE_URL")],
            )),
        });
        let h = HookHarness::new(app, None);
        h.secrets
            .set("testapp", "MIGRATION_DATABASE_URL", "postgres://mig@pg/db")
            .unwrap();

        let docker = MockDocker::new();
        let rollback_ctx = DeployContext::new(
            "dep_rb001".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v0.9.0".to_string(),
            TriggerSource::Rollback,
        );
        let ctx = h.run(&docker, rollback_ctx).await;

        assert_eq!(ctx.status, DeployStatus::Completed);
        assert!(
            !docker
                .call_log()
                .lock()
                .unwrap()
                .contains(&"run_oneshot".to_string())
        );
        assert!(
            !docker.recorded_app_env.lock().unwrap()[0]
                .iter()
                .any(|e| e.starts_with("MIGRATION_DATABASE_URL="))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_outer_deploy_timeout_during_hook_cleans_up_container() {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = test_slip_config(tmp.path().to_path_buf());
        config.deploy = Some(crate::config::ServerDeployConfig {
            timeout: Duration::from_secs(5),
            preview_timeout: Duration::from_secs(5),
            domain: None,
            tls: crate::config::TlsStrategy::Acme,
        });

        let mut app = test_app_config();
        app.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(hook_cfg(&["sleep", "999"], Duration::from_secs(300), &[])),
        });

        let mut mock = MockDocker::new();
        mock.hung_oneshot = true;
        // Match the real backends' stop grace period plus the remove request.
        mock.removal_delay = Duration::from_secs(11);
        let stop_count = mock.stop_count();
        let state = Arc::new(AppState {
            config,
            apps: Arc::new(RwLock::new(HashMap::from([("testapp".to_string(), app)]))),
            config_dir: tmp.path().to_path_buf(),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(mock),
            caddy: crate::caddy::CaddyClient::new("http://127.0.0.1:1".to_string()),
            health: crate::health::HealthChecker::new(),
            app_states: RwLock::new(HashMap::from([("testapp".to_string(), serving_app(false))])),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            started_at: Utc::now(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            renew_locks: DashMap::new(),
            secrets_store: crate::secrets::SecretsStore::new(tmp.path().join("secrets")).unwrap(),
            services: None,
        });

        execute_deploy(state.clone(), test_deploy_ctx()).await;

        let states = state.app_states.read().await;
        assert_eq!(states["testapp"].status, AppStatus::Running);
        assert_eq!(
            states["testapp"].current_container_id.as_deref(),
            Some("old-id")
        );
        let recorded = state.deploys.get("testapp").unwrap();
        assert_eq!(recorded.status, DeployStatus::Failed);
        assert!(
            recorded
                .error
                .as_deref()
                .unwrap_or("")
                .starts_with("[hook_timeout]")
        );
        assert_eq!(stop_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_failed_hook_never_leaks_secret_to_status_db_or_logs() {
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::layer::SubscriberExt;

        struct LogCapture(Arc<Mutex<Vec<String>>>);
        struct Visitor(String);
        impl tracing::field::Visit for Visitor {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write;
                let _ = write!(self.0, "{}={:?} ", field.name(), value);
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                use std::fmt::Write;
                let _ = write!(self.0, "{}={} ", field.name(), value);
            }
        }
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut v = Visitor(String::new());
                event.record(&mut v);
                self.0.lock().unwrap().push(v.0);
            }
        }

        const SENTINEL: &str = "SENTINEL_HOOK_SECRET_DO_NOT_LEAK";
        let tmp = tempfile::tempdir().unwrap();
        let mut app = test_app_config();
        app.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(hook_cfg(
                &["sh", "-c", "echo \"$DATABASE_URL\"; exit 42"],
                Duration::from_secs(60),
                &[("DATABASE_URL", "MIGRATION_DATABASE_URL")],
            )),
        });

        let secrets = crate::secrets::SecretsStore::new(tmp.path().join("secrets")).unwrap();
        secrets
            .set(
                "testapp",
                "MIGRATION_DATABASE_URL",
                &format!("postgres://migrator:{SENTINEL}@pg/app"),
            )
            .unwrap();

        let mut mock = MockDocker::new();
        mock.oneshot_result = Ok(OneShotResult::Failed { exit_code: 42 });
        let recorded_specs = mock.recorded_oneshot_specs.clone();

        let state = Arc::new(AppState {
            config: test_slip_config(tmp.path().to_path_buf()),
            apps: Arc::new(RwLock::new(HashMap::from([("testapp".to_string(), app)]))),
            config_dir: tmp.path().to_path_buf(),
            deploy_locks: DashMap::new(),
            runtime: Arc::new(mock),
            caddy: crate::caddy::CaddyClient::new("http://127.0.0.1:1".to_string()),
            health: crate::health::HealthChecker::new(),
            app_states: RwLock::new(HashMap::new()),
            deploys: DashMap::new(),
            db: Db::open_in_memory().unwrap(),
            started_at: Utc::now(),
            preview_states: Arc::new(DashMap::new()),
            preview_locks: DashMap::new(),
            renew_locks: DashMap::new(),
            secrets_store: secrets,
            services: None,
        });

        let captured_logs = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(LogCapture(captured_logs.clone()));
        let dispatch = tracing::Dispatch::new(subscriber);
        let _guard = tracing::dispatcher::set_default(&dispatch);
        tracing::callsite::rebuild_interest_cache();
        let ctx = test_deploy_ctx();
        let deploy_id = ctx.id.clone();

        execute_deploy(state.clone(), ctx)
            .with_subscriber(dispatch.clone())
            .await;

        // Confirm the secret actually reached the hook container env.
        let specs = recorded_specs.lock().unwrap();
        assert_eq!(specs.len(), 1);
        assert!(specs[0].env_vars.iter().any(|e| e.contains(SENTINEL)));

        // Live deploy status must carry an actionable reason and no sentinel.
        let live = state.deploys.get("testapp").expect("live deploy recorded");
        assert_eq!(live.status, DeployStatus::Failed);
        let err = live.error.as_deref().unwrap_or("");
        assert!(err.starts_with("[hook_failed]"), "got: {err}");
        assert!(err.contains("code 42"), "got: {err}");
        assert!(
            !err.contains(SENTINEL),
            "sentinel leaked into status: {err}"
        );

        // Persisted SQLite deploy history must not contain the sentinel.
        let stored = state
            .db
            .get_deploy(&deploy_id)
            .expect("db query")
            .expect("deploy persisted");
        let stored_err = stored.error.as_deref().unwrap_or("");
        assert!(stored_err.starts_with("[hook_failed]"), "got: {stored_err}");
        assert!(
            !stored_err.contains(SENTINEL),
            "sentinel leaked into sqlite: {stored_err}"
        );

        // Captured tracing logs must not contain the sentinel.
        let logs = captured_logs.lock().unwrap().join("\n");
        assert!(
            logs.contains("[hook_failed]"),
            "expected deploy failure event in captured logs: {logs}"
        );
        assert!(
            !logs.contains(SENTINEL),
            "sentinel leaked into logs: {logs}"
        );
    }

    // ── Loopback listen deploy tests (blue-green, recreate, Podman pod) ───────

    #[tokio::test]
    async fn test_blue_green_deploy_loopback_listen_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut app_config = test_app_config();
        app_config.routing = RoutingConfig {
            domain: None,
            listen: Some("127.0.0.1:14889".to_string()),
            port: Some(3000),
            routes: vec![],
            tls: None,
        };
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), app_config);
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = DeployContext::new(
            "dep_loop_bg01".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        );

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        assert_eq!(
            ctx.status,
            DeployStatus::Completed,
            "error: {:?}",
            ctx.error
        );

        let recorded = caddy.recorded_routes();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, "testapp");
        assert_eq!(recorded[0].1.len(), 1);
        assert_eq!(
            recorded[0].1[0].listen,
            Some("127.0.0.1:14889".parse().unwrap())
        );

        let states = app_states.read().await;
        let state = states.get("testapp").unwrap();
        assert_eq!(state.status, AppStatus::Running);
        assert_eq!(state.current_routes.len(), 1);
        assert_eq!(
            state.current_routes[0].listen.as_deref(),
            Some("127.0.0.1:14889")
        );

        // Verify persisted JSON on disk contains the loopback listen route.
        let loaded = state::load_app_states(&tmp.path().join("state")).unwrap();
        assert_eq!(
            loaded["testapp"].current_routes[0].listen.as_deref(),
            Some("127.0.0.1:14889")
        );
    }

    #[tokio::test]
    async fn test_recreate_deploy_loopback_listen_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut app_config = test_app_config();
        app_config.deploy.strategy = "recreate".to_string();
        app_config.routing = RoutingConfig {
            domain: None,
            listen: Some("127.0.0.1:14891".to_string()),
            port: Some(3000),
            routes: vec![],
            tls: None,
        };
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), app_config);
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = DeployContext::new(
            "dep_loop_rec01".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v1.0.0".to_string(),
            TriggerSource::Webhook,
        );

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        assert_eq!(
            ctx.status,
            DeployStatus::Completed,
            "error: {:?}",
            ctx.error
        );
        let recorded = caddy.recorded_routes();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].1[0].listen,
            Some("127.0.0.1:14891".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn test_pod_deploy_loopback_listen_multi_container() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut app_config = test_app_config();
        app_config.routing = RoutingConfig {
            domain: None,
            listen: None,
            port: None,
            routes: vec![
                crate::config::RouteEntry {
                    hostname: None,
                    listen: Some("127.0.0.1:14889".to_string()),
                    port: None,
                    tls: None,
                },
                crate::config::RouteEntry {
                    hostname: None,
                    listen: Some("[::1]:14890".to_string()),
                    port: None,
                    tls: None,
                },
            ],
            tls: None,
        };
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), app_config);
        let apps: RwLock<HashMap<String, AppConfig>> = RwLock::new(apps);
        let app_states: RwLock<HashMap<String, AppRuntimeState>> = RwLock::new(HashMap::new());
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let repo_toml = r#"
[app]
name = "testapp"
kind = "pod"
manifest = "pod.yaml"

[[routing.routes]]
port = 3000
container = "web"

[[routing.routes]]
port = 3001
container = "admin"
"#;
        let docker = MockDocker::with_pod_support(
            repo_toml.as_bytes().to_vec(),
            POD_YAML_FIXTURE.as_bytes().to_vec(),
            44444,
        );
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = pod_deploy_ctx();

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        assert_eq!(
            ctx.status,
            DeployStatus::Completed,
            "error: {:?}",
            ctx.error
        );

        let recorded = caddy.recorded_routes();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, "testapp");
        assert_eq!(recorded[0].1.len(), 2);
        assert_eq!(
            recorded[0].1[0].listen,
            Some("127.0.0.1:14889".parse().unwrap())
        );
        assert_eq!(recorded[0].1[0].port, 44444);
        assert_eq!(
            recorded[0].1[1].listen,
            Some("[::1]:14890".parse().unwrap())
        );
        assert_eq!(recorded[0].1[1].port, 44444);

        let states = app_states.read().await;
        let state = states.get("testapp").unwrap();
        assert_eq!(state.current_routes.len(), 2);
        assert_eq!(
            state.current_routes[0].listen.as_deref(),
            Some("127.0.0.1:14889")
        );
        assert_eq!(
            state.current_routes[1].listen.as_deref(),
            Some("[::1]:14890")
        );
    }

    #[test]
    fn resolve_container_port_prefers_routes_over_flat_port() {
        let mut app_config = test_app_config();
        app_config.routing = RoutingConfig {
            domain: None,
            listen: None,
            port: Some(8080),
            routes: vec![crate::config::RouteEntry {
                hostname: None,
                listen: Some("127.0.0.1:14889".to_string()),
                port: Some(3000),
                tls: None,
            }],
            tls: None,
        };
        assert_eq!(resolve_container_port(&app_config, &None, false), 3000);
        assert_eq!(resolve_container_port(&app_config, &None, true), 0);
    }

    #[tokio::test]
    async fn test_deploy_cleans_up_shrunk_route_slots() {
        let tmp = tempfile::tempdir().unwrap();
        let config = test_slip_config(tmp.path().to_path_buf());
        let mut app_config = test_app_config();
        app_config.routing = RoutingConfig {
            domain: None,
            listen: Some("127.0.0.1:14889".to_string()),
            port: Some(3000),
            routes: vec![],
            tls: None,
        };
        let mut apps = HashMap::new();
        apps.insert("testapp".to_string(), app_config);
        let apps = RwLock::new(apps);

        let mut initial_states = HashMap::new();
        initial_states.insert(
            "testapp".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_routes: vec![
                    RouteState {
                        hostname: String::new(),
                        listen: Some("127.0.0.1:14889".to_string()),
                        port: 41000,
                    },
                    RouteState {
                        hostname: String::new(),
                        listen: Some("127.0.0.1:14890".to_string()),
                        port: 41001,
                    },
                ],
                ..Default::default()
            },
        );
        let app_states = RwLock::new(initial_states);
        let deploys: DashMap<String, DeployContext> = DashMap::new();

        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let mut ctx = DeployContext::new(
            "dep_shrink01".to_string(),
            "testapp".to_string(),
            "ghcr.io/org/testapp".to_string(),
            "v2.0.0".to_string(),
            TriggerSource::Webhook,
        );

        execute_deploy_inner(
            make_shared(&config, &apps, &app_states, &deploys),
            &docker,
            &caddy,
            &health,
            &mut ctx,
        )
        .await;

        assert_eq!(
            ctx.status,
            DeployStatus::Completed,
            "error: {:?}",
            ctx.error
        );
        assert_eq!(caddy.removed_ranges(), vec![("testapp".to_string(), 1, 2)]);
    }
}
