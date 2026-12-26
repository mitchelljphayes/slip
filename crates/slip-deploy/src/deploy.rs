//! Deploy orchestrator — the state machine that coordinates a full blue-green deploy.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use chrono::Utc;
use dashmap::DashMap;

use tokio::sync::RwLock;

use crate::DeploymentEngine;
use crate::health::HealthCheck;
use crate::state;
use slip_config::config::{AppConfig, SlipConfig};
use slip_core::error::HealthError;
use slip_proxy::caddy::ReverseProxy;
use slip_runtime::runtime::{ContainerStartOptions, OneShotResult, OneShotSpec, RuntimeBackend};
use slip_storage::db::Db;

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

pub use slip_core::AppStatus;
pub use slip_core::DeployContext;
pub use slip_core::DeployStatus;
pub use slip_core::TriggerSource;
pub use slip_storage::{AppRuntimeState, RouteState};

/// Use the app timeout, then the server production timeout, then ten minutes.
pub(crate) fn resolve_deploy_timeout(
    config: &slip_config::config::SlipConfig,
    app_config: &slip_config::config::DeployConfig,
) -> std::time::Duration {
    app_config
        .timeout
        .or_else(|| config.deploy.as_ref().map(|d| d.timeout))
        .unwrap_or_else(|| std::time::Duration::from_secs(600))
}

/// Use the app timeout, then the server preview timeout, then ten minutes.
pub(crate) fn resolve_preview_timeout(
    config: &slip_config::config::SlipConfig,
    app_config: &slip_config::config::DeployConfig,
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

// ─── Shared deploy state (subset of DeploymentEngine) ────────────────────────────────

/// The parts of [`DeploymentEngine`] that the deploy orchestrator needs, extracted so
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
    pub secrets_store: Option<&'a slip_secrets::secrets::SecretsStore>,
    pub services: Option<&'a slip_services::services::ServiceController>,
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
pub async fn execute_deploy(state: Arc<DeploymentEngine>, mut ctx: DeployContext) {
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
) -> Result<bool, slip_core::error::RuntimeError> {
    // Give immediate exits time to surface. Check restart history too, since
    // the next process may already be running when we inspect it.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    runtime.worker_started_cleanly(id).await
}

pub(crate) async fn image_config(
    runtime: &dyn RuntimeBackend,
    image: &str,
    tag: &str,
    server: &AppConfig,
) -> Result<Option<slip_config::merge::MergedConfig>, String> {
    let bytes = match runtime.extract_file(image, tag, "/slip/slip.toml").await {
        Ok(Some(bytes)) => bytes,
        Ok(None) | Err(slip_core::error::RuntimeError::Unsupported(_)) => return Ok(None),
        Err(e) => {
            return Err(format!(
                "[config_extract_failed] failed to extract config from image: {e}"
            ));
        }
    };
    let repo = slip_config::repo_config::parse_repo_config(&bytes).map_err(|e| {
        format!(
            "[config_parse_failed] failed to parse repo config: {}",
            e.message()
        )
    })?;
    if repo.app.name != server.app.name {
        return Err(format!(
            "[config_mismatch] repo config app name '{}' does not match deploy app '{}'",
            repo.app.name, server.app.name
        ));
    }
    slip_config::merge::merge_config(server, &repo)
        .map(Some)
        .map_err(|e| format!("[config_merge_failed] config merge failed: {e}"))
}

struct RecreateRecovery {
    server: AppConfig,
    snapshot: slip_secrets::resolution::Snapshot,
    bindings: HashMap<String, String>,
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
            slip_secrets::resolution::read,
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
            plan.promote(ctx, app);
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
        Ok::<_, slip_core::error::RuntimeError>(())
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
    secret_revision: Option<slip_secrets::resolution::Revision>,
    recovery: Option<RecreateRecovery>,
    old_route_count: usize,
    switch_attempted: bool,
    caddy_routes: Vec<slip_proxy::caddy::Route>,
    routes: Vec<RouteState>,
    kind: Option<String>,
    drain: std::time::Duration,
}

impl RolloutPlan {
    fn promote(&mut self, ctx: &DeployContext, app: &mut AppRuntimeState) {
        if app.current_tag.as_ref() != Some(&ctx.tag) {
            app.previous_tag = app.current_tag.take();
        }
        app.previous_container_id = app.current_container_id.take();
        app.current_tag = Some(ctx.tag.clone());
        app.current_container_id = ctx.new_container_id.clone();
        app.current_port = ctx.new_port;
        app.current_routes = std::mem::take(&mut self.routes);
        app.current_pod_name = ctx.new_pod_name.clone();
        app.current_manifest_path = ctx.new_manifest_path.clone();
        app.deployed_at = Some(Utc::now());
        app.deploy_id = Some(ctx.id.clone());
        app.status = AppStatus::Running;
        app.kind = self.kind.take();
        app.secret_revision = self.secret_revision.take();
    }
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
        &slip_config::config::EnvironmentBinding,
    ) -> Result<(BTreeMap<String, String>, Option<u64>), String>,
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

    if !slip_runtime::runtime::is_image_id(&ctx.image)
        && let Err(e) = runtime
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
    let declaration = merged.as_ref().and_then(|m| m.secrets.as_ref());
    if is_pod && (binding.is_some() || declaration.is_some()) {
        ctx.fail("[secrets_read_failed] declarative secrets are unavailable for pods because rendered manifests persist on disk; use a container or worker");
        return;
    }
    let snapshot = match slip_secrets::resolution::load(
        &app_name,
        shared.secrets_store,
        declaration,
        binding,
        "production",
        read_environment,
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(reason) => {
            ctx.fail(&format!("[secrets_read_failed] {reason}"));
            return;
        }
    };
    let secrets = match snapshot.resolve() {
        Ok((values, revision)) => {
            plan.secret_revision = Some(revision);
            values
        }
        Err(reason) => {
            ctx.fail(&format!("[secrets_read_failed] {reason}"));
            return;
        }
    };
    if binding.is_some() || declaration.is_some() {
        for (alias, need) in &effective_config.needs {
            for key in need.env_keys(alias) {
                if secrets.contains_key(&key)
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
    }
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
            slip_services::services::bindings::BindingError::MissingService(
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
            .ok_or(slip_services::services::bindings::BindingError::Store)?;
        let _lease = services.bind(&effective_config, store).await?;
        slip_services::services::bindings::env(store, &effective_config)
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
    for (key, value) in &binding_env {
        let prefix = format!("{key}=");
        env_vars.retain(|entry| !entry.starts_with(&prefix));
        env_vars.push(format!("{key}={value}"));
    }

    let is_worker = merged.as_ref().is_some_and(|m| m.kind == "worker");

    // ── ROUTING GUARD ─────────────────────────────────────────────────────────
    // HTTP (non-worker) apps must have a valid, reachable route.
    if !is_worker {
        if let Err(e) =
            slip_config::config::validate_app_routing(&app_name, &effective_config.routing)
        {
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
                    snapshot,
                    bindings: binding_env,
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
        .map(RouteState::proxy_route)
        .collect::<Result<Vec<_>, _>>()?;
    caddy
        .set_routes(app, &routes)
        .await
        .map_err(|e| e.to_string())
}

fn deployment_volumes(
    config: &AppConfig,
    merged: Option<&slip_config::merge::MergedConfig>,
) -> Vec<slip_config::merge::MergedVolume> {
    if let Some(merged) = merged {
        return merged.volumes.clone();
    }
    config
        .volumes
        .iter()
        .map(|v| slip_config::merge::MergedVolume {
            host_path: v.host_path.clone(),
            mount_path: v.mount_path.clone(),
            read_only: v.read_only,
        })
        .collect()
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
    record_transition(shared.deploys, &shared.db, ctx);
}

// A detached Accepted write can race a terminal update and rewind history.
pub(crate) fn record_transition(
    deploys: &DashMap<String, DeployContext>,
    db: &Db,
    ctx: &DeployContext,
) {
    deploys.insert(ctx.app.clone(), ctx.clone());
    if let Err(e) = db.insert_deploy(ctx) {
        tracing::error!(
            deploy_id = %ctx.id,
            app = %ctx.app,
            error = %e,
            "failed to persist deploy to SQLite"
        );
    }
}

pub(crate) mod routes;
use routes::{ProxyRoute, build_caddy_route, build_container_routes, resolve_container_port};

mod hooks;
#[cfg(test)]
use hooks::resolve_hook_env_vars;
use hooks::run_pre_swap_hook;

mod candidate;
use candidate::{execute_blue_green_deploy_pod, start_container_candidate};

mod rollback;
use rollback::rollback_recreate_container;

mod environment;
pub(crate) use environment::{app_environment, resolve_env_vars_for_app};

#[cfg(test)]
mod tests;
