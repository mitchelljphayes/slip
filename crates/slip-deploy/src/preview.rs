//! Preview deployment state types and orchestration.
//!
//! A "preview" is an ephemeral container/pod deployment for a pull request or
//! branch. Each preview has a unique ID, a subdomain, and an optional TTL.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;

use crate::deploy::{AppStatus, DeployStatus};
use crate::health::HealthCheck;
use crate::state;
use slip_config::config::{
    AppConfig, AppPreviewConfig, ResourceConfig, ServerPreviewConfig, SlipConfig,
};
use slip_core::error::RuntimeError;
use slip_proxy::caddy::{ReverseProxy, Route};
use slip_runtime::docker::parse_memory_limit;
use slip_runtime::runtime::{ContainerStartOptions, RuntimeBackend};

pub use slip_storage::{PersistedPreviewState, PreviewState};

/// Error type for preview deploy failures.
#[derive(Debug)]
pub enum DeployError {
    /// General string-wrapped error (used throughout).
    Message(String),
    /// A post-deploy hook command exited with a non-zero status.
    HookFailed(String),
}

impl DeployError {
    /// Unwrap the inner message string (for tests).
    pub fn message(&self) -> &str {
        match self {
            DeployError::Message(s) | DeployError::HookFailed(s) => s,
        }
    }
}

impl std::fmt::Display for DeployError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeployError::Message(s) => write!(f, "{s}"),
            DeployError::HookFailed(s) => write!(f, "hook failed: {s}"),
        }
    }
}

impl From<RuntimeError> for DeployError {
    fn from(e: RuntimeError) -> Self {
        DeployError::Message(e.to_string())
    }
}

impl From<slip_proxy::CaddyError> for DeployError {
    fn from(e: slip_proxy::CaddyError) -> Self {
        DeployError::Message(e.to_string())
    }
}

// ─── Domain resolution ────────────────────────────────────────────────────────

/// Resolve the fully-qualified preview domain for a preview deployment.
///
/// Domain priority (highest to lowest):
/// 1. App-level override: `app_preview.domain` (from `apps/<name>.toml`)
/// 2. Server-level default: `server_preview.domain` (from `slip.toml`)
/// 3. Error — preview domain is not configured.
///
/// Returns `"{preview_id}.{domain}"`.
pub fn resolve_preview_domain(
    preview_id: &str,
    _app_name: &str,
    server_preview: &Option<ServerPreviewConfig>,
    app_preview: &Option<AppPreviewConfig>,
) -> Result<String, DeployError> {
    // 1. Check app-level domain override first.
    if let Some(app_cfg) = app_preview
        && let Some(ref domain) = app_cfg.domain
    {
        return Ok(format!("{preview_id}.{domain}"));
    }

    // 2. Fall back to server-level domain.
    if let Some(server_cfg) = server_preview {
        return Ok(format!("{preview_id}.{}", server_cfg.domain));
    }

    // 3. Neither configured — reject with a clear error.
    Err(DeployError::Message(
        "preview domain not configured: set [preview].domain in slip.toml or [preview].domain in the app config".to_string(),
    ))
}

// ─── TTL parsing ──────────────────────────────────────────────────────────────

/// Parse a human-readable TTL string into a [`chrono::Duration`].
///
/// Supported suffixes:
/// - `"h"` — hours (e.g. `"72h"`)
/// - `"d"` — days (e.g. `"3d"`)
/// - `"m"` — minutes (e.g. `"30m"`)
/// - `"s"` — seconds (e.g. `"3600s"`)
///
/// Returns `DeployError` for unrecognised formats.
pub fn parse_ttl(s: &str) -> Result<ChronoDuration, DeployError> {
    let s = s.trim();

    // Try suffixes in order: days first (to avoid `d` being misread as digits).
    if let Some(rest) = s.strip_suffix('d') {
        let days: i64 = rest.trim().parse().map_err(|_| {
            DeployError::Message(format!("invalid TTL '{s}': expected integer before 'd'"))
        })?;
        return ChronoDuration::try_days(days)
            .ok_or_else(|| DeployError::Message(format!("TTL '{s}' overflows chrono::Duration")));
    }
    if let Some(rest) = s.strip_suffix('h') {
        let hours: i64 = rest.trim().parse().map_err(|_| {
            DeployError::Message(format!("invalid TTL '{s}': expected integer before 'h'"))
        })?;
        return ChronoDuration::try_hours(hours)
            .ok_or_else(|| DeployError::Message(format!("TTL '{s}' overflows chrono::Duration")));
    }
    if let Some(rest) = s.strip_suffix('m') {
        let mins: i64 = rest.trim().parse().map_err(|_| {
            DeployError::Message(format!("invalid TTL '{s}': expected integer before 'm'"))
        })?;
        return ChronoDuration::try_minutes(mins)
            .ok_or_else(|| DeployError::Message(format!("TTL '{s}' overflows chrono::Duration")));
    }
    if let Some(rest) = s.strip_suffix('s') {
        let secs: i64 = rest.trim().parse().map_err(|_| {
            DeployError::Message(format!("invalid TTL '{s}': expected integer before 's'"))
        })?;
        return ChronoDuration::try_seconds(secs)
            .ok_or_else(|| DeployError::Message(format!("TTL '{s}' overflows chrono::Duration")));
    }

    Err(DeployError::Message(format!(
        "invalid TTL '{s}': expected suffix 'd', 'h', 'm', or 's'"
    )))
}

/// Compute `expires_at` for a new preview.
///
/// Priority (highest first):
/// 1. Repo `preview.ttl` — already a `std::time::Duration`
/// 2. Server `preview.default_ttl` — a string that must be parsed via [`parse_ttl`]
/// 3. `None` — no expiry
pub(crate) fn compute_expires_at(
    deployed_at: DateTime<Utc>,
    repo_ttl: Option<StdDuration>,
    server_default_ttl: Option<&str>,
) -> Result<Option<DateTime<Utc>>, DeployError> {
    // 1. Repo TTL takes priority.
    if let Some(std_dur) = repo_ttl {
        let chrono_dur = ChronoDuration::from_std(std_dur)
            .map_err(|e| DeployError::Message(format!("repo TTL out of range for chrono: {e}")))?;
        return Ok(Some(deployed_at + chrono_dur));
    }

    // 2. Fall back to server default TTL string.
    if let Some(ttl_str) = server_default_ttl {
        let chrono_dur = parse_ttl(ttl_str)?;
        return Ok(Some(deployed_at + chrono_dur));
    }

    // 3. No TTL → no expiry.
    Ok(None)
}

/// Resolve the max concurrent previews limit for an app.
///
/// Priority (highest first):
/// 1. Repo `preview.max` — from the image's slip.toml
/// 2. App-level `preview.max` — from the server-side app config
/// 3. Server `preview.max_per_app` — daemon-wide default
/// 4. `None` — no limit
pub(crate) fn resolve_max_limit(
    repo_max: Option<u32>,
    app_preview: &Option<AppPreviewConfig>,
    server_preview: &Option<ServerPreviewConfig>,
) -> Option<u32> {
    if let Some(m) = repo_max {
        return Some(m);
    }
    if let Some(app_cfg) = app_preview
        && let Some(m) = app_cfg.max
    {
        return Some(m);
    }
    if let Some(server_cfg) = server_preview
        && let Some(m) = server_cfg.max_per_app
    {
        return Some(m);
    }
    None
}

// ─── Resource capping (SLIP-58) ───────────────────────────────────────────────

/// Compute the effective resource limits for a preview container.
///
/// Combines three sources (highest precedence first):
///
/// 1. `repo_resources` — preview-specific limits from the image's `slip.toml`
///    (`[preview.resources]`).
/// 2. `server_config` — server-imposed maxima (`max_memory`, `max_cpus`).
///    Each value is treated as a ceiling: if the repo requests more, the server
///    cap wins.
/// 3. `app_default_resources` — the `[resources]` block from the server-side
///    `AppConfig` — used as the base when nothing else is set.
///
/// The function **never** returns limits higher than `server_config` allows.
pub(crate) fn effective_preview_resources(
    repo_resources: &Option<ResourceConfig>,
    server_config: &Option<ServerPreviewConfig>,
    app_default_resources: &ResourceConfig,
) -> ResourceConfig {
    // Start from the app defaults.
    let mut result = app_default_resources.clone();

    // Apply repo preview-specific overrides.
    if let Some(repo) = repo_resources {
        if let Some(ref mem) = repo.memory {
            result.memory = Some(mem.clone());
        }
        if let Some(ref cpus) = repo.cpus {
            result.cpus = Some(cpus.clone());
        }
        if let Some(pids) = repo.pids_limit {
            result.pids_limit = Some(match result.pids_limit {
                Some(cap) => cap.min(pids),
                None => pids,
            });
        }
    }

    // Cap at server limits.
    if let Some(server) = server_config {
        if let Some(ref max_mem) = server.max_memory {
            result.memory = Some(cap_memory(&result.memory, max_mem));
        }
        if let Some(ref max_cpus) = server.max_cpus {
            result.cpus = Some(cap_cpus(&result.cpus, max_cpus));
        }
    }

    result
}

/// Derive preview-specific host paths for volumes.
///
/// For each merged volume, creates a new `MergedVolume` with `host_path`
/// modified to `{original_host_path}/previews/{preview_id}/`.  This prevents
/// data cross-contamination between concurrent previews.
///
/// Preserves `mount_path` and `read_only` unchanged.
pub(crate) fn derive_preview_volumes(
    volumes: &[slip_config::merge::MergedVolume],
    preview_id: &str,
) -> Vec<slip_config::merge::MergedVolume> {
    volumes
        .iter()
        .map(|v| {
            let preview_host_path = format!(
                "{}/previews/{}/",
                v.host_path.trim_end_matches('/'),
                preview_id
            );
            slip_config::merge::MergedVolume {
                host_path: preview_host_path,
                mount_path: v.mount_path.clone(),
                read_only: v.read_only,
            }
        })
        .collect()
}

/// Return the lesser of `requested` and `cap` as a human-readable memory string.
///
/// Both values are parsed to bytes via [`parse_memory_limit`]. If either cannot
/// be parsed, `cap` is returned unchanged (fail-safe: always honour the cap).
fn cap_memory(requested: &Option<String>, cap: &str) -> String {
    let cap_bytes = match parse_memory_limit(&Some(cap.to_string())) {
        Some(v) => v,
        None => return cap.to_string(),
    };

    let req_bytes = match parse_memory_limit(requested) {
        Some(v) => v,
        // No valid request — use cap as-is.
        None => return cap.to_string(),
    };

    if req_bytes <= cap_bytes {
        // Requested is within the cap — keep the original (human-readable) string.
        requested.clone().unwrap_or_else(|| cap.to_string())
    } else {
        // Requested exceeds cap — use cap string.
        cap.to_string()
    }
}

/// Return the lesser of `requested` and `cap` as a CPU fraction string.
///
/// Both values are parsed to `f64`. If either cannot be parsed, `cap` is returned
/// unchanged (fail-safe).
fn cap_cpus(requested: &Option<String>, cap: &str) -> String {
    let cap_val: f64 = match cap.trim().parse() {
        Ok(v) => v,
        Err(_) => return cap.to_string(),
    };

    let req_val: f64 = match requested.as_deref().and_then(|s| s.trim().parse().ok()) {
        Some(v) => v,
        None => return cap.to_string(),
    };

    if req_val <= cap_val {
        requested.clone().unwrap_or_else(|| cap.to_string())
    } else {
        cap.to_string()
    }
}

// ─── Preview deploy context and shared state ──────────────────────────────────

/// Context for a single preview deploy.
#[derive(Debug, Clone)]
pub struct PreviewDeployContext {
    pub deploy_id: String,
    pub app_name: String,
    pub image: String,
    pub tag: String,
    pub preview_id: String,
    pub sha: String,
    /// Optional per-container image overrides: container_name → full image reference.
    pub images: HashMap<String, String>,
}

/// The parts of `DeploymentEngine` that the preview deploy orchestrator needs.
pub(crate) struct PreviewSharedState {
    /// Server-level config; provides preview domain and other server-wide settings.
    pub config: SlipConfig,
    pub app_config: AppConfig,
    pub preview_states: Arc<DashMap<String, PreviewState>>,
    pub storage_path: PathBuf,
    /// Merged registry table (TOML + store creds), built fresh per-preview so
    /// `slip registry login` takes effect without a daemon restart.
    pub registries: Vec<crate::registry::ResolvedRegistry>,
    /// Secrets store for injecting secrets into preview env vars.
    pub secrets_store: Option<slip_secrets::secrets::SecretsStore>,
}

// ─── Helper: set preview status ───────────────────────────────────────────────

fn update_preview_status(
    preview_states: &DashMap<String, PreviewState>,
    key: &str,
    status: AppStatus,
) {
    if let Some(mut entry) = preview_states.get_mut(key) {
        entry.status = status;
    }
}

fn update_preview_deploy_status(
    preview_states: &DashMap<String, PreviewState>,
    key: &str,
    deploy_status: DeployStatus,
) {
    // Map deploy status to app status
    let app_status = match deploy_status {
        DeployStatus::Completed => AppStatus::Running,
        DeployStatus::Failed => AppStatus::Failed,
        DeployStatus::Accepted
        | DeployStatus::Pulling
        | DeployStatus::Configuring
        | DeployStatus::RunningHook
        | DeployStatus::Starting
        | DeployStatus::HealthChecking
        | DeployStatus::Switching
        | DeployStatus::StoppingOld
        | DeployStatus::RemovingRoute
        | DeployStatus::RestartingOld => AppStatus::Deploying,
    };
    update_preview_status(preview_states, key, app_status);
}

// ─── Top-level orchestrator ───────────────────────────────────────────────────

/// Execute a preview deploy.
///
/// This function is designed to be called inside a `tokio::spawn`. It drives
/// the preview deploy state machine through: Pull → Configure → Start →
/// HealthCheck → SetRoute → Complete (or Fail at any step).
///
/// The deploy is wrapped in a configurable timeout. If the timeout fires, the
/// preview is marked as Failed and the preview lock (held by the spawn caller)
/// is released when this function returns.
pub async fn execute_preview_deploy(
    state: Arc<crate::DeploymentEngine>,
    ctx: PreviewDeployContext,
) {
    let app_name = ctx.app_name.clone();
    let preview_id = ctx.preview_id.clone();
    let state_key = format!("{app_name}:{preview_id}");

    let app_config = match state.apps.read().await.get(&app_name) {
        Some(cfg) => cfg.clone(),
        None => {
            tracing::error!(app = %app_name, "preview deploy: app not found in config");
            update_preview_status(&state.preview_states, &state_key, AppStatus::Failed);
            return;
        }
    };

    let timeout_dur = crate::deploy::resolve_preview_timeout(&state.config, &app_config.deploy);

    let shared = PreviewSharedState {
        config: state.config.clone(),
        app_config,
        preview_states: state.preview_states.clone(),
        storage_path: state.config.storage.path.clone(),
        registries: crate::registry::merged_registry_table(&state.config, &state.secrets_store),
        secrets_store: Some(state.secrets_store.clone()),
    };

    let attempt = ctx.deploy_id.clone();
    let result = tokio::time::timeout(
        timeout_dur,
        execute_preview_deploy_inner(
            shared,
            state.runtime.as_ref(),
            &state.caddy,
            &state.health,
            ctx,
        ),
    )
    .await;

    match result {
        Ok(Ok(())) => {
            // Inner function handled success.
        }
        Ok(Err(e)) => {
            tracing::error!(error = %e, "preview deploy failed");
        }
        Err(_elapsed) => {
            let msg = format!(
                "preview deploy timed out after {}",
                crate::deploy::format_duration(timeout_dur)
            );
            tracing::error!(app = %app_name, preview_id = %preview_id, "{}", msg);
            if let Some(mut preview) = state.preview_states.get_mut(&state_key)
                && preview.deploy_id.as_ref() == Some(&attempt)
            {
                preview.status = AppStatus::Failed;
            }
        }
    }
}

// Cancellation during preflight must not forget the still-serving preview.
struct PreviewPreflight<'a> {
    states: &'a DashMap<String, PreviewState>,
    key: &'a str,
    previous: Option<PreviewState>,
}

impl Drop for PreviewPreflight<'_> {
    fn drop(&mut self) {
        if let Some(old) = self.previous.take() {
            self.states.insert(self.key.to_owned(), old);
        }
    }
}

/// Inner preview deploy state machine — generic over trait objects for testability.
pub(crate) async fn execute_preview_deploy_inner(
    shared: PreviewSharedState,
    runtime: &dyn RuntimeBackend,
    caddy: &dyn ReverseProxy,
    health: &dyn HealthCheck,
    ctx: PreviewDeployContext,
) -> Result<(), DeployError> {
    let app_name = &ctx.app_name;
    if !shared
        .config
        .providers
        .onepassword
        .previews
        .contains_key(app_name)
        && shared
            .config
            .providers
            .onepassword
            .apps
            .contains_key(app_name)
    {
        return Err(DeployError::Message(
            "[preview_provider_disabled] previews cannot use production 1Password bindings".into(),
        ));
    }
    let preview_id = &ctx.preview_id;
    let state_key = format!("{app_name}:{preview_id}");
    // The "virtual" app name used for container naming and Caddy route IDs.
    let preview_app_name = format!("{app_name}-preview-{preview_id}");

    // Capture any existing preview state before overwriting (for redeploy cleanup).
    let previous = shared
        .preview_states
        .get(&state_key)
        .map(|s| s.value().clone());

    let mut preflight = PreviewPreflight {
        states: &shared.preview_states,
        key: &state_key,
        previous,
    };
    // Record the deploy timestamp once so it's consistent.
    let deployed_at = Utc::now();

    // Insert initial preview state entry (Deploying).
    // Domain and expires_at start as None — we'll fill them in after extracting repo config.
    {
        let initial = PreviewState {
            preview_id: preview_id.clone(),
            app: app_name.clone(),
            sha: ctx.sha.clone(),
            status: AppStatus::Deploying,
            container_id: None,
            pod_name: None,
            port: None,
            tag: Some(ctx.tag.clone()),
            deployed_at,
            expires_at: None,
            domain: None,
            manifest_path: None,
            deploy_id: Some(ctx.deploy_id.clone()),
        };
        shared.preview_states.insert(state_key.clone(), initial);
    }

    // ── PULL ─────────────────────────────────────────────────────────────────
    tracing::info!(
        app = %app_name,
        preview_id = %preview_id,
        tag = %ctx.tag,
        deploy_id = %ctx.deploy_id,
        "preview deploy: pulling image"
    );

    update_preview_deploy_status(&shared.preview_states, &state_key, DeployStatus::Pulling);

    runtime
        .pull_image(
            &ctx.image,
            &ctx.tag,
            crate::registry::resolve_registry_credential(&ctx.image, &shared.registries),
        )
        .await
        .map_err(|e| {
            fail_preview(&shared.preview_states, &state_key);
            DeployError::Message(format!("image pull failed: {e}"))
        })?;

    // ── EXTRACT + MERGE CONFIG ────────────────────────────────────────────────
    update_preview_deploy_status(
        &shared.preview_states,
        &state_key,
        DeployStatus::Configuring,
    );

    let merged = crate::deploy::image_config(runtime, &ctx.image, &ctx.tag, &shared.app_config)
        .await
        .and_then(|config| {
            let config = config.ok_or("preview requires /slip/slip.toml in the image")?;
            if !config.preview.as_ref().is_some_and(|p| p.enabled) {
                return Err("preview deployments are disabled; set preview.enabled = true".into());
            }
            Ok(config)
        })
        .map_err(|message| {
            fail_preview(&shared.preview_states, &state_key);
            DeployError::Message(message)
        })?;

    let mut effective_config = merged.app.clone();
    // Resolve before evicting any preview or tearing down the previous deployment.
    let preview_binding = shared.config.providers.onepassword.previews.get(app_name);
    let environment = async {
        if preview_binding.is_none() && merged.secrets.is_none() {
            return crate::deploy::resolve_env_vars_for_app(
                &effective_config, shared.secrets_store.as_ref(), app_name,
            ).map_err(str::to_owned);
        }
        if merged.kind == "pod" || preview_binding.is_none() || merged.secrets.is_none() {
            return Err("configure a separate preview Environment and [secrets.preview] for a container or worker".into());
        }
        let (values, _) = slip_secrets::resolution::load(
            app_name, None, merged.secrets.as_ref(), preview_binding, "preview", slip_secrets::resolution::read,
        ).await?.resolve()?;
        effective_config.env_file = None;
        crate::deploy::app_environment(&effective_config, &values, app_name).map_err(str::to_owned)
    }.await;
    let env_vars = match environment {
        Ok(vars) => vars,
        Err(reason) => {
            fail_preview(&shared.preview_states, &state_key);
            return Err(DeployError::Message(reason));
        }
    };

    // ── DOMAIN RESOLUTION ──────────────────────────────────────────────────────
    // Workers have no domain — skip resolution. HTTP apps must have a domain.
    let is_worker = merged.kind == "worker";
    let resolved_domain = if is_worker {
        None
    } else {
        Some(
            resolve_preview_domain(
                preview_id,
                app_name,
                &shared.config.preview,
                &shared.app_config.preview,
            )
            .map_err(|e| DeployError::Message(format!("domain resolution failed: {e}")))?,
        )
    };

    // Update the state entry with the resolved domain.
    if let Some(mut entry) = shared.preview_states.get_mut(&state_key) {
        entry.domain = resolved_domain.clone();
    }

    // ── RESOURCE CAPPING (SLIP-58) ────────────────────────────────────────────
    // Compute preview-specific resource limits, capped at server maximums.
    let preview_resources = effective_preview_resources(
        &merged.preview.as_ref().and_then(|p| p.resources.clone()),
        &shared.config.preview,
        &effective_config.resources,
    );
    effective_config.resources = preview_resources;

    // ── COMPUTE EXPIRES_AT (TTL) ──────────────────────────────────────────────
    // Priority: repo preview.ttl → server preview.default_ttl → None
    let repo_ttl = merged.preview.as_ref().and_then(|p| p.ttl);
    let server_default_ttl = shared
        .config
        .preview
        .as_ref()
        .and_then(|p| p.default_ttl.as_deref());

    let expires_at =
        compute_expires_at(deployed_at, repo_ttl, server_default_ttl).map_err(|e| {
            fail_preview(&shared.preview_states, &state_key);
            DeployError::Message(format!("TTL computation failed: {e}"))
        })?;

    // Update the state entry with the computed expires_at.
    if let Some(mut entry) = shared.preview_states.get_mut(&state_key) {
        entry.expires_at = expires_at;
    }

    // ── MAX-LIMIT EVICTION ────────────────────────────────────────────────────
    // Priority: repo preview.max → app-level preview.max → server preview.max_per_app → None
    let max_limit = resolve_max_limit(
        merged.preview.as_ref().and_then(|p| p.max),
        &shared.app_config.preview,
        &shared.config.preview,
    );

    if let Some(max) = max_limit {
        // Count active previews for this app (excluding the current preview_id and
        // any previews that are still Deploying — we don't want to evict an in-progress deploy).
        // Only Running previews count against the limit.
        let mut existing: Vec<(String, DateTime<Utc>)> = shared
            .preview_states
            .iter()
            .filter(|entry| {
                let ps = entry.value();
                ps.app == *app_name
                    && ps.preview_id != *preview_id
                    && ps.status == AppStatus::Running
            })
            .map(|entry| {
                let ps = entry.value();
                (ps.preview_id.clone(), ps.deployed_at)
            })
            .collect();

        if existing.len() >= max as usize {
            // Sort oldest first and evict until we're under the limit.
            existing.sort_by_key(|(_, dt)| *dt);
            let to_evict = existing.len() - max as usize + 1; // +1 to make room for this one
            let victims: Vec<String> = existing
                .into_iter()
                .take(to_evict)
                .map(|(id, _)| id)
                .collect();

            for victim_id in victims {
                tracing::info!(
                    app = %app_name,
                    evicted_preview_id = %victim_id,
                    reason = "max_limit_eviction",
                    "evicting oldest preview to make room for new deploy"
                );
                if let Err(e) = teardown_preview(
                    runtime,
                    caddy,
                    &shared.preview_states,
                    &shared.storage_path,
                    app_name,
                    &victim_id,
                )
                .await
                {
                    tracing::warn!(
                        app = %app_name,
                        evicted_preview_id = %victim_id,
                        error = %e,
                        "eviction teardown failed (non-fatal)"
                    );
                }
            }
        }
    }

    let previous = preflight.previous.take();
    drop(preflight);
    // ── REDEPLOY: tear down existing preview if already running ──────────────
    // Use the values captured before the initial state insert (at the top of this function).
    if let Some(container_id) = previous.as_ref().and_then(|s| s.container_id.as_ref()) {
        tracing::info!(
            app = %app_name,
            preview_id = %preview_id,
            container_id = %container_id,
            "preview deploy: tearing down existing container for redeploy"
        );
        if let Err(e) = runtime.stop_and_remove(container_id).await {
            tracing::warn!(
                app = %app_name,
                preview_id = %preview_id,
                error = %e,
                "failed to stop existing preview container (non-fatal)"
            );
        }
    }
    if let Some(PreviewState {
        pod_name: Some(pod_name),
        manifest_path: Some(manifest),
        ..
    }) = previous
    {
        tracing::info!(
            app = %app_name,
            preview_id = %preview_id,
            pod = %pod_name,
            "preview deploy: tearing down existing pod for redeploy"
        );
        if let Err(e) = runtime.teardown_pod(&manifest).await {
            tracing::warn!(
                app = %app_name,
                preview_id = %preview_id,
                error = %e,
                "failed to teardown existing preview pod (non-fatal)"
            );
        }
        if let Err(e) = caddy.remove_routes(&preview_app_name, 1).await {
            tracing::warn!(
                app = %app_name,
                preview_id = %preview_id,
                error = %e,
                "failed to remove existing Caddy route for redeploy (non-fatal)"
            );
        }
    }

    // ── START ─────────────────────────────────────────────────────────────────
    update_preview_deploy_status(&shared.preview_states, &state_key, DeployStatus::Starting);

    // ── PREVIEW VOLUMES ───────────────────────────────────────────────────────
    // Derive isolated host paths for preview deploys to prevent data
    // cross-contamination between concurrent previews.
    let preview_volumes = derive_preview_volumes(&merged.volumes, preview_id);

    let is_pod = merged.kind == "pod";

    let (container_id, host_port, pod_name, manifest_path) = if is_pod {
        // ── POD DEPLOY ──────────────────────────────────────────────────────
        let manifest_in_image = match &merged.manifest {
            Some(p) => p.clone(),
            None => {
                fail_preview(&shared.preview_states, &state_key);
                return Err(DeployError::Message(
                    "pod deploy requires [app].manifest in repo config".to_string(),
                ));
            }
        };

        let manifest_bytes = match runtime
            .extract_file(&ctx.image, &ctx.tag, &manifest_in_image)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                fail_preview(&shared.preview_states, &state_key);
                return Err(DeployError::Message(format!(
                    "manifest '{manifest_in_image}' not found in image"
                )));
            }
            Err(e) => {
                fail_preview(&shared.preview_states, &state_key);
                return Err(DeployError::Message(format!(
                    "failed to extract manifest from image: {e}"
                )));
            }
        };

        let pod_suffix = ulid::Ulid::new().to_string()[..8].to_lowercase();
        let pod_name = format!("{preview_app_name}-{pod_suffix}");

        let render_ctx = slip_runtime::manifest::RenderContext {
            app_name: preview_app_name.clone(),
            tag: ctx.tag.clone(),
            primary_image: effective_config.app.image.clone(),
            pod_suffix: pod_suffix.clone(),
            env_vars: env_vars.clone(),
            image_overrides: ctx.images.clone(),
            volumes: preview_volumes.clone(),
            has_workers: false,
        };

        let rendered_yaml =
            match slip_runtime::manifest::render_manifest(&manifest_bytes, &render_ctx) {
                Ok(yaml) => yaml,
                Err(e) => {
                    fail_preview(&shared.preview_states, &state_key);
                    return Err(DeployError::Message(format!(
                        "failed to render manifest: {e}"
                    )));
                }
            };

        let manifests_dir = shared.storage_path.join("manifests");
        if let Err(e) = std::fs::create_dir_all(&manifests_dir) {
            fail_preview(&shared.preview_states, &state_key);
            return Err(DeployError::Message(format!(
                "failed to create manifests directory: {e}"
            )));
        }
        let manifest_path =
            manifests_dir.join(format!("{preview_app_name}-{}.yaml", ctx.deploy_id));
        if let Err(e) = std::fs::write(&manifest_path, &rendered_yaml) {
            fail_preview(&shared.preview_states, &state_key);
            return Err(DeployError::Message(format!(
                "failed to write manifest file: {e}"
            )));
        }

        if let Err(e) = runtime.deploy_pod(&manifest_path, &pod_name).await {
            fail_preview(&shared.preview_states, &state_key);
            return Err(DeployError::Message(format!("pod deploy failed: {e}")));
        }

        let host_port = if is_worker {
            0
        } else {
            let routing_container = merged.routing_container.as_deref().unwrap_or("web");
            let routing_port = effective_config.routing.port.unwrap_or(0);

            match runtime
                .pod_container_port(&pod_name, routing_container, routing_port)
                .await
            {
                Ok(port) => port,
                Err(e) => {
                    fail_preview(&shared.preview_states, &state_key);
                    if let Err(te) = runtime.teardown_pod(&manifest_path).await {
                        tracing::warn!(error = %te, "failed to teardown pod after port lookup failure");
                    }
                    return Err(DeployError::Message(format!(
                        "failed to get pod container port: {e}"
                    )));
                }
            }
        };

        (None, host_port, Some(pod_name), Some(manifest_path))
    } else {
        let (container_id, host_port) = match runtime
            .create_and_start(ContainerStartOptions {
                app_name: &preview_app_name,
                image: &ctx.image,
                tag: &ctx.tag,
                container_port: if is_worker {
                    0
                } else {
                    effective_config.routing.port.unwrap_or(0)
                },
                env_vars: &env_vars,
                network: &effective_config.network.name,
                resources: &effective_config.resources,
                volumes: &preview_volumes,
                security: &effective_config.security,
                command: effective_config.app.command.as_deref(),
                restart_unless_stopped: false,
            })
            .await
        {
            Ok(result) => result,
            Err(_) if preview_binding.is_some() => {
                fail_preview(&shared.preview_states, &state_key);
                return Err(DeployError::Message(
                    "preview start failed; check the container runtime".into(),
                ));
            }
            Err(e) => {
                fail_preview(&shared.preview_states, &state_key);
                return Err(DeployError::Message(format!("container start failed: {e}")));
            }
        };

        (Some(container_id), host_port, None, None)
    };

    // Update state with container/pod info.
    {
        if let Some(mut entry) = shared.preview_states.get_mut(&state_key) {
            entry.container_id = container_id.clone();
            entry.pod_name = pod_name.clone();
            entry.port = Some(host_port);
            entry.manifest_path = manifest_path.clone();
        }
    }

    // ── HEALTH CHECK ─────────────────────────────────────────────────────────
    update_preview_deploy_status(
        &shared.preview_states,
        &state_key,
        DeployStatus::HealthChecking,
    );

    if is_worker {
        // Workers: use container_is_running() instead of HTTP health check
        if let Some(ref cid) = container_id {
            match runtime.container_is_running(cid).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!(
                        app = %app_name,
                        preview_id = %preview_id,
                        container_id = %cid,
                        "worker preview container not running after start"
                    );
                    fail_preview(&shared.preview_states, &state_key);
                    let _ = runtime.stop_and_remove(cid).await;
                    return Err(DeployError::Message(
                        "worker preview container exited during start".to_string(),
                    ));
                }
                Err(e) => {
                    tracing::error!(
                        app = %app_name,
                        preview_id = %preview_id,
                        error = %e,
                        "failed to verify worker preview container state"
                    );
                    fail_preview(&shared.preview_states, &state_key);
                    return Err(DeployError::Message(format!(
                        "worker preview container state check failed: {e}"
                    )));
                }
            }
        }
    } else if let Err(e) = health.check(host_port, &effective_config.health).await {
        tracing::error!(
            app = %app_name,
            preview_id = %preview_id,
            error = %e,
            "preview health check failed"
        );
        fail_preview(&shared.preview_states, &state_key);
        // Clean up container/pod on health failure.
        if let Some(ref cid) = container_id {
            let _ = runtime.stop_and_remove(cid).await;
        }
        if let Some(ref manifest) = manifest_path {
            let _ = runtime.teardown_pod(manifest).await;
        }
        return Err(DeployError::Message(crate::deploy::format_health_reason(
            &e,
        )));
    }

    // ── POST-DEPLOY HOOKS (SLIP-57) ───────────────────────────────────────────
    // Hooks run inside the container after it passes the health check.
    // Only supported in container mode (not pod mode — hook target is unclear).
    if let Some(ref preview_config) = merged.preview
        && let Some(ref hooks) = preview_config.hooks
        && let Some(ref cid) = container_id
    {
        for (step, command) in [("migrate", &hooks.migrate), ("seed", &hooks.seed)] {
            let Some(command) = command else { continue };
            if runtime
                .exec_in_container(cid, &["/bin/sh", "-c", command])
                .await
                .is_err()
            {
                fail_preview(&shared.preview_states, &state_key);
                let _ = runtime.stop_and_remove(cid).await;
                return Err(DeployError::HookFailed(format!(
                    "{step}: check the preview hook and runtime"
                )));
            }
        }
    }

    // ── SET CADDY ROUTE ───────────────────────────────────────────────────────
    update_preview_deploy_status(&shared.preview_states, &state_key, DeployStatus::Switching);

    // Workers have no domain — skip Caddy route creation.
    if !is_worker
        && let Some(ref domain) = resolved_domain
        && let Err(e) = caddy
            .set_routes(
                &preview_app_name,
                &[Route::hostname(domain.clone(), host_port)],
            )
            .await
    {
        tracing::error!(
            app = %app_name,
            preview_id = %preview_id,
            error = %e,
            "preview caddy route update failed"
        );
        fail_preview(&shared.preview_states, &state_key);
        if let Some(ref cid) = container_id {
            let _ = runtime.stop_and_remove(cid).await;
        }
        if let Some(ref manifest) = manifest_path {
            let _ = runtime.teardown_pod(manifest).await;
        }
        return Err(DeployError::Message(format!(
            "caddy route update failed: {e}"
        )));
    }

    // ── COMPLETED ─────────────────────────────────────────────────────────────
    {
        if let Some(mut entry) = shared.preview_states.get_mut(&state_key) {
            entry.status = AppStatus::Running;
            entry.port = Some(host_port);
        }
    }

    // Persist state to disk (non-fatal).
    let state_dir = shared.storage_path.join("state");
    if let Some(entry) = shared.preview_states.get(&state_key)
        && let Err(e) = state::save_preview_state(&state_dir, app_name, preview_id, &entry)
    {
        tracing::warn!(
            app = %app_name,
            preview_id = %preview_id,
            error = %e,
            "failed to persist preview state (non-fatal)"
        );
    }

    tracing::info!(
        app = %app_name,
        preview_id = %preview_id,
        tag = %ctx.tag,
        port = host_port,
        "preview deploy completed"
    );

    Ok(())
}

/// Mark a preview as failed in the state map.
fn fail_preview(preview_states: &DashMap<String, PreviewState>, key: &str) {
    if let Some(mut entry) = preview_states.get_mut(key) {
        entry.status = AppStatus::Failed;
    }
}

// ─── Teardown ─────────────────────────────────────────────────────────────────

/// Tear down a preview deployment.
///
/// Stops/removes the container or pod, removes the Caddy route, clears the
/// in-memory state, and deletes the persisted state file.
pub async fn teardown_preview(
    runtime: &dyn RuntimeBackend,
    caddy: &dyn ReverseProxy,
    preview_states: &DashMap<String, PreviewState>,
    storage_path: &Path,
    app_name: &str,
    preview_id: &str,
) -> Result<(), DeployError> {
    let key = format!("{app_name}:{preview_id}");
    let preview_app_name = format!("{app_name}-preview-{preview_id}");

    // Look up state.
    let (container_id, pod_name, manifest_path, is_worker) = {
        match preview_states.get(&key) {
            Some(entry) => (
                entry.container_id.clone(),
                entry.pod_name.clone(),
                entry.manifest_path.clone(),
                entry.domain.is_none(), // Workers have no domain
            ),
            None => {
                tracing::warn!(
                    app = %app_name,
                    preview_id = %preview_id,
                    "teardown_preview: preview not found in state (already removed?)"
                );
                return Ok(());
            }
        }
    };

    // Stop container if present.
    if let Some(ref cid) = container_id {
        tracing::info!(app = %app_name, preview_id = %preview_id, container_id = %cid, "stopping preview container");
        if let Err(e) = runtime.stop_and_remove(cid).await {
            tracing::warn!(
                app = %app_name,
                preview_id = %preview_id,
                error = %e,
                "failed to stop preview container (non-fatal)"
            );
        }
    }

    // Tear down pod if present.
    if let (Some(pod), Some(manifest)) = (&pod_name, &manifest_path) {
        tracing::info!(app = %app_name, preview_id = %preview_id, pod = %pod, "tearing down preview pod");
        if let Err(e) = runtime.teardown_pod(manifest).await {
            tracing::warn!(
                app = %app_name,
                preview_id = %preview_id,
                error = %e,
                "failed to teardown preview pod (non-fatal)"
            );
        }
    }

    // Remove Caddy route (workers have no route to remove).
    if !is_worker {
        tracing::info!(app = %app_name, preview_id = %preview_id, "removing preview Caddy route");
        if let Err(e) = caddy.remove_routes(&preview_app_name, 1).await {
            tracing::warn!(
                app = %app_name,
                preview_id = %preview_id,
                error = %e,
                "failed to remove Caddy route for preview (non-fatal)"
            );
        }
    }

    // Remove from in-memory state.
    preview_states.remove(&key);

    // Delete persisted state file.
    let state_dir = storage_path.join("state");
    if let Err(e) = state::delete_preview_state(&state_dir, app_name, preview_id) {
        tracing::warn!(
            app = %app_name,
            preview_id = %preview_id,
            error = %e,
            "failed to delete persisted preview state (non-fatal)"
        );
    }

    tracing::info!(app = %app_name, preview_id = %preview_id, "preview teardown complete");
    Ok(())
}

// ─── Background reaper ────────────────────────────────────────────────────────

/// Scan `preview_states` and return identifiers of all expired previews.
///
/// This is factored out for testability — tests can call this directly without
/// needing a full background task.  The caller is responsible for calling
/// [`teardown_preview`] on the returned pairs.
pub(crate) fn collect_expired_previews(
    preview_states: &DashMap<String, PreviewState>,
) -> Vec<(String, String)> {
    let now = Utc::now();
    preview_states
        .iter()
        .filter(|entry| entry.value().expires_at.is_some_and(|exp| now >= exp))
        .map(|entry| {
            let ps = entry.value();
            (ps.app.clone(), ps.preview_id.clone())
        })
        .collect()
}

/// Reap all expired previews from `state`.
///
/// Errors from individual teardowns are logged but do not abort the iteration.
pub async fn reap_expired_previews(state: &crate::DeploymentEngine) {
    let expired = collect_expired_previews(&state.preview_states);

    for (app, preview_id) in expired {
        tracing::info!(
            app = %app,
            preview_id = %preview_id,
            "reaper: tearing down expired preview"
        );
        if let Err(e) = teardown_preview(
            state.runtime.as_ref(),
            &state.caddy,
            &state.preview_states,
            &state.config.storage.path,
            &app,
            &preview_id,
        )
        .await
        {
            tracing::warn!(
                app = %app,
                preview_id = %preview_id,
                error = %e,
                "reaper: teardown failed (non-fatal)"
            );
        }
    }
}

/// Background task that periodically reaps expired previews.
///
/// Sleeps 60 seconds between scans. Designed to be spawned with
/// `tokio::spawn(preview_reaper(state.clone()))` before the HTTP server starts.
pub async fn preview_reaper(state: Arc<crate::DeploymentEngine>) {
    loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;
        reap_expired_previews(&state).await;
    }
}

#[cfg(test)]
mod tests;
