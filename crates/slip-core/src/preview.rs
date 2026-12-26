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
use serde::{Deserialize, Serialize};

use crate::caddy::{ReverseProxy, Route};
use crate::config::{AppConfig, AppPreviewConfig, ResourceConfig, ServerPreviewConfig, SlipConfig};
use crate::deploy::{AppStatus, DeployStatus};
use crate::docker::parse_memory_limit;
use crate::error::RuntimeError;
use crate::health::HealthCheck;
use crate::runtime::{ContainerStartOptions, RuntimeBackend};
use crate::state;

// ─── Core state types ─────────────────────────────────────────────────────────

/// Full in-memory state for a single preview deployment.
///
/// This is stored in `AppState::preview_states` keyed by `"{app}:{preview_id}"`.
#[derive(Debug, Clone)]
pub struct PreviewState {
    /// Unique preview identifier (e.g. "pr-42", "feature-foo").
    pub preview_id: String,
    /// App name (matches an entry in `AppState::apps`).
    pub app: String,
    /// Git commit SHA associated with this preview.
    pub sha: String,
    /// Current lifecycle status.
    pub status: AppStatus,
    /// Running container ID (for container-mode previews).
    pub container_id: Option<String>,
    /// Pod name (for pod-mode previews).
    pub pod_name: Option<String>,
    /// Host port the container is listening on.
    pub port: Option<u16>,
    /// Image tag deployed.
    pub tag: Option<String>,
    /// When this preview was first deployed.
    pub deployed_at: DateTime<Utc>,
    /// When this preview expires (None = no expiry).
    pub expires_at: Option<DateTime<Utc>>,
    /// Fully-qualified preview domain (e.g. "pr-42.preview.example.com").
    /// `None` for worker previews (no domain).
    pub domain: Option<String>,
    /// Path to the rendered pod manifest (pod-mode only).
    pub manifest_path: Option<PathBuf>,
    /// Current deploy ID (transient — not persisted).
    pub deploy_id: Option<String>,
}

/// Serde-serializable subset of [`PreviewState`] for on-disk persistence.
///
/// Omits transient fields (`deploy_id`) that are not meaningful across restarts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedPreviewState {
    pub preview_id: String,
    pub app: String,
    pub sha: String,
    pub container_id: Option<String>,
    pub pod_name: Option<String>,
    pub port: Option<u16>,
    pub tag: Option<String>,
    pub deployed_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    /// Fully-qualified preview domain (e.g. "pr-42.preview.example.com").
    /// `None` for worker previews (no domain).
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub manifest_path: Option<PathBuf>,
}

// ─── Conversions ──────────────────────────────────────────────────────────────

impl From<&PreviewState> for PersistedPreviewState {
    fn from(s: &PreviewState) -> Self {
        Self {
            preview_id: s.preview_id.clone(),
            app: s.app.clone(),
            sha: s.sha.clone(),
            container_id: s.container_id.clone(),
            pod_name: s.pod_name.clone(),
            port: s.port,
            tag: s.tag.clone(),
            deployed_at: s.deployed_at,
            expires_at: s.expires_at,
            domain: s.domain.clone(),
            manifest_path: s.manifest_path.clone(),
        }
    }
}

impl From<PersistedPreviewState> for PreviewState {
    fn from(p: PersistedPreviewState) -> Self {
        // Infer status from available identifiers.
        let status = if p.container_id.is_some() || p.pod_name.is_some() {
            AppStatus::Running
        } else {
            AppStatus::NotDeployed
        };
        Self {
            preview_id: p.preview_id,
            app: p.app,
            sha: p.sha,
            status,
            container_id: p.container_id,
            pod_name: p.pod_name,
            port: p.port,
            tag: p.tag,
            deployed_at: p.deployed_at,
            expires_at: p.expires_at,
            domain: p.domain,
            manifest_path: p.manifest_path,
            deploy_id: None,
        }
    }
}

// ─── Deploy error ─────────────────────────────────────────────────────────────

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

impl From<crate::error::CaddyError> for DeployError {
    fn from(e: crate::error::CaddyError) -> Self {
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
pub(crate) fn resolve_preview_domain(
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
    volumes: &[crate::merge::MergedVolume],
    preview_id: &str,
) -> Vec<crate::merge::MergedVolume> {
    volumes
        .iter()
        .map(|v| {
            let preview_host_path = format!(
                "{}/previews/{}/",
                v.host_path.trim_end_matches('/'),
                preview_id
            );
            crate::merge::MergedVolume {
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

/// The parts of `AppState` that the preview deploy orchestrator needs.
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
    pub secrets_store: Option<crate::secrets::SecretsStore>,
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
pub async fn execute_preview_deploy(state: Arc<crate::api::AppState>, ctx: PreviewDeployContext) {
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
            fail_preview(&state.preview_states, &state_key);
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
    if shared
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

    let merged = match runtime
        .extract_file(&ctx.image, &ctx.tag, "/slip/slip.toml")
        .await
    {
        Ok(Some(bytes)) => {
            tracing::info!(app = %app_name, preview_id = %preview_id, "preview deploy: found repo config");
            match crate::repo_config::parse_repo_config(&bytes) {
                Ok(repo_config) => {
                    if repo_config.app.name != *app_name {
                        fail_preview(&shared.preview_states, &state_key);
                        return Err(DeployError::Message(format!(
                            "repo config app name '{}' does not match deploy app '{}'",
                            repo_config.app.name, app_name
                        )));
                    }
                    // Validate preview is enabled in repo config.
                    match &repo_config.preview {
                        Some(preview_cfg) if preview_cfg.enabled => {}
                        Some(_) => {
                            fail_preview(&shared.preview_states, &state_key);
                            return Err(DeployError::Message(
                                "preview deployments are disabled in repo config (preview.enabled = false)".to_string()
                            ));
                        }
                        None => {
                            fail_preview(&shared.preview_states, &state_key);
                            return Err(DeployError::Message(
                                "no [preview] section in repo config — preview deployments not configured".to_string()
                            ));
                        }
                    }
                    match crate::merge::merge_config(&shared.app_config, &repo_config) {
                        Ok(merged) => merged,
                        Err(e) => {
                            fail_preview(&shared.preview_states, &state_key);
                            return Err(DeployError::Message(format!("config merge failed: {e}")));
                        }
                    }
                }
                Err(e) => {
                    fail_preview(&shared.preview_states, &state_key);
                    return Err(DeployError::Message(format!(
                        "failed to parse repo config: {e}"
                    )));
                }
            }
        }
        Ok(None) => {
            fail_preview(&shared.preview_states, &state_key);
            return Err(DeployError::Message(
                "no /slip/slip.toml found in image — preview requires repo config".to_string(),
            ));
        }
        Err(RuntimeError::Unsupported(_)) => {
            fail_preview(&shared.preview_states, &state_key);
            return Err(DeployError::Message(
                "extract_file not supported by this runtime — cannot read preview config"
                    .to_string(),
            ));
        }
        Err(e) => {
            fail_preview(&shared.preview_states, &state_key);
            return Err(DeployError::Message(format!(
                "failed to extract config from image: {e}"
            )));
        }
    };

    let mut effective_config = merged.app.clone();
    // Resolve before evicting any preview or tearing down the previous deployment.
    let env_vars = match crate::deploy::resolve_env_vars_for_app(
        &effective_config,
        shared.secrets_store.as_ref(),
        app_name,
    ) {
        Ok(vars) => vars,
        Err(reason) => {
            if let Some(old) = previous {
                shared.preview_states.insert(state_key, old);
            } else {
                fail_preview(&shared.preview_states, &state_key);
            }
            return Err(DeployError::Message(reason.into()));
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

        let render_ctx = crate::manifest::RenderContext {
            app_name: preview_app_name.clone(),
            tag: ctx.tag.clone(),
            primary_image: effective_config.app.image.clone(),
            pod_suffix: pod_suffix.clone(),
            env_vars: env_vars.clone(),
            image_overrides: ctx.images.clone(),
            volumes: preview_volumes.clone(),
            has_workers: false,
        };

        let rendered_yaml = match crate::manifest::render_manifest(&manifest_bytes, &render_ctx) {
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
        if let Some(ref migrate_cmd) = hooks.migrate {
            tracing::info!(
                app = %app_name,
                preview_id = %preview_id,
                cmd = %migrate_cmd,
                "preview deploy: running migrate hook"
            );
            match runtime
                .exec_in_container(cid, &["/bin/sh", "-c", migrate_cmd])
                .await
            {
                Ok(output) => {
                    tracing::info!(
                        app = %app_name,
                        preview_id = %preview_id,
                        output = %output,
                        "migrate hook completed"
                    );
                }
                Err(e) => {
                    tracing::error!(
                        app = %app_name,
                        preview_id = %preview_id,
                        error = %e,
                        "migrate hook failed"
                    );
                    fail_preview(&shared.preview_states, &state_key);
                    let _ = runtime.stop_and_remove(cid).await;
                    return Err(DeployError::HookFailed(format!("migrate: {e}")));
                }
            }
        }

        if let Some(ref seed_cmd) = hooks.seed {
            tracing::info!(
                app = %app_name,
                preview_id = %preview_id,
                cmd = %seed_cmd,
                "preview deploy: running seed hook"
            );
            match runtime
                .exec_in_container(cid, &["/bin/sh", "-c", seed_cmd])
                .await
            {
                Ok(output) => {
                    tracing::info!(
                        app = %app_name,
                        preview_id = %preview_id,
                        output = %output,
                        "seed hook completed"
                    );
                }
                Err(e) => {
                    tracing::error!(
                        app = %app_name,
                        preview_id = %preview_id,
                        error = %e,
                        "seed hook failed"
                    );
                    fail_preview(&shared.preview_states, &state_key);
                    let _ = runtime.stop_and_remove(cid).await;
                    return Err(DeployError::HookFailed(format!("seed: {e}")));
                }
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
pub async fn reap_expired_previews(state: &crate::api::AppState) {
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
pub async fn preview_reaper(state: Arc<crate::api::AppState>) {
    loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;
        reap_expired_previews(&state).await;
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use chrono::{Duration as ChronoDuration, Utc};
    use dashmap::DashMap;
    use tempfile::TempDir;
    use tokio::sync::RwLock;

    use super::*;
    use crate::caddy::{ReverseProxy, Route};
    use crate::config::{
        AppConfig, AppInfo, AppPreviewConfig, AuthConfig, CaddyConfig, DeployConfig, HealthConfig,
        RegistriesConfig, ResourceConfig, RoutingConfig, RuntimeConfig, ServerConfig,
        ServerPreviewConfig, SlipConfig, StorageConfig,
    };
    use crate::error::{CaddyError, HealthError, RuntimeError};
    use crate::health::HealthCheck;
    use crate::runtime::{PodInfo, RegistryCredentials, RuntimeBackend};

    // ── Mock: RuntimeBackend ──────────────────────────────────────────────────

    struct MockDocker {
        pull_ok: bool,
        hung: bool,
        container_id: String,
        container_port: u16,
        stop_count: Arc<AtomicU32>,
        extract_result: Result<Option<Vec<u8>>, RuntimeError>,
        manifest_extract_result: Option<Result<Option<Vec<u8>>, RuntimeError>>,
        pod_port: Option<u16>,
        teardown_count: Arc<AtomicU32>,
        /// Queued results for `exec_in_container` calls (front = next call).
        exec_results: std::sync::Mutex<std::collections::VecDeque<Result<String, RuntimeError>>>,
        /// Count of `exec_in_container` calls made.
        exec_call_count: Arc<AtomicU32>,
        /// Commands received by `exec_in_container` (for ordering tests).
        exec_commands: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
    }

    impl MockDocker {
        fn new() -> Self {
            Self {
                pull_ok: true,
                hung: false,
                container_id: "preview-container-id".to_string(),
                container_port: 54321,
                stop_count: Arc::new(AtomicU32::new(0)),
                extract_result: Err(RuntimeError::Unsupported("mock".to_string())),
                manifest_extract_result: None,
                pod_port: None,
                teardown_count: Arc::new(AtomicU32::new(0)),
                exec_results: std::sync::Mutex::new(std::collections::VecDeque::new()),
                exec_call_count: Arc::new(AtomicU32::new(0)),
                exec_commands: Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }

        fn with_repo_config(bytes: Vec<u8>) -> Self {
            Self {
                extract_result: Ok(Some(bytes)),
                ..Self::new()
            }
        }

        fn failing_pull() -> Self {
            Self {
                pull_ok: false,
                ..Self::new()
            }
        }

        fn hung_pull() -> Self {
            Self {
                hung: true,
                ..Self::new()
            }
        }

        /// Build a mock with queued exec results.
        ///
        /// Results are consumed in order (first result → first call, etc.).
        /// If the queue is exhausted, subsequent calls return `Ok("")`.
        fn with_exec_results(
            repo_config_bytes: Vec<u8>,
            exec_results: Vec<Result<String, RuntimeError>>,
        ) -> Self {
            let mut deque = std::collections::VecDeque::new();
            for r in exec_results {
                deque.push_back(r);
            }
            Self {
                extract_result: Ok(Some(repo_config_bytes)),
                exec_results: std::sync::Mutex::new(deque),
                ..Self::new()
            }
        }

        fn stop_count(&self) -> Arc<AtomicU32> {
            self.stop_count.clone()
        }

        #[allow(dead_code)]
        fn teardown_count(&self) -> Arc<AtomicU32> {
            self.teardown_count.clone()
        }

        fn exec_call_count(&self) -> Arc<AtomicU32> {
            self.exec_call_count.clone()
        }

        fn exec_commands(&self) -> Arc<std::sync::Mutex<Vec<Vec<String>>>> {
            self.exec_commands.clone()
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
            _credentials: Option<RegistryCredentials>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            if self.hung {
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
            _opts: ContainerStartOptions<'a>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(String, u16), RuntimeError>> + Send + 'a>,
        > {
            let result = Ok((self.container_id.clone(), self.container_port));
            Box::pin(async move { result })
        }

        fn stop_and_remove<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            self.stop_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn stop_container<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(()) })
        }

        fn start_container<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(()) })
        }

        fn inspect_container_port<'a>(
            &'a self,
            _container_id: &'a str,
            _container_port: u16,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(self.container_port) })
        }

        fn container_is_running<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>,
        > {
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
            _tag: &'a str,
            path: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Option<Vec<u8>>, RuntimeError>> + Send + 'a,
            >,
        > {
            let result = if let Some(ref manifest_result) = self.manifest_extract_result
                && path != "/slip/slip.toml"
            {
                match manifest_result {
                    Ok(opt) => Ok(opt.clone()),
                    Err(e) => Err(clone_runtime_error(e)),
                }
            } else {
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
            Box<dyn std::future::Future<Output = Result<PodInfo, RuntimeError>> + Send + 'a>,
        > {
            if self.pod_port.is_some() {
                let info = PodInfo {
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
            _manifest: &'a std::path::Path,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>,
        > {
            if self.pod_port.is_some() {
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

        fn exec_in_container<'a>(
            &'a self,
            _container_id: &'a str,
            command: &'a [&'a str],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<String, RuntimeError>> + Send + 'a>,
        > {
            self.exec_call_count.fetch_add(1, Ordering::SeqCst);
            // Record the command for ordering verification.
            {
                let mut cmds = self.exec_commands.lock().unwrap();
                cmds.push(command.iter().map(|s| s.to_string()).collect());
            }
            // Pop the next queued result, defaulting to Ok("") if exhausted.
            let result = {
                let mut queue = self.exec_results.lock().unwrap();
                queue.pop_front().unwrap_or(Ok(String::new()))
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
            // Preview tests don't exercise log streaming; return an empty stream.
            Box::pin(futures_util::stream::empty())
        }
    }

    struct MockCaddy {
        ok: bool,
        set_route_count: Arc<AtomicU32>,
        remove_route_count: Arc<AtomicU32>,
    }

    impl MockCaddy {
        fn success() -> Self {
            Self {
                ok: true,
                set_route_count: Arc::new(AtomicU32::new(0)),
                remove_route_count: Arc::new(AtomicU32::new(0)),
            }
        }

        #[allow(dead_code)]
        fn failing() -> Self {
            Self {
                ok: false,
                set_route_count: Arc::new(AtomicU32::new(0)),
                remove_route_count: Arc::new(AtomicU32::new(0)),
            }
        }

        fn remove_count(&self) -> Arc<AtomicU32> {
            self.remove_route_count.clone()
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
            self.set_route_count.fetch_add(1, Ordering::SeqCst);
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
            self.remove_route_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn set_routes<'a>(
            &'a self,
            _app_name: &'a str,
            _routes: &'a [Route],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            self.set_route_count.fetch_add(1, Ordering::SeqCst);
            let result = if self.ok {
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
            _app_name: &'a str,
            _route_count: usize,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            self.remove_route_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }

        fn remove_route_range<'a>(
            &'a self,
            _app_name: &'a str,
            _start: usize,
            _end: usize,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
        {
            self.remove_route_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        }
    }

    // ── Mock: HealthCheck ─────────────────────────────────────────────────────

    struct MockHealth {
        ok: bool,
        /// When `ok == false`, return `UnexpectedStatus` instead of `Unhealthy`.
        unexpected_status: bool,
    }

    impl MockHealth {
        fn passing() -> Self {
            Self {
                ok: true,
                unexpected_status: false,
            }
        }

        fn failing() -> Self {
            Self {
                ok: false,
                unexpected_status: false,
            }
        }

        /// Return `HealthError::UnexpectedStatus` from `check`.
        fn unexpected_status() -> Self {
            Self {
                ok: false,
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
            runtime: RuntimeConfig::default(),
            // Include a default server preview config so existing tests work.
            // Tests that need to verify "no domain configured" create their own config.
            preview: Some(ServerPreviewConfig {
                domain: "preview.example.com".to_string(),
                max_per_app: None,
                default_ttl: None,
                max_memory: None,
                max_cpus: None,
            }),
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
                path: None,
                interval: Duration::from_millis(1),
                timeout: Duration::from_millis(10),
                retries: 1,
                start_period: Duration::ZERO,
                expect_status: None,
            },
            deploy: DeployConfig {
                strategy: "blue-green".to_string(),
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

    fn make_preview_repo_config_toml(enabled: bool) -> Vec<u8> {
        format!(
            r#"
[app]
name = "testapp"

[preview]
enabled = {enabled}
"#
        )
        .into_bytes()
    }

    fn make_shared(
        tmp: &TempDir,
        app_config: AppConfig,
        preview_states: Arc<DashMap<String, PreviewState>>,
    ) -> PreviewSharedState {
        let config = test_slip_config(tmp.path().to_path_buf());
        PreviewSharedState {
            config: config.clone(),
            app_config,
            preview_states,
            storage_path: tmp.path().to_path_buf(),
            registries: Vec::new(),
            secrets_store: None,
        }
    }

    fn test_preview_ctx() -> PreviewDeployContext {
        PreviewDeployContext {
            deploy_id: "dep_preview001".to_string(),
            app_name: "testapp".to_string(),
            image: "ghcr.io/org/testapp".to_string(),
            tag: "sha-abc123".to_string(),
            preview_id: "pr-42".to_string(),
            sha: "abc123def456".to_string(),
            images: HashMap::new(),
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    /// Happy path: pull → config (preview enabled) → start container → health → caddy route → complete.
    #[tokio::test]
    async fn test_preview_deploy_happy_path() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_ok(), "preview deploy should succeed: {result:?}");

        // Preview state should be Running.
        let state = preview_states
            .get("testapp:pr-42")
            .expect("state should exist");
        assert_eq!(state.status, AppStatus::Running);
        assert_eq!(state.container_id.as_deref(), Some("preview-container-id"));
        assert_eq!(state.port, Some(54321));
        assert_eq!(state.tag.as_deref(), Some("sha-abc123"));
        assert_eq!(state.preview_id, "pr-42");
        assert_eq!(state.app, "testapp");

        // Caddy route should have been set.
        assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 1);

        // State file should have been persisted.
        let state_file = tmp
            .path()
            .join("state")
            .join("previews")
            .join("testapp")
            .join("pr-42.json");
        assert!(
            state_file.exists(),
            "preview state should be persisted to disk"
        );
    }

    /// Preview deploy with preview.enabled = false → abort with error.
    #[tokio::test]
    async fn test_preview_deploy_disabled_in_repo_config() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(false);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err(), "should fail when preview is disabled");
        let err_msg = result.unwrap_err().message().to_string();
        assert!(
            err_msg.contains("disabled"),
            "error should mention 'disabled': {err_msg}"
        );

        // State should be Failed.
        let state = preview_states
            .get("testapp:pr-42")
            .expect("state should be inserted");
        assert_eq!(state.status, AppStatus::Failed);

        // No container should have been started → no caddy route.
        assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
    }

    /// Preview deploy when no repo config exists → abort.
    #[tokio::test]
    async fn test_preview_deploy_no_repo_config() {
        let tmp = tempfile::tempdir().unwrap();
        // Docker returns Unsupported for extract_file (default MockDocker).
        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err(), "should fail without repo config");

        let state = preview_states.get("testapp:pr-42").expect("state inserted");
        assert_eq!(state.status, AppStatus::Failed);
    }

    /// Preview redeploy: same preview_id already has a container → old container stopped first.
    #[tokio::test]
    async fn test_preview_redeploy_stops_old_container() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::<String, PreviewState>::new());

        // Pre-populate state with an existing container for this preview.
        preview_states.insert(
            "testapp:pr-42".to_string(),
            PreviewState {
                preview_id: "pr-42".to_string(),
                app: "testapp".to_string(),
                sha: "old-sha".to_string(),
                status: AppStatus::Running,
                container_id: Some("old-container-id".to_string()),
                pod_name: None,
                port: Some(11111),
                tag: Some("sha-old".to_string()),
                deployed_at: Utc::now(),
                expires_at: None,
                domain: Some("pr-42.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: Some("dep_old".to_string()),
            },
        );

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_ok(), "redeploy should succeed: {result:?}");

        // Old container should have been stopped.
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "old container should be stopped exactly once"
        );

        // New container should be current.
        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(state.status, AppStatus::Running);
        assert_eq!(state.container_id.as_deref(), Some("preview-container-id"));
    }

    /// Image pull failure → preview marked Failed, no container started.
    #[tokio::test]
    async fn test_preview_deploy_pull_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let docker = MockDocker::failing_pull();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err());
        let err = result.unwrap_err().message().to_string();
        assert!(err.contains("image pull failed"), "error: {err}");

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(state.status, AppStatus::Failed);
    }

    /// Health check failure → container stopped, preview marked Failed.
    #[tokio::test]
    async fn test_preview_deploy_health_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::failing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err());
        let err = result.unwrap_err().message().to_string();
        assert!(err.contains("health check failed"), "error: {err}");

        // Container should have been stopped on health failure.
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "container should be stopped after health failure"
        );

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(state.status, AppStatus::Failed);
    }

    /// `HealthError::UnexpectedStatus` propagates as the
    /// `[health_unexpected_status]` SLIP-91 terminal tag for preview deploys.
    #[tokio::test]
    async fn test_preview_deploy_unexpected_status_propagates_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::unexpected_status();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err());
        let err = result.unwrap_err().message().to_string();
        assert!(
            err.contains("[health_unexpected_status]"),
            "must carry the unexpected_status tag, got: {err}"
        );
        assert!(err.contains("got 307"), "must carry actual: {err}");

        // Container should have been stopped on health failure.
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            1,
            "container should be stopped after health failure"
        );

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(state.status, AppStatus::Failed);
    }

    /// Happy path teardown: container stopped, route removed, state cleared.
    #[tokio::test]
    async fn test_teardown_preview_happy_path() {
        let tmp = tempfile::tempdir().unwrap();
        let docker = MockDocker::new();
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let remove_count = caddy.remove_count();
        let preview_states: DashMap<String, PreviewState> = DashMap::new();

        // Insert a running preview.
        preview_states.insert(
            "testapp:pr-1".to_string(),
            PreviewState {
                preview_id: "pr-1".to_string(),
                app: "testapp".to_string(),
                sha: "abc".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-preview-001".to_string()),
                pod_name: None,
                port: Some(54000),
                tag: Some("v1".to_string()),
                deployed_at: Utc::now(),
                expires_at: None,
                domain: Some("pr-1.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        // Persist a state file so we can verify deletion.
        let state_dir = tmp.path().join("state");
        let state_ref = preview_states.get("testapp:pr-1").unwrap();
        state::save_preview_state(&state_dir, "testapp", "pr-1", &state_ref).unwrap();
        drop(state_ref);

        let result = teardown_preview(
            &docker,
            &caddy,
            &preview_states,
            tmp.path(),
            "testapp",
            "pr-1",
        )
        .await;

        assert!(result.is_ok(), "teardown should succeed: {result:?}");

        // Container should have been stopped.
        assert_eq!(stop_count.load(Ordering::SeqCst), 1);

        // Caddy route should have been removed.
        assert_eq!(remove_count.load(Ordering::SeqCst), 1);

        // In-memory state should be gone.
        assert!(
            preview_states.get("testapp:pr-1").is_none(),
            "preview state should be removed from DashMap"
        );

        // Persisted file should be deleted.
        let state_file = state_dir.join("previews").join("testapp").join("pr-1.json");
        assert!(
            !state_file.exists(),
            "persisted state file should be deleted"
        );
    }

    /// Teardown on non-existent preview → Ok (idempotent).
    #[tokio::test]
    async fn test_teardown_preview_nonexistent_is_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let preview_states: DashMap<String, PreviewState> = DashMap::new();

        let result = teardown_preview(
            &docker,
            &caddy,
            &preview_states,
            tmp.path(),
            "testapp",
            "nonexistent",
        )
        .await;

        assert!(
            result.is_ok(),
            "teardown of nonexistent preview should succeed"
        );
    }

    // ── State type tests (from Phase 1) ───────────────────────────────────────

    fn sample_preview_state() -> PreviewState {
        PreviewState {
            preview_id: "pr-42".to_string(),
            app: "myapp".to_string(),
            sha: "abc123def456".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-abc123".to_string()),
            pod_name: None,
            port: Some(54321),
            tag: Some("sha-abc123".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-42.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: Some("dep_transient".to_string()),
        }
    }

    #[test]
    fn test_preview_state_to_persisted_omits_deploy_id() {
        let state = sample_preview_state();
        let persisted = PersistedPreviewState::from(&state);

        assert_eq!(persisted.preview_id, "pr-42");
        assert_eq!(persisted.app, "myapp");
        assert_eq!(persisted.sha, "abc123def456");
        assert_eq!(persisted.container_id.as_deref(), Some("ctr-abc123"));
        assert_eq!(persisted.port, Some(54321));
        assert_eq!(
            persisted.domain.as_deref(),
            Some("pr-42.preview.example.com")
        );

        // deploy_id is NOT in PersistedPreviewState — compile-time guarantee.
    }

    #[test]
    fn test_persisted_to_preview_state_infers_status_running() {
        let persisted = PersistedPreviewState {
            preview_id: "pr-1".to_string(),
            app: "app".to_string(),
            sha: "sha1".to_string(),
            container_id: Some("ctr-xyz".to_string()),
            pod_name: None,
            port: Some(9000),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-1.preview.example.com".to_string()),
            manifest_path: None,
        };

        let state = PreviewState::from(persisted);
        assert_eq!(state.status, AppStatus::Running);
        assert!(
            state.deploy_id.is_none(),
            "deploy_id must be None after load"
        );
    }

    #[test]
    fn test_persisted_to_preview_state_infers_status_not_deployed() {
        let persisted = PersistedPreviewState {
            preview_id: "pr-2".to_string(),
            app: "app".to_string(),
            sha: "sha2".to_string(),
            container_id: None,
            pod_name: None,
            port: None,
            tag: None,
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-2.preview.example.com".to_string()),
            manifest_path: None,
        };

        let state = PreviewState::from(persisted);
        assert_eq!(state.status, AppStatus::NotDeployed);
    }

    #[test]
    fn test_round_trip_preserves_key_fields() {
        let original = sample_preview_state();
        let persisted = PersistedPreviewState::from(&original);
        let restored = PreviewState::from(persisted);

        assert_eq!(restored.preview_id, original.preview_id);
        assert_eq!(restored.app, original.app);
        assert_eq!(restored.sha, original.sha);
        assert_eq!(restored.container_id, original.container_id);
        assert_eq!(restored.port, original.port);
        assert_eq!(restored.tag, original.tag);
        assert_eq!(restored.domain, original.domain);
        // deploy_id is transient and not persisted
        assert!(restored.deploy_id.is_none());
    }

    #[test]
    fn test_persisted_preview_state_serializes_to_json() {
        let state = sample_preview_state();
        let persisted = PersistedPreviewState::from(&state);

        let json = serde_json::to_string(&persisted).expect("should serialize");
        let deserialized: PersistedPreviewState =
            serde_json::from_str(&json).expect("should deserialize");

        assert_eq!(deserialized.preview_id, "pr-42");
        assert_eq!(deserialized.container_id.as_deref(), Some("ctr-abc123"));
    }

    // ── Phase 3: resolve_preview_domain tests ─────────────────────────────────

    fn server_preview_config(domain: &str) -> Option<ServerPreviewConfig> {
        Some(ServerPreviewConfig {
            domain: domain.to_string(),
            max_per_app: None,
            default_ttl: None,
            max_memory: None,
            max_cpus: None,
        })
    }

    fn app_preview_config(domain: Option<&str>) -> Option<AppPreviewConfig> {
        Some(AppPreviewConfig {
            domain: domain.map(|d| d.to_string()),
            max: None,
        })
    }

    /// App-level domain override takes precedence over server-level.
    #[test]
    fn test_resolve_domain_app_override_wins() {
        let result = resolve_preview_domain(
            "pr-42",
            "testapp",
            &server_preview_config("preview.server.com"),
            &app_preview_config(Some("preview.app.com")),
        );
        assert_eq!(result.unwrap(), "pr-42.preview.app.com");
    }

    /// Server-level domain is used when app has no domain override.
    #[test]
    fn test_resolve_domain_server_fallback() {
        let result = resolve_preview_domain(
            "pr-42",
            "testapp",
            &server_preview_config("preview.server.com"),
            &None, // no app preview config
        );
        assert_eq!(result.unwrap(), "pr-42.preview.server.com");
    }

    /// App-level config exists but without domain → falls back to server.
    #[test]
    fn test_resolve_domain_app_config_no_domain_falls_back_to_server() {
        let result = resolve_preview_domain(
            "pr-7",
            "testapp",
            &server_preview_config("preview.server.com"),
            &app_preview_config(None), // app config exists but domain is None
        );
        assert_eq!(result.unwrap(), "pr-7.preview.server.com");
    }

    /// Neither app nor server has preview domain → error.
    #[test]
    fn test_resolve_domain_neither_configured_returns_error() {
        let result = resolve_preview_domain(
            "pr-42", "testapp", &None, // no server preview config
            &None, // no app preview config
        );
        assert!(
            result.is_err(),
            "should return error when no domain configured"
        );
        let err = result.unwrap_err().message().to_string();
        assert!(
            err.contains("not configured") || err.contains("domain"),
            "error should mention domain config: {err}"
        );
    }

    /// Preview ID is correctly included as subdomain prefix.
    #[test]
    fn test_resolve_domain_uses_preview_id_as_subdomain() {
        let result = resolve_preview_domain(
            "feature-foo-bar",
            "testapp",
            &server_preview_config("preview.example.com"),
            &None,
        );
        assert_eq!(result.unwrap(), "feature-foo-bar.preview.example.com");
    }

    // ── Phase 3: deploy uses correct domain ──────────────────────────────────

    /// execute_preview_deploy_inner sets the correct domain when server preview config
    /// has a domain set.
    #[tokio::test]
    async fn test_deploy_sets_correct_domain_from_server_config() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let mut config = test_slip_config(tmp.path().to_path_buf());
        config.preview = Some(ServerPreviewConfig {
            domain: "preview.example.com".to_string(),
            max_per_app: None,
            default_ttl: None,
            max_memory: None,
            max_cpus: None,
        });

        let shared = PreviewSharedState {
            config,
            app_config: test_app_config(),
            preview_states: preview_states.clone(),
            storage_path: tmp.path().to_path_buf(),
            registries: Vec::new(),
            secrets_store: None,
        };
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_ok(), "deploy should succeed: {result:?}");

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(
            state.domain.as_deref(),
            Some("pr-42.preview.example.com"),
            "domain should be pr-42.preview.example.com"
        );

        assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_deploy_uses_app_level_domain_override() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let mut config = test_slip_config(tmp.path().to_path_buf());
        config.preview = Some(ServerPreviewConfig {
            domain: "preview.server.com".to_string(),
            max_per_app: None,
            default_ttl: None,
            max_memory: None,
            max_cpus: None,
        });

        let mut app_config = test_app_config();
        app_config.preview = Some(AppPreviewConfig {
            domain: Some("preview.app.com".to_string()),
            max: None,
        });

        let shared = PreviewSharedState {
            config,
            app_config,
            preview_states: preview_states.clone(),
            storage_path: tmp.path().to_path_buf(),
            registries: Vec::new(),
            secrets_store: None,
        };
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_ok(), "deploy should succeed: {result:?}");

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(
            state.domain.as_deref(),
            Some("pr-42.preview.app.com"),
            "app-level domain should override server domain"
        );
    }

    #[tokio::test]
    async fn test_deploy_fails_when_no_preview_domain_configured() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let mut config = test_slip_config(tmp.path().to_path_buf());
        config.preview = None;
        let shared = PreviewSharedState {
            config,
            app_config: test_app_config(),
            preview_states: preview_states.clone(),
            storage_path: tmp.path().to_path_buf(),
            registries: Vec::new(),
            secrets_store: None,
        };
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err(), "should fail when no domain configured");
        let err = result.unwrap_err().message().to_string();
        assert!(
            err.contains("domain") || err.contains("not configured"),
            "error should mention domain configuration: {err}"
        );
        assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
    }

    // ── Phase 3: teardown uses correct route name ─────────────────────────────

    /// teardown_preview calls remove_route with "{app}-preview-{preview_id}" as the route name.
    #[tokio::test]
    async fn test_teardown_calls_remove_route_with_correct_name() {
        let tmp = tempfile::tempdir().unwrap();
        let docker = MockDocker::new();
        let caddy = MockCaddy::success();
        let remove_count = caddy.remove_count();
        let preview_states: DashMap<String, PreviewState> = DashMap::new();

        preview_states.insert(
            "testapp:pr-42".to_string(),
            PreviewState {
                preview_id: "pr-42".to_string(),
                app: "testapp".to_string(),
                sha: "abc".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-001".to_string()),
                pod_name: None,
                port: Some(54000),
                tag: Some("v1".to_string()),
                deployed_at: Utc::now(),
                expires_at: None,
                domain: Some("pr-42.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        let result = teardown_preview(
            &docker,
            &caddy,
            &preview_states,
            tmp.path(),
            "testapp",
            "pr-42",
        )
        .await;

        assert!(result.is_ok(), "teardown should succeed: {result:?}");

        assert_eq!(
            remove_count.load(Ordering::SeqCst),
            1,
            "remove_route should be called once"
        );

        assert!(preview_states.get("testapp:pr-42").is_none());
    }

    // ── Phase 4: parse_ttl tests ──────────────────────────────────────────────

    #[test]
    fn test_parse_ttl_hours() {
        let dur = parse_ttl("72h").unwrap();
        assert_eq!(dur, ChronoDuration::hours(72));
    }

    #[test]
    fn test_parse_ttl_days() {
        let dur = parse_ttl("3d").unwrap();
        assert_eq!(dur, ChronoDuration::days(3));
    }

    #[test]
    fn test_parse_ttl_minutes() {
        let dur = parse_ttl("30m").unwrap();
        assert_eq!(dur, ChronoDuration::minutes(30));
    }

    #[test]
    fn test_parse_ttl_seconds() {
        let dur = parse_ttl("3600s").unwrap();
        assert_eq!(dur, ChronoDuration::seconds(3600));
    }

    #[test]
    fn test_parse_ttl_invalid() {
        let err = parse_ttl("invalid").unwrap_err();
        assert!(
            err.message().contains("invalid TTL"),
            "error should mention TTL: {}",
            err.message()
        );
    }

    #[test]
    fn test_parse_ttl_no_suffix() {
        assert!(parse_ttl("42").is_err());
    }

    // ── Phase 4: compute_expires_at tests ────────────────────────────────────

    #[test]
    fn test_compute_expires_at_repo_ttl_takes_priority() {
        let now = Utc::now();
        let repo_ttl = Some(StdDuration::from_secs(3600)); // 1 hour
        let server_ttl = Some("24h");

        let expires = compute_expires_at(now, repo_ttl, server_ttl).unwrap();

        // Should use repo TTL (1h), not server TTL (24h).
        let expected = now + ChronoDuration::hours(1);
        let expires = expires.expect("should have expires_at");
        // Allow ±1 second for test timing.
        let diff = (expires - expected).num_seconds().abs();
        assert!(
            diff <= 1,
            "expires_at should be ~1h from now, diff: {diff}s"
        );
    }

    #[test]
    fn test_compute_expires_at_falls_back_to_server_default() {
        let now = Utc::now();
        let repo_ttl: Option<StdDuration> = None; // no repo TTL
        let server_ttl = Some("24h");

        let expires = compute_expires_at(now, repo_ttl, server_ttl)
            .unwrap()
            .expect("should have expires_at from server default");

        let expected = now + ChronoDuration::hours(24);
        let diff = (expires - expected).num_seconds().abs();
        assert!(
            diff <= 1,
            "expires_at should be ~24h from now, diff: {diff}s"
        );
    }

    #[test]
    fn test_compute_expires_at_none_when_no_ttl_configured() {
        let now = Utc::now();
        let result = compute_expires_at(now, None, None).unwrap();
        assert!(result.is_none(), "expires_at should be None when no TTL");
    }

    // ── Phase 4: collect_expired_previews tests ───────────────────────────────

    /// Expired preview (expires_at in the past) is returned by collect_expired_previews.
    #[test]
    fn test_collect_expired_previews_returns_expired() {
        let preview_states: DashMap<String, PreviewState> = DashMap::new();
        let past = Utc::now() - ChronoDuration::hours(1);

        preview_states.insert(
            "app1:pr-expired".to_string(),
            PreviewState {
                preview_id: "pr-expired".to_string(),
                app: "app1".to_string(),
                sha: "sha1".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-expired".to_string()),
                pod_name: None,
                port: Some(9001),
                tag: Some("v1".to_string()),
                deployed_at: past - ChronoDuration::hours(1),
                expires_at: Some(past), // already expired
                domain: Some("pr-expired.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        let expired = collect_expired_previews(&preview_states);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, "app1");
        assert_eq!(expired[0].1, "pr-expired");
    }

    /// Non-expired preview (expires_at in the future) is NOT returned.
    #[test]
    fn test_collect_expired_previews_keeps_non_expired() {
        let preview_states: DashMap<String, PreviewState> = DashMap::new();
        let future = Utc::now() + ChronoDuration::hours(24);

        preview_states.insert(
            "app1:pr-fresh".to_string(),
            PreviewState {
                preview_id: "pr-fresh".to_string(),
                app: "app1".to_string(),
                sha: "sha2".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-fresh".to_string()),
                pod_name: None,
                port: Some(9002),
                tag: Some("v2".to_string()),
                deployed_at: Utc::now(),
                expires_at: Some(future), // not yet expired
                domain: Some("pr-fresh.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        let expired = collect_expired_previews(&preview_states);
        assert!(
            expired.is_empty(),
            "fresh preview should not be collected for reaping"
        );
    }

    /// Preview with no expires_at (no TTL) is never expired.
    #[test]
    fn test_collect_expired_previews_ignores_no_expiry() {
        let preview_states: DashMap<String, PreviewState> = DashMap::new();

        preview_states.insert(
            "app1:pr-no-ttl".to_string(),
            PreviewState {
                preview_id: "pr-no-ttl".to_string(),
                app: "app1".to_string(),
                sha: "sha3".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-no-ttl".to_string()),
                pod_name: None,
                port: Some(9003),
                tag: Some("v3".to_string()),
                deployed_at: Utc::now() - ChronoDuration::days(100),
                expires_at: None, // no TTL configured
                domain: Some("pr-no-ttl.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        let expired = collect_expired_previews(&preview_states);
        assert!(
            expired.is_empty(),
            "preview with no TTL should never be reaped"
        );
    }

    // ── Phase 4: max-limit eviction in execute_preview_deploy_inner ───────────

    fn make_preview_repo_config_with_max_toml(max: u32) -> Vec<u8> {
        format!(
            r#"
[app]
name = "testapp"

[preview]
enabled = true
max = {max}
"#
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn preview_never_receives_a_production_provider_binding() {
        let tmp = tempfile::tempdir().unwrap();
        let states = Arc::new(DashMap::new());
        let mut shared = make_shared(&tmp, test_app_config(), states.clone());
        shared.config.providers.onepassword.apps.insert(
            "testapp".into(),
            crate::config::EnvironmentBinding {
                environment: "abcdefghijklmnopqrstuvwxyz".into(),
                keys: vec![],
            },
        );
        let err = execute_preview_deploy_inner(
            shared,
            &MockDocker::with_repo_config(make_preview_repo_config_with_max_toml(1)),
            &MockCaddy::success(),
            &MockHealth::passing(),
            test_preview_ctx(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("[preview_provider_disabled]"));
        assert!(states.is_empty());
    }

    #[tokio::test]
    async fn secret_failure_precedes_eviction_and_preserves_running_preview() {
        let tmp = tempfile::tempdir().unwrap();
        let docker = MockDocker::with_repo_config(make_preview_repo_config_with_max_toml(1));
        let states = Arc::new(DashMap::new());
        for id in ["pr-42", "pr-43"] {
            states.insert(
                format!("testapp:{id}"),
                PreviewState {
                    app: "testapp".into(),
                    preview_id: id.into(),
                    ..sample_preview_state()
                },
            );
        }
        let mut shared = make_shared(&tmp, test_app_config(), states.clone());
        let root = tmp.path().join("secrets");
        shared.secrets_store = Some(crate::secrets::SecretsStore::new(root.clone()).unwrap());
        std::fs::write(root.join("testapp"), "wrong type").unwrap();
        let err = execute_preview_deploy_inner(
            shared,
            &docker,
            &MockCaddy::success(),
            &MockHealth::passing(),
            test_preview_ctx(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("[secrets_read_failed]"));
        assert_eq!(docker.stop_count().load(Ordering::SeqCst), 0);
        assert_eq!(states.len(), 2);
        let current = states.get("testapp:pr-42").unwrap();
        assert_eq!(current.status, AppStatus::Running);
        assert_eq!(current.container_id.as_deref(), Some("ctr-abc123"));
    }

    /// Deploying when max=2 and 2 existing previews → oldest is evicted.
    #[tokio::test]
    async fn test_max_limit_eviction_evicts_oldest_when_at_max() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_with_max_toml(2);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::<String, PreviewState>::new());

        let old_time = Utc::now() - ChronoDuration::hours(2);
        let newer_time = Utc::now() - ChronoDuration::hours(1);

        // Insert 2 existing previews: one older, one newer.
        preview_states.insert(
            "testapp:pr-old".to_string(),
            PreviewState {
                preview_id: "pr-old".to_string(),
                app: "testapp".to_string(),
                sha: "sha-old".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-old".to_string()),
                pod_name: None,
                port: Some(51001),
                tag: Some("old-tag".to_string()),
                deployed_at: old_time, // oldest
                expires_at: None,
                domain: Some("pr-old.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );
        preview_states.insert(
            "testapp:pr-newer".to_string(),
            PreviewState {
                preview_id: "pr-newer".to_string(),
                app: "testapp".to_string(),
                sha: "sha-newer".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-newer".to_string()),
                pod_name: None,
                port: Some(51002),
                tag: Some("newer-tag".to_string()),
                deployed_at: newer_time, // not oldest
                expires_at: None,
                domain: Some("pr-newer.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        // Deploy a new preview (pr-42) — this is the 3rd, but max=2.
        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx(); // preview_id = "pr-42"

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(
            result.is_ok(),
            "deploy should succeed despite eviction: {result:?}"
        );

        // The oldest preview (pr-old) should have been evicted.
        assert!(
            preview_states.get("testapp:pr-old").is_none(),
            "oldest preview should be evicted"
        );

        // The newer preview should survive.
        assert!(
            preview_states.get("testapp:pr-newer").is_some(),
            "newer preview should survive"
        );

        // The new preview should be running.
        let new_state = preview_states
            .get("testapp:pr-42")
            .expect("new preview should be in state");
        assert_eq!(new_state.status, AppStatus::Running);

        // stop_and_remove should have been called at least once (for the evicted preview).
        assert!(
            stop_count.load(Ordering::SeqCst) >= 1,
            "at least one container should be stopped for eviction"
        );
    }

    /// Deploying when max=3 and only 1 existing preview → no eviction needed.
    #[tokio::test]
    async fn test_max_limit_no_eviction_when_under_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_with_max_toml(3);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let stop_count = docker.stop_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::<String, PreviewState>::new());

        // Insert 1 existing preview — well under max=3.
        preview_states.insert(
            "testapp:pr-existing".to_string(),
            PreviewState {
                preview_id: "pr-existing".to_string(),
                app: "testapp".to_string(),
                sha: "sha-existing".to_string(),
                status: AppStatus::Running,
                container_id: Some("ctr-existing".to_string()),
                pod_name: None,
                port: Some(51003),
                tag: Some("existing-tag".to_string()),
                deployed_at: Utc::now() - ChronoDuration::hours(1),
                expires_at: None,
                domain: Some("pr-existing.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx(); // preview_id = "pr-42"

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_ok(), "deploy should succeed: {result:?}");

        // Existing preview should still be there (no eviction).
        assert!(
            preview_states.get("testapp:pr-existing").is_some(),
            "existing preview should survive when under limit"
        );

        // New preview should be deployed.
        let new_state = preview_states
            .get("testapp:pr-42")
            .expect("new preview in state");
        assert_eq!(new_state.status, AppStatus::Running);

        // No container should be stopped for eviction (only the new one's health check would stop it on failure).
        // stop_and_remove should be 0 since health passes.
        assert_eq!(
            stop_count.load(Ordering::SeqCst),
            0,
            "no eviction should occur when under limit"
        );
    }

    // ── Phase 4: TTL set on deployed preview ──────────────────────────────────

    /// When server default_ttl is configured, preview gets expires_at set.
    #[tokio::test]
    async fn test_deploy_sets_expires_at_from_server_default_ttl() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true); // no repo TTL
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let mut config = test_slip_config(tmp.path().to_path_buf());
        config.preview = Some(ServerPreviewConfig {
            domain: "preview.example.com".to_string(),
            max_per_app: None,
            default_ttl: Some("24h".to_string()),
            max_memory: None,
            max_cpus: None,
        });

        let shared = PreviewSharedState {
            config,
            app_config: test_app_config(),
            preview_states: preview_states.clone(),
            storage_path: tmp.path().to_path_buf(),
            registries: Vec::new(),
            secrets_store: None,
        };
        let ctx = test_preview_ctx();

        let before = Utc::now();
        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;
        assert!(result.is_ok(), "deploy should succeed: {result:?}");

        let state = preview_states.get("testapp:pr-42").unwrap();
        let expires_at = state.expires_at.expect("expires_at should be set");
        let expected = before + ChronoDuration::hours(24);

        // expires_at should be roughly 24h from now (allow 5s tolerance).
        let diff = (expires_at - expected).num_seconds().abs();
        assert!(
            diff <= 5,
            "expires_at should be ~24h from deploy, diff: {diff}s"
        );
    }

    /// When no TTL is configured (repo or server), preview gets no expires_at.
    #[tokio::test]
    async fn test_deploy_no_expires_at_when_no_ttl_configured() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes = make_preview_repo_config_toml(true); // no repo TTL
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        // Server config has no default_ttl.
        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;
        assert!(result.is_ok(), "deploy should succeed: {result:?}");

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert!(
            state.expires_at.is_none(),
            "no expires_at when no TTL configured"
        );
    }

    // ── Phase 5: effective_preview_resources tests ────────────────────────────

    fn make_resource_config(memory: Option<&str>, cpus: Option<&str>) -> ResourceConfig {
        ResourceConfig {
            memory: memory.map(|s| s.to_string()),
            cpus: cpus.map(|s| s.to_string()),
            pids_limit: None,
        }
    }

    fn make_repo_resource(memory: Option<&str>, cpus: Option<&str>) -> Option<ResourceConfig> {
        Some(make_resource_config(memory, cpus))
    }

    #[test]
    fn effective_preview_resources_caps_pids_limit_at_app_default() {
        let app_defaults = ResourceConfig {
            memory: Some("512m".into()),
            cpus: Some("1.0".into()),
            pids_limit: Some(64),
        };
        let raise = Some(ResourceConfig {
            pids_limit: Some(256),
            ..Default::default()
        });
        assert_eq!(
            effective_preview_resources(&raise, &None, &app_defaults).pids_limit,
            Some(64),
            "preview must not raise app-level pids_limit"
        );

        let tighten = Some(ResourceConfig {
            pids_limit: Some(32),
            ..Default::default()
        });
        assert_eq!(
            effective_preview_resources(&tighten, &None, &app_defaults).pids_limit,
            Some(32),
            "preview may tighten app-level pids_limit"
        );

        let uncapped = ResourceConfig::default();
        assert_eq!(
            effective_preview_resources(&raise, &None, &uncapped).pids_limit,
            Some(256)
        );
    }

    fn make_server_preview_config_with_limits(
        max_memory: Option<&str>,
        max_cpus: Option<&str>,
    ) -> Option<ServerPreviewConfig> {
        Some(ServerPreviewConfig {
            domain: "preview.example.com".to_string(),
            max_per_app: None,
            default_ttl: None,
            max_memory: max_memory.map(|s| s.to_string()),
            max_cpus: max_cpus.map(|s| s.to_string()),
        })
    }

    /// Only repo resources set — no server caps — should use repo values.
    #[test]
    fn test_effective_preview_resources_repo_only() {
        let result = effective_preview_resources(
            &make_repo_resource(Some("256m"), Some("0.5")),
            &None, // no server caps
            &make_resource_config(Some("512m"), Some("1.0")),
        );
        assert_eq!(result.memory.as_deref(), Some("256m"));
        assert_eq!(result.cpus.as_deref(), Some("0.5"));
    }

    /// Repo requests more than server allows → capped at server maximum.
    #[test]
    fn test_effective_preview_resources_server_caps_memory() {
        let result = effective_preview_resources(
            &make_repo_resource(Some("1g"), Some("2.0")),
            &make_server_preview_config_with_limits(Some("512m"), Some("1.0")),
            &make_resource_config(None, None),
        );
        // 1g > 512m → capped to 512m
        assert_eq!(result.memory.as_deref(), Some("512m"));
        // 2.0 > 1.0 → capped to 1.0
        assert_eq!(result.cpus.as_deref(), Some("1.0"));
    }

    /// Neither repo nor server limits set → falls back to app defaults.
    #[test]
    fn test_effective_preview_resources_neither() {
        let app_default = make_resource_config(Some("128m"), Some("0.25"));
        let result = effective_preview_resources(
            &None, // no repo preview resources
            &None, // no server caps
            &app_default,
        );
        assert_eq!(result.memory.as_deref(), Some("128m"));
        assert_eq!(result.cpus.as_deref(), Some("0.25"));
    }

    /// Repo requests less than server cap → repo value is used (no artificial lowering).
    #[test]
    fn test_effective_preview_resources_repo_under_cap() {
        let result = effective_preview_resources(
            &make_repo_resource(Some("256m"), Some("0.5")),
            &make_server_preview_config_with_limits(Some("1g"), Some("2.0")),
            &make_resource_config(Some("512m"), Some("1.0")),
        );
        // repo (256m) < cap (1g) → use repo value
        assert_eq!(result.memory.as_deref(), Some("256m"));
        // repo (0.5) < cap (2.0) → use repo value
        assert_eq!(result.cpus.as_deref(), Some("0.5"));
    }

    /// No repo resources, server has a cap → cap applies to app default.
    #[test]
    fn test_effective_preview_resources_no_repo_cap_on_default() {
        // App default is 2g, server cap is 512m → result is 512m
        let result = effective_preview_resources(
            &None,
            &make_server_preview_config_with_limits(Some("512m"), None),
            &make_resource_config(Some("2g"), Some("1.0")),
        );
        assert_eq!(result.memory.as_deref(), Some("512m"));
        // No CPU cap set → keeps app default
        assert_eq!(result.cpus.as_deref(), Some("1.0"));
    }

    // ── Phase 5: hook tests ───────────────────────────────────────────────────

    fn make_repo_config_with_hooks_toml(migrate: Option<&str>, seed: Option<&str>) -> Vec<u8> {
        let mut toml = r#"
[app]
name = "testapp"

[preview]
enabled = true
"#
        .to_string();

        if migrate.is_some() || seed.is_some() {
            toml.push_str("\n[preview.hooks]\n");
            if let Some(m) = migrate {
                toml.push_str(&format!("migrate = \"{m}\"\n"));
            }
            if let Some(s) = seed {
                toml.push_str(&format!("seed = \"{s}\"\n"));
            }
        }

        toml.into_bytes()
    }

    /// Both migrate and seed succeed → preview reaches Running.
    #[tokio::test]
    async fn test_preview_deploy_hooks_success() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes =
            make_repo_config_with_hooks_toml(Some("rails db:migrate"), Some("rails db:seed"));
        let docker = MockDocker::with_exec_results(
            repo_config_bytes,
            vec![Ok("Migrated OK".to_string()), Ok("Seeded OK".to_string())],
        );
        let exec_count = docker.exec_call_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_ok(), "should succeed when hooks pass: {result:?}");

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(state.status, AppStatus::Running);

        // Both hooks should have been called.
        assert_eq!(
            exec_count.load(Ordering::SeqCst),
            2,
            "both hooks should be executed"
        );
    }

    /// Migrate hook fails → preview not Running, container stopped.
    #[tokio::test]
    async fn test_preview_deploy_migrate_hook_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes =
            make_repo_config_with_hooks_toml(Some("rails db:migrate"), Some("rails db:seed"));
        let docker = MockDocker::with_exec_results(
            repo_config_bytes,
            vec![Err(RuntimeError::ExecFailed("migration error".to_string()))],
        );
        let stop_count = docker.stop_count();
        let exec_count = docker.exec_call_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err(), "should fail when migrate hook fails");
        let err = result.unwrap_err();
        assert!(
            matches!(err, DeployError::HookFailed(_)),
            "error should be HookFailed"
        );
        assert!(
            err.message().contains("migrate"),
            "error should mention 'migrate': {}",
            err.message()
        );

        // Container should be stopped on hook failure.
        assert!(
            stop_count.load(Ordering::SeqCst) >= 1,
            "container should be stopped after hook failure"
        );

        // Only migrate should have been called (seed should not run after failure).
        assert_eq!(
            exec_count.load(Ordering::SeqCst),
            1,
            "only migrate hook should be called"
        );

        // Preview should be in Failed state.
        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(state.status, AppStatus::Failed);

        // Caddy route should NOT have been set.
        assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
    }

    /// Seed hook fails after migrate succeeds → preview not Running.
    #[tokio::test]
    async fn test_preview_deploy_seed_hook_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes =
            make_repo_config_with_hooks_toml(Some("rails db:migrate"), Some("rails db:seed"));
        let docker = MockDocker::with_exec_results(
            repo_config_bytes,
            vec![
                Ok("Migrated OK".to_string()),
                Err(RuntimeError::ExecFailed("seed error".to_string())),
            ],
        );
        let stop_count = docker.stop_count();
        let exec_count = docker.exec_call_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_err(), "should fail when seed hook fails");
        let err = result.unwrap_err();
        assert!(
            matches!(err, DeployError::HookFailed(_)),
            "error should be HookFailed"
        );
        assert!(
            err.message().contains("seed"),
            "error should mention 'seed': {}",
            err.message()
        );

        // Both hooks should have been called (migrate succeeded, seed failed).
        assert_eq!(
            exec_count.load(Ordering::SeqCst),
            2,
            "migrate and seed hooks should both be called"
        );

        // Container should be stopped after seed failure.
        assert!(
            stop_count.load(Ordering::SeqCst) >= 1,
            "container should be stopped after seed failure"
        );

        // Caddy route should NOT have been set.
        assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
    }

    /// No hooks configured → deploy succeeds without any exec calls.
    #[tokio::test]
    async fn test_preview_deploy_no_hooks() {
        let tmp = tempfile::tempdir().unwrap();
        // Repo config with preview enabled but no hooks section.
        let repo_config_bytes = make_preview_repo_config_toml(true);
        let docker = MockDocker::with_repo_config(repo_config_bytes);
        let exec_count = docker.exec_call_count();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

        assert!(result.is_ok(), "should succeed with no hooks: {result:?}");
        assert_eq!(
            exec_count.load(Ordering::SeqCst),
            0,
            "no exec calls when no hooks configured"
        );

        let state = preview_states.get("testapp:pr-42").unwrap();
        assert_eq!(state.status, AppStatus::Running);
    }

    /// Migrate runs before seed (ordering guarantee).
    #[tokio::test]
    async fn test_hook_ordering_migrate_before_seed() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_config_bytes =
            make_repo_config_with_hooks_toml(Some("migrate-cmd"), Some("seed-cmd"));
        let docker = MockDocker::with_exec_results(
            repo_config_bytes,
            vec![Ok("ok".to_string()), Ok("ok".to_string())],
        );
        let exec_commands = docker.exec_commands();
        let caddy = MockCaddy::success();
        let health = MockHealth::passing();
        let preview_states = Arc::new(DashMap::new());

        let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
        let ctx = test_preview_ctx();

        let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;
        assert!(result.is_ok(), "should succeed: {result:?}");

        let commands = exec_commands.lock().unwrap();
        assert_eq!(commands.len(), 2, "exactly two exec calls");

        // First command should contain the migrate command.
        let first = &commands[0];
        assert!(
            first.last().map(|s| s.as_str()) == Some("migrate-cmd"),
            "first exec should be migrate: {first:?}"
        );

        // Second command should contain the seed command.
        let second = &commands[1];
        assert!(
            second.last().map(|s| s.as_str()) == Some("seed-cmd"),
            "second exec should be seed: {second:?}"
        );
    }

    // ── Preview volume tests ──────────────────────────────────────────────────

    #[test]
    fn derive_preview_volumes_transforms_host_path() {
        let volumes = vec![
            crate::merge::MergedVolume {
                host_path: "/data/myapp".to_string(),
                mount_path: "/app/data".to_string(),
                read_only: false,
            },
            crate::merge::MergedVolume {
                host_path: "/var/lib/slip/config".to_string(),
                mount_path: "/app/config".to_string(),
                read_only: true,
            },
        ];

        let preview = super::derive_preview_volumes(&volumes, "pr-42");

        assert_eq!(preview.len(), 2);
        assert_eq!(preview[0].host_path, "/data/myapp/previews/pr-42/");
        assert_eq!(preview[0].mount_path, "/app/data");
        assert!(!preview[0].read_only);
        assert_eq!(preview[1].host_path, "/var/lib/slip/config/previews/pr-42/");
        assert_eq!(preview[1].mount_path, "/app/config");
        assert!(preview[1].read_only);
    }

    #[test]
    fn derive_preview_volumes_empty_input() {
        let volumes: Vec<crate::merge::MergedVolume> = vec![];
        let preview = super::derive_preview_volumes(&volumes, "pr-42");
        assert!(preview.is_empty());
    }

    #[test]
    fn derive_preview_volumes_preserves_read_only() {
        let volumes = vec![crate::merge::MergedVolume {
            host_path: "/data/app".to_string(),
            mount_path: "/mnt".to_string(),
            read_only: true,
        }];
        let preview = super::derive_preview_volumes(&volumes, "test-1");
        assert!(preview[0].read_only);
    }

    // ── Preview deploy timeout tests ──────────────────────────────────────────

    /// Build an `AppState` for preview timeout tests.
    fn make_preview_timeout_test_state(
        docker: MockDocker,
        timeout_secs: u64,
    ) -> Arc<crate::api::AppState> {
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

    /// A hung preview pull should time out and mark the preview as Failed.
    #[tokio::test(start_paused = true)]
    async fn test_preview_deploy_timeout() {
        let docker = MockDocker::hung_pull();
        let state = make_preview_timeout_test_state(docker, 1);

        let ctx = PreviewDeployContext {
            deploy_id: "dep_preview_timeout".to_string(),
            app_name: "testapp".to_string(),
            image: "ghcr.io/org/testapp".to_string(),
            tag: "sha-abc123".to_string(),
            preview_id: "pr-timeout".to_string(),
            sha: "abc123def456".to_string(),
            images: HashMap::new(),
        };

        execute_preview_deploy(state.clone(), ctx).await;

        // Preview state should be Failed.
        let state_entry = state.preview_states.get("testapp:pr-timeout");
        assert!(
            state_entry.is_some(),
            "preview state should exist after deploy attempt"
        );
        assert_eq!(
            state_entry.unwrap().status,
            AppStatus::Failed,
            "preview should be marked as Failed after timeout"
        );
    }
}
