//! Persistent state for deployed apps — JSON file-based storage and startup reconciliation.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::caddy::{CaddyClient, Route, RouteInfo};
use crate::config::{AppConfig, RouteEntry, parse_loopback_listen_addr};
use crate::deploy::{AppRuntimeState, AppStatus, RouteState};
use crate::error::{CaddyError, RuntimeError};
use crate::preview::{PersistedPreviewState, PreviewState};
use crate::runtime::{AppInspection, RuntimeBackend};

// ─── Persisted state shape ────────────────────────────────────────────────────

/// Subset of [`AppRuntimeState`] that gets persisted to JSON.
///
/// We deliberately omit fields that are not meaningful across restarts
/// (e.g. `previous_container_id`, `deploy_id`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedAppState {
    /// Legacy files recorded only successful deployments, without this field.
    #[serde(default)]
    pub active: Option<bool>,
    pub current_tag: Option<String>,
    pub previous_tag: Option<String>,
    pub current_container_id: Option<String>,
    pub current_port: Option<u16>,
    /// All current routes for this app (multi-route support).
    #[serde(default)]
    pub current_routes: Vec<PersistedRouteState>,
    pub deployed_at: Option<DateTime<Utc>>,
    /// Pod name for pod-mode apps (persisted for teardown on next deploy).
    #[serde(default)]
    pub current_pod_name: Option<String>,
    /// Path to the rendered manifest for the current pod.
    #[serde(default)]
    pub current_manifest_path: Option<PathBuf>,
    /// App kind: "container", "pod", or "worker".
    #[serde(default)]
    pub kind: Option<String>,
    /// The last `AppResponse` JSON applied via `slip apply`, used for config
    /// drift detection in `slip status`.
    ///
    /// Stored as a JSON string (the wire format of `AppResponse`) so drift can
    /// be computed by re-running `compute_diff` against the live server config.
    /// `None` when no apply has been recorded yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_applied: Option<String>,
    /// Preserve fields written by a newer daemon across read/modify/write.
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

/// Persisted route state for a single route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedRouteState {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    pub port: u16,
}

impl From<&AppRuntimeState> for PersistedAppState {
    fn from(s: &AppRuntimeState) -> Self {
        Self {
            active: Some(s.status == AppStatus::Running),
            current_tag: s.current_tag.clone(),
            previous_tag: s.previous_tag.clone(),
            current_container_id: s.current_container_id.clone(),
            current_port: s.current_port,
            current_routes: s
                .current_routes
                .iter()
                .map(|r| PersistedRouteState {
                    hostname: r.hostname.clone(),
                    listen: r.listen.clone(),
                    port: r.port,
                })
                .collect(),
            deployed_at: s.deployed_at,
            current_pod_name: s.current_pod_name.clone(),
            current_manifest_path: s.current_manifest_path.clone(),
            kind: s.kind.clone(),
            last_applied: s.last_applied.clone(),
            extra: HashMap::new(),
        }
    }
}

impl From<PersistedAppState> for AppRuntimeState {
    fn from(p: PersistedAppState) -> Self {
        // This is the last recorded state. Boot must verify it before publishing routes.
        let status = if p.current_container_id.is_some() || p.current_pod_name.is_some() {
            if p.active == Some(false) {
                AppStatus::Failed
            } else {
                AppStatus::Running
            }
        } else {
            AppStatus::NotDeployed
        };
        Self {
            status,
            current_tag: p.current_tag,
            previous_tag: p.previous_tag,
            current_container_id: p.current_container_id,
            previous_container_id: None,
            current_port: p.current_port,
            current_routes: p
                .current_routes
                .into_iter()
                .map(|r| RouteState {
                    hostname: r.hostname,
                    listen: r.listen,
                    port: r.port,
                })
                .collect(),
            deployed_at: p.deployed_at,
            deploy_id: None,
            current_pod_name: p.current_pod_name,
            current_manifest_path: p.current_manifest_path,
            kind: p.kind,
            last_applied: p.last_applied,
        }
    }
}

// ─── Save ─────────────────────────────────────────────────────────────────────

// Deploy and apply update different parts of the same document in slipd.
static APP_WRITES: Mutex<()> = Mutex::new(());

fn atomic_write(path: &Path, json: &str) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let tmp = dir.join(format!(".{}.tmp", ulid::Ulid::new()));
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.write(true).create_new(true).open(&tmp)?;
    let result = (|| {
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if let Err(error) = result {
        if let Err(cleanup) = fs::remove_file(&tmp) {
            tracing::warn!(path = %tmp.display(), %cleanup, "failed to remove temporary state");
        }
        return Err(error);
    }
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

fn validate_component(value: &str) -> io::Result<()> {
    if Path::new(value).file_name() != Some(value.as_ref()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

fn read_existing(path: &Path) -> io::Result<PersistedAppState> {
    match fs::read_to_string(path) {
        Ok(json) => {
            serde_json::from_str(&json).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(PersistedAppState::default()),
        Err(e) => Err(e),
    }
}

/// Save an app's runtime state to `{state_dir}/{app_name}.json`.
///
/// Creates `state_dir` if it does not yet exist.
pub fn save_app_state(
    state_dir: &Path,
    app_name: &str,
    state: &AppRuntimeState,
) -> Result<(), std::io::Error> {
    validate_component(app_name)?;
    std::fs::create_dir_all(state_dir)?;

    let _guard = APP_WRITES
        .lock()
        .map_err(|_| io::Error::other("state lock poisoned"))?;
    let path = state_dir.join(format!("{app_name}.json"));
    let mut persisted = PersistedAppState::from(state);
    let existing = read_existing(&path)?;
    persisted.last_applied = existing.last_applied.or(persisted.last_applied);
    persisted.extra = existing.extra;
    let json = serde_json::to_string_pretty(&persisted)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    atomic_write(&path, &json)
}

/// Save the `last_applied` config for an app, merging into any existing state file.
///
/// This is called after `slip apply` (create or update) to record the exact
/// `AppResponse` JSON that was applied, enabling config drift detection in
/// `slip status`.
///
/// If the state file doesn't exist yet, a minimal one is created with only
/// `last_applied` set. If it exists, the `last_applied` field is updated
/// while preserving all other persisted fields.
pub fn save_last_applied(
    state_dir: &Path,
    app_name: &str,
    app_response: &crate::api::AppResponse,
) -> Result<(), std::io::Error> {
    validate_component(app_name)?;
    std::fs::create_dir_all(state_dir)?;

    let path = state_dir.join(format!("{app_name}.json"));
    let last_applied_json = serde_json::to_string(app_response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let _guard = APP_WRITES
        .lock()
        .map_err(|_| io::Error::other("state lock poisoned"))?;
    let mut persisted = read_existing(&path)?;

    persisted.last_applied = Some(last_applied_json);

    let json = serde_json::to_string_pretty(&persisted)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write(&path, &json)
}

// ─── Load ─────────────────────────────────────────────────────────────────────

/// Load all app states from `{state_dir}/*.json`.
///
/// Each file's stem (without `.json`) becomes the app name key.
/// If `state_dir` does not exist, returns an empty map.
/// Files that cannot be parsed are silently skipped with a warning.
pub fn load_app_states(
    state_dir: &Path,
) -> Result<HashMap<String, AppRuntimeState>, std::io::Error> {
    if !state_dir.try_exists()? {
        return Ok(HashMap::new());
    }

    let mut states = HashMap::new();

    for entry in std::fs::read_dir(state_dir)? {
        let entry = entry?;
        let path = entry.path();

        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }

        let app_name = match path.file_stem().and_then(|s| s.to_str()) {
            Some(name) => name.to_owned(),
            None => continue,
        };

        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "failed to read state file, skipping");
                continue;
            }
        };

        let persisted: PersistedAppState = match serde_json::from_str(&content) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "failed to parse state file, skipping");
                continue;
            }
        };

        states.insert(app_name, AppRuntimeState::from(persisted));
    }

    Ok(states)
}

// ─── Verify containers ────────────────────────────────────────────────────────

/// Read-only verification for callers without an operator recovery policy.
pub async fn verify_containers(
    runtime: &dyn RuntimeBackend,
    mut states: HashMap<String, AppRuntimeState>,
) -> HashMap<String, AppRuntimeState> {
    for (app, state) in &mut states {
        verify_app(runtime, app, state, None, false).await;
    }
    states
}

fn matches_target(route: &RouteState, entry: &RouteEntry) -> bool {
    match (&route.listen, &entry.listen) {
        (Some(saved), Some(configured)) => {
            route.hostname.is_empty()
                && entry.hostname.is_none()
                && parse_loopback_listen_addr(saved)
                    .is_ok_and(|addr| parse_loopback_listen_addr(configured).ok() == Some(addr))
        }
        (None, None) => {
            !route.hostname.is_empty() && entry.hostname.as_deref() == Some(route.hostname.as_str())
        }
        _ => false,
    }
}

/// Boot only. Never use the recovery policy in periodic reconciliation.
pub async fn verify_startup(
    runtime: &dyn RuntimeBackend,
    states: &mut HashMap<String, AppRuntimeState>,
    apps: &HashMap<String, AppConfig>,
    dir: &Path,
    recover_stopped: bool,
) {
    for (app, state) in states {
        let Some(config) = apps.get(app).filter(|config| config.app.name == *app) else {
            tracing::warn!(%app, "no matching app configuration; skipping startup verification");
            state.status = AppStatus::Failed;
            continue;
        };
        // Never republish a stale public hostname after switching to loopback.
        let targets = config.routing.effective_routes();
        if targets.iter().any(|entry| entry.listen.is_some())
            && state
                .current_routes
                .iter()
                .any(|route| !targets.iter().any(|entry| matches_target(route, entry)))
        {
            tracing::warn!(%app, "saved routes disagree with listener configuration; skipping recovery");
            state.status = AppStatus::Failed;
            continue;
        }
        let changed = verify_app(runtime, app, state, Some(config), recover_stopped).await;
        if changed && let Err(error) = save_app_state(dir, app, state) {
            tracing::error!(%app, %error, "could not persist verified port changes");
        }
    }
}

async fn verify_app(
    runtime: &dyn RuntimeBackend,
    app: &str,
    state: &mut AppRuntimeState,
    config: Option<&AppConfig>,
    recover: bool,
) -> bool {
    if state.status != AppStatus::Running {
        return false;
    }
    if let Some(pod) = &state.current_pod_name {
        match inspect_pod(runtime, pod, state, config).await {
            Ok(ports) => {
                let primary = ports.first().copied();
                let mut changed = state.current_port != primary;
                state.current_port = primary;
                for (route, port) in state.current_routes.iter_mut().zip(ports) {
                    changed |= route.port != port;
                    route.port = port;
                }
                return changed;
            }
            Err(error) => {
                tracing::warn!(%app, %error, "pod unverified; retaining state and skipping routes");
                state.status = AppStatus::Failed;
                return false;
            }
        }
    }
    match inspect_deployment(runtime, app, state, recover).await {
        Ok(AppInspection::Running(port)) => {
            let changed = state.current_port != port
                || state.current_routes.iter().any(|r| Some(r.port) != port);
            state.current_port = port;
            if let Some(port) = port {
                for route in &mut state.current_routes {
                    route.port = port;
                }
            } else {
                state.current_routes.clear();
            }
            return changed;
        }
        Ok(AppInspection::Missing) => {
            tracing::warn!(%app, "deployed container is missing");
            state.current_container_id = None;
            state.current_port = None;
            state.current_routes.clear();
            state.status = AppStatus::NotDeployed;
        }
        Ok(AppInspection::Stopped) => {
            tracing::warn!(%app, "deployed container is stopped; skipping routes");
            state.status = AppStatus::Failed;
        }
        Err(error) => {
            tracing::warn!(%app, %error, "deployment unverified; retaining state and skipping routes");
            state.status = AppStatus::Failed;
        }
    }
    false
}

async fn inspect_deployment(
    runtime: &dyn RuntimeBackend,
    app: &str,
    state: &AppRuntimeState,
    recover: bool,
) -> Result<AppInspection, RuntimeError> {
    let invalid =
        || RuntimeError::ContainerError("incomplete or ambiguous deployment state".into());
    let worker = match state.kind.as_deref() {
        Some("worker") => true,
        Some("container") | None if state.current_port.is_some() => false,
        _ => return Err(invalid()),
    };
    let id = state.current_container_id.as_deref().ok_or_else(invalid)?;
    let tag = state.current_tag.as_deref().ok_or_else(invalid)?;
    let mut result = runtime.inspect_app(id, app, tag).await?;
    if result == AppInspection::Stopped && recover && state.deployed_at.is_some() {
        tracing::info!(%app, "starting previously active container");
        runtime.start_container(id).await?;
        result = runtime.inspect_app(id, app, tag).await?;
    }
    match result {
        AppInspection::Running(_) if worker => Ok(AppInspection::Running(None)),
        AppInspection::Running(None | Some(0)) => Err(RuntimeError::NoPortAssigned),
        other => Ok(other),
    }
}

/// Validate every member and resolve bindings in persisted route order.
/// Publish the new ports only once every lookup has succeeded.
async fn inspect_pod(
    runtime: &dyn RuntimeBackend,
    pod: &str,
    state: &AppRuntimeState,
    config: Option<&AppConfig>,
) -> Result<Vec<u16>, RuntimeError> {
    #[derive(Deserialize)]
    struct Manifest {
        metadata: Metadata,
        spec: Spec,
    }
    #[derive(Deserialize)]
    struct Metadata {
        name: String,
    }
    #[derive(Deserialize)]
    struct Spec {
        containers: Vec<Member>,
    }
    #[derive(Deserialize)]
    struct Member {
        name: String,
        #[serde(default)]
        ports: Vec<Port>,
    }
    #[derive(Deserialize)]
    struct Port {
        #[serde(rename = "containerPort")]
        number: u16,
        protocol: Option<String>,
    }

    let invalid = || RuntimeError::ContainerError("cannot verify rendered pod manifest".into());
    if state.current_container_id.is_some() || !matches!(state.kind.as_deref(), None | Some("pod"))
    {
        return Err(invalid());
    }
    let path = state.current_manifest_path.as_deref().ok_or_else(invalid)?;
    let bytes = fs::read(path).map_err(|_| invalid())?;
    let manifest: Manifest = serde_yaml::from_slice(&bytes).map_err(|_| invalid())?;
    if manifest.metadata.name != pod
        || manifest.spec.containers.is_empty()
        || !pod.starts_with(|c: char| c.is_ascii_alphanumeric())
    {
        return Err(invalid());
    }
    let mut ports = Vec::new();
    for member in manifest.spec.containers {
        let name = format!("{pod}-{}", member.name);
        if !runtime.container_is_running(&name).await? {
            return Err(RuntimeError::ContainerNotRunning(name));
        }
        for port in member.ports {
            if matches!(port.protocol.as_deref(), None | Some("TCP")) {
                ports.push((member.name.clone(), port.number));
            }
        }
    }
    if state.current_port.is_none() && state.current_routes.is_empty() {
        return Ok(Vec::new());
    }
    let configured = config
        .map(|c| c.routing.effective_routes())
        .unwrap_or_default();
    let mut hosts = Vec::new();
    let mut old_to_new = HashMap::new();
    let mut new_to_old = HashMap::new();
    for index in 0..state.current_routes.len().max(1) {
        let route = state.current_routes.get(index);
        let old = route
            .map(|r| r.port)
            .or(state.current_port)
            .ok_or_else(invalid)?;
        let mut matches = configured
            .iter()
            .filter(|entry| route.is_none_or(|r| matches_target(r, entry)));
        let requested = matches.next().and_then(|r| r.port);
        if matches.next().is_some() {
            return Err(invalid());
        }
        let mut candidates = ports
            .iter()
            .filter(|(_, port)| requested.is_none_or(|p| p == *port));
        let (member, port) = candidates.next().ok_or_else(invalid)?;
        if candidates.next().is_some() || *port == 0 {
            return Err(invalid());
        }
        let host = runtime.pod_container_port(pod, member, *port).await?;
        // Aliases may share a binding. Separate backends must stay separate.
        if host == 0
            || old_to_new.insert(old, host).is_some_and(|p| p != host)
            || new_to_old.insert(host, old).is_some_and(|p| p != old)
        {
            return Err(RuntimeError::NoPortAssigned);
        }
        hosts.push(host);
    }
    Ok(hosts)
}

/// Preview containers are verified but never started by boot recovery.
pub async fn verify_previews(
    runtime: &dyn RuntimeBackend,
    previews: &mut HashMap<String, PreviewState>,
    apps: &HashMap<String, AppConfig>,
    dir: &Path,
) {
    for (key, preview) in previews {
        if !apps.contains_key(&preview.app)
            || *key != format!("{}:{}", preview.app, preview.preview_id)
            || preview
                .expires_at
                .is_some_and(|expires| expires <= Utc::now())
        {
            preview.status = AppStatus::Failed;
            continue;
        }
        let app = format!("{}-preview-{}", preview.app, preview.preview_id);
        let mut state = AppRuntimeState {
            status: preview.status.clone(),
            current_container_id: preview.container_id.clone(),
            current_pod_name: preview.pod_name.clone(),
            current_manifest_path: preview.manifest_path.clone(),
            current_tag: preview.tag.clone(),
            current_port: preview.port,
            kind: (preview.port.is_none() && preview.pod_name.is_none()).then(|| "worker".into()),
            ..Default::default()
        };
        let changed = verify_app(runtime, &app, &mut state, None, false).await;
        preview.status = state.status;
        preview.port = state.current_port;
        preview.container_id = state.current_container_id;
        if changed
            && let Err(error) = save_preview_state(dir, &preview.app, &preview.preview_id, preview)
        {
            tracing::error!(%app, %error, "could not persist verified preview port");
        }
    }
}

// ─── Reconcile Caddy ──────────────────────────────────────────────────────────

/// Reconcile Caddy routes for all apps that are currently running.
///
/// Looks up each app's domain from `app_configs`. Apps without a config entry
/// are skipped with a warning.
pub async fn reconcile_routes(
    caddy: &CaddyClient,
    states: &HashMap<String, AppRuntimeState>,
    app_configs: &HashMap<String, AppConfig>,
) -> Result<(), CaddyError> {
    let routes: Vec<RouteInfo> = crate::reconcile::collect_running_app_routes(states, app_configs)
        .into_iter()
        .map(|(app_name, _idx, r)| RouteInfo {
            app_name,
            domain: r.hostname,
            listen: r.listen,
            port: r.port,
        })
        .collect();

    if routes.is_empty() {
        tracing::debug!("no running apps to reconcile");
        return Ok(());
    }

    tracing::info!(route_count = routes.len(), "reconciling caddy routes");
    caddy.reconcile(&routes).await
}

// ─── Reconcile preview Caddy routes ──────────────────────────────────────────

/// Reconcile Caddy routes for all running preview deployments on startup.
///
/// For each preview state with status `Running` and a non-empty domain, calls
/// `set_route` to ensure the Caddy route exists. This recovers routes that were
/// lost due to a Caddy restart while slipd was down.
///
/// Per-preview tracing spans carry `app` and `preview_id` so failures name
/// the affected preview (HE #6). Failures are collected and logged but do not
/// abort the reconcile (collect-and-continue).
pub async fn reconcile_preview_routes(
    caddy: &CaddyClient,
    preview_states: &DashMap<String, PreviewState>,
) -> Result<(), CaddyError> {
    let routes: Vec<RouteInfo> = preview_states
        .iter()
        .filter_map(|entry| {
            let state = entry.value();
            if state.status != AppStatus::Running {
                return None;
            }
            let port = state.port?; // Workers have port = None, so they're implicitly skipped
            let domain = match state.domain.as_ref() {
                Some(d) => d.clone(),
                None => return None,
            };
            // The Caddy route app_name for previews is "{app}-preview-{preview_id}".
            let preview_app_name = format!("{}-preview-{}", state.app, state.preview_id);
            Some(RouteInfo {
                app_name: preview_app_name,
                domain,
                listen: None,
                port,
            })
        })
        .collect();

    if routes.is_empty() {
        tracing::debug!("no running preview deploys to reconcile");
        return Ok(());
    }

    tracing::info!(
        route_count = routes.len(),
        "reconciling caddy routes for preview deployments"
    );

    // Collect-and-continue: log per-preview failures with app/preview_id spans
    // rather than fail-fast on the first error (HE #6).
    let mut first_err: Option<CaddyError> = None;
    for route in &routes {
        // route_id = slip-{app}-preview-{preview_id}-0 (the naming used by
        // set_routes for a single-route preview).
        let route_id = format!("slip-{}-0", route.app_name);
        let _span = tracing::info_span!(
            "reconcile_preview_route",
            app = %route.app_name,
            route_id = %route_id,
        );
        let r = vec![Route::hostname(route.domain.clone(), route.port)];
        if let Err(e) = caddy.set_routes(&route.app_name, &r).await {
            tracing::warn!(
                app = %route.app_name,
                route_id = %route_id,
                error = %e,
                "preview route reconcile failed on startup (non-fatal)"
            );
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ─── Preview state persistence ────────────────────────────────────────────────

/// Save a preview's state to `{state_dir}/previews/{app_name}/{preview_id}.json`.
///
/// Creates all intermediate directories if they do not exist.
pub fn save_preview_state(
    state_dir: &Path,
    app_name: &str,
    preview_id: &str,
    state: &PreviewState,
) -> Result<(), std::io::Error> {
    validate_component(app_name)?;
    validate_component(preview_id)?;
    let preview_dir = state_dir.join("previews").join(app_name);
    std::fs::create_dir_all(&preview_dir)?;

    let persisted = PersistedPreviewState::from(state);
    let json = serde_json::to_string_pretty(&persisted)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let path = preview_dir.join(format!("{preview_id}.json"));
    atomic_write(&path, &json)
}

/// Load all persisted preview states from `{state_dir}/previews/**/*.json`.
///
/// Returns a map keyed by `"{app}:{preview_id}"`.
/// If the `previews/` directory does not exist, returns an empty map.
/// Files that cannot be parsed are silently skipped with a warning.
pub fn load_preview_states(state_dir: &Path) -> HashMap<String, PreviewState> {
    let previews_dir = state_dir.join("previews");
    if !previews_dir.exists() {
        return HashMap::new();
    }

    let mut states = HashMap::new();

    // Iterate top-level app directories.
    let app_entries = match std::fs::read_dir(&previews_dir) {
        Ok(e) => e,
        Err(err) => {
            tracing::warn!(
                path = %previews_dir.display(),
                error = %err,
                "failed to read previews directory"
            );
            return states;
        }
    };

    for app_entry in app_entries {
        let app_entry = match app_entry {
            Ok(e) => e,
            Err(_) => continue,
        };

        let app_path = app_entry.path();
        if !app_path.is_dir() {
            continue;
        }

        let app_name = match app_path.file_name().and_then(|s| s.to_str()) {
            Some(name) => name.to_owned(),
            None => continue,
        };

        // Iterate preview JSON files within the app directory.
        let preview_entries = match std::fs::read_dir(&app_path) {
            Ok(e) => e,
            Err(err) => {
                tracing::warn!(
                    path = %app_path.display(),
                    error = %err,
                    "failed to read app preview directory"
                );
                continue;
            }
        };

        for preview_entry in preview_entries {
            let preview_entry = match preview_entry {
                Ok(e) => e,
                Err(_) => continue,
            };

            let file_path = preview_entry.path();
            if file_path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }

            let preview_id = match file_path.file_stem().and_then(|s| s.to_str()) {
                Some(id) => id.to_owned(),
                None => continue,
            };

            let content = match std::fs::read_to_string(&file_path) {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(
                        path = %file_path.display(),
                        error = %err,
                        "failed to read preview state file, skipping"
                    );
                    continue;
                }
            };

            let persisted: PersistedPreviewState = match serde_json::from_str(&content) {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(
                        path = %file_path.display(),
                        error = %err,
                        "failed to parse preview state file, skipping"
                    );
                    continue;
                }
            };

            let key = format!("{app_name}:{preview_id}");
            states.insert(key, PreviewState::from(persisted));
        }
    }

    states
}

/// Delete the persisted state for a preview.
///
/// Removes `{state_dir}/previews/{app_name}/{preview_id}.json`.
/// Returns `Ok(())` if the file did not exist (idempotent).
pub fn delete_preview_state(
    state_dir: &Path,
    app_name: &str,
    preview_id: &str,
) -> Result<(), std::io::Error> {
    let path = state_dir
        .join("previews")
        .join(app_name)
        .join(format!("{preview_id}.json"));

    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::io::Write;

    use chrono::Utc;
    use tempfile::TempDir;

    use super::*;
    use crate::deploy::{AppRuntimeState, AppStatus};

    fn sample_state() -> AppRuntimeState {
        AppRuntimeState {
            status: AppStatus::Running,
            current_tag: Some("v1.2.3".to_string()),
            previous_tag: Some("v1.2.2".to_string()),
            current_container_id: Some("abc123def456".to_string()),
            previous_container_id: Some("oldcontainer".to_string()),
            current_port: Some(54321),
            current_routes: vec![],
            deployed_at: Some(Utc::now()),
            deploy_id: Some("dep_01abc".to_string()),
            current_pod_name: None,
            current_manifest_path: None,
            kind: Some("container".to_string()),
            last_applied: None,
        }
    }

    // ── Round-trip ────────────────────────────────────────────────────────────

    fn boot_state() -> AppRuntimeState {
        let mut state = sample_state();
        state.current_container_id = Some("a".repeat(64));
        state.current_routes = ["one.example.org", "two.example.org"]
            .map(|hostname| RouteState {
                hostname: hostname.into(),
                listen: None,
                port: 54321,
            })
            .into();
        state
    }

    fn configs() -> HashMap<String, AppConfig> {
        HashMap::from([(
            "myapp".into(),
            toml::from_str(
                r#"
            [app]
            name = "myapp"
            image = "myapp"
            [routing]
            domain = "one.example.org"
            port = 8080
            [health]
            [deploy]
        "#,
            )
            .unwrap(),
        )])
    }

    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    async fn mock_runtime(
        before: &'static str,
        after: &'static str,
    ) -> (crate::PodmanBackend, Arc<AtomicUsize>) {
        use axum::http::{Method, StatusCode, Uri};
        use serde_json::json;
        let starts = Arc::new(AtomicUsize::new(0));
        let count = starts.clone();
        let router = axum::Router::new().fallback(move |method: Method, uri: Uri| {
            let count = count.clone();
            async move {
                let id = "a".repeat(64);
                if method == Method::POST {
                    assert!(uri.path().ends_with(&format!("/containers/{id}/start")));
                    count.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::NO_CONTENT, axum::Json(json!(null)));
                }
                let mode = if count.load(Ordering::SeqCst) == 0 { before } else { after };
                let status = match mode {
                    "missing" => StatusCode::NOT_FOUND,
                    "error" => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::OK,
                };
                let running = matches!(mode, "running" | "no-port");
                let started = match mode {
                    "created-old" => Some("2024-08-01T00:00:00.123456789Z"),
                    "created-zero" => Some("0001-01-01T00:00:00Z"),
                    _ => None,
                };
                let app = if mode == "foreign" { "other" } else { "myapp" };
                let ports = if mode == "no-port" { json!({}) } else {
                    json!({"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"49001"}]})
                };
                (status, axum::Json(json!({
                    "Id": id, "message": "test",
                    "State": {"Running": running, "StartedAt":started, "Status": if running {"running"} else if mode.starts_with("created") {"created"} else {"exited"}},
                    "Config":{"Labels":{"slip.app":app,"slip.managed": if mode == "unmanaged" {"false"} else {"true"},"slip.tag":"v1.2.3"}},
                    "NetworkSettings":{"Ports": ports}
                })))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (crate::PodmanBackend::mock_http(&url), starts)
    }

    #[tokio::test]
    async fn boot_refreshes_all_ports_and_only_starts_opted_in_stopped_apps() {
        for (before, recover, expected) in [
            ("running", false, 0),
            ("exited", true, 1),
            ("created-old", true, 1),
        ] {
            let (runtime, starts) = mock_runtime(before, "running").await;
            let dir = TempDir::new().unwrap();
            save_app_state(dir.path(), "myapp", &boot_state()).unwrap();
            let mut states = load_app_states(dir.path()).unwrap();
            verify_startup(&runtime, &mut states, &configs(), dir.path(), recover).await;
            assert_eq!(starts.load(Ordering::SeqCst), expected);
            assert_eq!(states["myapp"].status, AppStatus::Running);
            let saved = load_app_states(dir.path()).unwrap();
            assert_eq!(saved["myapp"].current_port, Some(49001));
            assert_eq!(saved["myapp"].current_routes.len(), 2);
            assert!(
                saved["myapp"]
                    .current_routes
                    .iter()
                    .all(|r| r.port == 49001)
            );
        }
    }

    #[tokio::test]
    async fn boot_fails_closed_and_keeps_last_good_snapshot() {
        for (before, recover) in [
            ("exited", false),
            ("created", true),
            ("created-zero", true),
            ("created-old", false),
            ("foreign", true),
            ("unmanaged", true),
            ("missing", true),
            ("error", true),
            ("no-port", true),
            ("exited", true),
        ] {
            let (runtime, starts) = mock_runtime(before, "exited").await;
            let dir = TempDir::new().unwrap();
            save_app_state(dir.path(), "myapp", &boot_state()).unwrap();
            let mut states = load_app_states(dir.path()).unwrap();
            verify_startup(&runtime, &mut states, &configs(), dir.path(), recover).await;
            assert_eq!(
                starts.load(Ordering::SeqCst),
                usize::from(before == "exited" && recover)
            );
            assert_ne!(states["myapp"].status, AppStatus::Running);
            if before == "missing" {
                assert!(states["myapp"].current_container_id.is_none());
                assert!(states["myapp"].current_routes.is_empty());
            } else {
                assert_eq!(states["myapp"].current_port, Some(54321));
                assert_eq!(
                    states["myapp"].current_container_id,
                    boot_state().current_container_id
                );
            }
            assert_eq!(
                load_app_states(dir.path()).unwrap()["myapp"].current_port,
                Some(54321)
            );
        }
    }

    #[tokio::test]
    async fn recovery_requires_config_and_active_worker_and_never_starts_pods() {
        let (runtime, starts) = mock_runtime("exited", "no-port").await;
        let dir = TempDir::new().unwrap();
        let mut worker = boot_state();
        worker.kind = Some("worker".into());
        worker.current_port = None;
        worker.current_routes.clear();
        let mut states = HashMap::from([("myapp".into(), worker.clone())]);
        verify_startup(&runtime, &mut states, &HashMap::new(), dir.path(), true).await;
        assert_eq!(states["myapp"].status, AppStatus::Failed);
        let mut inactive = worker.clone();
        inactive.status = AppStatus::Failed;
        save_app_state(dir.path(), "myapp", &inactive).unwrap();
        let mut states = load_app_states(dir.path()).unwrap();
        verify_startup(&runtime, &mut states, &configs(), dir.path(), true).await;
        let mut pod = AppRuntimeState {
            current_pod_name: Some("test".into()),
            current_container_id: None,
            kind: Some("pod".into()),
            ..boot_state()
        };
        verify_app(&runtime, "myapp", &mut pod, None, true).await;
        assert_eq!(pod.status, AppStatus::Failed);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
        verify_app(&runtime, "myapp", &mut worker, None, true).await;
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(worker.status, AppStatus::Running);
        assert!(worker.current_port.is_none());
    }

    #[test]
    fn corrupt_state_is_not_replaced_by_apply_or_deploy() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("myapp.json");
        fs::write(&path, "{").unwrap();
        assert!(save_last_applied(dir.path(), "myapp", &sample_app_response()).is_err());
        assert!(save_app_state(dir.path(), "myapp", &sample_state()).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "{");
    }

    #[tokio::test]
    async fn legacy_deployment_survives_config_apply_and_failed_recovery() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("myapp.json");
        let mut legacy = serde_json::to_value(PersistedAppState::from(&boot_state())).unwrap();
        legacy.as_object_mut().unwrap().remove("active");
        legacy["future_field"] = serde_json::json!("keep");
        fs::write(&path, legacy.to_string()).unwrap();
        save_last_applied(dir.path(), "myapp", &sample_app_response()).unwrap();
        let saved = fs::read(&path).unwrap();
        let (runtime, starts) = mock_runtime("created-old", "error").await;
        let mut states = load_app_states(dir.path()).unwrap();
        verify_startup(&runtime, &mut states, &configs(), dir.path(), true).await;
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(states["myapp"].status, AppStatus::Failed);
        assert_eq!(fs::read(&path).unwrap(), saved);
        let restored = read_existing(&path).unwrap();
        assert_eq!(restored.extra["future_field"], "keep");
        assert_eq!(
            restored.current_container_id,
            boot_state().current_container_id
        );
        assert_eq!(restored.current_port, Some(54321));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn boot_maps_pod_routes_by_hostname_and_member_without_partial_updates() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pod.yaml");
        fs::write(
            &path,
            r#"
metadata: {name: myapp-1}
spec:
  containers:
    - {name: api, ports: [{containerPort: 9000}]}
    - {name: web, ports: [{containerPort: 8080}]}
"#,
        )
        .unwrap();
        let cli = dir.path().join("mock-podman");
        fs::write(
            &cli,
            r#"#!/bin/sh
case "$*" in
  'port myapp-1-web 8080/tcp') echo 127.0.0.1:51111 ;;
  'port myapp-1-api 9000/tcp') echo 127.0.0.1:52222 ;;
  *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o700)).unwrap();
        let (runtime, starts) = mock_runtime("running", "error").await;
        let runtime = runtime.with_mock_cli(&cli);
        let mut pod = AppRuntimeState {
            current_container_id: None,
            current_pod_name: Some("myapp-1".into()),
            current_manifest_path: Some(path),
            kind: Some("pod".into()),
            ..boot_state()
        };
        pod.current_routes[1].port = 54322;
        let mut apps = configs();
        let routing = &mut apps.get_mut("myapp").unwrap().routing;
        routing.routes = [("two.example.org", 9000), ("one.example.org", 8080)]
            .map(|(hostname, port)| crate::RouteEntry {
                hostname: Some(hostname.into()),
                listen: None,
                port: Some(port),
                tls: None,
            })
            .into();
        for second in [None, Some(8080), Some(9000)] {
            apps.get_mut("myapp").unwrap().routing.routes[0].port = second;
            let mut states = HashMap::from([("myapp".into(), pod.clone())]);
            verify_startup(&runtime, &mut states, &apps, dir.path(), true).await;
            let result = &states["myapp"];
            if second == Some(9000) {
                assert_eq!(result.status, AppStatus::Running);
                let saved = load_app_states(dir.path()).unwrap();
                assert_eq!(saved["myapp"].current_port, Some(51111));
                assert_eq!(saved["myapp"].current_routes[0].port, 51111);
                assert_eq!(saved["myapp"].current_routes[1].port, 52222);
            } else {
                assert_eq!(result.status, AppStatus::Failed);
                assert_eq!(result.current_routes[0].port, 54321);
                assert_eq!(result.current_routes[1].port, 54322);
            }
        }
        let routing = &mut apps.get_mut("myapp").unwrap().routing;
        routing.domain = None;
        for (entry, addr) in routing
            .routes
            .iter_mut()
            .zip(["[::1]:9001", "127.0.0.1:8001"])
        {
            entry.hostname = None;
            entry.listen = Some(addr.into());
        }
        let mut stale = HashMap::from([("myapp".into(), pod.clone())]);
        verify_startup(&runtime, &mut stale, &apps, dir.path(), true).await;
        assert_eq!(stale["myapp"].status, AppStatus::Failed);
        assert!(crate::reconcile::collect_running_app_routes(&stale, &apps).is_empty());

        for (route, addr) in pod
            .current_routes
            .iter_mut()
            .zip(["127.0.0.1:8001", "[0:0:0:0:0:0:0:1]:9001"])
        {
            route.hostname.clear();
            route.listen = Some(addr.into());
        }
        let mut states = HashMap::from([("myapp".into(), pod)]);
        verify_startup(&runtime, &mut states, &apps, dir.path(), true).await;
        let routes = crate::reconcile::collect_running_app_routes(&states, &apps);
        assert_eq!(routes.len(), 2);
        assert!(
            routes
                .iter()
                .all(|(_, _, r)| r.hostname.is_empty() && r.listen.is_some())
        );
        assert_eq!(routes[0].2.port, 51111);
        assert_eq!(routes[1].2.port, 52222);
        assert_eq!(starts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn pod_members_must_be_running_and_previews_never_restart() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pod.yaml");
        fs::write(
            &path,
            "metadata: {name: job-1}\nspec: {containers: [{name: queue}]}",
        )
        .unwrap();
        for (mode, expected) in [
            ("running", AppStatus::Running),
            ("exited", AppStatus::Failed),
        ] {
            let (runtime, starts) = mock_runtime(mode, "running").await;
            let mut pod = AppRuntimeState {
                status: AppStatus::Running,
                current_pod_name: Some("job-1".into()),
                current_manifest_path: Some(path.clone()),
                kind: Some("pod".into()),
                ..Default::default()
            };
            verify_app(&runtime, "job", &mut pod, None, true).await;
            assert_eq!(pod.status, expected);
            let mut preview = sample_preview_state();
            preview.container_id = boot_state().current_container_id;
            let mut previews = HashMap::from([("myapp:pr-99".into(), preview)]);
            verify_previews(&runtime, &mut previews, &configs(), dir.path()).await;
            assert_eq!(previews["myapp:pr-99"].status, AppStatus::Failed);
            assert_eq!(starts.load(Ordering::SeqCst), 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn replacement_is_private_atomic_and_preserves_apply_baseline() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("myapp.json");
        save_last_applied(dir.path(), "myapp", &sample_app_response()).unwrap();
        let original = dir.path().join("original");
        fs::hard_link(&path, &original).unwrap();
        let bytes = fs::read(&original).unwrap();
        save_app_state(dir.path(), "myapp", &sample_state()).unwrap();
        assert_eq!(fs::read(original).unwrap(), bytes);
        assert_ne!(fs::read(&path).unwrap(), bytes);
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            load_app_states(dir.path()).unwrap()["myapp"]
                .last_applied
                .is_some()
        );
        let blocked = dir.path().join("blocked");
        fs::create_dir(&blocked).unwrap();
        assert!(atomic_write(&blocked, "bad").is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn test_save_and_load_round_trip() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();
        let app_name = "myapp";
        let original = sample_state();

        save_app_state(state_dir, app_name, &original).expect("save should succeed");

        let loaded = load_app_states(state_dir).expect("load should succeed");
        assert!(
            loaded.contains_key(app_name),
            "app should be present after load"
        );

        let restored = &loaded[app_name];

        // Fields that are persisted
        assert_eq!(restored.current_tag, original.current_tag);
        assert_eq!(restored.previous_tag, original.previous_tag);
        assert_eq!(restored.current_container_id, original.current_container_id);
        assert_eq!(restored.current_port, original.current_port);

        // deployed_at: compare truncated to seconds due to sub-second precision differences.
        let orig_secs = original.deployed_at.map(|dt| dt.timestamp());
        let rest_secs = restored.deployed_at.map(|dt| dt.timestamp());
        assert_eq!(rest_secs, orig_secs);

        // Fields that are NOT persisted should be cleared/defaulted
        assert!(restored.previous_container_id.is_none());
        assert!(restored.deploy_id.is_none());

        // Status should be inferred from container_id presence
        assert_eq!(restored.status, AppStatus::Running);
    }

    // ── Nonexistent directory ─────────────────────────────────────────────────

    #[test]
    fn test_load_nonexistent_dir_returns_empty() {
        let dir = TempDir::new().unwrap();
        // Use a path that doesn't exist
        let state_dir = dir.path().join("nonexistent");

        let result = load_app_states(&state_dir).expect("should succeed even if dir missing");
        assert!(
            result.is_empty(),
            "should return empty map for nonexistent dir"
        );
    }

    // ── Invalid JSON skipped ──────────────────────────────────────────────────

    #[test]
    fn test_load_ignores_invalid_json() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();

        // Write a valid state file
        let good_state = sample_state();
        save_app_state(state_dir, "goodapp", &good_state).expect("save should succeed");

        // Write an invalid JSON file
        let bad_path = state_dir.join("badapp.json");
        let mut f = std::fs::File::create(&bad_path).unwrap();
        f.write_all(b"this is not valid json {{{").unwrap();

        let loaded = load_app_states(state_dir).expect("load should succeed despite bad file");

        // Good app should be present
        assert!(loaded.contains_key("goodapp"), "goodapp should be loaded");
        // Bad app should be absent (silently skipped)
        assert!(!loaded.contains_key("badapp"), "badapp should be skipped");
        assert_eq!(loaded.len(), 1, "only one app should be loaded");
    }

    // ── Save creates directory ────────────────────────────────────────────────

    #[test]
    fn test_save_creates_state_dir() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("state").join("sub");
        assert!(!state_dir.exists(), "dir should not exist yet");

        let state = sample_state();
        save_app_state(&state_dir, "app1", &state).expect("save should create dirs");

        assert!(state_dir.exists(), "save should have created the directory");
        assert!(
            state_dir.join("app1.json").exists(),
            "json file should exist"
        );
    }

    // ── Not-deployed state round-trip ─────────────────────────────────────────

    #[test]
    fn test_save_and_load_not_deployed_state() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();
        let app_name = "freshapp";
        let state = AppRuntimeState::default(); // NotDeployed, all None

        save_app_state(state_dir, app_name, &state).expect("save should succeed");

        let loaded = load_app_states(state_dir).expect("load should succeed");
        let restored = &loaded[app_name];

        assert_eq!(restored.status, AppStatus::NotDeployed);
        assert!(restored.current_tag.is_none());
        assert!(restored.current_container_id.is_none());
        assert!(restored.current_port.is_none());
    }

    // ── save_last_applied tests ──────────────────────────────────────────────

    fn sample_app_response() -> crate::api::AppResponse {
        use std::collections::HashMap as HM;
        crate::api::AppResponse {
            needs: Default::default(),
            name: "myapp".to_string(),
            image: "ghcr.io/org/myapp".to_string(),
            command: None,
            domain: "myapp.example.com".to_string(),
            listen: None,
            port: 8080,
            secret: None,
            env: HM::new(),
            resources: crate::config::ResourceConfig::default(),
            security: Default::default(),
            network: crate::config::NetworkConfig::default(),
            health: crate::config::HealthConfig::default(),
            deploy: crate::config::DeployConfig::default(),
            preview: None,
            volumes: Vec::new(),
            routes: Vec::new(),
            tls: None,
        }
    }

    #[test]
    fn test_save_last_applied_creates_file() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();
        let resp = sample_app_response();

        save_last_applied(state_dir, "myapp", &resp).expect("save should succeed");

        // File should exist.
        assert!(
            state_dir.join("myapp.json").exists(),
            "state file should be created"
        );

        // Load and verify last_applied is set.
        let loaded = load_app_states(state_dir).expect("load should succeed");
        let restored = &loaded["myapp"];
        assert!(
            restored.last_applied.is_some(),
            "last_applied should be set"
        );
        let last_applied_json = restored.last_applied.as_ref().unwrap();
        assert!(
            last_applied_json.contains("myapp.example.com"),
            "last_applied JSON should contain the domain"
        );
    }

    #[test]
    fn test_save_last_applied_preserves_existing_state() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();

        // First, save a runtime state.
        let state = sample_state();
        save_app_state(state_dir, "myapp", &state).expect("save should succeed");

        // Then, save last_applied (should merge, not overwrite).
        let resp = sample_app_response();
        save_last_applied(state_dir, "myapp", &resp).expect("save_last_applied should succeed");

        // Load and verify both runtime state and last_applied are present.
        let loaded = load_app_states(state_dir).expect("load should succeed");
        let restored = &loaded["myapp"];

        // Runtime state should be preserved.
        assert_eq!(restored.current_tag, Some("v1.2.3".to_string()));
        assert_eq!(
            restored.current_container_id,
            Some("abc123def456".to_string())
        );
        // last_applied should also be set.
        assert!(restored.last_applied.is_some());
    }

    // ── Reconcile routes tests ──────────────────────────────────────────────────

    /// Helper to start a mock Caddy server for testing reconcile_routes.
    /// Returns (port, mock_state) where mock_state tracks the routes.
    use crate::caddy::tests::start_mock_caddy as start_mock_caddy_for_reconcile;

    #[tokio::test]
    async fn test_reconcile_routes_skips_non_running_apps() {
        let (port, state) = start_mock_caddy_for_reconcile().await;
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        // Create app configs
        let mut app_configs = HashMap::new();
        app_configs.insert(
            "app1".to_string(),
            AppConfig {
                app: crate::config::AppInfo {
                    name: "app1".to_string(),
                    image: "nginx".to_string(),
                    secret: None,
                    command: None,
                },
                routing: crate::config::RoutingConfig {
                    domain: Some("app1.example.com".to_string()),
                    listen: None,
                    port: Some(80),
                    routes: vec![],
                    tls: None,
                },
                health: crate::config::HealthConfig::default(),
                deploy: crate::config::DeployConfig::default(),
                network: crate::config::NetworkConfig::default(),
                resources: crate::config::ResourceConfig::default(),
                security: Default::default(),
                env: HashMap::new(),
                env_file: None,
                preview: None,
                volumes: Vec::new(),
                needs: Default::default(),
            },
        );

        let mut states = HashMap::new();
        states.insert(
            "app1".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1".to_string()),
                current_port: Some(8080),
                ..Default::default()
            },
        );
        states.insert(
            "app2".to_string(),
            AppRuntimeState {
                status: AppStatus::Failed,
                current_tag: Some("v1".to_string()),
                current_port: Some(8081),
                ..Default::default()
            },
        );
        states.insert(
            "app3".to_string(),
            AppRuntimeState {
                status: AppStatus::Deploying,
                current_tag: Some("v1".to_string()),
                current_port: Some(8082),
                ..Default::default()
            },
        );

        // Reconcile
        reconcile_routes(&caddy, &states, &app_configs)
            .await
            .unwrap();

        // Verify only app1 route was created
        let map = state.lock().await;
        assert!(map.contains_key("slip-app1-0"), "app1 route should exist");
        assert!(
            !map.contains_key("slip-app2-0"),
            "app2 (Failed) should not have route"
        );
        assert!(
            !map.contains_key("slip-app3-0"),
            "app3 (Deploying) should not have route"
        );
    }

    #[tokio::test]
    async fn test_reconcile_routes_handles_missing_app_config() {
        let (port, state) = start_mock_caddy_for_reconcile().await;
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        // App configs only has app1
        let mut app_configs = HashMap::new();
        app_configs.insert(
            "app1".to_string(),
            AppConfig {
                app: crate::config::AppInfo {
                    name: "app1".to_string(),
                    image: "nginx".to_string(),
                    secret: None,
                    command: None,
                },
                routing: crate::config::RoutingConfig {
                    domain: Some("app1.example.com".to_string()),
                    listen: None,
                    port: Some(80),
                    routes: vec![],
                    tls: None,
                },
                health: crate::config::HealthConfig::default(),
                deploy: crate::config::DeployConfig::default(),
                network: crate::config::NetworkConfig::default(),
                resources: crate::config::ResourceConfig::default(),
                security: Default::default(),
                env: HashMap::new(),
                env_file: None,
                preview: None,
                volumes: Vec::new(),
                needs: Default::default(),
            },
        );

        // States have both app1 and app2 (app2 has no config)
        let mut states = HashMap::new();
        states.insert(
            "app1".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1".to_string()),
                current_port: Some(8080),
                ..Default::default()
            },
        );
        states.insert(
            "app2".to_string(),
            AppRuntimeState {
                status: AppStatus::Running,
                current_tag: Some("v1".to_string()),
                current_port: Some(8081),
                ..Default::default()
            },
        );

        // Reconcile should succeed, skipping app2
        reconcile_routes(&caddy, &states, &app_configs)
            .await
            .unwrap();

        // Verify only app1 route was created
        let map = state.lock().await;
        assert!(map.contains_key("slip-app1-0"), "app1 route should exist");
        assert!(
            !map.contains_key("slip-app2-0"),
            "app2 (no config) should not have route"
        );
    }

    // ── Preview state persistence ─────────────────────────────────────────────

    use crate::preview::PreviewState;

    fn sample_preview_state() -> PreviewState {
        PreviewState {
            preview_id: "pr-99".to_string(),
            app: "myapp".to_string(),
            sha: "deadbeef1234".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-preview-001".to_string()),
            pod_name: None,
            port: Some(49000),
            tag: Some("sha-deadbeef".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-99.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: Some("dep_transient_xyz".to_string()),
        }
    }

    #[test]
    fn test_preview_state_round_trip() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();
        let original = sample_preview_state();

        save_preview_state(state_dir, "myapp", "pr-99", &original)
            .expect("save_preview_state should succeed");

        // Verify the file was created at the expected path.
        assert!(
            state_dir
                .join("previews")
                .join("myapp")
                .join("pr-99.json")
                .exists(),
            "preview state file should exist"
        );

        let loaded = load_preview_states(state_dir);
        assert!(
            loaded.contains_key("myapp:pr-99"),
            "loaded map should contain 'myapp:pr-99'"
        );

        let restored = &loaded["myapp:pr-99"];

        assert_eq!(restored.preview_id, original.preview_id);
        assert_eq!(restored.app, original.app);
        assert_eq!(restored.sha, original.sha);
        assert_eq!(restored.container_id, original.container_id);
        assert_eq!(restored.port, original.port);
        assert_eq!(restored.tag, original.tag);
        assert_eq!(restored.domain, original.domain);

        // deploy_id is transient — must not survive the round-trip.
        assert!(
            restored.deploy_id.is_none(),
            "deploy_id should not be persisted"
        );

        // Status is inferred from container_id presence.
        assert_eq!(restored.status, AppStatus::Running);
    }

    #[test]
    fn test_load_preview_states_missing_dir() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path().join("does-not-exist");

        let loaded = load_preview_states(&state_dir);
        assert!(
            loaded.is_empty(),
            "should return empty map when previews dir is missing"
        );
    }

    #[test]
    fn test_delete_preview_state() {
        let dir = TempDir::new().unwrap();
        let state_dir = dir.path();
        let state = sample_preview_state();

        save_preview_state(state_dir, "myapp", "pr-99", &state).expect("save should succeed");

        let file = state_dir.join("previews").join("myapp").join("pr-99.json");
        assert!(file.exists(), "file should exist before delete");

        delete_preview_state(state_dir, "myapp", "pr-99").expect("delete should succeed");
        assert!(!file.exists(), "file should be gone after delete");

        // Deleting again should be idempotent (no error).
        delete_preview_state(state_dir, "myapp", "pr-99").expect("double delete should succeed");
    }

    #[test]
    fn test_save_preview_state_creates_dirs() {
        let dir = TempDir::new().unwrap();
        // Deeply nested state dir that doesn't exist yet.
        let state_dir = dir.path().join("deep").join("nested");
        let state = sample_preview_state();

        save_preview_state(&state_dir, "myapp", "pr-1", &state)
            .expect("should create all intermediate dirs");

        assert!(
            state_dir
                .join("previews")
                .join("myapp")
                .join("pr-1.json")
                .exists(),
            "file should be created even when parent dirs are missing"
        );
    }

    // ── reconcile_preview_routes tests ───────────────────────────────────────

    use crate::preview::PreviewState as PS;

    fn running_preview(app: &str, preview_id: &str, port: u16, domain: &str) -> PS {
        PS {
            preview_id: preview_id.to_string(),
            app: app.to_string(),
            sha: "sha".to_string(),
            status: AppStatus::Running,
            container_id: Some(format!("ctr-{preview_id}")),
            pod_name: None,
            port: Some(port),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some(domain.to_string()),
            manifest_path: None,
            deploy_id: None,
        }
    }

    #[tokio::test]
    async fn test_reconcile_preview_routes_reconciles_running_previews() {
        let (port, caddy_state) = start_mock_caddy_for_reconcile().await;
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        let preview_states: DashMap<String, PS> = DashMap::new();
        preview_states.insert(
            "myapp:pr-1".to_string(),
            running_preview("myapp", "pr-1", 54001, "pr-1.preview.example.com"),
        );
        preview_states.insert(
            "myapp:pr-2".to_string(),
            running_preview("myapp", "pr-2", 54002, "pr-2.preview.example.com"),
        );

        reconcile_preview_routes(&caddy, &preview_states)
            .await
            .unwrap();

        let map = caddy_state.lock().await;
        assert!(
            map.contains_key("slip-myapp-preview-pr-1-0"),
            "route for pr-1 should be reconciled"
        );
        assert!(
            map.contains_key("slip-myapp-preview-pr-2-0"),
            "route for pr-2 should be reconciled"
        );
    }

    #[tokio::test]
    async fn test_reconcile_preview_routes_skips_non_running() {
        let (port, caddy_state) = start_mock_caddy_for_reconcile().await;
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        let preview_states: DashMap<String, PS> = DashMap::new();

        // Running preview — should be reconciled.
        preview_states.insert(
            "myapp:pr-1".to_string(),
            running_preview("myapp", "pr-1", 54001, "pr-1.preview.example.com"),
        );

        // Failed preview — should NOT be reconciled.
        preview_states.insert(
            "myapp:pr-2".to_string(),
            PS {
                preview_id: "pr-2".to_string(),
                app: "myapp".to_string(),
                sha: "sha".to_string(),
                status: AppStatus::Failed,
                container_id: None,
                pod_name: None,
                port: Some(54002),
                tag: None,
                deployed_at: Utc::now(),
                expires_at: None,
                domain: Some("pr-2.preview.example.com".to_string()),
                manifest_path: None,
                deploy_id: None,
            },
        );

        reconcile_preview_routes(&caddy, &preview_states)
            .await
            .unwrap();

        let map = caddy_state.lock().await;
        assert!(
            map.contains_key("slip-myapp-preview-pr-1-0"),
            "running preview route should be reconciled"
        );
        assert!(
            !map.contains_key("slip-myapp-preview-pr-2-0"),
            "failed preview route should NOT be reconciled"
        );
    }

    #[tokio::test]
    async fn test_reconcile_preview_routes_empty_map_is_ok() {
        let (port, _caddy_state) = start_mock_caddy_for_reconcile().await;
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let caddy = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        caddy.bootstrap().await.unwrap();

        let preview_states: DashMap<String, PS> = DashMap::new();

        // Should succeed with no routes to reconcile.
        let result = reconcile_preview_routes(&caddy, &preview_states).await;
        assert!(result.is_ok(), "empty reconcile should succeed");
    }

    #[test]
    fn test_persisted_state_backward_compat_without_listen_and_round_trip_with_listen() {
        // Legacy state JSON without `listen` field must deserialize cleanly.
        let legacy_json = r#"{
            "current_tag": "v1.0.0",
            "previous_tag": null,
            "current_container_id": "cid-old",
            "current_port": 54321,
            "current_routes": [
                { "hostname": "legacy.example.com", "port": 54321 }
            ],
            "deployed_at": null
        }"#;
        let persisted: PersistedAppState =
            serde_json::from_str(legacy_json).expect("legacy JSON should deserialize");
        let runtime = AppRuntimeState::from(persisted);
        assert_eq!(runtime.current_routes.len(), 1);
        assert_eq!(runtime.current_routes[0].hostname, "legacy.example.com");
        assert!(runtime.current_routes[0].listen.is_none());
        assert_eq!(runtime.current_routes[0].port, 54321);

        // Round-trip loopback listen route state.
        let dir = TempDir::new().unwrap();
        let mut loopback_state = sample_state();
        loopback_state.current_routes = vec![RouteState {
            hostname: String::new(),
            listen: Some("127.0.0.1:14889".to_string()),
            port: 54321,
        }];
        save_app_state(dir.path(), "loopapp", &loopback_state).unwrap();
        let loaded = load_app_states(dir.path()).unwrap();
        let restored = &loaded["loopapp"];
        assert_eq!(restored.current_routes.len(), 1);
        assert_eq!(
            restored.current_routes[0].listen.as_deref(),
            Some("127.0.0.1:14889")
        );
        assert_eq!(restored.current_routes[0].port, 54321);
    }
}
