//! Persistent state for deployed apps — JSON file-based storage and startup reconciliation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::caddy::{CaddyClient, Route, RouteInfo};
use crate::config::AppConfig;
use crate::deploy::{AppRuntimeState, AppStatus, RouteState};
use crate::error::CaddyError;
use crate::preview::{PersistedPreviewState, PreviewState};
use crate::runtime::RuntimeBackend;

// ─── Persisted state shape ────────────────────────────────────────────────────

/// Subset of [`AppRuntimeState`] that gets persisted to JSON.
///
/// We deliberately omit fields that are not meaningful across restarts
/// (e.g. `previous_container_id`, `deploy_id`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedAppState {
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
        }
    }
}

impl From<PersistedAppState> for AppRuntimeState {
    fn from(p: PersistedAppState) -> Self {
        // Assume Running if we have a container ID or pod name; otherwise NotDeployed.
        let status = if p.current_container_id.is_some() || p.current_pod_name.is_some() {
            AppStatus::Running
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

/// Save an app's runtime state to `{state_dir}/{app_name}.json`.
///
/// Creates `state_dir` if it does not yet exist.
pub fn save_app_state(
    state_dir: &Path,
    app_name: &str,
    state: &AppRuntimeState,
) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(state_dir)?;

    let persisted = PersistedAppState::from(state);
    let json = serde_json::to_string_pretty(&persisted)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let path = state_dir.join(format!("{app_name}.json"));
    std::fs::write(path, json)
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
    std::fs::create_dir_all(state_dir)?;

    let path = state_dir.join(format!("{app_name}.json"));
    let last_applied_json = serde_json::to_string(app_response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    // Try to load and merge with existing state, or create fresh.
    let mut persisted: PersistedAppState = match std::fs::read_to_string(&path) {
        Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
        Err(_) => PersistedAppState {
            current_tag: None,
            previous_tag: None,
            current_container_id: None,
            current_port: None,
            current_routes: Vec::new(),
            deployed_at: None,
            current_pod_name: None,
            current_manifest_path: None,
            kind: None,
            last_applied: None,
        },
    };

    persisted.last_applied = Some(last_applied_json);

    let json = serde_json::to_string_pretty(&persisted)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(path, json)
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
    if !state_dir.exists() {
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

/// Verify that persisted containers still exist in the runtime.
///
/// For each app state that has a `current_container_id`, calls
/// [`RuntimeBackend::container_exists`]. If the container is gone, the state is
/// cleaned up and the status set to [`AppStatus::NotDeployed`].
pub async fn verify_containers(
    runtime: &dyn RuntimeBackend,
    states: HashMap<String, AppRuntimeState>,
) -> HashMap<String, AppRuntimeState> {
    let mut verified = HashMap::with_capacity(states.len());

    for (app_name, mut state) in states {
        // Pod-based apps: skip container existence check — pods are managed
        // differently (via `podman kube play`) and don't use container IDs.
        if state.current_pod_name.is_some() {
            tracing::info!(app = %app_name, "pod-based app, skipping container verification");
            verified.insert(app_name, state);
            continue;
        }

        match &state.current_container_id {
            None => {
                // Nothing to verify — keep as-is.
                verified.insert(app_name, state);
            }
            Some(container_id) => {
                match runtime.container_exists(container_id).await {
                    Ok(true) => {
                        tracing::info!(app = %app_name, container_id, "container verified running");
                        verified.insert(app_name, state);
                    }
                    Ok(false) => {
                        tracing::warn!(
                            app = %app_name,
                            container_id,
                            "container no longer exists, clearing state"
                        );
                        state.current_container_id = None;
                        state.current_port = None;
                        state.status = AppStatus::NotDeployed;
                        verified.insert(app_name, state);
                    }
                    Err(e) => {
                        // Docker error — don't clear state, it might be transient
                        tracing::warn!(
                            app = %app_name,
                            container_id,
                            error = %e,
                            "failed to verify container, keeping state"
                        );
                        verified.insert(app_name, state);
                    }
                }
            }
        }
    }

    verified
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
    let preview_dir = state_dir.join("previews").join(app_name);
    std::fs::create_dir_all(&preview_dir)?;

    let persisted = PersistedPreviewState::from(state);
    let json = serde_json::to_string_pretty(&persisted)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let path = preview_dir.join(format!("{preview_id}.json"));
    std::fs::write(path, json)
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
    async fn start_mock_caddy_for_reconcile() -> (
        u16,
        std::sync::Arc<tokio::sync::Mutex<HashMap<String, serde_json::Value>>>,
    ) {
        use axum::{
            Router,
            extract::State,
            http::StatusCode,
            routing::{get, post},
        };

        type MockState = std::sync::Arc<tokio::sync::Mutex<HashMap<String, serde_json::Value>>>;

        async fn mock_get_server(State(s): State<MockState>) -> StatusCode {
            let map = s.lock().await;
            if map.contains_key("__server__") {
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

        async fn mock_get_config(
            State(s): State<MockState>,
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
            State(s): State<MockState>,
            axum::Json(body): axum::Json<serde_json::Value>,
        ) -> StatusCode {
            if let Some(server) = body.pointer("/apps/http/servers/slip") {
                s.lock()
                    .await
                    .insert("__server__".to_string(), server.clone());
            }
            StatusCode::OK
        }

        let state: MockState = std::sync::Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let app = Router::new()
            .route("/config/", get(mock_get_config))
            .route("/load", post(mock_load_config))
            .route(
                "/config/apps/http/servers/slip",
                get(mock_get_server).post(mock_create_server),
            )
            .route(
                "/config/apps/http/servers/slip/routes",
                post(mock_add_route),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (port, state)
    }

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
