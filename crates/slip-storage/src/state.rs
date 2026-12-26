//! Store the last serving workload and configuration baseline as JSON.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use slip_core::AppStatus;
// ─── App runtime state
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteState {
    pub hostname: String,
    pub listen: Option<String>,
    pub port: u16,
}

/// Runtime state for a single deployed app (current/previous container, port, etc.).
#[derive(Debug, Clone, Default)]
pub struct AppRuntimeState {
    pub secret_revision: Option<slip_config::Revision>,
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
// ─── Persisted state shape ────────────────────────────────────────────────────

/// Subset of [`AppRuntimeState`] that gets persisted to JSON.
///
/// We deliberately omit fields that are not meaningful across restarts
/// (e.g. `previous_container_id`, `deploy_id`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedAppState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_revision: Option<slip_config::Revision>,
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
            secret_revision: s.secret_revision.clone(),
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
            secret_revision: p.secret_revision,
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
    app_response: &impl Serialize,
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
