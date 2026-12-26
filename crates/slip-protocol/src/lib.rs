//! Shared Slip HTTP contracts and deploy signing.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use slip_config::config::AppConfig;

pub mod diff;
mod signing;
pub use signing::compute_signature;

/// Preview-specific fields sent alongside a deploy request.
///
/// When present, the deploy creates an ephemeral preview environment instead
/// of updating the production deployment.
#[derive(Debug, Deserialize)]
pub struct PreviewRequestInfo {
    /// Unique preview identifier (e.g. "pr-42", "feature-foo").
    pub id: String,
    /// Git commit SHA for metadata / display purposes.
    pub sha: String,
}

/// Payload sent to `POST /v1/deploy`.
#[derive(Debug, Deserialize)]
pub struct DeployRequest {
    pub app: String,
    /// Image base (e.g., "ghcr.io/org/demo-stream"). Optional, server resolves
    /// from app config when omitted.
    #[serde(default)]
    pub image: Option<String>,
    pub tag: String,
    /// If present, this is a preview deploy rather than a production deploy.
    #[serde(default)]
    pub preview: Option<PreviewRequestInfo>,
    /// Optional per-container image overrides: container_name → full image reference.
    /// Values are full image references (e.g., "ghcr.io/org/dagster:v1.2.3").
    #[serde(default)]
    pub images: HashMap<String, String>,
}

/// Successful deploy response (202 Accepted).
#[derive(Debug, Serialize, Deserialize)]
pub struct DeployResponse {
    pub deploy_id: String,
    pub app: String,
    pub tag: String,
    pub status: String,
    /// Expected preview URL for preview deploys. `None` for production deploys.
    ///
    /// This is computed from config at request time as a hint. The actual URL
    /// becomes live after the background deploy task completes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
}

/// Error response body.
#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// Query parameters for `GET /v1/apps/{name}/logs`.
#[derive(Debug, Deserialize)]
pub struct LogsQueryParams {
    /// Duration string (e.g. "1h", "5m30s"), only show logs newer than this.
    #[serde(default)]
    pub since: Option<String>,
    /// Follow log output (stream new lines as they arrive). Default: false.
    #[serde(default)]
    pub follow: Option<bool>,
}

/// One NDJSON line in the logs stream.
#[derive(Debug, Serialize)]
pub struct LogEntry {
    /// RFC 3339 timestamp (or null if the runtime didn't provide one).
    pub ts: Option<String>,
    /// Container short ID or name.
    pub container: String,
    /// Stream name: "stdout", "stderr", or "console".
    pub stream: String,
    /// The log line (timestamp already stripped).
    pub line: String,
}

/// In-stream error event (NDJSON line).
#[derive(Debug, Serialize)]
pub struct LogStreamError {
    pub error: String,
    pub container: String,
}

/// Response for `GET /v1/status`.
///
/// Schema: `slip.status/v1`
#[derive(Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    /// Schema version tag.
    pub schema: String,
    /// Daemon name ("slipd").
    pub daemon: String,
    /// slipd version (from CARGO_PKG_VERSION).
    pub version: String,
    pub uptime_seconds: i64,
    /// "ok" or "error".
    pub caddy: String,
    /// "ok" or "error".
    pub runtime: String,
    /// Runtime backend name ("docker" or "podman").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_backend: Option<String>,
    /// Number of registered apps.
    pub app_count: usize,
    /// Last deploys summary (latest deploy per app).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub last_deploys: Vec<DeploySummary>,
    pub apps: HashMap<String, AppStatusResponse>,
}

/// Per-app status within a `StatusResponse`.
///
/// When queried for a specific app (`slip status <app>`), this is enriched
/// with health, routes, secrets, cert, and drift information.
#[derive(Debug, Serialize, Deserialize)]
pub struct AppStatusResponse {
    pub status: String,
    pub tag: Option<String>,
    pub deployed_at: Option<DateTime<Utc>>,
    pub container_id: Option<String>,
    pub port: Option<u16>,
    /// App kind: "container", "pod", or "worker".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Latest deploy ID for this app (from the deploy history cache).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deploy_id: Option<String>,
    /// How the latest deploy was triggered (from the deploy history cache).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub triggered_by: Option<String>,
    // ── Enriched fields (populated by `slip status <app>`) ──────────────────
    /// Container state from the runtime (e.g. "running", "exited").
    /// Populated by querying containers by `slip.app` label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_state: Option<String>,

    /// Health check config + last probe result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthStatus>,

    /// Last deploy summary (id, status, reason, timestamp).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_deploy: Option<DeploySummary>,

    /// Route hostnames registered in Caddy for this app.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteStatus>,

    /// Secret key names (never values).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,

    /// Certificate issuer for this app's domain(s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<CertStatus>,

    /// True when live server config differs from last `slip apply`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_drift: Option<bool>,
}

/// Health check status for an app.
#[derive(Debug, Serialize, Deserialize)]
pub struct HealthStatus {
    /// Configured health check path (None = no health check configured).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Number of retries configured.
    pub retries: u32,
    /// "healthy", "unhealthy", or "unknown" (not yet probed / no path configured).
    pub status: String,
    /// Timestamp of the last health probe, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check: Option<DateTime<Utc>>,
}

/// Deploy summary for status responses.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DeploySummary {
    pub deploy_id: String,
    pub app: String,
    pub tag: String,
    /// Deploy status string ("completed", "failed", "accepted", etc.).
    pub status: String,
    /// How the deploy was triggered: "webhook", "cli", or "rollback".
    pub triggered_by: String,
    pub started_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Route status for an app.
#[derive(Debug, Serialize, Deserialize)]
pub struct RouteStatus {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    pub port: u16,
}

/// Certificate status for an app's domain.
#[derive(Debug, Serialize, Deserialize)]
pub struct CertStatus {
    /// TLS issuer: "internal" (self-signed) or "acme" (Let's Encrypt).
    pub issuer: String,
    /// Certificate expiry (if known).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Request body for `POST /v1/tls/renew`.
#[derive(Debug, Deserialize)]
pub struct TlsRenewRequest {
    pub host: String,
    /// Restart Caddy as a retry if ratio-bump doesn't clear the stuck state.
    #[serde(default)]
    pub restart_caddy: bool,
}

/// Response for `POST /v1/tls/renew` (schema `slip.tls.renew/v1`).
#[derive(Debug, Serialize)]
pub struct TlsRenewResult {
    pub schema: &'static str,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_not_after: Option<String>,
    pub renewed: bool,
    pub restored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub elapsed_ms: u64,
}

/// Response for `GET /v1/deploys/:deploy_id`.
#[derive(Debug, Serialize)]
pub struct DeployStatusResponse {
    pub deploy_id: String,
    pub app: String,
    pub tag: String,
    pub status: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
}

/// Response for preview status endpoints.
#[derive(Debug, Serialize)]
pub struct PreviewStatusResponse {
    pub preview_id: String,
    pub app: String,
    pub sha: String,
    pub status: String,
    pub tag: Option<String>,
    pub domain: Option<String>,
    pub port: Option<u16>,
    pub deployed_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

// ─── Management API request/response types ─────────────────────────────────────

/// Deserialize a PATCH field with explicit-clear semantics:
/// - Key omitted from JSON -> `None` (preserve existing server value)
/// - Key set to `null` -> `Some(None)` (clear server value to `None`)
/// - Key set to value -> `Some(Some(v))` (replace server value)
fn deserialize_nullable<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(Some(Option::deserialize(deserializer)?))
}

/// Partial update payload for `[resources]` on `PATCH /v1/apps/{name}`.
///
/// Preserves omitted sibling fields while allowing explicit `null` to clear a
/// field (e.g. updating `pids_limit` never wipes unmanaged `memory`/`cpus`).
#[derive(Debug, Default, Deserialize)]
pub struct ResourcePatch {
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub memory: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub cpus: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub pids_limit: Option<Option<i64>>,
}

/// Request body for `POST /v1/apps`.
#[derive(Debug, Deserialize)]
pub struct CreateAppRequest {
    #[serde(default)]
    pub needs: std::collections::BTreeMap<String, slip_config::needs::Need>,
    pub name: String,
    pub image: String,
    /// Optional exec-form argv override.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    #[serde(default)]
    pub domain: Option<String>,
    /// Fixed loopback HTTP-only Caddy listener address (e.g. "127.0.0.1:14889").
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    pub secret: Option<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    pub resources: Option<slip_config::config::ResourceConfig>,
    /// Typed, downward-only container security hardening (`[security]`).
    #[serde(default)]
    pub security: Option<slip_config::config::AppSecurityConfig>,
    pub network: Option<slip_config::config::NetworkConfig>,
    pub health: Option<slip_config::config::HealthConfig>,
    pub deploy: Option<slip_config::config::DeployConfig>,
    pub preview: Option<slip_config::config::AppPreviewConfig>,
    /// Volume mounts for the app.
    #[serde(default)]
    pub volumes: Option<Vec<slip_config::config::VolumeConfig>>,
    /// Multi-route entries.
    #[serde(default)]
    pub routes: Option<Vec<slip_config::config::RouteEntry>>,
    /// Per-app routing TLS strategy override (None = inherit/classify).
    #[serde(default)]
    pub tls: Option<slip_config::config::TlsStrategy>,
}

/// Request body for `PATCH /v1/apps/{name}`.
#[derive(Debug, Deserialize)]
pub struct UpdateAppRequest {
    pub needs: Option<std::collections::BTreeMap<String, slip_config::needs::Need>>,
    pub image: Option<String>,
    /// Optional exec-form argv override (omitted = keep, `null` = clear, array = set).
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub command: Option<Option<Vec<String>>>,
    pub domain: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    pub port: Option<u16>,
    pub secret: Option<String>,
    pub env: Option<HashMap<String, String>>,
    pub resources: Option<ResourcePatch>,
    /// Typed, downward-only container security hardening (omitted = keep, `null` = clear, object = replace).
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub security: Option<Option<slip_config::config::AppSecurityConfig>>,
    pub network: Option<slip_config::config::NetworkConfig>,
    pub health: Option<slip_config::config::HealthConfig>,
    pub deploy: Option<slip_config::config::DeployUpdate>,
    pub preview: Option<slip_config::config::AppPreviewConfig>,
    /// Volume mounts for the app.
    #[serde(default)]
    pub volumes: Option<Vec<slip_config::config::VolumeConfig>>,
    /// Multi-route entries.
    #[serde(default)]
    pub routes: Option<Vec<slip_config::config::RouteEntry>>,
    /// Per-app routing TLS strategy override (None = inherit/classify).
    #[serde(default)]
    pub tls: Option<slip_config::config::TlsStrategy>,
}

/// Request body for `POST /v1/apps/{name}/rollback`.
#[derive(Debug, Deserialize, Serialize)]
pub struct RollbackRequest {
    /// Target tag to roll back to. If omitted, uses `previous_tag` from runtime state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSecretsRequest {
    pub secrets: Option<slip_config::secret_spec::SecretSpec>,
}

pub use slip_config::secret_spec::SecretCheck as CheckSecretsResponse;

/// Request body for `PUT /v1/apps/{name}/secrets`.
#[derive(Debug, Deserialize, Serialize)]
pub struct SetSecretsRequest {
    pub secrets: HashMap<String, String>,
}

/// Response for `PUT /v1/apps/{name}/secrets`, lists keys that were set.
#[derive(Debug, Serialize, Deserialize)]
pub struct SetSecretsResponse {
    pub set: Vec<String>,
}

/// Response for `GET /v1/apps/{name}/secrets`, key names only, never values.
#[derive(Debug, Serialize, Deserialize)]
pub struct SecretsListResponse {
    pub secrets: Vec<String>,
}

/// Response for `DELETE /v1/previews/{app}`, IDs of torn-down previews.
#[derive(Debug, Serialize, Deserialize)]
pub struct TeardownAllResponse {
    pub torn_down: Vec<String>,
}

/// Response for `GET /v1/apps` and `GET /v1/apps/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppResponse {
    #[serde(default)]
    pub needs: std::collections::BTreeMap<String, slip_config::needs::Need>,
    pub name: String,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub env: HashMap<String, String>,
    pub resources: slip_config::config::ResourceConfig,
    #[serde(
        default,
        skip_serializing_if = "slip_config::config::AppSecurityConfig::is_empty"
    )]
    pub security: slip_config::config::AppSecurityConfig,
    pub network: slip_config::config::NetworkConfig,
    pub health: slip_config::config::HealthConfig,
    pub deploy: slip_config::config::DeployConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<slip_config::config::AppPreviewConfig>,
    #[serde(default)]
    pub volumes: Vec<slip_config::config::VolumeConfig>,
    #[serde(default)]
    pub routes: Vec<slip_config::config::RouteEntry>,
    /// Per-app routing TLS strategy override (None = inherit/classify).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<slip_config::config::TlsStrategy>,
}

impl From<&AppConfig> for AppResponse {
    fn from(cfg: &AppConfig) -> Self {
        Self {
            needs: cfg.needs.clone(),
            name: cfg.app.name.clone(),
            image: cfg.app.image.clone(),
            command: cfg.app.command.clone(),
            domain: cfg.routing.domain.clone().unwrap_or_default(),
            listen: cfg.routing.listen.clone(),
            port: cfg.routing.port.unwrap_or(0),
            // Don't expose the secret in responses
            secret: None,
            env: cfg.env.clone(),
            resources: cfg.resources.clone(),
            security: cfg.security.clone(),
            network: cfg.network.clone(),
            health: cfg.health.clone(),
            deploy: cfg.deploy.clone(),
            preview: cfg.preview.clone(),
            volumes: cfg.volumes.clone(),
            routes: cfg.routing.routes.clone(),
            tls: cfg.routing.tls,
        }
    }
}

/// Response for `GET /v1/apps` (list).
#[derive(Debug, Serialize, Deserialize)]
pub struct AppListResponse {
    pub apps: Vec<AppResponse>,
}

// ─── Service API types (SLIP-106 Part 3) ──────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceCreateRequest {
    pub name: String,
    pub provider: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct ServiceResponse {
    pub schema: &'static str,
    pub name: String,
    pub provider: String,
    pub version: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
    /// Current persisted generation (non-secret operational integer).
    /// Present on single-GET responses; used by CLI `rm` for CAS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ServiceListResponse {
    pub schema: &'static str,
    pub services: Vec<ServiceSummaryResponse>,
}

#[derive(Debug, Serialize)]
pub struct ServiceSummaryResponse {
    pub name: String,
    pub provider: String,
    pub version: String,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ServiceDeleteResponse {
    pub schema: &'static str,
    pub removed: bool,
    pub retained: ServiceRetainedInfo,
    pub affected_apps: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ServiceRetainedInfo {
    pub data: bool,
    pub secrets: bool,
}

#[derive(Debug, Deserialize)]
pub struct ServiceDeleteQuery {
    pub generation: i64,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Serialize)]
pub struct ServiceErrorResponse {
    pub error: ServiceErrorBody,
}

#[derive(Debug, Serialize)]
pub struct ServiceErrorBody {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remedy: Option<String>,
}

/// Request body for `PUT /v1/apps/{name}/key`.
#[derive(Debug, Deserialize, Serialize)]
pub struct SetDeployKeyRequest {
    /// If `true`, rotates the key even if one already exists.
    /// If `false` (default), only creates a key if none exists.
    #[serde(default)]
    pub rotate: bool,
}

/// Response for `PUT /v1/apps/{name}/key`.
#[derive(Debug, Serialize, Deserialize)]
pub struct SetDeployKeyResponse {
    pub app: String,
    /// The deploy key. Present only when a new key was generated (create or
    /// rotate).  `None` when an existing key was left untouched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Whether the key was rotated (true) or newly created (false).
    pub rotated: bool,
    /// Human-readable message about what happened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Request body for `PUT /v1/registries/{url}`.
#[derive(Debug, Deserialize, Serialize)]
pub struct SetRegistryCredRequest {
    /// Username for the registry (optional, anonymous pull if absent).
    #[serde(default)]
    pub username: Option<String>,
    /// Password/token. Required (use `slip registry login` to set it).
    pub password: String,
}

/// Response for `PUT /v1/registries/{url}`.
///
/// Never echoes the password.
#[derive(Debug, Serialize, Deserialize)]
pub struct SetRegistryCredResponse {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// A registry entry as returned by `GET /v1/registries`.
///
/// `has_credential` is true if either a TOML-declared token OR a store
/// credential exists for the URL. Never includes the password/token.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryListResponse {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub has_credential: bool,
    /// "toml" if the credential comes from slip.toml, "store" if from
    /// `slip registry login`, "toml+store" if both (store wins at pull).
    pub credential_source: String,
}
