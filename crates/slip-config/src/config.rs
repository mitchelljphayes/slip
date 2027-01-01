//! Configuration types for slip.
//!
//! Daemon config loaded from `/etc/slip/slip.toml`.
//! App configs loaded from `/etc/slip/apps/*.toml`.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::ConfigError;

// ─── TLS strategy enum ────────────────────────────────────────────────────────

/// TLS strategy for a host (deploy-webhook domain or per-app route).
///
/// Maps 1:1 to the Caddy automation policy builder in the Caddy integration.
/// Wire format is kebab-case (`"internal"`, `"acme"`, `"cloudflare-dns01"`,
/// `"tailscale"`) — matching the existing config strings.
///
/// - `Internal` — Caddy local CA (self-signed). Works on tailnet/non-public
///   hosts; callers use `--insecure` or install the root CA.
/// - `Acme` — Caddy default ACME (HTTP-01 + TLS-ALPN-01) against Let's Encrypt.
///   Requires a public, reachable host + `acme_email`.
/// - `CloudflareDns01` — ACME DNS-01 via the `caddy-dns/cloudflare` plugin.
///   Requires the plugin compiled into Caddy + `{env.CF_API_TOKEN}` + email.
/// - `Tailscale` — Caddy's built-in `tls.get_certificate.tailscale` manager
///   (core, no plugin). Only valid for `*.ts.net` subjects. `tailscaled`
///   handles issuance + renewal; slip does not shell out or write PEM files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsStrategy {
    /// Caddy local CA (self-signed).
    Internal,
    /// ACME HTTP-01/TLS-ALPN-01 (Let's Encrypt, public host).
    Acme,
    /// ACME DNS-01 via Cloudflare (`caddy-dns/cloudflare` plugin required).
    CloudflareDns01,
    /// Caddy's built-in Tailscale certificate manager (`.ts.net` only).
    Tailscale,
}

impl TlsStrategy {
    /// Wire string for this strategy (matches the serde kebab-case form).
    pub fn as_str(&self) -> &'static str {
        match self {
            TlsStrategy::Internal => "internal",
            TlsStrategy::Acme => "acme",
            TlsStrategy::CloudflareDns01 => "cloudflare-dns01",
            TlsStrategy::Tailscale => "tailscale",
        }
    }
}

impl std::fmt::Display for TlsStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TlsStrategy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "internal" => Ok(TlsStrategy::Internal),
            "acme" => Ok(TlsStrategy::Acme),
            "cloudflare-dns01" => Ok(TlsStrategy::CloudflareDns01),
            "tailscale" => Ok(TlsStrategy::Tailscale),
            other => Err(format!(
                "unknown TLS strategy '{other}' — valid: internal, acme, cloudflare-dns01, tailscale"
            )),
        }
    }
}

// ─── TLD allowlist for auto-internal classification ───────────────────────────

/// Conservative TLD allowlist for auto-internal classification.
///
/// A host whose last label matches one of these suffixes is classified
/// as "non-public" and gets an `internal` CA policy when no explicit `tls`
/// is configured. `.ts.net` is **deliberately excluded** — those hosts
/// use Caddy's built-in Tailscale certificate manager, not internal CA.
///
/// Per best-practices Q3: RFC 6761 reserved + ICANN `.internal` + common
/// home/lab TLDs. An operator can always override with explicit `tls`.
pub const NON_PUBLIC_TLDS: &[&str] = &[
    ".test",
    ".example",
    ".invalid",
    ".localhost",
    ".internal",
    ".local",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
];

/// True if `host` ends in `.ts.net` (after stripping a leading `*.` if present).
///
/// Used to gate the `tailscale` strategy (only valid for `.ts.net` subjects)
/// and to exclude `.ts.net` from auto-internal classification.
pub fn is_ts_net_host(host: &str) -> bool {
    let h = host.strip_prefix("*.").unwrap_or(host);
    h.ends_with(".ts.net") || h == "ts.net"
}

// ─── Custom duration deserializer ────────────────────────────────────────────

/// Deserializes a human-readable duration string like "2s", "30s", "10s" into
/// `std::time::Duration`.
mod duration_serde {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        parse_duration(&s).map_err(serde::de::Error::custom)
    }

    pub fn serialize<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::format_duration(duration))
    }

    pub(super) fn parse_duration(s: &str) -> Result<Duration, String> {
        let s = s.trim();
        if let Some(rest) = s.strip_suffix("ms") {
            let millis: u64 = rest
                .trim()
                .parse()
                .map_err(|_| format!("invalid duration: '{s}'"))?;
            return Ok(Duration::from_millis(millis));
        }
        if let Some(rest) = s.strip_suffix('s') {
            let secs: f64 = rest
                .trim()
                .parse()
                .map_err(|_| format!("invalid duration: '{s}'"))?;
            return Ok(Duration::from_secs_f64(secs));
        }
        if let Some(rest) = s.strip_suffix('m') {
            let mins: u64 = rest
                .trim()
                .parse()
                .map_err(|_| format!("invalid duration: '{s}'"))?;
            return Ok(Duration::from_secs(mins * 60));
        }
        if let Some(rest) = s.strip_suffix('h') {
            let hours: u64 = rest
                .trim()
                .parse()
                .map_err(|_| format!("invalid duration: '{s}'"))?;
            return Ok(Duration::from_secs(hours * 3600));
        }
        Err(format!(
            "invalid duration '{s}': expected suffix 'ms', 's', 'm', or 'h'"
        ))
    }
}

/// Serde helpers for `Option<Duration>` — accepts `"10m"` or absent/null.
mod duration_serde_option {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
    where
        D: Deserializer<'de>,
    {
        // If the field is absent or null, return None.
        let s = Option::<String>::deserialize(deserializer)?;
        match s {
            None => Ok(None),
            Some(s) => {
                let dur =
                    super::duration_serde::parse_duration(&s).map_err(serde::de::Error::custom)?;
                Ok(Some(dur))
            }
        }
    }

    pub fn serialize<S>(duration: &Option<Duration>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match duration {
            None => serializer.serialize_none(),
            Some(dur) => serializer.serialize_some(&super::format_duration(dur)),
        }
    }
}

/// Formats a `Duration` in the canonical wire form accepted by `parse_duration`.
///
/// Whole seconds render as `"30s"`; anything with a sub-second remainder renders
/// as milliseconds (`"1500ms"`), which keeps the output integral and lossless at
/// the millisecond granularity the duration grammar supports. Sub-millisecond
/// remainders are truncated — they cannot be expressed in config either.
///
/// This is the inverse of `parse_duration`, so every value slip emits over the
/// API or writes to TOML parses back to the same `Duration`.
pub fn format_duration(duration: &Duration) -> String {
    if duration.subsec_nanos() == 0 {
        format!("{}s", duration.as_secs())
    } else {
        format!("{}ms", duration.as_millis())
    }
}

// ─── Default value helpers ────────────────────────────────────────────────────

fn default_listen() -> SocketAddr {
    "0.0.0.0:7890".parse().expect("valid default listen addr")
}

fn default_caddy_admin_api() -> String {
    "http://localhost:2019".to_owned()
}

fn default_storage_path() -> PathBuf {
    PathBuf::from("/var/lib/slip")
}

fn default_health_interval() -> Duration {
    Duration::from_secs(2)
}

fn default_health_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_health_retries() -> u32 {
    5
}

fn default_health_start_period() -> Duration {
    Duration::from_secs(10)
}

fn default_deploy_strategy() -> String {
    "blue-green".to_owned()
}

fn default_drain_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_deploy_timeout() -> Duration {
    Duration::from_secs(600)
}

/// Default timeout for a one-shot pre-swap hook (5 minutes).
pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(300);

fn default_hook_timeout() -> Duration {
    DEFAULT_HOOK_TIMEOUT
}

fn default_network_name() -> String {
    "slip".to_owned()
}

fn default_deploy_tls() -> TlsStrategy {
    TlsStrategy::Acme
}

fn default_env() -> HashMap<String, String> {
    HashMap::new()
}

// ─── Daemon / server config ───────────────────────────────────────────────────

/// Server-level preview deployment configuration.
///
/// Provides defaults and caps for all preview deployments on this daemon.
/// Apps may override the domain via [`AppPreviewConfig`].
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerPreviewConfig {
    /// Wildcard base domain for preview subdomains.
    ///
    /// Each preview is served at `{preview_id}.{domain}`.
    /// Example: `"preview.example.com"` → preview URL `"pr-42.preview.example.com"`.
    pub domain: String,
    /// Maximum concurrent previews per app (server-level default).
    pub max_per_app: Option<u32>,
    /// Default TTL for previews as a duration string (e.g. "1h", "24h", "7d").
    ///
    /// Stored as `String` because TOML doesn't natively support `std::time::Duration`.
    /// Parse with the duration helpers in `repo_config.rs` when needed.
    pub default_ttl: Option<String>,
    /// Maximum memory for preview containers (server-level cap).
    ///
    /// Expressed as a Docker-style size string (e.g. "512m", "1g").
    pub max_memory: Option<String>,
    /// Maximum CPU allocation for preview containers (server-level cap).
    ///
    /// Expressed as a fractional string (e.g. "0.5", "1.0").
    pub max_cpus: Option<String>,
}

/// Server-level deploy configuration.
///
/// Provides defaults for all deployments on this daemon.
/// Apps may override the timeout via [`DeployConfig::timeout`].
///
/// The `domain` and `tls` fields control the deploy-webhook ingress that slipd
/// registers in Caddy on startup (see [`CaddyClient::bootstrap_deploy`]).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerDeployConfig {
    /// Maximum time a production deploy is allowed to run before being killed.
    #[serde(default = "default_deploy_timeout", with = "duration_serde")]
    pub timeout: Duration,
    /// Maximum time a preview deploy is allowed to run before being killed.
    #[serde(default = "default_deploy_timeout", with = "duration_serde")]
    pub preview_timeout: Duration,
    /// Public domain for the deploy webhook (e.g. "deploy.example.com").
    ///
    /// When set, slipd registers a Caddy route + TLS policy on bootstrap.
    /// When absent, no deploy-webhook route is created (backwards compatible).
    #[serde(default)]
    pub domain: Option<String>,
    /// TLS strategy for the deploy webhook domain.
    ///
    /// Defaults to `acme` (HTTP-01/TLS-ALPN-01), which yields a publicly
    /// trusted certificate so CI runners can call the webhook without
    /// disabling verification. It requires the domain to resolve to this host
    /// and ports 80/443 to be reachable from the internet; issuance fails on
    /// hosts that are not publicly reachable.
    ///
    /// Other strategies, for hosts where `acme` cannot work:
    /// `cloudflare-dns01` (DNS-01 via `caddy-dns/cloudflare` — publicly
    /// trusted without inbound reachability), `tailscale` (built-in manager,
    /// `.ts.net` only — publicly trusted, reachable only on the tailnet), and
    /// `internal` (Caddy local CA, self-signed — callers must trust the local
    /// CA or pass `--insecure`).
    #[serde(default = "default_deploy_tls")]
    pub tls: TlsStrategy,
}

impl Default for ServerDeployConfig {
    fn default() -> Self {
        Self {
            timeout: default_deploy_timeout(),
            preview_timeout: default_deploy_timeout(),
            domain: None,
            tls: default_deploy_tls(),
        }
    }
}

/// Top-level daemon configuration (`slip.toml`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SlipConfig {
    #[serde(default)]
    pub providers: Providers,
    pub server: ServerConfig,
    #[serde(default)]
    pub caddy: CaddyConfig,
    pub auth: AuthConfig,
    #[serde(default)]
    pub registries: RegistriesConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    /// Optional server-level preview configuration.
    #[serde(default)]
    pub preview: Option<ServerPreviewConfig>,
    /// Optional server-level deploy configuration.
    #[serde(default)]
    pub deploy: Option<ServerDeployConfig>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Providers {
    #[serde(default, rename = "1password")]
    pub onepassword: OnePassword,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OnePassword {
    #[serde(default)]
    pub apps: BTreeMap<String, EnvironmentBinding>,
    #[serde(default)]
    pub previews: BTreeMap<String, EnvironmentBinding>,
}

/// Only the daemon config can grant an app access to an Environment.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentBinding {
    pub environment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "required_keys"
    )]
    pub keys: Vec<String>,
}

fn required_keys<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let keys = Vec::<String>::deserialize(d)?;
    if keys.is_empty() {
        return Err(serde::de::Error::custom(
            "omit keys to load the entire Environment",
        ));
    }
    Ok(keys)
}

impl EnvironmentBinding {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.credential.as_ref().is_some_and(|name| {
            !name.starts_with("op-")
                || !(4..=255).contains(&name.len())
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        }) {
            return Err(ConfigError::Internal(
                "use a systemd credential ID like op-web, not a path or token".into(),
            ));
        }
        if self.alias.as_ref().is_some_and(|name| {
            name.trim().is_empty() || name.trim() != name || name.chars().any(char::is_control)
        }) {
            return Err(ConfigError::Internal(
                "invalid 1Password environment alias".into(),
            ));
        }
        if self.environment.len() != 26
            || !self
                .environment
                .bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
        {
            return Err(ConfigError::Internal(
                "use the 26-character 1Password Environment ID, not its name".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for key in &self.keys {
            if !seen.insert(key) || !crate::secret_spec::valid_key(key) {
                return Err(ConfigError::Internal(
                    "invalid, duplicate or reserved 1Password key".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Container runtime backend settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuntimeConfig {
    /// Which runtime backend to use: "docker", "podman", or "auto" (default).
    #[serde(default = "default_runtime_backend")]
    pub backend: String,
}

fn default_runtime_backend() -> String {
    "auto".to_string()
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            backend: default_runtime_backend(),
        }
    }
}

/// HTTP server settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
        }
    }
}

/// Caddy reverse-proxy settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CaddyConfig {
    #[serde(default = "default_caddy_admin_api")]
    pub admin_api: String,
    /// Optional ACME contact email, applied to any `acme`/`cloudflare-dns01`
    /// issuer policy that does not carry its own email. Falls back to
    /// `[caddy.tls].email` if this is absent.
    ///
    /// Required (here or via fallback) when an `acme` or `cloudflare-dns01`
    /// strategy is used. `internal` and `tailscale` strategies never need it.
    #[serde(default)]
    pub acme_email: Option<String>,
    /// Optional ACME CA URL override (e.g. Let's Encrypt staging directory).
    /// Defaults to the production Let's Encrypt directory when absent.
    #[serde(default)]
    pub acme_ca: Option<String>,
    /// Optional TLS configuration for wildcard certificates (e.g., for preview deployments).
    #[serde(default)]
    pub tls: Option<CaddyTlsConfig>,
    /// Reconcile loop configuration (`[caddy.reconcile]`).
    #[serde(default)]
    pub reconcile: ReconcileConfig,
}

/// TLS configuration for Caddy to obtain wildcard certificates via DNS challenge.
///
/// This is used for preview deployments that need wildcard certificates
/// (e.g., `*.preview.example.com`) which require DNS-01 challenge validation.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CaddyTlsConfig {
    /// Email address for Let's Encrypt account registration.
    pub email: String,
    /// DNS provider module name (e.g., "cloudflare", "route53", "digitalocean").
    pub dns_provider: String,
    /// Provider-specific configuration as a TOML table.
    ///
    /// Values should use Caddy's `{env.VAR_NAME}` syntax to reference environment
    /// variables. For example, Cloudflare requires:
    /// ```toml
    /// [caddy.tls.dns_provider_config]
    /// api_token = "{env.CLOUDFLARE_API_TOKEN}"
    /// ```
    pub dns_provider_config: Option<toml::value::Table>,
    /// DNS propagation delay before attempting certificate issuance.
    ///
    /// Expressed as a duration string (e.g., "2m", "30s"). Defaults to "2m".
    #[serde(default = "default_propagation_delay")]
    pub propagation_delay: String,
    /// Use Let's Encrypt staging environment for testing.
    ///
    /// Staging certificates are not trusted by browsers but have no rate limits.
    /// Defaults to `false`.
    #[serde(default)]
    pub staging: bool,
}

/// Caddy reconcile loop configuration (`[caddy.reconcile]`).
///
/// Controls the background safety-net loop that re-applies slip-owned Caddy
/// state (slip HTTP server, app routes, deploy-webhook route, TLS policies)
/// on a fixed interval. The loop self-heals routes after a Caddy restart,
/// reload, or missed webhook. It is **not** the primary update path — deploys
/// still push routes immediately via the webhook handler.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ReconcileConfig {
    /// Interval between reconcile ticks.
    ///
    /// Expressed as a duration string (e.g. "45s", "1m"). Defaults to "45s".
    /// Must be at least 1s; smaller values are rejected at load time.
    #[serde(default = "default_reconcile_interval", with = "duration_serde")]
    pub interval: Duration,
}

fn default_reconcile_interval() -> Duration {
    Duration::from_secs(45)
}

impl Default for ReconcileConfig {
    fn default() -> Self {
        Self {
            interval: default_reconcile_interval(),
        }
    }
}

fn default_propagation_delay() -> String {
    "2m".to_owned()
}

impl Default for CaddyConfig {
    fn default() -> Self {
        Self {
            admin_api: default_caddy_admin_api(),
            acme_email: None,
            acme_ca: None,
            tls: None,
            reconcile: ReconcileConfig::default(),
        }
    }
}

/// Authentication settings (shared HMAC secret).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AuthConfig {
    pub secret: String,
}

/// A named container registry entry in `[registries.<name>]`.
///
/// `url` is a registry host (optionally `:port`), no scheme, no trailing
/// slash, no path components — see [`normalize_registry_url`]. `username` is
/// optional (anonymous pull if absent). `token` is an env-ref like
/// `"${GHCR_TOKEN}"` or a literal, resolved at load time via
/// [`resolve_env_vars`]. The preferred path is `slip registry login` (writes
/// to the daemon credential store); a TOML `token` is the bootstrap fallback.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RegistryEntry {
    pub url: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
}

/// Container registry settings — a named map of registries.
///
/// Replaces the old single-`ghcr_token` `[registry]` table (hard-migrated in
/// SLIP-105). An empty map (no `[registries]` table) is valid — it means
/// anonymous pulls. See [`RegistryEntry`] for per-entry semantics.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RegistriesConfig {
    /// Named registry entries, keyed by the `<name>` in `[registries.<name>]`.
    ///
    /// `#[serde(flatten)]` so the TOML shape is `[registries.ghcr]` directly
    /// (not `[registries.registries.ghcr]`).
    #[serde(flatten)]
    pub registries: std::collections::BTreeMap<String, RegistryEntry>,
}

/// Normalize a registry URL for storage / matching.
///
/// Strips a leading `https?://` and any trailing `/`. Rejects URLs that
/// contain a path component after the host (registries are host[:port] only —
/// per-image path matching is done at pull time against the image ref, not
/// the registry URL). Lowercases the result so registry hosts compare
/// case-insensitively (Docker convention: `GHCR.io` and `ghcr.io` are the same
/// registry). The port is preserved as written (ports are numeric → already
/// case-insensitive).
pub fn normalize_registry_url(url: &str) -> Result<String, ConfigError> {
    let stripped = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let trimmed = stripped.trim_end_matches('/');
    if trimmed.contains('/') {
        return Err(ConfigError::Internal(format!(
            "registry url '{url}' must be host[:port] only — \
             path components are not allowed (use the image ref for namespacing). \
             See `slip registry login --help`."
        )));
    }
    if trimmed.is_empty() {
        return Err(ConfigError::Internal(format!(
            "registry url '{url}' is empty after normalization"
        )));
    }
    // Lowercase for Docker-parity case-insensitive host matching.
    Ok(trimmed.to_lowercase())
}

/// Persistent storage path.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StorageConfig {
    #[serde(default = "default_storage_path")]
    pub path: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: default_storage_path(),
        }
    }
}

// ─── Per-app config ───────────────────────────────────────────────────────────

/// Per-app override for preview deployment settings.
///
/// When present in an app's `apps/<name>.toml`, these values take precedence
/// over the corresponding server-level [`ServerPreviewConfig`] defaults.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppPreviewConfig {
    /// App-specific preview base domain (overrides server-level `preview.domain`).
    pub domain: Option<String>,
    /// Maximum concurrent previews for this app (overrides `preview.max_per_app`).
    pub max: Option<u32>,
}

/// A host-path volume mount for a container or pod.
///
/// The **server config** (`apps/<name>.toml`) provides the `host_path` — where
/// on the host filesystem the data lives.  The **repo config** (`slip.toml`)
/// declares the `mount_path` and `read_only` — what the app needs.  The merge
/// matches volumes by `mount_path`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VolumeConfig {
    /// Absolute path on the host filesystem.
    pub host_path: String,
    /// Absolute path inside the container.
    pub mount_path: String,
    /// Mount the volume read-only inside the container.
    #[serde(default)]
    pub read_only: bool,
}

/// Typed, downward-only container security hardening (`[security]`).
///
/// Every field can only restrict privileges, never escalate them.
/// Deliberately omits `privileged`, `cap_add`, and `network_mode: host`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AppSecurityConfig {
    /// Non-root user (`user[:group]` or `uid[:gid]`, e.g. `"1000:1000"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Mount the container root filesystem read-only.
    #[serde(default)]
    pub read_only: bool,
    /// Set `no-new-privileges:true` on the container.
    #[serde(default)]
    pub no_new_privileges: bool,
    /// Linux capabilities to drop (e.g. `["ALL"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cap_drop: Vec<String>,
    /// Tmpfs mounts in `<target>` or `<target>:<options>` form
    /// (e.g. `"/tmp:rw,nosuid,nodev,size=128m,uid=1000,gid=1000"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tmpfs: Vec<String>,
}

impl AppSecurityConfig {
    /// Returns `true` when no security hardening fields are set.
    pub fn is_empty(&self) -> bool {
        self.user.is_none()
            && !self.read_only
            && !self.no_new_privileges
            && self.cap_drop.is_empty()
            && self.tmpfs.is_empty()
    }
}

/// Per-application configuration loaded from `apps/<name>.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppConfig {
    pub app: AppInfo,
    #[serde(default)]
    pub routing: RoutingConfig,
    pub health: HealthConfig,
    pub deploy: DeployConfig,
    #[serde(default = "default_env")]
    pub env: HashMap<String, String>,
    pub env_file: Option<EnvFileConfig>,
    #[serde(default)]
    pub resources: ResourceConfig,
    /// Typed, downward-only container security hardening (`[security]`).
    #[serde(default, skip_serializing_if = "AppSecurityConfig::is_empty")]
    pub security: AppSecurityConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    /// Optional per-app preview configuration.
    #[serde(default)]
    pub preview: Option<AppPreviewConfig>,
    /// Host-path volume mounts for this app.
    #[serde(default)]
    pub volumes: Vec<VolumeConfig>,
    /// Service-need bindings (`[needs.<alias>]`). Server config is authoritative
    /// per alias (see `merge.rs`); the repo may declare needs that are merged
    /// key-by-key. An empty map (no `[needs]` table) is valid.
    #[serde(default)]
    pub needs: BTreeMap<String, crate::needs::Need>,
}

/// Basic application identity.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppInfo {
    pub name: String,
    pub image: String,
    pub secret: Option<String>,
    /// Optional exec-form argv override (e.g. `["node", "dist/jobs.cjs"]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
}

/// A single route entry in the server-side routing config.
///
/// Each route specifies either a `hostname` (served over `:443` on the `slip`
/// Caddy server) or a fixed loopback `listen` address (served as plaintext HTTP
/// on a dedicated `slip-listen-*` Caddy server). They are mutually exclusive.
/// The `port` is optional because the repo config may provide it instead.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct RouteEntry {
    /// Hostname/domain for this route (e.g. "api.example.com").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Fixed loopback HTTP-only Caddy listener address (e.g. "127.0.0.1:14889").
    /// Mutually exclusive with `hostname` and `tls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    /// Port to route to. If `None`, the port comes from the repo config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Explicit TLS strategy override for this route's hostname.
    ///
    /// When `None`, the route inherits the auto-internal classification
    /// (non-public TLD/IP literal → `internal`; public host → Caddy's
    /// default automatic HTTPS, untouched). When `Some`, the explicit
    /// strategy wins over classification. Cannot be set on a `listen` route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsStrategy>,
}

/// HTTP routing configuration.
///
/// For HTTP apps (kind = "container" or "pod"), either `domain`/`port` (single
/// `:443` route), `listen`/`port` (single loopback HTTP listener), or `routes`
/// (multi-route) must be configured.
/// For worker apps (kind = "worker"), all fields are absent.
///
/// When `routes` is non-empty, it takes precedence over flat `domain`/`listen`/`port`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RoutingConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Fixed loopback HTTP-only Caddy listener address (e.g. "127.0.0.1:14889").
    /// Mutually exclusive with `domain` and `tls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Multiple routes for this app. Each entry has a hostname or listen address
    /// and optional port. When non-empty, takes precedence over flat fields.
    #[serde(default)]
    pub routes: Vec<RouteEntry>,
    /// Explicit TLS strategy override applied to all routes in this config.
    ///
    /// When `Some`, this strategy is applied to every route's hostname unless
    /// an individual `RouteEntry.tls` overrides it. When `None`, each route
    /// falls through to auto-internal classification (absent TLS logic).
    /// Cannot be set when loopback `listen` routes are configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsStrategy>,
}

impl RoutingConfig {
    /// Returns the effective routes for this config.
    ///
    /// If `routes` is non-empty, returns it directly.
    /// Otherwise, if `domain` or `listen` is set, returns a single `RouteEntry`.
    /// Otherwise returns an empty vec (worker app).
    pub fn effective_routes(&self) -> Vec<RouteEntry> {
        if !self.routes.is_empty() {
            return self.routes.clone();
        }
        let domain = self.domain.as_ref().filter(|d| !d.is_empty()).cloned();
        let listen = self.listen.as_ref().filter(|l| !l.is_empty()).cloned();
        if domain.is_some() || listen.is_some() {
            vec![RouteEntry {
                hostname: domain,
                listen,
                port: self.port,
                tls: self.tls,
            }]
        } else {
            vec![]
        }
    }
}

/// Parse and validate a loopback HTTP listener address (`routing.listen`).
///
/// Only loopback IP literals (`127.0.0.0/8` or `::1`) with a non-zero port are
/// permitted. Public IPs, wildcard binds (`0.0.0.0:*`, `:*`), hostnames, and
/// port 0 are rejected so plaintext HTTP is never exposed on public interfaces.
pub fn parse_loopback_listen_addr(listen: &str) -> Result<SocketAddr, ConfigError> {
    let addr: SocketAddr = listen.parse().map_err(|_| {
        ConfigError::Internal(format!(
            "invalid routing.listen '{listen}' — must be a loopback IP:port \
             (e.g. \"127.0.0.1:14889\" or \"[::1]:14889\")"
        ))
    })?;
    if !addr.ip().is_loopback() {
        return Err(ConfigError::Internal(format!(
            "routing.listen '{listen}' is not a loopback address — \
             only loopback listeners (127.0.0.0/8 or ::1) are allowed \
             to avoid exposing plaintext HTTP on public interfaces; \
             use e.g. \"127.0.0.1:{}\"",
            addr.port()
        )));
    }
    if addr.port() == 0 {
        return Err(ConfigError::Internal(format!(
            "routing.listen '{listen}' must specify a non-zero port \
             (e.g. \"127.0.0.1:14889\")"
        )));
    }
    Ok(addr)
}

/// Validate routing configuration for a single app (fail-closed).
///
/// Enforces:
/// - `domain`/`hostname` and `listen` are mutually exclusive.
/// - `listen` must be a valid loopback `SocketAddr` with a non-zero port.
/// - `tls` cannot be set on a `listen` route (loopback listeners are HTTP-only).
/// - Each `[[routing.routes]]` entry must specify either `hostname` or `listen`.
/// - No duplicate `listen` addresses within the same app.
pub fn validate_app_routing(app_name: &str, routing: &RoutingConfig) -> Result<(), ConfigError> {
    let flat_domain = routing.domain.as_deref().filter(|d| !d.is_empty());
    let flat_listen = routing.listen.as_deref();

    if let Some(listen) = flat_listen {
        parse_loopback_listen_addr(listen)?;
        if flat_domain.is_some() {
            return Err(ConfigError::Internal(format!(
                "app '{app_name}': routing.domain and routing.listen are mutually exclusive — \
                 set either domain or listen (or use [[routing.routes]])"
            )));
        }
        if routing.tls.is_some() {
            return Err(ConfigError::Internal(format!(
                "app '{app_name}': routing.tls cannot be set on a loopback listen route ('{listen}') — \
                 loopback listeners serve plaintext HTTP with automatic_https disabled; \
                 remove tls or use routing.domain instead"
            )));
        }
    }

    if !routing.routes.is_empty() {
        let mut seen_listens = std::collections::HashSet::new();
        for (i, route) in routing.routes.iter().enumerate() {
            if route.hostname.as_deref() == Some("") {
                return Err(ConfigError::Internal(format!(
                    "app '{app_name}': routing.routes[{i}].hostname cannot be empty — \
                     set a non-empty hostname or use listen instead"
                )));
            }
            let has_host = route.hostname.as_deref().is_some_and(|h| !h.is_empty());
            let has_listen = route.listen.is_some();

            if has_host && has_listen {
                return Err(ConfigError::Internal(format!(
                    "app '{app_name}': routing.routes[{i}] sets both hostname and listen — \
                     they are mutually exclusive"
                )));
            }
            if !has_host && !has_listen {
                return Err(ConfigError::Internal(format!(
                    "app '{app_name}': routing.routes[{i}] must set either hostname or listen"
                )));
            }
            if let Some(ref listen) = route.listen {
                let addr = parse_loopback_listen_addr(listen)?;
                if route.tls.is_some() || routing.tls.is_some() {
                    return Err(ConfigError::Internal(format!(
                        "app '{app_name}': tls cannot be set on loopback listen route \
                         routing.routes[{i}] ('{listen}') — loopback listeners serve plaintext HTTP; \
                         remove tls (or set tls only on individual hostname routes)"
                    )));
                }
                if !seen_listens.insert(addr) {
                    return Err(ConfigError::Internal(format!(
                        "app '{app_name}': duplicate routing.listen address '{addr}' — \
                         each loopback route must use a distinct loopback address:port"
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Verify that none of `routing`'s loopback `listen` addresses conflict with
/// any other app in `other_apps`.
pub fn validate_unique_listen_addrs<'a>(
    app_name: &str,
    routing: &RoutingConfig,
    other_apps: impl IntoIterator<Item = (&'a str, &'a AppConfig)>,
) -> Result<(), ConfigError> {
    let mut candidate_addrs = Vec::new();
    for route in routing.effective_routes() {
        if let Some(ref listen) = route.listen {
            candidate_addrs.push(parse_loopback_listen_addr(listen)?);
        }
    }
    if candidate_addrs.is_empty() {
        return Ok(());
    }

    for (other_name, other_cfg) in other_apps {
        if other_name == app_name {
            continue;
        }
        for other_route in other_cfg.routing.effective_routes() {
            if let Some(ref other_listen) = other_route.listen
                && let Ok(other_addr) = parse_loopback_listen_addr(other_listen)
                && candidate_addrs.contains(&other_addr)
            {
                return Err(ConfigError::Internal(format!(
                    "duplicate routing.listen address '{other_addr}': \
                     already claimed by app '{other_name}' (conflicts with app '{app_name}') — \
                     assign a distinct loopback port"
                )));
            }
        }
    }
    Ok(())
}

/// Container health-check configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HealthConfig {
    pub path: Option<String>,
    #[serde(default = "default_health_interval", with = "duration_serde")]
    pub interval: Duration,
    #[serde(default = "default_health_timeout", with = "duration_serde")]
    pub timeout: Duration,
    #[serde(default = "default_health_retries")]
    pub retries: u32,
    #[serde(default = "default_health_start_period", with = "duration_serde")]
    pub start_period: Duration,
    /// HTTP status codes that count as healthy. Accepts a single code (`"200"`),
    /// a list (`"200,204"`), a range (`"200-299"`), or mixed (`"200-299,503"`).
    /// Codes must be in 100-599 (RFC 9110 §15). Defaults to `200-399`
    /// (Kubernetes-compatible) when unset — applied at probe time. Redirects
    /// are NOT followed. See `docs/health.md` for the full grammar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_status: Option<crate::status_expectation::StatusExpectation>,
}

impl Default for HealthConfig {
    fn default() -> Self {
        Self {
            path: None,
            interval: default_health_interval(),
            timeout: default_health_timeout(),
            retries: default_health_retries(),
            start_period: default_health_start_period(),
            expect_status: None,
        }
    }
}

/// Deploy lifecycle hooks under `[deploy.hooks]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct DeployHooksConfig {
    /// One-shot container command executed before starting the new container
    /// (blue-green) or stopping the old container (recreate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_swap: Option<PreSwapHookConfig>,
}

/// Configuration for `[deploy.hooks.pre_swap]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PreSwapHookConfig {
    /// Exec-form command argv to run in the one-shot container (non-empty).
    pub command: Vec<String>,
    /// Maximum runtime before the hook container is stopped and failed.
    /// Defaults to `"5m"`; must be greater than zero.
    #[serde(default = "default_hook_timeout", with = "duration_serde")]
    pub timeout: Duration,
    /// Secret remapping (`TARGET_ENV = "SECRET_KEY"`).
    /// Referenced source secrets are excluded from the long-lived app container
    /// and injected only into the one-shot hook container.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_from_secrets: BTreeMap<String, String>,
}

/// Deployment strategy settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DeployConfig {
    #[serde(default = "default_deploy_strategy")]
    pub strategy: String,
    #[serde(default = "default_drain_timeout", with = "duration_serde")]
    pub drain_timeout: Duration,
    /// Per-app deploy timeout override. If `Some`, overrides the server-level
    /// `[deploy].timeout` (or `[deploy].preview_timeout` for previews).
    /// If `None`, the server-level default is used.
    #[serde(default, with = "duration_serde_option")]
    pub timeout: Option<Duration>,
    /// Optional deploy lifecycle hooks (`[deploy.hooks]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<DeployHooksConfig>,
}

impl DeployConfig {
    /// Return the configured `pre_swap` hook, if present.
    pub fn pre_swap_hook(&self) -> Option<&PreSwapHookConfig> {
        self.hooks.as_ref().and_then(|h| h.pre_swap.as_ref())
    }
}

impl Default for DeployConfig {
    fn default() -> Self {
        Self {
            strategy: default_deploy_strategy(),
            drain_timeout: default_drain_timeout(),
            timeout: None,
            hooks: None,
        }
    }
}

/// Optional `.env`-style file to load.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EnvFileConfig {
    pub path: PathBuf,
}

/// Container resource limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct ResourceConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<String>,
    /// Maximum number of processes/threads (`pids_limit > 0` when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<i64>,
}

/// Container network settings.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NetworkConfig {
    #[serde(default = "default_network_name")]
    pub name: String,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            name: default_network_name(),
        }
    }
}

// ─── Env var resolution ───────────────────────────────────────────────────────

/// Resolves `${VAR_NAME}` placeholders in `input` using the process environment.
///
/// Returns [`ConfigError::MissingEnvVar`] if any referenced variable is not set.
pub fn resolve_env_vars(input: &str) -> Result<String, ConfigError> {
    static ENV_VAR_REGEX: OnceLock<Regex> = OnceLock::new();
    let re = ENV_VAR_REGEX.get_or_init(|| Regex::new(r"\$\{([^}]+)\}").expect("valid regex"));

    let mut result = input.to_owned();
    // Collect captures first to avoid borrow issues while mutating `result`.
    let vars: Vec<(String, String)> = re
        .captures_iter(input)
        .map(|cap| {
            let full = cap[0].to_owned(); // e.g. "${MY_VAR}"
            let name = cap[1].to_owned(); // e.g. "MY_VAR"
            (full, name)
        })
        .collect();

    for (placeholder, var_name) in vars {
        if var_name.is_empty() {
            return Err(ConfigError::MissingEnvVar {
                var: String::new(),
                context: format!("empty variable name in {}", input),
            });
        }
        let value = std::env::var(&var_name).map_err(|_| ConfigError::MissingEnvVar {
            var: var_name.clone(),
            context: input.to_owned(),
        })?;
        result = result.replace(&placeholder, &value);
    }

    Ok(result)
}

/// Resolve `${VAR_NAME}` placeholders in `input`, collecting unresolved names
/// as warnings instead of erroring.
///
/// This is the `slip doctor` / `slipd --check` variant (FR §3.10): the running
/// service is fine (it has the env via the systemd `EnvironmentFile`); a manual
/// check that doesn't load the env file should warn, not error. Unresolved
/// placeholders are left in place verbatim and their names are returned in
/// `unresolved` so the caller can report them.
pub fn resolve_env_vars_warn(input: &str) -> (String, Vec<String>) {
    static ENV_VAR_REGEX: OnceLock<Regex> = OnceLock::new();
    let re = ENV_VAR_REGEX.get_or_init(|| Regex::new(r"\$\{([^}]+)\}").expect("valid regex"));

    let mut result = input.to_owned();
    let mut unresolved: Vec<String> = Vec::new();
    let vars: Vec<(String, String)> = re
        .captures_iter(input)
        .map(|cap| {
            let full = cap[0].to_owned();
            let name = cap[1].to_owned();
            (full, name)
        })
        .collect();

    for (placeholder, var_name) in vars {
        if var_name.is_empty() {
            unresolved.push(String::new());
            continue;
        }
        match std::env::var(&var_name) {
            Ok(value) => {
                result = result.replace(&placeholder, &value);
            }
            Err(_) => {
                unresolved.push(var_name);
                // Leave the placeholder in place so it's visible in any
                // rendered config text.
            }
        }
    }

    (result, unresolved)
}

// ─── Strategy validation ───────────────────────────────────────────────────────

/// Validate that `DeployConfig.strategy` is a known value.
///
/// Accepts `"blue-green"` and `"recreate"`. Warns (does not error) if
/// `strategy == "recreate"` and `drain_timeout > Duration::ZERO`.
pub fn validate_deploy_strategy(deploy: &DeployConfig) -> Result<(), ConfigError> {
    let valid: Vec<&'static str> = vec!["blue-green", "recreate"];
    match deploy.strategy.as_str() {
        "blue-green" | "recreate" => {}
        other => {
            return Err(ConfigError::InvalidStrategy {
                strategy: other.to_string(),
                valid,
            });
        }
    }
    if deploy.strategy == "recreate" && deploy.drain_timeout > Duration::ZERO {
        tracing::warn!(
            strategy = "recreate",
            drain_timeout = ?deploy.drain_timeout,
            "drain_timeout has no effect with 'recreate' strategy; the old container is stopped immediately"
        );
    }
    Ok(())
}

/// Validate a `[deploy.hooks.pre_swap]` configuration.
///
/// Checks:
/// - `command` is non-empty and its executable (`command[0]`) is non-blank.
/// - `timeout` is greater than zero.
/// - `env_from_secrets` target env keys and source secret keys are valid POSIX
///   env identifiers, and source secret keys do not use the reserved `__` prefix.
pub fn validate_pre_swap_hook(hook: &PreSwapHookConfig) -> Result<(), ConfigError> {
    if hook.command.is_empty() {
        return Err(ConfigError::Internal(
            "deploy.hooks.pre_swap.command must not be empty".to_string(),
        ));
    }
    if hook.command[0].trim().is_empty() {
        return Err(ConfigError::Internal(
            "deploy.hooks.pre_swap.command[0] must not be empty".to_string(),
        ));
    }
    if hook.timeout.is_zero() {
        return Err(ConfigError::Internal(
            "deploy.hooks.pre_swap.timeout must be greater than 0".to_string(),
        ));
    }
    for (target_env, secret_key) in &hook.env_from_secrets {
        if let Err(reason) = crate::secret_spec::validate_secret_key(target_env) {
            return Err(ConfigError::Internal(format!(
                "deploy.hooks.pre_swap.env_from_secrets target env '{target_env}' is invalid: {reason}"
            )));
        }
        if let Err(reason) = crate::secret_spec::validate_secret_key(secret_key) {
            return Err(ConfigError::Internal(format!(
                "deploy.hooks.pre_swap.env_from_secrets secret key '{secret_key}' (for '{target_env}') is invalid: {reason}"
            )));
        }
        if secret_key.starts_with("__") {
            return Err(ConfigError::Internal(format!(
                "deploy.hooks.pre_swap.env_from_secrets secret key '{secret_key}' cannot reference reserved '__' keys"
            )));
        }
    }
    Ok(())
}

// ─── Security, resource, and command validation ───────────────────────────────

const BLOCKED_TMPFS_PREFIXES: &[&str] = &["/proc", "/sys", "/dev"];

const ALLOWED_TMPFS_FLAGS: &[&str] = &[
    "rw",
    "ro",
    "nosuid",
    "nodev",
    "noexec",
    "noatime",
    "nodiratime",
    "relatime",
    "strictatime",
];

/// Validate a single `<key>=<value>` or bare flag token from tmpfs mount options.
fn validate_tmpfs_option(target: &str, tok: &str) -> Result<(), ConfigError> {
    if tok.is_empty() {
        return Err(ConfigError::Internal(format!(
            "security.tmpfs options for '{target}' contain an empty option token"
        )));
    }

    if let Some((key, val)) = tok.split_once('=') {
        let valid = match key {
            "size" => {
                let num_part = val
                    .strip_suffix(['k', 'm', 'g', 'K', 'M', 'G'])
                    .unwrap_or(val);
                !num_part.is_empty()
                    && num_part.bytes().all(|b| b.is_ascii_digit())
                    && num_part.parse::<u64>().is_ok_and(|n| n > 0)
            }
            "mode" => {
                (3..=4).contains(&val.len()) && val.bytes().all(|b| (b'0'..=b'7').contains(&b))
            }
            "uid" | "gid" => {
                !val.is_empty()
                    && val.bytes().all(|b| b.is_ascii_digit())
                    && val.parse::<u32>().is_ok()
            }
            "nr_inodes" | "nr_blocks" => {
                !val.is_empty()
                    && val.bytes().all(|b| b.is_ascii_digit())
                    && val.parse::<u64>().is_ok_and(|n| n > 0)
            }
            _ => false,
        };
        if !valid {
            return Err(ConfigError::Internal(format!(
                "security.tmpfs option '{tok}' for '{target}' is not allowed"
            )));
        }
        return Ok(());
    }

    if !ALLOWED_TMPFS_FLAGS.contains(&tok) {
        return Err(ConfigError::Internal(format!(
            "security.tmpfs flag '{tok}' for '{target}' is not allowed (allowed flags: {})",
            ALLOWED_TMPFS_FLAGS.join(", ")
        )));
    }
    Ok(())
}

/// Parse a `<target>` or `<target>:<options>` tmpfs specification.
///
/// Enforces canonical absolute paths (no trailing `/`, no `//`, no `.` or `..`,
/// no pseudo-fs prefixes `/proc`, `/sys`, `/dev`) and validates every mount
/// option against a strict downward-only allowlist.
pub fn parse_tmpfs_entry(entry: &str) -> Result<(&str, &str), ConfigError> {
    let (target, options) = match entry.split_once(':') {
        Some((t, opts)) => {
            if opts.is_empty() {
                return Err(ConfigError::Internal(format!(
                    "security.tmpfs entry '{entry}' has a trailing ':' with empty options"
                )));
            }
            if opts.contains(':') {
                return Err(ConfigError::Internal(format!(
                    "security.tmpfs options for '{t}' must not contain ':'"
                )));
            }
            (t, opts)
        }
        None => (entry, ""),
    };

    if !target.starts_with('/') {
        return Err(ConfigError::Internal(format!(
            "security.tmpfs target '{entry}' must be an absolute path starting with '/'"
        )));
    }
    if target == "/" {
        return Err(ConfigError::Internal(
            "security.tmpfs target cannot be '/'".to_string(),
        ));
    }
    if target.ends_with('/') {
        return Err(ConfigError::Internal(format!(
            "security.tmpfs target '{target}' must not have a trailing '/'"
        )));
    }
    if target.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::Internal(format!(
            "security.tmpfs target '{target}' must not contain whitespace or control characters"
        )));
    }
    for seg in target[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ConfigError::Internal(format!(
                "security.tmpfs target '{target}' must be a canonical path without empty, '.', or '..' segments"
            )));
        }
    }
    for blocked in BLOCKED_TMPFS_PREFIXES {
        if target == *blocked
            || target
                .strip_prefix(blocked)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(ConfigError::Internal(format!(
                "security.tmpfs target '{target}' is blocked (matches '{blocked}')"
            )));
        }
    }

    if !options.is_empty() {
        if options.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ConfigError::Internal(format!(
                "security.tmpfs options for '{target}' must not contain whitespace or control characters"
            )));
        }
        for tok in options.split(',') {
            validate_tmpfs_option(target, tok)?;
        }
    }

    Ok((target, options))
}

/// Validate a single POSIX user or group identifier (`uid` or name).
///
/// When `is_user` is true, root (`"root"` or numeric UID `0`) is rejected so
/// `[security].user` can never escalate a container to root.
fn validate_posix_id(part: &str, is_user: bool) -> Result<(), ConfigError> {
    static POSIX_NAME_RE: OnceLock<Regex> = OnceLock::new();
    let label = if is_user { "user" } else { "group" };

    if part.is_empty() {
        return Err(ConfigError::Internal(format!(
            "security.user has an empty {label} component"
        )));
    }

    if part.bytes().all(|b| b.is_ascii_digit()) {
        let id = part.parse::<u32>().map_err(|_| {
            ConfigError::Internal(format!("security.user {label} ID '{part}' overflows u32"))
        })?;
        if is_user && id == 0 {
            return Err(ConfigError::Internal(
                "security.user must be non-root (UID 0 is forbidden)".to_string(),
            ));
        }
        return Ok(());
    }

    let name_re = POSIX_NAME_RE
        .get_or_init(|| Regex::new(r"^[a-zA-Z_][a-zA-Z0-9._-]*$").expect("valid posix regex"));
    if !name_re.is_match(part) {
        return Err(ConfigError::Internal(format!(
            "security.user {label} '{part}' is invalid: expected non-negative integer ID or POSIX name matching ^[a-zA-Z_][a-zA-Z0-9._-]*$"
        )));
    }
    if is_user && part == "root" {
        return Err(ConfigError::Internal(
            "security.user must be non-root ('root' is forbidden)".to_string(),
        ));
    }
    Ok(())
}

/// Validate downward-only container security configuration (`[security]`).
pub fn validate_security_config(security: &AppSecurityConfig) -> Result<(), ConfigError> {
    static CAP_RE: OnceLock<Regex> = OnceLock::new();

    if let Some(ref user) = security.user {
        let mut parts = user.split(':');
        let user_part = parts.next().unwrap_or("");
        let group_part = parts.next();
        if parts.next().is_some() {
            return Err(ConfigError::Internal(format!(
                "security.user '{user}' must have at most one ':' separator (user[:group] or uid[:gid])"
            )));
        }
        validate_posix_id(user_part, true)?;
        if let Some(group) = group_part {
            validate_posix_id(group, false)?;
        }
    }

    let cap_re =
        CAP_RE.get_or_init(|| Regex::new(r"^[A-Z][A-Z0-9_]*$").expect("valid capability regex"));
    for cap in &security.cap_drop {
        if cap == "CAP_ALL" {
            return Err(ConfigError::Internal(
                "security.cap_drop entry 'CAP_ALL' is invalid: use 'ALL' instead".to_string(),
            ));
        }
        if !cap_re.is_match(cap) {
            return Err(ConfigError::Internal(format!(
                "security.cap_drop entry '{cap}' is invalid: expected uppercase capability name matching ^[A-Z][A-Z0-9_]*$ (e.g. 'ALL', 'NET_RAW')"
            )));
        }
    }

    let mut seen_targets = std::collections::HashSet::new();
    for entry in &security.tmpfs {
        let (target, _) = parse_tmpfs_entry(entry)?;
        if !seen_targets.insert(target) {
            return Err(ConfigError::Internal(format!(
                "security.tmpfs contains duplicate mount target '{target}'"
            )));
        }
    }

    Ok(())
}

/// Validate container resource limits (`[resources]`).
pub fn validate_resource_config(resources: &ResourceConfig) -> Result<(), ConfigError> {
    if let Some(pids_limit) = resources.pids_limit
        && pids_limit <= 0
    {
        return Err(ConfigError::Internal(format!(
            "resources.pids_limit must be greater than 0, got {pids_limit}"
        )));
    }
    Ok(())
}

/// Validate optional exec-form `[app].command`.
pub fn validate_app_command(command: Option<&[String]>) -> Result<(), ConfigError> {
    if let Some(argv) = command {
        if argv.is_empty() {
            return Err(ConfigError::Internal(
                "app.command must be non-empty when set (omit it to use the image default)"
                    .to_string(),
            ));
        }
        if argv[0].is_empty()
            || argv[0].contains('\0')
            || argv[0].contains('\n')
            || argv[0].contains('\r')
        {
            return Err(ConfigError::Internal(
                "app.command[0] must be a non-empty executable without NUL or newline characters"
                    .to_string(),
            ));
        }
        if argv.iter().any(|arg| arg.contains('\0')) {
            return Err(ConfigError::Internal(
                "app.command arguments must not contain NUL characters".to_string(),
            ));
        }
    }
    Ok(())
}

// ─── TLS strategy validation ──────────────────────────────────────────────────

/// Context for TLS strategy validation.
pub struct ValidationCtx<'a> {
    /// The resolved ACME email (from `[caddy] acme_email` or `[caddy.tls].email`).
    pub acme_email: Option<&'a str>,
}

/// Validate a `TlsStrategy` for a given host.
///
/// - `Internal` → always ok.
/// - `Acme` / `CloudflareDns01` → requires `acme_email` (resolved from
///   `[caddy] acme_email` or `[caddy.tls].email` fallback). Prescriptive
///   error if both are absent.
/// - `Tailscale` → host must end in `.ts.net` (after stripping `*.`).
///   Prescriptive error on non-`.ts.net` hosts.
pub fn validate_tls_strategy(
    s: &TlsStrategy,
    host: Option<&str>,
    ctx: &ValidationCtx,
) -> Result<(), ConfigError> {
    match s {
        TlsStrategy::Internal => Ok(()),
        TlsStrategy::Acme | TlsStrategy::CloudflareDns01 => {
            // A public CA cannot validate a *.ts.net name: HTTP-01 is not
            // reachable off-tailnet and the DNS zone is not yours to solve
            // DNS-01 against. Catch it here rather than at issuance time.
            if let Some(h) = host
                && is_ts_net_host(h)
            {
                return Err(ConfigError::Internal(format!(
                    "TLS strategy '{s}' cannot issue for the *.ts.net host '{h}' — \
                     a public CA cannot validate a Tailscale domain; \
                     use tls = \"tailscale\" instead"
                )));
            }
            if ctx.acme_email.is_none() {
                return Err(ConfigError::Internal(format!(
                    "TLS strategy '{s}' requires [caddy] acme_email — \
                     set it in slip.toml, e.g. acme_email = \"you@example.com\". \
                     (Fallback: [caddy.tls].email is also accepted.)"
                )));
            }
            Ok(())
        }
        TlsStrategy::Tailscale => {
            if let Some(h) = host
                && !is_ts_net_host(h)
            {
                return Err(ConfigError::Internal(format!(
                    "tailscale strategy requires a *.ts.net host — \
                     '{h}' is not a Tailscale certificate domain; \
                     use 'internal' or 'acme' instead"
                )));
            }
            // CT log privacy warning (Tailscale KB 1153): enabling HTTPS
            // publishes *.ts.net cert names to the public Certificate
            // Transparency ledger.
            tracing::warn!(
                "Tailscale HTTPS certificates publish *.ts.net cert names to the \
                 public Certificate Transparency ledger — do not enable if machine \
                 names contain sensitive information (see Tailscale KB 1153)"
            );
            Ok(())
        }
    }
}

/// Resolve the ACME email from `[caddy] acme_email` → `[caddy.tls].email` fallback.
///
/// Returns the first non-None value. Used by both validation and the policy
/// builder to populate the `email` field on ACME issuers.
pub fn resolve_acme_email(config: &SlipConfig) -> Option<String> {
    config
        .caddy
        .acme_email
        .clone()
        .or_else(|| config.caddy.tls.as_ref().map(|t| t.email.clone()))
}

/// Check if a DNS provider config key is likely to contain a secret.
fn is_secret_like_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("token")
        || lower.contains("key")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("api_token")
}

// ─── Config loading ───────────────────────────────────────────────────────────

/// Loads the daemon config from `{path}/slip.toml` and all app configs from
/// `{path}/apps/*.toml`, resolving env vars in **strict** mode (production:
/// unresolved `${ENV}` hard-fails).
///
/// Environment variables in `auth.secret`, each `[registries.<name>].token`,
/// each app's `env` values, and each app's `app.secret` are resolved via
/// [`resolve_env_vars`]. Each registry entry's `url` is validated/normalized
/// via [`normalize_registry_url`].
///
/// This is the strict wrapper over [`load_config_with_mode`]; the warnings
/// vector that function returns is always empty in strict mode (unresolved env
/// vars error out instead of being collected). Kept as the production entry
/// point so existing callers don't need to handle the 3-tuple. See
/// [`load_config_check`] for the warn-mode (`--check`) variant.
///
/// Returns a tuple of `(SlipConfig, HashMap<app_name, AppConfig>)`.
pub fn load_config(path: &Path) -> Result<(SlipConfig, HashMap<String, AppConfig>), ConfigError> {
    let (cfg, apps, _warnings) = load_config_with_mode(path, ResolveMode::Strict)?;
    Ok((cfg, apps))
}

// ─── Config check (warn-mode) + env-file parsing (SLIP-105) ────────────────────

/// Parse a systemd-style `EnvironmentFile` (`KEY=value` lines).
///
/// Format rules:
/// - Lines starting with `#` are comments (ignored).
/// - Blank lines are ignored.
/// - `KEY=value` — surrounding whitespace on the value is trimmed; surrounding
///   quotes (`"` or `'`) are stripped if they wrap the entire value.
/// - **No shell sourcing**: no `export` prefix, no backtick/command substitution,
///   no variable expansion. A line starting with `export ` is rejected (the
///   systemd convention does not support it; this keeps the parser honest).
///
/// Returns a `HashMap<String, String>` of the parsed key/value pairs. Errors
/// on malformed lines (no `=`, or `export` prefix).
pub fn parse_env_file(path: &Path) -> Result<HashMap<String, String>, ConfigError> {
    let raw = std::fs::read_to_string(path).map_err(|e| ConfigError::ReadFile {
        path: path.to_path_buf(),
        source: e,
    })?;
    let mut out: HashMap<String, String> = HashMap::new();
    for (lineno, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("export ") {
            return Err(ConfigError::Internal(format!(
                "env file {}:{}: `export` prefix is not supported (systemd EnvironmentFile format is `KEY=value` only)",
                path.display(),
                lineno + 1
            )));
        }
        let eq_pos = trimmed.find('=').ok_or_else(|| {
            ConfigError::Internal(format!(
                "env file {}:{}: missing '=' in line (expected KEY=value)",
                path.display(),
                lineno + 1
            ))
        })?;
        let key = trimmed[..eq_pos].trim().to_string();
        let mut value = trimmed[eq_pos + 1..].trim().to_string();
        // Strip surrounding quotes if they wrap the entire value.
        if value.len() >= 2 {
            let bytes = value.as_bytes();
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
                value = value[1..value.len() - 1].to_string();
            }
        }
        if key.is_empty() {
            return Err(ConfigError::Internal(format!(
                "env file {}:{}: empty key",
                path.display(),
                lineno + 1
            )));
        }
        out.insert(key, value);
    }
    Ok(out)
}

/// Load mode for `load_config_with_mode`: strict (production, hard-fail on
/// unresolved `${ENV}`) or warn (`--check`, collect unresolved as warnings).
#[derive(Debug, Clone, Copy)]
pub enum ResolveMode {
    Strict,
    Warn,
}

/// Load the daemon config + app configs, resolving env vars in `Strict` or
/// `Warn` mode. In `Warn` mode, unresolved `${ENV}` placeholders are collected
/// as warnings (the placeholder is left in place) and returned; the load still
/// succeeds (exit 0 for `--check`). In `Strict` mode, unresolved env vars
/// hard-fail (the production behaviour, unchanged).
///
/// This is the shared implementation behind [`load_config`] (strict) and
/// [`load_config_check`] (warn). Structural errors (parse fail, name mismatch,
/// invalid strategy) always hard-fail regardless of mode.
#[allow(clippy::type_complexity)]
pub fn load_config_with_mode(
    path: &Path,
    mode: ResolveMode,
) -> Result<(SlipConfig, HashMap<String, AppConfig>, Vec<String>), ConfigError> {
    // ── 1. Load daemon config ────────────────────────────────────────────────
    let slip_toml_path = path.join("slip.toml");
    let raw = std::fs::read_to_string(&slip_toml_path).map_err(|e| ConfigError::ReadFile {
        path: slip_toml_path.clone(),
        source: e,
    })?;
    let mut slip_cfg: SlipConfig = toml::from_str(&raw).map_err(|e| ConfigError::Parse {
        path: slip_toml_path.clone(),
        source: e,
    })?;

    // Validate reconcile interval — must be at least 1s to avoid hot-looping.
    if slip_cfg.caddy.reconcile.interval < Duration::from_secs(1) {
        return Err(ConfigError::Internal(format!(
            "[caddy.reconcile] interval must be at least 1s — got {:?}",
            slip_cfg.caddy.reconcile.interval
        )));
    }

    // Validate deploy TLS strategy (if [deploy] is configured).
    let acme_email = resolve_acme_email(&slip_cfg);
    let validation_ctx = ValidationCtx {
        acme_email: acme_email.as_deref(),
    };
    if let Some(deploy_cfg) = &slip_cfg.deploy
        && let Some(domain) = deploy_cfg.domain.as_deref()
    {
        validate_tls_strategy(&deploy_cfg.tls, Some(domain), &validation_ctx)?;
    }

    // Validate DNS provider config: reject literal secrets (server-level).
    if let Some(ref tls) = slip_cfg.caddy.tls
        && let Some(ref table) = tls.dns_provider_config
    {
        for (key, value) in table {
            if is_secret_like_key(key)
                && let Some(s) = value.as_str()
                && (!s.starts_with("{env.") || !s.ends_with('}'))
            {
                return Err(ConfigError::Internal(format!(
                    "DNS provider config key '{key}' contains a literal value — \
                     use the {{env.*}} placeholder syntax instead, \
                     e.g. {key} = \"{{env.CF_API_TOKEN}}\". \
                     Slip must never POST literal secrets to Caddy."
                )));
            }
        }
    }

    let mut warnings: Vec<String> = Vec::new();

    // Resolve env vars in auth.secret (strict or warn).
    match mode {
        ResolveMode::Strict => {
            slip_cfg.auth.secret = resolve_env_vars(&slip_cfg.auth.secret)?;
        }
        ResolveMode::Warn => {
            let (resolved, miss) = resolve_env_vars_warn(&slip_cfg.auth.secret);
            slip_cfg.auth.secret = resolved;
            for m in miss {
                warnings.push(format!("auth.secret: unresolved ${{{m}}}"));
            }
        }
    }

    // Validate + normalize each registry entry's url (mirrors the store path's
    // normalization on write, so a TOML-declared url with a scheme or trailing
    // slash fails loudly at load rather than silently never matching an image
    // ref at pull time). Errors hard-fail in both modes (an invalid url is a
    // structural misconfiguration, not a missing env var).
    for entry in slip_cfg.registries.registries.values_mut() {
        entry.url = normalize_registry_url(&entry.url).map_err(|e| {
            // Prefix with the TOML field location so the user knows where to fix.
            ConfigError::Internal(format!("registries.<name>.url: {e}"))
        })?;
    }

    // Resolve env vars in registries.<name>.token (strict or warn).
    for entry in slip_cfg.registries.registries.values_mut() {
        if let Some(token) = entry.token.take() {
            match mode {
                ResolveMode::Strict => {
                    entry.token = Some(resolve_env_vars(&token)?);
                }
                ResolveMode::Warn => {
                    let (resolved, miss) = resolve_env_vars_warn(&token);
                    entry.token = Some(resolved);
                    for m in miss {
                        warnings.push(format!(
                            "registries.{}.token: unresolved ${{{m}}}",
                            entry.url
                        ));
                    }
                }
            }
        }
    }

    // ── 2. Load app configs ──────────────────────────────────────────────────
    let apps_dir = path.join("apps");
    let mut apps: HashMap<String, AppConfig> = HashMap::new();

    // `apps/` directory is optional — if it doesn't exist we just return empty.
    if apps_dir.is_dir() {
        let entries = std::fs::read_dir(&apps_dir).map_err(|e| ConfigError::ReadFile {
            path: apps_dir.clone(),
            source: e,
        })?;

        for entry in entries {
            let entry = entry.map_err(|e| ConfigError::ReadFile {
                path: apps_dir.clone(),
                source: e,
            })?;
            let entry_path = entry.path();

            // Only process *.toml files
            if entry_path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }

            let filename_stem = entry_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();

            let raw = std::fs::read_to_string(&entry_path).map_err(|e| ConfigError::ReadFile {
                path: entry_path.clone(),
                source: e,
            })?;
            let mut app_cfg: AppConfig = toml::from_str(&raw).map_err(|e| ConfigError::Parse {
                path: entry_path.clone(),
                source: e,
            })?;

            // Validate: filename stem must match app.name
            if app_cfg.app.name != filename_stem {
                return Err(ConfigError::NameMismatch {
                    filename: filename_stem,
                    config_name: app_cfg.app.name.clone(),
                });
            }

            // Resolve env vars in env values (strict or warn).
            for value in app_cfg.env.values_mut() {
                match mode {
                    ResolveMode::Strict => {
                        *value = resolve_env_vars(value)?;
                    }
                    ResolveMode::Warn => {
                        let (resolved, miss) = resolve_env_vars_warn(value);
                        *value = resolved;
                        for m in miss {
                            warnings.push(format!(
                                "apps.{}.env: unresolved ${{{m}}}",
                                app_cfg.app.name
                            ));
                        }
                    }
                }
            }

            // Resolve env vars in app.secret (strict or warn).
            if let Some(secret) = app_cfg.app.secret.take() {
                match mode {
                    ResolveMode::Strict => {
                        app_cfg.app.secret = Some(resolve_env_vars(&secret)?);
                    }
                    ResolveMode::Warn => {
                        let (resolved, miss) = resolve_env_vars_warn(&secret);
                        app_cfg.app.secret = Some(resolved);
                        for m in miss {
                            warnings.push(format!(
                                "apps.{}.app.secret: unresolved ${{{m}}}",
                                app_cfg.app.name
                            ));
                        }
                    }
                }
            }

            // Validate deploy strategy and hooks
            validate_deploy_strategy(&app_cfg.deploy)?;
            if let Some(hook) = app_cfg.deploy.pre_swap_hook() {
                validate_pre_swap_hook(hook)?;
            }

            // Validate routing (loopback listen addresses, mutual exclusion, TLS conflicts).
            validate_app_routing(&app_cfg.app.name, &app_cfg.routing)?;

            // Validate app command, resource limits, and security hardening.
            validate_app_command(app_cfg.app.command.as_deref()).map_err(|e| {
                ConfigError::Internal(format!("apps.{}.app.command: {e}", app_cfg.app.name))
            })?;
            validate_resource_config(&app_cfg.resources).map_err(|e| {
                ConfigError::Internal(format!("apps.{}.resources: {e}", app_cfg.app.name))
            })?;
            validate_security_config(&app_cfg.security).map_err(|e| {
                ConfigError::Internal(format!("apps.{}.security: {e}", app_cfg.app.name))
            })?;

            // Validate TLS strategies on routing and route entries.
            if let Some(routing_tls) = &app_cfg.routing.tls {
                validate_tls_strategy(routing_tls, None, &validation_ctx)?;
                // For inherited routing.tls = Tailscale, validate EVERY effective
                // route hostname is .ts.net (not just routes with explicit tls).
                if *routing_tls == TlsStrategy::Tailscale {
                    for route in app_cfg.routing.effective_routes() {
                        if let Some(ref host) = route.hostname
                            && !is_ts_net_host(host)
                        {
                            return Err(ConfigError::Internal(format!(
                                "tailscale strategy requires a *.ts.net host — \
                                 route '{host}' is not a Tailscale certificate domain; \
                                 use 'internal' or 'acme' instead"
                            )));
                        }
                    }
                }
            }
            for route in &app_cfg.routing.routes {
                if let Some(route_tls) = &route.tls {
                    validate_tls_strategy(route_tls, route.hostname.as_deref(), &validation_ctx)?;
                }
            }

            // Reject duplicate loopback listen addresses across apps.
            validate_unique_listen_addrs(
                &app_cfg.app.name,
                &app_cfg.routing,
                apps.iter().map(|(k, v)| (k.as_str(), v)),
            )?;

            // Validate needs bindings (alias format, env conflicts, collisions).
            crate::needs::validate_needs(&app_cfg.needs, &app_cfg.env).map_err(|e| {
                ConfigError::Internal(format!("apps.{}.needs: {e}", app_cfg.app.name))
            })?;

            apps.insert(app_cfg.app.name.clone(), app_cfg);
        }
    }

    let op = &slip_cfg.providers.onepassword;
    for (name, binding) in op.apps.iter().chain(&op.previews) {
        if !apps.contains_key(name) {
            return Err(ConfigError::Internal(format!(
                "1Password binding requires a registered app: {name}"
            )));
        }
        binding.validate()?;
    }
    for binding in op.previews.values() {
        if op
            .apps
            .values()
            .any(|production| production.environment == binding.environment)
        {
            return Err(ConfigError::Internal(
                "preview bindings must not use a production 1Password Environment".into(),
            ));
        }
    }
    Ok((slip_cfg, apps, warnings))
}

/// `--check` variant of [`load_config`]: resolves env vars in `Warn` mode,
/// returning `(config, apps, warnings)`. Unresolved `${ENV}` placeholders are
/// collected as warnings (left in place) rather than erroring. Structural
/// errors (parse fail, name mismatch, invalid strategy) still hard-fail.
#[allow(clippy::type_complexity)]
pub fn load_config_check(
    path: &Path,
) -> Result<(SlipConfig, HashMap<String, AppConfig>, Vec<String>), ConfigError> {
    load_config_with_mode(path, ResolveMode::Warn)
}

// ─── [app] secret migration ────────────────────────────────────────────────────

// ─── Config write-back functions ──────────────────────────────────────────────

/// The header comment prepended to generated app TOML files to indicate they
/// are managed by the API and should not be hand-edited.
const MANAGED_BY_SLIP_HEADER: &str =
    "# managed by slip — edit the repo slip.toml and run `slip apply`\n";

/// Write an app configuration to disk atomically.
///
/// The config is written to `{config_dir}/apps/{name}.toml` using an atomic
/// write (temp file → rename) to ensure consistency.
///
/// The file is prefixed with a `# managed by slip` header to indicate it is
/// generated by the API. Hand-editing the generated TOML while slipd runs is
/// **not supported** — the API state always wins. On the next API write (create,
/// update, or delete) the file is fully overwritten, discarding any manual
/// changes. To make permanent changes, edit the repo `slip.toml` and run
/// `slip apply`.
pub fn write_app_config(config_dir: &Path, app: &AppConfig) -> Result<(), ConfigError> {
    let apps_dir = config_dir.join("apps");
    if !apps_dir.exists() {
        std::fs::create_dir_all(&apps_dir).map_err(|e| ConfigError::WriteFile {
            path: apps_dir.clone(),
            source: e,
        })?;
    }

    let app_name = &app.app.name;
    let target_path = apps_dir.join(format!("{app_name}.toml"));
    let temp_path = apps_dir.join(format!(".{app_name}.toml.tmp"));

    let toml_body =
        toml::to_string_pretty(app).map_err(|e| ConfigError::Serialize(e.to_string()))?;
    let content = format!("{MANAGED_BY_SLIP_HEADER}{toml_body}");

    std::fs::write(&temp_path, content).map_err(|e| ConfigError::WriteFile {
        path: temp_path.clone(),
        source: e,
    })?;

    std::fs::rename(&temp_path, &target_path).map_err(|e| ConfigError::WriteFile {
        path: target_path.clone(),
        source: e,
    })?;

    Ok(())
}

/// Delete an app configuration file from disk.
///
/// Removes `{config_dir}/apps/{name}.toml`. Ignores "not found" errors
/// (idempotent).
pub fn delete_app_config(config_dir: &Path, name: &str) -> Result<(), ConfigError> {
    let apps_dir = config_dir.join("apps");
    let path = apps_dir.join(format!("{name}.toml"));

    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ConfigError::DeleteFile { path, source: e }),
    }
}

/// Deserialize an explicitly-present JSON field into `Some(Option<T>)`, so
/// absent keys default to `None` (preserve existing) and explicit `null` maps
/// to `Some(None)` (clear).
fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Duration-string variant of [`deserialize_double_option`].
fn deserialize_double_option_duration<'de, D>(
    deserializer: D,
) -> Result<Option<Option<Duration>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    duration_serde_option::deserialize(deserializer).map(Some)
}

/// Partial patch for `[deploy]` on `PATCH /v1/apps/{name}`.
///
/// Omitted fields preserve the server's existing values instead of resetting
/// them to defaults. For `timeout` and `hooks`, an explicit JSON `null` clears
/// the field (`Some(None)`), while omitting the key leaves it untouched (`None`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DeployUpdate {
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default, with = "duration_serde_option")]
    pub drain_timeout: Option<Duration>,
    #[serde(default, deserialize_with = "deserialize_double_option_duration")]
    pub timeout: Option<Option<Duration>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub hooks: Option<Option<DeployHooksConfig>>,
}

impl DeployUpdate {
    /// Merge present fields onto an existing [`DeployConfig`], leaving omitted
    /// siblings intact.
    pub fn apply_to(self, target: &mut DeployConfig) {
        if let Some(strategy) = self.strategy {
            target.strategy = strategy;
        }
        if let Some(drain_timeout) = self.drain_timeout {
            target.drain_timeout = drain_timeout;
        }
        if let Some(timeout) = self.timeout {
            target.timeout = timeout;
        }
        if let Some(hooks) = self.hooks {
            target.hooks = hooks;
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::TempDir;

    use super::*;

    // ── SlipConfig parsing ───────────────────────────────────────────────────

    #[test]
    fn parse_slip_config_valid() {
        let toml = r#"
[server]
listen = "127.0.0.1:8080"

[caddy]
admin_api = "http://localhost:2019"

[auth]
secret = "supersecret"

[registries.ghcr]
url = "ghcr.io"
username = "slip"
token = "ghp_token"

[storage]
path = "/tmp/slip"
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.server.listen.to_string(), "127.0.0.1:8080");
        assert_eq!(cfg.caddy.admin_api, "http://localhost:2019");
        assert_eq!(cfg.auth.secret, "supersecret");
        let ghcr = cfg
            .registries
            .registries
            .get("ghcr")
            .expect("ghcr entry should parse");
        assert_eq!(ghcr.url, "ghcr.io");
        assert_eq!(ghcr.username.as_deref(), Some("slip"));
        assert_eq!(ghcr.token.as_deref(), Some("ghp_token"));
        assert_eq!(cfg.storage.path, PathBuf::from("/tmp/slip"));
    }

    #[test]
    fn parse_slip_config_defaults() {
        // Minimal valid config — only required fields supplied. No
        // [registries] table is needed (the map defaults to empty).
        let toml = r#"
[server]

[caddy]

[auth]
secret = "s"

[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.server.listen.to_string(), "0.0.0.0:7890");
        assert_eq!(cfg.caddy.admin_api, "http://localhost:2019");
        assert_eq!(cfg.storage.path, PathBuf::from("/var/lib/slip"));
        assert!(cfg.registries.registries.is_empty());
        assert_eq!(cfg.runtime.backend, "auto");
        // TLS config should be None by default
        assert!(cfg.caddy.tls.is_none());
    }

    #[test]
    fn parse_registries_map_valid() {
        // Two named registries, one with an env-ref token (resolved at load),
        // one with a literal token, one with no token.
        // SAFETY: single-threaded test, no concurrent env access.
        unsafe { std::env::set_var("SLIP_TEST_REG_TOKEN", "tok_from_env") };
        let toml = r#"
[server]

[caddy]

[auth]
secret = "s"

[registries.ghcr]
url = "ghcr.io"
username = "slip"
token = "${SLIP_TEST_REG_TOKEN}"

[registries.local]
url = "localhost:5000"

[registries.public]
url = "registry.example.com"
username = "ci"

[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        let map = &cfg.registries.registries;
        assert_eq!(map.len(), 3, "three named registries should parse");

        let ghcr = &map["ghcr"];
        assert_eq!(ghcr.url, "ghcr.io");
        assert_eq!(ghcr.username.as_deref(), Some("slip"));
        // Token is resolved at parse time by `toml::from_str`? No — resolution
        // happens in `load_config`. Here we only check the raw placeholder is
        // preserved; load_config resolves it.
        assert_eq!(ghcr.token.as_deref(), Some("${SLIP_TEST_REG_TOKEN}"));

        let local = &map["local"];
        assert_eq!(local.url, "localhost:5000");
        assert!(local.username.is_none());
        assert!(local.token.is_none());

        let public = &map["public"];
        assert_eq!(public.url, "registry.example.com");
        assert_eq!(public.username.as_deref(), Some("ci"));
        assert!(public.token.is_none());
    }

    #[test]
    fn parse_registries_empty_ok() {
        // Explicit empty [registries] table is valid (anonymous pulls).
        let toml = r#"
[server]

[caddy]

[auth]
secret = "s"

[registries]

[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert!(cfg.registries.registries.is_empty());
    }

    #[test]
    fn normalize_registry_url_cases() {
        // Scheme strip.
        assert_eq!(normalize_registry_url("ghcr.io").unwrap(), "ghcr.io");
        assert_eq!(
            normalize_registry_url("https://ghcr.io").unwrap(),
            "ghcr.io"
        );
        assert_eq!(
            normalize_registry_url("http://ghcr.io/").unwrap(),
            "ghcr.io"
        );
        // host:port preserved.
        assert_eq!(
            normalize_registry_url("localhost:5000").unwrap(),
            "localhost:5000"
        );
        assert_eq!(
            normalize_registry_url("https://localhost:5000").unwrap(),
            "localhost:5000"
        );
        // Path components rejected.
        let err = normalize_registry_url("reg.io/team").unwrap_err();
        assert!(
            err.to_string().contains("host[:port] only"),
            "path component should be rejected: {err}"
        );
        // Empty rejected.
        assert!(normalize_registry_url("").is_err());
        assert!(normalize_registry_url("https://").is_err());
        // Case-insensitive: lowercased for Docker-parity host matching.
        assert_eq!(
            normalize_registry_url("GHCR.IO").unwrap(),
            "ghcr.io",
            "uppercase host should be lowercased"
        );
        assert_eq!(
            normalize_registry_url("https://GHCR.IO/").unwrap(),
            "ghcr.io"
        );
    }

    // ── ReconcileConfig parsing ─────────────────────────────────────────────

    #[test]
    fn parse_slip_toml_with_reconcile_section() {
        let toml = r#"
[server]

[caddy]
admin_api = "http://localhost:2019"

[caddy.reconcile]
interval = "30s"

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert_eq!(
            cfg.caddy.reconcile.interval,
            Duration::from_secs(30),
            "explicit [caddy.reconcile] interval should parse"
        );
    }

    #[test]
    fn parse_slip_toml_reconcile_defaults() {
        // No [caddy.reconcile] section — should fall back to 45s default.
        let toml = r#"
[server]

[caddy]

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert_eq!(
            cfg.caddy.reconcile.interval,
            Duration::from_secs(45),
            "reconcile interval should default to 45s"
        );
    }

    #[test]
    fn parse_slip_toml_reconcile_rejects_subsecond() {
        // Interval below 1s must be rejected at load time. We test the
        // deserialization produces the small duration so the validator in
        // load_config can catch it.
        let toml = r#"
[server]

[caddy]

[caddy.reconcile]
interval = "500ms"

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert!(
            cfg.caddy.reconcile.interval < Duration::from_secs(1),
            "500ms should parse to a sub-second duration (rejected by load_config)"
        );
    }

    // ── CaddyTlsConfig parsing ───────────────────────────────────────────────

    #[test]
    fn parse_caddy_tls_config_full() {
        let toml = r#"
[server]

[caddy]
admin_api = "http://localhost:2019"

[caddy.tls]
email = "admin@example.com"
dns_provider = "cloudflare"
propagation_delay = "5m"
staging = true

[caddy.tls.dns_provider_config]
api_token = "{env.CLOUDFLARE_API_TOKEN}"

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        let tls = cfg
            .caddy
            .tls
            .as_ref()
            .expect("tls config should be present");
        assert_eq!(tls.email, "admin@example.com");
        assert_eq!(tls.dns_provider, "cloudflare");
        assert_eq!(tls.propagation_delay, "5m");
        assert!(tls.staging);
        let provider_config = tls.dns_provider_config.as_ref().expect("provider config");
        assert_eq!(
            provider_config.get("api_token").and_then(|v| v.as_str()),
            Some("{env.CLOUDFLARE_API_TOKEN}")
        );
    }

    #[test]
    fn parse_caddy_tls_config_defaults() {
        let toml = r#"
[server]

[caddy]

[caddy.tls]
email = "admin@example.com"
dns_provider = "cloudflare"

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        let tls = cfg
            .caddy
            .tls
            .as_ref()
            .expect("tls config should be present");
        assert_eq!(tls.email, "admin@example.com");
        assert_eq!(tls.dns_provider, "cloudflare");
        // propagation_delay should default to "2m"
        assert_eq!(tls.propagation_delay, "2m");
        // staging should default to false
        assert!(!tls.staging);
        // dns_provider_config should be None
        assert!(tls.dns_provider_config.is_none());
    }

    #[test]
    fn parse_caddy_tls_config_optional() {
        // TLS config is optional - should parse without it
        let toml = r#"
[server]

[caddy]

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert!(cfg.caddy.tls.is_none());
    }

    // ── AppConfig parsing ────────────────────────────────────────────────────

    #[test]
    fn parse_app_config_valid() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]
path = "/healthz"
interval = "2s"
timeout = "5s"
retries = 3
start_period = "10s"

[deploy]
strategy = "blue-green"
drain_timeout = "30s"

[resources]
memory = "256m"

[network]
name = "slip"
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.app.name, "myapp");
        assert_eq!(cfg.app.image, "ghcr.io/org/myapp:latest");
        assert_eq!(cfg.routing.domain.as_deref(), Some("myapp.example.com"));
        assert_eq!(cfg.routing.port, Some(3000));
        assert_eq!(cfg.health.path.as_deref(), Some("/healthz"));
        assert_eq!(cfg.health.interval, Duration::from_secs(2));
        assert_eq!(cfg.health.timeout, Duration::from_secs(5));
        assert_eq!(cfg.health.retries, 3);
        assert_eq!(cfg.health.start_period, Duration::from_secs(10));
        assert_eq!(cfg.deploy.strategy, "blue-green");
        assert_eq!(cfg.deploy.drain_timeout, Duration::from_secs(30));
        assert_eq!(cfg.resources.memory.as_deref(), Some("256m"));
        assert_eq!(cfg.network.name, "slip");
    }

    #[test]
    fn parse_app_config_defaults() {
        let toml = r#"
[app]
name = "svc"
image = "example.com/svc:v1"

[routing]
domain = "svc.example.com"
port = 8080

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.health.interval, Duration::from_secs(2));
        assert_eq!(cfg.health.timeout, Duration::from_secs(5));
        assert_eq!(cfg.health.retries, 5);
        assert_eq!(cfg.health.start_period, Duration::from_secs(10));
        assert_eq!(cfg.deploy.strategy, "blue-green");
        assert_eq!(cfg.deploy.drain_timeout, Duration::from_secs(30));
        assert_eq!(cfg.network.name, "slip");
        assert!(cfg.env.is_empty());
        assert!(
            cfg.health.expect_status.is_none(),
            "expect_status must default to None (no diff drift on absent field)"
        );
        assert!(cfg.env_file.is_none());
        assert!(cfg.resources.memory.is_none());
    }

    // ── expect_status parsing ───────────────────────────────────────────────

    #[test]
    fn parse_app_config_with_expect_status() {
        let toml = r#"
[app]
name = "svc"
image = "example.com/svc:v1"

[routing]
domain = "svc.example.com"
port = 8080

[health]
path = "/healthz"
expect_status = "200,204"

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        let expect = cfg.health.expect_status.expect("expect_status set");
        assert_eq!(expect.canonical(), "200,204");
        assert!(expect.accepts(200));
        assert!(expect.accepts(204));
        assert!(!expect.accepts(201));
    }

    #[test]
    fn parse_app_config_invalid_expect_status_errors() {
        let toml = r#"
[app]
name = "svc"
image = "example.com/svc:v1"

[routing]
domain = "svc.example.com"
port = 8080

[health]
path = "/healthz"
expect_status = "400-200"

[deploy]
"#;
        let err = toml::from_str::<AppConfig>(toml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("range start must be"),
            "prescriptive message: {msg}"
        );
    }

    // ── Volume config parsing ────────────────────────────────────────────────

    #[test]
    fn parse_app_config_with_volumes() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]

[deploy]

[[volumes]]
host_path = "/data/myapp"
mount_path = "/app/data"
read_only = false

[[volumes]]
host_path = "/data/config"
mount_path = "/app/config"
read_only = true
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.volumes.len(), 2);
        assert_eq!(cfg.volumes[0].host_path, "/data/myapp");
        assert_eq!(cfg.volumes[0].mount_path, "/app/data");
        assert!(!cfg.volumes[0].read_only);
        assert_eq!(cfg.volumes[1].host_path, "/data/config");
        assert_eq!(cfg.volumes[1].mount_path, "/app/config");
        assert!(cfg.volumes[1].read_only);
    }

    #[test]
    fn parse_app_config_volume_read_only_defaults_to_false() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]

[deploy]

[[volumes]]
host_path = "/data/myapp"
mount_path = "/app/data"
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.volumes.len(), 1);
        assert!(!cfg.volumes[0].read_only);
    }

    #[test]
    fn parse_app_config_empty_volumes() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]

[deploy]

volumes = []
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert!(cfg.volumes.is_empty());
    }

    #[test]
    fn parse_app_config_no_volumes_key() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert!(cfg.volumes.is_empty());
    }

    // ── Env var resolution ───────────────────────────────────────────────────

    #[test]
    fn resolve_env_vars_success() {
        // SAFETY: single-threaded test, no concurrent env access.
        unsafe { std::env::set_var("SLIP_TEST_VAR_42", "hello_world") };
        let result = resolve_env_vars("prefix_${SLIP_TEST_VAR_42}_suffix").unwrap();
        assert_eq!(result, "prefix_hello_world_suffix");
    }

    #[test]
    fn resolve_env_vars_missing_returns_error() {
        // Use a name very unlikely to be set in CI.
        // SAFETY: single-threaded test, no concurrent env access.
        unsafe { std::env::remove_var("SLIP_DEFINITELY_NOT_SET_XYZ") };
        let err = resolve_env_vars("${SLIP_DEFINITELY_NOT_SET_XYZ}").unwrap_err();
        match err {
            ConfigError::MissingEnvVar { var, .. } => {
                assert_eq!(var, "SLIP_DEFINITELY_NOT_SET_XYZ");
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn resolve_env_vars_no_placeholders() {
        let result = resolve_env_vars("plain string without vars").unwrap();
        assert_eq!(result, "plain string without vars");
    }

    #[test]
    fn resolve_env_vars_warn_unresolved_collects_names() {
        // SAFETY: single-threaded test, no concurrent env access.
        unsafe { std::env::remove_var("SLIP_DEFINITELY_NOT_SET_WARN") };
        let (resolved, unresolved) = resolve_env_vars_warn("token=${SLIP_DEFINITELY_NOT_SET_WARN}");
        // Placeholder left in place.
        assert_eq!(resolved, "token=${SLIP_DEFINITELY_NOT_SET_WARN}");
        assert_eq!(unresolved, vec!["SLIP_DEFINITELY_NOT_SET_WARN".to_string()]);
    }

    #[test]
    fn resolve_env_vars_warn_resolved_does_not_warn() {
        // SAFETY: single-threaded test, no concurrent env access.
        unsafe { std::env::set_var("SLIP_TEST_VAR_WARN_OK", "ok") };
        let (resolved, unresolved) = resolve_env_vars_warn("v=${SLIP_TEST_VAR_WARN_OK}");
        assert_eq!(resolved, "v=ok");
        assert!(unresolved.is_empty());
    }

    #[test]
    fn resolve_env_vars_warn_multiple_mixed() {
        // SAFETY: single-threaded test, no concurrent env access.
        unsafe {
            std::env::set_var("SLIP_TEST_VAR_WARN_MIX_A", "a");
            std::env::remove_var("SLIP_TEST_VAR_WARN_MIX_B");
        }
        let (resolved, unresolved) =
            resolve_env_vars_warn("${SLIP_TEST_VAR_WARN_MIX_A}_${SLIP_TEST_VAR_WARN_MIX_B}");
        assert_eq!(resolved, "a_${SLIP_TEST_VAR_WARN_MIX_B}");
        assert_eq!(unresolved, vec!["SLIP_TEST_VAR_WARN_MIX_B".to_string()]);
    }

    // ── load_config filesystem tests ─────────────────────────────────────────

    fn write_file(dir: &Path, filename: &str, content: &str) {
        let path = dir.join(filename);
        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
    }

    fn setup_config_dir() -> TempDir {
        let dir = tempfile::tempdir().unwrap();

        // slip.toml
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]
listen = "0.0.0.0:7890"

[caddy]
admin_api = "http://localhost:2019"

[auth]
secret = "test-secret"


[storage]
path = "/tmp/slip-test"
"#,
        );

        // apps/
        std::fs::create_dir(dir.path().join("apps")).unwrap();

        dir
    }

    #[test]
    fn provider_requires_a_registered_app_and_unambiguous_selection() {
        let dir = setup_config_dir();
        let path = dir.path().join("slip.toml");
        let base = std::fs::read_to_string(&path).unwrap();
        let config = format!(
            "{base}\n[providers.1password.apps.web]\nenvironment = \"abcdefghijklmnopqrstuvwxyz\"\n"
        );
        std::fs::write(&path, &config).unwrap();
        assert!(load_config(dir.path()).is_err());
        write_file(
            dir.path(),
            "apps/web.toml",
            r#"
[app]
name = "web"
image = "example/web"
[routing]
domain = "web.example.com"
port = 3000
[health]
[deploy]
"#,
        );
        for suffix in ["", "keys = ['DB_URL']"] {
            std::fs::write(&path, format!("{config}{suffix}")).unwrap();
            let (cfg, _) = load_config(dir.path()).unwrap();
            assert_eq!(
                cfg.providers.onepassword.apps["web"].keys.len(),
                usize::from(!suffix.is_empty())
            );
        }
        let preview = format!(
            "{config}credential = 'op-web'\nalias = 'web-prod'\n[providers.1password.previews.web]\ncredential = 'op-web-preview'\nalias = 'web-preview'\n"
        );
        std::fs::write(
            &path,
            format!("{preview}environment = 'abcdefghijklmnopqrstuvwxyz'"),
        )
        .unwrap();
        assert!(load_config_check(dir.path()).is_err());
        std::fs::write(
            &path,
            format!("{preview}environment = 'zyxwvutsrqponmlkjihgfedcba'"),
        )
        .unwrap();
        assert!(load_config_check(dir.path()).is_ok());
        let (cfg, _) = load_config(dir.path()).unwrap();
        assert_eq!(
            cfg.providers.onepassword.apps["web"].credential.as_deref(),
            Some("op-web")
        );
        assert_eq!(
            cfg.providers.onepassword.previews["web"]
                .credential
                .as_deref(),
            Some("op-web-preview")
        );
        for suffix in [
            "credential = ''",
            "credential = 'op-'",
            "credential = '/etc/token'",
            "credential = 'op-web/../admin'",
            "credential = 'op-web:other'",
            "credential = 'other-secret'",
            "alias = ' '",
            "keys = []",
            "keys = ['TOKEN','TOKEN']",
            "keys = ['__admin']",
            "keys = ['OP_SERVICE_ACCOUNT_TOKEN']",
            "key = ['TOKEN']",
        ] {
            std::fs::write(&path, format!("{config}{suffix}")).unwrap();
            assert!(load_config_check(dir.path()).is_err(), "{suffix}");
        }
        std::fs::write(
            &path,
            config.replace("abcdefghijklmnopqrstuvwxyz", "web-prod"),
        )
        .unwrap();
        assert!(load_config(dir.path()).is_err());
    }

    #[test]
    fn load_config_no_apps() {
        let dir = setup_config_dir();
        let (cfg, apps) = load_config(dir.path()).unwrap();
        assert_eq!(cfg.auth.secret, "test-secret");
        assert!(apps.is_empty());
    }

    #[test]
    fn load_config_with_valid_app() {
        let dir = setup_config_dir();

        write_file(
            &dir.path().join("apps"),
            "webapp.toml",
            r#"
[app]
name = "webapp"
image = "ghcr.io/org/webapp:latest"

[routing]
domain = "webapp.example.com"
port = 3000

[health]

[deploy]

[env]
LOG_LEVEL = "info"
"#,
        );

        let (_cfg, apps) = load_config(dir.path()).unwrap();
        assert!(apps.contains_key("webapp"));
        let app = &apps["webapp"];
        assert_eq!(app.routing.port, Some(3000));
        assert_eq!(app.env["LOG_LEVEL"], "info");
    }

    #[test]
    fn load_config_name_mismatch() {
        let dir = setup_config_dir();

        // File is named "wrong.toml" but app.name is "different"
        write_file(
            &dir.path().join("apps"),
            "wrong.toml",
            r#"
[app]
name = "different"
image = "example.com/app:v1"

[routing]
domain = "app.example.com"
port = 8080

[health]

[deploy]
"#,
        );

        let err = load_config(dir.path()).unwrap_err();
        match err {
            ConfigError::NameMismatch {
                filename,
                config_name,
            } => {
                assert_eq!(filename, "wrong");
                assert_eq!(config_name, "different");
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn load_config_env_var_in_secret() {
        // SAFETY: single-threaded test, no concurrent env access.
        unsafe { std::env::set_var("SLIP_TEST_SECRET_TOKEN", "resolved-secret") };

        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "${SLIP_TEST_SECRET_TOKEN}"


[storage]
"#,
        );

        let (cfg, _) = load_config(dir.path()).unwrap();
        assert_eq!(cfg.auth.secret, "resolved-secret");
    }

    // ── RoutingConfig optional field deserialization ──────────────────────────

    #[test]
    fn routing_config_optional_fields_deserialize() {
        // RoutingConfig with no domain or port should deserialize to None
        let toml = r#"
[app]
name = "workerapp"
image = "worker:latest"

[routing]

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert!(
            cfg.routing.domain.is_none(),
            "domain should be None when omitted"
        );
        assert!(
            cfg.routing.port.is_none(),
            "port should be None when omitted"
        );
    }

    #[test]
    fn routing_config_with_fields_deserialize() {
        // RoutingConfig with domain and port should still work
        let toml = r#"
[app]
name = "webapp"
image = "web:latest"

[routing]
domain = "webapp.example.com"
port = 3000

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.routing.domain.as_deref(), Some("webapp.example.com"));
        assert_eq!(cfg.routing.port, Some(3000));
    }

    // ── Multi-route deserialization ──────────────────────────────────────────

    #[test]
    fn routing_config_with_multi_route() {
        let toml = r#"
[app]
name = "multiapp"
image = "web:latest"

[[routing.routes]]
hostname = "api.example.com"
port = 3000

[[routing.routes]]
hostname = "admin.example.com"
port = 3001

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.routing.routes.len(), 2);
        assert_eq!(
            cfg.routing.routes[0].hostname.as_deref(),
            Some("api.example.com")
        );
        assert_eq!(cfg.routing.routes[0].port, Some(3000));
        assert_eq!(
            cfg.routing.routes[1].hostname.as_deref(),
            Some("admin.example.com")
        );
        assert_eq!(cfg.routing.routes[1].port, Some(3001));
    }

    #[test]
    fn routing_config_multi_route_takes_precedence() {
        // When routes is non-empty, effective_routes returns routes, not domain/port
        let toml = r#"
[app]
name = "multiapp"
image = "web:latest"

[routing]
domain = "old.example.com"
port = 8080

[[routing.routes]]
hostname = "new.example.com"
port = 3000

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        let effective = cfg.routing.effective_routes();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].hostname.as_deref(), Some("new.example.com"));
        assert_eq!(effective[0].port, Some(3000));
    }

    #[test]
    fn routing_config_effective_routes_single() {
        let toml = r#"
[app]
name = "webapp"
image = "web:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        let effective = cfg.routing.effective_routes();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].hostname.as_deref(), Some("myapp.example.com"));
        assert_eq!(effective[0].port, Some(3000));
    }

    #[test]
    fn routing_config_effective_routes_worker() {
        let toml = r#"
[app]
name = "workerapp"
image = "worker:latest"

[routing]

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        let effective = cfg.routing.effective_routes();
        assert!(effective.is_empty());
    }

    #[test]
    fn routing_config_route_entry_port_defaults_to_none() {
        let toml = r#"
[app]
name = "multiapp"
image = "web:latest"

[[routing.routes]]
hostname = "api.example.com"

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.routing.routes.len(), 1);
        assert_eq!(
            cfg.routing.routes[0].hostname.as_deref(),
            Some("api.example.com")
        );
        assert!(cfg.routing.routes[0].port.is_none());
    }

    // ── Deploy timeout config tests ──────────────────────────────────────────

    #[test]
    fn parse_slip_config_with_deploy_section() {
        let toml = r#"
[server]

[caddy]

[auth]
secret = "s"


[storage]

[deploy]
timeout = "5m"
preview_timeout = "15m"
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        let deploy = cfg.deploy.expect("deploy config should be present");
        assert_eq!(deploy.timeout, Duration::from_secs(300));
        assert_eq!(deploy.preview_timeout, Duration::from_secs(900));
    }

    #[test]
    fn parse_slip_config_deploy_defaults() {
        let toml = r#"
[server]

[caddy]

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert!(cfg.deploy.is_none(), "deploy should be None when absent");
    }

    #[test]
    fn parse_app_config_with_timeout_override() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]

[deploy]
timeout = "30s"
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.deploy.timeout, Some(Duration::from_secs(30)));
    }

    #[test]
    fn parse_app_config_timeout_defaults_to_none() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp:latest"

[routing]
domain = "myapp.example.com"
port = 3000

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.deploy.timeout, None);
    }

    // ── TlsStrategy enum tests (SLIP-104 Phase 1) ───────────────────────────

    #[test]
    fn tls_strategy_serde_roundtrips_all_four_variants() {
        for (s, v) in [
            (TlsStrategy::Internal, "internal"),
            (TlsStrategy::Acme, "acme"),
            (TlsStrategy::CloudflareDns01, "cloudflare-dns01"),
            (TlsStrategy::Tailscale, "tailscale"),
        ] {
            let json = serde_json::to_string(&s).unwrap();
            assert_eq!(json, format!("\"{v}\""));
            let parsed: TlsStrategy = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, s);
        }
    }

    #[test]
    fn tls_strategy_toml_roundtrips() {
        let toml = r#"
[app]
name = "app"
image = "img:latest"

[routing]
domain = "app.test"
port = 80
tls = "internal"

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.routing.tls, Some(TlsStrategy::Internal));
    }

    #[test]
    fn tls_strategy_unknown_string_fails_at_deserialize() {
        let toml = r#"
[app]
name = "app"
image = "img:latest"

[routing]
domain = "app.test"
port = 80
tls = "bogus-strategy"

[health]

[deploy]
"#;
        let result: Result<AppConfig, _> = toml::from_str(toml);
        assert!(result.is_err(), "unknown TLS strategy must fail to parse");
    }

    #[test]
    fn tls_strategy_display_matches_wire_string() {
        assert_eq!(TlsStrategy::Internal.to_string(), "internal");
        assert_eq!(TlsStrategy::Acme.to_string(), "acme");
        assert_eq!(TlsStrategy::CloudflareDns01.to_string(), "cloudflare-dns01");
        assert_eq!(TlsStrategy::Tailscale.to_string(), "tailscale");
    }

    #[test]
    fn is_ts_net_host_true_for_ts_net() {
        assert!(is_ts_net_host("host.tailnet.ts.net"));
        assert!(is_ts_net_host("machine.example.ts.net"));
        // Wildcard subjects also match.
        assert!(is_ts_net_host("*.tailnet.ts.net"));
    }

    #[test]
    fn is_ts_net_host_false_for_non_ts_net() {
        assert!(!is_ts_net_host("deploy.example.com"));
        assert!(!is_ts_net_host("node.test"));
        assert!(!is_ts_net_host("10.0.0.1"));
    }

    #[test]
    fn validate_tls_strategy_internal_always_ok() {
        let ctx = ValidationCtx { acme_email: None };
        assert!(validate_tls_strategy(&TlsStrategy::Internal, Some("any.host"), &ctx).is_ok());
        assert!(validate_tls_strategy(&TlsStrategy::Internal, None, &ctx).is_ok());
    }

    #[test]
    fn validate_tls_strategy_acme_requires_email() {
        let ctx = ValidationCtx { acme_email: None };
        let err = validate_tls_strategy(&TlsStrategy::Acme, Some("deploy.example.com"), &ctx)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("acme_email"),
            "error must name the remedy: {msg}"
        );
    }

    #[test]
    fn validate_tls_strategy_acme_ok_with_email_via_fallback() {
        let ctx = ValidationCtx {
            acme_email: Some("ops@example.com"),
        };
        assert!(
            validate_tls_strategy(&TlsStrategy::Acme, Some("deploy.example.com"), &ctx).is_ok()
        );
    }

    #[test]
    fn validate_tls_strategy_cloudflare_dns01_requires_email() {
        let ctx = ValidationCtx { acme_email: None };
        assert!(
            validate_tls_strategy(&TlsStrategy::CloudflareDns01, Some("tailnet.ts.net"), &ctx)
                .is_err()
        );
    }

    #[test]
    fn validate_tls_strategy_tailscale_ok_for_ts_net_host() {
        let ctx = ValidationCtx { acme_email: None };
        assert!(
            validate_tls_strategy(&TlsStrategy::Tailscale, Some("host.tailnet.ts.net"), &ctx)
                .is_ok()
        );
    }

    #[test]
    fn validate_tls_strategy_tailscale_rejects_non_ts_net_host() {
        let ctx = ValidationCtx { acme_email: None };
        let err = validate_tls_strategy(&TlsStrategy::Tailscale, Some("deploy.example.com"), &ctx)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("*.ts.net"),
            "error must mention the remedy: {msg}"
        );
    }

    /// The deploy webhook is called from CI, so the default must produce a
    /// publicly trusted certificate. `internal` was the old default and left
    /// runners unable to verify the endpoint (GitHub issue #53).
    #[test]
    fn deploy_webhook_tls_defaults_to_acme() {
        assert_eq!(ServerDeployConfig::default().tls, TlsStrategy::Acme);

        let cfg: SlipConfig = toml::from_str(
            r#"
[server]

[caddy]

[auth]
secret = "s"

[storage]

[deploy]
domain = "deploy.example.com"
"#,
        )
        .expect("config parses");
        assert_eq!(cfg.deploy.expect("[deploy] present").tls, TlsStrategy::Acme);
    }

    #[test]
    fn validate_tls_strategy_acme_rejects_ts_net_host() {
        let ctx = ValidationCtx {
            acme_email: Some("ops@example.com"),
        };
        let err = validate_tls_strategy(&TlsStrategy::Acme, Some("box.tailnet.ts.net"), &ctx)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("tailscale"),
            "error must name the remedy: {msg}"
        );
    }

    #[test]
    fn format_duration_round_trips_through_parse_duration() {
        for original in [
            Duration::from_secs(0),
            Duration::from_secs(30),
            Duration::from_secs(600),
            Duration::from_millis(500),
            Duration::from_millis(1500),
        ] {
            let rendered = format_duration(&original);
            let parsed = duration_serde::parse_duration(&rendered)
                .unwrap_or_else(|e| panic!("'{rendered}' must parse back: {e}"));
            assert_eq!(parsed, original, "round-trip failed for '{rendered}'");
        }
    }

    /// Sub-second durations must survive serialization. The old serializer used
    /// `as_secs()`, so a 500ms health interval came back as `"0s"` and made
    /// `slip apply` report drift that could never converge.
    #[test]
    fn duration_serialize_preserves_sub_second_precision() {
        let cfg = HealthConfig {
            interval: Duration::from_millis(500),
            ..HealthConfig::default()
        };
        let json = serde_json::to_value(&cfg).expect("serializes");
        assert_eq!(json["interval"], "500ms");

        let back: HealthConfig = serde_json::from_value(json).expect("round-trips");
        assert_eq!(back.interval, Duration::from_millis(500));
    }

    #[test]
    fn resolve_acme_email_prefers_top_level() {
        let toml = r#"
[server]

[caddy]
admin_api = "http://localhost:2019"
acme_email = "top@example.com"

[caddy.tls]
email = "fallback@example.com"
dns_provider = "cloudflare"

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert_eq!(resolve_acme_email(&cfg).as_deref(), Some("top@example.com"));
    }

    #[test]
    fn resolve_acme_email_falls_back_to_caddy_tls_email() {
        let toml = r#"
[server]

[caddy]
admin_api = "http://localhost:2019"

[caddy.tls]
email = "fallback@example.com"
dns_provider = "cloudflare"

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert_eq!(
            resolve_acme_email(&cfg).as_deref(),
            Some("fallback@example.com")
        );
    }

    #[test]
    fn resolve_acme_email_none_when_both_absent() {
        let toml = r#"
[server]

[caddy]
admin_api = "http://localhost:2019"

[auth]
secret = "s"


[storage]
"#;
        let cfg: SlipConfig = toml::from_str(toml).unwrap();
        assert!(resolve_acme_email(&cfg).is_none());
    }

    #[test]
    fn routing_config_without_tls_deserializes_to_none() {
        let toml = r#"
[app]
name = "app"
image = "img:latest"

[routing]
domain = "app.example.com"
port = 80

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert!(
            cfg.routing.tls.is_none(),
            "absent tls must deserialize to None"
        );
    }

    #[test]
    fn route_entry_without_tls_deserializes_to_none() {
        let toml = r#"
[app]
name = "multiapp"
image = "web:latest"

[[routing.routes]]
hostname = "api.example.com"
port = 3000

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(toml).unwrap();
        assert_eq!(cfg.routing.routes.len(), 1);
        assert!(cfg.routing.routes[0].tls.is_none());
    }

    #[test]
    fn load_config_rejects_tailscale_on_non_ts_net_deploy_domain() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]
acme_email = "ops@example.com"

[auth]
secret = "s"


[storage]

[deploy]
domain = "deploy.example.com"
tls = "tailscale"
"#,
        );
        std::fs::create_dir(dir.path().join("apps")).unwrap();
        let err = load_config(dir.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("*.ts.net"),
            "must mention ts.net remedy: {msg}"
        );
    }

    #[test]
    fn load_config_rejects_acme_without_email() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"


[storage]

[deploy]
domain = "deploy.example.com"
tls = "acme"
"#,
        );
        std::fs::create_dir(dir.path().join("apps")).unwrap();
        let err = load_config(dir.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("acme_email"),
            "must mention acme_email remedy: {msg}"
        );
    }

    #[test]
    fn load_config_accepts_tailscale_on_ts_net_deploy_domain() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"


[storage]

[deploy]
domain = "host.tailnet.ts.net"
tls = "tailscale"
"#,
        );
        std::fs::create_dir(dir.path().join("apps")).unwrap();
        let (cfg, _) = load_config(dir.path()).unwrap();
        assert_eq!(cfg.deploy.unwrap().tls, TlsStrategy::Tailscale);
    }

    #[test]
    fn load_config_rejects_routing_tailscale_on_non_ts_net_route() {
        // routing.tls = "tailscale" with a non-.ts.net route hostname must fail
        // at load time (inherited strategy validation).
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"


[storage]
"#,
        );
        std::fs::create_dir(dir.path().join("apps")).unwrap();
        write_file(
            &dir.path().join("apps"),
            "myapp.toml",
            r#"
[app]
name = "myapp"
image = "img:latest"

[routing]
tls = "tailscale"

[[routing.routes]]
hostname = "deploy.example.com"

[health]

[deploy]
"#,
        );
        let err = load_config(dir.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("*.ts.net"),
            "must mention ts.net remedy for inherited routing.tls: {msg}"
        );
    }

    #[test]
    fn load_config_rejects_literal_dns_provider_token() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[caddy.tls]
email = "ops@example.com"
dns_provider = "cloudflare"

[caddy.tls.dns_provider_config]
api_token = "literal-secret-token-value-here-1234567890"

[auth]
secret = "s"


[storage]
"#,
        );
        std::fs::create_dir(dir.path().join("apps")).unwrap();
        let err = load_config(dir.path()).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("{env.*}") || msg.contains("placeholder"),
            "must mention {{env.*}} placeholder requirement: {msg}"
        );
    }

    #[test]
    fn load_config_accepts_env_placeholder_dns_provider_token() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[caddy.tls]
email = "ops@example.com"
dns_provider = "cloudflare"

[caddy.tls.dns_provider_config]
api_token = "{env.CF_API_TOKEN}"

[auth]
secret = "s"


[storage]
"#,
        );
        std::fs::create_dir(dir.path().join("apps")).unwrap();
        let (cfg, _) = load_config(dir.path()).unwrap();
        assert!(cfg.caddy.tls.is_some());
    }

    // ── parse_env_file ────────────────────────────────────────────────────────

    #[test]
    fn parse_env_file_basic() {
        let dir = setup_config_dir();
        let env_path = dir.path().join("slip.env");
        write_file(
            dir.path(),
            "slip.env",
            "# A comment\n\
             SLIP_SECRET=hunter2\n\
             GHCR_TOKEN=ghp_abc123\n\
             \n\
             QUOTED=\"with spaces\"\n\
             SINGLE='single quoted'\n",
        );
        let vars = parse_env_file(&env_path).unwrap();
        assert_eq!(vars.get("SLIP_SECRET").unwrap(), "hunter2");
        assert_eq!(vars.get("GHCR_TOKEN").unwrap(), "ghp_abc123");
        assert_eq!(vars.get("QUOTED").unwrap(), "with spaces");
        assert_eq!(vars.get("SINGLE").unwrap(), "single quoted");
        // Comment + blank line ignored.
        assert_eq!(vars.len(), 4);
    }

    #[test]
    fn parse_env_file_rejects_export() {
        let dir = setup_config_dir();
        let env_path = dir.path().join("slip.env");
        write_file(dir.path(), "slip.env", "export FOO=bar\n");
        let err = parse_env_file(&env_path).unwrap_err();
        assert!(err.to_string().contains("export"), "reject `export` prefix");
    }

    #[test]
    fn parse_env_file_rejects_missing_equals() {
        let dir = setup_config_dir();
        let env_path = dir.path().join("slip.env");
        write_file(dir.path(), "slip.env", "NO_EQUALS_HERE\n");
        let err = parse_env_file(&env_path).unwrap_err();
        assert!(err.to_string().contains("missing '='"));
    }

    #[test]
    fn parse_env_file_comments_and_blanks() {
        let dir = setup_config_dir();
        let env_path = dir.path().join("slip.env");
        write_file(
            dir.path(),
            "slip.env",
            "# header\n\
             \n\
             KEY=val\n",
        );
        let vars = parse_env_file(&env_path).unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars.get("KEY").unwrap(), "val");
    }

    // ── load_config_check (warn-mode) ────────────────────────────────────────

    #[test]
    fn load_config_check_warns_on_unresolved_env() {
        let dir = setup_config_dir();
        // Override slip.toml with an env-ref secret that is NOT set.
        // SAFETY: single-threaded test.
        unsafe { std::env::remove_var("SLIP_DEFINITELY_UNSET_FOR_CHECK") };
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]
listen = "0.0.0.0:7890"

[caddy]
admin_api = "http://localhost:2019"

[auth]
secret = "${SLIP_DEFINITELY_UNSET_FOR_CHECK}"

[storage]
path = "/tmp/slip-test"
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let (cfg, _apps, warnings) = load_config_check(dir.path()).unwrap();
        // Warn-mode: placeholder left in place, warning collected, no error.
        assert_eq!(cfg.auth.secret, "${SLIP_DEFINITELY_UNSET_FOR_CHECK}");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("SLIP_DEFINITELY_UNSET_FOR_CHECK")),
            "warning should mention the unresolved var: {warnings:?}"
        );
    }

    #[test]
    fn load_config_check_resolves_with_env_var_set() {
        let dir = setup_config_dir();
        // SAFETY: single-threaded test.
        unsafe { std::env::set_var("SLIP_TEST_CHECK_VAR", "resolved-val") };
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]
listen = "0.0.0.0:7890"

[caddy]
admin_api = "http://localhost:2019"

[auth]
secret = "${SLIP_TEST_CHECK_VAR}"

[storage]
path = "/tmp/slip-test"
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let (cfg, _apps, warnings) = load_config_check(dir.path()).unwrap();
        assert_eq!(cfg.auth.secret, "resolved-val");
        assert!(
            warnings.is_empty(),
            "no warnings when env is set: {warnings:?}"
        );
    }

    #[test]
    fn load_config_check_registry_token_warns() {
        let dir = setup_config_dir();
        // SAFETY: single-threaded test.
        unsafe { std::env::remove_var("SLIP_REG_TOKEN_UNSET") };
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"

[registries.ghcr]
url = "ghcr.io"
token = "${SLIP_REG_TOKEN_UNSET}"

[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let (cfg, _apps, warnings) = load_config_check(dir.path()).unwrap();
        // Placeholder left in place.
        assert_eq!(
            cfg.registries.registries["ghcr"].token.as_deref(),
            Some("${SLIP_REG_TOKEN_UNSET}")
        );
        assert!(
            warnings.iter().any(|w| w.contains("SLIP_REG_TOKEN_UNSET")),
            "warning should mention the registry token var: {warnings:?}"
        );
    }

    #[test]
    fn load_config_check_structural_error_still_fails() {
        let dir = tempfile::tempdir().unwrap();
        // A config that fails to parse (missing required [auth] table).
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let err = load_config_check(dir.path()).unwrap_err();
        // Structural errors hard-fail even in warn mode.
        assert!(
            err.to_string().contains("auth") || err.to_string().contains("missing"),
            "structural parse error should hard-fail: {err}"
        );
    }

    #[test]
    fn load_config_with_mode_strict_still_hard_fails() {
        // Production strict mode must still hard-fail on unresolved env.
        let dir = setup_config_dir();
        // SAFETY: single-threaded test.
        unsafe { std::env::remove_var("SLIP_STRICT_UNSET_XYZ") };
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "${SLIP_STRICT_UNSET_XYZ}"

[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let err = load_config_with_mode(dir.path(), ResolveMode::Strict).unwrap_err();
        assert!(
            err.to_string().contains("SLIP_STRICT_UNSET_XYZ"),
            "strict mode should hard-fail on unresolved env: {err}"
        );
    }

    // ── registry url validation/normalization at load (SLIP-105 review #3) ────

    #[test]
    fn load_config_normalizes_registry_url_scheme_and_slash() {
        // A TOML url with a scheme + trailing slash should be normalized at load
        // so it matches image refs at pull time (review #3: silent-misconfig footgun).
        let dir = setup_config_dir();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"

[registries.ghcr]
url = "https://ghcr.io/"
token = "tok"

[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let (cfg, _apps) = load_config(dir.path()).unwrap();
        assert_eq!(
            cfg.registries.registries["ghcr"].url, "ghcr.io",
            "scheme + trailing slash should be normalized at load"
        );
    }

    #[test]
    fn load_config_rejects_registry_url_with_path() {
        // A TOML url with a path component must hard-fail at load (not silently
        // never match an image ref at pull time).
        let dir = setup_config_dir();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"

[registries.ghcr]
url = "ghcr.io/team"
token = "tok"

[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let err = load_config(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("registries.<name>.url")
                && err.to_string().contains("host[:port] only"),
            "path-bearing url should fail loudly at load: {err}"
        );
    }

    #[test]
    fn load_config_check_also_validates_registry_url() {
        // The --check (warn) path must also validate registry urls — an invalid
        // url is a structural error, not a missing-env warning.
        let dir = setup_config_dir();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"

[registries.ghcr]
url = "ghcr.io/team"
token = "tok"

[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let err = load_config_check(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("host[:port] only"),
            "--check should still hard-fail on invalid url: {err}"
        );
    }

    #[test]
    fn load_config_lowercases_registry_url() {
        // Case-insensitive host matching (Docker convention): an uppercase host
        // is normalized to lowercase at load.
        let dir = setup_config_dir();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]

[caddy]

[auth]
secret = "s"

[registries.ghcr]
url = "GHCR.IO"
token = "tok"

[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        let (cfg, _apps) = load_config(dir.path()).unwrap();
        assert_eq!(
            cfg.registries.registries["ghcr"].url, "ghcr.io",
            "uppercase host should be lowercased at load"
        );
    }

    #[test]
    fn parse_pre_swap_hook_toml_and_json_round_trip() {
        let toml = r#"
[app]
name = "myapp"
image = "ghcr.io/org/myapp"

[routing]
domain = "myapp.example.com"
port = 3000

[health]
path = "/healthz"

[deploy]
strategy = "blue-green"

[deploy.hooks.pre_swap]
command = ["node", "server/migrate.mjs"]
timeout = "2m"
env_from_secrets = { DATABASE_URL = "MIGRATION_DATABASE_URL" }
"#;
        let parsed: AppConfig = toml::from_str(toml).unwrap();
        let hook = parsed.deploy.pre_swap_hook().expect("pre_swap hook parsed");
        assert_eq!(hook.command, vec!["node", "server/migrate.mjs"]);
        assert_eq!(hook.timeout, Duration::from_secs(120));
        assert_eq!(
            hook.env_from_secrets
                .get("DATABASE_URL")
                .map(String::as_str),
            Some("MIGRATION_DATABASE_URL")
        );

        // JSON round-trip preserves duration as string (not float).
        let json_val = serde_json::to_value(&parsed.deploy).unwrap();
        assert_eq!(json_val["hooks"]["pre_swap"]["timeout"], "120s");
        let round_tripped: DeployConfig = serde_json::from_value(json_val).unwrap();
        assert_eq!(round_tripped.pre_swap_hook(), Some(hook));

        // TOML round-trip preserves all fields.
        let serialized_toml = toml::to_string_pretty(&parsed).unwrap();
        let reparsed: AppConfig = toml::from_str(&serialized_toml).unwrap();
        assert_eq!(reparsed.deploy.pre_swap_hook(), Some(hook));
    }

    #[test]
    fn parse_pre_swap_hook_default_timeout() {
        let toml = r#"
[deploy.hooks.pre_swap]
command = ["echo", "ok"]
"#;
        #[derive(Deserialize)]
        struct Wrapper {
            deploy: DeployConfig,
        }
        let w: Wrapper = toml::from_str(toml).unwrap();
        let hook = w.deploy.pre_swap_hook().expect("pre_swap hook parsed");
        assert_eq!(hook.timeout, DEFAULT_HOOK_TIMEOUT);
        assert!(hook.env_from_secrets.is_empty());
    }

    #[test]
    fn validate_pre_swap_hook_rejects_invalid_inputs() {
        let cases = [
            PreSwapHookConfig {
                command: vec![],
                timeout: Duration::from_secs(60),
                env_from_secrets: BTreeMap::new(),
            },
            PreSwapHookConfig {
                command: vec!["   ".to_string()],
                timeout: Duration::from_secs(60),
                env_from_secrets: BTreeMap::new(),
            },
            PreSwapHookConfig {
                command: vec!["migrate".to_string()],
                timeout: Duration::ZERO,
                env_from_secrets: BTreeMap::new(),
            },
            PreSwapHookConfig {
                command: vec!["migrate".to_string()],
                timeout: Duration::from_secs(60),
                env_from_secrets: BTreeMap::from([(
                    "BAD-KEY".to_string(),
                    "MIGRATION_URL".to_string(),
                )]),
            },
            PreSwapHookConfig {
                command: vec!["migrate".to_string()],
                timeout: Duration::from_secs(60),
                env_from_secrets: BTreeMap::from([(
                    "LEAK".to_string(),
                    "__deploy_key".to_string(),
                )]),
            },
        ];
        for hook in &cases {
            assert!(
                validate_pre_swap_hook(hook).is_err(),
                "expected invalid hook: {hook:?}"
            );
        }
    }

    // ── Loopback listen routing tests ────────────────────────────────────────

    #[test]
    fn parse_loopback_listen_addr_accepts_ipv4_and_ipv6_loopback() {
        let v4 = parse_loopback_listen_addr("127.0.0.1:14889").unwrap();
        assert_eq!(v4.to_string(), "127.0.0.1:14889");

        let v4_alt = parse_loopback_listen_addr("127.0.0.2:8080").unwrap();
        assert_eq!(v4_alt.to_string(), "127.0.0.2:8080");

        let v6 = parse_loopback_listen_addr("[::1]:14889").unwrap();
        assert_eq!(v6.to_string(), "[::1]:14889");
    }

    #[test]
    fn parse_loopback_listen_addr_rejects_non_loopback_and_invalid() {
        for bad in [
            "0.0.0.0:14889",
            "[::]:14889",
            ":14889",
            "203.0.113.10:14889",
            "192.168.1.10:14889",
            "localhost:14889",
            "127.0.0.1:0",
            "[::1]:0",
            "",
            "not-an-addr",
        ] {
            assert!(
                parse_loopback_listen_addr(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn routing_listen_round_trip_single_and_multi_route() {
        let single_toml = r#"
[app]
name = "tunneled"
image = "ghcr.io/org/tunneled"

[routing]
listen = "127.0.0.1:14889"
port = 3000

[health]

[deploy]
"#;
        let cfg: AppConfig = toml::from_str(single_toml).unwrap();
        assert_eq!(cfg.routing.listen.as_deref(), Some("127.0.0.1:14889"));
        assert!(cfg.routing.domain.is_none());
        let effective = cfg.routing.effective_routes();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].listen.as_deref(), Some("127.0.0.1:14889"));
        assert!(effective[0].hostname.is_none());
        assert_eq!(effective[0].port, Some(3000));

        // Round-trip through TOML serialization.
        let serialized = toml::to_string_pretty(&cfg).unwrap();
        let reparsed: AppConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(reparsed.routing.listen.as_deref(), Some("127.0.0.1:14889"));
        assert_eq!(reparsed.routing.port, Some(3000));

        let multi_toml = r#"
[app]
name = "multi"
image = "ghcr.io/org/multi"

[[routing.routes]]
listen = "127.0.0.1:14889"
port = 3000

[[routing.routes]]
listen = "[::1]:14890"
port = 3001

[health]

[deploy]
"#;
        let multi: AppConfig = toml::from_str(multi_toml).unwrap();
        validate_app_routing("multi", &multi.routing).unwrap();
        let serialized_multi = toml::to_string_pretty(&multi).unwrap();
        let reparsed_multi: AppConfig = toml::from_str(&serialized_multi).unwrap();
        assert_eq!(reparsed_multi.routing.routes.len(), 2);
        assert_eq!(
            reparsed_multi.routing.routes[0].listen.as_deref(),
            Some("127.0.0.1:14889")
        );
        assert_eq!(
            reparsed_multi.routing.routes[1].listen.as_deref(),
            Some("[::1]:14890")
        );
    }

    #[test]
    fn validate_app_routing_rejects_conflicts_and_tls_on_listen() {
        // domain + listen mutually exclusive
        let both = RoutingConfig {
            domain: Some("app.example.com".to_string()),
            listen: Some("127.0.0.1:14889".to_string()),
            port: Some(3000),
            ..Default::default()
        };
        assert!(
            validate_app_routing("app", &both)
                .unwrap_err()
                .to_string()
                .contains("mutually exclusive")
        );

        // tls on flat listen rejected
        let tls_flat = RoutingConfig {
            listen: Some("127.0.0.1:14889".to_string()),
            port: Some(3000),
            tls: Some(TlsStrategy::Internal),
            ..Default::default()
        };
        assert!(
            validate_app_routing("app", &tls_flat)
                .unwrap_err()
                .to_string()
                .contains("tls")
        );

        // hostname + listen on same RouteEntry rejected
        let route_both = RoutingConfig {
            routes: vec![RouteEntry {
                hostname: Some("a.example.com".to_string()),
                listen: Some("127.0.0.1:14889".to_string()),
                port: Some(3000),
                tls: None,
            }],
            ..Default::default()
        };
        assert!(validate_app_routing("app", &route_both).is_err());

        // neither hostname nor listen on RouteEntry rejected
        let route_neither = RoutingConfig {
            routes: vec![RouteEntry {
                hostname: None,
                listen: None,
                port: Some(3000),
                tls: None,
            }],
            ..Default::default()
        };
        assert!(validate_app_routing("app", &route_neither).is_err());

        // tls on listen RouteEntry rejected
        let route_tls = RoutingConfig {
            routes: vec![RouteEntry {
                hostname: None,
                listen: Some("127.0.0.1:14889".to_string()),
                port: Some(3000),
                tls: Some(TlsStrategy::Internal),
            }],
            ..Default::default()
        };
        assert!(validate_app_routing("app", &route_tls).is_err());

        // duplicate listen within same app (including canonical IPv6) rejected
        let dup_same = RoutingConfig {
            routes: vec![
                RouteEntry {
                    hostname: None,
                    listen: Some("[::1]:14889".to_string()),
                    port: Some(3000),
                    tls: None,
                },
                RouteEntry {
                    hostname: None,
                    listen: Some("[0:0:0:0:0:0:0:1]:14889".to_string()),
                    port: Some(3001),
                    tls: None,
                },
            ],
            ..Default::default()
        };
        assert!(
            validate_app_routing("app", &dup_same)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
    }

    #[test]
    fn load_config_rejects_duplicate_listen_across_apps() {
        let dir = setup_config_dir();
        write_file(
            dir.path(),
            "slip.toml",
            r#"
[server]
[caddy]
[auth]
secret = "s"
[storage]
"#,
        );
        std::fs::create_dir_all(dir.path().join("apps")).unwrap();
        write_file(
            dir.path(),
            "apps/alpha.toml",
            r#"
[app]
name = "alpha"
image = "nginx:latest"

[routing]
listen = "127.0.0.1:14889"
port = 80

[health]
[deploy]
"#,
        );
        write_file(
            dir.path(),
            "apps/beta.toml",
            r#"
[app]
name = "beta"
image = "nginx:latest"

[routing]
listen = "127.0.0.1:14889"
port = 80

[health]
[deploy]
"#,
        );

        let err = load_config(dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("duplicate routing.listen"),
            "expected duplicate listen error across apps, got: {err}"
        );
    }

    // ── Security, pids_limit, and command validation + round-trip ────────────

    #[test]
    fn validate_security_config_accepts_valid_inputs() {
        let sec = AppSecurityConfig {
            user: Some("1000:1000".to_string()),
            read_only: true,
            no_new_privileges: true,
            cap_drop: vec!["ALL".to_string(), "NET_RAW".to_string()],
            tmpfs: vec![
                "/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777,uid=1000,gid=1000,nr_inodes=4096"
                    .to_string(),
                "/run".to_string(),
            ],
        };
        assert!(validate_security_config(&sec).is_ok());

        for user in [
            "nobody",
            "node",
            "node:node",
            "app_user:app-group",
            "1000",
            "u.1:g_2",
        ] {
            let s = AppSecurityConfig {
                user: Some(user.to_string()),
                ..Default::default()
            };
            assert!(validate_security_config(&s).is_ok(), "user '{user}'");
        }
    }

    #[test]
    fn validate_security_config_rejects_invalid_inputs() {
        for bad_user in [
            "",
            "root",
            "root:root",
            "0",
            "0:0",
            "00:1000",
            "0:1000",
            "-1",
            ".",
            "..",
            "4294967296",
            "1000:4294967296",
            "1000:1000:extra",
            "root user",
            "1000\n",
            "a\0b",
            ":1000",
            "1000:",
        ] {
            let s = AppSecurityConfig {
                user: Some(bad_user.to_string()),
                ..Default::default()
            };
            assert!(
                validate_security_config(&s).is_err(),
                "expected invalid user '{bad_user}'"
            );
        }

        for bad_cap in ["", "all", "CAP_ALL", "NET-RAW", "123", "NET RAW"] {
            let s = AppSecurityConfig {
                cap_drop: vec![bad_cap.to_string()],
                ..Default::default()
            };
            assert!(
                validate_security_config(&s).is_err(),
                "expected invalid cap_drop '{bad_cap}'"
            );
        }

        for bad_tmpfs in [
            vec!["tmp"],
            vec!["/"],
            vec!["//tmp"],
            vec!["/tmp/"],
            vec!["/tmp/."],
            vec!["/tmp/../etc"],
            vec!["/proc"],
            vec!["/proc/self"],
            vec!["/sys"],
            vec!["/dev/shm"],
            vec!["/tmp with space"],
            vec!["/tmp\n:rw"],
            vec!["/tmp:"],
            vec!["/tmp:rw:Z"],
            vec!["/tmp:rw,,nosuid"],
            vec!["/tmp:suid"],
            vec!["/tmp:dev"],
            vec!["/tmp:exec"],
            vec!["/tmp:bind"],
            vec!["/tmp:rshared"],
            vec!["/tmp:context=unconfined_u:object_r:container_file_t:s0"],
            vec!["/tmp:size=0"],
            vec!["/tmp:mode=999"],
            vec!["/tmp:rw\0"],
            vec!["/tmp", "/tmp:size=64m"],
        ] {
            let s = AppSecurityConfig {
                tmpfs: bad_tmpfs.into_iter().map(String::from).collect(),
                ..Default::default()
            };
            assert!(
                validate_security_config(&s).is_err(),
                "expected invalid tmpfs {:?}",
                s.tmpfs
            );
        }
    }

    #[test]
    fn app_security_config_rejects_unknown_fields() {
        for bad_toml in [
            "[security]\nprivileged = true\n",
            "[security]\ncap_add = [\"SYS_ADMIN\"]\n",
            "[security]\nread_only_rootfs = true\n",
            "[security]\nno_new_privs = true\n",
        ] {
            #[derive(Deserialize)]
            struct Wrapper {
                #[allow(dead_code)]
                security: AppSecurityConfig,
            }
            assert!(
                toml::from_str::<Wrapper>(bad_toml).is_err(),
                "expected deny_unknown_fields to reject:\n{bad_toml}"
            );
        }
    }

    #[test]
    fn validate_resource_and_command_inputs() {
        assert!(
            validate_resource_config(&ResourceConfig {
                pids_limit: Some(64),
                ..Default::default()
            })
            .is_ok()
        );
        for bad_pids in [0, -1, -100] {
            assert!(
                validate_resource_config(&ResourceConfig {
                    pids_limit: Some(bad_pids),
                    ..Default::default()
                })
                .is_err()
            );
        }

        assert!(validate_app_command(None).is_ok());
        assert!(validate_app_command(Some(&["node".into(), "dist/jobs.cjs".into()])).is_ok());
        assert!(validate_app_command(Some(&[])).is_err());
        assert!(validate_app_command(Some(&[String::new()])).is_err());
        assert!(validate_app_command(Some(&["sh\n-c".into()])).is_err());
        assert!(validate_app_command(Some(&["sh\0".into()])).is_err());
        assert!(validate_app_command(Some(&["node".into(), "a\0b".into()])).is_err());
    }

    #[test]
    fn app_config_hardening_toml_round_trip_and_load_validation() {
        let dir = setup_config_dir();
        write_file(
            dir.path(),
            "slip.toml",
            "[server]\n[caddy]\n[auth]\nsecret = \"s\"\n[storage]\n",
        );

        let app_toml = r#"
[app]
name = "jobs"
image = "ghcr.io/org/jobs"
command = ["node", "dist/jobs.cjs"]

[health]

[deploy]

[resources]
memory = "256m"
pids_limit = 64

[security]
user = "1000:1000"
read_only = true
no_new_privileges = true
cap_drop = ["ALL"]
tmpfs = ["/tmp:rw,nosuid,nodev,size=128m,uid=1000,gid=1000"]
"#;
        let parsed: AppConfig = toml::from_str(app_toml).unwrap();
        write_app_config(dir.path(), &parsed).unwrap();

        let (_slip, apps) = load_config(dir.path()).unwrap();
        let loaded = &apps["jobs"];
        assert_eq!(
            loaded.app.command.as_deref(),
            Some(&["node".to_string(), "dist/jobs.cjs".to_string()][..])
        );
        assert_eq!(loaded.resources.pids_limit, Some(64));
        assert_eq!(loaded.security, parsed.security);

        // App without [security] does not emit a [security] section when written.
        let mut minimal = parsed.clone();
        minimal.app.name = "plain".to_string();
        minimal.app.command = None;
        minimal.resources.pids_limit = None;
        minimal.security = AppSecurityConfig::default();
        write_app_config(dir.path(), &minimal).unwrap();
        let raw_plain = std::fs::read_to_string(dir.path().join("apps/plain.toml")).unwrap();
        assert!(
            !raw_plain.contains("[security]"),
            "empty security config should be omitted from TOML:\n{raw_plain}"
        );

        // Invalid pids_limit fails load_config.
        write_file(
            dir.path(),
            "apps/bad.toml",
            "[app]\nname = \"bad\"\nimage = \"img\"\n[health]\n[deploy]\n[resources]\npids_limit = 0\n",
        );
        assert!(load_config(dir.path()).is_err());
    }
}
