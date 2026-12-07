//! Caddy admin API client for dynamic route management.

use crate::config::{CaddyTlsConfig, NON_PUBLIC_TLDS, TlsStrategy, is_ts_net_host};
use crate::error::CaddyError;
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};

// ─── Types ─────────────────────────────────────────────────────────────────────

/// A single route to be registered with the reverse proxy.
///
/// Represents either a hostname route on the `:443` `slip` server (`listen: None`)
/// or a fixed loopback HTTP-only listener (`listen: Some(addr)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Hostname for `:443` SNI/Host routing (empty when `listen` is `Some`).
    pub hostname: String,
    /// Fixed loopback HTTP-only listener address (e.g. `127.0.0.1:14889`).
    pub listen: Option<SocketAddr>,
    /// Upstream localhost port of the running container.
    pub port: u16,
}

impl Route {
    /// Construct a hostname route served on the `:443` `slip` server.
    pub fn hostname(hostname: impl Into<String>, port: u16) -> Self {
        Self {
            hostname: hostname.into(),
            listen: None,
            port,
        }
    }

    /// Construct a loopback HTTP-only listener route (`automatic_https` disabled).
    pub fn listen(addr: SocketAddr, port: u16) -> Self {
        Self {
            hostname: String::new(),
            listen: Some(addr),
            port,
        }
    }
}

// ─── Pure TLS policy builder ───────────────────────────────────────────────────

/// Default production Let's Encrypt ACME directory.
const DEFAULT_ACME_CA: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// Build a Caddy TLS automation policy as a pure `serde_json::Value`.
///
/// This is the single, generalized policy builder for all four strategies.
/// It does NOT talk to Caddy, it's pure and unit-testable in isolation.
///
/// # Arguments
/// * `subjects`, the host(s) this policy applies to (e.g. `["deploy.example.com"]`,
///   `["*.preview.example.com"]`).
/// * `strategy`, the TLS strategy.
/// * `dns_config`, DNS-01 provider config (required for `CloudflareDns01`).
/// * `acme_email`, ACME contact email (required for `Acme`/`CloudflareDns01`).
/// * `ca_url`, ACME CA URL override (None = production LE directory).
///
/// # Output shapes
/// - `Internal` → `{"subjects":[...], "issuers":[{"module":"internal"}]}`
/// - `Acme` → `{"subjects":[...], "issuers":[{"module":"acme","ca":...,"email":...}]}`
/// - `CloudflareDns01` → the existing `configure_tls` shape, parameterized by `subjects`.
/// - `Tailscale` → `{"subjects":[...], "get_certificate":[{"via":"tailscale"}]}`, NO `issuers`.
pub fn build_tls_policy(
    subjects: &[String],
    strategy: TlsStrategy,
    dns_config: Option<&CaddyTlsConfig>,
    acme_email: Option<&str>,
    ca_url: Option<&str>,
) -> Value {
    let subjects_json: Vec<Value> = subjects.iter().map(|s| Value::from(s.as_str())).collect();
    match strategy {
        TlsStrategy::Internal => json!({
            "subjects": subjects_json,
            "issuers": [{"module": "internal"}]
        }),
        TlsStrategy::Acme => {
            let ca = ca_url.unwrap_or(DEFAULT_ACME_CA);
            let mut issuer = json!({
                "module": "acme",
                "ca": ca,
            });
            if let Some(email) = acme_email {
                issuer["email"] = Value::from(email);
            }
            json!({
                "subjects": subjects_json,
                "issuers": [issuer]
            })
        }
        TlsStrategy::CloudflareDns01 => {
            let dns = dns_config.expect("CloudflareDns01 requires dns_config");
            let ca = ca_url.unwrap_or(if dns.staging {
                "https://acme-staging-v02.api.letsencrypt.org/directory"
            } else {
                DEFAULT_ACME_CA
            });

            // Build the DNS provider config (same shape as configure_tls).
            // Provider config fields are siblings of "name", not nested.
            let mut provider = json!({"name": dns.dns_provider});
            if let Some(config_table) = &dns.dns_provider_config {
                for (key, value) in config_table {
                    provider[key] = serde_json::to_value(value).unwrap_or(json!(null));
                }
            }

            let mut issuer = json!({
                "module": "acme",
                "ca": ca,
                "challenges": {
                    "dns": {
                        "provider": provider,
                        "propagation_delay": dns.propagation_delay,
                    }
                }
            });
            if let Some(email) = acme_email {
                issuer["email"] = Value::from(email);
            }

            json!({
                "subjects": subjects_json,
                "issuers": [issuer]
            })
        }
        TlsStrategy::Tailscale => {
            // Tailscale is a certificate MANAGER, not an issuer.
            // Caddy's implicitTailscaleManagersOnly() skips ACME provisioning
            // for all-.ts.net subjects with a Tailscale manager.
            // NO issuers[] key, adding one would cause public-CA log spam.
            json!({
                "subjects": subjects_json,
                "get_certificate": [{"via": "tailscale"}]
            })
        }
    }
}

// ─── Certificate probe (TLS handshake with SNI → leaf cert metadata) ──────────

/// Observed certificate metadata from a TLS handshake.
///
/// Used by `slip tls renew` to prove a certificate actually changed (fingerprint
/// and/or `notAfter` advanced) rather than relying on config/reload alone.
/// This is **observation only**, the TLS connection accepts any server
/// certificate (including self-signed/internal) without verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertProbe {
    /// SHA-256 fingerprint of the leaf certificate (hex).
    pub fingerprint: String,
    /// `notAfter` as an RFC 3339 string (e.g. `"2026-10-30T00:00:00Z"`), or
    /// `None` if the cert could not be parsed.
    pub not_after: Option<String>,
}

/// Probe a host's served TLS certificate by performing a raw TLS handshake
/// with SNI, accepting any certificate (including self-signed/internal).
///
/// Connects to `host:443`, does a TLS handshake with SNI=`host`, reads the
/// leaf certificate, and returns its SHA-256 fingerprint + notAfter.
///
/// This is **observation only**, no certificate verification is performed.
/// The purpose is to read public metadata (fingerprint, notAfter) to prove
/// that a renewal actually occurred, not to validate trust.
///
/// Returns `Ok(Some(probe))` on success, `Ok(None)` if no cert was served
/// (TLS handshake failed or no cert in chain), or `Err` on connection error.
pub async fn probe_cert(host: &str) -> Result<Option<CertProbe>, String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
    use tokio_rustls::TlsConnector;

    // A verifier that accepts any certificate, observation only.
    #[derive(Debug)]
    struct NoVerify;

    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::ED25519,
            ]
        }
    }

    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
        .with_no_client_auth();

    let connector = TlsConnector::from(std::sync::Arc::new(config));

    let addr = format!("{host}:443");
    let tcp = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(format!("TCP connect to {addr} failed: {e}")),
        Err(_) => return Err(format!("TCP connect to {addr} timed out (10s)")),
    };

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid server name '{host}': {e}"))?;

    let tls_stream = match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(format!("TLS handshake to {host}:443 failed: {e}")),
        Err(_) => return Err(format!("TLS handshake to {host}:443 timed out (10s)")),
    };

    // Extract the leaf certificate from the peer cert chain.
    let cert_chain = tls_stream.get_ref().1.peer_certificates();

    let Some(leaf) = cert_chain.and_then(|c| c.first()) else {
        return Ok(None);
    };

    // Compute SHA-256 fingerprint of the DER-encoded leaf cert.
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(leaf.as_ref());
    let fingerprint = hex::encode(hasher.finalize());

    // Parse notAfter using x509-parser.
    let not_after = parse_cert_not_after(leaf.as_ref());

    Ok(Some(CertProbe {
        fingerprint,
        not_after,
    }))
}

/// Parse the `notAfter` field from a DER-encoded X.509 certificate.
///
/// Returns an RFC 3339 string, or `None` if parsing fails.
pub fn parse_cert_not_after(der: &[u8]) -> Option<String> {
    use x509_parser::parse_x509_certificate;

    let (_, cert) = parse_x509_certificate(der).ok()?;
    let ts = cert.validity().not_after.timestamp();
    let dt = chrono::DateTime::from_timestamp(ts, 0)?;
    Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Compare two cert probes to determine if renewal occurred.
///
/// Returns `true` if the fingerprint changed OR the notAfter advanced
/// (including absent→present). Returns `false` if both are identical
/// or both are absent.
pub fn cert_renewed(before: Option<&CertProbe>, after: Option<&CertProbe>) -> bool {
    match (before, after) {
        (None, Some(_)) => true, // absent → valid cert
        (Some(b), Some(a)) => {
            b.fingerprint != a.fingerprint    // fingerprint changed
                || match (&b.not_after, &a.not_after) {
                    (Some(bn), Some(an)) => an > bn, // notAfter advanced
                    (None, Some(_)) => true,         // notAfter absent → present
                    _ => false,
                }
        }
        _ => false,
    }
}

/// Classification of a host for auto-internal TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsClassification {
    /// Host is non-public (TLD in allowlist or private/CGNAT IP literal) →
    /// auto-internal when no explicit TLS is set.
    NonPublic,
    /// Host is public → leave Caddy's automatic HTTPS untouched.
    Public,
}

/// Classify a host as non-public or public based on the TLD allowlist and
/// IP-literal checks (no live DNS resolution).
///
/// - TLD suffix match against `NON_PUBLIC_TLDS` → `NonPublic`.
/// - IP literal → private/CGNAT check via `is_private_or_cgnat`.
/// - `.ts.net` → always `Public` (handled by Tailscale manager, never internal).
pub fn classify_host_tls(host: &str) -> TlsClassification {
    // .ts.net is never auto-internal, handled by Tailscale manager.
    if is_ts_net_host(host) {
        return TlsClassification::Public;
    }
    // TLD suffix check.
    for tld in NON_PUBLIC_TLDS {
        if host.ends_with(tld) {
            return TlsClassification::NonPublic;
        }
    }
    // IP literal check.
    if let Ok(ip) = host.parse::<IpAddr>()
        && crate::doctor::is_private_or_cgnat(&ip)
    {
        return TlsClassification::NonPublic;
    }
    TlsClassification::Public
}

/// Decision for a route's TLS policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTlsDecision {
    /// Apply the given strategy (explicit override or auto-internal).
    Apply(TlsStrategy),
    /// Leave Caddy's default automatic HTTPS untouched (public absent-TLS).
    LeaveDefault,
}

/// Resolve the effective TLS decision for a route.
///
/// - Explicit `tls` override always wins.
/// - Absent TLS + non-public host → `Apply(Internal)` (kills LE spam).
/// - Absent TLS + public host → `LeaveDefault` (correction #3: no synthesized ACME).
pub fn resolve_route_tls(host: &str, explicit: Option<TlsStrategy>) -> RouteTlsDecision {
    if let Some(s) = explicit {
        return RouteTlsDecision::Apply(s);
    }
    match classify_host_tls(host) {
        TlsClassification::NonPublic => RouteTlsDecision::Apply(TlsStrategy::Internal),
        TlsClassification::Public => RouteTlsDecision::LeaveDefault,
    }
}

/// Abstraction over reverse-proxy route management used by the deploy
/// orchestrator. Implemented by [`CaddyClient`]; can be mocked in tests.
pub trait ReverseProxy: Send + Sync {
    /// Create or update the reverse-proxy route for an app.
    fn set_route<'a>(
        &'a self,
        app_name: &'a str,
        domain: &'a str,
        upstream_port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>;

    /// Remove the reverse-proxy route for an app.
    ///
    /// A 404 response (route already gone) is treated as success.
    fn remove_route<'a>(
        &'a self,
        app_name: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>;

    /// Create or update multiple routes for an app.
    ///
    /// Each route gets a unique `@id = "slip-{app_name}-{index}"`.
    fn set_routes<'a>(
        &'a self,
        app_name: &'a str,
        routes: &'a [Route],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>;

    /// Remove all routes for an app.
    ///
    /// `route_count` specifies how many `@id`s to delete (0..route_count).
    /// A 404 for any individual route is treated as success (idempotent).
    fn remove_routes<'a>(
        &'a self,
        app_name: &'a str,
        route_count: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>;

    /// Remove route slots in `start..end` for an app (both `:443` hostname
    /// routes and loopback `slip-listen-*` servers).
    fn remove_route_range<'a>(
        &'a self,
        app_name: &'a str,
        start: usize,
        end: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>;
}

impl ReverseProxy for CaddyClient {
    fn set_route<'a>(
        &'a self,
        app_name: &'a str,
        domain: &'a str,
        upstream_port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        let app_name = app_name.to_string();
        let domain = domain.to_string();
        Box::pin(async move {
            let routes = vec![Route::hostname(domain, upstream_port)];
            CaddyClient::set_routes(self, &app_name, &routes).await
        })
    }

    fn remove_route<'a>(
        &'a self,
        app_name: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        let app_name = app_name.to_string();
        Box::pin(async move { CaddyClient::remove_routes(self, &app_name, 1).await })
    }

    fn set_routes<'a>(
        &'a self,
        app_name: &'a str,
        routes: &'a [Route],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        let app_name = app_name.to_string();
        let routes = routes.to_vec();
        Box::pin(async move { CaddyClient::set_routes(self, &app_name, &routes).await })
    }

    fn remove_routes<'a>(
        &'a self,
        app_name: &'a str,
        route_count: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        let app_name = app_name.to_string();
        Box::pin(async move { CaddyClient::remove_routes(self, &app_name, route_count).await })
    }

    fn remove_route_range<'a>(
        &'a self,
        app_name: &'a str,
        start: usize,
        end: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        let app_name = app_name.to_string();
        Box::pin(async move { CaddyClient::remove_route_range(self, &app_name, start, end).await })
    }
}

/// Info needed to reconcile a single app's route.
#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub app_name: String,
    pub domain: String,
    pub listen: Option<SocketAddr>,
    pub port: u16,
}

/// Client for the Caddy admin API.
#[derive(Clone)]
pub struct CaddyClient {
    client: reqwest::Client,
    base_url: String,
    /// Serializes read-modify-write `POST /load` mutations (bootstrap and fresh
    /// loopback server creation) so concurrent deploys cannot clobber each other.
    load_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
}

impl CaddyClient {
    /// Create a new `CaddyClient` pointed at the given admin API base URL.
    ///
    /// # Example
    /// ```
    /// let client = slip_core::CaddyClient::new("http://localhost:2019".to_string());
    /// ```
    pub fn new(base_url: String) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            base_url,
            load_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Check if Caddy admin API is reachable.
    pub async fn ping(&self) -> Result<(), CaddyError> {
        let url = format!("{}/config/", self.base_url);
        let resp = self.client.get(&url).send().await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(CaddyError::Http(resp.error_for_status().unwrap_err()))
        }
    }

    /// Ensure the slip HTTP server block exists in Caddy.
    ///
    /// Idempotent: if the block already exists, this is a no-op.
    ///
    /// Works against a freshly-started Caddy whose config contains only the
    /// `admin` endpoint (no `apps` tree). Rather than POSTing into a path that
    /// may not exist yet (`config/apps/http/servers`), this reads the full
    /// config, merges the slip server block in, and atomically reloads it via
    /// `POST /load`, preserving any existing config (e.g. `admin`).
    ///
    /// ## Conflict detection (SLIP-88)
    ///
    /// Before merging, this method scans the existing config for any HTTP server
    /// (other than `slip`) that already claims `:443` (or whatever the `slip`
    /// server listens on). If found, it returns
    /// [`CaddyError::ListenerConflict`], a prescriptive error that names the
    /// conflicting server and the remedy, instead of crash-looping on a
    /// rejected `POST /load`.
    pub async fn bootstrap(&self) -> Result<(), CaddyError> {
        let _guard = self.load_lock.lock().await;
        // Fetch the current full config.
        let cfg_url = format!("{}/config/", self.base_url);
        let resp = self.client.get(&cfg_url).send().await?;
        let mut config: serde_json::Value = if resp.status().is_success() {
            resp.json().await.unwrap_or(serde_json::Value::Null)
        } else {
            serde_json::Value::Null
        };

        // If the slip server block already exists, nothing to do.
        if config.pointer("/apps/http/servers/slip").is_some() {
            return Ok(());
        }

        // ── SLIP-88: Detect listener conflict before POST /load ──────────────
        let slip_listener = ":443";
        if let Some(servers) = config
            .pointer("/apps/http/servers")
            .and_then(|v| v.as_object())
        {
            for (name, server) in servers {
                if name == "slip" {
                    continue;
                }
                if let Some(listen) = server.get("listen").and_then(|v| v.as_array())
                    && listen.iter().any(|l| l.as_str() == Some(slip_listener))
                {
                    return Err(CaddyError::ListenerConflict {
                        server: name.clone(),
                        listener: slip_listener.to_string(),
                    });
                }
            }
        }

        // Ensure we have an object to build on (fresh Caddy may return `null`).
        if !config.is_object() {
            config = json!({});
        }

        // Walk/create the nested structure: apps.http.servers.slip
        let root = config.as_object_mut().expect("config is an object");
        let apps = root.entry("apps").or_insert_with(|| json!({}));
        if !apps.is_object() {
            *apps = json!({});
        }
        let http = apps
            .as_object_mut()
            .expect("apps is an object")
            .entry("http")
            .or_insert_with(|| json!({}));
        if !http.is_object() {
            *http = json!({});
        }
        let servers = http
            .as_object_mut()
            .expect("http is an object")
            .entry("servers")
            .or_insert_with(|| json!({}));
        if !servers.is_object() {
            *servers = json!({});
        }
        servers
            .as_object_mut()
            .expect("servers is an object")
            .insert(
                "slip".to_string(),
                json!({
                    "listen": [":443"],
                    "routes": []
                }),
            );

        // Atomically load the merged config.
        let load_url = format!("{}/load", self.base_url);
        let load_resp = self.client.post(&load_url).json(&config).send().await?;

        if load_resp.status().is_success() {
            Ok(())
        } else {
            let status = load_resp.status();
            let text = load_resp.text().await.unwrap_or_default();
            Err(CaddyError::BootstrapFailed(format!(
                "POST {load_url} returned {status}: {text}"
            )))
        }
    }

    /// Register the deploy-webhook route and TLS policy in Caddy (SLIP-87).
    ///
    /// When `domain` is set, this method:
    /// 1. Creates a route with `@id = "slip-deploy-webhook"` that reverse-proxies
    ///    `<domain>` → `<upstream_addr>` (the slipd listen address).
    /// 2. Adds a TLS automation policy for `<domain>` using the configured
    ///    strategy (default: `"internal"` → Caddy local CA, self-signed).
    ///
    /// The route is slip-owned: it uses the `slip-*` @id prefix and is
    /// re-applied on every reconcile pass. It is NOT deleted by `remove_routes`
    /// (which targets `slip-{app_name}-{index}`, the deploy-webhook id is
    /// `slip-deploy-webhook`, no numeric suffix).
    ///
    /// When `domain` is `None`, this is a no-op (backwards compatible).
    ///
    /// # Arguments
    ///
    /// * `domain` - The deploy webhook domain (e.g. `"deploy.example.com"`).
    ///   Pass `None` to skip (no `[deploy]` section in config).
    /// * `tls_strategy` - TLS strategy (`TlsStrategy::Internal`, etc.).
    /// * `upstream_addr` - The slipd listen address (e.g. `"127.0.0.1:7890"`).
    /// * `acme_email` - Resolved ACME email (from `[caddy] acme_email` or fallback).
    /// * `dns_config` - DNS-01 config (required for `CloudflareDns01`).
    /// * `ca_url` - ACME CA URL override (None = production LE).
    pub async fn bootstrap_deploy(
        &self,
        domain: Option<&str>,
        tls_strategy: &TlsStrategy,
        upstream_addr: &str,
        acme_email: Option<&str>,
        dns_config: Option<&CaddyTlsConfig>,
        ca_url: Option<&str>,
    ) -> Result<(), CaddyError> {
        let domain = match domain {
            Some(d) => d,
            None => return Ok(()),
        };

        // ── 1. Register the deploy-webhook route ─────────────────────────────
        let route_id = "slip-deploy-webhook";
        let route_body = json!({
            "@id": route_id,
            "match": [{"host": [domain]}],
            "handle": [{
                "handler": "subroute",
                "routes": [{
                    "handle": [{
                        "handler": "reverse_proxy",
                        "upstreams": [{"dial": upstream_addr}]
                    }]
                }]
            }],
            "terminal": true
        });

        // Try to update an existing route via @id.
        let patch_url = format!("{}/id/{route_id}", self.base_url);
        let patch_resp = self
            .client
            .patch(&patch_url)
            .json(&route_body)
            .send()
            .await?;
        if !patch_resp.status().is_success() {
            // Route didn't exist, append it.
            let post_url = format!("{}/config/apps/http/servers/slip/routes", self.base_url);
            let post_resp = self.client.post(&post_url).json(&route_body).send().await?;
            if !post_resp.status().is_success() {
                let status = post_resp.status();
                let text = post_resp.text().await.unwrap_or_default();
                return Err(CaddyError::RouteUpdateFailed(format!(
                    "POST {post_url} returned {status}: {text}"
                )));
            }
        }

        // ── 2. Register the TLS automation policy ────────────────────────────
        let subjects = vec![domain.to_string()];
        let policy = build_tls_policy(&subjects, *tls_strategy, dns_config, acme_email, ca_url);
        self.upsert_tls_policy(&subjects, &policy).await?;

        Ok(())
    }

    /// Idempotent, ownership-safe upsert of a TLS automation policy.
    ///
    /// Slip owns *only* policies whose stable `@id` is `slip-tls-<subject>`.
    /// Subject equality alone is **not** proof of ownership, an unrelated
    /// policy covering the same subject is preserved and surfaced as a
    /// [`CaddyError::TlsPolicyConflict`] rather than being adopted or
    /// shadowed by an order-dependent duplicate.
    ///
    /// The algorithm reads the current `policies` array via GET, then
    /// partitions it. A *matched own* policy is one whose `@id` equals
    /// `slip-tls-<subject>`. The pre-`@id` subject fallback is kept *only*
    /// to locate a policy Slip already owns but whose `@id` was stripped.
    /// Even then it is treated as a conflict, not silently adopted, because
    /// current state cannot prove who created an untagged policy.
    ///
    /// If the matched own policy equals the desired policy, the upsert is a
    /// no-op (idempotent convergence). If it differs, the upsert replaces
    /// that element in place via `PATCH /id/<id>` with the full desired
    /// policy (`@id` re-stamped). This preserves array ordering and avoids
    /// the lost-policy window of DELETE-then-append (a failed PATCH leaves
    /// the existing element untouched). If the PATCH returns 404 (the owned
    /// entry disappeared concurrently), the upsert falls back to append.
    /// Any other PATCH failure is a prescriptive error, the existing policy
    /// is left in place.
    ///
    /// If no owned policy exists and no unowned policy conflicts on the
    /// same subject, the upsert ensures the parent `policies` array exists
    /// (create-only `PUT` when absent) and `POST`-appends one policy. If an
    /// unowned or untagged policy already covers the same subject, the
    /// upsert preserves it and returns [`CaddyError::TlsPolicyConflict`].
    ///
    /// The parent `tls/automation` object is **never** written as an
    /// initialization fallback, that was the v0.1.0 destructive operation
    /// (`POST /config/apps/tls/automation {"policies":[]}` replaced the
    /// whole array, wiping every pre-existing policy).
    ///
    /// Works for both `issuers`-based and `get_certificate`-based policies.
    pub async fn upsert_tls_policy(
        &self,
        subjects: &[String],
        policy: &Value,
    ) -> Result<(), CaddyError> {
        // Derive the stable @id from the first subject.
        let primary_subject = subjects.first().map(|s| s.as_str()).unwrap_or("unknown");
        let policy_id = tls_policy_id(primary_subject);

        let policies_url = format!("{}/config/apps/tls/automation/policies", self.base_url);
        let resp = self.client.get(&policies_url).send().await?;

        // Read the current policy collection before deciding what to change.
        // A 404 here means the `policies` key is absent, treat as empty.
        let policies: Vec<Value> = if resp.status().is_success() {
            resp.json().await.unwrap_or_default()
        } else {
            Vec::new()
        };

        // Partition: find the owned policy by exact @id, and detect any
        // unowned same-subject policy that would conflict with an append.
        let mut owned: Option<(usize, Value)> = None;
        let mut foreign_same_subject: Option<Value> = None;
        for (i, existing) in policies.iter().enumerate() {
            let id_match = existing
                .get("@id")
                .and_then(|v| v.as_str())
                .map(|s| s == policy_id)
                .unwrap_or(false);
            if id_match {
                owned = Some((i, existing.clone()));
                // An exact @id match is authoritative, stop scanning.
                break;
            }
            // Subject overlap check (used only for conflict detection, never
            // for adoption). A foreign policy covering the same subject
            // means an append would create an order-dependent duplicate.
            let subject_match = existing
                .get("subjects")
                .and_then(|s| s.as_array())
                .map(|subjects_arr| {
                    subjects_arr.iter().any(|s| {
                        s.as_str()
                            .map(|subj| subjects.iter().any(|req| req == subj))
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            if subject_match && foreign_same_subject.is_none() {
                foreign_same_subject = Some(existing.clone());
            }
        }

        // ── Branch 1: owned policy exists → compare, PATCH-in-place, or no-op ──
        if let Some((_idx, existing)) = &owned {
            // Compare bodies ignoring @id (we stamp it on the desired copy).
            let mut existing_cmp = existing.clone();
            if let Some(e_obj) = existing_cmp.as_object_mut() {
                e_obj.remove("@id");
            }
            if existing_cmp == *policy {
                // Bodies match (ignoring @id), idempotent no-op.
                return Ok(());
            }
            // Bodies differ, replace *this element in place* via PATCH /id/<id>.
            // PATCH is atomic per-request: a failure leaves the existing element
            // untouched (no lost-policy window, unlike DELETE-then-append).
            // It also preserves the element's array position.
            tracing::info!(
                policy_id = %policy_id,
                "replacing existing Slip-owned TLS policy in place (strategy transition or reconcile repair)"
            );
            return self.patch_tls_policy_in_place(&policy_id, policy).await;
        }

        // ── Branch 2: no owned policy, but a foreign one conflicts ──
        if let Some(_foreign) = &foreign_same_subject {
            // Preserve the foreign policy and surface a prescriptive conflict.
            // Do NOT adopt it and do NOT create an order-dependent duplicate.
            tracing::warn!(
                policy_id = %policy_id,
                subject = %primary_subject,
                "TLS policy conflict: unowned policy already covers this subject"
            );
            return Err(CaddyError::TlsPolicyConflict {
                subject: primary_subject.to_string(),
                policy_id: policy_id.clone(),
            });
        }

        // ── Branch 3: no owned policy, no conflict → append ──
        // Ensure the parent `policies` array exists using a create-only PUT.
        // `PUT /config/apps/tls/automation/policies` with body `[]` creates
        // the key if absent and returns 409 Conflict if it already exists.
        // a safe "create-if-absent" that never clobbers existing elements.
        // We only do this when the earlier GET did not return a successful
        // array (i.e. the key was absent).
        if policies.is_empty() {
            let put_url = format!("{}/config/apps/tls/automation/policies", self.base_url);
            let put_resp = self.client.put(&put_url).json(&json!([])).send().await?;
            // 409 Conflict = already exists (concurrent create), tolerate it.
            // 2xx = created. Anything else is a hard failure.
            let status = put_resp.status();
            if !status.is_success() && status != reqwest::StatusCode::CONFLICT {
                let text = put_resp.text().await.unwrap_or_default();
                return Err(CaddyError::TlsConfigFailed(format!(
                    "PUT {put_url} returned {status}: {text}"
                )));
            }
        }

        self.append_tls_policy(&policy_id, policy).await
    }

    /// Replace a single Slip-owned TLS automation policy **in place** via
    /// `PATCH /id/<policy_id>`, carrying the full desired body with `@id`
    /// re-stamped. Preserves the element's array position and avoids the
    /// lost-policy window of DELETE-then-append (a failed PATCH leaves the
    /// existing element untouched).
    ///
    /// If the PATCH returns 404 (the owned entry disappeared between the
    /// GET and the PATCH, a concurrent external edit), fall back to the
    /// append path so convergence is preserved.
    ///
    /// Any other PATCH failure is a prescriptive error, the existing
    /// policy is left in place and the caller is told the remedy.
    async fn patch_tls_policy_in_place(
        &self,
        policy_id: &str,
        policy: &Value,
    ) -> Result<(), CaddyError> {
        let mut policy_with_id = policy.clone();
        if let Some(obj) = policy_with_id.as_object_mut() {
            obj.insert("@id".to_string(), Value::String(policy_id.to_string()));
        }
        let patch_url = format!("{}/id/{}", self.base_url, policy_id);
        let patch_resp = self
            .client
            .patch(&patch_url)
            .json(&policy_with_id)
            .send()
            .await?;
        let status = patch_resp.status();
        if status.is_success() {
            return Ok(());
        }
        // 404 = the owned entry vanished between GET and PATCH (concurrent
        // external edit). Fall back to append so convergence is preserved.
        // This is "already absent → create" per best-practices.md Q4.
        if status == reqwest::StatusCode::NOT_FOUND {
            tracing::info!(
                policy_id = %policy_id,
                "owned TLS policy vanished mid-flight (PATCH 404), falling back to append"
            );
            return self.append_tls_policy(policy_id, policy).await;
        }
        // Any other failure is a hard error. The existing policy is left
        // in place (PATCH is atomic per-request); surface a prescriptive
        // error so the caller knows the remedy (retry next tick).
        let text = patch_resp.text().await.unwrap_or_default();
        Err(CaddyError::TlsConfigFailed(format!(
            "PATCH {patch_url} returned {status}: {text}, existing policy left in place; \
             reconcile will retry next tick"
        )))
    }

    /// Append a single TLS automation policy (POST appends one element in
    /// Caddy's admin API). Stamps the stable `@id` onto the body first.
    async fn append_tls_policy(&self, policy_id: &str, policy: &Value) -> Result<(), CaddyError> {
        let mut policy_with_id = policy.clone();
        if let Some(obj) = policy_with_id.as_object_mut() {
            obj.insert("@id".to_string(), Value::String(policy_id.to_string()));
        }
        let post_url = format!("{}/config/apps/tls/automation/policies", self.base_url);
        let post_resp = self
            .client
            .post(&post_url)
            .json(&policy_with_id)
            .send()
            .await?;
        if !post_resp.status().is_success() {
            let status = post_resp.status();
            let text = post_resp.text().await.unwrap_or_default();
            return Err(CaddyError::TlsConfigFailed(format!(
                "POST {post_url} returned {status}: {text}"
            )));
        }
        Ok(())
    }

    /// Create or update the reverse-proxy route for an app.
    pub async fn set_route(
        &self,
        app_name: &str,
        domain: &str,
        upstream_port: u16,
    ) -> Result<(), CaddyError> {
        let routes = vec![Route::hostname(domain, upstream_port)];
        self.set_routes(app_name, &routes).await
    }

    /// Create or update multiple routes for an app.
    ///
    /// Each hostname route gets `@id = "slip-{app_name}-{index}"` on the `:443`
    /// `slip` server. Each loopback `listen` route gets a dedicated HTTP-only
    /// server `slip-listen-{app_name}-{index}` with route `@id = "slip-listen-{app_name}-{index}"`.
    pub async fn set_routes(&self, app_name: &str, routes: &[Route]) -> Result<(), CaddyError> {
        for (i, route) in routes.iter().enumerate() {
            self.set_route_at(app_name, i, route).await?;
        }
        Ok(())
    }

    /// Create or update a single route at a specific slot `index` for an app.
    pub async fn set_route_at(
        &self,
        app_name: &str,
        index: usize,
        route: &Route,
    ) -> Result<(), CaddyError> {
        if let Some(listen_addr) = route.listen {
            self.set_loopback_route(app_name, index, listen_addr, route.port)
                .await?;
            // If this slot previously had a :443 hostname route, remove it so
            // switching domain -> listen leaves no stale route behind.
            let stale_id = format!("slip-{app_name}-{index}");
            let stale_url = format!("{}/id/{stale_id}", self.base_url);
            match self.client.delete(&stale_url).send().await {
                Ok(resp)
                    if resp.status().is_success()
                        || resp.status() == reqwest::StatusCode::NOT_FOUND => {}
                Ok(resp) => {
                    tracing::warn!(
                        app = %app_name,
                        route_id = %stale_id,
                        status = %resp.status(),
                        "failed to clean up stale hostname route after loopback update"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        app = %app_name,
                        route_id = %stale_id,
                        error = %e,
                        "failed to clean up stale hostname route after loopback update"
                    );
                }
            }
            Ok(())
        } else {
            self.set_hostname_route(app_name, index, &route.hostname, route.port)
                .await?;
            // If this slot previously had a loopback server, remove it so
            // switching listen -> domain leaves no stale listener behind.
            if let Err(e) = self.delete_loopback_server_if_exists(app_name, index).await {
                tracing::warn!(
                    app = %app_name,
                    slot = index,
                    error = %e,
                    "failed to clean up stale loopback server after hostname update"
                );
            }
            Ok(())
        }
    }

    /// Create or update a `:443` hostname route on the `slip` server.
    async fn set_hostname_route(
        &self,
        app_name: &str,
        index: usize,
        hostname: &str,
        upstream_port: u16,
    ) -> Result<(), CaddyError> {
        let route_id = format!("slip-{app_name}-{index}");
        let route_body = json!({
            "@id": route_id,
            "match": [{"host": [hostname]}],
            "handle": [{
                "handler": "subroute",
                "routes": [{
                    "handle": [{
                        "handler": "reverse_proxy",
                        "upstreams": [{"dial": format!("localhost:{upstream_port}")}]
                    }]
                }]
            }],
            "terminal": true
        });

        // Try to update an existing route via @id.
        let patch_url = format!("{}/id/{route_id}", self.base_url);
        let patch_resp = self
            .client
            .patch(&patch_url)
            .json(&route_body)
            .send()
            .await?;
        if patch_resp.status().is_success() {
            return Ok(());
        }

        // Route didn't exist, append it to the `slip` server.
        let post_url = format!("{}/config/apps/http/servers/slip/routes", self.base_url);
        let post_resp = self.client.post(&post_url).json(&route_body).send().await?;
        if post_resp.status().is_success() {
            return Ok(());
        }

        // If `slipd` started with only loopback apps (skipping :443 bootstrap),
        // the `slip` server may not exist yet when the first hostname app is
        // deployed. Lazily bootstrap and retry once on missing-path errors.
        let status = post_resp.status();
        if status == reqwest::StatusCode::BAD_REQUEST
            || status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::INTERNAL_SERVER_ERROR
        {
            let slip_srv_url = format!("{}/config/apps/http/servers/slip", self.base_url);
            let srv_exists = match self.client.get(&slip_srv_url).send().await {
                Ok(r) if r.status().is_success() => r
                    .json::<Value>()
                    .await
                    .map(|v| v.is_object())
                    .unwrap_or(false),
                _ => false,
            };
            if !srv_exists {
                self.bootstrap().await?;
                let retry_resp = self.client.post(&post_url).json(&route_body).send().await?;
                if retry_resp.status().is_success() {
                    return Ok(());
                }
                let retry_status = retry_resp.status();
                let text = retry_resp.text().await.unwrap_or_default();
                return Err(CaddyError::RouteUpdateFailed(format!(
                    "POST {post_url} returned {retry_status}: {text}"
                )));
            }
        }

        let text = post_resp.text().await.unwrap_or_default();
        Err(CaddyError::RouteUpdateFailed(format!(
            "POST {post_url} returned {status}: {text}"
        )))
    }

    /// Create or update a dedicated loopback HTTP-only Caddy server
    /// (`slip-listen-{app_name}-{index}`) with `automatic_https` disabled.
    ///
    /// On blue-green deploys where the listen address is unchanged, updates
    /// only the route via `PATCH /id/slip-listen-{app_name}-{index}` for a
    /// zero-downtime upstream swap. When creating a new server or changing the
    /// listen address, checks all existing Caddy servers for a foreign listener
    /// conflict and returns [`CaddyError::ListenerConflict`] before mutating.
    async fn set_loopback_route(
        &self,
        app_name: &str,
        index: usize,
        listen_addr: SocketAddr,
        upstream_port: u16,
    ) -> Result<(), CaddyError> {
        // Defense-in-depth: never expose a plaintext HTTP listener on a
        // non-loopback interface or zero port even if a caller skips config validation.
        if !listen_addr.ip().is_loopback() || listen_addr.port() == 0 {
            return Err(CaddyError::RouteUpdateFailed(format!(
                "refusing to bind non-loopback or zero-port address '{listen_addr}' on HTTP-only listener"
            )));
        }

        let server_name = format!("slip-listen-{app_name}-{index}");
        let listen_str = listen_addr.to_string();
        let route_body = json!({
            "@id": server_name,
            "handle": [{
                "handler": "reverse_proxy",
                "upstreams": [{"dial": format!("localhost:{upstream_port}")}]
            }],
            "terminal": true
        });
        let server_body = json!({
            "listen": [listen_str],
            "automatic_https": { "disable": true },
            "routes": [route_body]
        });

        // 1. Fast path: if our loopback server already exists on the same address,
        // swap only the route upstream in place via PATCH /id/{server_name}.
        let server_url = format!("{}/config/apps/http/servers/{server_name}", self.base_url);
        let existing_server: Option<Value> = match self.client.get(&server_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                resp.json::<Value>().await.ok().filter(|v| v.is_object())
            }
            Ok(_) => None,
            Err(e) => return Err(CaddyError::Http(e)),
        };

        if let Some(existing) = existing_server {
            let listen_matches = existing
                .get("listen")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.len() == 1
                        && arr[0].as_str().and_then(|s| s.parse::<SocketAddr>().ok())
                            == Some(listen_addr)
                });

            if listen_matches {
                let patch_url = format!("{}/id/{server_name}", self.base_url);
                let patch_resp = self
                    .client
                    .patch(&patch_url)
                    .json(&route_body)
                    .send()
                    .await?;
                if patch_resp.status().is_success() {
                    return Ok(());
                }
            } else {
                // Listen address changed: check foreign servers for conflicts first.
                let config = self.fetch_full_config().await?;
                check_loopback_listener_conflict(&config, &server_name, listen_addr)?;
            }

            // Replace our server object in place (listen addr changed or route @id missing).
            let patch_srv_resp = self
                .client
                .patch(&server_url)
                .json(&server_body)
                .send()
                .await?;
            if patch_srv_resp.status().is_success() {
                return Ok(());
            }
            let status = patch_srv_resp.status();
            let text = patch_srv_resp.text().await.unwrap_or_default();
            return Err(CaddyError::RouteUpdateFailed(format!(
                "PATCH {server_url} returned {status}: {text}"
            )));
        }

        // 2. Create path: serialize config read-modify-write so concurrent deploys
        // on a fresh Caddy cannot clobber each other via POST /load.
        let _load_guard = self.load_lock.lock().await;
        let mut config = self.fetch_full_config().await?;
        check_loopback_listener_conflict(&config, &server_name, listen_addr)?;

        // If another task created this exact server while we waited on load_lock,
        // update it in place instead of issuing POST /load.
        if config
            .pointer(&format!("/apps/http/servers/{server_name}"))
            .is_some()
        {
            let patch_resp = self
                .client
                .patch(&server_url)
                .json(&server_body)
                .send()
                .await?;
            if patch_resp.status().is_success() {
                return Ok(());
            }
            let status = patch_resp.status();
            let text = patch_resp.text().await.unwrap_or_default();
            return Err(CaddyError::RouteUpdateFailed(format!(
                "PATCH {server_url} returned {status}: {text}"
            )));
        }

        // 3. Create the server without clobbering any existing servers or admin config.
        if config
            .pointer("/apps/http/servers")
            .and_then(|v| v.as_object())
            .is_some()
        {
            let put_resp = self
                .client
                .put(&server_url)
                .json(&server_body)
                .send()
                .await?;
            if put_resp.status().is_success() {
                return Ok(());
            }
            if put_resp.status() == reqwest::StatusCode::CONFLICT {
                let patch_resp = self
                    .client
                    .patch(&server_url)
                    .json(&server_body)
                    .send()
                    .await?;
                if patch_resp.status().is_success() {
                    return Ok(());
                }
                let status = patch_resp.status();
                let text = patch_resp.text().await.unwrap_or_default();
                return Err(CaddyError::RouteUpdateFailed(format!(
                    "PATCH {server_url} returned {status}: {text}"
                )));
            }
            let status = put_resp.status();
            let text = put_resp.text().await.unwrap_or_default();
            return Err(CaddyError::RouteUpdateFailed(format!(
                "PUT {server_url} returned {status}: {text}"
            )));
        }

        // Fresh Caddy without `apps.http.servers`: merge into config and POST /load.
        if !config.is_object() {
            config = json!({});
        }
        let root = config.as_object_mut().expect("config is an object");
        let apps = root.entry("apps").or_insert_with(|| json!({}));
        if !apps.is_object() {
            *apps = json!({});
        }
        let http = apps
            .as_object_mut()
            .expect("apps is an object")
            .entry("http")
            .or_insert_with(|| json!({}));
        if !http.is_object() {
            *http = json!({});
        }
        let servers = http
            .as_object_mut()
            .expect("http is an object")
            .entry("servers")
            .or_insert_with(|| json!({}));
        if !servers.is_object() {
            *servers = json!({});
        }
        servers
            .as_object_mut()
            .expect("servers is an object")
            .insert(server_name, server_body);

        let load_url = format!("{}/load", self.base_url);
        let load_resp = self.client.post(&load_url).json(&config).send().await?;
        if load_resp.status().is_success() {
            Ok(())
        } else {
            let status = load_resp.status();
            let text = load_resp.text().await.unwrap_or_default();
            Err(CaddyError::RouteUpdateFailed(format!(
                "POST {load_url} returned {status}: {text}"
            )))
        }
    }

    /// Fetch `/config/` strictly: fail closed on any non-2xx status or invalid
    /// JSON so a transient admin API error can never trigger a destructive
    /// `POST /load` with an empty object. Only a genuine `200 OK` returning JSON
    /// `null` (freshly started Caddy) or a JSON object is accepted.
    async fn fetch_full_config(&self) -> Result<Value, CaddyError> {
        let cfg_url = format!("{}/config/", self.base_url);
        let resp = self.client.get(&cfg_url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(CaddyError::RouteUpdateFailed(format!(
                "GET {cfg_url} returned {status}: {text}"
            )));
        }
        let val: Value = resp.json().await.map_err(|e| {
            CaddyError::RouteUpdateFailed(format!("failed to parse GET {cfg_url} JSON: {e}"))
        })?;
        if val.is_object() || val.is_null() {
            Ok(val)
        } else {
            Err(CaddyError::RouteUpdateFailed(format!(
                "GET {cfg_url} returned unexpected JSON type (expected object or null)"
            )))
        }
    }

    async fn delete_loopback_server_if_exists(
        &self,
        app_name: &str,
        index: usize,
    ) -> Result<(), CaddyError> {
        let server_name = format!("slip-listen-{app_name}-{index}");
        let server_url = format!("{}/config/apps/http/servers/{server_name}", self.base_url);
        let exists = match self.client.get(&server_url).send().await {
            Ok(r) if r.status().is_success() => r
                .json::<Value>()
                .await
                .map(|v| v.is_object())
                .unwrap_or(false),
            Ok(_) => false,
            Err(e) => return Err(CaddyError::Http(e)),
        };
        if !exists {
            return Ok(());
        }
        let del_resp = self.client.delete(&server_url).send().await?;
        if del_resp.status().is_success() || del_resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let status = del_resp.status();
        let text = del_resp.text().await.unwrap_or_default();
        Err(CaddyError::RouteUpdateFailed(format!(
            "DELETE {server_url} returned {status}: {text}"
        )))
    }

    /// Remove the reverse-proxy route for an app.
    ///
    /// A 404 response is treated as success (route already gone).
    pub async fn remove_route(&self, app_name: &str) -> Result<(), CaddyError> {
        self.remove_routes(app_name, 1).await
    }

    /// Remove all routes for an app (`0..route_count`).
    ///
    /// Removes both `/id/slip-{app_name}-{index}` and
    /// `/config/apps/http/servers/slip-listen-{app_name}-{index}` (if present).
    /// A 404 for any individual route is treated as success (idempotent).
    pub async fn remove_routes(
        &self,
        app_name: &str,
        route_count: usize,
    ) -> Result<(), CaddyError> {
        self.remove_route_range(app_name, 0, route_count).await
    }

    /// Remove route slots in `start..end` for an app.
    pub async fn remove_route_range(
        &self,
        app_name: &str,
        start: usize,
        end: usize,
    ) -> Result<(), CaddyError> {
        for i in start..end {
            let route_id = format!("slip-{app_name}-{i}");
            let url = format!("{}/id/{route_id}", self.base_url);
            let resp = self.client.delete(&url).send().await?;

            if !resp.status().is_success() && resp.status() != reqwest::StatusCode::NOT_FOUND {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                return Err(CaddyError::RouteUpdateFailed(format!(
                    "DELETE {url} returned {status}: {text}"
                )));
            }

            self.delete_loopback_server_if_exists(app_name, i).await?;
        }
        Ok(())
    }

    /// Reconcile all routes from a slice of `RouteInfo`.
    ///
    /// Tracks per-app route indices so multi-route apps keep distinct slots.
    /// Returns the first error encountered.
    pub async fn reconcile(&self, routes: &[RouteInfo]) -> Result<(), CaddyError> {
        let mut indices: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for route in routes {
            let idx = indices.entry(route.app_name.as_str()).or_insert(0);
            let r = Route {
                hostname: route.domain.clone(),
                listen: route.listen,
                port: route.port,
            };
            self.set_route_at(&route.app_name, *idx, &r).await?;
            *idx += 1;
        }
        Ok(())
    }

    /// Configure TLS for wildcard certificates on a preview domain.
    ///
    /// Sets up a TLS connection policy with DNS-01 challenge for obtaining
    /// wildcard certificates (e.g., `*.preview.example.com`).
    ///
    /// This method is idempotent: if a policy with matching subjects already
    /// exists, it returns success without making changes.
    ///
    /// # Arguments
    ///
    /// * `preview_domain` - The base domain for previews (e.g., `preview.example.com`)
    /// * `tls_config` - TLS configuration including DNS provider settings
    ///
    /// # Example
    ///
    /// ```ignore
    /// let tls_config = CaddyTlsConfig {
    ///     email: "admin@example.com".to_string(),
    ///     dns_provider: "cloudflare".to_string(),
    ///     dns_provider_config: Some(toml::value::Table::new()),
    ///     propagation_delay: "2m".to_string(),
    ///     staging: false,
    /// };
    /// client.configure_tls("preview.example.com", &tls_config).await?;
    /// ```
    pub async fn configure_tls(
        &self,
        preview_domain: &str,
        tls_config: &CaddyTlsConfig,
    ) -> Result<(), CaddyError> {
        let wildcard_subject = format!("*.{preview_domain}");
        let subjects = vec![wildcard_subject.clone()];

        // Build the policy via the generalized builder.
        // The email comes from CaddyTlsConfig.email (the preview TLS config).
        let policy = build_tls_policy(
            &subjects,
            TlsStrategy::CloudflareDns01,
            Some(tls_config),
            Some(&tls_config.email),
            None, // CA URL is derived from tls_config.staging inside the builder
        );

        self.upsert_tls_policy(&subjects, &policy).await
    }

    /// Query Caddy's TLS automation policies to determine the certificate
    /// issuer for a given domain.
    ///
    /// Returns `Ok(Some(issuer_string))` where issuer is `"internal"`
    /// (self-signed) or `"acme"` (Let's Encrypt / ACME). Returns `Ok(None)`
    /// when no matching policy is found (Caddy's default issuer is ACME).
    pub async fn get_tls_issuer(&self, domain: &str) -> Result<Option<String>, CaddyError> {
        let policies_url = format!("{}/config/apps/tls/automation/policies", self.base_url);
        let resp = self.client.get(&policies_url).send().await?;

        if !resp.status().is_success() {
            // No TLS automation config → Caddy uses ACME by default.
            return Ok(None);
        }

        let policies: Vec<serde_json::Value> = resp.json().await.unwrap_or_default();

        for policy in policies {
            // Check if this policy's subjects include the domain or a wildcard
            // that matches it.
            if let Some(subjects) = policy.get("subjects").and_then(|s| s.as_array()) {
                let matches = subjects.iter().any(|s| {
                    s.as_str()
                        .map(|subj| domain == subj || is_wildcard_match(subj, domain))
                        .unwrap_or(false)
                });
                if matches {
                    // Determine issuer module.
                    if let Some(issuers) = policy.get("issuers").and_then(|i| i.as_array())
                        && let Some(first_issuer) = issuers.first()
                        && let Some(module) = first_issuer.get("module").and_then(|m| m.as_str())
                    {
                        return Ok(Some(module.to_string()));
                    }
                    return Ok(Some("unknown".to_string()));
                }
            }
        }

        // No matching policy → Caddy default is ACME.
        Ok(None)
    }

    /// Query Caddy's loaded module inventory via `GET /modules/`.
    ///
    /// Returns the raw JSON object mapping namespace → list of module IDs.
    /// On HTTP failure, returns `Err` (caller can fall back to binary check).
    pub async fn list_modules(&self) -> Result<Value, CaddyError> {
        let url = format!("{}/modules/", self.base_url);
        let resp = self.client.get(&url).send().await?;
        if !resp.status().is_success() {
            return Err(CaddyError::Http(resp.error_for_status().unwrap_err()));
        }
        resp.json().await.map_err(CaddyError::Http)
    }

    /// Check if a DNS provider plugin is compiled into the running Caddy.
    ///
    /// Queries `GET /modules/` and checks the `dns.providers` array for `name`.
    /// On HTTP failure (admin API unreachable), falls back to the SLIP-102
    /// `caddy list-modules` binary check via `parse_caddy_modules`.
    ///
    /// Returns `Ok(true)` if found, `Ok(false)` if not found (or absent),
    /// `Err` only if both the admin API AND the binary check fail.
    pub async fn has_dns_provider(&self, name: &str) -> Result<bool, CaddyError> {
        // Try GET /modules/ first (authoritative).
        match self.list_modules().await {
            Ok(modules) => {
                if let Some(providers) = modules.get("dns.providers").and_then(|p| p.as_array()) {
                    return Ok(providers
                        .iter()
                        .any(|p| p.as_str().map(|s| s == name).unwrap_or(false)));
                }
                Ok(false)
            }
            Err(_) => {
                // Fallback: run `caddy list-modules` binary check (SLIP-102).
                let output = std::process::Command::new("caddy")
                    .args(["list-modules"])
                    .output();
                match output {
                    Ok(o) if o.status.success() => {
                        let stdout = String::from_utf8_lossy(&o.stdout);
                        let status = crate::doctor::parse_caddy_modules(&stdout, Some(name));
                        Ok(status == crate::doctor::CheckStatus::Pass)
                    }
                    Ok(_) => {
                        // Binary exists but failed, treat as "not found".
                        tracing::warn!(
                            "caddy list-modules binary check failed, \
                             cannot verify DNS plugin presence"
                        );
                        Ok(false)
                    }
                    Err(_) => {
                        // No caddy binary and no admin API, cannot verify.
                        tracing::warn!(
                            "cannot verify DNS plugin: GET /modules/ failed and \
                             `caddy` binary not found on $PATH"
                        );
                        Ok(false)
                    }
                }
            }
        }
    }

    /// Check if a certificate manager module is compiled into the running Caddy.
    ///
    /// Queries `GET /modules/` and checks the `tls.get_certificate` array for
    /// `name`. Used for the Tailscale manager (core in Caddy v2.5+, but
    /// verified for old-Caddy detection).
    ///
    /// This overload has no binary fallback (it cannot run `caddy list-modules`
    /// without a `CommandRunner`). On admin-API failure it returns `Err`
    /// (Unknown). Callers that can supply a runner should prefer
    /// [`has_cert_manager_with_runner`], which falls back to the binary and
    /// distinguishes confirmed-absence (`Ok(false)`) from unknown (`Err`).
    ///
    /// [`has_cert_manager_with_runner`]: CaddyClient::has_cert_manager_with_runner
    pub async fn has_cert_manager(&self, name: &str) -> Result<bool, CaddyError> {
        let modules = self.list_modules().await?;
        if let Some(managers) = modules
            .get("tls.get_certificate")
            .and_then(|m| m.as_array())
        {
            Ok(managers
                .iter()
                .any(|m| m.as_str().map(|s| s == name).unwrap_or(false)))
        } else {
            Ok(false)
        }
    }

    /// Check if a certificate manager module is compiled into Caddy, with a
    /// binary fallback via the injected `CommandRunner` (SLIP-124).
    ///
    /// API-first for compatibility: queries `GET /modules/` and checks the
    /// `tls.get_certificate` array for `name`. A successful, parseable API
    /// response is authoritative, including `Ok(false)` when the module is
    /// confirmed absent (per AC #2: a definitive API listing without the
    /// module ID is a fail-able absence).
    ///
    /// On API failure (404 on the undocumented `/modules/` endpoint,
    /// transport error, parse error), falls back to `caddy list-modules` via
    /// `runner`, the documented enumeration mechanism for compiled modules.
    /// The binary is authoritative on exit 0: [`module_present_exact`]
    /// decides `Ok(true)`/`Ok(false)`. A nonzero exit or a missing binary
    /// yields `Err` (Unknown). The caller (reconcile preflight) fail-closes
    /// on `Err` rather than silently treating the module as absent.
    ///
    /// Return semantics (tri-state via `Result<bool>`):
    /// - `Ok(true)`: module confirmed present (API or binary).
    /// - `Ok(false)`: module confirmed absent (authoritative API listing or
    ///   binary `list-modules` exit 0 without the ID).
    /// - `Err`: unknown (API unreachable AND binary missing/nonzero). The
    ///   caller must not treat this as absence.
    pub async fn has_cert_manager_with_runner(
        &self,
        name: &str,
        runner: &dyn crate::doctor::CommandRunner,
    ) -> Result<bool, CaddyError> {
        // Try GET /modules/ first (authoritative when it returns a parseable
        // module list; standard Caddy never does for /modules/, but a
        // hypothetical admin extension might).
        match self.list_modules().await {
            Ok(modules) => {
                if let Some(managers) = modules
                    .get("tls.get_certificate")
                    .and_then(|m| m.as_array())
                {
                    return Ok(managers
                        .iter()
                        .any(|m| m.as_str().map(|s| s == name).unwrap_or(false)));
                }
                // API succeeded but the namespace was absent/empty: a
                // definitive listing without the module → confirmed absent.
                Ok(false)
            }
            Err(api_err) => {
                // API failed (404/transport/parse). Fall back to the binary
                // via the injected runner, the documented source of truth
                // for compiled modules.
                let module_id = format!("tls.get_certificate.{name}");
                match runner.run("caddy", &["list-modules"]) {
                    Ok(o) if o.status == 0 => {
                        let status = crate::doctor::module_present_exact(&o.stdout, &module_id);
                        Ok(status == crate::doctor::CheckStatus::Pass)
                    }
                    Ok(o) => {
                        tracing::warn!(
                            name = name,
                            status = o.status,
                            stderr = %o.stderr,
                            "caddy list-modules failed; cannot verify cert manager presence"
                        );
                        Err(CaddyError::TlsConfigFailed(format!(
                            "could not verify certificate manager '{name}': \
                             admin API /modules/ failed ({api_err}) and \
                             `caddy list-modules` exited {}; ensure `caddy` is \
                             on $PATH or the admin API is reachable; \
                             run `caddy list-modules` to confirm",
                            o.status
                        )))
                    }
                    Err(io_err) => {
                        tracing::warn!(
                            name = name,
                            error = %io_err,
                            "cannot verify cert manager: GET /modules/ failed and \
                             `caddy` binary not runnable"
                        );
                        Err(CaddyError::TlsConfigFailed(format!(
                            "could not verify certificate manager '{name}': \
                             admin API /modules/ failed ({api_err}) and \
                             `caddy` binary not runnable ({io_err}); ensure \
                             `caddy` is on $PATH or the admin API is reachable; \
                             run `caddy list-modules` to confirm"
                        )))
                    }
                }
            }
        }
    }

    /// Get the TLS automation policy matching a host's subjects.
    ///
    /// Matches by exact subject OR wildcard (e.g. `*.example.com` matches
    /// `foo.example.com`). Returns `Ok(Some(policy))` if found, `Ok(None)` if
    /// no matching policy.
    pub async fn get_tls_policy(&self, host: &str) -> Result<Option<Value>, CaddyError> {
        let policies_url = format!("{}/config/apps/tls/automation/policies", self.base_url);
        let resp = self.client.get(&policies_url).send().await?;
        if !resp.status().is_success() {
            return Ok(None);
        }
        let policies: Vec<Value> = resp.json().await.unwrap_or_default();
        for policy in policies {
            if let Some(subjects) = policy.get("subjects").and_then(|s| s.as_array())
                && subjects.iter().any(|s| {
                    s.as_str()
                        .map(|subj| host == subj || is_wildcard_match(subj, host))
                        .unwrap_or(false)
                })
            {
                return Ok(Some(policy));
            }
        }
        Ok(None)
    }

    /// Check if a host's TLS policy is Tailscale-managed.
    ///
    /// Returns `true` if the host's policy has a `get_certificate` entry with
    /// `via: "tailscale"`.
    pub async fn is_tailscale_managed(&self, host: &str) -> Result<bool, CaddyError> {
        if let Some(policy) = self.get_tls_policy(host).await?
            && let Some(managers) = policy.get("get_certificate").and_then(|g| g.as_array())
        {
            return Ok(managers
                .iter()
                .any(|m| m.get("via").and_then(|v| v.as_str()) == Some("tailscale")));
        }
        Ok(false)
    }

    /// Patch `renewal_window_ratio` on a host's TLS policy.
    ///
    /// Uses the stable `@id` (`slip-tls-<host>`) to PATCH by stable identity,
    /// avoiding TOCTOU on the positional policy array index.
    pub async fn patch_tls_policy_ratio(&self, host: &str, ratio: f64) -> Result<(), CaddyError> {
        // First, try to PATCH by @id (stable, no index race).
        let policy_id = tls_policy_id(host);
        let patch_by_id_url = format!("{}/id/{policy_id}", self.base_url);
        let body = json!({"renewal_window_ratio": ratio});
        let resp = self
            .client
            .patch(&patch_by_id_url)
            .json(&body)
            .send()
            .await?;
        if resp.status().is_success() {
            return Ok(());
        }
        // If the @id PATCH failed (e.g. policy created before @id support),
        // fall back to finding the policy by subjects and patching by index.
        // This is safe because the per-host renew lock serializes mutations.
        tracing::warn!(
            host = host,
            status = %resp.status(),
            "PATCH by @id failed, falling back to positional index"
        );

        let policies_url = format!("{}/config/apps/tls/automation/policies", self.base_url);
        let resp = self.client.get(&policies_url).send().await?;
        if !resp.status().is_success() {
            return Err(CaddyError::TlsConfigFailed(format!(
                "no TLS policies found for {host}"
            )));
        }
        let policies: Vec<Value> = resp.json().await.unwrap_or_default();
        let index = policies.iter().position(|p| {
            p.get("subjects")
                .and_then(|s| s.as_array())
                .map(|subjects| {
                    subjects.iter().any(|s| {
                        s.as_str()
                            .map(|subj| host == subj || is_wildcard_match(subj, host))
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        });

        let Some(idx) = index else {
            return Err(CaddyError::TlsConfigFailed(format!(
                "no TLS policy found for {host}, run `slip apply` to register it"
            )));
        };

        // PATCH the specific policy to set renewal_window_ratio.
        let patch_url = format!(
            "{}/config/apps/tls/automation/policies/{idx}",
            self.base_url
        );
        let body = json!({"renewal_window_ratio": ratio});
        let resp = self.client.patch(&patch_url).json(&body).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CaddyError::TlsConfigFailed(format!(
                "PATCH {patch_url} returned {status}: {text}"
            )));
        }
        Ok(())
    }

    /// Delete the `renewal_window_ratio` field from a host's TLS policy.
    ///
    /// Used when the original ratio was absent (None), the temporary bump
    /// must be removed, not merely set to a different value. Uses the stable
    /// `@id` for the deletion.
    pub async fn delete_tls_policy_ratio(&self, host: &str) -> Result<(), CaddyError> {
        let policy_id = tls_policy_id(host);
        let delete_url = format!("{}/id/{}/renewal_window_ratio", self.base_url, policy_id);
        let resp = self.client.delete(&delete_url).send().await?;
        if resp.status().is_success() {
            return Ok(());
        }
        // Fallback: try positional index DELETE.
        tracing::warn!(
            host = host,
            status = %resp.status(),
            "DELETE by @id failed, falling back to positional index"
        );
        let policies_url = format!("{}/config/apps/tls/automation/policies", self.base_url);
        let resp = self.client.get(&policies_url).send().await?;
        if !resp.status().is_success() {
            return Err(CaddyError::TlsConfigFailed(format!(
                "no TLS policies found for {host}"
            )));
        }
        let policies: Vec<Value> = resp.json().await.unwrap_or_default();
        let index = policies.iter().position(|p| {
            p.get("subjects")
                .and_then(|s| s.as_array())
                .map(|subjects| {
                    subjects.iter().any(|s| {
                        s.as_str()
                            .map(|subj| host == subj || is_wildcard_match(subj, host))
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        });
        let Some(idx) = index else {
            return Err(CaddyError::TlsConfigFailed(format!(
                "no TLS policy found for {host}, run `slip apply` to register it"
            )));
        };
        let delete_url = format!(
            "{}/config/apps/tls/automation/policies/{idx}/renewal_window_ratio",
            self.base_url
        );
        let resp = self.client.delete(&delete_url).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CaddyError::TlsConfigFailed(format!(
                "DELETE {delete_url} returned {status}: {text}"
            )));
        }
        Ok(())
    }

    /// Verify that the `renewal_window_ratio` field has been removed or set
    /// to the expected value on a host's TLS policy.
    ///
    /// Returns `Ok(true)` if verified, `Ok(false)` if the field still has
    /// an unexpected value, or `Err` if the policy can't be read.
    pub async fn verify_ratio_restored(
        &self,
        host: &str,
        expected: Option<f64>,
    ) -> Result<bool, CaddyError> {
        let policy = self.get_tls_policy(host).await?;
        match (policy, expected) {
            (None, _) => Ok(false), // policy gone, not restored
            (Some(p), None) => {
                // Field should be absent.
                Ok(p.get("renewal_window_ratio").is_none())
            }
            (Some(p), Some(expected_ratio)) => {
                Ok(p.get("renewal_window_ratio").and_then(|r| r.as_f64()) == Some(expected_ratio))
            }
        }
    }

    /// Reload Caddy config (POST /load with current config).
    ///
    /// Triggers a config reload which causes Caddy to re-scan renewal windows.
    /// Requires a successful 2xx JSON-object GET before POST, never POSTs
    /// null/stale content.
    pub async fn reload(&self) -> Result<(), CaddyError> {
        // GET the current config, must be a successful JSON object.
        let cfg_url = format!("{}/config/", self.base_url);
        let resp = self.client.get(&cfg_url).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CaddyError::TlsConfigFailed(format!(
                "GET {cfg_url} for reload returned {status}: {text}"
            )));
        }
        let config: Value = resp.json().await.map_err(|e| {
            CaddyError::TlsConfigFailed(format!("failed to parse config JSON for reload: {e}"))
        })?;
        // Verify the config is a JSON object (not null/array).
        if !config.is_object() {
            return Err(CaddyError::TlsConfigFailed(
                "Caddy config GET returned non-object JSON, refusing to POST null/stale content"
                    .to_string(),
            ));
        }

        let load_url = format!("{}/load", self.base_url);
        let resp = self.client.post(&load_url).json(&config).send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CaddyError::TlsConfigFailed(format!(
                "POST {load_url} returned {status}: {text}"
            )));
        }
        Ok(())
    }
}

/// Check whether a Caddy server's `listen` string conflicts with `target`.
///
/// Recognizes optional Caddy network prefixes (`tcp/`, `tcp4/`, `tcp6/`; non-TCP
/// schemes like `udp/` or `unix/` never conflict), `localhost:<port>`, wildcard
/// `:<port>`, exact `SocketAddr` matches, and unspecified `0.0.0.0`/`[::]` binds.
fn caddy_listener_conflicts(existing: &str, target: SocketAddr) -> bool {
    let (addr_part, v4_only) = if let Some((proto, rest)) = existing.split_once('/') {
        match proto {
            "tcp" => (rest, None),
            "tcp4" => (rest, Some(true)),
            "tcp6" => (rest, Some(false)),
            _ => return false,
        }
    } else {
        (existing, None)
    };

    if let Some(is_v4_only) = v4_only
        && is_v4_only != target.is_ipv4()
    {
        return false;
    }

    if addr_part == target.to_string() {
        return true;
    }

    if let Some(port_str) = addr_part.strip_prefix(':') {
        return port_str.parse::<u16>().ok() == Some(target.port());
    }

    if let Some((host, port_str)) = addr_part.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        return port_str.parse::<u16>().ok() == Some(target.port());
    }

    if let Ok(existing_addr) = addr_part.parse::<SocketAddr>() {
        if existing_addr == target {
            return true;
        }
        if existing_addr.port() == target.port() && existing_addr.ip().is_unspecified() {
            return existing_addr.is_ipv4() == target.is_ipv4()
                || (existing_addr.is_ipv6() && v4_only.is_none());
        }
    }

    false
}

/// Scan a full Caddy config for any server other than `own_server` that already
/// claims a listener conflicting with `target`.
fn check_loopback_listener_conflict(
    config: &Value,
    own_server: &str,
    target: SocketAddr,
) -> Result<(), CaddyError> {
    if let Some(servers) = config
        .pointer("/apps/http/servers")
        .and_then(|v| v.as_object())
    {
        for (name, server) in servers {
            if name == own_server {
                continue;
            }
            if let Some(listen) = server.get("listen").and_then(|v| v.as_array())
                && listen
                    .iter()
                    .filter_map(|l| l.as_str())
                    .any(|l| caddy_listener_conflicts(l, target))
            {
                return Err(CaddyError::ListenerConflict {
                    server: name.clone(),
                    listener: target.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Derive a stable Caddy `@id` for a TLS automation policy.
///
/// The subject is sanitized: `*.example.com` → `star.example.com`,
/// non-alphanumeric chars become `-`.
pub fn tls_policy_id(subject: &str) -> String {
    let sanitized = subject.replace('*', "star");
    let cleaned: String = sanitized
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("slip-tls-{cleaned}")
}

/// Redact potential secrets (CF tokens, API keys) from Caddy/Tailscale error strings.
///
/// Scrubs the token regex `[A-Za-z0-9_-]{35,50}` from the input.
pub fn redact_external_error(input: &str) -> String {
    use regex::Regex;
    use std::sync::OnceLock;
    static TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    let re = TOKEN_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9_-]{35,50}").expect("valid regex"));
    re.replace_all(input, "<redacted>").to_string()
}

/// Check if a wildcard subject (e.g. `*.example.com`) matches a domain.
///
/// `*.example.com` matches `foo.example.com` but NOT `example.com` itself.
fn is_wildcard_match(wildcard: &str, domain: &str) -> bool {
    if let Some(suffix) = wildcard.strip_prefix("*.") {
        // suffix is "example.com", domain must have at least one label
        // before it, i.e. "foo.example.com", not "example.com" itself.
        domain.ends_with(suffix) && domain.len() > suffix.len() && {
            // The char before the suffix match must be a dot.
            let prefix = &domain[..domain.len() - suffix.len()];
            prefix.ends_with('.')
        }
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        extract::{Path, State},
        http::StatusCode,
        routing::{get, patch, post},
    };
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    type MockState = Arc<Mutex<HashMap<String, serde_json::Value>>>;

    /// Append a request entry to the mock's request log
    /// (`__request_log__` key, a JSON array of strings). Used by tests to
    /// assert forbidden requests (e.g. `POST /config/apps/tls/automation`)
    /// are never issued.
    fn record_request(map: &mut HashMap<String, serde_json::Value>, entry: &str) {
        let log = map
            .entry("__request_log__".to_string())
            .or_insert(json!([]));
        if let Some(arr) = log.as_array_mut() {
            arr.push(json!(entry));
        }
    }

    /// Read the request log from the mock state (list of request strings).
    async fn request_log(state: &MockState) -> Vec<String> {
        state
            .lock()
            .await
            .get("__request_log__")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    }

    // -----------------------------------------------------------------------
    // Mock handler implementations
    // -----------------------------------------------------------------------

    async fn mock_get_server(State(state): State<MockState>) -> StatusCode {
        let map = state.lock().await;
        if map.contains_key("__server__") {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        }
    }

    /// Mock `GET /config/`, returns the full config, reflecting whether the
    /// slip server block has been created.
    async fn mock_get_config(
        State(state): State<MockState>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        let map = state.lock().await;
        if let Some(server) = map.get("__server__") {
            (
                StatusCode::OK,
                axum::Json(json!({
                    "apps": {"http": {"servers": {"slip": server}}}
                })),
            )
        } else {
            // Fresh Caddy: only the admin endpoint is configured.
            (
                StatusCode::OK,
                axum::Json(json!({"admin": {"listen": "localhost:2019"}})),
            )
        }
    }

    /// Mock `GET /modules/`. Standard Caddy has NO `/modules/` admin endpoint
    /// (it is undocumented and always 404), so by default this returns 404.
    /// Tests that want to exercise the API path set the `__modules__` key in
    /// `MockState` to a JSON object (e.g.
    /// `{"tls.get_certificate": ["tailscale"]}`) and get a 200. This is the
    /// seam for `has_cert_manager`/`has_dns_provider`/`list_modules` coverage
    /// (SLIP-124).
    async fn mock_get_modules(
        State(state): State<MockState>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        let map = state.lock().await;
        if let Some(modules) = map.get("__modules__") {
            (StatusCode::OK, axum::Json(modules.clone()))
        } else {
            // Standard Caddy: no /modules/ route → 404.
            (StatusCode::NOT_FOUND, axum::Json(json!(null)))
        }
    }

    /// Mock `POST /load`, stores the slip server block from the loaded config.
    async fn mock_load_config(
        State(state): State<MockState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        if let Some(server) = body.pointer("/apps/http/servers/slip") {
            state
                .lock()
                .await
                .insert("__server__".to_string(), server.clone());
        }
        StatusCode::OK
    }

    async fn mock_create_server(
        State(state): State<MockState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        let mut map = state.lock().await;
        map.insert("__server__".to_string(), body);
        StatusCode::OK
    }

    async fn mock_add_route(
        State(state): State<MockState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        let id = body
            .get("@id")
            .and_then(|v| v.as_str())
            .unwrap_or("__unknown__")
            .to_string();
        let mut map = state.lock().await;
        map.insert(id, body);
        StatusCode::OK
    }

    async fn mock_patch_route(
        State(state): State<MockState>,
        Path(id): Path<String>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        let mut map = state.lock().await;
        // Test hook: if `__tls_patch_fail__` is set to this @id, return 500
        // to simulate a non-404 PATCH failure (the existing policy must be
        // left in place).
        if let Some(fail_id) = map.get("__tls_patch_fail__").and_then(|v| v.as_str())
            && fail_id == id
        {
            map.remove("__tls_patch_fail__");
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
        // First check the flat route store.
        if let std::collections::hash_map::Entry::Occupied(mut e) = map.entry(id.clone()) {
            e.insert(body);
            return StatusCode::OK;
        }
        // Then check TLS policies by @id (element-scoped PATCH).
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
        State(state): State<MockState>,
        Path(id): Path<String>,
    ) -> StatusCode {
        let mut map = state.lock().await;
        // First check the flat route store.
        if map.remove(&id).is_some() {
            return StatusCode::OK;
        }
        // Then check TLS policies by @id (element-scoped DELETE).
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

    async fn mock_get_tls_policies(
        State(state): State<MockState>,
    ) -> (StatusCode, axum::Json<serde_json::Value>) {
        let map = state.lock().await;
        if let Some(policies) = map.get("__tls_policies__") {
            (StatusCode::OK, axum::Json(policies.clone()))
        } else {
            // Real Caddy wraps the missing-intermediate traversal error as
            // HTTP 400 (not 404). The production code treats any non-success
            // GET as "absent → empty" (caddy.rs upsert_tls_policy).
            (StatusCode::BAD_REQUEST, axum::Json(json!(null)))
        }
    }

    async fn mock_add_tls_policy(
        State(state): State<MockState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        let mut map = state.lock().await;
        // Real Caddy does NOT auto-create intermediate map keys for POST.
        // If the `policies` key is absent (no PUT created it first), POST
        // into the missing intermediate returns 500. The production code
        // always calls the create-only PUT before appending, so this only
        // fires on a test harness that forgets the PUT.
        if !map.contains_key("__tls_policies__") {
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
        let policies = map
            .entry("__tls_policies__".to_string())
            .or_insert(json!([]));
        if let Some(arr) = policies.as_array_mut() {
            arr.push(body);
        }
        StatusCode::OK
    }

    /// Create-only `PUT /config/apps/tls/automation/policies`, models real
    /// Caddy: 409 Conflict if the key already exists, otherwise create.
    async fn mock_put_tls_policies(
        State(state): State<MockState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        let mut map = state.lock().await;
        if map.contains_key("__tls_policies__") {
            StatusCode::CONFLICT
        } else {
            map.insert("__tls_policies__".to_string(), body);
            StatusCode::OK
        }
    }

    /// Destructive `POST /config/apps/tls/automation`, models real Caddy's
    /// upsert semantics: the `policies` field in the body **replaces** the
    /// entire policies array. This is the v0.1.0 bug primitive; the mock
    /// faithfully reproduces it so the old code path would fail preservation
    /// tests. Records the call in the request log so tests can assert it
    /// is never issued.
    async fn mock_post_tls_automation(
        State(state): State<MockState>,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        let mut map = state.lock().await;
        record_request(&mut map, "POST /config/apps/tls/automation");
        if let Some(policies) = body.get("policies") {
            // Real Caddy upserts the `policies` sub-key, replacing the array.
            map.insert("__tls_policies__".to_string(), policies.clone());
        }
        StatusCode::OK
    }

    /// Mock `GET /config/` that returns a config with a conflicting server on :443.
    async fn mock_get_config_with_conflict() -> (StatusCode, axum::Json<serde_json::Value>) {
        (
            StatusCode::OK,
            axum::Json(json!({
                "admin": {"listen": "localhost:2019"},
                "apps": {
                    "http": {
                        "servers": {
                            "srv0": {
                                "listen": [":443"],
                                "routes": [{
                                    "@id": "caddyfile-route",
                                    "match": [{"host": ["other.example.com"]}],
                                    "handle": [{"handler": "subroute", "routes": []}]
                                }]
                            }
                        }
                    }
                }
            })),
        )
    }

    async fn mock_add_tls_policy_fail(
        State(state): State<MockState>,
        axum::Json(_body): axum::Json<serde_json::Value>,
    ) -> StatusCode {
        // Check if we should fail
        let map = state.lock().await;
        if map.contains_key("__tls_fail__") {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            drop(map);
            let mut map = state.lock().await;
            let policies = map
                .entry("__tls_policies__".to_string())
                .or_insert(json!([]));
            if let Some(arr) = policies.as_array_mut() {
                arr.push(_body);
            }
            StatusCode::OK
        }
    }

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    async fn start_mock_caddy() -> (u16, MockState) {
        let state: MockState = Arc::new(Mutex::new(HashMap::new()));
        let app = Router::new()
            .route("/config/", get(mock_get_config))
            .route("/modules/", get(mock_get_modules))
            .route("/load", post(mock_load_config))
            .route(
                "/config/apps/http/servers/slip",
                get(mock_get_server).post(mock_create_server),
            )
            .route(
                "/config/apps/http/servers/slip/routes",
                post(mock_add_route),
            )
            .route(
                "/id/{id}",
                patch(mock_patch_route).delete(mock_delete_route),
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

    /// Mock Caddy that can be configured to fail TLS policy POST requests
    async fn start_mock_caddy_with_tls_failure() -> (u16, MockState) {
        let state: MockState = Arc::new(Mutex::new(HashMap::new()));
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
            .route(
                "/id/{id}",
                patch(mock_patch_route).delete(mock_delete_route),
            )
            .route(
                "/config/apps/tls/automation/policies",
                get(mock_get_tls_policies)
                    .post(mock_add_tls_policy_fail)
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

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_bootstrap_creates_server_block() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        assert!(!state.lock().await.contains_key("__server__"));

        client.bootstrap().await.expect("bootstrap should succeed");

        assert!(
            state.lock().await.contains_key("__server__"),
            "server block should have been created"
        );
    }

    #[tokio::test]
    async fn test_bootstrap_is_idempotent() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Pre-populate server block.
        state
            .lock()
            .await
            .insert("__server__".to_string(), json!({"listen": [":443"]}));

        // Should not fail and should not change the existing value.
        client
            .bootstrap()
            .await
            .expect("idempotent bootstrap should succeed");

        let map = state.lock().await;
        assert_eq!(
            map["__server__"],
            json!({"listen": [":443"]}),
            "existing server block should be unchanged"
        );
    }

    #[tokio::test]
    async fn test_set_route_creates_new_route() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        client
            .set_route("walden-api", "walden-api.example.com", 8080)
            .await
            .expect("set_route should succeed");

        let map = state.lock().await;
        assert!(
            map.contains_key("slip-walden-api-0"),
            "route should have been stored"
        );
        assert_eq!(
            map["slip-walden-api-0"]["@id"], "slip-walden-api-0",
            "@id field should match"
        );
    }

    #[tokio::test]
    async fn test_set_route_updates_existing_route() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Pre-populate a route so PATCH will succeed.
        state.lock().await.insert(
            "slip-myapp-0".to_string(),
            json!({"@id": "slip-myapp-0", "port": 9000}),
        );

        client
            .set_route("myapp", "myapp.example.com", 9001)
            .await
            .expect("set_route update should succeed");

        let map = state.lock().await;
        // The route should now reflect the new upstream port.
        let route = &map["slip-myapp-0"];
        let dial = route["handle"][0]["routes"][0]["handle"][0]["upstreams"][0]["dial"]
            .as_str()
            .unwrap_or("");
        assert_eq!(dial, "localhost:9001", "dial address should be updated");
    }

    #[tokio::test]
    async fn test_remove_route_removes_existing_route() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        state.lock().await.insert(
            "slip-todelete-0".to_string(),
            json!({"@id": "slip-todelete-0"}),
        );

        client
            .remove_route("todelete")
            .await
            .expect("remove_route should succeed");

        assert!(
            !state.lock().await.contains_key("slip-todelete-0"),
            "route should have been removed"
        );
    }

    #[tokio::test]
    async fn test_remove_route_ignores_not_found() {
        let (port, _state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Route never existed, should be OK.
        client
            .remove_route("nonexistent")
            .await
            .expect("remove_route on nonexistent route should succeed");
    }

    #[tokio::test]
    async fn test_reconcile_registers_multiple_routes() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let routes = vec![
            RouteInfo {
                app_name: "app-one".to_string(),
                domain: "one.example.com".to_string(),
                listen: None,
                port: 8001,
            },
            RouteInfo {
                app_name: "app-two".to_string(),
                domain: "two.example.com".to_string(),
                listen: None,
                port: 8002,
            },
            RouteInfo {
                app_name: "app-three".to_string(),
                domain: "three.example.com".to_string(),
                listen: None,
                port: 8003,
            },
        ];

        client
            .reconcile(&routes)
            .await
            .expect("reconcile should succeed");

        let map = state.lock().await;
        assert!(
            map.contains_key("slip-app-one-0"),
            "app-one should be registered"
        );
        assert!(
            map.contains_key("slip-app-two-0"),
            "app-two should be registered"
        );
        assert!(
            map.contains_key("slip-app-three-0"),
            "app-three should be registered"
        );
    }

    // -----------------------------------------------------------------------
    // Multi-route tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_set_routes_creates_multiple_routes() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let routes = vec![
            Route::hostname("api.example.com", 3000),
            Route::hostname("admin.example.com", 3001),
        ];

        client
            .set_routes("myapp", &routes)
            .await
            .expect("set_routes should succeed");

        let map = state.lock().await;
        assert!(map.contains_key("slip-myapp-0"), "route 0 should exist");
        assert!(map.contains_key("slip-myapp-1"), "route 1 should exist");
        assert_eq!(
            map["slip-myapp-0"]["@id"], "slip-myapp-0",
            "route 0 @id should match"
        );
        assert_eq!(
            map["slip-myapp-1"]["@id"], "slip-myapp-1",
            "route 1 @id should match"
        );
        let dial0 =
            map["slip-myapp-0"]["handle"][0]["routes"][0]["handle"][0]["upstreams"][0]["dial"]
                .as_str()
                .unwrap_or("");
        assert_eq!(dial0, "localhost:3000", "route 0 dial should be correct");
        let dial1 =
            map["slip-myapp-1"]["handle"][0]["routes"][0]["handle"][0]["upstreams"][0]["dial"]
                .as_str()
                .unwrap_or("");
        assert_eq!(dial1, "localhost:3001", "route 1 dial should be correct");
    }

    #[tokio::test]
    async fn test_set_routes_updates_existing_routes() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Pre-populate routes so PATCH will succeed.
        state.lock().await.insert(
            "slip-myapp-0".to_string(),
            json!({"@id": "slip-myapp-0", "port": 9000}),
        );
        state.lock().await.insert(
            "slip-myapp-1".to_string(),
            json!({"@id": "slip-myapp-1", "port": 9001}),
        );

        let routes = vec![
            Route::hostname("api.example.com", 3000),
            Route::hostname("admin.example.com", 3001),
        ];

        client
            .set_routes("myapp", &routes)
            .await
            .expect("set_routes should succeed");

        let map = state.lock().await;
        let dial0 =
            map["slip-myapp-0"]["handle"][0]["routes"][0]["handle"][0]["upstreams"][0]["dial"]
                .as_str()
                .unwrap_or("");
        assert_eq!(dial0, "localhost:3000", "route 0 dial should be updated");
        let dial1 =
            map["slip-myapp-1"]["handle"][0]["routes"][0]["handle"][0]["upstreams"][0]["dial"]
                .as_str()
                .unwrap_or("");
        assert_eq!(dial1, "localhost:3001", "route 1 dial should be updated");
    }

    #[tokio::test]
    async fn test_remove_routes_removes_all() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        state
            .lock()
            .await
            .insert("slip-myapp-0".to_string(), json!({"@id": "slip-myapp-0"}));
        state
            .lock()
            .await
            .insert("slip-myapp-1".to_string(), json!({"@id": "slip-myapp-1"}));
        state
            .lock()
            .await
            .insert("slip-myapp-2".to_string(), json!({"@id": "slip-myapp-2"}));

        client
            .remove_routes("myapp", 3)
            .await
            .expect("remove_routes should succeed");

        let map = state.lock().await;
        assert!(
            !map.contains_key("slip-myapp-0"),
            "route 0 should be removed"
        );
        assert!(
            !map.contains_key("slip-myapp-1"),
            "route 1 should be removed"
        );
        assert!(
            !map.contains_key("slip-myapp-2"),
            "route 2 should be removed"
        );
    }

    #[tokio::test]
    async fn test_remove_routes_ignores_not_found() {
        let (port, _state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // No routes exist, should be OK.
        client
            .remove_routes("nonexistent", 3)
            .await
            .expect("remove_routes on nonexistent routes should succeed");
    }

    #[tokio::test]
    async fn test_reconcile_with_multi_route_apps() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // RouteInfo uses one entry per app. Each app gets routes starting at index 0.
        let routes = vec![
            RouteInfo {
                app_name: "app-one".to_string(),
                domain: "one.example.com".to_string(),
                listen: None,
                port: 8001,
            },
            RouteInfo {
                app_name: "app-two".to_string(),
                domain: "two.example.com".to_string(),
                listen: None,
                port: 8002,
            },
        ];

        client
            .reconcile(&routes)
            .await
            .expect("reconcile should succeed");

        let map = state.lock().await;
        assert!(
            map.contains_key("slip-app-one-0"),
            "app-one route should exist"
        );
        assert!(
            map.contains_key("slip-app-two-0"),
            "app-two route should exist"
        );
    }

    // -----------------------------------------------------------------------
    // configure_tls tests
    // -----------------------------------------------------------------------

    fn test_tls_config() -> CaddyTlsConfig {
        CaddyTlsConfig {
            email: "admin@example.com".to_string(),
            dns_provider: "cloudflare".to_string(),
            dns_provider_config: None,
            propagation_delay: "2m".to_string(),
            staging: false,
        }
    }

    #[tokio::test]
    async fn test_configure_tls_creates_policy() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let tls_config = test_tls_config();

        client
            .configure_tls("preview.example.com", &tls_config)
            .await
            .expect("configure_tls should succeed");

        let map = state.lock().await;
        let policies = map.get("__tls_policies__").expect("policies should exist");
        let arr = policies.as_array().expect("policies should be an array");
        assert_eq!(arr.len(), 1, "should have one policy");
        let policy = &arr[0];
        assert_eq!(
            policy["subjects"][0].as_str(),
            Some("*.preview.example.com"),
            "subject should be wildcard domain"
        );
        assert_eq!(
            policy["issuers"][0]["module"].as_str(),
            Some("acme"),
            "issuer should be ACME"
        );
        assert_eq!(
            policy["issuers"][0]["email"].as_str(),
            Some("admin@example.com"),
            "email should match"
        );
    }

    #[tokio::test]
    async fn test_configure_tls_is_idempotent() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let tls_config = test_tls_config();

        // Pre-populate with an existing Slip-OWNED policy (stamped @id)
        // matching what configure_tls would build. An unowned policy on the
        // same subject is now a conflict, not an idempotent match.
        let mut existing_policy = build_tls_policy(
            &["*.preview.example.com".to_string()],
            TlsStrategy::CloudflareDns01,
            Some(&tls_config),
            Some(&tls_config.email),
            None,
        );
        if let Some(obj) = existing_policy.as_object_mut() {
            obj.insert(
                "@id".to_string(),
                Value::String(tls_policy_id("*.preview.example.com")),
            );
        }
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), json!([existing_policy]));

        // Should succeed without adding a new policy (idempotent, bodies match).
        client
            .configure_tls("preview.example.com", &tls_config)
            .await
            .expect("configure_tls should succeed for existing policy");

        let map = state.lock().await;
        let policies = map.get("__tls_policies__").expect("policies should exist");
        let arr = policies.as_array().expect("policies should be an array");
        // Should still be 1 policy (not 2)
        assert_eq!(
            arr.len(),
            1,
            "should not add duplicate policy when bodies match"
        );
    }

    #[tokio::test]
    async fn test_upsert_replaces_on_body_change() {
        // When the desired policy body differs from the existing policy
        // (strategy transition, reconcile repair), upsert should replace,
        // not silently no-op.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let subjects = vec!["deploy.example.com".to_string()];

        // First, insert an internal policy.
        let internal_policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        client
            .upsert_tls_policy(&subjects, &internal_policy)
            .await
            .expect("first upsert should succeed");

        // Now upsert an ACME policy for the same subject.
        let acme_policy = build_tls_policy(
            &subjects,
            TlsStrategy::Acme,
            None,
            Some("ops@example.com"),
            None,
        );
        client
            .upsert_tls_policy(&subjects, &acme_policy)
            .await
            .expect("second upsert (replace) should succeed");

        // The mock Caddy stores policies as an array. After replace,
        // the policy should reflect the ACME issuer (not internal).
        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        // There should be at least one policy with the ACME issuer.
        let has_acme = policies.iter().any(|p| {
            p.get("issuers")
                .and_then(|i| i.as_array())
                .and_then(|a| a.first())
                .and_then(|i| i.get("module"))
                .and_then(|m| m.as_str())
                == Some("acme")
        });
        assert!(
            has_acme,
            "upsert should replace internal with ACME on body change"
        );
    }

    #[tokio::test]
    async fn test_configure_tls_uses_staging_ca() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let mut tls_config = test_tls_config();
        tls_config.staging = true;

        client
            .configure_tls("preview.example.com", &tls_config)
            .await
            .expect("configure_tls should succeed");

        let map = state.lock().await;
        let policies = map.get("__tls_policies__").expect("policies should exist");
        let arr = policies.as_array().expect("policies should be an array");
        let policy = &arr[0];
        assert_eq!(
            policy["issuers"][0]["ca"].as_str(),
            Some("https://acme-staging-v02.api.letsencrypt.org/directory"),
            "should use staging CA"
        );
    }

    #[tokio::test]
    async fn test_configure_tls_includes_provider_config() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let mut provider_config = toml::value::Table::new();
        provider_config.insert(
            "api_token".to_string(),
            toml::Value::String("{env.CLOUDFLARE_API_TOKEN}".to_string()),
        );

        let tls_config = CaddyTlsConfig {
            email: "admin@example.com".to_string(),
            dns_provider: "cloudflare".to_string(),
            dns_provider_config: Some(provider_config),
            propagation_delay: "5m".to_string(),
            staging: false,
        };

        client
            .configure_tls("preview.example.com", &tls_config)
            .await
            .expect("configure_tls should succeed");

        let map = state.lock().await;
        let policies = map.get("__tls_policies__").expect("policies should exist");
        let arr = policies.as_array().expect("policies should be an array");
        let policy = &arr[0];
        // Check provider config is flattened (sibling of "name", not nested under "config")
        let provider = &policy["issuers"][0]["challenges"]["dns"]["provider"];
        assert_eq!(
            provider["name"].as_str(),
            Some("cloudflare"),
            "provider name should match"
        );
        assert_eq!(
            provider["api_token"].as_str(),
            Some("{env.CLOUDFLARE_API_TOKEN}"),
            "provider config should be flattened as sibling of name"
        );
        // Check propagation_delay is in challenges.dns, not at issuer level
        assert_eq!(
            policy["issuers"][0]["challenges"]["dns"]["propagation_delay"].as_str(),
            Some("5m"),
            "propagation_delay should be in challenges.dns"
        );
    }

    #[tokio::test]
    async fn test_configure_tls_returns_error_on_post_failure() {
        let (port, state) = start_mock_caddy_with_tls_failure().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let tls_config = test_tls_config();

        // Configure mock to fail on POST
        state
            .lock()
            .await
            .insert("__tls_fail__".to_string(), json!(true));

        let result = client
            .configure_tls("preview.example.com", &tls_config)
            .await;
        assert!(
            result.is_err(),
            "configure_tls should return error when POST fails"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(err, CaddyError::TlsConfigFailed(_)),
            "error should be TlsConfigFailed"
        );
    }

    // -----------------------------------------------------------------------
    // SLIP-124: /modules/ + has_cert_manager / has_cert_manager_with_runner
    // -----------------------------------------------------------------------

    /// A fake `CommandRunner` for the binary-fallback path. Returns canned
    /// `CommandOutput` for the `caddy` command; any other command errs.
    struct FakeCaddyRunner {
        caddy_out: Option<crate::doctor::CommandOutput>,
        caddy_err: Option<std::io::Error>,
    }

    impl crate::doctor::CommandRunner for FakeCaddyRunner {
        fn run(&self, cmd: &str, _args: &[&str]) -> std::io::Result<crate::doctor::CommandOutput> {
            if cmd == "caddy" {
                if let Some(err) = &self.caddy_err {
                    return Err(clone_io_error(err));
                }
                if let Some(out) = &self.caddy_out {
                    return Ok(out.clone());
                }
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no canned caddy output",
                ))
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("unexpected command {cmd}"),
                ))
            }
        }
    }

    /// Clone an `io::Error` by re-creating it from its kind + display string
    /// (io::Error is not Clone).
    fn clone_io_error(e: &std::io::Error) -> std::io::Error {
        std::io::Error::new(e.kind(), e.to_string())
    }

    fn caddy_modules_ok(stdout: &str) -> crate::doctor::CommandOutput {
        crate::doctor::CommandOutput {
            stdout: stdout.into(),
            stderr: String::new(),
            status: 0,
        }
    }

    #[tokio::test]
    async fn list_modules_returns_json_when_route_configured() {
        // When __modules__ is set, GET /modules/ returns 200 + the JSON body.
        let (port, state) = start_mock_caddy().await;
        state.lock().await.insert(
            "__modules__".to_string(),
            json!({"dns.providers": ["cloudflare"], "tls.get_certificate": ["tailscale"]}),
        );
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let modules = client.list_modules().await.expect("list_modules ok");
        assert_eq!(
            modules
                .get("tls.get_certificate")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str()),
            Some("tailscale")
        );
    }

    #[tokio::test]
    async fn has_cert_manager_api_present() {
        let (port, state) = start_mock_caddy().await;
        state.lock().await.insert(
            "__modules__".to_string(),
            json!({"tls.get_certificate": ["tailscale", "acme"]}),
        );
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        assert!(
            client.has_cert_manager("tailscale").await.unwrap(),
            "API lists tailscale → present"
        );
    }

    #[tokio::test]
    async fn has_cert_manager_api_absent() {
        // Definitive API listing without the module ID → Ok(false) (AC #2).
        let (port, state) = start_mock_caddy().await;
        state.lock().await.insert(
            "__modules__".to_string(),
            json!({"tls.get_certificate": ["acme"]}),
        );
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        assert!(
            !client.has_cert_manager("tailscale").await.unwrap(),
            "API lists no tailscale → absent"
        );
    }

    #[tokio::test]
    async fn has_cert_manager_api_404_falls_back_to_binary_present() {
        // No __modules__ key → 404 (standard Caddy). Binary lists the module
        // via the runner → Ok(true). Regression for SLIP-124: a 404 must not
        // flip the result to absent.
        let (port, _state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let runner = FakeCaddyRunner {
            caddy_out: Some(caddy_modules_ok(
                "http.handlers.reverse_proxy\ntls.get_certificate.tailscale\n",
            )),
            caddy_err: None,
        };
        assert!(
            client
                .has_cert_manager_with_runner("tailscale", &runner)
                .await
                .unwrap(),
            "API 404 + binary present → present"
        );
    }

    #[tokio::test]
    async fn has_cert_manager_api_404_falls_back_to_binary_absent() {
        // API 404 + binary succeeds without the module → Ok(false) (confirmed
        // absent, fail-able). The 404 is ignored; binary is source of truth.
        let (port, _state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let runner = FakeCaddyRunner {
            caddy_out: Some(caddy_modules_ok("http.handlers.reverse_proxy\n")),
            caddy_err: None,
        };
        assert!(
            !client
                .has_cert_manager_with_runner("tailscale", &runner)
                .await
                .unwrap(),
            "API 404 + binary absent → absent"
        );
    }

    #[tokio::test]
    async fn has_cert_manager_api_404_binary_missing_is_unknown_err() {
        // API 404 + no caddy binary → Err (Unknown), NOT Ok(false). The
        // caller must not treat this as confirmed absence (AC #3/#5).
        let (port, _state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let runner = FakeCaddyRunner {
            caddy_out: None,
            caddy_err: None,
        };
        let res = client
            .has_cert_manager_with_runner("tailscale", &runner)
            .await;
        assert!(res.is_err(), "API 404 + binary missing → Err (unknown)");
        let err = res.unwrap_err().to_string();
        assert!(err.contains("could not verify"), "err: {err}");
    }

    #[tokio::test]
    async fn has_cert_manager_api_404_binary_nonzero_is_unknown_err() {
        // API 404 + binary nonzero exit → Err (Unknown), never Ok(false).
        let (port, _state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let runner = FakeCaddyRunner {
            caddy_out: Some(crate::doctor::CommandOutput {
                stdout: String::new(),
                stderr: String::from("caddy: fatal error"),
                status: 1,
            }),
            caddy_err: None,
        };
        let res = client
            .has_cert_manager_with_runner("tailscale", &runner)
            .await;
        assert!(res.is_err(), "API 404 + binary nonzero → Err (unknown)");
    }

    #[tokio::test]
    async fn has_cert_manager_with_runner_rejects_substring() {
        // The binary fallback uses exact matching: a module whose ID contains
        // the target as a substring must not pass.
        let (port, _state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let runner = FakeCaddyRunner {
            caddy_out: Some(caddy_modules_ok("tls.get_certificate.tailscale_extras\n")),
            caddy_err: None,
        };
        assert!(
            !client
                .has_cert_manager_with_runner("tailscale", &runner)
                .await
                .unwrap(),
            "substring must not match → absent"
        );
    }

    // -----------------------------------------------------------------------
    // SLIP-88: Listener conflict detection tests
    // -----------------------------------------------------------------------

    /// Mock Caddy that returns a config with a conflicting server on :443.
    async fn start_mock_caddy_with_conflict() -> u16 {
        let app = Router::new()
            .route("/config/", get(mock_get_config_with_conflict))
            .route(
                "/load",
                post(|axum::Json(_body): axum::Json<serde_json::Value>| async {
                    StatusCode::INTERNAL_SERVER_ERROR
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        port
    }

    #[tokio::test]
    async fn test_bootstrap_detects_listener_conflict() {
        let port = start_mock_caddy_with_conflict().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let result = client.bootstrap().await;
        assert!(
            result.is_err(),
            "bootstrap should fail on listener conflict"
        );

        let err = result.unwrap_err();
        match &err {
            CaddyError::ListenerConflict { server, listener } => {
                assert_eq!(server, "srv0", "should name the conflicting server");
                assert_eq!(listener, ":443", "should name the conflicting listener");
            }
            other => panic!("expected ListenerConflict, got: {other}"),
        }

        // Verify the error message is prescriptive
        let msg = err.to_string();
        assert!(
            msg.contains("srv0"),
            "error should name the conflicting server"
        );
        assert!(
            msg.contains(":443"),
            "error should name the conflicting listener"
        );
        assert!(
            msg.contains("Caddyfile"),
            "error should mention Caddyfile as the source"
        );
        assert!(
            msg.contains("[deploy]"),
            "error should mention [deploy] as the remedy"
        );
    }

    #[tokio::test]
    async fn test_bootstrap_no_conflict_when_slip_server_exists() {
        // When the slip server already exists, bootstrap should be a no-op
        // even if other servers are present (they coexist).
        let state: MockState = Arc::new(Mutex::new(HashMap::new()));
        state.lock().await.insert(
            "__server__".to_string(),
            json!({"listen": [":443"], "routes": []}),
        );

        let app = Router::new()
            .route("/config/", get(mock_get_config))
            .route("/load", post(mock_load_config))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        client
            .bootstrap()
            .await
            .expect("bootstrap should succeed when slip server exists");
    }

    // -----------------------------------------------------------------------
    // SLIP-87: Deploy-webhook bootstrap tests
    // -----------------------------------------------------------------------

    /// Mock Caddy that supports deploy-webhook bootstrap (route + TLS policy).
    async fn start_mock_caddy_for_deploy() -> (u16, MockState) {
        let state: MockState = Arc::new(Mutex::new(HashMap::new()));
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
            .route(
                "/id/{id}",
                patch(mock_patch_route).delete(mock_delete_route),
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

    #[tokio::test]
    async fn test_bootstrap_deploy_creates_route_and_tls_policy() {
        let (port, state) = start_mock_caddy_for_deploy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // First bootstrap the slip server.
        client.bootstrap().await.expect("bootstrap should succeed");

        // Now bootstrap the deploy webhook.
        client
            .bootstrap_deploy(
                Some("deploy.example.com"),
                &TlsStrategy::Internal,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .expect("bootstrap_deploy should succeed");

        let map = state.lock().await;

        // Verify the route was created with the correct @id.
        assert!(
            map.contains_key("slip-deploy-webhook"),
            "deploy-webhook route should exist"
        );
        let route = &map["slip-deploy-webhook"];
        assert_eq!(
            route["@id"], "slip-deploy-webhook",
            "@id should be slip-deploy-webhook"
        );
        // Verify the upstream dial address.
        let dial = route["handle"][0]["routes"][0]["handle"][0]["upstreams"][0]["dial"]
            .as_str()
            .unwrap_or("");
        assert_eq!(
            dial, "127.0.0.1:7890",
            "should proxy to slipd listen address"
        );

        // Verify the TLS policy was created with issuers (plural!) and internal module.
        let policies = map
            .get("__tls_policies__")
            .expect("TLS policies should exist");
        let arr = policies.as_array().expect("policies should be an array");
        assert_eq!(arr.len(), 1, "should have one TLS policy");
        let policy = &arr[0];
        assert_eq!(
            policy["subjects"][0].as_str(),
            Some("deploy.example.com"),
            "subject should be the deploy domain"
        );
        // CRITICAL: issuers is PLURAL and an ARRAY, the singular form silently fails.
        assert!(
            policy.get("issuers").is_some(),
            "policy should have 'issuers' (plural, array)"
        );
        assert!(
            policy.get("issuer").is_none(),
            "policy should NOT have 'issuer' (singular), that silently fails"
        );
        assert_eq!(
            policy["issuers"][0]["module"].as_str(),
            Some("internal"),
            "issuer module should be 'internal' (Caddy local CA)"
        );
    }

    #[tokio::test]
    async fn test_bootstrap_deploy_no_domain_is_noop() {
        let (port, state) = start_mock_caddy_for_deploy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        client.bootstrap().await.expect("bootstrap should succeed");

        // No domain → no-op.
        client
            .bootstrap_deploy(
                None,
                &TlsStrategy::Internal,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .expect("bootstrap_deploy with None domain should be a no-op");

        let map = state.lock().await;
        assert!(
            !map.contains_key("slip-deploy-webhook"),
            "no route should be created when domain is None"
        );
        assert!(
            map.get("__tls_policies__").is_none(),
            "no TLS policy should be created when domain is None"
        );
    }

    #[tokio::test]
    async fn test_bootstrap_deploy_updates_existing_route() {
        let (port, state) = start_mock_caddy_for_deploy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        client.bootstrap().await.expect("bootstrap should succeed");

        // First call creates the route.
        client
            .bootstrap_deploy(
                Some("deploy.example.com"),
                &TlsStrategy::Internal,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .expect("first bootstrap_deploy should succeed");

        // Second call with different upstream should update it.
        client
            .bootstrap_deploy(
                Some("deploy.example.com"),
                &TlsStrategy::Internal,
                "127.0.0.1:7891",
                None,
                None,
                None,
            )
            .await
            .expect("second bootstrap_deploy should succeed");

        let map = state.lock().await;
        let route = &map["slip-deploy-webhook"];
        let dial = route["handle"][0]["routes"][0]["handle"][0]["upstreams"][0]["dial"]
            .as_str()
            .unwrap_or("");
        assert_eq!(dial, "127.0.0.1:7891", "should update the upstream address");
    }

    #[tokio::test]
    async fn test_bootstrap_deploy_tls_policy_is_idempotent() {
        let (port, state) = start_mock_caddy_for_deploy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        client.bootstrap().await.expect("bootstrap should succeed");

        // First call creates route + TLS policy.
        client
            .bootstrap_deploy(
                Some("deploy.example.com"),
                &TlsStrategy::Internal,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .expect("first bootstrap_deploy should succeed");

        // Second call should not create a duplicate TLS policy.
        client
            .bootstrap_deploy(
                Some("deploy.example.com"),
                &TlsStrategy::Internal,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .expect("second bootstrap_deploy should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .expect("TLS policies should exist");
        let arr = policies.as_array().expect("policies should be an array");
        assert_eq!(
            arr.len(),
            1,
            "should still have exactly one TLS policy (no duplicates)"
        );
    }

    // -----------------------------------------------------------------------
    // SLIP-125: Ownership-safe TLS policy reconciliation
    // -----------------------------------------------------------------------
    //
    // The v0.1.0 bug: `upsert_tls_policy` unconditionally POSTed
    // `{"policies":[]}` to `/config/apps/tls/automation`, which Caddy
    // treats as "replace the entire policies array", wiping every
    // pre-existing subject-scoped TLS automation policy (Cloudflare DNS-01,
    // internal-CA, Tailscale `get_certificate`, anything Slip doesn't
    // recognize as its own). These tests pin the ownership-safe fix:
    // Slip may mutate only policies whose stable `@id` is the expected
    // `slip-tls-<subject>` value; all others are preserved byte-for-byte.

    /// A foreign DNS-01 policy that a human operator might have configured
    /// directly in Caddy (no `slip-tls-*` `@id`).
    fn foreign_dns01_policy() -> Value {
        json!({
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

    /// A foreign Tailscale `get_certificate` policy (no `@id`).
    fn foreign_tailscale_policy() -> Value {
        json!({
            "subjects": ["arrakeen.abyssinian-lime.ts.net"],
            "get_certificate": [{"via": "tailscale"}]
        })
    }

    /// A foreign internal-CA policy (no `@id`).
    fn foreign_internal_policy() -> Value {
        json!({
            "subjects": ["internal.lab.local"],
            "issuers": [{"module": "internal"}]
        })
    }

    #[tokio::test]
    async fn upsert_preserves_unrelated_dns01_policy_byte_for_byte() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Pre-seed with a foreign DNS-01 policy.
        let foreign = foreign_dns01_policy();
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), json!([foreign.clone()]));

        // Upsert a Slip-owned policy for a *different* subject.
        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        client
            .upsert_tls_policy(&subjects, &policy)
            .await
            .expect("upsert should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 2, "foreign + slip policy");

        // The foreign policy must be byte-for-byte unchanged and remain first
        // (foreign ordering preserved, Slip appended, did not reorder).
        assert_eq!(
            &policies[0], &foreign,
            "foreign DNS-01 policy must be byte-for-byte unchanged"
        );
        // The Slip policy carries its expected @id.
        assert_eq!(
            policies[1]["@id"].as_str(),
            Some("slip-tls-deploy.example.com"),
            "Slip policy should carry its stable @id"
        );
    }

    #[tokio::test]
    async fn upsert_preserves_tailscale_get_certificate_policy() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let foreign = foreign_tailscale_policy();
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), json!([foreign.clone()]));

        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        client
            .upsert_tls_policy(&subjects, &policy)
            .await
            .expect("upsert should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 2);
        assert_eq!(
            &policies[0], &foreign,
            "Tailscale get_certificate policy must be unchanged"
        );
        // Confirm the Tailscale get_certificate shape survived intact.
        assert_eq!(
            policies[0]["get_certificate"][0]["via"].as_str(),
            Some("tailscale")
        );
    }

    #[tokio::test]
    async fn upsert_preserves_internal_and_tailscale_policies_together() {
        // Multiple foreign policies of different shapes must all survive.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let foreigns = json!([
            foreign_dns01_policy(),
            foreign_internal_policy(),
            foreign_tailscale_policy(),
        ]);
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), foreigns.clone());

        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        client
            .upsert_tls_policy(&subjects, &policy)
            .await
            .expect("upsert should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 4, "3 foreign + 1 slip");
        // Foreign policies are unchanged in order.
        assert_eq!(&policies[0], &foreigns[0]);
        assert_eq!(&policies[1], &foreigns[1]);
        assert_eq!(&policies[2], &foreigns[2]);
        assert_eq!(
            policies[3]["@id"].as_str(),
            Some("slip-tls-deploy.example.com")
        );
    }

    #[tokio::test]
    async fn upsert_updates_only_matching_slip_policy() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Pre-seed with one foreign policy + one Slip-owned policy.
        let foreign = foreign_dns01_policy();
        let mut slip_policy = build_tls_policy(
            &["deploy.example.com".to_string()],
            TlsStrategy::Internal,
            None,
            None,
            None,
        );
        if let Some(obj) = slip_policy.as_object_mut() {
            obj.insert(
                "@id".to_string(),
                Value::String(tls_policy_id("deploy.example.com")),
            );
        }
        state.lock().await.insert(
            "__tls_policies__".to_string(),
            json!([foreign.clone(), slip_policy]),
        );

        // Upsert an ACME policy for the same Slip subject (strategy transition).
        let subjects = vec!["deploy.example.com".to_string()];
        let new_policy = build_tls_policy(
            &subjects,
            TlsStrategy::Acme,
            None,
            Some("ops@example.com"),
            None,
        );
        client
            .upsert_tls_policy(&subjects, &new_policy)
            .await
            .expect("replace should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 2, "no duplicate, no wipe");

        // Foreign policy unchanged (still first).
        assert_eq!(&policies[0], &foreign, "foreign policy untouched");

        // Slip policy replaced in place (ACME, not internal), PATCH-by-ID
        // preserves the element's array position, unlike DELETE-then-append
        // which would move it to the end.
        assert_eq!(
            policies[1]["@id"].as_str(),
            Some("slip-tls-deploy.example.com"),
            "@id preserved across PATCH-in-place replace"
        );
        assert_eq!(
            policies[1]["issuers"][0]["module"].as_str(),
            Some("acme"),
            "Slip policy updated to ACME"
        );
        // Explicit ordering assertion: the Slip policy is still at index 1
        // (it was seeded at index 1). DELETE-then-append would have moved
        // it to the end, here index 1 is still the last element, so the
        // position is preserved.
        assert_eq!(
            policies.len(),
            2,
            "no append happened, PATCH replaced in place at the same index"
        );
    }

    #[tokio::test]
    async fn upsert_is_noop_when_already_converged() {
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Pre-seed with the exact desired Slip-owned policy + a foreign policy.
        let foreign = foreign_dns01_policy();
        let subjects = vec!["deploy.example.com".to_string()];
        let mut slip_policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        if let Some(obj) = slip_policy.as_object_mut() {
            obj.insert(
                "@id".to_string(),
                Value::String(tls_policy_id("deploy.example.com")),
            );
        }
        let seeded = json!([foreign.clone(), slip_policy.clone()]);
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), seeded);

        // Upsert the same desired policy → must be a no-op.
        let desired = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        client
            .upsert_tls_policy(&subjects, &desired)
            .await
            .expect("idempotent upsert should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 2, "no duplicate added on no-op");
        assert_eq!(&policies[0], &foreign, "foreign unchanged");
        assert_eq!(
            policies[1]["@id"].as_str(),
            Some("slip-tls-deploy.example.com")
        );
        assert_eq!(
            policies[1]["issuers"][0]["module"].as_str(),
            Some("internal"),
            "Slip policy body unchanged"
        );
    }

    #[tokio::test]
    async fn upsert_rejects_unowned_same_subject_policy_without_modifying_it() {
        // An unowned (non-`slip-tls-*`) policy already covers the subject
        // Slip wants to manage. Slip must NOT adopt it and must NOT create
        // an order-dependent duplicate. It returns a prescriptive conflict.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let foreign = json!({
            "subjects": ["deploy.example.com"],
            "issuers": [{"module": "internal"}]
        });
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), json!([foreign.clone()]));

        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        let result = client.upsert_tls_policy(&subjects, &policy).await;

        let err = result.expect_err("should refuse to adopt/shadow foreign policy");
        assert!(
            matches!(err, CaddyError::TlsPolicyConflict { .. }),
            "expected TlsPolicyConflict, got: {err}"
        );
        // Error is prescriptive, names the remedy.
        let msg = err.to_string();
        assert!(msg.contains("deploy.example.com"), "names the subject");
        assert!(
            msg.contains("slip-tls-deploy.example.com"),
            "names expected @id"
        );

        // The foreign policy is byte-for-byte unchanged (no adoption, no dupe).
        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 1, "no duplicate was added");
        assert_eq!(&policies[0], &foreign, "foreign policy unmodified");
    }

    #[tokio::test]
    async fn upsert_patch_in_place_preserves_ordering_with_foreign_policies() {
        // PATCH-by-ID replaces the owned element in place, it does NOT
        // move it to the end of the array (which DELETE-then-append would).
        // This test places the owned policy BEFORE foreign policies and
        // asserts it stays at the same index after a replace.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let mut slip_policy = build_tls_policy(
            &["deploy.example.com".to_string()],
            TlsStrategy::Internal,
            None,
            None,
            None,
        );
        if let Some(obj) = slip_policy.as_object_mut() {
            obj.insert(
                "@id".to_string(),
                Value::String(tls_policy_id("deploy.example.com")),
            );
        }
        let foreign = foreign_dns01_policy();
        let foreign_ts = foreign_tailscale_policy();
        // Owned policy is FIRST, then two foreign policies.
        state.lock().await.insert(
            "__tls_policies__".to_string(),
            json!([slip_policy, foreign.clone(), foreign_ts.clone()]),
        );

        // Replace with an ACME policy (body differs → PATCH in place).
        let subjects = vec!["deploy.example.com".to_string()];
        let new_policy = build_tls_policy(
            &subjects,
            TlsStrategy::Acme,
            None,
            Some("ops@example.com"),
            None,
        );
        client
            .upsert_tls_policy(&subjects, &new_policy)
            .await
            .expect("PATCH-in-place replace should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 3, "no append, no wipe, replaced in place");

        // The owned policy is still at index 0 (PATCH preserved position).
        assert_eq!(
            policies[0]["@id"].as_str(),
            Some("slip-tls-deploy.example.com"),
            "owned policy still at index 0, PATCH preserved position"
        );
        assert_eq!(
            policies[0]["issuers"][0]["module"].as_str(),
            Some("acme"),
            "owned policy body updated to ACME"
        );
        // Foreign policies unchanged and in their original positions.
        assert_eq!(
            &policies[1], &foreign,
            "foreign DNS-01 at index 1 unchanged"
        );
        assert_eq!(
            &policies[2], &foreign_ts,
            "foreign Tailscale at index 2 unchanged"
        );
    }

    #[tokio::test]
    async fn upsert_patch_404_falls_back_to_append_without_touching_foreign() {
        // If the owned policy vanishes between the GET and the PATCH
        // (concurrent external edit), Caddy returns 404 on the PATCH.
        // The upsert must fall back to append, converging the desired
        // state, without touching any foreign policies.
        //
        // We simulate this by having the mock's PATCH handler return 404
        // for the owned @id (as if the entry was deleted mid-flight), then
        // verify the append path fires and foreign policies survive.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // Seed: one foreign policy + the owned policy. A racing task
        // deletes the owned policy from the mock state after the client's
        // GET has completed but before the PATCH fires. The PATCH then
        // returns 404, and the upsert falls back to append.
        let foreign = foreign_dns01_policy();
        let mut slip_policy = build_tls_policy(
            &["deploy.example.com".to_string()],
            TlsStrategy::Internal,
            None,
            None,
            None,
        );
        if let Some(obj) = slip_policy.as_object_mut() {
            obj.insert(
                "@id".to_string(),
                Value::String(tls_policy_id("deploy.example.com")),
            );
        }
        state.lock().await.insert(
            "__tls_policies__".to_string(),
            json!([foreign.clone(), slip_policy]),
        );

        // Spawn a task that deletes the owned policy from the mock after
        // a short delay, so the client's GET sees it but the PATCH finds
        // it gone (404).
        let del_state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
            let mut map = del_state.lock().await;
            if let Some(policies) = map.get_mut("__tls_policies__")
                && let Some(arr) = policies.as_array_mut()
            {
                arr.retain(|p| {
                    p.get("@id").and_then(|v| v.as_str()) != Some("slip-tls-deploy.example.com")
                });
            }
        });

        // Upsert a different body (ACME), the GET sees the owned policy,
        // but by the time PATCH fires, it's gone (404) → append fallback.
        let subjects = vec!["deploy.example.com".to_string()];
        let new_policy = build_tls_policy(
            &subjects,
            TlsStrategy::Acme,
            None,
            Some("ops@example.com"),
            None,
        );
        client
            .upsert_tls_policy(&subjects, &new_policy)
            .await
            .expect("PATCH-404 fallback to append should succeed");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        // Foreign policy survives; the owned policy was deleted by the
        // racing task and re-appended by the fallback.
        assert!(
            policies.iter().any(|p| p == &foreign),
            "foreign policy must survive the PATCH-404 fallback"
        );
        // The new ACME policy was appended (carries @id + ACME issuer).
        let slip = policies
            .iter()
            .find(|p| p.get("@id").and_then(|v| v.as_str()) == Some("slip-tls-deploy.example.com"))
            .expect("Slip policy should be re-appended after PATCH-404 fallback");
        assert_eq!(
            slip["issuers"][0]["module"].as_str(),
            Some("acme"),
            "re-appended policy has the new ACME body"
        );
        // No duplicate @id.
        let slip_count = policies
            .iter()
            .filter(|p| {
                p.get("@id").and_then(|v| v.as_str()) == Some("slip-tls-deploy.example.com")
            })
            .count();
        assert_eq!(slip_count, 1, "exactly one Slip policy, no duplicate");
    }

    #[tokio::test]
    async fn upsert_patch_failure_leaves_existing_policy_in_place() {
        // A non-404 PATCH failure must NOT remove the existing policy
        // (PATCH is atomic per-request). We simulate this by making the
        // mock's PATCH handler return 500 for the owned @id.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let mut slip_policy = build_tls_policy(
            &["deploy.example.com".to_string()],
            TlsStrategy::Internal,
            None,
            None,
            None,
        );
        if let Some(obj) = slip_policy.as_object_mut() {
            obj.insert(
                "@id".to_string(),
                Value::String(tls_policy_id("deploy.example.com")),
            );
        }
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), json!([slip_policy.clone()]));

        // Mark the mock to return 500 on the next PATCH for this @id.
        state.lock().await.insert(
            "__tls_patch_fail__".to_string(),
            json!("slip-tls-deploy.example.com"),
        );

        let subjects = vec!["deploy.example.com".to_string()];
        let new_policy = build_tls_policy(
            &subjects,
            TlsStrategy::Acme,
            None,
            Some("ops@example.com"),
            None,
        );
        let result = client.upsert_tls_policy(&subjects, &new_policy).await;
        let err = result.expect_err("PATCH 500 should be a hard error");
        assert!(
            matches!(err, CaddyError::TlsConfigFailed(_)),
            "expected TlsConfigFailed, got: {err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("PATCH") && msg.contains("500"),
            "error names the failed method/status: {msg}"
        );

        // The existing policy is still in place (PATCH failed atomically).
        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 1, "no append happened on PATCH failure");
        assert_eq!(
            policies[0]["issuers"][0]["module"].as_str(),
            Some("internal"),
            "existing internal policy left in place, not replaced"
        );
    }

    #[tokio::test]
    async fn upsert_never_writes_parent_automation_object() {
        // The destructive v0.1.0 path POSTed `{"policies":[]}` to
        // `/config/apps/tls/automation`, which replaced the entire array.
        // The faithful mock models that semantics and records the call in a
        // request log. This test asserts both that the foreign policy
        // survives and that the forbidden `POST .../automation` is never
        // issued, a direct regression guard.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        let foreign = foreign_dns01_policy();
        state
            .lock()
            .await
            .insert("__tls_policies__".to_string(), json!([foreign.clone()]));

        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        client
            .upsert_tls_policy(&subjects, &policy)
            .await
            .expect("upsert should succeed");

        // Direct assertion: the forbidden parent-automation POST was never
        // issued. The mock records every call to that endpoint.
        let log = request_log(&state).await;
        assert!(
            !log.iter().any(|r| r == "POST /config/apps/tls/automation"),
            "forbidden parent-automation POST must never be issued, but request log was: {log:?}"
        );

        // Indirect assertion (belt-and-suspenders): the foreign policy
        // survives because the array was never replaced.
        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert!(
            policies.iter().any(|p| p == &foreign),
            "foreign policy must survive, parent automation object was NOT written"
        );
    }

    #[tokio::test]
    async fn upsert_initializes_absent_policies_array_via_create_only_put() {
        // When the `policies` key is absent entirely (fresh Caddy), the
        // create-only `PUT .../policies []` initializes it. No parent
        // automation POST.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // No __tls_policies__ seeded, GET will return non-success (400).
        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        client
            .upsert_tls_policy(&subjects, &policy)
            .await
            .expect("upsert should succeed on fresh Caddy");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should be initialized");
        assert_eq!(policies.len(), 1);
        assert_eq!(
            policies[0]["@id"].as_str(),
            Some("slip-tls-deploy.example.com")
        );
    }

    #[tokio::test]
    async fn upsert_tailscale_deploy_policy_remains_present() {
        // The deploy-ingress Tailscale policy (`[deploy] tls = "tailscale"`)
        // flows through `bootstrap_deploy` → `upsert_tls_policy`. It is
        // Slip-owned and must converge/stay present across ticks.
        let (port, state) = start_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        client.bootstrap().await.expect("bootstrap should succeed");

        let deploy_domain = "arrakeen.abyssinian-lime.ts.net";
        client
            .bootstrap_deploy(
                Some(deploy_domain),
                &TlsStrategy::Tailscale,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .expect("bootstrap_deploy with Tailscale should succeed");

        // Run a second bootstrap_deploy (simulating a reconcile tick).
        client
            .bootstrap_deploy(
                Some(deploy_domain),
                &TlsStrategy::Tailscale,
                "127.0.0.1:7890",
                None,
                None,
                None,
            )
            .await
            .expect("second bootstrap_deploy should be idempotent");

        let map = state.lock().await;
        let policies = map
            .get("__tls_policies__")
            .and_then(|p| p.as_array())
            .expect("policies should exist");
        assert_eq!(policies.len(), 1, "no duplicate Tailscale policy");
        assert_eq!(
            policies[0]["@id"].as_str(),
            Some("slip-tls-arrakeen.abyssinian-lime.ts.net"),
            "Tailscale policy carries its stable @id"
        );
        assert_eq!(
            policies[0]["get_certificate"][0]["via"].as_str(),
            Some("tailscale"),
            "Tailscale get_certificate policy remains present"
        );
        assert!(
            policies[0].get("issuers").is_none(),
            "Tailscale policy must not have issuers"
        );
    }

    // ── is_wildcard_match ──────────────────────────────────────────────────

    #[test]
    fn test_wildcard_match_exact_suffix() {
        assert!(is_wildcard_match("*.example.com", "foo.example.com"));
        assert!(is_wildcard_match("*.example.com", "bar.example.com"));
    }

    #[test]
    fn test_wildcard_match_no_match() {
        assert!(!is_wildcard_match("*.example.com", "example.org"));
        assert!(!is_wildcard_match("*.example.com", "example.com"));
    }

    #[test]
    fn test_wildcard_match_not_wildcard() {
        assert!(!is_wildcard_match("example.com", "example.com"));
    }

    // ── get_tls_issuer ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_get_tls_issuer_no_policies_returns_none() {
        let (port, _state) = start_mock_caddy().await;
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));
        let issuer = client.get_tls_issuer("example.com").await.unwrap();
        // No policies → None (Caddy default is ACME, but we return None to
        // indicate "no explicit policy").
        assert!(issuer.is_none());
    }

    // ── build_tls_policy (Phase 2, pure policy builder) ──────────────────

    fn dns_config_fixture(staging: bool) -> CaddyTlsConfig {
        let mut table = toml::value::Table::new();
        table.insert(
            "api_token".to_string(),
            toml::Value::String("{env.CF_API_TOKEN}".to_string()),
        );
        CaddyTlsConfig {
            email: "ops@example.com".to_string(),
            dns_provider: "cloudflare".to_string(),
            dns_provider_config: Some(table),
            propagation_delay: "2m".to_string(),
            staging,
        }
    }

    #[test]
    fn build_tls_policy_internal_exact_shape() {
        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        assert_eq!(
            policy["subjects"][0], "deploy.example.com",
            "subject should be the deploy domain"
        );
        assert!(
            policy.get("issuers").is_some(),
            "internal policy must have issuers (plural, array)"
        );
        assert_eq!(policy["issuers"][0]["module"], "internal");
        // Byte-identical to the pre-refactor shape.
        let expected = json!({
            "subjects": ["deploy.example.com"],
            "issuers": [{"module": "internal"}]
        });
        assert_eq!(policy, expected, "internal policy must be byte-identical");
    }

    #[test]
    fn build_tls_policy_acme_has_email_and_ca() {
        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(
            &subjects,
            TlsStrategy::Acme,
            None,
            Some("ops@example.com"),
            None,
        );
        assert_eq!(policy["issuers"][0]["module"], "acme");
        assert_eq!(policy["issuers"][0]["email"], "ops@example.com");
        assert_eq!(
            policy["issuers"][0]["ca"],
            "https://acme-v02.api.letsencrypt.org/directory"
        );
        // HTTP-01 not disabled (default challenges).
        assert!(policy["issuers"][0].get("challenges").is_none());
    }

    #[test]
    fn build_tls_policy_acme_staging_ca() {
        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(
            &subjects,
            TlsStrategy::Acme,
            None,
            Some("ops@example.com"),
            Some("https://acme-staging-v02.api.letsencrypt.org/directory"),
        );
        assert_eq!(
            policy["issuers"][0]["ca"],
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        );
    }

    #[test]
    fn build_tls_policy_cloudflare_dns01_placeholder_preserved() {
        let subjects = vec!["tailnet.example.ts.net".to_string()];
        let dns = dns_config_fixture(false);
        let policy = build_tls_policy(
            &subjects,
            TlsStrategy::CloudflareDns01,
            Some(&dns),
            Some(&dns.email),
            None,
        );
        assert_eq!(policy["issuers"][0]["module"], "acme");
        assert_eq!(policy["issuers"][0]["email"], "ops@example.com");
        // CRITICAL: the CF token must be the {env.*} placeholder, never literal.
        assert_eq!(
            policy["issuers"][0]["challenges"]["dns"]["provider"]["api_token"],
            "{env.CF_API_TOKEN}",
            "CF token must be {{env.*}} placeholder, never literal"
        );
        assert_eq!(
            policy["issuers"][0]["challenges"]["dns"]["provider"]["name"],
            "cloudflare"
        );
        assert_eq!(
            policy["issuers"][0]["challenges"]["dns"]["propagation_delay"],
            "2m"
        );
        assert_eq!(
            policy["issuers"][0]["ca"],
            "https://acme-v02.api.letsencrypt.org/directory"
        );
    }

    #[test]
    fn build_tls_policy_cloudflare_dns01_staging_ca() {
        let subjects = vec!["tailnet.example.ts.net".to_string()];
        let dns = dns_config_fixture(true);
        let policy = build_tls_policy(
            &subjects,
            TlsStrategy::CloudflareDns01,
            Some(&dns),
            Some(&dns.email),
            None,
        );
        assert_eq!(
            policy["issuers"][0]["ca"],
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        );
    }

    #[test]
    fn build_tls_policy_tailscale_has_get_certificate_no_issuers() {
        let subjects = vec!["host.tailnet.ts.net".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Tailscale, None, None, None);
        // CRITICAL: Tailscale is a MANAGER, not an issuer.
        assert!(
            policy.get("issuers").is_none(),
            "Tailscale policy must NOT have issuers[], it's a get_certificate manager"
        );
        assert_eq!(
            policy["get_certificate"][0]["via"], "tailscale",
            "must use via: 'tailscale' (inline_key for tls.get_certificate namespace)"
        );
        assert_eq!(policy["subjects"][0], "host.tailnet.ts.net");
    }

    #[test]
    fn build_tls_policy_internal_byte_identical_to_pre_refactor() {
        // The pre-refactor bootstrap_deploy internal branch produced exactly:
        // {"subjects": [domain], "issuers": [{"module": "internal"}]}
        let subjects = vec!["deploy.example.com".to_string()];
        let policy = build_tls_policy(&subjects, TlsStrategy::Internal, None, None, None);
        let pre_refactor = json!({
            "subjects": ["deploy.example.com"],
            "issuers": [{"module": "internal"}]
        });
        assert_eq!(policy, pre_refactor);
    }

    // ── classify_host_tls + resolve_route_tls (Phase 3) ────────────────────

    #[test]
    fn classify_host_tls_test_tld_is_non_public() {
        assert_eq!(
            classify_host_tls("arrakeen.test"),
            TlsClassification::NonPublic
        );
    }

    #[test]
    fn classify_host_tls_internal_tld_is_non_public() {
        assert_eq!(
            classify_host_tls("host.internal"),
            TlsClassification::NonPublic
        );
    }

    #[test]
    fn classify_host_tls_public_domain_is_public() {
        assert_eq!(
            classify_host_tls("deploy.example.com"),
            TlsClassification::Public
        );
    }

    #[test]
    fn classify_host_tls_private_ip_is_non_public() {
        assert_eq!(classify_host_tls("10.0.0.1"), TlsClassification::NonPublic);
        assert_eq!(
            classify_host_tls("192.168.1.1"),
            TlsClassification::NonPublic
        );
        assert_eq!(
            classify_host_tls("172.16.0.1"),
            TlsClassification::NonPublic
        );
    }

    #[test]
    fn classify_host_tls_cgnat_ip_is_non_public() {
        assert_eq!(
            classify_host_tls("100.64.0.1"),
            TlsClassification::NonPublic
        );
    }

    #[test]
    fn classify_host_ts_net_is_public() {
        // .ts.net is never auto-internal, handled by Tailscale manager.
        assert_eq!(
            classify_host_tls("host.tailnet.ts.net"),
            TlsClassification::Public
        );
    }

    #[test]
    fn resolve_route_tls_non_public_absent_applies_internal() {
        assert_eq!(
            resolve_route_tls("arrakeen.test", None),
            RouteTlsDecision::Apply(TlsStrategy::Internal)
        );
    }

    #[test]
    fn resolve_route_tls_public_absent_leaves_default() {
        assert_eq!(
            resolve_route_tls("deploy.example.com", None),
            RouteTlsDecision::LeaveDefault
        );
    }

    #[test]
    fn resolve_route_tls_explicit_wins_over_classification() {
        assert_eq!(
            resolve_route_tls("arrakeen.test", Some(TlsStrategy::Acme)),
            RouteTlsDecision::Apply(TlsStrategy::Acme)
        );
    }

    #[test]
    fn resolve_route_tls_ts_net_explicit_tailscale_applies() {
        assert_eq!(
            resolve_route_tls("host.tailnet.ts.net", Some(TlsStrategy::Tailscale)),
            RouteTlsDecision::Apply(TlsStrategy::Tailscale)
        );
    }

    #[test]
    fn resolve_route_ts_net_absent_leaves_default() {
        // .ts.net is Public → absent TLS leaves Caddy's default (Tailscale
        // auto-detection handles it).
        assert_eq!(
            resolve_route_tls("host.tailnet.ts.net", None),
            RouteTlsDecision::LeaveDefault
        );
    }

    // ── cert_renewed / CertProbe comparison (Phase 4, cert proof) ────────

    #[test]
    fn cert_renewed_fingerprint_change() {
        let before = CertProbe {
            fingerprint: "aaa".to_string(),
            not_after: Some("2026-08-01T00:00:00Z".to_string()),
        };
        let after = CertProbe {
            fingerprint: "bbb".to_string(),
            not_after: Some("2026-08-01T00:00:00Z".to_string()),
        };
        assert!(cert_renewed(Some(&before), Some(&after)));
    }

    #[test]
    fn cert_renewed_not_after_advanced() {
        let before = CertProbe {
            fingerprint: "aaa".to_string(),
            not_after: Some("2026-08-01T00:00:00Z".to_string()),
        };
        let after = CertProbe {
            fingerprint: "aaa".to_string(),
            not_after: Some("2026-10-30T00:00:00Z".to_string()),
        };
        assert!(cert_renewed(Some(&before), Some(&after)));
    }

    #[test]
    fn cert_renewed_absent_to_present() {
        let after = CertProbe {
            fingerprint: "aaa".to_string(),
            not_after: Some("2026-10-30T00:00:00Z".to_string()),
        };
        assert!(cert_renewed(None, Some(&after)));
    }

    #[test]
    fn cert_renewed_identical_is_false() {
        let before = CertProbe {
            fingerprint: "aaa".to_string(),
            not_after: Some("2026-08-01T00:00:00Z".to_string()),
        };
        let after = before.clone();
        assert!(!cert_renewed(Some(&before), Some(&after)));
    }

    #[test]
    fn cert_renewed_both_absent_is_false() {
        assert!(!cert_renewed(None, None));
    }

    #[test]
    fn cert_renewed_not_after_absent_to_present() {
        let before = CertProbe {
            fingerprint: "aaa".to_string(),
            not_after: None,
        };
        let after = CertProbe {
            fingerprint: "aaa".to_string(),
            not_after: Some("2026-10-30T00:00:00Z".to_string()),
        };
        assert!(cert_renewed(Some(&before), Some(&after)));
    }

    // ── TlsRenewResult JSON schema (redaction) ────────────────────────────

    #[test]
    fn tls_renew_result_has_no_secret_fields() {
        use crate::api::TlsRenewResult;
        let result = TlsRenewResult {
            schema: "slip.tls.renew/v1",
            host: "deploy.example.com".to_string(),
            before_not_after: Some("2026-08-01T00:00:00Z".to_string()),
            after_not_after: Some("2026-10-30T00:00:00Z".to_string()),
            renewed: true,
            restored: true,
            managed_by: None,
            message: None,
            elapsed_ms: 4200,
        };
        let json = serde_json::to_value(&result).unwrap();
        let obj = json.as_object().unwrap();
        assert!(!obj.contains_key("api_token"));
        assert!(!obj.contains_key("token"));
        assert!(!obj.contains_key("secret"));
        assert!(!obj.contains_key("key"));
        assert!(!obj.contains_key("password"));
        assert_eq!(obj["schema"], "slip.tls.renew/v1");
        assert_eq!(obj["renewed"], true);
        assert_eq!(obj["restored"], true);
    }

    #[test]
    fn tls_renew_result_tailscale_noop_schema() {
        use crate::api::TlsRenewResult;
        let result = TlsRenewResult {
            schema: "slip.tls.renew/v1",
            host: "host.ts.net".to_string(),
            before_not_after: None,
            after_not_after: None,
            renewed: false,
            restored: true,
            managed_by: Some("tailscale".to_string()),
            message: Some("host uses Tailscale manager".to_string()),
            elapsed_ms: 12,
        };
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["managed_by"], "tailscale");
        assert_eq!(json["renewed"], false);
        assert_eq!(json["restored"], true);
    }

    #[test]
    fn tls_renew_request_parses_restart_caddy() {
        use crate::api::TlsRenewRequest;
        let json = r#"{"host": "deploy.example.com", "restart_caddy": true}"#;
        let req: TlsRenewRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.host, "deploy.example.com");
        assert!(req.restart_caddy);
    }

    #[test]
    fn tls_renew_request_defaults_restart_caddy_false() {
        use crate::api::TlsRenewRequest;
        let json = r#"{"host": "deploy.example.com"}"#;
        let req: TlsRenewRequest = serde_json::from_str(json).unwrap();
        assert!(!req.restart_caddy);
    }

    // ── tls_policy_id + redact_external_error ──────────────────────────────

    #[test]
    fn tls_policy_id_exact_host() {
        assert_eq!(
            tls_policy_id("deploy.example.com"),
            "slip-tls-deploy.example.com"
        );
    }

    #[test]
    fn tls_policy_id_wildcard() {
        assert_eq!(
            tls_policy_id("*.preview.example.com"),
            "slip-tls-star.preview.example.com"
        );
    }

    #[test]
    fn tls_policy_id_sanitizes_special_chars() {
        let id = tls_policy_id("host_with_underscores.example.com");
        assert!(id.starts_with("slip-tls-"));
        assert!(
            !id.contains('_'),
            "underscores should be sanitized to dashes"
        );
    }

    #[test]
    fn redact_external_error_scrubs_token_patterns() {
        // 40-char token (within the 35-50 char range).
        let token = "AbCdEfGhIjKlMnOpQrSt1234567890AbCdEfGh";
        let input = format!("error: api_token={token} caused failure");
        let redacted = redact_external_error(&input);
        assert!(
            redacted.contains("<redacted>"),
            "token should be redacted: {redacted}"
        );
        assert!(
            !redacted.contains(token),
            "original token must not appear: {redacted}"
        );
    }

    #[test]
    fn redact_external_error_preserves_short_strings() {
        let input = "no tokens here just a short error";
        let redacted = redact_external_error(input);
        assert_eq!(
            redacted, input,
            "short strings without token patterns should pass through"
        );
    }

    // ── Loopback listener unit tests (non-ignored) ───────────────────────────

    #[test]
    fn caddy_listener_conflicts_matrix() {
        let v4: SocketAddr = "127.0.0.1:14889".parse().unwrap();
        let v6: SocketAddr = "[::1]:14889".parse().unwrap();

        // Exact & TCP prefix matches.
        assert!(caddy_listener_conflicts("127.0.0.1:14889", v4));
        assert!(caddy_listener_conflicts("tcp/127.0.0.1:14889", v4));
        assert!(caddy_listener_conflicts("tcp4/127.0.0.1:14889", v4));
        assert!(!caddy_listener_conflicts("tcp6/127.0.0.1:14889", v4));
        assert!(caddy_listener_conflicts("[::1]:14889", v6));
        assert!(caddy_listener_conflicts("[0:0:0:0:0:0:0:1]:14889", v6));
        assert!(caddy_listener_conflicts("tcp6/[::1]:14889", v6));
        assert!(!caddy_listener_conflicts("tcp4/[::1]:14889", v6));

        // Non-TCP protocols never conflict.
        assert!(!caddy_listener_conflicts("udp/127.0.0.1:14889", v4));
        assert!(!caddy_listener_conflicts("unix//run/app.sock", v4));

        // Localhost and wildcard shorthands.
        assert!(caddy_listener_conflicts("localhost:14889", v4));
        assert!(caddy_listener_conflicts("localhost:14889", v6));
        assert!(caddy_listener_conflicts("tcp/localhost:14889", v4));
        assert!(caddy_listener_conflicts(":14889", v4));
        assert!(caddy_listener_conflicts(":14889", v6));
        assert!(caddy_listener_conflicts("tcp4/:14889", v4));
        assert!(!caddy_listener_conflicts("tcp4/:14889", v6));
        assert!(!caddy_listener_conflicts("tcp6/:14889", v4));
        assert!(caddy_listener_conflicts("tcp6/:14889", v6));

        // Unspecified IPv4 / IPv6.
        assert!(caddy_listener_conflicts("0.0.0.0:14889", v4));
        assert!(!caddy_listener_conflicts("0.0.0.0:14889", v6));
        assert!(caddy_listener_conflicts("[::]:14889", v6));
        assert!(caddy_listener_conflicts("[::]:14889", v4));
        assert!(!caddy_listener_conflicts("tcp6/[::]:14889", v4));

        // Different ports or distinct loopback IPs do not conflict.
        assert!(!caddy_listener_conflicts("127.0.0.1:14890", v4));
        assert!(!caddy_listener_conflicts("127.0.0.2:14889", v4));
        assert!(!caddy_listener_conflicts(":14890", v4));
        assert!(!caddy_listener_conflicts("localhost:14890", v4));
    }

    async fn start_loopback_mock_caddy() -> (u16, MockState) {
        async fn get_cfg(State(s): State<MockState>) -> (StatusCode, axum::Json<Value>) {
            let map = s.lock().await;
            if map.contains_key("__fail_config_get__") {
                return (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!("boom")));
            }
            let mut servers = serde_json::Map::new();
            for (k, v) in map.iter() {
                if let Some(name) = k.strip_prefix("srv:") {
                    servers.insert(name.to_string(), v.clone());
                }
            }
            if servers.is_empty() {
                (
                    StatusCode::OK,
                    axum::Json(json!({"admin": {"listen": "localhost:2019"}})),
                )
            } else {
                (
                    StatusCode::OK,
                    axum::Json(json!({
                        "admin": {"listen": "localhost:2019"},
                        "apps": {"http": {"servers": servers}}
                    })),
                )
            }
        }

        async fn post_load(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            record_request(&mut map, "POST /load");
            if let Some(servers) = body
                .pointer("/apps/http/servers")
                .and_then(|v| v.as_object())
            {
                for (name, val) in servers {
                    map.insert(format!("srv:{name}"), val.clone());
                }
            }
            StatusCode::OK
        }

        async fn get_srv(
            State(s): State<MockState>,
            Path(name): Path<String>,
        ) -> (StatusCode, axum::Json<Value>) {
            let map = s.lock().await;
            if let Some(v) = map.get(&format!("srv:{name}")) {
                (StatusCode::OK, axum::Json(v.clone()))
            } else {
                (StatusCode::NOT_FOUND, axum::Json(Value::Null))
            }
        }

        async fn put_srv(
            State(s): State<MockState>,
            Path(name): Path<String>,
            axum::Json(body): axum::Json<Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            let key = format!("srv:{name}");
            if map.contains_key(&key) {
                return StatusCode::CONFLICT;
            }
            record_request(&mut map, &format!("PUT /servers/{name}"));
            map.insert(key, body);
            StatusCode::OK
        }

        async fn patch_srv(
            State(s): State<MockState>,
            Path(name): Path<String>,
            axum::Json(body): axum::Json<Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            record_request(&mut map, &format!("PATCH /servers/{name}"));
            map.insert(format!("srv:{name}"), body);
            StatusCode::OK
        }

        async fn del_srv(State(s): State<MockState>, Path(name): Path<String>) -> StatusCode {
            let mut map = s.lock().await;
            if map.remove(&format!("srv:{name}")).is_some() {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        async fn post_slip_route(
            State(s): State<MockState>,
            axum::Json(body): axum::Json<Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if !map.contains_key("srv:slip") {
                return StatusCode::BAD_REQUEST;
            }
            let id = body["@id"].as_str().unwrap_or("unknown").to_string();
            map.insert(format!("route:{id}"), body);
            StatusCode::OK
        }

        async fn patch_id(
            State(s): State<MockState>,
            Path(id): Path<String>,
            axum::Json(body): axum::Json<Value>,
        ) -> StatusCode {
            let mut map = s.lock().await;
            if let Some(srv) = map.get_mut(&format!("srv:{id}")) {
                srv["routes"] = json!([body]);
                record_request(&mut map, &format!("PATCH /id/{id}"));
                return StatusCode::OK;
            }
            if let Some(route) = map.get_mut(&format!("route:{id}")) {
                *route = body;
                record_request(&mut map, &format!("PATCH /id/{id}"));
                return StatusCode::OK;
            }
            StatusCode::NOT_FOUND
        }

        async fn del_id(State(s): State<MockState>, Path(id): Path<String>) -> StatusCode {
            let mut map = s.lock().await;
            if map.remove(&format!("route:{id}")).is_some() {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        let state: MockState = Arc::new(Mutex::new(HashMap::new()));
        let app = Router::new()
            .route("/config/", get(get_cfg))
            .route("/load", post(post_load))
            .route(
                "/config/apps/http/servers/{name}",
                get(get_srv).put(put_srv).patch(patch_srv).delete(del_srv),
            )
            .route(
                "/config/apps/http/servers/slip/routes",
                post(post_slip_route),
            )
            .route("/id/{id}", patch(patch_id).delete(del_id))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (port, state)
    }

    #[tokio::test]
    async fn loopback_route_lifecycle_swap_conflict_and_guard_unit() {
        let (port, state) = start_loopback_mock_caddy().await;
        let client = CaddyClient::new(format!("http://127.0.0.1:{port}"));

        // 1. Defense-in-depth rejects non-loopback and port-0 addresses.
        let non_loopback: SocketAddr = "0.0.0.0:14889".parse().unwrap();
        assert!(
            client
                .set_routes("bad", &[Route::listen(non_loopback, 3000)])
                .await
                .is_err()
        );
        let zero_port: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert!(
            client
                .set_routes("bad", &[Route::listen(zero_port, 3000)])
                .await
                .is_err()
        );

        // 2. GET /config/ 500 must fail closed and NEVER issue POST /load.
        state
            .lock()
            .await
            .insert("__fail_config_get__".to_string(), json!(true));
        let addr1: SocketAddr = "127.0.0.1:14889".parse().unwrap();
        assert!(
            client
                .set_routes("app1", &[Route::listen(addr1, 3000)])
                .await
                .is_err()
        );
        assert!(
            !request_log(&state).await.iter().any(|r| r == "POST /load"),
            "failed GET /config/ must never trigger POST /load"
        );
        state.lock().await.remove("__fail_config_get__");

        // 3. Create on fresh Caddy uses POST /load; blue-green swap uses PATCH /id.
        client
            .set_routes("app1", &[Route::listen(addr1, 3000)])
            .await
            .unwrap();
        client
            .set_routes("app1", &[Route::listen(addr1, 3001)])
            .await
            .unwrap();
        let log = request_log(&state).await;
        assert!(log.iter().any(|r| r == "POST /load"));
        assert!(log.iter().any(|r| r == "PATCH /id/slip-listen-app1-0"));
        assert_eq!(
            state.lock().await["srv:slip-listen-app1-0"]["routes"][0]["handle"][0]["upstreams"][0]
                ["dial"],
            "localhost:3001"
        );

        // 4. Listen address change updates server in place via PATCH /servers.
        let addr2: SocketAddr = "127.0.0.1:14890".parse().unwrap();
        client
            .set_routes("app1", &[Route::listen(addr2, 3001)])
            .await
            .unwrap();
        assert_eq!(
            state.lock().await["srv:slip-listen-app1-0"]["listen"],
            json!(["127.0.0.1:14890"])
        );

        // 5. Foreign listener conflict (with tcp/ prefix) returns ListenerConflict.
        state.lock().await.insert(
            "srv:foreign".to_string(),
            json!({"listen": ["tcp/127.0.0.1:14899"], "routes": []}),
        );
        let conflict_addr: SocketAddr = "127.0.0.1:14899".parse().unwrap();
        let err = client
            .set_routes("other", &[Route::listen(conflict_addr, 3000)])
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            CaddyError::ListenerConflict { ref server, .. } if server == "foreign"
        ));
        assert!(
            !err.to_string().contains(":443"),
            "loopback conflict message must not mention :443: {err}"
        );

        // 6. Switching listen -> domain lazily bootstraps :443 slip server and
        // deletes the stale loopback server; switching domain -> listen deletes the :443 route.
        client
            .set_routes("app1", &[Route::hostname("app1.example.com", 3002)])
            .await
            .unwrap();
        {
            let map = state.lock().await;
            assert!(map.contains_key("srv:slip"));
            assert!(map.contains_key("route:slip-app1-0"));
            assert!(!map.contains_key("srv:slip-listen-app1-0"));
        }
        client
            .set_routes("app1", &[Route::listen(addr2, 3003)])
            .await
            .unwrap();
        {
            let map = state.lock().await;
            assert!(map.contains_key("srv:slip-listen-app1-0"));
            assert!(!map.contains_key("route:slip-app1-0"));
        }
    }
}
