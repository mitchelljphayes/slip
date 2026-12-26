pub mod caddy;
mod error;
pub mod tailscale;
pub use caddy::{
    CaddyClient, ReverseProxy, RouteInfo, RouteTlsDecision, TlsClassification, build_tls_policy,
    classify_host_tls, redact_external_error, resolve_route_tls, tls_policy_id,
};
pub use error::CaddyError;
use slip_config::config::{AppConfig, ServerDeployConfig, ServerPreviewConfig};
use std::collections::HashMap;
pub use tailscale::{
    TAILSCALED_ENV_FILE, TAILSCALED_SOCKET, TailscalePreflight, TailscalePreflightError,
    check_caddy_user_permission, host_matches_cert_domains, parse_cert_domains,
    parse_self_hostname, preflight_tailscale,
};
/// Returns `true` if slip needs its `:443` `slip` Caddy HTTP server block.
///
/// When `[deploy].domain` is unset, `[preview]` is unset, and every configured
/// app routes exclusively via loopback `routing.listen` (or is a worker), slip
/// skips claiming `:443` so it can coexist cleanly with an existing Caddyfile
/// on `:443`.
pub fn needs_https_server(
    deploy: Option<&ServerDeployConfig>,
    preview: Option<&ServerPreviewConfig>,
    apps: &HashMap<String, AppConfig>,
) -> bool {
    if deploy
        .and_then(|d| d.domain.as_deref())
        .is_some_and(|d| !d.is_empty())
        || preview.is_some()
    {
        return true;
    }
    apps.values().any(|app| {
        app.routing
            .effective_routes()
            .iter()
            .any(|r| r.hostname.as_deref().is_some_and(|h| !h.is_empty()))
    })
}
