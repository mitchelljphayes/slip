/// Errors that can occur when communicating with the Caddy admin API.
#[derive(Debug, thiserror::Error)]
pub enum CaddyError {
    #[error("caddy HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("caddy bootstrap failed: {0}")]
    BootstrapFailed(String),
    #[error("caddy route update failed: {0}")]
    RouteUpdateFailed(String),
    #[error("caddy not reachable at {url}: {source}")]
    Unreachable { url: String, source: reqwest::Error },
    #[error("caddy TLS configuration failed: {0}")]
    TlsConfigFailed(String),
    /// An unowned (non-`slip-tls-*`) Caddy TLS automation policy already
    /// covers the subject Slip wants to manage. Slip refuses to adopt or
    /// shadow it; the operator must reconcile the conflict explicitly.
    #[error(
        "TLS policy conflict on subject '{subject}': an unowned Caddy TLS automation \
         policy already covers it (expected Slip-owned @id '{policy_id}'). \
         Slip will not adopt or duplicate it. Either remove the foreign policy \
         from Caddy (DELETE /config/apps/tls/automation/policies/<N>) or tag it \
         with the expected @id so Slip can manage it."
    )]
    TlsPolicyConflict { subject: String, policy_id: String },
    /// Another Caddy server already claims the listener that slip needs.
    #[error("{}", format_listener_conflict(server, listener))]
    ListenerConflict { server: String, listener: String },
}

fn format_listener_conflict(server: &str, listener: &str) -> String {
    if listener == ":443" {
        format!(
            "Caddy server '{server}' (from your Caddyfile) already claims {listener}. \
             slip owns {listener} via its 'slip' server. \
             Remove site blocks from the Caddyfile, use [deploy] for the webhook \
             and 'slip services expose' / static routes for other hosts."
        )
    } else {
        format!(
            "Caddy server '{server}' already claims {listener}. \
             Choose an unused loopback port for routing.listen or remove the \
             conflicting listener from '{server}'."
        )
    }
}
