use super::*;

pub(crate) trait ProxyRoute {
    fn proxy_route(&self) -> Result<slip_proxy::caddy::Route, String>;
}
impl ProxyRoute for RouteState {
    fn proxy_route(&self) -> Result<slip_proxy::caddy::Route, String> {
        let listen = self
            .listen
            .as_deref()
            .map(slip_config::config::parse_loopback_listen_addr)
            .transpose()
            .map_err(|error| error.to_string())?;
        Ok(slip_proxy::caddy::Route {
            hostname: self.hostname.clone(),
            listen,
            port: self.port,
        })
    }
}

/// Convert a resolved hostname/listen target and host port into a Caddy `Route`
/// and matching `RouteState`.
pub(super) fn build_caddy_route(
    hostname: Option<&str>,
    listen: Option<&str>,
    host_port: u16,
) -> Result<(slip_proxy::caddy::Route, RouteState), String> {
    if let Some(listen_str) = listen.filter(|l| !l.is_empty()) {
        let addr = slip_config::config::parse_loopback_listen_addr(listen_str)
            .map_err(|e| e.to_string())?;
        Ok((
            slip_proxy::caddy::Route::listen(addr, host_port),
            RouteState {
                hostname: String::new(),
                listen: Some(addr.to_string()),
                port: host_port,
            },
        ))
    } else {
        let host = hostname.unwrap_or_default().to_string();
        Ok((
            slip_proxy::caddy::Route::hostname(host.clone(), host_port),
            RouteState {
                hostname: host,
                listen: None,
                port: host_port,
            },
        ))
    }
}

/// Build the Caddy routes and corresponding `RouteState` list for a container deploy.
pub(super) fn build_container_routes(
    effective_config: &AppConfig,
    merged: &Option<slip_config::merge::MergedConfig>,
    host_port: u16,
) -> Result<(Vec<slip_proxy::caddy::Route>, Vec<RouteState>), String> {
    let mut caddy_routes = Vec::new();
    let mut route_states = Vec::new();

    if let Some(m) = merged {
        for r in &m.routes {
            if r.kind == "worker" {
                continue;
            }
            let (cr, rs) =
                build_caddy_route(r.hostname.as_deref(), r.listen.as_deref(), host_port)?;
            caddy_routes.push(cr);
            route_states.push(rs);
        }
    } else {
        for r in effective_config.routing.effective_routes() {
            let (cr, rs) =
                build_caddy_route(r.hostname.as_deref(), r.listen.as_deref(), host_port)?;
            caddy_routes.push(cr);
            route_states.push(rs);
        }
    }

    Ok((caddy_routes, route_states))
}

/// Resolve the container port for single-container deploys (`merged.routes`,
/// `[[routing.routes]]`, or flat `[routing] port`).
pub(super) fn resolve_container_port(
    effective_config: &AppConfig,
    merged: &Option<slip_config::merge::MergedConfig>,
    is_worker: bool,
) -> u16 {
    if is_worker {
        return 0;
    }
    merged
        .as_ref()
        .and_then(|m| {
            m.routes
                .iter()
                .find(|r| r.kind != "worker" && r.port > 0)
                .map(|r| r.port)
        })
        .or_else(|| {
            effective_config
                .routing
                .routes
                .iter()
                .find_map(|r| r.port.filter(|&p| p > 0))
        })
        .or(effective_config.routing.port)
        .unwrap_or(0)
}
