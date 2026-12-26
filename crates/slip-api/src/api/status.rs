use super::*;

/// `GET /v1/status`
///
/// Returns daemon uptime and the runtime status of every configured app.
pub(super) async fn handle_status(
    State(state): State<Arc<AppState>>,
) -> (StatusCode, Json<StatusResponse>) {
    let uptime_seconds = (Utc::now() - state.started_at).num_seconds();

    // Check Caddy and runtime health
    let caddy_health = if state.engine.caddy.ping().await.is_ok() {
        "ok"
    } else {
        "error"
    };
    let runtime_health = if state.engine.runtime.ping().await.is_ok() {
        "ok"
    } else {
        "error"
    };

    let app_states = state.engine.app_states.read().await;

    let apps_keys: Vec<String> = state.engine.apps.read().await.keys().cloned().collect();
    let app_count = apps_keys.len();

    // Build last_deploys summary (latest per app).
    let last_deploys: Vec<DeploySummary> = apps_keys
        .iter()
        .filter_map(|app_name| {
            let cached = state.engine.deploys.get(app_name)?;
            let triggered_by = match cached.triggered_by {
                slip_deploy::deploy::TriggerSource::Webhook => "webhook",
                slip_deploy::deploy::TriggerSource::Cli => "cli",
                slip_deploy::deploy::TriggerSource::Rollback => "rollback",
            };
            let status_str = match cached.status {
                slip_deploy::deploy::DeployStatus::Accepted => "accepted",
                slip_deploy::deploy::DeployStatus::Pulling => "pulling",
                slip_deploy::deploy::DeployStatus::Configuring => "configuring",
                slip_deploy::deploy::DeployStatus::RunningHook => "running_hook",
                slip_deploy::deploy::DeployStatus::Starting => "starting",
                slip_deploy::deploy::DeployStatus::HealthChecking => "health_checking",
                slip_deploy::deploy::DeployStatus::Switching => "switching",
                slip_deploy::deploy::DeployStatus::StoppingOld => "stopping_old",
                slip_deploy::deploy::DeployStatus::RemovingRoute => "removing_route",
                slip_deploy::deploy::DeployStatus::RestartingOld => "restarting_old",
                slip_deploy::deploy::DeployStatus::Completed => "completed",
                slip_deploy::deploy::DeployStatus::Failed => "failed",
            };
            Some(DeploySummary {
                deploy_id: cached.id.clone(),
                app: cached.app.clone(),
                tag: cached.tag.clone(),
                status: status_str.to_string(),
                triggered_by: triggered_by.to_string(),
                started_at: cached.started_at,
                finished_at: cached.finished_at,
                error: cached.error.clone(),
            })
        })
        .collect();

    let apps = apps_keys
        .into_iter()
        .map(|app_name| {
            let app_status = match app_states.get(&app_name) {
                None => AppStatusResponse {
                    status: "not_deployed".to_string(),
                    tag: None,
                    deployed_at: None,
                    container_id: None,
                    port: None,
                    kind: None,
                    deploy_id: None,
                    triggered_by: None,
                    container_state: None,
                    health: None,
                    last_deploy: None,
                    routes: Vec::new(),
                    secrets: Vec::new(),
                    cert: None,
                    config_drift: None,
                },
                Some(runtime) => {
                    let status_str = match runtime.status {
                        slip_deploy::deploy::AppStatus::Running => "running",
                        slip_deploy::deploy::AppStatus::Deploying => "deploying",
                        slip_deploy::deploy::AppStatus::Failed => "failed",
                        slip_deploy::deploy::AppStatus::NotDeployed => "not_deployed",
                    };
                    AppStatusResponse {
                        status: status_str.to_string(),
                        tag: runtime.current_tag.clone(),
                        deployed_at: runtime.deployed_at,
                        container_id: runtime.current_container_id.clone(),
                        port: runtime.current_port,
                        kind: runtime.kind.clone(),
                        deploy_id: None,
                        triggered_by: None,
                        container_state: None,
                        health: None,
                        last_deploy: None,
                        routes: Vec::new(),
                        secrets: Vec::new(),
                        cert: None,
                        config_drift: None,
                    }
                }
            };

            // Supplement with deploy metadata from the in-memory cache
            let mut enriched = app_status;
            if let Some(cached) = state.engine.deploys.get(&app_name) {
                enriched.deploy_id = Some(cached.id.clone());
                enriched.triggered_by = Some(
                    match cached.triggered_by {
                        slip_deploy::deploy::TriggerSource::Webhook => "webhook",
                        slip_deploy::deploy::TriggerSource::Cli => "cli",
                        slip_deploy::deploy::TriggerSource::Rollback => "rollback",
                    }
                    .to_string(),
                );

                // Build last_deploy summary.
                let status_str = match cached.status {
                    slip_deploy::deploy::DeployStatus::Accepted => "accepted",
                    slip_deploy::deploy::DeployStatus::Pulling => "pulling",
                    slip_deploy::deploy::DeployStatus::Configuring => "configuring",
                    slip_deploy::deploy::DeployStatus::RunningHook => "running_hook",
                    slip_deploy::deploy::DeployStatus::Starting => "starting",
                    slip_deploy::deploy::DeployStatus::HealthChecking => "health_checking",
                    slip_deploy::deploy::DeployStatus::Switching => "switching",
                    slip_deploy::deploy::DeployStatus::StoppingOld => "stopping_old",
                    slip_deploy::deploy::DeployStatus::RemovingRoute => "removing_route",
                    slip_deploy::deploy::DeployStatus::RestartingOld => "restarting_old",
                    slip_deploy::deploy::DeployStatus::Completed => "completed",
                    slip_deploy::deploy::DeployStatus::Failed => "failed",
                };
                let triggered_str = match cached.triggered_by {
                    slip_deploy::deploy::TriggerSource::Webhook => "webhook",
                    slip_deploy::deploy::TriggerSource::Cli => "cli",
                    slip_deploy::deploy::TriggerSource::Rollback => "rollback",
                };
                enriched.last_deploy = Some(DeploySummary {
                    deploy_id: cached.id.clone(),
                    app: app_name.clone(),
                    tag: cached.tag.clone(),
                    status: status_str.to_string(),
                    triggered_by: triggered_str.to_string(),
                    started_at: cached.started_at,
                    finished_at: cached.finished_at,
                    error: cached.error.clone(),
                });
            }
            (app_name.clone(), enriched)
        })
        .collect();

    (
        StatusCode::OK,
        Json(StatusResponse {
            schema: "slip.status/v1".to_string(),
            daemon: "slipd".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_seconds,
            caddy: caddy_health.to_string(),
            runtime: runtime_health.to_string(),
            runtime_backend: Some(state.engine.runtime.name().to_string()),
            app_count,
            last_deploys,
            apps,
        }),
    )
}

/// `GET /v1/apps/{name}/status`
///
/// `GET /v1/apps/{name}/logs`, stream container logs as NDJSON (chunked).
///
/// Resolves containers by the `slip.app` label (catches both blue-green
/// overlap containers), merges their log streams via `futures_util::stream::select`,
/// and emits one JSON object per line. Pre-stream errors return HTTP status
/// codes (404/400); mid-stream errors are emitted as NDJSON error lines.
///
/// Query params:
/// - `since`, duration string like "1h", "5m30s" (converted to Unix timestamp)
/// - `follow`, stream new lines as they arrive (default false)
pub(super) async fn handle_app_logs(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<LogsQueryParams>,
) -> Response {
    // ── a. Verify app exists ──────────────────────────────────────────────────
    {
        let apps = state.engine.apps.read().await;
        if !apps.contains_key(&name) {
            return AppError::NotFound(format!(
                "app '{name}' not found, register it via POST /v1/apps or run `slip apply`"
            ))
            .into_response();
        }
    }

    // ── b. Parse `since` duration → Unix timestamp ─────────────────────────────
    let since_unix: Option<i64> = if let Some(ref s) = params.since {
        match parse_since_duration(s) {
            Ok(ts) => Some(ts),
            Err(msg) => {
                return AppError::BadRequest(format!(
                    "invalid --since '{s}': {msg}, use formats like 1h, 5m, 30s, 5m30s"
                ))
                .into_response();
            }
        }
    } else {
        None
    };

    let follow = params.follow.unwrap_or(false);

    // ── c. Resolve running containers by `slip.app` label ─────────────────────
    let containers: Vec<ContainerInfo> = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        state.engine.runtime.list_by_label("slip.app", &name),
    )
    .await
    {
        Ok(Ok(cs)) => cs.into_iter().filter(|c| c.state == "running").collect(),
        Ok(Err(_)) | Err(_) => Vec::new(),
    };

    if containers.is_empty() {
        return AppError::NotFound(format!(
            "app '{name}' has no running containers, run `slip deploy` to start one"
        ))
        .into_response();
    }

    // ── d. Determine blue/green roles from AppRuntimeState ─────────────────────
    let (green_id, blue_id) = {
        let app_states = state.engine.app_states.read().await;
        let rs = app_states.get(&name);
        let current = rs.and_then(|s| s.current_container_id.as_deref());
        let previous = rs.and_then(|s| s.previous_container_id.as_deref());

        let green = containers
            .iter()
            .find(|c| current.is_some_and(|id| id.starts_with(&c.id) || c.id.starts_with(id)))
            .map(|c| c.id.clone())
            .or_else(|| containers.first().map(|c| c.id.clone()));

        let blue = containers
            .iter()
            .find(|c| previous.is_some_and(|id| id.starts_with(&c.id) || c.id.starts_with(id)))
            .map(|c| c.id.clone());

        (green, blue)
    };

    // ── e. Build per-container tagged streams via mpsc channels ───────────────
    // Each container's log stream borrows `&runtime` (not 'static), but
    // `Body::from_stream` requires 'static. We bridge by spawning a task per
    // container that reads the borrowed stream and sends NDJSON Bytes into an
    // mpsc channel; the ReceiverStream is 'static.
    let (tx, rx) = tokio::sync::mpsc::channel::<
        Result<Bytes, std::boxed::Box<dyn std::error::Error + Send + Sync>>,
    >(256);

    for c in &containers {
        let role = if Some(&c.id) == green_id.as_ref() {
            "green"
        } else if Some(&c.id) == blue_id.as_ref() {
            "blue"
        } else if containers.len() == 1 {
            "green"
        } else {
            "blue"
        };
        let container_label = format!("{role}-{}/{}", c.id, c.name.as_deref().unwrap_or(&c.id));
        let container_id = c.id.clone();
        let runtime = state.engine.runtime.clone();
        let tx = tx.clone();
        let since = since_unix;

        tokio::spawn(async move {
            let mut stream = runtime.container_logs(&container_id, since, follow);
            while let Some(item) = stream.next().await {
                let bytes = match item {
                    Ok(log) => {
                        let entry = LogEntry {
                            ts: log.ts.map(|t| t.to_rfc3339()),
                            container: container_label.clone(),
                            stream: log.stream.as_str().to_string(),
                            line: log.line,
                        };
                        match serde_json::to_vec(&entry) {
                            Ok(v) => {
                                let mut line = v;
                                line.push(b'\n');
                                Bytes::from(line)
                            }
                            Err(e) => {
                                let err = LogStreamError {
                                    error: format!("serialize error: {e}"),
                                    container: container_label.clone(),
                                };
                                let mut line =
                                    serde_json::to_vec(&err).unwrap_or_else(|_| b"{}\n".to_vec());
                                line.push(b'\n');
                                Bytes::from(line)
                            }
                        }
                    }
                    Err(e) => {
                        let err = LogStreamError {
                            error: e.to_string(),
                            container: container_label.clone(),
                        };
                        let mut line =
                            serde_json::to_vec(&err).unwrap_or_else(|_| b"{}\n".to_vec());
                        line.push(b'\n');
                        Bytes::from(line)
                    }
                };
                if tx.send(Ok(bytes)).await.is_err() {
                    // Receiver dropped (client disconnected), stop streaming.
                    break;
                }
            }
        });
    }

    // Drop the last clone of tx so the ReceiverStream ends when all senders drop.
    drop(tx);

    // ── f. Build the merged 'static stream from the mpsc receiver ─────────────
    let merged = tokio_stream::wrappers::ReceiverStream::new(rx);

    // ── g. Build the chunked NDJSON response ────────────────────────────────────
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/x-ndjson")
        .header("cache-control", "no-cache")
        .body(Body::from_stream(merged))
        .unwrap()
}

/// Parse a duration string ("1h", "5m30s", "30s") into a Unix timestamp
/// representing `now - duration`. Returns the timestamp on success, or an
/// error message on failure.
pub(super) fn parse_since_duration(s: &str) -> Result<i64, String> {
    if s.is_empty() {
        return Err("empty duration string".to_string());
    }
    let mut total_secs: i64 = 0;
    let mut current: i64 = 0;
    for ch in s.chars() {
        match ch {
            '0'..='9' => {
                current = current
                    .checked_mul(10)
                    .and_then(|v| v.checked_add((ch as u8 - b'0') as i64))
                    .ok_or_else(|| "overflow in duration".to_string())?;
            }
            's' => {
                total_secs = total_secs
                    .checked_add(current)
                    .ok_or_else(|| "overflow in duration".to_string())?;
                current = 0;
            }
            'm' => {
                total_secs = total_secs
                    .checked_add(
                        current
                            .checked_mul(60)
                            .ok_or_else(|| "overflow in duration".to_string())?,
                    )
                    .ok_or_else(|| "overflow in duration".to_string())?;
                current = 0;
            }
            'h' => {
                total_secs = total_secs
                    .checked_add(
                        current
                            .checked_mul(3600)
                            .ok_or_else(|| "overflow in duration".to_string())?,
                    )
                    .ok_or_else(|| "overflow in duration".to_string())?;
                current = 0;
            }
            _ => {
                return Err(format!(
                    "unexpected character '{ch}' in duration, expected digits followed by s/m/h"
                ));
            }
        }
    }
    if current > 0 {
        return Err("duration must have a unit suffix (s, m, or h)".to_string());
    }
    let now = chrono::Utc::now().timestamp();
    Ok(now - total_secs)
}

/// Returns a detailed status report for a single app: current tag, container
/// id/state, health config + last probe result, last deploy, route hostnames,
/// secret key names, cert issuer, and config drift flag.
///
/// This is the backend for `slip status <app>`.
pub(super) async fn handle_app_status(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<AppStatusResponse>), AppError> {
    // Verify app exists and get config.
    let app_cfg = state
        .engine
        .apps
        .read()
        .await
        .get(&name)
        .cloned()
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "app '{}' not found, register it via POST /v1/apps or run `slip apply`",
                name
            ))
        })?;

    // Read the cached runtime state (populated by the reconcile loop).
    let runtime_state = state.engine.app_states.read().await.get(&name).cloned();

    let status_str = match &runtime_state {
        Some(rs) => match rs.status {
            slip_deploy::deploy::AppStatus::Running => "running",
            slip_deploy::deploy::AppStatus::Deploying => "deploying",
            slip_deploy::deploy::AppStatus::Failed => "failed",
            slip_deploy::deploy::AppStatus::NotDeployed => "not_deployed",
        },
        None => "not_deployed",
    };

    // ── Container state via label query (2s timeout, a hanging runtime
    //    socket must not block the status response) ─────────────────────────
    let container_query_timeout = std::time::Duration::from_secs(2);
    let container_state = if let Some(ref rs) = runtime_state {
        // If we have a container_id, check if it's running via the runtime.
        if let Some(ref cid) = rs.current_container_id {
            match tokio::time::timeout(
                container_query_timeout,
                state.engine.runtime.container_is_running(cid),
            )
            .await
            {
                Ok(Ok(true)) => Some("running".to_string()),
                Ok(Ok(false)) => Some("exited".to_string()),
                Ok(Err(_)) => None,
                Err(_) => Some("unknown".to_string()),
            }
        } else {
            match tokio::time::timeout(
                container_query_timeout,
                state.engine.runtime.list_by_label("slip.app", &name),
            )
            .await
            {
                Ok(Ok(containers)) => containers.first().map(|first| first.state.clone()),
                Ok(Err(_)) => None,
                Err(_) => Some("unknown".to_string()),
            }
        }
    } else {
        match tokio::time::timeout(
            container_query_timeout,
            state.engine.runtime.list_by_label("slip.app", &name),
        )
        .await
        {
            Ok(Ok(containers)) => containers.first().map(|first| first.state.clone()),
            Ok(Err(_)) => None,
            Err(_) => Some("unknown".to_string()),
        }
    };

    // ── Health status (sync 2s probe) ──────────────────────────────────────
    let health = if let Some(ref rs) = runtime_state
        && let Some(port) = rs.current_port
    {
        let health_cfg = &app_cfg.health;
        let path = health_cfg.path.clone();

        if let Some(ref _p) = path {
            // Do a quick synchronous probe with a 2-second timeout.
            let probe_url = format!("http://127.0.0.1:{port}{}", path.as_deref().unwrap_or("/"));
            let probe_result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                state.engine.health.client().get(&probe_url).send(),
            )
            .await;

            // Use the shared matcher so the sync probe and the deploy checker
            // apply the same `expect_status` policy (SLIP-103 D5). The probe
            // client is the no-redirect one from `HealthChecker::new`.
            let expectation = health_cfg.expect_status.as_ref();
            let health_status = match probe_result {
                Ok(Ok(resp)) if slip_deploy::health::status_matches(&resp, expectation) => {
                    "healthy"
                }
                Ok(Ok(_)) => "unhealthy",
                Ok(Err(_)) => "unhealthy",
                Err(_) => "unhealthy",
            };

            Some(HealthStatus {
                path: path.clone(),
                retries: health_cfg.retries,
                status: health_status.to_string(),
                last_check: Some(Utc::now()),
            })
        } else {
            // No health path configured.
            Some(HealthStatus {
                path: None,
                retries: health_cfg.retries,
                status: "unknown".to_string(),
                last_check: None,
            })
        }
    } else {
        None
    };

    // ── Routes from runtime state ──────────────────────────────────────────
    let routes: Vec<RouteStatus> = if let Some(ref rs) = runtime_state
        && !rs.current_routes.is_empty()
    {
        rs.current_routes
            .iter()
            .map(|r| RouteStatus {
                hostname: r.hostname.clone(),
                listen: r.listen.clone(),
                port: r.port,
            })
            .collect()
    } else {
        // Fall back to config routes.
        let active_port = runtime_state.as_ref().and_then(|rs| rs.current_port);
        app_cfg
            .routing
            .effective_routes()
            .into_iter()
            .filter_map(|r| {
                active_port.or(r.port).map(|p| RouteStatus {
                    hostname: r.hostname.unwrap_or_default(),
                    listen: r.listen,
                    port: p,
                })
            })
            .collect()
    };

    // ── Secret key names (never values) ────────────────────────────────────
    let secrets =
        slip_services::services::bindings::secret_keys(&state.engine.secrets_store, &app_cfg)?;

    // ── Deploy metadata from cache ─────────────────────────────────────────
    let mut last_deploy: Option<DeploySummary> = None;
    let mut deploy_id: Option<String> = None;
    let mut triggered_by: Option<String> = None;

    if let Some(cached) = state.engine.deploys.get(&name) {
        let status_str = match cached.status {
            slip_deploy::deploy::DeployStatus::Accepted => "accepted",
            slip_deploy::deploy::DeployStatus::Pulling => "pulling",
            slip_deploy::deploy::DeployStatus::Configuring => "configuring",
            slip_deploy::deploy::DeployStatus::RunningHook => "running_hook",
            slip_deploy::deploy::DeployStatus::Starting => "starting",
            slip_deploy::deploy::DeployStatus::HealthChecking => "health_checking",
            slip_deploy::deploy::DeployStatus::Switching => "switching",
            slip_deploy::deploy::DeployStatus::StoppingOld => "stopping_old",
            slip_deploy::deploy::DeployStatus::RemovingRoute => "removing_route",
            slip_deploy::deploy::DeployStatus::RestartingOld => "restarting_old",
            slip_deploy::deploy::DeployStatus::Completed => "completed",
            slip_deploy::deploy::DeployStatus::Failed => "failed",
        };
        let triggered_str = match cached.triggered_by {
            slip_deploy::deploy::TriggerSource::Webhook => "webhook",
            slip_deploy::deploy::TriggerSource::Cli => "cli",
            slip_deploy::deploy::TriggerSource::Rollback => "rollback",
        };
        deploy_id = Some(cached.id.clone());
        triggered_by = Some(triggered_str.to_string());
        last_deploy = Some(DeploySummary {
            deploy_id: cached.id.clone(),
            app: name.clone(),
            tag: cached.tag.clone(),
            status: status_str.to_string(),
            triggered_by: triggered_str.to_string(),
            started_at: cached.started_at,
            finished_at: cached.finished_at,
            error: cached.error.clone(),
        });
    }

    // ── Config drift (last_applied vs current) ─────────────────────────────
    let config_drift = if let Some(ref rs) = runtime_state {
        if let Some(ref last_applied_json) = rs.last_applied {
            // Parse last_applied as AppResponse and compare with current config.
            match serde_json::from_str::<AppResponse>(last_applied_json) {
                Ok(last) => {
                    let current = AppResponse::from(&app_cfg);
                    // If they differ, there's drift.
                    let last_val = serde_json::to_value(&last).unwrap_or(serde_json::Value::Null);
                    let curr_val =
                        serde_json::to_value(&current).unwrap_or(serde_json::Value::Null);
                    Some(last_val != curr_val)
                }
                Err(_) => Some(true),
            }
        } else {
            // No last_applied recorded, can't determine drift.
            None
        }
    } else {
        None
    };

    // ── Cert status (from Caddy TLS policies, hostname routes only) ────────
    let cert = if let Some(hostname) = routes
        .iter()
        .find(|r| r.listen.is_none() && !r.hostname.is_empty())
        .map(|r| r.hostname.as_str())
    {
        // Query Caddy for the TLS issuer of the first hostname route.
        match state.engine.caddy.get_tls_issuer(hostname).await {
            Ok(Some(issuer)) => Some(CertStatus {
                issuer,
                expires_at: None, // Caddy admin API doesn't expose cert expiry directly
            }),
            Ok(None) => {
                // No matching TLS policy → Caddy default is ACME.
                Some(CertStatus {
                    issuer: "acme".to_string(),
                    expires_at: None,
                })
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let response = AppStatusResponse {
        status: status_str.to_string(),
        tag: runtime_state.as_ref().and_then(|r| r.current_tag.clone()),
        deployed_at: runtime_state.as_ref().and_then(|r| r.deployed_at),
        container_id: runtime_state
            .as_ref()
            .and_then(|r| r.current_container_id.clone()),
        port: runtime_state.as_ref().and_then(|r| r.current_port),
        kind: runtime_state.as_ref().and_then(|r| r.kind.clone()),
        deploy_id,
        triggered_by,
        container_state,
        health,
        last_deploy,
        routes,
        secrets,
        cert,
        config_drift,
    };

    Ok((StatusCode::OK, Json(response)))
}
