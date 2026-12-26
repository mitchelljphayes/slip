use super::*;

pub(super) async fn handle_create_service(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ServiceCreateRequest>,
) -> Response {
    let ctrl = match &state.engine.services {
        Some(c) => c.clone(),
        None => return service_unavailable(),
    };
    let name = match slip_services::services::ServiceName::parse(&req.name) {
        Ok(n) => n,
        Err(e) => {
            let (st, body) =
                service_error_to_response(&slip_services::services::ServiceError::InvalidName(e));
            return (st, [("cache-control", "no-store")], axum::Json(body)).into_response();
        }
    };
    let provider = match slip_services::services::ProviderKind::parse(&req.provider) {
        Ok(p) => p,
        Err(e) => {
            let (st, body) = service_error_to_response(&e);
            return (st, [("cache-control", "no-store")], axum::Json(body)).into_response();
        }
    };
    let major: i64 = match req.version.parse() {
        Ok(m) => m,
        Err(_) => {
            let (st, body) =
                service_error_to_response(&slip_services::services::ServiceError::InvalidVersion(
                    format!("version '{}' is not a valid major number", req.version),
                ));
            return (st, [("cache-control", "no-store")], axum::Json(body)).into_response();
        }
    };
    let (version, _) = match slip_services::services::resolve_catalog(major) {
        Ok(v) => v,
        Err(e) => {
            let (st, body) = service_error_to_response(&e);
            return (st, [("cache-control", "no-store")], axum::Json(body)).into_response();
        }
    };
    let spec = match slip_services::services::ServiceSpec::new(
        name.clone(),
        provider,
        version,
        slip_services::services::PostgresConfig {},
    ) {
        Ok(s) => s,
        Err(e) => {
            let (st, body) = service_error_to_response(&e);
            return (st, [("cache-control", "no-store")], axum::Json(body)).into_response();
        }
    };
    match ctrl.add(spec).await {
        Ok(()) => {
            let resp = match ctrl.status(&name).await {
                Ok(s) => ServiceResponse {
                    schema: "slip.service/v1",
                    name: s.name.as_str().to_string(),
                    provider: s.provider.as_str().to_string(),
                    version: s.version,
                    phase: s.phase.as_str().to_string(),
                    health: s.health.map(|h| h.as_str().to_string()),
                    generation: Some(s.generation),
                },
                Err(_) => ServiceResponse {
                    schema: "slip.service/v1",
                    name: name.as_str().to_string(),
                    provider: provider.as_str().to_string(),
                    version: "18.4".to_string(),
                    phase: "provisioning".to_string(),
                    health: None,
                    generation: None,
                },
            };
            (
                StatusCode::CREATED,
                [("cache-control", "no-store")],
                axum::Json(resp),
            )
                .into_response()
        }
        Err(e) => {
            let (st, body) = service_error_to_response(&e);
            (st, [("cache-control", "no-store")], axum::Json(body)).into_response()
        }
    }
}

pub(super) async fn handle_list_services(State(state): State<Arc<AppState>>) -> Response {
    let ctrl = match &state.engine.services {
        Some(c) => c.clone(),
        None => return service_unavailable(),
    };
    match ctrl.list().await {
        Ok(svcs) => {
            let resp = ServiceListResponse {
                schema: "slip.services/v1",
                services: svcs
                    .iter()
                    .map(|s| ServiceSummaryResponse {
                        name: s.name.as_str().to_string(),
                        provider: s.provider.as_str().to_string(),
                        version: s.version.clone(),
                        phase: s.phase.as_str().to_string(),
                        health: s.health.map(|h| h.as_str().to_string()),
                    })
                    .collect(),
            };
            (
                StatusCode::OK,
                [("cache-control", "no-store")],
                axum::Json(resp),
            )
                .into_response()
        }
        Err(e) => {
            let (st, body) = service_error_to_response(&e);
            (st, [("cache-control", "no-store")], axum::Json(body)).into_response()
        }
    }
}

pub(super) async fn handle_get_service(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    let ctrl = match &state.engine.services {
        Some(c) => c.clone(),
        None => return service_unavailable(),
    };
    let svc_name = match slip_services::services::ServiceName::parse(&name) {
        Ok(n) => n,
        Err(e) => {
            let (st, body) =
                service_error_to_response(&slip_services::services::ServiceError::InvalidName(e));
            return (st, [("cache-control", "no-store")], axum::Json(body)).into_response();
        }
    };
    match ctrl.status(&svc_name).await {
        Ok(s) => {
            let resp = ServiceResponse {
                schema: "slip.service/v1",
                name: s.name.as_str().to_string(),
                provider: s.provider.as_str().to_string(),
                version: s.version,
                phase: s.phase.as_str().to_string(),
                health: s.health.map(|h| h.as_str().to_string()),
                generation: Some(s.generation),
            };
            (
                StatusCode::OK,
                [("cache-control", "no-store")],
                axum::Json(resp),
            )
                .into_response()
        }
        Err(e) => {
            let (st, body) = service_error_to_response(&e);
            (st, [("cache-control", "no-store")], axum::Json(body)).into_response()
        }
    }
}

pub(super) async fn handle_delete_service(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    query: Result<
        axum::extract::Query<ServiceDeleteQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Response {
    // If generation is missing, return a structured 400 error (not axum's
    // default plain-text rejection).
    let query = match query {
        Ok(q) => q,
        Err(_) => {
            let body = ServiceErrorResponse {
                error: ServiceErrorBody {
                    code: "invalid_request".to_string(),
                    message: "missing or invalid 'generation' query parameter".to_string(),
                    remedy: Some(
                        "pass ?generation=<n> with the current generation from GET /v1/services/{name}"
                            .to_string(),
                    ),
                },
            };
            return (
                StatusCode::BAD_REQUEST,
                [("cache-control", "no-store")],
                axum::Json(body),
            )
                .into_response();
        }
    };
    let ctrl = match &state.engine.services {
        Some(c) => c.clone(),
        None => return service_unavailable(),
    };
    let svc_name = match slip_services::services::ServiceName::parse(&name) {
        Ok(n) => n,
        Err(e) => {
            let (st, body) =
                service_error_to_response(&slip_services::services::ServiceError::InvalidName(e));
            return (st, [("cache-control", "no-store")], axum::Json(body)).into_response();
        }
    };
    match ctrl.remove(&svc_name, query.generation, query.force).await {
        Ok(result) => {
            let resp = ServiceDeleteResponse {
                schema: "slip.service.rm/v1",
                removed: result.removed,
                retained: ServiceRetainedInfo {
                    data: result.retained_data,
                    secrets: result.retained_secrets,
                },
                affected_apps: result.affected_apps,
            };
            (
                StatusCode::OK,
                [("cache-control", "no-store")],
                axum::Json(resp),
            )
                .into_response()
        }
        Err(e) => {
            let (st, body) = service_error_to_response(&e);
            (st, [("cache-control", "no-store")], axum::Json(body)).into_response()
        }
    }
}
