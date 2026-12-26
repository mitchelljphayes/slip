use super::*;

/// Helper: convert `AppStatus` to a string for JSON responses.
fn preview_status_str(status: &slip_deploy::deploy::AppStatus) -> &'static str {
    match status {
        slip_deploy::deploy::AppStatus::Running => "running",
        slip_deploy::deploy::AppStatus::Deploying => "deploying",
        slip_deploy::deploy::AppStatus::Failed => "failed",
        slip_deploy::deploy::AppStatus::NotDeployed => "not_deployed",
    }
}

/// Helper: build a `PreviewStatusResponse` from a `PreviewState`.
fn to_preview_response(state: &PreviewState) -> PreviewStatusResponse {
    PreviewStatusResponse {
        preview_id: state.preview_id.clone(),
        app: state.app.clone(),
        sha: state.sha.clone(),
        status: preview_status_str(&state.status).to_string(),
        tag: state.tag.clone(),
        domain: state.domain.clone(),
        port: state.port,
        deployed_at: state.deployed_at,
        expires_at: state.expires_at,
    }
}

/// `DELETE /v1/previews/:app/:preview_id`
///
/// Tears down a preview deployment: stops container/pod, removes Caddy route,
/// clears state. Accepts either Bearer token or HMAC signature authentication.
pub(super) async fn handle_preview_teardown(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path((app, preview_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    // Validate app exists.
    if !state.engine.apps.read().await.contains_key(&app) {
        return Err(AppError::NotFound(format!(
            "unknown app: {app}, register it via POST /v1/apps or run `slip apply`"
        )));
    }

    // Verify auth (Bearer token or HMAC).
    let hmac_body = format!("{app}:{preview_id}");
    verify_preview_auth(&headers, &state, &app, &hmac_body).await?;

    teardown_preview(
        state.engine.runtime.as_ref(),
        &state.engine.caddy,
        &state.engine.preview_states,
        &state.engine.config.storage.path,
        &app,
        &preview_id,
    )
    .await
    .map_err(|e| AppError::Internal(format!("teardown failed: {e}")))?;

    Ok((StatusCode::OK, Json(serde_json::json!({"status": "ok"}))))
}

/// `GET /v1/previews/:app`
///
/// Returns a list of all active previews for an app. No auth required (read-only).
/// Returns 404 if the app is not registered.
pub(super) async fn handle_list_previews(
    State(state): State<Arc<AppState>>,
    Path(app): Path<String>,
) -> Result<(StatusCode, Json<Vec<PreviewStatusResponse>>), AppError> {
    // Validate app exists.
    if !state.engine.apps.read().await.contains_key(&app) {
        return Err(AppError::NotFound(format!(
            "unknown app: {app}, register it via POST /v1/apps or run `slip apply`"
        )));
    }

    let prefix = format!("{app}:");
    let previews: Vec<PreviewStatusResponse> = state
        .engine
        .preview_states
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| to_preview_response(entry.value()))
        .collect();

    Ok((StatusCode::OK, Json(previews)))
}

/// `GET /v1/previews/:app/:preview_id`
///
/// Returns the status of a single preview. No auth required (read-only).
/// Returns 404 if the app is not registered.
pub(super) async fn handle_preview_status(
    State(state): State<Arc<AppState>>,
    Path((app, preview_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<PreviewStatusResponse>), AppError> {
    // Validate app exists.
    if !state.engine.apps.read().await.contains_key(&app) {
        return Err(AppError::NotFound(format!(
            "unknown app: {app}, register it via POST /v1/apps or run `slip apply`"
        )));
    }

    let key = format!("{app}:{preview_id}");
    let entry = state.engine.preview_states.get(&key).ok_or_else(|| {
        AppError::NotFound(format!("preview '{preview_id}' not found for app '{app}'"))
    })?;

    Ok((StatusCode::OK, Json(to_preview_response(&entry))))
}

/// `DELETE /v1/previews/:app`
///
/// Tears down all preview deployments for an app. Accepts either Bearer token
/// or HMAC signature authentication. Returns the list of torn-down preview IDs.
pub(super) async fn handle_preview_teardown_all(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(app): Path<String>,
) -> Result<(StatusCode, Json<TeardownAllResponse>), AppError> {
    // Validate app exists.
    if !state.engine.apps.read().await.contains_key(&app) {
        return Err(AppError::NotFound(format!(
            "unknown app: {app}, register it via POST /v1/apps or run `slip apply`"
        )));
    }

    // Verify auth (Bearer token or HMAC).
    let hmac_body = format!("{app}:*");
    verify_preview_auth(&headers, &state, &app, &hmac_body).await?;

    // Collect all preview IDs for this app.
    let prefix = format!("{app}:");
    let preview_ids: Vec<String> = state
        .engine
        .preview_states
        .iter()
        .filter(|entry| entry.key().starts_with(&prefix))
        .map(|entry| entry.value().preview_id.clone())
        .collect();

    // Tear down each preview. Collect successfully torn-down IDs.
    let mut torn_down = Vec::new();
    for preview_id in &preview_ids {
        if let Err(e) = teardown_preview(
            state.engine.runtime.as_ref(),
            &state.engine.caddy,
            &state.engine.preview_states,
            &state.engine.config.storage.path,
            &app,
            preview_id,
        )
        .await
        {
            warn!(
                app = %app,
                preview_id = %preview_id,
                error = %e,
                "teardown-all: individual teardown failed (continuing)"
            );
        } else {
            torn_down.push(preview_id.clone());
        }
    }

    Ok((StatusCode::OK, Json(TeardownAllResponse { torn_down })))
}
