use super::*;

use slip_deploy::RedeployError;

pub(super) async fn check(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Json(request): Json<CheckSecretsRequest>,
) -> Result<Json<CheckSecretsResponse>, AppError> {
    if !state.engine.apps.read().await.contains_key(&name) {
        return Err(AppError::NotFound(
            "register the app with slip apply first".into(),
        ));
    }
    let _guard = lock_app(&state, &name)?;
    state
        .engine
        .check_secrets(&name, request.secrets.as_ref())
        .await
        .map(Json)
        .map_err(AppError::BadRequest)
}

// Axum gives the static check route precedence over /secrets/{key}.
pub(super) async fn delete_check_key(
    state: State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    handle_remove_secret(state, Path((name, "check".into()))).await
}

pub(super) async fn redeploy(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Result<(StatusCode, Json<DeployResponse>), AppError> {
    if !state.engine.apps.read().await.contains_key(&name) {
        return Err(AppError::NotFound(
            "register the app with slip apply first".into(),
        ));
    }
    let guard = lock_app(&state, &name)?;
    let ctx = state
        .engine
        .prepare_redeploy(name, new_id())
        .await
        .map_err(|error| match error {
            RedeployError::Unavailable => AppError::Conflict(
                "redeploy requires a running container or worker; use slip deploy".into(),
            ),
            RedeployError::Timeout => {
                AppError::Internal("runtime inspection timed out; check the daemon".into())
            }
        })?;
    Ok(launch(state, guard, ctx))
}

pub(super) fn new_id() -> String {
    format!("dep_{}", ulid::Ulid::new().to_string().to_lowercase())
}

pub(super) fn launch(
    state: Arc<AppState>,
    guard: tokio::sync::OwnedMutexGuard<()>,
    ctx: DeployContext,
) -> (StatusCode, Json<DeployResponse>) {
    let response = DeployResponse {
        deploy_id: ctx.id.clone(),
        app: ctx.app.clone(),
        tag: ctx.tag.clone(),
        status: "accepted".into(),
        preview_url: None,
    };
    info!(deploy_id = %ctx.id, app = %ctx.app, tag = %ctx.tag, trigger = ?ctx.triggered_by, "deploy accepted");
    state.engine.launch(guard, ctx);
    (StatusCode::ACCEPTED, Json(response))
}
