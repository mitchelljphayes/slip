use super::*;

/// Build the environment vector for a pre-swap hook container.
///
/// Starts with the resolved app environment (including service bindings, minus
/// hook-only secret keys) and overlays each `TARGET_ENV = "SECRET_KEY"` entry
/// from the deploy snapshot. Fails closed with `[hook_secret_missing]` if any
/// referenced secret key is absent.
pub(super) fn resolve_hook_env_vars(
    base_env: &[String],
    hook: &slip_config::config::PreSwapHookConfig,
    secrets: &HashMap<String, String>,
    app_name: &str,
    provider: bool,
) -> Result<Vec<String>, String> {
    let mut hook_env = base_env.to_vec();
    for (target_env, secret_key) in &hook.env_from_secrets {
        let secret_val = secrets.get(secret_key).ok_or_else(|| {
            let remedy = if provider {
                "check the 1Password Environment and configured keys".to_string()
            } else {
                format!("run `slip secrets set {app_name} {secret_key}=<value>`")
            };
            format!("[hook_secret_missing] pre_swap hook secret '{secret_key}' (mapped to '{target_env}') is not set for app '{app_name}'; {remedy} and retry")
        })?;

        let prefix = format!("{target_env}=");
        hook_env.retain(|entry| !entry.starts_with(&prefix));
        hook_env.push(format!("{target_env}={secret_val}"));
    }

    Ok(hook_env)
}

/// Execute the configured `pre_swap` one-shot hook using the deployed image.
///
/// Returns `true` if the hook exited with status 0, or `false` if it failed
/// (after recording the failure on `ctx` and app state).
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_pre_swap_hook(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    ctx: &mut DeployContext,
    effective_config: &AppConfig,
    hook: &slip_config::config::PreSwapHookConfig,
    merged: &Option<slip_config::merge::MergedConfig>,
    app_env_vars: &[String],
    secrets: &HashMap<String, String>,
    app_name: &str,
) -> bool {
    let provider = shared
        .config
        .providers
        .onepassword
        .apps
        .contains_key(app_name);
    let hook_env = match resolve_hook_env_vars(app_env_vars, hook, secrets, app_name, provider) {
        Ok(env) => env,
        Err(reason) => {
            ctx.fail(&reason);
            return false;
        }
    };

    ctx.status = DeployStatus::RunningHook;
    record_deploy(shared, ctx);
    tracing::info!(
        app = %app_name,
        deploy_id = %ctx.id,
        image = %ctx.image,
        tag = %ctx.tag,
        timeout = ?hook.timeout,
        "running pre_swap hook"
    );

    let spec = OneShotSpec {
        app_name: app_name.to_string(),
        hook_name: "pre_swap".to_string(),
        image: ctx.image.clone(),
        tag: ctx.tag.clone(),
        command: hook.command.clone(),
        env_vars: hook_env,
        network: effective_config.network.name.clone(),
        resources: effective_config.resources.clone(),
        volumes: deployment_volumes(effective_config, merged.as_ref()),
        timeout: hook.timeout,
        container_id_slot: Some(shared.active_hook_container.clone()),
    };

    match runtime.run_oneshot(&spec).await {
        Ok(OneShotResult::Succeeded) => {
            tracing::info!(
                app = %app_name,
                deploy_id = %ctx.id,
                "pre_swap hook succeeded"
            );
            true
        }
        Ok(OneShotResult::Failed { exit_code }) => {
            // Omit raw container output so migration tools printing connection
            // strings or passwords cannot leak credentials into status, DB, or logs.
            let reason = format!(
                "[hook_failed] pre_swap hook exited with code {exit_code} \
                 (hook output is omitted to prevent credential exposure)"
            );
            ctx.fail(&reason);
            false
        }
        Ok(OneShotResult::TimedOut { duration }) => {
            let reason = format!(
                "[hook_timeout] pre_swap hook timed out after {}",
                format_duration(duration)
            );
            ctx.fail(&reason);
            false
        }
        Err(_)
            if provider
                || merged
                    .as_ref()
                    .is_some_and(|config| config.secrets.is_some()) =>
        {
            ctx.fail("[hook_failed] pre_swap hook failed to run; check the hook command and container runtime");
            false
        }
        Err(e) => {
            ctx.fail(&format!("[hook_failed] pre_swap hook failed to run: {e}"));
            false
        }
    }
}
