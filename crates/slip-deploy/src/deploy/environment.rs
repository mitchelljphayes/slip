use super::*;

/// Merge env vars from app config `[env]` section + optional env_file on disk
/// + secrets from the SecretsStore (if provided).
///
/// Secrets take precedence over env vars: if both define `DB_URL`, the secret
/// value wins. A warning is logged when a secret shadows an env key.
pub(crate) fn resolve_env_vars_for_app(
    app_config: &AppConfig,
    secrets_store: Option<&slip_secrets::secrets::SecretsStore>,
    app_name: &str,
) -> Result<Vec<String>, &'static str> {
    let secrets = local_secrets(secrets_store, app_name)?;
    app_environment(app_config, &secrets, app_name)
}

fn local_secrets(
    secrets_store: Option<&slip_secrets::secrets::SecretsStore>,
    app_name: &str,
) -> Result<HashMap<String, String>, &'static str> {
    let Some(store) = secrets_store else {
        return Ok(HashMap::new());
    };
    store.get_all(app_name).map_err(|_| {
        "[secrets_read_failed] cannot read app secrets; check storage, permissions and UTF-8 encoding"
    })
}

pub(crate) fn app_environment(
    app_config: &AppConfig,
    secrets: &HashMap<String, String>,
    app_name: &str,
) -> Result<Vec<String>, &'static str> {
    let mut vars: Vec<String> = app_config
        .env
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();

    // Read env_file if configured
    if let Some(ref env_file) = app_config.env_file {
        let contents = std::fs::read_to_string(&env_file.path).map_err(|_| {
            "[env_file_read_failed] cannot read configured env file; check path, permissions and UTF-8 encoding"
        })?;
        for line in contents.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                vars.push(line.to_string());
            }
        }
    }

    // Keys referenced as source secrets in [deploy.hooks.pre_swap].env_from_secrets
    // are scoped to the one-shot hook container and excluded from the long-lived app.
    let hook_only_secret_keys: std::collections::HashSet<&str> = app_config
        .deploy
        .pre_swap_hook()
        .map(|h| h.env_from_secrets.values().map(String::as_str).collect())
        .unwrap_or_default();

    // Inject secrets — they override env vars with matching keys
    let mut injected_count = 0usize;
    for (key, value) in secrets {
        if hook_only_secret_keys.contains(key.as_str()) {
            continue;
        }
        if app_config.env.contains_key(key) {
            tracing::warn!(
                app = app_name,
                key = %key,
                "secret overrides env var"
            );
        }
        let prefix = format!("{key}=");
        vars.retain(|v| !v.starts_with(&prefix));
        vars.push(format!("{key}={value}"));
        injected_count += 1;
    }
    if injected_count > 0 {
        tracing::info!(
            app = app_name,
            secret_count = injected_count,
            "injected secrets into env vars"
        );
    }
    Ok(vars)
}
