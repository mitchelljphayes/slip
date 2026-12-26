use super::*;

/// Both strategies start and check the candidate before publishing its routes.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_container_candidate(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
    effective_config: &AppConfig,
    merged: &Option<slip_config::merge::MergedConfig>,
    env_vars: &[String],
    app_name: &str,
    is_worker: bool,
) {
    // ── START NEW ────────────────────────────────────────────────────────────
    ctx.status = DeployStatus::Starting;
    record_deploy(shared, ctx);

    // ── CONTAINER DEPLOY FLOW ─────────────────────────────────────────

    let container_volumes = deployment_volumes(effective_config, merged.as_ref());

    match runtime
        .create_and_start(ContainerStartOptions {
            app_name,
            image: &ctx.image,
            tag: &ctx.tag,
            container_port: resolve_container_port(effective_config, merged, is_worker),
            env_vars,
            network: &effective_config.network.name,
            resources: &effective_config.resources,
            volumes: &container_volumes,
            security: &effective_config.security,
            command: effective_config.app.command.as_deref(),
            restart_unless_stopped: true,
        })
        .await
    {
        Ok((container_id, port)) => {
            ctx.new_container_id = Some(container_id);
            if !is_worker {
                ctx.new_port = Some(port);
            }
            // Workers: current_port stays None
        }
        Err(_)
            if merged
                .as_ref()
                .is_some_and(|config| config.secrets.is_some())
                || shared
                    .config
                    .providers
                    .onepassword
                    .apps
                    .contains_key(app_name) =>
        {
            ctx.fail("[container_start_failed] container start failed; check the image and container runtime");
            return;
        }
        Err(e) => {
            ctx.fail(&format!(
                "[container_start_failed] container start failed: {e}"
            ));
            return;
        }
    }

    // ── HEALTH CHECK ─────────────────────────────────────────────────
    ctx.status = DeployStatus::HealthChecking;
    record_deploy(shared, ctx);

    if is_worker {
        if let Some(ref id) = ctx.new_container_id {
            match check_new_worker(runtime, id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!(app = %app_name, container_id = %id, "worker container not running after start");
                    ctx.fail("[container_exited] worker container exited during start");
                }
                Err(e) => {
                    tracing::error!(app = %app_name, error = %e, "failed to verify worker container state");
                    ctx.fail(&format!(
                        "[container_state_failed] worker container state check failed: {e}"
                    ));
                }
            }
        }
    } else {
        let new_port = match ctx.new_port {
            Some(port) => port,
            None => {
                ctx.fail("[internal_error] internal error: port not set after container start");
                return;
            }
        };

        if let Err(e) = health.check(new_port, &effective_config.health).await {
            tracing::error!(app = %app_name, error = %e, "health check failed");
            ctx.fail(&format_health_reason(&e));
            return;
        }

        // Verify container is still running after health check wait
        // (container could have crashed during start_period wait)
        if let Some(ref id) = ctx.new_container_id {
            match runtime.container_is_running(id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::error!(app = %app_name, container_id = %id, "container not running after health check");
                    ctx.fail("[container_exited] container exited during health check");
                }
                Err(e) => {
                    tracing::error!(app = %app_name, error = %e, "failed to verify container state");
                    ctx.fail(&format!(
                        "[container_state_failed] container state check failed: {e}"
                    ));
                }
            }
        }
    }
}

/// Prepare a pod and discover its healthy HTTP routes.
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_blue_green_deploy_pod(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
    effective_config: &AppConfig,
    merged: &Option<slip_config::merge::MergedConfig>,
    env_vars: &[String],
    app_name: &str,
    plan: &mut RolloutPlan,
) {
    // ── START NEW ────────────────────────────────────────────────────────────
    ctx.status = DeployStatus::Starting;
    record_deploy(shared, ctx);

    // Get the merged config — required for pod deploys.
    let merged_cfg = merged.as_ref().expect("merged is Some when is_pod is true");

    // Get the manifest path from repo config.
    let manifest_in_image = match &merged_cfg.manifest {
        Some(p) => p.clone(),
        None => {
            ctx.fail(
                "[manifest_missing] pod deploy requires [app].manifest in repo config (slip.toml)",
            );
            return;
        }
    };

    // Extract pod.yaml (or custom path) from the image.
    let manifest_bytes = match runtime
        .extract_file(&ctx.image, &ctx.tag, &manifest_in_image)
        .await
    {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            ctx.fail(&format!(
                "[manifest_not_found] manifest '{manifest_in_image}' not found in image"
            ));
            return;
        }
        Err(e) => {
            ctx.fail(&format!(
                "[manifest_extract_failed] failed to extract manifest from image: {e}"
            ));
            return;
        }
    };

    if let Err(error) =
        slip_services::services::bindings::validate_pod_env(&manifest_bytes, effective_config)
    {
        ctx.fail(&format!("[binding_failed] {error}"));
        return;
    }

    // Generate a unique pod suffix from a ULID fragment.
    // The leading ULID characters are a timestamp shared by rapid retries.
    let pod_suffix = ulid::Ulid::new().to_string()[18..].to_lowercase();
    let pod_name = format!("{app_name}-{pod_suffix}");

    // Render the manifest with deploy-time transformations.
    let has_workers = merged_cfg.routes.iter().any(|r| r.kind == "worker");
    let render_ctx = slip_runtime::manifest::RenderContext {
        app_name: app_name.to_string(),
        tag: ctx.tag.clone(),
        primary_image: effective_config.app.image.clone(),
        pod_suffix: pod_suffix.clone(),
        env_vars: env_vars.to_vec(),
        image_overrides: ctx.images.clone(),
        volumes: merged_cfg.volumes.clone(),
        has_workers,
    };

    let rendered_yaml = match slip_runtime::manifest::render_manifest(&manifest_bytes, &render_ctx)
    {
        Ok(yaml) => yaml,
        Err(e) => {
            ctx.fail(&format!(
                "[manifest_render_failed] failed to render manifest: {e}"
            ));
            return;
        }
    };

    // Write rendered manifest to storage dir.
    let manifests_dir = shared.config.storage.path.join("manifests");
    if let Err(e) = std::fs::create_dir_all(&manifests_dir) {
        ctx.fail(&format!(
            "[manifest_dir_failed] failed to create manifests directory: {e}"
        ));
        return;
    }
    let manifest_path = manifests_dir.join(format!("{app_name}-{}.yaml", ctx.id));
    // Rendered manifests contain app secrets, including binding credentials.
    // Create them privately, never with the process umask's usual 0644 mode.
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let write_result = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&manifest_path)
        .and_then(|mut file| file.write_all(rendered_yaml.as_bytes()));
    if let Err(e) = write_result {
        ctx.fail(&format!(
            "[manifest_write_failed] failed to write manifest file: {e}"
        ));
        return;
    }

    // A timeout during kube play can leave a partially created pod.
    ctx.new_pod_name = Some(pod_name.clone());
    ctx.new_manifest_path = Some(manifest_path.clone());
    if let Err(e) = runtime.deploy_pod(&manifest_path, &pod_name).await {
        ctx.fail(&format!("[pod_deploy_failed] pod deploy failed: {e}"));
        return;
    }

    // ── PER-CONTAINER HEALTH CHECK (pod) ──────────────────────────────
    ctx.status = DeployStatus::HealthChecking;
    record_deploy(shared, ctx);

    // Iterate over routes and check per-container health.
    let mut any_http_failure = false;
    // Track the last health-check error so the deploy reason can carry the
    // structured `health_unexpected_status` detail when applicable.
    let mut last_http_error: Option<HealthError> = None;

    for route in &merged_cfg.routes {
        let container = route.container.as_deref().unwrap_or("web");
        let container_port = route.port;

        if route.kind == "worker" {
            // Worker containers: check container_is_running, warn on failure
            let container_name = format!("{pod_name}-{container}");
            tracing::info!(
                app = app_name,
                container = %container,
                container_name = %container_name,
                "checking worker container"
            );
            match runtime.container_is_running(&container_name).await {
                Ok(true) => {
                    tracing::info!(
                        app = app_name,
                        container = %container,
                        "worker container is running"
                    );
                }
                Ok(false) => {
                    tracing::warn!(
                        app = app_name,
                        container = %container,
                        "worker container is not running (will be restarted by restartPolicy)"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        app = app_name,
                        container = %container,
                        error = %e,
                        "failed to check worker container state (non-fatal)"
                    );
                }
            }
        } else {
            // HTTP containers: discover port and health check
            match runtime
                .pod_container_port(&pod_name, container, container_port)
                .await
            {
                Ok(host_port) => {
                    tracing::info!(
                        app = app_name,
                        container = %container,
                        host_port = host_port,
                        "checking HTTP container health"
                    );
                    if let Err(e) = health.check(host_port, &effective_config.health).await {
                        tracing::error!(
                            app = app_name,
                            container = %container,
                            error = %e,
                            "HTTP health check failed"
                        );
                        last_http_error = Some(e);
                        any_http_failure = true;
                    } else {
                        match build_caddy_route(
                            route.hostname.as_deref(),
                            route.listen.as_deref(),
                            host_port,
                        ) {
                            Ok((proxy, state)) => {
                                plan.caddy_routes.push(proxy);
                                plan.routes.push(state);
                            }
                            Err(e) => {
                                ctx.fail(&format!("[routing_invalid] {e}"));
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(
                        app = app_name,
                        container = %container,
                        error = %e,
                        "failed to get container port"
                    );
                    any_http_failure = true;
                }
            }
        }
    }

    // If any HTTP container failed, tear down and fail the deploy.
    if any_http_failure {
        let reason = match &last_http_error {
            Some(e) => format_health_reason(e),
            None => "[health_check_failed] health check failed for one or more HTTP containers"
                .to_string(),
        };
        ctx.fail(&reason);
        return;
    }

    // Record the first HTTP route port for backward compat.
    ctx.new_port = plan.routes.first().map(|r| r.port);
}
