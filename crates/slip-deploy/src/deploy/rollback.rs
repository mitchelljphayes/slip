use super::*;

/// Rollback a failed recreate deploy.
///
/// Tier 1: restart old container, restore route.
/// Tier 2: create fresh container from previous_tag.
/// Tier 3: mark rollback_failed, log catastrophic error.
pub(super) async fn rollback_recreate_container(
    shared: &DeploySharedState<'_>,
    runtime: &dyn RuntimeBackend,
    caddy: &dyn ReverseProxy,
    health: &dyn HealthCheck,
    ctx: &mut DeployContext,
    mut previous: AppRuntimeState,
    mut recovery: RecreateRecovery,
) {
    let app_name = ctx.app.clone();
    let server = &recovery.server;
    let worker = previous.kind.as_deref() == Some("worker");
    let reason = ctx.error.take().unwrap_or_default();
    ctx.finished_at = None;
    ctx.status = DeployStatus::RestartingOld;
    record_deploy(shared, ctx);

    // ── TIER 1: Restart old container ───────────────────────────────────────
    if let Some(old_id) = &previous.current_container_id {
        tracing::info!(
            app = app_name,
            old_id = %old_id,
            "Tier 1 rollback: restarting old container"
        );

        // A timeout while stopping can leave the old container running.
        // Starting an already-running container can itself return an error.
        if runtime.start_container(old_id).await.is_ok()
            || (!recovery.stop_confirmed
                && runtime.container_is_running(old_id).await.unwrap_or(false))
        {
            // Re-discover port (may have changed after restart)
            if !worker {
                previous.current_port = runtime
                    .inspect_container_port(old_id, resolve_container_port(server, &None, false))
                    .await
                    .ok()
                    .filter(|port| *port != 0)
                    .or(previous.current_port);
            }
            restore_serving_state(
                shared,
                caddy,
                ctx,
                previous,
                server,
                format!("{reason}; [rollback_tier1] old container restarted (Tier 1 rollback)"),
            )
            .await;
            return;
        }

        tracing::warn!(
            app = app_name,
            old_id = %old_id,
            "Tier 1 rollback failed: old container would not restart"
        );
    }

    // ── TIER 2: Create from previous_tag ────────────────────────────────────
    if let Some(prev_tag) = &previous.current_tag {
        tracing::info!(
            app = app_name,
            previous_tag = %prev_tag,
            "Tier 2 rollback: creating container from previous_tag"
        );

        let merged = match image_config(runtime, &ctx.image, prev_tag, server).await {
            Ok(merged) => merged,
            Err(error) => {
                ctx.rollback_failed = true;
                ctx.fail(&format!(
                    "{reason}; [rollback_failed] cannot resolve previous image config: {error}"
                ));
                shared
                    .app_states
                    .write()
                    .await
                    .entry(app_name)
                    .or_default()
                    .status = AppStatus::Failed;
                return;
            }
        };
        let effective_config = merged.as_ref().map_or(server, |m| &m.app);
        let worker = merged.as_ref().map_or(worker, |m| m.kind == "worker");
        let volumes = deployment_volumes(effective_config, merged.as_ref());
        let binding = shared.config.providers.onepassword.apps.get(&app_name);
        let previous_spec = merged.as_ref().and_then(|m| m.secrets.as_ref());
        let fallback = recovery
            .snapshot
            .reselect(previous_spec, binding)
            .and_then(|()| recovery.snapshot.resolve())
            .and_then(|(values, revision)| {
                let mut env =
                    app_environment(effective_config, &values, &app_name).map_err(str::to_owned)?;
                for (key, value) in recovery.bindings {
                    if values.contains_key(&key) {
                        return Err("a previous secret conflicts with a managed binding".into());
                    }
                    env.retain(|entry| !entry.starts_with(&format!("{key}=")));
                    env.push(format!("{key}={value}"));
                }
                Ok((env, revision))
            });
        let (fallback_env, revision) = match fallback {
            Ok(pair) => pair,
            Err(error) => {
                ctx.rollback_failed = true;
                ctx.fail(&format!(
                    "{reason}; [rollback_failed] cannot resolve previous secrets: {error}"
                ));
                shared
                    .app_states
                    .write()
                    .await
                    .entry(app_name)
                    .or_default()
                    .status = AppStatus::Failed;
                return;
            }
        };
        match runtime
            .create_and_start(ContainerStartOptions {
                app_name: &app_name,
                image: &ctx.image,
                tag: prev_tag,
                container_port: resolve_container_port(effective_config, &merged, worker),
                env_vars: &fallback_env,
                network: &effective_config.network.name,
                resources: &effective_config.resources,
                volumes: &volumes,
                security: &effective_config.security,
                command: effective_config.app.command.as_deref(),
                restart_unless_stopped: true,
            })
            .await
        {
            Ok((fallback_id, fallback_port)) => {
                // Health check the fallback container
                let timeout = resolve_deploy_timeout(shared.config, &server.deploy);
                let fallback_healthy = tokio::time::timeout(timeout, async {
                    if worker {
                        check_new_worker(runtime, &fallback_id)
                            .await
                            .unwrap_or(false)
                    } else if effective_config.health.path.is_some() {
                        health
                            .check(fallback_port, &effective_config.health)
                            .await
                            .is_ok()
                    } else {
                        true
                    }
                })
                .await
                .unwrap_or(false);

                if fallback_healthy {
                    if let Some(merged) = &merged {
                        previous.kind = Some(merged.kind.clone());
                    }
                    previous.current_container_id = Some(fallback_id);
                    previous.secret_revision = Some(revision);
                    previous.current_port = (!worker).then_some(fallback_port);
                    restore_serving_state(shared, caddy, ctx, previous, effective_config,
                        format!("{reason}; [rollback_tier2] fallback from previous tag (Tier 2 rollback)")).await;
                    return;
                }

                // Fallback container unhealthy — clean it up
                remove_workload(
                    runtime,
                    &app_name,
                    Some(&fallback_id),
                    None,
                    std::time::Duration::ZERO,
                    timeout,
                )
                .await;
                tracing::warn!(
                    app = app_name,
                    "Tier 2 rollback failed: fallback container unhealthy"
                );
            }
            Err(_) => {
                tracing::warn!(
                    app = app_name,
                    "Tier 2 rollback failed: could not create fallback container"
                );
            }
        }
    }

    // ── TIER 3: Catastrophic failure ────────────────────────────────────────
    ctx.rollback_failed = true;
    tracing::error!(
        app = app_name,
        "App {} is DOWN. New container failed health check AND old container cannot be restarted. Manual intervention required.",
        app_name,
    );
    ctx.fail(&format!(
        "{reason}; [rollback_failed] deploy failed, rollback failed — manual intervention required"
    ));
    shared
        .app_states
        .write()
        .await
        .entry(app_name)
        .or_default()
        .status = AppStatus::Failed;
}

async fn restore_serving_state(
    shared: &DeploySharedState<'_>,
    caddy: &dyn ReverseProxy,
    ctx: &mut DeployContext,
    mut previous: AppRuntimeState,
    config: &AppConfig,
    reason: String,
) {
    if previous.kind.as_deref() == Some("worker") {
        previous.current_port = None;
        previous.current_routes.clear();
    } else if let Some(port) = previous.current_port.filter(|port| *port != 0) {
        if previous.current_routes.is_empty() {
            match build_container_routes(config, &None, port) {
                Ok((_, routes)) => previous.current_routes = routes,
                Err(_) => ctx.rollback_failed = true,
            }
        }
        for route in &mut previous.current_routes {
            route.port = port;
        }
    } else {
        ctx.rollback_failed = true;
    }
    if let Err(e) = restore_routes(caddy, &ctx.app, &previous.current_routes).await {
        tracing::error!(app = %ctx.app, error = %e, "failed to restore routes");
        ctx.rollback_failed = true;
    }
    if ctx.rollback_failed {
        previous.status = AppStatus::Failed;
        ctx.fail(&format!(
            "{reason}; [rollback_failed] could not restore routing; check proxy and port mapping"
        ));
    } else {
        previous.status = AppStatus::Running;
        if let Err(e) = state::save_app_state(
            &shared.config.storage.path.join("state"),
            &ctx.app,
            &previous,
        ) {
            ctx.fail(&format!("{reason}; [state_save_failed] restored workload is live but state could not be saved: {e}; check storage before restarting"));
        } else {
            ctx.fail(&reason);
        }
    }
    shared
        .app_states
        .write()
        .await
        .insert(ctx.app.clone(), previous);
}
