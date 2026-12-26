use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use clap::Parser;
use dashmap::DashMap;
use slip_api::AppState;
use slip_api::build_router;
use slip_config::load_config;
use slip_config::load_config_check;
use slip_config::parse_env_file;
use slip_deploy::HealthChecker;
use slip_deploy::load_app_states;
use slip_deploy::load_preview_states;
use slip_deploy::preview::preview_reaper;
use slip_deploy::reconcile::reconcile_loop;
use slip_deploy::reconcile_preview_routes;
use slip_proxy::CaddyClient;
use slip_runtime::DockerClient;
use slip_runtime::PodmanBackend;
use slip_runtime::runtime::RuntimeBackend;
use slip_storage::Db;
use tokio::sync::RwLock;

/// slip deploy daemon: receives webhooks, manages zero-downtime container deploys.
#[derive(Parser)]
#[command(name = "slipd", version, about)]
struct Args {
    /// Path to the slip configuration directory.
    #[arg(long, default_value = "/etc/slip")]
    config: String,

    /// Start previously active, verified Slip containers and workers that stopped.
    /// Applies once at daemon startup, including manually stopped deployments.
    #[arg(long)]
    recover_stopped: bool,

    /// Validate configuration and exit (warn-mode: unresolved ${ENV} → warning, exit 0).
    #[arg(long)]
    check: bool,

    /// Test the selected app's 1Password access without deploying or saving values.
    #[arg(long, requires = "check", value_name = "APP")]
    check_provider: Option<String>,

    /// Path to a systemd-style EnvironmentFile (`KEY=value`) to pre-populate
    /// the process env before resolving config `${VAR}` placeholders in
    /// `--check` mode. Use with `--check` so unresolved env vars clear.
    #[arg(long)]
    env_file: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    // Initialize structured logging
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    tracing::info!(
        config_path = %args.config,
        version = env!("CARGO_PKG_VERSION"),
        "slipd starting"
    );

    let config_path = Path::new(&args.config);

    // ── --env-file without --check is a no-op (warn, don't error) ───────────
    // --env-file pre-populates env vars before resolving config placeholders,
    // which only matters in --check mode (the running daemon gets its env vars
    // from its systemd unit). Without --check, the file is parsed but never
    // used; flag that so an operator doesn't silently expect it to apply.
    if args.env_file.is_some() && !args.check {
        tracing::warn!(
            env_file = %args.env_file.as_deref().unwrap_or(""),
            "--env-file is ignored without --check (the running daemon reads env vars \
             from its systemd unit EnvironmentFile, not from --env-file); \
             did you mean to pass --check?"
        );
        eprintln!(
            "⚠ --env-file is ignored without --check (the running daemon reads env vars \
             from its systemd unit EnvironmentFile, not from --env-file); \
             did you mean to pass --check?"
        );
    }

    // ── Config check mode ────────────────────────────────────────────────────
    if args.check {
        // Pre-populate env from --env-file (systemd EnvironmentFile format) so
        // ${VAR} placeholders resolve. This lets `--check --env-file` fully
        // resolve and exit 0 clean, matching the running daemon's behaviour
        // (which gets the same vars from the systemd unit's EnvironmentFile).
        if let Some(env_file_path) = &args.env_file {
            match parse_env_file(Path::new(env_file_path)) {
                Ok(vars) => {
                    for (key, value) in vars {
                        // SAFETY: --check is a single-process invocation that
                        // exits before any concurrent work; env mutation is safe.
                        unsafe { std::env::set_var(&key, &value) };
                    }
                }
                Err(e) => {
                    eprintln!("✗ Failed to parse --env-file '{env_file_path}': {e}");
                    std::process::exit(1);
                }
            }
        }

        // Warn-mode: unresolved ${ENV} → warning, exit 0 (the running daemon
        // gets these from its systemd EnvironmentFile; a manual --check
        // without --env-file should warn, not error (FR §3.10).
        match load_config_check(config_path) {
            Ok((cfg, apps, warnings)) => {
                if let Some(name) = &args.check_provider {
                    let binding = cfg
                        .providers
                        .onepassword
                        .apps
                        .get(name)
                        .ok_or_else(|| anyhow::anyhow!("no 1Password binding for {name}"))?;
                    let count = slip_secrets::check_access(binding)
                        .await
                        .map_err(anyhow::Error::msg)?;
                    println!("1Password access verified for {name}: {count} keys");
                }
                for w in &warnings {
                    eprintln!("⚠ {w} (set via EnvironmentFile or systemd unit)");
                }
                if warnings.is_empty() {
                    println!(
                        "✓ Configuration is valid ({} apps, listening on {})",
                        apps.len(),
                        cfg.server.listen
                    );
                } else {
                    println!(
                        "✓ Configuration is structurally valid ({} apps, listening on {}); \
                         {} unresolved env warning(s) — see above",
                        apps.len(),
                        cfg.server.listen,
                        warnings.len()
                    );
                }
            }
            Err(e) => {
                eprintln!("✗ Configuration validation failed: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    // ── Load configuration ───────────────────────────────────────────────────
    let (slip_config, mut apps) = load_config(config_path).map_err(|e| {
        tracing::error!(error = %e, "failed to load configuration");
        anyhow::anyhow!("config error: {e}")
    })?;

    let listen_addr = slip_config.server.listen;

    tracing::info!(
        listen = %listen_addr,
        app_count = apps.len(),
        "config loaded"
    );

    // ── Connect to container runtime ─────────────────────────────────────────
    let runtime: Arc<dyn RuntimeBackend> = match slip_config.runtime.backend.as_str() {
        "docker" => Arc::new(DockerClient::new().map_err(|e| {
            tracing::error!(error = %e, "failed to connect to Docker daemon");
            anyhow::anyhow!("Docker connection error: {e}")
        })?),
        "podman" => Arc::new(PodmanBackend::new().map_err(|e| {
            tracing::error!(error = %e, "failed to connect to Podman");
            anyhow::anyhow!("Podman connection error: {e}")
        })?),
        "auto" => {
            // Try Podman first, then Docker
            if let Ok(podman) = PodmanBackend::new() {
                if podman.ping().await.is_ok() {
                    tracing::info!("auto-detected Podman runtime");
                    Arc::new(podman)
                } else if let Ok(docker) = DockerClient::new() {
                    tracing::info!("auto-detected Docker runtime");
                    Arc::new(docker)
                } else {
                    tracing::error!("no container runtime found (tried Podman and Docker)");
                    return Err(anyhow::anyhow!(
                        "no container runtime found (tried Podman and Docker)"
                    ));
                }
            } else if let Ok(docker) = DockerClient::new() {
                tracing::info!("auto-detected Docker runtime");
                Arc::new(docker)
            } else {
                tracing::error!("no container runtime found");
                return Err(anyhow::anyhow!("no container runtime found"));
            }
        }
        other => {
            return Err(anyhow::anyhow!(
                "unknown runtime backend '{other}': valid values are \"docker\", \"podman\", \"auto\""
            ));
        }
    };

    // Verify runtime is reachable (fail fast if not)
    runtime.ping().await.map_err(|e| {
        tracing::error!(error = %e, "runtime daemon is not responding");
        anyhow::anyhow!("runtime ping error: {e}")
    })?;

    tracing::info!(backend = runtime.name(), "runtime connected");

    // ── Connect to Caddy ─────────────────────────────────────────────────────
    let caddy = CaddyClient::new(slip_config.caddy.admin_api.clone());

    // ── Bootstrap infrastructure (before state reconciliation) ───────────────
    runtime.ensure_network("slip").await.map_err(|e| {
        tracing::error!(error = %e, "failed to create network");
        anyhow::anyhow!("network error: {e}")
    })?;

    if slip_deploy::reconcile::needs_https_server(
        slip_config.deploy.as_ref(),
        slip_config.preview.as_ref(),
        &apps,
    ) {
        match caddy.bootstrap().await {
            Ok(()) => {}
            Err(slip_proxy::CaddyError::ListenerConflict { server, listener }) => {
                // SLIP-88: Listener conflict is a configuration error, not a transient
                // failure. Exit with code 78 (EX_CONFIG, sysexits.h) so systemd's
                // Restart=on-failure does NOT restart (the unit sets
                // RestartPreventExitStatus=78). The user must fix their Caddyfile and
                // restart slipd manually. Using a distinct non-zero code (rather than
                // exit(0)) keeps the exit status semantically honest: a config error
                // is a failure, not a success.
                tracing::error!(
                    server = %server,
                    listener = %listener,
                    "Caddyfile site block conflicts with slip's server. \
                     Remove site blocks from the Caddyfile — use [deploy] for the webhook \
                     and 'slip services expose' / static routes for other hosts."
                );
                std::process::exit(78);
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to bootstrap Caddy");
                return Err(anyhow::anyhow!("Caddy bootstrap error: {e}"));
            }
        }
    } else {
        caddy.ping().await.map_err(|e| {
            tracing::error!(error = %e, "Caddy admin API is not responding");
            anyhow::anyhow!("Caddy admin API ping error: {e}")
        })?;
        tracing::info!(
            "skipping :443 Caddy bootstrap (no hostname/deploy/preview routes configured)"
        );
    }

    // ── Configure TLS for preview wildcard certificates ────────────────────────
    if let (Some(preview_config), Some(tls_config)) = (&slip_config.preview, &slip_config.caddy.tls)
    {
        match caddy
            .configure_tls(&preview_config.domain, tls_config)
            .await
        {
            Ok(()) => {
                tracing::info!(
                    domain = %preview_config.domain,
                    "configured TLS for wildcard preview certificates"
                );
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to configure TLS for preview domain");
                return Err(anyhow::anyhow!("TLS configuration error: {e}"));
            }
        }
    } else if slip_config.preview.is_some() && slip_config.caddy.tls.is_none() {
        tracing::warn!(
            "preview deployments configured but no TLS config found; \
             preview domains will use Caddy's default HTTP-01 challenge"
        );
    }

    // ── SLIP-87: Bootstrap deploy-webhook ingress ─────────────────────────────
    if let Some(deploy_cfg) = &slip_config.deploy {
        let upstream = slip_config.server.listen.to_string();
        let acme_email = slip_config::config::resolve_acme_email(&slip_config);
        let ca_url = slip_config.caddy.acme_ca.as_deref();
        let dns_config = slip_config.caddy.tls.as_ref();
        match caddy
            .bootstrap_deploy(
                deploy_cfg.domain.as_deref(),
                &deploy_cfg.tls,
                &upstream,
                acme_email.as_deref(),
                dns_config,
                ca_url,
            )
            .await
        {
            Ok(()) => {
                if let Some(ref domain) = deploy_cfg.domain {
                    tracing::info!(
                        domain = %domain,
                        tls = %deploy_cfg.tls,
                        "configured deploy-webhook ingress"
                    );
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to bootstrap deploy-webhook ingress");
                return Err(anyhow::anyhow!("deploy-webhook bootstrap error: {e}"));
            }
        }
    }

    tracing::info!("infrastructure bootstrap complete");

    // ── Load and reconcile persisted state ───────────────────────────────────
    let state_dir = slip_config.storage.path.join("state");
    let mut verified_states = load_app_states(&state_dir)
        .map_err(|e| anyhow::anyhow!("failed to load state at {}: {e}", state_dir.display()))?;
    slip_deploy::state::verify_startup(
        runtime.as_ref(),
        &mut verified_states,
        &apps,
        &state_dir,
        args.recover_stopped,
    )
    .await;

    // Reconcile app routes on startup using the new collect-and-continue
    // reconcile (per-route retry with backoff, structured app/route_id logging).
    // The old `reconcile_routes()` fail-fast bug (HE #6) is fixed by routing
    // through `reconcile_app_routes` instead.
    {
        let backoff = slip_deploy::reconcile::default_backoff();
        let summary =
            slip_deploy::reconcile::reconcile_app_routes(&caddy, &verified_states, &apps, &backoff)
                .await;
        if summary.routes_failed > 0 {
            tracing::warn!(
                ok = summary.routes_ok,
                failed = summary.routes_failed,
                total = summary.routes_total,
                "caddy route reconciliation completed with partial failures on startup (non-fatal)"
            );
        } else {
            tracing::info!(
                routes = summary.routes_total,
                "caddy routes reconciled on startup"
            );
        }
    }

    // ── Initialize SQLite deploy history ──────────────────────────────────────
    let db_path = slip_config.storage.path.join("slip.db");
    let db = Db::open(&db_path)
        .map_err(|e| anyhow::anyhow!("failed to open database at {}: {e}", db_path.display()))?;
    tracing::info!(path = %db_path.display(), "deploy history database opened");

    // ── Initialize service controller (SLIP-106 Part 3) ──────────────────────
    let installation_id = {
        let db_clone = db.clone();
        slip_services::services::ServiceRepository::ensure_installation_id_via_db(&db_clone)
            .map_err(|e| anyhow::anyhow!("failed to ensure installation_id: {e}"))?
    };

    let services_root = slip_config.storage.path.join("services");
    let runtime_clone = runtime.clone();

    #[cfg(target_os = "linux")]
    let service_storage = {
        match slip_services::services::ServiceStorage::new(&services_root) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    path = %services_root.display(),
                    "service storage initialization failed (services will be unavailable)"
                );
                None
            }
        }
    };

    let secrets_store = slip_secrets::SecretsStore::new(slip_config.storage.path.join("secrets"))
        .map_err(|e| anyhow::anyhow!("secrets store error: {e}"))?;
    // Migrate before sharing the live map with the service usage reader.
    slip_secrets::migrate_app_secrets(&mut apps, &secrets_store);
    let apps = Arc::new(RwLock::new(apps));
    let usage = std::sync::Arc::new(slip_services::services::AppConfigUsageReader::new(
        apps.clone(),
        secrets_store.clone(),
        db.clone(),
    ));

    let service_controller = std::sync::Arc::new(slip_services::services::ServiceController::new(
        db.clone(),
        runtime_clone,
        services_root.clone(),
        "slip".to_string(),
        installation_id,
        usage,
        #[cfg(target_os = "linux")]
        service_storage,
    ));

    // Check if runtime is rootful for service support.
    let svc_rootful = service_controller.is_rootful().await;
    if !svc_rootful {
        tracing::warn!(
            "service framework: runtime is not rootful — service operations will fail closed"
        );
    } else {
        tracing::info!("service framework: rootful runtime detected");
    }

    // ── Load persisted preview states ────────────────────────────────────────
    let mut persisted_previews = load_preview_states(&state_dir);
    {
        let configs = apps.read().await;
        slip_deploy::state::verify_previews(
            runtime.as_ref(),
            &mut persisted_previews,
            &configs,
            &state_dir,
        )
        .await;
    }
    if !persisted_previews.is_empty() {
        tracing::info!(
            count = persisted_previews.len(),
            "loaded persisted preview states"
        );
    }
    let preview_states: Arc<DashMap<String, slip_deploy::PreviewState>> =
        Arc::new(persisted_previews.into_iter().collect());

    // ── Reconcile preview Caddy routes ───────────────────────────────────────
    if let Err(e) = reconcile_preview_routes(&caddy, &preview_states).await {
        tracing::warn!(
            error = %e,
            "preview caddy route reconciliation failed on startup (non-fatal)"
        );
    }

    // ── Build application state ──────────────────────────────────────────────
    let state = Arc::new(AppState {
        config_dir: config_path.to_path_buf(),
        started_at: Utc::now(),
        renew_locks: DashMap::new(),
        engine: std::sync::Arc::new(slip_deploy::DeploymentEngine {
            config: slip_config,
            apps,
            deploy_locks: DashMap::new(),
            runtime,
            caddy,
            health: HealthChecker::new(),
            app_states: RwLock::new(verified_states),
            deploys: DashMap::new(),
            db,
            preview_states,
            preview_locks: DashMap::new(),
            secrets_store,
            services: Some(service_controller.clone()),
        }),
    });

    // ── Populate in-memory deploy cache from SQLite ──────────────────────────
    match state.engine.db.get_latest_deploys_per_app() {
        Ok(latest) => {
            for (app, ctx) in latest {
                state.engine.deploys.insert(app, ctx);
            }
            tracing::info!(
                count = state.engine.deploys.len(),
                "loaded deploy history from SQLite"
            );
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "failed to load deploy history from SQLite (starting with empty cache)"
            );
        }
    }

    // ── Spawn background tasks ────────────────────────────────────────────────
    tokio::spawn(preview_reaper(state.engine.clone()));

    // Service startup ensure (SLIP-106 Part 3): bounded, non-blocking.
    // Runs a single ensure pass over all services after startup; the periodic
    // reconcile loop handles ongoing convergence.
    if let Some(ctrl) = &state.engine.services {
        let ctrl_clone = ctrl.clone();
        tokio::spawn(async move {
            ctrl_clone.startup_ensure().await;
        });
        tracing::info!("service startup ensure spawned (bounded, non-blocking)");
    }

    // Caddy reconcile loop: self-heals routes, deploy-webhook, and TLS after
    // a Caddy restart or missed webhook. Safety net, not the primary update
    // path. Gated behind [caddy.reconcile] (default-on, harmless when no
    // drift). Cancelled via oneshot alongside the HTTP server's graceful
    // shutdown.
    let (reconcile_shutdown_tx, reconcile_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let reconcile_interval = state.engine.config.caddy.reconcile.interval;
    let reconcile_handle = tokio::spawn(reconcile_loop(
        state.engine.clone(),
        reconcile_shutdown_rx,
        reconcile_interval,
    ));
    tracing::info!(interval = ?reconcile_interval, "caddy reconcile loop started");

    // ── Build router ─────────────────────────────────────────────────────────
    let router = build_router(state);

    // ── Start HTTP server with graceful shutdown ───────────────────────────────
    tracing::info!(%listen_addr, "slipd listening");

    let shutdown_signal = async {
        let ctrl_c = async {
            tokio::signal::ctrl_c()
                .await
                .expect("failed to install Ctrl+C handler");
        };

        #[cfg(unix)]
        let terminate = async {
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("failed to install signal handler")
                .recv()
                .await;
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }
        // Signal the reconcile loop to shut down before we stop the server.
        let _ = reconcile_shutdown_tx.send(());
        tracing::info!("shutdown signal received, stopping server");
    };

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal)
        .await?;

    // Wait for the reconcile loop to finish (bounded; it should exit promptly
    // once the shutdown oneshot fires, but we cap at 10s to avoid hanging).
    match tokio::time::timeout(Duration::from_secs(10), reconcile_handle).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!(error = %e, "reconcile loop task panicked"),
        Err(_) => tracing::warn!("reconcile loop did not shut down within 10s, dropping"),
    }

    tracing::info!("slipd stopped");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Method, StatusCode, Uri};
    use slip_core::AppStatus;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn provider_probe_cannot_start_the_daemon() {
        assert!(Args::try_parse_from(["slipd", "--check-provider", "web"]).is_err());
        let args = Args::try_parse_from(["slipd", "--check", "--check-provider", "web"]).unwrap();
        assert!(args.check);
        assert_eq!(args.check_provider.as_deref(), Some("web"));
    }

    #[tokio::test]
    async fn recover_stopped_requires_explicit_flag_and_rechecks_worker() {
        let starts = Arc::new(AtomicUsize::new(0));
        let calls = starts.clone();
        let api = axum::Router::new().fallback(move |method: Method, uri: Uri| {
            let calls = calls.clone();
            async move {
                let id = "b".repeat(64);
                if method == Method::POST {
                    assert!(uri.path().ends_with(&format!("/containers/{id}/start")));
                    calls.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::NO_CONTENT, String::new());
                }
                let running = calls.load(Ordering::SeqCst) != 0;
                let status = if running { "running" } else { "exited" };
                (StatusCode::OK, format!(r#"{{
                    "Id":"{id}", "State":{{"Running":{running},"Status":"{status}"}},
                    "Config":{{"Labels":{{"slip.managed":"true","slip.app":"queue","slip.tag":"v1"}}}}
                }}"#))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, api).await.unwrap() });
        let runtime = DockerClient::new_with_url(&format!("http://{addr}")).unwrap();
        let dir =
            std::env::temp_dir().join(format!("slipd-boot-{}-{}", std::process::id(), addr.port()));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("apps")).unwrap();
        fs::write(
            dir.join("slip.toml"),
            r#"
            [server]
            listen = "127.0.0.1:7890"
            [caddy]
            admin_api = "http://localhost:2019"
            [auth]
            secret = "test-only"
            [storage]
            path = "/unused"
        "#,
        )
        .unwrap();
        fs::write(
            dir.join("apps/queue.toml"),
            r#"
            [app]
            name = "queue"
            image = "queue"
            [routing]
            [health]
            [deploy]
        "#,
        )
        .unwrap();
        let (_, apps) = load_config(&dir).unwrap();
        fs::write(
            dir.join("queue.json"),
            format!(
                r#"{{
            "current_container_id":"{}", "current_tag":"v1",
            "kind":"worker", "deployed_at":"2024-01-01T00:00:00Z"
        }}"#,
                "b".repeat(64)
            ),
        )
        .unwrap();
        for (argv, expected) in [
            (vec!["slipd"], AppStatus::Failed),
            (vec!["slipd", "--recover-stopped"], AppStatus::Running),
        ] {
            let args = Args::try_parse_from(argv).unwrap();
            let mut states = load_app_states(&dir).unwrap();
            slip_deploy::state::verify_startup(
                &runtime,
                &mut states,
                &apps,
                &dir,
                args.recover_stopped,
            )
            .await;
            assert_eq!(states["queue"].status, expected);
            assert_eq!(
                starts.load(Ordering::SeqCst),
                usize::from(expected == AppStatus::Running)
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
