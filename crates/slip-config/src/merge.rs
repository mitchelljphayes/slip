//! Config merge logic — combines repo-side and server-side configuration.
//!
//! **Repo config** (from the container image) describes what the app *is*:
//! its kind (container vs pod), health check path, routing port defaults,
//! resource defaults, and preview configuration.
//!
//! **Server config** (from disk) describes where it *runs*:
//! domain, secrets, and explicit resource overrides.
//!
//! Merge rules:
//! - Server always wins for: domain, explicitly-set resources.
//! - Repo provides defaults for: health check path, resource limits.
//! - Extra repo metadata (kind, manifest, pod containers, preview) is kept
//!   alongside the merged `AppConfig` in `MergedConfig`.

use std::collections::{HashMap, HashSet};

use crate::ConfigError;
use crate::config::{
    AppConfig, AppSecurityConfig, parse_tmpfs_entry, validate_app_command,
    validate_resource_config, validate_security_config,
};
use crate::repo_config::{PreviewConfig, RepoConfig};

/// A fully-resolved route after merging repo + server config.
///
/// The server provides the `hostname` or loopback `listen` address; the repo
/// provides the `port` and `container` (pod mode). If the repo doesn't specify
/// a port, the server's port is used.
#[derive(Debug, Clone)]
pub struct MergedRoute {
    /// Hostname/domain for this route (from server config), if using `:443` routing.
    pub hostname: Option<String>,
    /// Fixed loopback HTTP-only listener address (from server config), if using `routing.listen`.
    pub listen: Option<String>,
    /// Port to route to (from repo config, falling back to server config).
    pub port: u16,
    /// Which container to route to (pod mode only, from repo config).
    pub container: Option<String>,
    /// Container kind: "http" (default) or "worker".
    pub kind: String,
}

/// A fully-resolved volume after merging repo + server config.
///
/// Contains the `host_path` from the server config and the `mount_path` /
/// `read_only` from the repo config (server `read_only` wins if set).
#[derive(Debug, Clone)]
pub struct MergedVolume {
    /// Absolute path on the host filesystem (from server config).
    pub host_path: String,
    /// Absolute path inside the container (from repo config).
    pub mount_path: String,
    /// Mount the volume read-only inside the container.
    pub read_only: bool,
}

/// Merge repo config into server app config.
///
/// The repo config provides defaults for fields the server config leaves unset.
/// The server config always wins for domain, secrets, and explicitly-set resources.
///
/// Returns a [`MergedConfig`] containing the merged `AppConfig` plus extra
/// metadata from the repo that has no home in the Phase 1 `AppConfig` schema.
///
/// # Errors
///
/// Returns [`ConfigError::VolumeMissingHostPath`] if a repo-declared volume has
/// no matching `host_path` in the server config.
pub fn merge_config(server: &AppConfig, repo: &RepoConfig) -> Result<MergedConfig, ConfigError> {
    // Validate inputs up front so invalid repo or server values are never
    // silently masked by precedence rules.
    validate_app_command(server.app.command.as_deref())?;
    validate_app_command(repo.app.command.as_deref())?;
    if let Some(spec) = &repo.secrets {
        spec.validate().map_err(ConfigError::Merge)?;
    }
    validate_resource_config(&server.resources)?;
    if let Some(ref repo_res) = repo.defaults.resources {
        validate_resource_config(repo_res)?;
    }
    if let Some(preview_res) = repo.preview.as_ref().and_then(|p| p.resources.as_ref()) {
        validate_resource_config(preview_res)?;
    }
    validate_security_config(&server.security)?;
    validate_security_config(&repo.security)?;

    let mut merged = server.clone();

    // ── Command: server wins if set, else repo ───────────────────────────────
    if merged.app.command.is_none() {
        merged.app.command = repo.app.command.clone();
    }

    // ── Health: repo provides path default if server didn't set one ──────────
    if merged.health.path.is_none() {
        merged.health.path = repo.health.path.clone();
    }
    if merged.health.expect_status.is_none() {
        merged.health.expect_status = repo.health.expect_status.clone();
    }

    // ── Resources: repo provides defaults if server left them None ───────────
    if let Some(ref defaults) = repo.defaults.resources {
        if merged.resources.memory.is_none() {
            merged.resources.memory = defaults.memory.clone();
        }
        if merged.resources.cpus.is_none() {
            merged.resources.cpus = defaults.cpus.clone();
        }
        if merged.resources.pids_limit.is_none() {
            merged.resources.pids_limit = defaults.pids_limit;
        }
    }

    // ── Security: downward-only merge (server wins per-field / per-target) ───
    merged.security = merge_security(&server.security, &repo.security)?;
    validate_security_config(&merged.security)?;

    // ── Volumes: match repo volumes to server volumes by mount_path ─────────
    // Build a map of server volumes keyed by mount_path.
    let server_volumes: HashMap<&str, &crate::config::VolumeConfig> = server
        .volumes
        .iter()
        .map(|v| (v.mount_path.as_str(), v))
        .collect();

    let mut merged_volumes = Vec::new();

    // For each repo volume: find matching server volume by mount_path.
    for repo_vol in &repo.volumes {
        match server_volumes.get(repo_vol.mount_path.as_str()) {
            Some(server_vol) => {
                // Server wins for read_only if explicitly set (non-default).
                // Since VolumeConfig.read_only defaults to false, we use the
                // server value when it's true, otherwise fall back to repo.
                let read_only = if server_vol.read_only {
                    true
                } else {
                    repo_vol.read_only
                };
                merged_volumes.push(MergedVolume {
                    host_path: server_vol.host_path.clone(),
                    mount_path: repo_vol.mount_path.clone(),
                    read_only,
                });
            }
            None => {
                // Repo volume without matching server host_path → error.
                return Err(ConfigError::VolumeMissingHostPath {
                    mount_path: repo_vol.mount_path.clone(),
                });
            }
        }
    }

    // For each server volume NOT matched by any repo volume: include it anyway
    // (server-injected extra mount).
    let repo_mount_paths: Vec<&str> = repo.volumes.iter().map(|v| v.mount_path.as_str()).collect();
    for server_vol in &server.volumes {
        if !repo_mount_paths.contains(&server_vol.mount_path.as_str()) {
            merged_volumes.push(MergedVolume {
                host_path: server_vol.host_path.clone(),
                mount_path: server_vol.mount_path.clone(),
                read_only: server_vol.read_only,
            });
        }
    }

    // ── Routes: validate server + repo routing, then merge targets with ports ─
    crate::config::validate_app_routing(&server.app.name, &server.routing)?;
    if let Some(ref listen) = repo.routing.listen {
        crate::config::parse_loopback_listen_addr(listen)?;
        if repo
            .routing
            .domain
            .as_deref()
            .is_some_and(|d| !d.is_empty())
        {
            return Err(ConfigError::Merge(
                "repo routing sets both domain and listen — they are mutually exclusive"
                    .to_string(),
            ));
        }
    }
    for (i, rr) in repo.routing.routes.iter().enumerate() {
        if let Some(ref listen) = rr.listen {
            crate::config::parse_loopback_listen_addr(listen)?;
            if rr.hostname.as_deref().is_some_and(|h| !h.is_empty()) {
                return Err(ConfigError::Merge(format!(
                    "repo routing.routes[{i}] sets both hostname and listen — \
                     they are mutually exclusive"
                )));
            }
        }
    }

    let server_routes = server.routing.effective_routes();
    let repo_routes = repo.routing.effective_routes();

    let merged_routes = if server_routes.is_empty() && repo_routes.is_empty() {
        // Worker app — no routes.
        vec![]
    } else if !server_routes.is_empty() && repo_routes.is_empty() {
        // Only server has routes (single-route backward compat).
        // Use server hostname/listen + server port.
        server_routes
            .iter()
            .map(|sr| MergedRoute {
                hostname: sr.hostname.clone(),
                listen: sr.listen.clone(),
                port: sr.port.unwrap_or(0),
                container: None,
                kind: "http".to_string(),
            })
            .collect()
    } else if server_routes.is_empty() && !repo_routes.is_empty() {
        // Only repo has routes — error: repo declares routes but server provides no targets.
        return Err(ConfigError::Merge(format!(
            "repo declares {} route(s) but server config has no hostnames or listen addresses",
            repo_routes.len()
        )));
    } else {
        // Both have routes — pair by index.
        if server_routes.len() != repo_routes.len() {
            return Err(ConfigError::Merge(format!(
                "route count mismatch: server has {} route(s), repo has {} route(s)",
                server_routes.len(),
                repo_routes.len()
            )));
        }
        server_routes
            .iter()
            .zip(repo_routes.iter())
            .map(|(sr, rr)| {
                let port = rr.port.or(sr.port).unwrap_or(0);
                MergedRoute {
                    hostname: sr.hostname.clone(),
                    listen: sr.listen.clone(),
                    port,
                    container: rr.container.clone(),
                    kind: rr.kind.clone(),
                }
            })
            .collect()
    };

    // ── Deploy hooks: repo provides pre_swap default if server didn't set one ─
    if merged.deploy.pre_swap_hook().is_none()
        && let Some(repo_hook) = repo
            .deploy
            .as_ref()
            .and_then(|d| d.hooks.as_ref())
            .and_then(|h| h.pre_swap.as_ref())
    {
        crate::config::validate_pre_swap_hook(repo_hook)
            .map_err(|e| ConfigError::Merge(e.to_string()))?;
        merged.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(repo_hook.clone()),
        });
    }

    // ── Needs: server config is the authoritative whole map ──────────────────
    // Like `env` under `slip apply` (full-replace), the server config's needs
    // map is authoritative in full. The repo's image-carried `[needs]` is a
    // *declaration* that the deploy path rejects if it mismatches the server's
    // bound services (remedy: `slip apply`). It must NOT silently resurrect
    // needs that were removed from the server config, because doing so would
    // revive stale bindings from an old image. So the merged needs are exactly
    // the server's needs, period.
    merged.needs = server.needs.clone();

    Ok(MergedConfig {
        secrets: repo.secrets.clone(),
        app: merged,
        kind: repo.app.kind.clone(),
        manifest: repo.app.manifest.clone(),
        health_container: repo.health.container.clone(),
        routing_container: repo.routing.container.clone(),
        routes: merged_routes,
        preview: repo.preview.clone(),
        volumes: merged_volumes,
    })
}

/// Merge server and repo `[security]` settings with downward-only semantics.
///
/// - `user`: server wins if set, else repo.
/// - `read_only` / `no_new_privileges`: logical OR (either side hardening applies).
/// - `cap_drop`: deduplicated union (server entries first, then repo entries).
/// - `tmpfs`: server entries plus any repo entries whose normalized target path
///   is not already configured by the server.
fn merge_security(
    server: &AppSecurityConfig,
    repo: &AppSecurityConfig,
) -> Result<AppSecurityConfig, ConfigError> {
    let mut cap_drop = server.cap_drop.clone();
    let mut seen_caps: HashSet<&str> = server
        .cap_drop
        .iter()
        .map(|c| c.strip_prefix("CAP_").unwrap_or(c.as_str()))
        .collect();
    for cap in &repo.cap_drop {
        let normalized = cap.strip_prefix("CAP_").unwrap_or(cap.as_str());
        if seen_caps.insert(normalized) {
            cap_drop.push(cap.clone());
        }
    }

    let mut tmpfs = server.tmpfs.clone();
    let mut seen_targets: HashSet<&str> = HashSet::new();
    for entry in &server.tmpfs {
        let (target, _) = parse_tmpfs_entry(entry)?;
        seen_targets.insert(target);
    }
    for entry in &repo.tmpfs {
        let (target, _) = parse_tmpfs_entry(entry)?;
        if seen_targets.insert(target) {
            tmpfs.push(entry.clone());
        }
    }

    Ok(AppSecurityConfig {
        user: server.user.clone().or_else(|| repo.user.clone()),
        read_only: server.read_only || repo.read_only,
        no_new_privileges: server.no_new_privileges || repo.no_new_privileges,
        cap_drop,
        tmpfs,
    })
}

/// The result of merging repo + server config.
///
/// Contains the merged `AppConfig` (base: server, enriched with repo defaults)
/// plus extra fields from the repo that don't have a home in the Phase 1
/// `AppConfig` schema.
#[derive(Debug, Clone)]
pub struct MergedConfig {
    pub secrets: Option<crate::secret_spec::SecretSpec>,
    /// The merged app configuration.
    pub app: AppConfig,
    /// App kind: `"container"` or `"pod"`.
    pub kind: String,
    /// Path to the pod manifest (for pod mode).
    pub manifest: Option<String>,
    /// Which container to health check (pod mode only).
    pub health_container: Option<String>,
    /// Which container to route to (pod mode only).
    pub routing_container: Option<String>,
    /// Merged routes (server hostname + repo port/container).
    pub routes: Vec<MergedRoute>,
    /// Preview environment configuration from the repo.
    pub preview: Option<PreviewConfig>,
    /// Fully-resolved volume mounts (merged from repo + server config).
    pub volumes: Vec<MergedVolume>,
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::collections::HashMap;
    use std::time::Duration;

    use super::*;
    use crate::config::{
        AppConfig, AppInfo, AppSecurityConfig, DeployConfig, HealthConfig, NetworkConfig,
        ResourceConfig, RoutingConfig,
    };
    use crate::repo_config::{
        RemoteConfig, RepoAppInfo, RepoConfig, RepoDefaults, RepoHealthConfig, RepoRouteEntry,
        RepoRoutingConfig,
    };

    fn base_server_config() -> AppConfig {
        AppConfig {
            app: AppInfo {
                name: "testapp".to_string(),
                image: "ghcr.io/org/testapp".to_string(),
                secret: None,
                command: None,
            },
            routing: RoutingConfig {
                domain: Some("testapp.example.com".to_string()),
                listen: None,
                port: Some(3000),
                routes: vec![],
                tls: None,
            },
            health: HealthConfig {
                path: None,
                interval: Duration::from_secs(2),
                timeout: Duration::from_secs(5),
                retries: 5,
                start_period: Duration::from_secs(10),
                expect_status: None,
            },
            deploy: DeployConfig {
                strategy: "blue-green".to_string(),
                drain_timeout: Duration::from_secs(30),
                timeout: None,
                hooks: None,
            },
            env: HashMap::new(),
            env_file: None,
            resources: ResourceConfig::default(),
            security: AppSecurityConfig::default(),
            network: NetworkConfig::default(),
            preview: None,
            volumes: Vec::new(),
            needs: BTreeMap::new(),
        }
    }

    fn minimal_repo_config(name: &str) -> RepoConfig {
        RepoConfig {
            secrets: None,
            app: RepoAppInfo {
                name: name.to_string(),
                kind: "container".to_string(),
                manifest: None,
                image: None,
                command: None,
            },
            health: RepoHealthConfig::default(),
            routing: RepoRoutingConfig::default(),
            defaults: RepoDefaults::default(),
            preview: None,
            volumes: Vec::new(),
            env: HashMap::new(),
            deploy: None,
            remote: RemoteConfig::default(),
            needs: BTreeMap::new(),
            security: AppSecurityConfig::default(),
        }
    }

    #[test]
    fn merge_carries_and_revalidates_secret_spec() {
        let server = base_server_config();
        let mut repo = crate::repo_config::parse_repo_config(
            b"[app]\nname='testapp'\n[secrets]\nprovider='local'\nrequired=['API_KEY']",
        )
        .unwrap();
        let merged = merge_config(&server, &repo).unwrap();
        assert_eq!(merged.secrets.unwrap().required, ["API_KEY"]);
        repo.secrets
            .as_mut()
            .unwrap()
            .optional
            .push("API_KEY".into());
        assert!(merge_config(&server, &repo).is_err());
    }

    // ── Server-only (no repo config fields) ──────────────────────────────────

    #[test]
    fn merge_server_only_unchanged() {
        let server = base_server_config();
        let repo = minimal_repo_config("testapp");

        let merged = merge_config(&server, &repo).unwrap();

        // App config should be unchanged
        assert_eq!(
            merged.app.routing.domain.as_deref(),
            Some("testapp.example.com")
        );
        assert_eq!(merged.app.routing.port, Some(3000));
        assert!(merged.app.health.path.is_none());
        assert!(merged.app.resources.memory.is_none());
        assert!(merged.app.resources.cpus.is_none());

        // Extra fields from repo
        assert_eq!(merged.kind, "container");
        assert!(merged.manifest.is_none());
        assert!(merged.preview.is_none());
    }

    // ── Repo provides health path; server has none ────────────────────────────

    #[test]
    fn merge_repo_provides_health_path() {
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.health.path = Some("/healthz".to_string());

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.app.health.path.as_deref(), Some("/healthz"));
    }

    // ── Server has health path; repo also has one — server wins ──────────────

    #[test]
    fn merge_server_health_path_wins() {
        let mut server = base_server_config();
        server.health.path = Some("/server-health".to_string());

        let mut repo = minimal_repo_config("testapp");
        repo.health.path = Some("/repo-health".to_string());

        let merged = merge_config(&server, &repo).unwrap();

        // Server's path should be preserved
        assert_eq!(merged.app.health.path.as_deref(), Some("/server-health"));
    }

    // ── Repo provides resource defaults; server has none ─────────────────────

    #[test]
    fn merge_repo_provides_resource_defaults() {
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.defaults.resources = Some(ResourceConfig {
            memory: Some("512m".to_string()),
            cpus: Some("0.5".to_string()),
            pids_limit: None,
        });

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.app.resources.memory.as_deref(), Some("512m"));
        assert_eq!(merged.app.resources.cpus.as_deref(), Some("0.5"));
    }

    // ── Server has explicit resources; repo has defaults — server wins ────────

    #[test]
    fn merge_server_resources_win_over_repo_defaults() {
        let mut server = base_server_config();
        server.resources.memory = Some("1g".to_string());
        server.resources.cpus = Some("2.0".to_string());

        let mut repo = minimal_repo_config("testapp");
        repo.defaults.resources = Some(ResourceConfig {
            memory: Some("256m".to_string()),
            cpus: Some("0.25".to_string()),
            pids_limit: None,
        });

        let merged = merge_config(&server, &repo).unwrap();

        // Server's resources should win
        assert_eq!(merged.app.resources.memory.as_deref(), Some("1g"));
        assert_eq!(merged.app.resources.cpus.as_deref(), Some("2.0"));
    }

    // ── Server has memory but not cpus — repo provides cpus default ──────────

    #[test]
    fn merge_partial_resource_override() {
        let mut server = base_server_config();
        server.resources.memory = Some("1g".to_string());
        // server.resources.cpus is None

        let mut repo = minimal_repo_config("testapp");
        repo.defaults.resources = Some(ResourceConfig {
            memory: Some("256m".to_string()),
            cpus: Some("0.5".to_string()),
            pids_limit: None,
        });

        let merged = merge_config(&server, &repo).unwrap();

        // Server's memory wins, repo's cpus fill the gap
        assert_eq!(merged.app.resources.memory.as_deref(), Some("1g"));
        assert_eq!(merged.app.resources.cpus.as_deref(), Some("0.5"));
    }

    // ── Kind and manifest come through from repo ──────────────────────────────

    #[test]
    fn merge_pod_kind_and_manifest() {
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.app.kind = "pod".to_string();
        repo.app.manifest = Some("pod.yaml".to_string());
        repo.health.container = Some("web".to_string());
        repo.routing.container = Some("web".to_string());

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.kind, "pod");
        assert_eq!(merged.manifest.as_deref(), Some("pod.yaml"));
        assert_eq!(merged.health_container.as_deref(), Some("web"));
        assert_eq!(merged.routing_container.as_deref(), Some("web"));
    }

    // ── Volume merge tests ────────────────────────────────────────────────────

    fn server_with_volumes() -> AppConfig {
        let mut cfg = base_server_config();
        cfg.volumes = vec![
            crate::config::VolumeConfig {
                host_path: "/data/app".to_string(),
                mount_path: "/app/data".to_string(),
                read_only: false,
            },
            crate::config::VolumeConfig {
                host_path: "/data/config".to_string(),
                mount_path: "/app/config".to_string(),
                read_only: true,
            },
            crate::config::VolumeConfig {
                host_path: "/data/extra".to_string(),
                mount_path: "/app/extra".to_string(),
                read_only: false,
            },
        ];
        cfg
    }

    fn repo_with_volumes() -> RepoConfig {
        let mut cfg = minimal_repo_config("testapp");
        cfg.volumes = vec![
            crate::repo_config::RepoVolume {
                mount_path: "/app/data".to_string(),
                read_only: false,
            },
            crate::repo_config::RepoVolume {
                mount_path: "/app/config".to_string(),
                read_only: false,
            },
        ];
        cfg
    }

    #[test]
    fn merge_volumes_server_only() {
        let server = server_with_volumes();
        let repo = minimal_repo_config("testapp");

        let merged = merge_config(&server, &repo).unwrap();

        // All server volumes should be present (no repo volumes to match)
        assert_eq!(merged.volumes.len(), 3);
        assert_eq!(merged.volumes[0].mount_path, "/app/data");
        assert_eq!(merged.volumes[0].host_path, "/data/app");
        assert_eq!(merged.volumes[1].mount_path, "/app/config");
        assert_eq!(merged.volumes[1].host_path, "/data/config");
        assert_eq!(merged.volumes[2].mount_path, "/app/extra");
        assert_eq!(merged.volumes[2].host_path, "/data/extra");
    }

    #[test]
    fn merge_volumes_repo_only_errors() {
        let server = base_server_config();
        let repo = repo_with_volumes();

        let result = merge_config(&server, &repo);

        assert!(result.is_err());
        match result.unwrap_err() {
            crate::ConfigError::VolumeMissingHostPath { mount_path } => {
                assert_eq!(mount_path, "/app/data");
            }
            _ => panic!("expected VolumeMissingHostPath error"),
        }
    }

    #[test]
    fn merge_volumes_matching() {
        let server = server_with_volumes();
        let repo = repo_with_volumes();

        let merged = merge_config(&server, &repo).unwrap();

        // Two matched volumes + one server-only extra
        assert_eq!(merged.volumes.len(), 3);

        // First: /app/data — server read_only=false, repo read_only=false → false
        assert_eq!(merged.volumes[0].mount_path, "/app/data");
        assert_eq!(merged.volumes[0].host_path, "/data/app");
        assert!(!merged.volumes[0].read_only);

        // Second: /app/config — server read_only=true → true (server wins)
        assert_eq!(merged.volumes[1].mount_path, "/app/config");
        assert_eq!(merged.volumes[1].host_path, "/data/config");
        assert!(merged.volumes[1].read_only);

        // Third: /app/extra — server-only extra volume
        assert_eq!(merged.volumes[2].mount_path, "/app/extra");
        assert_eq!(merged.volumes[2].host_path, "/data/extra");
    }

    #[test]
    fn merge_volumes_read_only_server_wins() {
        let mut server = server_with_volumes();
        // Override /app/data to be read-only on server side
        for v in &mut server.volumes {
            if v.mount_path == "/app/data" {
                v.read_only = true;
            }
        }
        let repo = repo_with_volumes();

        let merged = merge_config(&server, &repo).unwrap();

        // Server's read_only=true should win
        let data_vol = merged
            .volumes
            .iter()
            .find(|v| v.mount_path == "/app/data")
            .unwrap();
        assert!(data_vol.read_only);
    }

    #[test]
    fn merge_volumes_multiple_mount_paths() {
        let mut server = base_server_config();
        server.volumes = vec![
            crate::config::VolumeConfig {
                host_path: "/data/one".to_string(),
                mount_path: "/mnt/one".to_string(),
                read_only: false,
            },
            crate::config::VolumeConfig {
                host_path: "/data/two".to_string(),
                mount_path: "/mnt/two".to_string(),
                read_only: true,
            },
        ];
        let mut repo = minimal_repo_config("testapp");
        repo.volumes = vec![
            crate::repo_config::RepoVolume {
                mount_path: "/mnt/one".to_string(),
                read_only: false,
            },
            crate::repo_config::RepoVolume {
                mount_path: "/mnt/two".to_string(),
                read_only: false,
            },
        ];

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.volumes.len(), 2);
        assert_eq!(merged.volumes[0].mount_path, "/mnt/one");
        assert_eq!(merged.volumes[0].host_path, "/data/one");
        assert!(!merged.volumes[0].read_only);
        assert_eq!(merged.volumes[1].mount_path, "/mnt/two");
        assert_eq!(merged.volumes[1].host_path, "/data/two");
        assert!(merged.volumes[1].read_only); // server wins
    }

    // ── Multi-route merge tests ──────────────────────────────────────────────

    #[test]
    fn merge_multi_route_single_route_backward_compat() {
        // Single-route backward compat: server has domain/port, repo has port/container
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.routing.port = Some(8080);
        repo.routing.container = Some("web".to_string());

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.routes.len(), 1);
        assert_eq!(
            merged.routes[0].hostname.as_deref(),
            Some("testapp.example.com")
        );
        assert_eq!(merged.routes[0].port, 8080);
        assert_eq!(merged.routes[0].container.as_deref(), Some("web"));
        assert_eq!(merged.routes[0].kind, "http");
    }

    #[test]
    fn merge_multi_route_server_port_fallback() {
        // When repo doesn't specify port, fall back to server port
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.routing.port = None;

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.routes.len(), 1);
        assert_eq!(
            merged.routes[0].hostname.as_deref(),
            Some("testapp.example.com")
        );
        assert_eq!(merged.routes[0].port, 3000);
        assert!(merged.routes[0].container.is_none());
        assert_eq!(merged.routes[0].kind, "http");
    }

    #[test]
    fn merge_multi_route_full_multi_route() {
        let mut server = base_server_config();
        server.routing.routes = vec![
            crate::config::RouteEntry {
                hostname: Some("api.example.com".to_string()),
                listen: None,
                port: None,
                tls: None,
            },
            crate::config::RouteEntry {
                hostname: Some("admin.example.com".to_string()),
                listen: None,
                port: None,
                tls: None,
            },
        ];

        let mut repo = minimal_repo_config("testapp");
        repo.routing.routes = vec![
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(3000),
                container: Some("web".to_string()),
                kind: "http".to_string(),
            },
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(3001),
                container: Some("admin".to_string()),
                kind: "http".to_string(),
            },
        ];

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.routes.len(), 2);
        assert_eq!(
            merged.routes[0].hostname.as_deref(),
            Some("api.example.com")
        );
        assert_eq!(merged.routes[0].port, 3000);
        assert_eq!(merged.routes[0].container.as_deref(), Some("web"));
        assert_eq!(merged.routes[0].kind, "http");
        assert_eq!(
            merged.routes[1].hostname.as_deref(),
            Some("admin.example.com")
        );
        assert_eq!(merged.routes[1].port, 3001);
        assert_eq!(merged.routes[1].container.as_deref(), Some("admin"));
        assert_eq!(merged.routes[1].kind, "http");
    }

    #[test]
    fn merge_multi_route_length_mismatch_error() {
        let mut server = base_server_config();
        server.routing.routes = vec![crate::config::RouteEntry {
            hostname: Some("api.example.com".to_string()),
            listen: None,
            port: None,
            tls: None,
        }];

        let mut repo = minimal_repo_config("testapp");
        repo.routing.routes = vec![
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(3000),
                container: None,
                kind: "http".to_string(),
            },
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(3001),
                container: None,
                kind: "http".to_string(),
            },
        ];

        let err = merge_config(&server, &repo).unwrap_err();
        match err {
            ConfigError::Merge(msg) => {
                assert!(msg.contains("route count mismatch"));
            }
            _ => panic!("expected Merge error, got: {err}"),
        }
    }

    #[test]
    fn merge_multi_route_repo_only_error() {
        // Server has no routes at all (worker-like), but repo declares routes
        let mut server = base_server_config();
        server.routing.domain = None;
        server.routing.port = None;
        let mut repo = minimal_repo_config("testapp");
        repo.routing.routes = vec![RepoRouteEntry {
            hostname: None,
            listen: None,
            port: Some(3000),
            container: None,
            kind: "http".to_string(),
        }];

        let err = merge_config(&server, &repo).unwrap_err();
        match err {
            ConfigError::Merge(msg) => {
                assert!(msg.contains("repo declares"));
            }
            _ => panic!("expected Merge error, got: {err}"),
        }
    }

    #[test]
    fn merge_multi_route_worker_no_routes() {
        // Worker app: no routes in either config
        let mut server = base_server_config();
        server.routing.domain = None;
        server.routing.port = None;

        let repo = minimal_repo_config("testapp");

        let merged = merge_config(&server, &repo).unwrap();
        assert!(merged.routes.is_empty());
    }

    #[test]
    fn merge_multi_route_kind_propagation() {
        // Verify kind is propagated from repo route to merged route
        let mut server = base_server_config();
        server.routing.routes = vec![
            crate::config::RouteEntry {
                hostname: Some("api.example.com".to_string()),
                listen: None,
                port: None,
                tls: None,
            },
            crate::config::RouteEntry {
                hostname: Some("worker.example.com".to_string()),
                listen: None,
                port: None,
                tls: None,
            },
        ];

        let mut repo = minimal_repo_config("testapp");
        repo.routing.routes = vec![
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(3000),
                container: Some("web".to_string()),
                kind: "http".to_string(),
            },
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(0),
                container: Some("worker".to_string()),
                kind: "worker".to_string(),
            },
        ];

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.routes.len(), 2);
        assert_eq!(merged.routes[0].kind, "http");
        assert_eq!(merged.routes[0].container.as_deref(), Some("web"));
        assert_eq!(merged.routes[1].kind, "worker");
        assert_eq!(merged.routes[1].container.as_deref(), Some("worker"));
    }

    #[test]
    fn merge_multi_route_single_route_kind_default() {
        // Single-route backward compat: kind defaults to "http"
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.routing.port = Some(8080);

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.routes.len(), 1);
        assert_eq!(merged.routes[0].kind, "http");
    }

    // ── expect_status merge ──────────────────────────────────────────────────

    #[test]
    fn merge_uses_repo_expect_status_when_server_none() {
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.health.expect_status =
            Some(crate::status_expectation::StatusExpectation::parse("200,204").unwrap());

        let merged = merge_config(&server, &repo).unwrap();

        let expect = merged
            .app
            .health
            .expect_status
            .as_ref()
            .expect("repo expect_status should fill in");
        assert_eq!(expect.canonical(), "200,204");
    }

    #[test]
    fn merge_server_expect_status_wins_when_both_set() {
        let mut server = base_server_config();
        server.health.expect_status =
            Some(crate::status_expectation::StatusExpectation::parse("200").unwrap());
        let mut repo = minimal_repo_config("testapp");
        repo.health.expect_status =
            Some(crate::status_expectation::StatusExpectation::parse("200-399").unwrap());

        let merged = merge_config(&server, &repo).unwrap();

        let expect = merged
            .app
            .health
            .expect_status
            .as_ref()
            .expect("expect_status present");
        assert_eq!(expect.canonical(), "200", "server wins");
    }

    #[test]
    fn merge_neither_side_sets_expect_status_leaves_none() {
        let server = base_server_config();
        let repo = minimal_repo_config("testapp");

        let merged = merge_config(&server, &repo).unwrap();

        assert!(
            merged.app.health.expect_status.is_none(),
            "absent on both sides → None (default 200-399 applied at probe time)"
        );
    }

    // ── Needs merge (server config is authoritative whole map) ────────────────

    fn need(kind: crate::needs::NeedType) -> crate::needs::Need {
        crate::needs::Need::new(kind)
    }

    #[test]
    fn merge_needs_server_only_kept() {
        let mut server = base_server_config();
        server
            .needs
            .insert("db".to_string(), need(crate::needs::NeedType::Postgres));
        let repo = minimal_repo_config("testapp");

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.app.needs.len(), 1);
        assert!(merged.app.needs.contains_key("db"));
    }

    #[test]
    fn merge_needs_server_empty_drops_repo_needs() {
        // Server has no needs; repo declares `db`. The repo's image-carried
        // needs are a declaration, not authority: the merged config must be
        // empty so a stale image cannot resurrect a removed binding.
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.needs
            .insert("db".to_string(), need(crate::needs::NeedType::Postgres));

        let merged = merge_config(&server, &repo).unwrap();

        assert!(
            merged.app.needs.is_empty(),
            "server.needs is authoritative whole map; repo needs must not leak in"
        );
    }

    #[test]
    fn merge_needs_server_wins_over_repo() {
        // Both declare `db`; merged result is exactly server's, ignoring repo.
        let mut server = base_server_config();
        server
            .needs
            .insert("db".to_string(), need(crate::needs::NeedType::Postgres));
        let mut repo = minimal_repo_config("testapp");
        repo.needs
            .insert("db".to_string(), need(crate::needs::NeedType::S3));

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(
            merged.app.needs.get("db").unwrap().r#type,
            crate::needs::NeedType::Postgres,
            "server.needs replaces repo.needs wholesale"
        );
    }

    #[test]
    fn merge_needs_server_full_replace_drops_repo_only_alias() {
        // Server has `cache`; repo has `db` and `cache`. Merged = server only
        // (`cache`). The repo-only `db` must NOT survive.
        let mut server = base_server_config();
        server
            .needs
            .insert("cache".to_string(), need(crate::needs::NeedType::Kv));
        let mut repo = minimal_repo_config("testapp");
        repo.needs
            .insert("db".to_string(), need(crate::needs::NeedType::Postgres));
        repo.needs
            .insert("cache".to_string(), need(crate::needs::NeedType::Kv));

        let merged = merge_config(&server, &repo).unwrap();

        assert_eq!(merged.app.needs.len(), 1);
        assert!(merged.app.needs.contains_key("cache"));
        assert!(
            !merged.app.needs.contains_key("db"),
            "repo-only alias must not survive server full-replace"
        );
    }

    #[test]
    fn merge_needs_empty_both_yields_empty() {
        let server = base_server_config();
        let repo = minimal_repo_config("testapp");

        let merged = merge_config(&server, &repo).unwrap();

        assert!(merged.app.needs.is_empty());
    }

    // ── Deploy hooks merge ──────────────────────────────────────────────────

    #[test]
    fn merge_uses_repo_pre_swap_hook_when_server_none() {
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        let secrets = BTreeMap::from([(
            "DATABASE_URL".to_string(),
            "MIGRATION_DATABASE_URL".to_string(),
        )]);
        repo.deploy = Some(crate::repo_config::RepoDeployConfig {
            hooks: Some(crate::config::DeployHooksConfig {
                pre_swap: Some(crate::config::PreSwapHookConfig {
                    command: vec!["node".to_string(), "migrate.mjs".to_string()],
                    timeout: crate::config::DEFAULT_HOOK_TIMEOUT,
                    env_from_secrets: secrets.clone(),
                }),
            }),
            ..Default::default()
        });

        let merged = merge_config(&server, &repo).unwrap();
        let hook = merged
            .app
            .deploy
            .pre_swap_hook()
            .expect("merged pre_swap hook");
        assert_eq!(hook.command, vec!["node", "migrate.mjs"]);
        assert_eq!(hook.timeout, crate::config::DEFAULT_HOOK_TIMEOUT);
        assert_eq!(hook.env_from_secrets, secrets);
    }

    #[test]
    fn merge_server_pre_swap_hook_wins_over_repo() {
        let mut server = base_server_config();
        server.deploy.hooks = Some(crate::config::DeployHooksConfig {
            pre_swap: Some(crate::config::PreSwapHookConfig {
                command: vec!["server-migrate".to_string()],
                timeout: Duration::from_secs(90),
                env_from_secrets: BTreeMap::new(),
            }),
        });

        let mut repo = minimal_repo_config("testapp");
        repo.deploy = Some(crate::repo_config::RepoDeployConfig {
            hooks: Some(crate::config::DeployHooksConfig {
                pre_swap: Some(crate::config::PreSwapHookConfig {
                    command: vec!["repo-migrate".to_string()],
                    timeout: Duration::from_secs(30),
                    env_from_secrets: BTreeMap::new(),
                }),
            }),
            ..Default::default()
        });

        let merged = merge_config(&server, &repo).unwrap();
        let hook = merged.app.deploy.pre_swap_hook().unwrap();
        assert_eq!(hook.command, vec!["server-migrate"]);
        assert_eq!(hook.timeout, Duration::from_secs(90));
    }

    #[test]
    fn merge_rejects_invalid_repo_pre_swap_hook() {
        let server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.deploy = Some(crate::repo_config::RepoDeployConfig {
            hooks: Some(crate::config::DeployHooksConfig {
                pre_swap: Some(crate::config::PreSwapHookConfig {
                    command: vec![],
                    timeout: crate::config::DEFAULT_HOOK_TIMEOUT,
                    env_from_secrets: BTreeMap::new(),
                }),
            }),
            ..Default::default()
        });

        assert!(merge_config(&server, &repo).is_err());
    }

    #[test]
    fn merge_loopback_listen_single_and_pod_multi_route() {
        // Single-route loopback listen with repo-provided port.
        let mut server = base_server_config();
        server.routing.domain = None;
        server.routing.listen = Some("127.0.0.1:14889".to_string());
        server.routing.port = None;

        let mut repo = minimal_repo_config("testapp");
        repo.routing.port = Some(3000);

        let merged = merge_config(&server, &repo).unwrap();
        assert_eq!(merged.routes.len(), 1);
        assert!(merged.routes[0].hostname.is_none());
        assert_eq!(merged.routes[0].listen.as_deref(), Some("127.0.0.1:14889"));
        assert_eq!(merged.routes[0].port, 3000);

        // Pod multi-route with two loopback listeners.
        let mut pod_server = base_server_config();
        pod_server.routing.domain = None;
        pod_server.routing.routes = vec![
            crate::config::RouteEntry {
                hostname: None,
                listen: Some("127.0.0.1:14889".to_string()),
                port: None,
                tls: None,
            },
            crate::config::RouteEntry {
                hostname: None,
                listen: Some("[::1]:14890".to_string()),
                port: None,
                tls: None,
            },
        ];
        let mut pod_repo = minimal_repo_config("testapp");
        pod_repo.app.kind = "pod".to_string();
        pod_repo.routing.routes = vec![
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(3000),
                container: Some("web".to_string()),
                kind: "http".to_string(),
            },
            RepoRouteEntry {
                hostname: None,
                listen: None,
                port: Some(3001),
                container: Some("admin".to_string()),
                kind: "http".to_string(),
            },
        ];

        let merged_pod = merge_config(&pod_server, &pod_repo).unwrap();
        assert_eq!(merged_pod.routes.len(), 2);
        assert_eq!(
            merged_pod.routes[0].listen.as_deref(),
            Some("127.0.0.1:14889")
        );
        assert_eq!(merged_pod.routes[0].container.as_deref(), Some("web"));
        assert_eq!(merged_pod.routes[1].listen.as_deref(), Some("[::1]:14890"));
        assert_eq!(merged_pod.routes[1].container.as_deref(), Some("admin"));
    }

    #[test]
    fn merge_rejects_invalid_loopback_listen() {
        let mut server = base_server_config();
        server.routing.domain = None;
        server.routing.listen = Some("0.0.0.0:14889".to_string());
        let repo = minimal_repo_config("testapp");
        assert!(merge_config(&server, &repo).is_err());
    }

    // ── Security, pids_limit, and command merge ──────────────────────────────

    #[test]
    fn merge_pids_limit_and_command_server_wins_else_repo() {
        let mut server = base_server_config();
        let mut repo = minimal_repo_config("testapp");
        repo.defaults.resources = Some(ResourceConfig {
            memory: None,
            cpus: None,
            pids_limit: Some(64),
        });
        repo.app.command = Some(vec!["node".into(), "repo.js".into()]);

        let merged = merge_config(&server, &repo).unwrap();
        assert_eq!(merged.app.resources.pids_limit, Some(64));
        assert_eq!(
            merged.app.app.command.as_deref(),
            Some(&["node".to_string(), "repo.js".to_string()][..])
        );

        server.resources.pids_limit = Some(128);
        server.app.command = Some(vec!["node".into(), "server.js".into()]);
        let merged = merge_config(&server, &repo).unwrap();
        assert_eq!(merged.app.resources.pids_limit, Some(128));
        assert_eq!(
            merged.app.app.command.as_deref(),
            Some(&["node".to_string(), "server.js".to_string()][..])
        );
    }

    #[test]
    fn merge_security_is_downward_only_with_server_precedence() {
        let mut server = base_server_config();
        server.security = AppSecurityConfig {
            user: Some("2000:2000".into()),
            read_only: false,
            no_new_privileges: true,
            cap_drop: vec!["NET_RAW".into()],
            tmpfs: vec!["/tmp:size=256m".into()],
        };
        let mut repo = minimal_repo_config("testapp");
        repo.security = AppSecurityConfig {
            user: Some("1000:1000".into()),
            read_only: true,
            no_new_privileges: false,
            cap_drop: vec!["ALL".into(), "CAP_NET_RAW".into()],
            tmpfs: vec!["/tmp:size=64m".into(), "/run:size=16m".into()],
        };

        let merged = merge_config(&server, &repo).unwrap();
        assert_eq!(merged.app.security.user.as_deref(), Some("2000:2000"));
        assert!(merged.app.security.read_only);
        assert!(merged.app.security.no_new_privileges);
        assert_eq!(merged.app.security.cap_drop, vec!["NET_RAW", "ALL"]);
        assert_eq!(
            merged.app.security.tmpfs,
            vec!["/tmp:size=256m", "/run:size=16m"]
        );

        // Non-canonical repo tmpfs path cannot bypass server-wins target dedup.
        let mut bypass_repo = minimal_repo_config("testapp");
        bypass_repo.security.tmpfs = vec!["//tmp:size=1g".into()];
        assert!(merge_config(&server, &bypass_repo).is_err());
    }

    #[test]
    fn merge_rejects_invalid_security_pids_or_command() {
        let server = base_server_config();

        let mut bad_sec = minimal_repo_config("testapp");
        bad_sec.security.cap_drop = vec!["lowercase".into()];
        assert!(merge_config(&server, &bad_sec).is_err());

        let mut bad_pids = minimal_repo_config("testapp");
        bad_pids.defaults.resources = Some(ResourceConfig {
            pids_limit: Some(-5),
            ..Default::default()
        });
        assert!(merge_config(&server, &bad_pids).is_err());

        let mut bad_preview_pids = minimal_repo_config("testapp");
        bad_preview_pids.preview = Some(PreviewConfig {
            enabled: true,
            ttl: None,
            max: None,
            resources: Some(ResourceConfig {
                pids_limit: Some(0),
                ..Default::default()
            }),
            database: None,
            hooks: None,
        });
        assert!(merge_config(&server, &bad_preview_pids).is_err());

        let mut bad_cmd = minimal_repo_config("testapp");
        bad_cmd.app.command = Some(vec![]);
        assert!(merge_config(&server, &bad_cmd).is_err());
    }
}
