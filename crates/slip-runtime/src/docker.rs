//! Docker client wrapper around bollard for container lifecycle management.

use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;

use bollard::Docker;
use bollard::auth::DockerCredentials;
use bollard::container::{
    Config, CreateContainerOptions, ListContainersOptions, LogOutput, LogsOptions,
    RemoveContainerOptions, StartContainerOptions, StopContainerOptions, WaitContainerOptions,
};
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::image::CreateImageOptions;
use bollard::models::{
    ContainerInspectResponse, HostConfig, HostConfigLogConfig, Mount, MountBindOptions,
    MountBindOptionsPropagationEnum, MountTypeEnum, PortBinding, RestartPolicy,
    RestartPolicyNameEnum,
};
use bollard::network::CreateNetworkOptions;
use futures_util::StreamExt;
use tracing::{debug, info, warn};

use crate::docker_error::DockerError;
use crate::runtime::{
    ContainerInfo, ContainerStartOptions, LogStream, LogStreamItem, OneShotResult, OneShotSpec,
    RegistryCredentials, RuntimeBackend, app_image_ref, is_image_id,
};
use slip_config::ConfigError;
use slip_config::config::{
    parse_tmpfs_entry, validate_app_command, validate_resource_config, validate_security_config,
};
use slip_core::RuntimeError;

/// A thin wrapper around [`bollard::Docker`] providing higher-level container
/// lifecycle operations used by the slip deploy daemon.
pub struct DockerClient {
    docker: Docker,
}

impl DockerClient {
    /// Connect to the Docker daemon using platform socket defaults.
    pub fn new() -> Result<Self, DockerError> {
        let docker = Docker::connect_with_socket_defaults()?;
        Ok(Self { docker })
    }

    /// Connect to a Docker daemon at a specific HTTP URL.
    ///
    /// Useful for tests (where no real socket exists) or non-default daemon
    /// addresses. The connection is lazy — no I/O happens until an API call.
    pub fn new_with_url(url: &str) -> Result<Self, DockerError> {
        let docker = Docker::connect_with_http(url, 120, bollard::API_DEFAULT_VERSION)?;
        Ok(Self { docker })
    }

    /// Ping the Docker daemon to verify connectivity.
    ///
    /// Returns Ok(()) if Docker is reachable and responding.
    pub async fn ping(&self) -> Result<(), DockerError> {
        self.docker.ping().await?;
        Ok(())
    }

    /// Pull `image:tag` from a registry, streaming progress to the log.
    ///
    /// `credentials` is passed through to Docker for authenticated registries.
    pub async fn pull_image(
        &self,
        image: &str,
        tag: &str,
        credentials: Option<RegistryCredentials>,
    ) -> Result<(), DockerError> {
        if is_image_id(image) {
            return Err(DockerError::PullFailed(
                "cannot pull a local image ID".into(),
            ));
        }
        info!(image, tag, "pulling image");

        let options = Some(CreateImageOptions {
            from_image: image,
            tag,
            ..Default::default()
        });

        let docker_creds = credentials.map(|c| DockerCredentials {
            username: Some(c.username),
            password: Some(c.password),
            ..Default::default()
        });

        let mut stream = self.docker.create_image(options, None, docker_creds);

        while let Some(item) = stream.next().await {
            match item {
                Ok(info) => {
                    if let Some(status) = &info.status {
                        debug!(status, "pull progress");
                    }
                    if let Some(err) = info.error {
                        return Err(DockerError::PullFailed(err));
                    }
                }
                Err(e) => return Err(DockerError::PullFailed(e.to_string())),
            }
        }

        info!(image, tag, "image pulled successfully");
        Ok(())
    }

    /// Create and start a container for the given application.
    ///
    /// Returns `(container_id, host_port)` where `host_port` is the ephemeral
    /// port that Docker assigned on `127.0.0.1`.
    pub async fn create_and_start(
        &self,
        opts: ContainerStartOptions<'_>,
    ) -> Result<(String, u16), DockerError> {
        let (container_name, config) = build_app_container_config(&opts, true)
            .map_err(|e| DockerError::InvalidConfig(e.to_string()))?;

        info!(
            container_name,
            image = opts.image,
            tag = opts.tag,
            "creating container"
        );

        let create_opts = CreateContainerOptions {
            name: container_name.clone(),
            platform: None::<String>,
        };

        let response = self
            .docker
            .create_container(Some(create_opts), config)
            .await?;

        let container_id = response.id;
        info!(container_id, "container created, starting");

        self.docker
            .start_container(&container_id, None::<StartContainerOptions<String>>)
            .await?;

        // Inspect to find the assigned host port and verify container is running
        let info = self.docker.inspect_container(&container_id, None).await?;

        // Verify the container is actually running (not crashed immediately)
        if !app_is_running(&info) {
            warn!(container_id, "container is not running after start");
            let _ = self.stop_and_remove(&container_id).await;
            return Err(DockerError::ContainerNotRunning(container_id));
        }

        let host_port = if opts.container_port == 0 {
            0
        } else {
            extract_host_port(&info, opts.container_port)?
        };
        info!(container_id, host_port, "container started and running");

        Ok((container_id, host_port))
    }

    /// Stop a container by ID (without removing it).
    ///
    /// Uses a 10-second timeout. Returns `Ok(())` if already stopped (304).
    pub async fn stop_container(&self, container_id: &str) -> Result<(), DockerError> {
        info!(container_id, "stopping container (stop only)");

        match self
            .docker
            .stop_container(container_id, Some(StopContainerOptions { t: 10 }))
            .await
        {
            Ok(()) => {}
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            }) => {
                // 304 Not Modified = already stopped, that's fine
                warn!(container_id, "container was already stopped");
            }
            Err(e) => return Err(DockerError::Api(e)),
        }

        info!(container_id, "container stopped");
        Ok(())
    }

    /// Start a stopped container by ID.
    pub async fn start_container(&self, container_id: &str) -> Result<(), DockerError> {
        info!(container_id, "starting container");

        self.docker
            .start_container(container_id, None::<StartContainerOptions<String>>)
            .await?;

        info!(container_id, "container started");
        Ok(())
    }

    /// Inspect a container and return its host port for the given container port.
    pub async fn inspect_container_port(
        &self,
        container_id: &str,
        container_port: u16,
    ) -> Result<u16, DockerError> {
        let info = self.docker.inspect_container(container_id, None).await?;
        extract_host_port(&info, container_port)
    }

    /// Stop (with a 10-second timeout) and remove a container by ID.
    pub async fn stop_and_remove(&self, container_id: &str) -> Result<(), DockerError> {
        info!(container_id, "stopping container");
        stop_and_remove_bollard(&self.docker, container_id, false).await?;
        info!(container_id, "container removed");
        Ok(())
    }

    /// Check whether a container exists (regardless of running state).
    ///
    /// Returns `Ok(true)` if the container exists.
    /// Returns `Ok(false)` if the container is not found (404).
    /// Returns `Err` for other Docker errors (network issues, etc.).
    pub async fn container_exists(&self, container_id: &str) -> Result<bool, DockerError> {
        match self.docker.inspect_container(container_id, None).await {
            Ok(_) => Ok(true),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(false),
            Err(e) => Err(DockerError::Api(e)),
        }
    }

    /// Check whether a container is currently running.
    ///
    /// Returns `Ok(true)` if the container exists and its state is "running".
    /// Returns `Ok(false)` if the container exists but is not running.
    /// Returns `Err` if the inspect call fails (e.g., container not found).
    pub async fn container_is_running(&self, container_id: &str) -> Result<bool, DockerError> {
        let info = self.docker.inspect_container(container_id, None).await?;
        Ok(app_is_running(&info))
    }

    /// Extract a file from an image without starting a container.
    ///
    /// 1. Creates a temporary container from the image (not started).
    /// 2. Downloads the file via the archive API (returns a tar stream).
    /// 3. Extracts the file from the tar archive.
    /// 4. Removes the temporary container (always, even on error).
    ///
    /// Returns `Ok(None)` if the file does not exist in the image.
    pub async fn extract_file(
        &self,
        image: &str,
        tag: &str,
        path: &str,
    ) -> Result<Option<Vec<u8>>, DockerError> {
        let image_ref = app_image_ref(image, tag);
        let suffix = container_suffix();
        let container_name = format!("slip-extract-{suffix}");

        debug!(
            image_ref,
            container_name, path, "creating temp container for file extraction"
        );

        let config = bollard::container::Config::<String> {
            image: Some(image_ref),
            ..Default::default()
        };
        let create_opts = CreateContainerOptions {
            name: container_name.clone(),
            platform: None::<String>,
        };

        let response = self
            .docker
            .create_container(Some(create_opts), config)
            .await?;
        let container_id = response.id;

        debug!(container_id, path, "downloading file from temp container");

        // Download, then always clean up
        let result = self.download_file_from_container(&container_id, path).await;

        let _ = self
            .docker
            .remove_container(
                &container_id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await;

        debug!(container_id, "temp container removed");
        result
    }

    async fn download_file_from_container(
        &self,
        container_id: &str,
        path: &str,
    ) -> Result<Option<Vec<u8>>, DockerError> {
        let mut download = self.docker.download_from_container(
            container_id,
            Some(bollard::container::DownloadFromContainerOptions { path }),
        );

        // Collect the Bytes chunks from the stream into a single Vec<u8>
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match download.next().await {
                Some(Ok(chunk)) => buf.extend_from_slice(&chunk),
                Some(Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404,
                    ..
                })) => {
                    return Ok(None);
                }
                Some(Err(e)) => return Err(DockerError::Api(e)),
                None => break,
            }
        }

        extract_file_from_tar(&buf, path)
    }

    /// Ensure a Docker bridge network with the given name exists.
    ///
    /// If the network already exists this is a no-op.
    pub async fn ensure_network(&self, name: &str) -> Result<(), DockerError> {
        // Try to inspect the network; if it exists we're done.
        match self
            .docker
            .inspect_network(
                name,
                None::<bollard::network::InspectNetworkOptions<String>>,
            )
            .await
        {
            Ok(_) => {
                debug!(name, "network already exists");
                return Ok(());
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {
                // Network doesn't exist — create it below.
            }
            Err(e) => return Err(DockerError::Api(e)),
        }

        info!(name, "creating docker network");
        self.docker
            .create_network(CreateNetworkOptions {
                name,
                driver: "bridge",
                check_duplicate: true,
                attachable: true,
                ..Default::default()
            })
            .await?;

        info!(name, "network created");
        Ok(())
    }

    /// List containers matching a `label_key=label_value` filter.
    ///
    /// Returns all containers (any state) matching the filter, with their ID
    /// (short form), name, state, and the `slip.tag` label if present.
    pub async fn list_by_label(
        &self,
        label_key: &str,
        label_value: &str,
    ) -> Result<Vec<ContainerInfo>, DockerError> {
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec![format!("{label_key}={label_value}")],
        );

        let options = Some(ListContainersOptions::<String> {
            all: true,
            filters,
            ..Default::default()
        });

        let containers = self.docker.list_containers(options).await?;

        let result: Vec<ContainerInfo> = containers
            .into_iter()
            .map(|c| ContainerInfo {
                id: c.id.unwrap_or_default().chars().take(12).collect(),
                name: c
                    .names
                    .and_then(|n| n.into_iter().next())
                    .map(|s| s.trim_start_matches('/').to_string()),
                state: c.state.unwrap_or_else(|| "unknown".to_string()),
                tag: c.labels.and_then(|l| l.get("slip.tag").cloned()),
            })
            .collect();

        Ok(result)
    }
}

// ─── Shared app container config builder (Docker + Podman) ───────────────────

pub(crate) fn app_is_running(info: &ContainerInspectResponse) -> bool {
    info.state
        .as_ref()
        .is_some_and(|state| state.running == Some(true) && state.restarting != Some(true))
}

pub(crate) fn worker_started_cleanly(info: &ContainerInspectResponse) -> bool {
    app_is_running(info) && info.restart_count.unwrap_or_default() == 0
}

// Podman 5.7 rejects uid=/gid= in tmpfs options. On tmpfs, its U option
// assigns both IDs from the process user. Never infer a missing ID.
fn podman_tmpfs_options(options: &str, user: Option<&str>) -> Result<String, ConfigError> {
    let mut flags = Vec::new();
    let mut uid = None;
    let mut gid = None;
    for flag in options.split(',') {
        match flag.split_once('=') {
            Some(("uid", value)) if uid.is_none() => uid = Some(value),
            Some(("gid", value)) if gid.is_none() => gid = Some(value),
            Some(("uid" | "gid", _)) => {
                return Err(ConfigError::Internal(
                    "duplicate Podman tmpfs ownership option".into(),
                ));
            }
            _ => flags.push(flag),
        }
    }
    match (uid, gid) {
        (None, None) => {}
        (Some(uid), Some(gid)) if Some((uid, gid)) == user.and_then(|u| u.split_once(':')) => {
            flags.push("U");
        }
        _ => {
            return Err(ConfigError::Internal(
                "Podman tmpfs uid and gid must both match numeric security.user (uid:gid)".into(),
            ));
        }
    }
    Ok(flags.join(","))
}

/// Build the container name and Bollard [`Config`] for an app container.
///
/// Shared by both [`DockerClient`] and [`crate::podman::PodmanBackend`] so
/// restart policy, `[security]`, `[resources].pids_limit`, and `[app].command`
/// behave identically across runtimes.
///
/// Docker uses bounded json-file logs and explicit tmpfs ownership;
/// Podman keeps its default log driver and uses its native tmpfs options.
pub(crate) fn build_app_container_config(
    opts: &ContainerStartOptions<'_>,
    is_docker: bool,
) -> Result<(String, Config<String>), ConfigError> {
    validate_app_command(opts.command)?;
    validate_resource_config(opts.resources)?;
    validate_security_config(opts.security)?;

    let tag_prefix = if opts.tag.len() >= 12 {
        &opts.tag[..12]
    } else {
        opts.tag
    };
    let suffix = container_suffix();
    let container_name = format!("slip-{}-{tag_prefix}-{suffix}", opts.app_name);

    // Port bindings: container_port/tcp → 127.0.0.1 with ephemeral host port.
    // When container_port is 0 (worker apps), skip port binding entirely.
    let port_bindings: Option<HashMap<String, Option<Vec<PortBinding>>>> =
        if opts.container_port == 0 {
            None
        } else {
            let port_key = format!("{}/tcp", opts.container_port);
            let mut bindings: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
            bindings.insert(
                port_key,
                Some(vec![PortBinding {
                    host_ip: Some("127.0.0.1".to_string()),
                    host_port: None, // Runtime assigns an ephemeral port
                }]),
            );
            Some(bindings)
        };

    // Labels
    let mut labels: HashMap<String, String> = HashMap::new();
    labels.insert("slip.app".to_string(), opts.app_name.to_string());
    labels.insert("slip.tag".to_string(), opts.tag.to_string());
    labels.insert("slip.managed".to_string(), "true".to_string());

    // Resource limits
    let memory = parse_memory_limit(&opts.resources.memory);
    let nano_cpus = parse_cpu_limit(&opts.resources.cpus);

    // Volume mounts (structured Mount API, not legacy Binds)
    let mounts: Option<Vec<Mount>> = if opts.volumes.is_empty() {
        None
    } else {
        Some(
            opts.volumes
                .iter()
                .map(|v| Mount {
                    typ: Some(MountTypeEnum::BIND),
                    source: Some(v.host_path.clone()),
                    target: Some(v.mount_path.clone()),
                    read_only: Some(v.read_only),
                    bind_options: Some(MountBindOptions {
                        propagation: Some(MountBindOptionsPropagationEnum::RPRIVATE),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .collect(),
        )
    };

    // Restart policy: production apps survive crashes & host reboots;
    // ephemeral preview containers stay on `no`.
    let restart_policy = Some(RestartPolicy {
        name: Some(if opts.restart_unless_stopped {
            RestartPolicyNameEnum::UNLESS_STOPPED
        } else {
            RestartPolicyNameEnum::NO
        }),
        ..Default::default()
    });

    // Bounded log rotation for Docker's default json-file driver.
    let log_config = if is_docker {
        Some(HostConfigLogConfig {
            typ: Some("json-file".to_string()),
            config: Some(HashMap::from([
                ("max-size".to_string(), "10m".to_string()),
                ("max-file".to_string(), "3".to_string()),
            ])),
        })
    } else {
        None
    };

    // Downward-only [security] hardening.
    let readonly_rootfs = if opts.security.read_only {
        Some(true)
    } else {
        None
    };
    let security_opt = if opts.security.no_new_privileges {
        Some(vec!["no-new-privileges:true".to_string()])
    } else {
        None
    };
    let cap_drop = if opts.security.cap_drop.is_empty() {
        None
    } else {
        Some(opts.security.cap_drop.clone())
    };
    let tmpfs = if opts.security.tmpfs.is_empty() {
        None
    } else {
        let mut map = HashMap::with_capacity(opts.security.tmpfs.len());
        for entry in &opts.security.tmpfs {
            let (target, options) = parse_tmpfs_entry(entry)?;
            let options = if is_docker {
                options.to_string()
            } else {
                podman_tmpfs_options(options, opts.security.user.as_deref())?
            };
            map.insert(target.to_string(), options);
        }
        Some(map)
    };

    let host_config = HostConfig {
        port_bindings,
        network_mode: Some(opts.network.to_string()),
        memory,
        nano_cpus,
        pids_limit: opts.resources.pids_limit,
        mounts,
        restart_policy,
        log_config,
        readonly_rootfs,
        security_opt,
        cap_drop,
        tmpfs,
        ..Default::default()
    };

    let config: Config<String> = Config {
        image: Some(app_image_ref(opts.image, opts.tag)),
        user: opts.security.user.clone(),
        cmd: opts.command.map(|c| c.to_vec()),
        env: Some(opts.env_vars.to_vec()),
        labels: Some(labels),
        host_config: Some(host_config),
        ..Default::default()
    };

    Ok((container_name, config))
}

// ─── Tar extraction helper ────────────────────────────────────────────────────

/// Extract a single file from a tar archive by matching the filename component
/// of `path`.
///
/// Docker's download archive API wraps a single file in a tar, so we look for
/// the first entry whose filename matches the basename of `path`.
pub(crate) fn extract_file_from_tar(
    tar_bytes: &[u8],
    path: &str,
) -> Result<Option<Vec<u8>>, DockerError> {
    let mut archive = tar::Archive::new(tar_bytes);
    let filename = std::path::Path::new(path)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(path);

    for entry in archive
        .entries()
        .map_err(|e| DockerError::PullFailed(format!("tar read error: {e}")))?
    {
        let mut entry =
            entry.map_err(|e| DockerError::PullFailed(format!("tar entry error: {e}")))?;
        let entry_path = entry
            .path()
            .map_err(|e| DockerError::PullFailed(format!("tar path error: {e}")))?;

        if entry_path.file_name().and_then(|f| f.to_str()) == Some(filename) {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut buf)
                .map_err(|e| DockerError::PullFailed(format!("tar read error: {e}")))?;
            return Ok(Some(buf));
        }
    }

    Ok(None)
}

// ─── RuntimeBackend impl ──────────────────────────────────────────────────────

impl RuntimeBackend for DockerClient {
    fn name(&self) -> &str {
        "docker"
    }

    fn ping(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + '_>> {
        Box::pin(async {
            DockerClient::ping(self)
                .await
                .map_err(|e| RuntimeError::Connection(e.to_string()))
        })
    }

    fn ensure_network<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::ensure_network(self, name)
                .await
                .map_err(|e| RuntimeError::NetworkError(e.to_string()))
        })
    }

    fn pull_image<'a>(
        &'a self,
        image: &'a str,
        tag: &'a str,
        credentials: Option<RegistryCredentials>,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::pull_image(self, image, tag, credentials)
                .await
                .map_err(|e| RuntimeError::PullFailed(e.to_string()))
        })
    }

    fn create_and_start<'a>(
        &'a self,
        opts: ContainerStartOptions<'a>,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(String, u16), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async move {
            DockerClient::create_and_start(self, opts)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn stop_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::stop_container(self, container_id)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn start_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::start_container(self, container_id)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn inspect_container_port<'a>(
        &'a self,
        container_id: &'a str,
        container_port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::inspect_container_port(self, container_id, container_port)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn stop_and_remove<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::stop_and_remove(self, container_id)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn worker_started_cleanly<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            let info = self
                .docker
                .inspect_container(id, None)
                .await
                .map_err(DockerError::Api)?;
            Ok(worker_started_cleanly(&info))
        })
    }

    fn inspect_app<'a>(
        &'a self,
        id: &'a str,
        app: &'a str,
        tag: &'a str,
    ) -> Pin<
        Box<dyn Future<Output = Result<crate::runtime::AppInspection, RuntimeError>> + Send + 'a>,
    > {
        Box::pin(inspect_app_bollard(&self.docker, id, app, tag, false))
    }

    fn running_image_id<'a>(
        &'a self,
        id: &'a str,
        app: &'a str,
        tag: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
        Box::pin(running_image_id_bollard(&self.docker, id, app, tag, false))
    }

    fn container_is_running<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::container_is_running(self, container_id)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn container_exists<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            DockerClient::container_exists(self, container_id)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn extract_file<'a>(
        &'a self,
        image: &'a str,
        tag: &'a str,
        path: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Option<Vec<u8>>, RuntimeError>> + Send + 'a>>
    {
        Box::pin(async move {
            DockerClient::extract_file(self, image, tag, path)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn exec_in_container<'a>(
        &'a self,
        container_id: &'a str,
        command: &'a [&'a str],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            // Create the exec instance.
            let exec = self
                .docker
                .create_exec(
                    container_id,
                    CreateExecOptions {
                        cmd: Some(command.iter().map(|s| s.to_string()).collect()),
                        attach_stdout: Some(true),
                        attach_stderr: Some(true),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|e| RuntimeError::ExecFailed(e.to_string()))?;

            // Start the exec and collect output.
            let mut output_buf = String::new();
            match self
                .docker
                .start_exec(&exec.id, None::<bollard::exec::StartExecOptions>)
                .await
                .map_err(|e| RuntimeError::ExecFailed(e.to_string()))?
            {
                StartExecResults::Attached { mut output, .. } => {
                    while let Some(item) = output.next().await {
                        match item {
                            Ok(log) => output_buf.push_str(&log.to_string()),
                            Err(e) => {
                                return Err(RuntimeError::ExecFailed(format!(
                                    "output stream error: {e}"
                                )));
                            }
                        }
                    }
                }
                StartExecResults::Detached => {
                    // Should not happen since we didn't set detach=true.
                }
            }

            // Check the exit code via inspect_exec.
            let inspect = self
                .docker
                .inspect_exec(&exec.id)
                .await
                .map_err(|e| RuntimeError::ExecFailed(format!("inspect_exec failed: {e}")))?;

            let exit_code = inspect.exit_code.unwrap_or(-1);
            if exit_code != 0 {
                return Err(RuntimeError::ExecFailed(format!(
                    "exit code {exit_code}: {output_buf}"
                )));
            }

            Ok(output_buf)
        })
    }

    fn list_by_label<'a>(
        &'a self,
        label_key: &'a str,
        label_value: &'a str,
    ) -> Pin<
        Box<dyn std::future::Future<Output = Result<Vec<ContainerInfo>, RuntimeError>> + Send + 'a>,
    > {
        Box::pin(async move {
            DockerClient::list_by_label(self, label_key, label_value)
                .await
                .map_err(RuntimeError::from)
        })
    }

    fn container_logs<'a>(
        &'a self,
        container_id: &'a str,
        since: Option<i64>,
        follow: bool,
    ) -> Pin<Box<dyn futures_util::Stream<Item = Result<LogStreamItem, RuntimeError>> + Send + 'a>>
    {
        let options = LogsOptions::<String> {
            stdout: true,
            stderr: true,
            follow,
            timestamps: true,
            tail: "200".to_string(),
            since: since.unwrap_or(0),
            ..Default::default()
        };

        let stream = self
            .docker
            .logs(container_id, Some(options))
            .map(move |item| {
                let log = item.map_err(|e| RuntimeError::ContainerError(e.to_string()))?;
                let (stream_kind, message) = match log {
                    LogOutput::StdOut { message } => (LogStream::StdOut, message),
                    LogOutput::StdErr { message } => (LogStream::StdErr, message),
                    LogOutput::Console { message } => (LogStream::Console, message),
                    // Docker never sends StdIn for `logs()`; ignore defensively.
                    LogOutput::StdIn { message } => (LogStream::Console, message),
                };
                let (ts, line) = parse_timestamped(&message);
                Ok(LogStreamItem {
                    ts,
                    stream: stream_kind,
                    line,
                })
            });

        Box::pin(stream)
    }

    fn run_oneshot<'a>(
        &'a self,
        spec: &'a OneShotSpec,
    ) -> Pin<Box<dyn Future<Output = Result<OneShotResult, RuntimeError>> + Send + 'a>> {
        Box::pin(async move { run_oneshot_bollard(&self.docker, "docker", spec).await })
    }

    // ── Service-safe operations (SLIP-106 Part 3) ───────────────────────────

    fn is_rootful(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        // Check docker info for rootless mode. Require affirmative
        // rootless=false (or absent with no rootless indicator) to pass.
        // Fail closed on any connection error or ambiguous state.
        Box::pin(async move {
            match self.docker.info().await {
                Ok(info) => {
                    // Check security_options for explicit "rootless" flag.
                    let is_rootless = info
                        .security_options
                        .as_ref()
                        .map(|opts| opts.iter().any(|o| o.contains("rootless")))
                        .unwrap_or(false);
                    // Also check the DockerInfo for rootless field if available.
                    // Bollard's DockerInfo may not expose rootless directly,
                    // but security_options with "rootless" is the standard
                    // indicator. If security_options is absent, assume rootful
                    // only if we can connect (fail closed on ambiguity).
                    !is_rootless
                }
                Err(_) => {
                    // Can't connect to daemon: fail closed.
                    false
                }
            }
        })
    }

    fn create_and_start_service<'a>(
        &'a self,
        spec: &'a crate::runtime::ServiceContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            // Revalidate the image is digest-pinned (already enforced by spec
            // construction, but defense in depth at the runtime boundary).
            let image_ref = spec.image().repo_digest();

            // Mounts: structured Mount API, bind propagation rprivate.
            let mounts: Vec<Mount> = spec
                .mounts()
                .iter()
                .map(|m| Mount {
                    typ: Some(MountTypeEnum::BIND),
                    source: Some(m.host_source.clone()),
                    target: Some(m.dest.clone()),
                    read_only: Some(m.read_only),
                    bind_options: Some(MountBindOptions {
                        propagation: Some(MountBindOptionsPropagationEnum::RPRIVATE),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .collect();

            // Healthcheck
            let healthcheck = bollard::models::HealthConfig {
                test: Some(spec.healthcheck().test_cmd.clone()),
                interval: Some(spec.healthcheck().interval_secs * 1_000_000_000),
                timeout: Some(spec.healthcheck().timeout_secs * 1_000_000_000),
                retries: Some(spec.healthcheck().retries),
                start_period: Some(spec.healthcheck().start_period_secs * 1_000_000_000),
                ..Default::default()
            };

            // Security: no-new-privileges, minimal caps, read-only rootfs
            let security_opt = vec!["no-new-privileges:true".to_string()];
            let cap_drop = vec!["ALL".to_string()];
            let cap_add: Vec<String> = spec.security().cap_add.clone();

            let tmpfs: Option<HashMap<String, String>> = if spec.security().tmpfs_mounts.is_empty()
            {
                None
            } else {
                Some(spec.security().tmpfs_mounts.iter().cloned().collect())
            };

            let host_config = HostConfig {
                restart_policy: Some(bollard::models::RestartPolicy {
                    name: Some(bollard::models::RestartPolicyNameEnum::UNLESS_STOPPED),
                    ..Default::default()
                }),
                port_bindings: None, // No host ports for services
                network_mode: Some(spec.network().to_string()),
                binds: None, // Using mounts, not binds
                mounts: Some(mounts),
                memory: spec.resources().memory_bytes,
                nano_cpus: spec.resources().nano_cpus,
                pids_limit: spec.resources().pids_limit,
                security_opt: Some(security_opt),
                cap_drop: Some(cap_drop),
                cap_add: if cap_add.is_empty() {
                    None
                } else {
                    Some(cap_add)
                },
                readonly_rootfs: Some(spec.security().read_only_rootfs),
                tmpfs,
                ..Default::default()
            };

            let env_vec: Vec<String> = spec.env().iter().map(|(k, v)| format!("{k}={v}")).collect();

            let config: Config<String> = Config {
                image: Some(image_ref),
                env: Some(env_vec),
                labels: Some(spec.labels().clone().into_iter().collect()),
                host_config: Some(host_config),
                hostname: Some(spec.hostname().to_string()),
                healthcheck: Some(healthcheck),
                ..Default::default()
            };

            let create_opts = CreateContainerOptions {
                name: spec.name().to_string(),
                platform: None::<String>,
            };

            debug!(name = %spec.name(), "creating service container (docker)");
            let response = self
                .docker
                .create_container(Some(create_opts), config)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            let container_id = response.id;
            debug!(container_id = %container_id, "service container created, starting");
            self.docker
                .start_container(&container_id, None::<StartContainerOptions<String>>)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            info!(container_id = %container_id, "service container started (docker)");
            Ok(container_id)
        })
    }

    fn inspect_service<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<crate::runtime::ServiceContainerInspect, RuntimeError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let info = self
                .docker
                .inspect_container(container_id, None)
                .await
                .map_err(|e| {
                    if let bollard::errors::Error::DockerResponseServerError {
                        status_code: 404,
                        ..
                    } = e
                    {
                        RuntimeError::ContainerError("container not found".to_string())
                    } else {
                        RuntimeError::ContainerError(e.to_string())
                    }
                })?;

            let labels = info
                .config
                .as_ref()
                .and_then(|c| c.labels.as_ref())
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect::<BTreeMap<String, String>>()
                })
                .unwrap_or_default();

            // Get repo_digests from the image inspect, not container inspect.
            // The container's `Image` field is the image config digest; we need
            // the repo-digest form for comparison.
            let repo_digests = if let Some(image_id) = info.image.as_ref() {
                match self.docker.inspect_image(image_id).await {
                    Ok(img_info) => img_info.repo_digests.unwrap_or_default(),
                    Err(_) => vec![],
                }
            } else {
                vec![]
            };

            let mounts = info
                .mounts
                .as_ref()
                .map(|ms| {
                    ms.iter()
                        .map(|m| {
                            (
                                m.source.clone().unwrap_or_default(),
                                m.destination.clone().unwrap_or_default(),
                                !m.rw.unwrap_or(true),
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            // Network info
            let (network, network_aliases) = info
                .network_settings
                .as_ref()
                .and_then(|ns| ns.networks.as_ref())
                .and_then(|nets| nets.iter().next())
                .map(|(net_name, ep)| {
                    let aliases = ep.aliases.clone().unwrap_or_default();
                    (net_name.clone(), aliases)
                })
                .unwrap_or_default();

            let restart_policy = info
                .host_config
                .as_ref()
                .and_then(|hc| hc.restart_policy.as_ref())
                .and_then(|rp| rp.name.as_ref())
                .map(|n| format!("{n:?}").to_lowercase().replace('_', "-"))
                .unwrap_or_else(|| "no".to_string());

            let health_status = info
                .state
                .as_ref()
                .and_then(|s| s.health.as_ref())
                .and_then(|h| h.status.as_ref())
                .map(|s| format!("{s:?}").to_lowercase().replace('_', "-"))
                .unwrap_or_else(|| "none".to_string());

            let port_bindings: Vec<(u16, Option<String>)> = info
                .host_config
                .as_ref()
                .and_then(|hc| hc.port_bindings.as_ref())
                .map(|pb| {
                    pb.iter()
                        .flat_map(|(key, bindings)| {
                            // key is like "5432/tcp"
                            let port: u16 = key
                                .split('/')
                                .next()
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(0);
                            if let Some(binds) = bindings {
                                binds
                                    .iter()
                                    .map(|b| (port, b.host_port.clone()))
                                    .collect::<Vec<_>>()
                            } else {
                                vec![]
                            }
                        })
                        .collect()
                })
                .unwrap_or_default();

            let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);

            // Use the daemon-returned full container ID, not the requested arg.
            let daemon_id = info.id.clone().unwrap_or_else(|| container_id.to_string());

            // Security-relevant fields from HostConfig.
            let host_config = info.host_config.as_ref();
            let privileged = host_config.and_then(|hc| hc.privileged).unwrap_or(false);
            let read_only_rootfs = host_config
                .and_then(|hc| hc.readonly_rootfs)
                .unwrap_or(false);
            let memory_limit = host_config.and_then(|hc| hc.memory).unwrap_or(0);
            let nano_cpus = host_config.and_then(|hc| hc.nano_cpus).unwrap_or(0);
            let pids_limit = host_config.and_then(|hc| hc.pids_limit).unwrap_or(0);
            let cap_drop = host_config
                .and_then(|hc| hc.cap_drop.as_ref())
                .cloned()
                .unwrap_or_default();
            let cap_add = host_config
                .and_then(|hc| hc.cap_add.as_ref())
                .cloned()
                .unwrap_or_default();
            let security_options = host_config
                .and_then(|hc| hc.security_opt.as_ref())
                .cloned()
                .unwrap_or_default();
            let no_new_privileges = security_options
                .iter()
                .any(|s| s.contains("no-new-privileges"));

            // Collect all network names (must be exactly one for services).
            let networks: Vec<String> = info
                .network_settings
                .as_ref()
                .and_then(|ns| ns.networks.as_ref())
                .map(|nets| nets.keys().cloned().collect())
                .unwrap_or_default();

            // Hostname and name from the config/inspect.
            let hostname = info.config.as_ref().and_then(|c| c.hostname.clone());
            let name = info.name.clone();

            Ok(crate::runtime::ServiceContainerInspect {
                backend_name: "docker".to_string(),
                container_id: daemon_id,
                name,
                hostname,
                labels,
                repo_digests,
                mounts,
                networks,
                network,
                network_aliases,
                restart_policy,
                health_status,
                port_bindings,
                running,
                privileged,
                no_new_privileges,
                read_only_rootfs,
                cap_drop,
                cap_add,
                security_options,
                memory_limit,
                nano_cpus,
                pids_limit,
            })
        })
    }

    fn exec_service_probe<'a>(
        &'a self,
        container_id: &'a str,
        argv: &'a [&'a str],
        env: &'a [(&'a str, &'a str)],
        timeout: std::time::Duration,
        max_output_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            // Create the exec instance with static argv and allowlisted env.
            let env_vec: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let exec = self
                .docker
                .create_exec(
                    container_id,
                    CreateExecOptions {
                        cmd: Some(argv.iter().map(|s| s.to_string()).collect()),
                        env: Some(env_vec),
                        attach_stdout: Some(true),
                        attach_stderr: Some(true),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|_e| {
                    // Sanitize: no runtime internals in error text.
                    RuntimeError::ExecFailed("exec creation failed".to_string())
                })?;

            // Start the exec with a timeout.
            let exec_future = async {
                let mut output_buf: Vec<u8> = Vec::new();
                match self
                    .docker
                    .start_exec(&exec.id, None::<bollard::exec::StartExecOptions>)
                    .await
                {
                    Ok(StartExecResults::Attached { mut output, .. }) => {
                        while let Some(item) = output.next().await {
                            match item {
                                Ok(log) => {
                                    let bytes: &[u8] = log.as_ref();
                                    if output_buf.len() + bytes.len() <= max_output_bytes {
                                        output_buf.extend_from_slice(bytes);
                                    } else if output_buf.len() < max_output_bytes {
                                        let remaining = max_output_bytes - output_buf.len();
                                        output_buf.extend_from_slice(&bytes[..remaining]);
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    Ok(StartExecResults::Detached) => {}
                    Err(_) => {
                        return Err(RuntimeError::ExecFailed("exec start failed".to_string()));
                    }
                }

                // Check the exit code.
                let inspect = self.docker.inspect_exec(&exec.id).await;
                match inspect {
                    Ok(info) => {
                        let exit_code = info.exit_code.unwrap_or(-1);
                        if exit_code == 0 {
                            Ok(())
                        } else {
                            Err(RuntimeError::ExecFailed(format!(
                                "exec exited with code {exit_code}"
                            )))
                        }
                    }
                    Err(_) => Err(RuntimeError::ExecFailed("exec inspect failed".to_string())),
                }
            };

            tokio::time::timeout(timeout, exec_future)
                .await
                .map_err(|_| RuntimeError::ExecFailed("exec timed out".to_string()))?
        })
    }

    fn exec_service_stdin<'a>(
        &'a self,
        container_id: &'a str,
        argv: &'a [&'a str],
        env: &'a [(&'a str, &'a str)],
        stdin_input: &'a [u8],
        timeout: std::time::Duration,
        max_output_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;

            // Create the exec instance with stdin attached. argv is static,
            // env is allowlisted non-secret settings (e.g. PGPASSFILE).
            let env_vec: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let exec = self
                .docker
                .create_exec(
                    container_id,
                    CreateExecOptions {
                        cmd: Some(argv.iter().map(|s| s.to_string()).collect()),
                        env: Some(env_vec),
                        attach_stdin: Some(true),
                        attach_stdout: Some(true),
                        attach_stderr: Some(true),
                        ..Default::default()
                    },
                )
                .await
                .map_err(|_e| {
                    // Sanitize: no runtime internals in error text.
                    RuntimeError::ExecFailed("exec creation failed".to_string())
                })?;

            let exec_future = async {
                match self
                    .docker
                    .start_exec(&exec.id, None::<bollard::exec::StartExecOptions>)
                    .await
                {
                    Ok(StartExecResults::Attached {
                        mut output,
                        mut input,
                    }) => {
                        // Write the full stdin payload, then close stdin so the
                        // command sees EOF. SQL contains the resource password,
                        // so neither the input nor output may be logged.
                        if input.write_all(stdin_input).await.is_err() {
                            return Err(RuntimeError::ExecFailed("stdin write failed".to_string()));
                        }
                        if input.shutdown().await.is_err() {
                            // Non-fatal: some daemons close stdin eagerly.
                        }

                        // Discard bounded output. Never returned to caller.
                        let mut output_buf: Vec<u8> = Vec::new();
                        while let Some(item) = output.next().await {
                            match item {
                                Ok(log) => {
                                    let bytes: &[u8] = log.as_ref();
                                    if output_buf.len() + bytes.len() <= max_output_bytes {
                                        output_buf.extend_from_slice(bytes);
                                    } else if output_buf.len() < max_output_bytes {
                                        let remaining = max_output_bytes - output_buf.len();
                                        output_buf.extend_from_slice(&bytes[..remaining]);
                                    }
                                }
                                Err(_) => {
                                    return Err(RuntimeError::ExecFailed(
                                        "exec output stream failed".into(),
                                    ));
                                }
                            }
                        }
                    }
                    Ok(StartExecResults::Detached) => {
                        return Err(RuntimeError::ExecFailed(
                            "exec detached unexpectedly".to_string(),
                        ));
                    }
                    Err(_) => {
                        return Err(RuntimeError::ExecFailed("exec start failed".to_string()));
                    }
                }

                // Check exit code.
                let inspect = self.docker.inspect_exec(&exec.id).await;
                match inspect {
                    Ok(info) => {
                        let exit_code = info.exit_code.ok_or_else(|| {
                            RuntimeError::ExecFailed("exec exit code unavailable".into())
                        })?;
                        if exit_code == 0 {
                            Ok(())
                        } else {
                            Err(RuntimeError::ExecFailed(format!(
                                "exec exited with code {exit_code}"
                            )))
                        }
                    }
                    Err(_) => Err(RuntimeError::ExecFailed("exec inspect failed".to_string())),
                }
            };

            tokio::time::timeout(timeout, exec_future)
                .await
                .map_err(|_| RuntimeError::ExecFailed("exec timed out".to_string()))?
        })
    }
}

// ─── One-shot container runner (shared by Docker + Podman via Bollard) ────────

/// Stop (10s grace period) and remove a container via Bollard.
///
/// When `force` is true (ephemeral hook cleanup), 404 responses on stop/remove
/// are ignored and removal uses `force: true`.
async fn stop_and_remove_bollard(
    docker: &Docker,
    container_id: &str,
    force: bool,
) -> Result<(), bollard::errors::Error> {
    match docker
        .stop_container(container_id, Some(StopContainerOptions { t: 10 }))
        .await
    {
        Ok(()) => {}
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 304, ..
        }) => {
            warn!(container_id, "container was already stopped");
        }
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) if force => {}
        Err(e) => return Err(e),
    }

    match docker
        .remove_container(
            container_id,
            Some(RemoveContainerOptions {
                force,
                ..Default::default()
            }),
        )
        .await
    {
        Ok(()) => Ok(()),
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) if force => Ok(()),
        Err(e) => Err(e),
    }
}

/// Build labels for an ephemeral one-shot hook container.
///
/// Uses `slip.hook_app` instead of `slip.app` so `list_by_label("slip.app", ..)`
/// in status and log handlers never mistakes a running hook for the app container.
fn oneshot_container_labels(spec: &OneShotSpec) -> HashMap<String, String> {
    HashMap::from([
        ("slip.managed".to_string(), "true".to_string()),
        ("slip.hook_app".to_string(), spec.app_name.clone()),
        ("slip.tag".to_string(), spec.tag.clone()),
        ("slip.hook".to_string(), spec.hook_name.clone()),
    ])
}

/// Run a one-shot container via the Bollard Docker-compatible API.
///
/// Shared by `DockerClient` and `PodmanBackend`. Always stops and removes the
/// container on success, failure, error, or timeout.
pub(crate) async fn run_oneshot_bollard(
    docker: &Docker,
    backend_name: &str,
    spec: &OneShotSpec,
) -> Result<OneShotResult, RuntimeError> {
    let safe_tag: String = spec
        .tag
        .chars()
        .take(12)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let suffix = container_suffix();
    let container_name = format!(
        "slip-hook-{}-{}-{}-{}",
        spec.app_name, spec.hook_name, safe_tag, suffix
    );
    let image_ref = app_image_ref(&spec.image, &spec.tag);

    info!(
        backend = backend_name,
        container_name,
        app = %spec.app_name,
        hook = %spec.hook_name,
        image = %image_ref,
        "creating one-shot hook container"
    );

    let labels = oneshot_container_labels(spec);
    let memory = parse_memory_limit(&spec.resources.memory);
    let nano_cpus = parse_cpu_limit(&spec.resources.cpus);

    let mounts: Option<Vec<Mount>> = if spec.volumes.is_empty() {
        None
    } else {
        Some(
            spec.volumes
                .iter()
                .map(|v| Mount {
                    typ: Some(MountTypeEnum::BIND),
                    source: Some(v.host_path.clone()),
                    target: Some(v.mount_path.clone()),
                    read_only: Some(v.read_only),
                    bind_options: Some(MountBindOptions {
                        propagation: Some(MountBindOptionsPropagationEnum::RPRIVATE),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .collect(),
        )
    };

    let host_config = HostConfig {
        port_bindings: None,
        network_mode: Some(spec.network.clone()),
        memory,
        nano_cpus,
        mounts,
        restart_policy: None,
        ..Default::default()
    };

    let config: Config<String> = Config {
        image: Some(image_ref),
        cmd: Some(spec.command.clone()),
        env: Some(spec.env_vars.clone()),
        labels: Some(labels),
        host_config: Some(host_config),
        ..Default::default()
    };

    let create_opts = CreateContainerOptions {
        name: container_name,
        platform: None::<String>,
    };

    let response = docker
        .create_container(Some(create_opts), config)
        .await
        .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;
    let container_id = response.id;

    // Publish the container ID before starting so an outer deploy timeout can
    // clean it up even if this future is cancelled mid-flight.
    if let Some(ref slot) = spec.container_id_slot
        && let Ok(mut guard) = slot.lock()
    {
        *guard = Some(container_id.clone());
    }

    let clear_slot = || {
        if let Some(ref slot) = spec.container_id_slot
            && let Ok(mut guard) = slot.lock()
        {
            *guard = None;
        }
    };

    if let Err(e) = docker
        .start_container(&container_id, None::<StartContainerOptions<String>>)
        .await
    {
        if let Err(ce) = stop_and_remove_bollard(docker, &container_id, true).await {
            warn!(backend = backend_name, container_id, error = %ce, "hook container cleanup failed");
        }
        clear_slot();
        return Err(RuntimeError::ContainerError(e.to_string()));
    }

    let wait_fut = async {
        let mut wait_stream = docker.wait_container(
            &container_id,
            Some(WaitContainerOptions {
                condition: "not-running",
            }),
        );
        match wait_stream.next().await {
            Some(Ok(resp)) => Ok(resp.status_code),
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => Ok(code),
            Some(Err(e)) => Err(RuntimeError::ContainerError(e.to_string())),
            None => {
                let inspect = docker
                    .inspect_container(&container_id, None)
                    .await
                    .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;
                Ok(inspect.state.and_then(|s| s.exit_code).unwrap_or(-1))
            }
        }
    };

    let outcome = match tokio::time::timeout(spec.timeout, wait_fut).await {
        Ok(Ok(0)) => Ok(OneShotResult::Succeeded),
        Ok(Ok(exit_code)) => Ok(OneShotResult::Failed { exit_code }),
        Ok(Err(e)) => Err(e),
        Err(_elapsed) => Ok(OneShotResult::TimedOut {
            duration: spec.timeout,
        }),
    };

    if let Err(ce) = stop_and_remove_bollard(docker, &container_id, true).await {
        warn!(backend = backend_name, container_id, error = %ce, "hook container cleanup failed");
    }
    clear_slot();
    outcome
}

// ─── Helper functions ─────────────────────────────────────────────────────────

/// Split a `timestamps(true)` log line into `(parsed_timestamp, rest_of_line)`.
///
/// bollard prefixes each log line with an RFC 3339 timestamp followed by a
/// single space, e.g. `"2026-07-11T15:30:00.123456789Z hello world\n"`. This
/// helper splits on the first space; if no space is found (no timestamp
/// prefix), returns `(None, full_line)`.
///
/// This is shared by the Docker and Podman `container_logs` implementations
/// since both use the bollard Docker-compatible API with `timestamps(true)`.
pub(crate) fn parse_timestamped(raw: &[u8]) -> (Option<chrono::DateTime<chrono::Utc>>, String) {
    let text = String::from_utf8_lossy(raw);
    // Trim only the trailing newline for a clean log line; the timestamp is
    // at the start and separated by a single space.
    let trimmed = text.trim_end_matches(['\n', '\r']);
    match trimmed.split_once(' ') {
        Some((ts_str, rest)) => {
            let ts = chrono::DateTime::parse_from_rfc3339(ts_str)
                .ok()
                .map(|dt| dt.with_timezone(&chrono::Utc));
            if ts.is_some() {
                (ts, rest.to_string())
            } else {
                // Timestamp prefix unparseable — return the whole line, no ts.
                (None, trimmed.to_string())
            }
        }
        None => (None, trimmed.to_string()),
    }
}

/// Parse a human-readable memory limit string (e.g. `"512m"`, `"1g"`, `"256k"`)
/// into a byte count suitable for Docker's `HostConfig.memory` field.
///
/// Returns `None` if `memory` is `None` or the string cannot be parsed.
pub fn parse_memory_limit(memory: &Option<String>) -> Option<i64> {
    let s = memory.as_deref()?.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }

    let (num_part, multiplier): (&str, i64) = if let Some(rest) = s.strip_suffix('g') {
        (rest, 1024 * 1024 * 1024)
    } else if let Some(rest) = s.strip_suffix("gb") {
        (rest, 1024 * 1024 * 1024)
    } else if let Some(rest) = s.strip_suffix('m') {
        (rest, 1024 * 1024)
    } else if let Some(rest) = s.strip_suffix("mb") {
        (rest, 1024 * 1024)
    } else if let Some(rest) = s.strip_suffix('k') {
        (rest, 1024)
    } else if let Some(rest) = s.strip_suffix("kb") {
        (rest, 1024)
    } else {
        // Bare number — treat as bytes
        (&s, 1)
    };

    let n: i64 = num_part.trim().parse().ok()?;
    Some(n * multiplier)
}

/// Parse a CPU limit string (e.g. `"1.0"`, `"0.5"`) into NanoCPUs
/// (value × 10⁹) suitable for Docker's `HostConfig.nano_cpus` field.
///
/// Returns `None` if `cpus` is `None` or the string cannot be parsed.
pub fn parse_cpu_limit(cpus: &Option<String>) -> Option<i64> {
    let s = cpus.as_deref()?.trim();
    if s.is_empty() {
        return None;
    }
    let n: f64 = s.parse().ok()?;
    #[allow(clippy::cast_possible_truncation)]
    Some((n * 1e9) as i64)
}

/// Extract the host port Docker assigned for `container_port/tcp` from an
/// [`ContainerInspectResponse`].
pub(crate) fn extract_host_port(
    info: &ContainerInspectResponse,
    container_port: u16,
) -> Result<u16, DockerError> {
    let key = format!("{container_port}/tcp");

    let bindings = info
        .network_settings
        .as_ref()
        .and_then(|ns| ns.ports.as_ref())
        .and_then(|ports| ports.get(&key))
        .and_then(|v| v.as_ref())
        .ok_or(DockerError::NoPortAssigned)?;

    let host_port_str = bindings
        .first()
        .and_then(|b| b.host_port.as_deref())
        .ok_or(DockerError::NoPortAssigned)?;

    host_port_str
        .parse::<u16>()
        .map_err(|_| DockerError::NoPortAssigned)
}

async fn inspect_owned_app(
    client: &Docker,
    id: &str,
    app: &str,
    tag: &str,
) -> Result<Option<ContainerInspectResponse>, RuntimeError> {
    if id.len() != 64
        || !id.bytes().all(|b| b.is_ascii_hexdigit())
        || app.is_empty()
        || tag.is_empty()
    {
        return Err(RuntimeError::ContainerError(
            "invalid deployment identity".into(),
        ));
    }
    let info = match client.inspect_container(id, None).await {
        Ok(info) => info,
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => return Ok(None),
        Err(e) => return Err(RuntimeError::ContainerError(e.to_string())),
    };
    let labels = info
        .config
        .as_ref()
        .and_then(|c| c.labels.as_ref())
        .ok_or_else(|| RuntimeError::ContainerError("missing deployment labels".into()))?;
    if info.id.as_deref() != Some(id)
        || labels.get("slip.managed").map(String::as_str) != Some("true")
        || labels.get("slip.app").map(String::as_str) != Some(app)
        || labels.get("slip.tag").map(String::as_str) != Some(tag)
        || labels.contains_key("slip.hook")
    {
        return Err(RuntimeError::ContainerError(
            "deployment ownership mismatch".into(),
        ));
    }
    Ok(Some(info))
}

pub(crate) fn container_suffix() -> String {
    // The first ten ULID characters encode time, not randomness.
    ulid::Ulid::new().to_string()[18..].to_owned()
}

pub(crate) async fn running_image_id_bollard(
    client: &Docker,
    id: &str,
    app: &str,
    tag: &str,
    podman: bool,
) -> Result<String, RuntimeError> {
    use bollard::models::ContainerStateStatusEnum::RUNNING;

    let info = inspect_owned_app(client, id, app, tag)
        .await?
        .ok_or_else(|| RuntimeError::ContainerError("deployment container missing".into()))?;
    if !app_is_running(&info)
        || !info.state.is_some_and(|state| {
            state.status == Some(RUNNING) && state.paused != Some(true) && state.dead != Some(true)
        })
    {
        return Err(RuntimeError::ContainerError(
            "deployment is not running".into(),
        ));
    }
    let mut image = info.image.unwrap_or_default();
    if podman && image.len() == 64 {
        image.insert_str(0, "sha256:");
    }
    if !is_image_id(&image) {
        return Err(RuntimeError::ContainerError(
            "invalid deployment image ID".into(),
        ));
    }
    Ok(image)
}

pub(crate) async fn inspect_app_bollard(
    client: &Docker,
    id: &str,
    app: &str,
    tag: &str,
    podman: bool,
) -> Result<crate::runtime::AppInspection, RuntimeError> {
    use crate::runtime::AppInspection;
    use bollard::models::ContainerStateStatusEnum::{CREATED, EXITED, RUNNING};

    let Some(info) = inspect_owned_app(client, id, app, tag).await? else {
        return Ok(AppInspection::Missing);
    };
    let state = info.state.unwrap_or_default();
    match (state.status, state.running) {
        (Some(EXITED), Some(false)) => Ok(AppInspection::Stopped),
        // After a reboot Podman may reset previously running containers to
        // created. A never-started container has a missing or zero StartedAt.
        (Some(CREATED), Some(false))
            if podman
                && state
                    .started_at
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .is_some_and(|t| t.timestamp() > 0 && t <= chrono::Utc::now()) =>
        {
            Ok(AppInspection::Stopped)
        }
        (Some(RUNNING), Some(true)) => {
            // The effective container port may have come from the image's slip.toml.
            let ports = info
                .network_settings
                .and_then(|n| n.ports)
                .unwrap_or_default();
            let mut bindings = ports
                .into_iter()
                .filter(|(key, _)| key.ends_with("/tcp"))
                .flat_map(|(_, values)| values.unwrap_or_default());
            let port = match (bindings.next(), bindings.next()) {
                (Some(binding), None) if binding.host_ip.as_deref() == Some("127.0.0.1") => binding
                    .host_port
                    .and_then(|p| p.parse().ok())
                    .filter(|p| *p != 0),
                _ => None,
            };
            Ok(AppInspection::Running(port))
        }
        _ => Err(RuntimeError::ContainerError(
            "unavailable or unknown container state".into(),
        )),
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn opt(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    #[tokio::test]
    async fn running_image_id_requires_owned_running_container_and_immutable_image() {
        use serde_json::json;

        let id = "a".repeat(64);
        let image = format!("sha256:{}", "b".repeat(64));
        let valid = json!({
            "Id": id, "Image": image,
            "State": {"Running":true,"Status":"running"},
            "Config": {"Image":"example:latest","Labels":{
                "slip.managed":"true","slip.app":"jobs","slip.tag":"v1"
            }}
        });
        let response = std::sync::Arc::new(std::sync::Mutex::new(valid.clone()));
        let body = response.clone();
        let router = axum::Router::new().fallback(move || {
            let snapshot = body.lock().unwrap().clone();
            async move { axum::Json(snapshot) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let docker = DockerClient::new_with_url(&url).unwrap();
        let podman = crate::PodmanBackend::mock_http(&url);
        for runtime in [&docker as &dyn RuntimeBackend, &podman] {
            assert_eq!(
                runtime.running_image_id(&id, "jobs", "v1").await.unwrap(),
                image
            );
            assert!(runtime.pull_image(&image, "v1", None).await.is_err());
            for (container, app, tag) in [
                (&id[..12], "jobs", "v1"),
                (&id, "other", "v1"),
                (&id, "jobs", "v2"),
            ] {
                assert!(runtime.running_image_id(container, app, tag).await.is_err());
            }
        }
        let mut hook = valid["Config"]["Labels"].clone();
        hook["slip.hook"] = json!("pre_swap");
        for (field, value) in [
            ("/Id", json!("c".repeat(64))),
            ("/State/Running", json!(false)),
            ("/State/Status", json!("exited")),
            ("/Config/Labels", hook),
            ("/Config/Labels/slip.managed", json!("false")),
            ("/Image", json!(null)),
            ("/Image", json!("example:latest")),
            ("/Image", json!(format!("sha256:{}", "B".repeat(64)))),
            ("/Image", json!(&image[..70])),
            ("/Image", json!(format!("{image}0"))),
            ("/Image", json!(format!("sha256:{}", "g".repeat(64)))),
        ] {
            let mut invalid = valid.clone();
            *invalid.pointer_mut(field).unwrap() = value;
            *response.lock().unwrap() = invalid;
            assert!(
                podman.running_image_id(&id, "jobs", "v1").await.is_err(),
                "{field}"
            );
        }
        *response.lock().unwrap() = valid;
        response.lock().unwrap()["Image"] = json!("b".repeat(64));
        assert!(docker.running_image_id(&id, "jobs", "v1").await.is_err());
        assert_eq!(
            podman.running_image_id(&id, "jobs", "v1").await.unwrap(),
            image
        );
        server.abort();
    }

    // ── parse_memory_limit ───────────────────────────────────────────────────

    #[test]
    fn memory_none() {
        assert_eq!(parse_memory_limit(&None), None);
    }

    #[test]
    fn memory_megabytes_lowercase() {
        assert_eq!(parse_memory_limit(&opt("512m")), Some(512 * 1024 * 1024));
    }

    #[test]
    fn memory_megabytes_uppercase() {
        assert_eq!(parse_memory_limit(&opt("256M")), Some(256 * 1024 * 1024));
    }

    #[test]
    fn memory_gigabytes() {
        assert_eq!(parse_memory_limit(&opt("2g")), Some(2 * 1024 * 1024 * 1024));
    }

    #[test]
    fn memory_gigabytes_suffix_gb() {
        assert_eq!(parse_memory_limit(&opt("1gb")), Some(1024 * 1024 * 1024));
    }

    #[test]
    fn memory_kilobytes() {
        assert_eq!(parse_memory_limit(&opt("1024k")), Some(1024 * 1024));
    }

    #[test]
    fn memory_bare_bytes() {
        assert_eq!(parse_memory_limit(&opt("1048576")), Some(1_048_576));
    }

    #[test]
    fn memory_invalid() {
        assert_eq!(parse_memory_limit(&opt("notanumber")), None);
    }

    #[test]
    fn memory_empty_string() {
        assert_eq!(parse_memory_limit(&opt("")), None);
    }

    // ── parse_cpu_limit ──────────────────────────────────────────────────────

    #[test]
    fn cpu_none() {
        assert_eq!(parse_cpu_limit(&None), None);
    }

    #[test]
    fn cpu_one_core() {
        assert_eq!(parse_cpu_limit(&opt("1.0")), Some(1_000_000_000));
    }

    #[test]
    fn cpu_half_core() {
        assert_eq!(parse_cpu_limit(&opt("0.5")), Some(500_000_000));
    }

    #[test]
    fn cpu_two_cores() {
        assert_eq!(parse_cpu_limit(&opt("2")), Some(2_000_000_000));
    }

    #[test]
    fn cpu_quarter_core() {
        assert_eq!(parse_cpu_limit(&opt("0.25")), Some(250_000_000));
    }

    #[test]
    fn cpu_invalid() {
        assert_eq!(parse_cpu_limit(&opt("half")), None);
    }

    #[test]
    fn cpu_empty_string() {
        assert_eq!(parse_cpu_limit(&opt("")), None);
    }

    // ── parse_timestamped ──────────────────────────────────────────────────────

    #[test]
    fn parse_timestamped_with_rfc3339_prefix() {
        let raw = b"2026-07-11T15:30:00.123456789Z hello world\n";
        let (ts, line) = parse_timestamped(raw);
        assert!(ts.is_some(), "timestamp should parse");
        assert_eq!(line, "hello world");
        let ts = ts.unwrap();
        assert_eq!(ts.timestamp(), 1_783_783_800);
    }

    #[test]
    fn parse_timestamped_no_newline() {
        let raw = b"2026-07-11T15:30:00Z hello world";
        let (ts, line) = parse_timestamped(raw);
        assert!(ts.is_some());
        assert_eq!(line, "hello world");
    }

    #[test]
    fn parse_timestamped_multiline_log() {
        // Multi-line stack traces arrive as a single LogOutput message with
        // embedded newlines after the timestamp prefix.
        let raw = b"2026-07-11T15:30:00Z Error: something failed\n  at foo() line 42\n";
        let (ts, line) = parse_timestamped(raw);
        assert!(ts.is_some());
        assert_eq!(line, "Error: something failed\n  at foo() line 42");
    }

    #[test]
    fn parse_timestamped_no_timestamp_returns_full_line() {
        // When timestamps(true) somehow isn't set, there's no space prefix.
        let raw = b"just a log line\n";
        let (ts, line) = parse_timestamped(raw);
        assert!(ts.is_none(), "no timestamp prefix -> None");
        assert_eq!(line, "just a log line");
    }

    #[test]
    fn parse_timestamped_invalid_timestamp_returns_full_line() {
        // Garbage where the timestamp should be — keep the whole line.
        let raw = b"garbage hello world\n";
        let (ts, line) = parse_timestamped(raw);
        assert!(ts.is_none());
        assert_eq!(line, "garbage hello world");
    }

    #[test]
    fn parse_timestamped_empty_message() {
        let raw = b"";
        let (ts, line) = parse_timestamped(raw);
        assert!(ts.is_none());
        assert_eq!(line, "");
    }

    #[test]
    fn parse_timestamped_only_timestamp() {
        let raw = b"2026-07-11T15:30:00Z\n";
        let (ts, line) = parse_timestamped(raw);
        assert!(ts.is_none(), "no space separator -> no timestamp");
        assert_eq!(line, "2026-07-11T15:30:00Z");
    }

    #[test]
    fn oneshot_labels_avoid_slip_app_collision() {
        let spec = OneShotSpec {
            app_name: "myapp".to_string(),
            hook_name: "pre_swap".to_string(),
            image: "ghcr.io/org/myapp".to_string(),
            tag: "v1.0.0".to_string(),
            command: vec!["./migrate".to_string()],
            env_vars: vec![],
            network: "slip".to_string(),
            resources: slip_config::config::ResourceConfig::default(),
            volumes: vec![],
            timeout: std::time::Duration::from_secs(60),
            container_id_slot: None,
        };
        let labels = oneshot_container_labels(&spec);
        assert!(
            !labels.contains_key("slip.app"),
            "hook container must not carry slip.app label: {labels:?}"
        );
        assert_eq!(
            labels.get("slip.hook_app").map(String::as_str),
            Some("myapp")
        );
        assert_eq!(labels.get("slip.managed").map(String::as_str), Some("true"));
        assert_eq!(
            labels.get("slip.hook").map(String::as_str),
            Some("pre_swap")
        );
        assert_eq!(labels.get("slip.tag").map(String::as_str), Some("v1.0.0"));
    }

    // ── Shared Bollard container config builder tests ────────────────────────

    #[test]
    fn worker_rejects_restart_backoff_and_restarted_processes() {
        let mut info = ContainerInspectResponse {
            state: Some(bollard::models::ContainerState {
                running: Some(true),
                restarting: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!app_is_running(&info));
        assert!(!worker_started_cleanly(&info));
        info.state.as_mut().unwrap().restarting = Some(false);
        info.restart_count = Some(1);
        assert!(app_is_running(&info));
        assert!(!worker_started_cleanly(&info));
        info.restart_count = Some(0);
        assert!(worker_started_cleanly(&info));
    }

    #[test]
    fn podman_tmpfs_never_substitutes_different_ownership() {
        for options in ["uid=1", "gid=2", "uid=1,gid=3", "uid=1,uid=1,gid=2"] {
            assert!(podman_tmpfs_options(options, Some("1:2")).is_err());
        }
        assert!(podman_tmpfs_options("uid=1,gid=2", None).is_err());
        assert_eq!(podman_tmpfs_options("rw,nodev", None).unwrap(), "rw,nodev");
    }

    #[test]
    fn build_app_container_config_applies_hardening_defaults_and_runtime_diff() {
        let env_vars = vec!["NODE_ENV=production".to_string()];
        let resources = slip_config::config::ResourceConfig {
            memory: Some("256m".to_string()),
            cpus: Some("0.5".to_string()),
            pids_limit: Some(64),
        };
        let security = slip_config::config::AppSecurityConfig {
            user: Some("1000:1000".to_string()),
            read_only: true,
            no_new_privileges: true,
            cap_drop: vec!["ALL".to_string()],
            tmpfs: vec![
                "/tmp:rw,nosuid,nodev,size=128m,uid=1000,gid=1000".to_string(),
                "/run".to_string(),
            ],
        };
        let cmd = vec!["node".to_string(), "dist/jobs.cjs".to_string()];

        let make_opts = |restart_unless_stopped| ContainerStartOptions {
            app_name: "jobs",
            image: "ghcr.io/org/jobs",
            tag: "v1",
            container_port: 3000,
            env_vars: &env_vars,
            network: "slip",
            resources: &resources,
            volumes: &[],
            security: &security,
            command: Some(&cmd),
            restart_unless_stopped,
        };

        // Docker production container: unless-stopped + json-file log rotation + hardening.
        let (name, docker_cfg) = build_app_container_config(&make_opts(true), true).unwrap();
        assert_eq!(docker_cfg.image.as_deref(), Some("ghcr.io/org/jobs:v1"));
        let image = format!("sha256:{}", "a0".repeat(32));
        let pinned = ContainerStartOptions {
            image: &image,
            ..make_opts(true)
        };
        for is_docker in [true, false] {
            let (replacement, cfg) = build_app_container_config(&pinned, is_docker).unwrap();
            assert_ne!(
                replacement, name,
                "same-tag redeploy must coexist with the original"
            );
            assert_eq!(cfg.image.as_deref(), Some(image.as_str()));
            assert_eq!(cfg.labels.unwrap()["slip.tag"], "v1");
        }
        assert!(name.starts_with("slip-jobs-v1-"));
        assert_eq!(docker_cfg.user.as_deref(), Some("1000:1000"));
        assert_eq!(docker_cfg.cmd.as_deref(), Some(cmd.as_slice()));

        let hc = docker_cfg.host_config.as_ref().unwrap();
        assert_eq!(
            hc.restart_policy.as_ref().and_then(|r| r.name),
            Some(RestartPolicyNameEnum::UNLESS_STOPPED)
        );
        assert_eq!(hc.readonly_rootfs, Some(true));
        assert_eq!(
            hc.security_opt.as_deref(),
            Some(&["no-new-privileges:true".to_string()][..])
        );
        assert_eq!(hc.cap_drop.as_deref(), Some(&["ALL".to_string()][..]));
        assert_eq!(hc.pids_limit, Some(64));
        let tmpfs = hc.tmpfs.as_ref().unwrap();
        assert_eq!(
            tmpfs.get("/tmp").map(String::as_str),
            Some("rw,nosuid,nodev,size=128m,uid=1000,gid=1000")
        );
        assert_eq!(tmpfs.get("/run").map(String::as_str), Some(""));
        let log_cfg = hc.log_config.as_ref().unwrap();
        assert_eq!(log_cfg.typ.as_deref(), Some("json-file"));
        let log_opts = log_cfg.config.as_ref().unwrap();
        assert_eq!(log_opts.get("max-size").map(String::as_str), Some("10m"));
        assert_eq!(log_opts.get("max-file").map(String::as_str), Some("3"));

        // Podman production container: identical hardening + unless-stopped, default log driver.
        let (_, podman_cfg) = build_app_container_config(&make_opts(true), false).unwrap();
        let podman_hc = podman_cfg.host_config.as_ref().unwrap();
        assert_eq!(
            podman_hc.restart_policy.as_ref().and_then(|r| r.name),
            Some(RestartPolicyNameEnum::UNLESS_STOPPED)
        );
        assert!(podman_hc.log_config.is_none());
        assert_eq!(
            podman_hc.tmpfs.as_ref().unwrap()["/tmp"],
            "rw,nosuid,nodev,size=128m,U"
        );
        assert_eq!(podman_hc.readonly_rootfs, Some(true));
        assert_eq!(podman_hc.pids_limit, Some(64));
        assert_eq!(podman_cfg.user.as_deref(), Some("1000:1000"));
        assert_eq!(podman_cfg.cmd.as_deref(), Some(cmd.as_slice()));

        // Preview container: restart_policy = no, hardening still enforced.
        let (_, preview_cfg) = build_app_container_config(&make_opts(false), true).unwrap();
        let preview_hc = preview_cfg.host_config.as_ref().unwrap();
        assert_eq!(
            preview_hc.restart_policy.as_ref().and_then(|r| r.name),
            Some(RestartPolicyNameEnum::NO)
        );
        assert_eq!(preview_hc.readonly_rootfs, Some(true));
    }

    #[test]
    fn build_app_container_config_fails_closed_on_invalid_input() {
        let bad_resources = slip_config::config::ResourceConfig {
            pids_limit: Some(0),
            ..Default::default()
        };
        let opts = ContainerStartOptions {
            app_name: "bad",
            image: "alpine",
            tag: "latest",
            container_port: 0,
            env_vars: &[],
            network: "slip",
            resources: &bad_resources,
            volumes: &[],
            security: &slip_config::config::AppSecurityConfig::default(),
            command: None,
            restart_unless_stopped: true,
        };
        assert!(build_app_container_config(&opts, true).is_err());
    }
}
