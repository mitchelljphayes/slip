//! Podman backend — container and pod operations via Podman.
//!
//! Single container operations use the Docker-compatible socket API via `bollard`.
//! Pod operations use the `podman` CLI (`podman kube play`, `podman port`) since
//! the Docker-compat API doesn't support Kubernetes pod manifests.

use std::collections::HashMap;
use std::path::Path;
use std::pin::Pin;

use bollard::Docker;
use bollard::auth::DockerCredentials;
use bollard::container::{
    Config, CreateContainerOptions, ListContainersOptions, LogOutput, LogsOptions,
    NetworkingConfig, RemoveContainerOptions, StartContainerOptions, StopContainerOptions,
};
use bollard::image::CreateImageOptions;
use bollard::models::{
    EndpointSettings, HostConfig, Mount, MountBindOptions, MountBindOptionsPropagationEnum,
    MountTypeEnum, PortBinding,
};
use bollard::network::CreateNetworkOptions;
use futures_util::StreamExt;
use tracing::{debug, info, warn};

use crate::config::ResourceConfig;
use crate::docker::{
    extract_file_from_tar, extract_host_port, parse_cpu_limit, parse_memory_limit,
    parse_timestamped, run_oneshot_bollard,
};
use crate::error::RuntimeError;
use crate::runtime::{
    ContainerInfo, LogStream, LogStreamItem, OneShotResult, OneShotSpec, PodInfo,
    RegistryCredentials, RuntimeBackend,
};

/// Podman container runtime backend.
///
/// Single container operations use the Docker-compatible socket API via `bollard`.
/// Pod operations shell out to the `podman` CLI binary.
pub struct PodmanBackend {
    client: Docker,
    /// Path to the `podman` CLI binary (default: `"podman"`).
    podman_path: String,
    /// The connected socket path (for rootful verification).
    socket_path: String,
}

impl PodmanBackend {
    #[cfg(test)]
    pub(crate) fn mock_http(url: &str) -> Self {
        Self {
            client: Docker::connect_with_http(url, 5, bollard::API_DEFAULT_VERSION).unwrap(),
            podman_path: String::new(),
            socket_path: String::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_mock_cli(mut self, path: &Path) -> Self {
        self.podman_path = path.display().to_string();
        self
    }

    /// Connect to the Podman socket.
    ///
    /// Tries these paths in order:
    /// 1. `$XDG_RUNTIME_DIR/podman/podman.sock`
    /// 2. `/run/podman/podman.sock`
    /// 3. `/var/run/podman/podman.sock`
    pub fn new() -> Result<Self, RuntimeError> {
        let socket_path = Self::find_socket()
            .ok_or_else(|| RuntimeError::Connection("Podman socket not found".to_string()))?;

        let url = format!("unix://{socket_path}");
        let client = Docker::connect_with_unix(&url, 120, bollard::API_DEFAULT_VERSION)
            .map_err(|e| RuntimeError::Connection(format!("failed to connect to Podman: {e}")))?;

        let podman_path =
            std::env::var("SLIP_PODMAN_PATH").unwrap_or_else(|_| "podman".to_string());

        Ok(Self {
            client,
            podman_path,
            socket_path,
        })
    }

    fn find_socket() -> Option<String> {
        // Check XDG_RUNTIME_DIR first (rootless Podman)
        if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
            let path = format!("{xdg}/podman/podman.sock");
            if std::path::Path::new(&path).exists() {
                return Some(path);
            }
        }

        // Check common system paths (rootful Podman)
        for path in &["/run/podman/podman.sock", "/var/run/podman/podman.sock"] {
            if std::path::Path::new(path).exists() {
                return Some(path.to_string());
            }
        }

        None
    }

    /// Query the container ID and EffectiveCaps from the Podman native
    /// CLI, bound to the same socket as the Bollard client. Fail-closed:
    /// any error returns `Err`, never an empty or fabricated result.
    ///
    /// The `--url` flag binds the CLI to the exact socket path that
    /// `PodmanBackend::new` selected and that the Bollard client uses.
    /// This prevents the CLI from connecting to a different engine.
    ///
    /// The Go template emits both the container ID and EffectiveCaps in
    /// a parseable format. The native ID must match the requested ID
    /// before the caps are accepted.
    ///
    /// Bounded: `kill_on_drop(true)`, 10s timeout, stdout capped at
    /// 4096 bytes, stderr discarded via `Stdio::null()`.
    async fn native_inspect_id_and_caps(
        &self,
        container_id: &str,
    ) -> Result<(String, Vec<String>), RuntimeError> {
        // Static argv, no shell. --url binds to the same socket as Bollard.
        // Go format emits: ID<newline>[CAP_CHOWN CAP_DAC_OVERRIDE ...]
        let url = format!("unix://{}", self.socket_path);
        let mut cmd = tokio::process::Command::new(&self.podman_path);
        cmd.arg("--url").arg(&url);
        cmd.args([
            "inspect",
            "--type",
            "container",
            "--format",
            "{{.Id}}\n{{.EffectiveCaps}}",
        ]);
        cmd.arg(container_id);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::null());
        cmd.kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| {
            RuntimeError::ContainerError(format!("native inspect: failed to spawn podman: {e}"))
        })?;

        let stdout = child.stdout.take().ok_or_else(|| {
            RuntimeError::ContainerError("native inspect: no stdout pipe".to_string())
        })?;

        const MAX_OUTPUT: usize = 4096;
        const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

        let read_fut = async {
            use tokio::io::AsyncReadExt;
            let mut buf = Vec::with_capacity(256);
            let mut reader = stdout;
            let mut chunk = [0u8; 256];
            loop {
                let n = reader.read(&mut chunk).await.map_err(|e| {
                    RuntimeError::ContainerError(format!("native inspect: read error: {e}"))
                })?;
                if n == 0 {
                    break;
                }
                if buf.len() + n > MAX_OUTPUT {
                    return Err(RuntimeError::ContainerError(format!(
                        "native inspect: stdout exceeded {MAX_OUTPUT} bytes (truncated)"
                    )));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok(buf)
        };

        let (read_result, wait_result) = tokio::join!(
            tokio::time::timeout(TIMEOUT, read_fut),
            tokio::time::timeout(TIMEOUT, child.wait()),
        );

        let buf = read_result.map_err(|_| {
            RuntimeError::ContainerError("native inspect: timed out reading stdout".to_string())
        })??;

        let status = wait_result
            .map_err(|_| {
                RuntimeError::ContainerError(
                    "native inspect: timed out waiting for exit".to_string(),
                )
            })?
            .map_err(|e| {
                RuntimeError::ContainerError(format!("native inspect: wait error: {e}"))
            })?;

        if !status.success() {
            return Err(RuntimeError::ContainerError(format!(
                "native inspect: podman exited with code {}",
                status.code().unwrap_or(-1)
            )));
        }

        if buf.is_empty() {
            return Err(RuntimeError::ContainerError(
                "native inspect: empty output".to_string(),
            ));
        }

        let output = String::from_utf8(buf).map_err(|e| {
            RuntimeError::ContainerError(format!("native inspect: non-UTF8 output: {e}"))
        })?;

        // Parse: first line is the container ID, second line is the caps.
        let mut lines = output.lines();
        let native_id = lines
            .next()
            .ok_or_else(|| {
                RuntimeError::ContainerError("native inspect: missing ID line".to_string())
            })?
            .trim()
            .to_string();

        if native_id.len() != 64
            || !native_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(RuntimeError::ContainerError(format!(
                "native inspect: malformed container ID (len={})",
                native_id.len()
            )));
        }

        if native_id != container_id {
            return Err(RuntimeError::ContainerError(format!(
                "native inspect: container ID mismatch (got {native_id}, expected {container_id})"
            )));
        }

        let caps_line = lines.next().ok_or_else(|| {
            RuntimeError::ContainerError("native inspect: missing caps line".to_string())
        })?;

        let caps: Vec<String> = caps_line
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();

        if caps.is_empty() {
            return Err(RuntimeError::ContainerError(
                "native inspect: no capabilities parsed from output".to_string(),
            ));
        }

        for c in &caps {
            if !c.starts_with("CAP_")
                || !c[4..]
                    .chars()
                    .all(|ch| ch.is_ascii_uppercase() || ch == '_')
            {
                return Err(RuntimeError::ContainerError(format!(
                    "native inspect: malformed capability name: '{c}'"
                )));
            }
        }

        Ok((native_id, caps))
    }
}

impl RuntimeBackend for PodmanBackend {
    fn name(&self) -> &str {
        "podman"
    }

    fn ping(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + '_>> {
        Box::pin(async {
            self.client
                .ping()
                .await
                .map(|_| ())
                .map_err(|e| RuntimeError::Connection(e.to_string()))
        })
    }

    fn ensure_network<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            match self
                .client
                .inspect_network(
                    name,
                    None::<bollard::network::InspectNetworkOptions<String>>,
                )
                .await
            {
                Ok(_) => {
                    debug!(name, "podman network already exists");
                    return Ok(());
                }
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {}
                Err(e) => {
                    return Err(RuntimeError::NetworkError(e.to_string()));
                }
            }

            info!(name, "creating podman network");
            self.client
                .create_network(CreateNetworkOptions {
                    name,
                    driver: "bridge",
                    check_duplicate: true,
                    attachable: true,
                    ..Default::default()
                })
                .await
                .map_err(|e| RuntimeError::NetworkError(e.to_string()))?;

            info!(name, "podman network created");
            Ok(())
        })
    }

    fn pull_image<'a>(
        &'a self,
        image: &'a str,
        tag: &'a str,
        credentials: Option<RegistryCredentials>,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            info!(image, tag, "pulling image (podman)");

            let creds = credentials.map(|c| DockerCredentials {
                username: Some(c.username),
                password: Some(c.password),
                ..Default::default()
            });

            let options = Some(CreateImageOptions {
                from_image: image,
                tag,
                ..Default::default()
            });

            let mut stream = self.client.create_image(options, None, creds);

            while let Some(item) = stream.next().await {
                match item {
                    Ok(info) => {
                        if let Some(status) = &info.status {
                            debug!(status, "pull progress");
                        }
                        if let Some(err) = info.error {
                            return Err(RuntimeError::PullFailed(err));
                        }
                    }
                    Err(e) => return Err(RuntimeError::PullFailed(e.to_string())),
                }
            }

            info!(image, tag, "image pulled successfully (podman)");
            Ok(())
        })
    }

    fn create_and_start<'a>(
        &'a self,
        app_name: &'a str,
        image: &'a str,
        tag: &'a str,
        container_port: u16,
        env_vars: Vec<String>,
        network: &'a str,
        resources: &'a ResourceConfig,
        volumes: &'a [crate::merge::MergedVolume],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(String, u16), RuntimeError>> + Send + 'a>>
    {
        let volumes = volumes.to_vec();
        Box::pin(async move {
            let tag_prefix = if tag.len() >= 12 { &tag[..12] } else { tag };
            let suffix = &ulid::Ulid::new().to_string()[..8];
            let container_name = format!("slip-{app_name}-{tag_prefix}-{suffix}");

            info!(container_name, image, tag, "creating container (podman)");

            // Port bindings: container_port/tcp → 127.0.0.1 with ephemeral host port
            // When container_port is 0 (worker apps), skip port binding entirely.
            let port_bindings: Option<HashMap<String, Option<Vec<PortBinding>>>> =
                if container_port == 0 {
                    None
                } else {
                    let port_key = format!("{container_port}/tcp");
                    let mut bindings: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
                    bindings.insert(
                        port_key.clone(),
                        Some(vec![PortBinding {
                            host_ip: Some("127.0.0.1".to_string()),
                            host_port: None,
                        }]),
                    );
                    Some(bindings)
                };

            let mut labels: HashMap<String, String> = HashMap::new();
            labels.insert("slip.app".to_string(), app_name.to_string());
            labels.insert("slip.tag".to_string(), tag.to_string());
            labels.insert("slip.managed".to_string(), "true".to_string());

            let memory = parse_memory_limit(&resources.memory);
            let nano_cpus = parse_cpu_limit(&resources.cpus);

            // Volume mounts (structured Mount API, not legacy Binds)
            let mounts: Option<Vec<Mount>> = if volumes.is_empty() {
                None
            } else {
                Some(
                    volumes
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
                port_bindings,
                network_mode: Some(network.to_string()),
                memory,
                nano_cpus,
                mounts,
                ..Default::default()
            };

            let config: Config<String> = Config {
                image: Some(format!("{image}:{tag}")),
                env: Some(env_vars),
                labels: Some(labels),
                host_config: Some(host_config),
                ..Default::default()
            };

            let create_opts = CreateContainerOptions {
                name: container_name.clone(),
                platform: None::<String>,
            };

            let response = self
                .client
                .create_container(Some(create_opts), config)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            let container_id = response.id;
            info!(container_id, "container created, starting (podman)");

            self.client
                .start_container(&container_id, None::<StartContainerOptions<String>>)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            let info = self
                .client
                .inspect_container(&container_id, None)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
            if !running {
                warn!(
                    container_id,
                    "container is not running after start (podman)"
                );
                return Err(RuntimeError::ContainerNotRunning(container_id));
            }

            let host_port = if container_port == 0 {
                0
            } else {
                extract_host_port(&info, container_port)
                    .map_err(|_| RuntimeError::NoPortAssigned)?
            };
            info!(
                container_id,
                host_port, "container started and running (podman)"
            );

            Ok((container_id, host_port))
        })
    }

    fn stop_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            info!(container_id, "stopping container (podman, stop only)");

            match self
                .client
                .stop_container(container_id, Some(StopContainerOptions { t: 10 }))
                .await
            {
                Ok(()) => {}
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 304, ..
                }) => {
                    warn!(container_id, "container was already stopped (podman)");
                }
                Err(e) => return Err(RuntimeError::ContainerError(e.to_string())),
            }

            info!(container_id, "container stopped (podman)");
            Ok(())
        })
    }

    fn start_container<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            info!(container_id, "starting container (podman)");

            self.client
                .start_container(container_id, None::<StartContainerOptions<String>>)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            info!(container_id, "container started (podman)");
            Ok(())
        })
    }

    fn inspect_container_port<'a>(
        &'a self,
        container_id: &'a str,
        container_port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            let info = self
                .client
                .inspect_container(container_id, None)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;
            extract_host_port(&info, container_port).map_err(|_| RuntimeError::NoPortAssigned)
        })
    }

    fn stop_and_remove<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            info!(container_id, "stopping container (podman)");

            match self
                .client
                .stop_container(container_id, Some(StopContainerOptions { t: 10 }))
                .await
            {
                Ok(()) => {}
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 304, ..
                }) => {
                    warn!(container_id, "container was already stopped (podman)");
                }
                Err(e) => return Err(RuntimeError::ContainerError(e.to_string())),
            }

            self.client
                .remove_container(
                    container_id,
                    Some(RemoveContainerOptions {
                        force: false,
                        ..Default::default()
                    }),
                )
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            info!(container_id, "container removed (podman)");
            Ok(())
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
        Box::pin(crate::docker::inspect_app_bollard(
            &self.client,
            id,
            app,
            tag,
            true,
        ))
    }

    fn container_is_running<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            let info = self
                .client
                .inspect_container(container_id, None)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;
            let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
            Ok(running)
        })
    }

    fn container_exists<'a>(
        &'a self,
        container_id: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            match self.client.inspect_container(container_id, None).await {
                Ok(_) => Ok(true),
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => Ok(false),
                Err(e) => Err(RuntimeError::ContainerError(e.to_string())),
            }
        })
    }

    // ── Pod operations (shell out to podman CLI) ───────────────────────────

    fn deploy_pod<'a>(
        &'a self,
        manifest: &'a Path,
        name: &'a str,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<PodInfo, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            info!(name, manifest = %manifest.display(), "deploying pod via podman kube play");

            let output = tokio::process::Command::new(&self.podman_path)
                .args(["kube", "play", "--start"])
                .arg(manifest)
                .output()
                .await
                .map_err(|e| {
                    RuntimeError::ContainerError(format!("failed to run podman kube play: {e}"))
                })?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(RuntimeError::ContainerError(format!(
                    "podman kube play failed (exit {}): {stderr}",
                    output.status.code().unwrap_or(-1)
                )));
            }

            let stdout = String::from_utf8_lossy(&output.stdout);
            let pod_info = parse_kube_play_output(&stdout, name)?;

            info!(
                name,
                containers = pod_info.containers.len(),
                "pod deployed successfully"
            );
            Ok(pod_info)
        })
    }

    fn teardown_pod<'a>(
        &'a self,
        manifest: &'a Path,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            info!(manifest = %manifest.display(), "tearing down pod via podman kube play --down");

            let output = tokio::process::Command::new(&self.podman_path)
                .args(["kube", "play", "--down"])
                .arg(manifest)
                .output()
                .await
                .map_err(|e| {
                    RuntimeError::ContainerError(format!(
                        "failed to run podman kube play --down: {e}"
                    ))
                })?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(RuntimeError::ContainerError(format!(
                    "podman kube play --down failed (exit {}): {stderr}",
                    output.status.code().unwrap_or(-1)
                )));
            }

            info!(manifest = %manifest.display(), "pod torn down successfully");
            Ok(())
        })
    }

    fn pod_container_port<'a>(
        &'a self,
        pod: &'a str,
        container: &'a str,
        container_port: u16,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            // Podman names pod containers as "<pod>-<container>"
            let full_name = format!("{pod}-{container}");
            let port_spec = format!("{container_port}/tcp");

            debug!(full_name, port_spec, "querying pod container port");

            let output = tokio::process::Command::new(&self.podman_path)
                .args(["port", &full_name, &port_spec])
                .output()
                .await
                .map_err(|e| {
                    RuntimeError::ContainerError(format!("failed to run podman port: {e}"))
                })?;

            if !output.status.success() {
                return Err(RuntimeError::NoPortAssigned);
            }

            let stdout = String::from_utf8_lossy(&output.stdout);
            parse_port_output(&stdout)
        })
    }

    fn exec_in_container<'a>(
        &'a self,
        container_id: &'a str,
        command: &'a [&'a str],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, RuntimeError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let output = tokio::process::Command::new(&self.podman_path)
                .args(["exec", container_id])
                .args(command)
                .output()
                .await
                .map_err(|e| RuntimeError::ExecFailed(format!("failed to run podman exec: {e}")))?;

            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let combined = format!("{stdout}{stderr}");

            if output.status.success() {
                Ok(combined)
            } else {
                Err(RuntimeError::ExecFailed(format!(
                    "exit code {}: {combined}",
                    output.status.code().unwrap_or(-1)
                )))
            }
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
            let image_ref = format!("{image}:{tag}");
            let suffix = &ulid::Ulid::new().to_string()[..8];
            let container_name = format!("slip-extract-{suffix}");

            debug!(
                image_ref,
                container_name, path, "creating temp container for file extraction (podman)"
            );

            let config = bollard::container::Config::<String> {
                image: Some(image_ref),
                ..Default::default()
            };
            let create_opts = bollard::container::CreateContainerOptions {
                name: container_name.clone(),
                platform: None::<String>,
            };

            let response = self
                .client
                .create_container(Some(create_opts), config)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;
            let container_id = response.id;

            debug!(
                container_id,
                path, "downloading file from temp container (podman)"
            );

            // Download the file as a tar archive — collect Bytes chunks manually
            let mut download = self.client.download_from_container(
                &container_id,
                Some(bollard::container::DownloadFromContainerOptions { path }),
            );

            let mut tar_buf: Vec<u8> = Vec::new();
            let mut download_err: Option<RuntimeError> = None;
            loop {
                match download.next().await {
                    Some(Ok(chunk)) => tar_buf.extend_from_slice(&chunk),
                    Some(Err(bollard::errors::Error::DockerResponseServerError {
                        status_code: 404,
                        ..
                    })) => {
                        // File doesn't exist — clean up and return None
                        let _ = self
                            .client
                            .remove_container(
                                &container_id,
                                Some(bollard::container::RemoveContainerOptions {
                                    force: true,
                                    ..Default::default()
                                }),
                            )
                            .await;
                        return Ok(None);
                    }
                    Some(Err(e)) => {
                        download_err = Some(RuntimeError::ContainerError(e.to_string()));
                        break;
                    }
                    None => break,
                }
            }

            let bytes_result: Result<Vec<u8>, RuntimeError> = match download_err {
                Some(e) => Err(e),
                None => Ok(tar_buf),
            };

            // Always clean up the temp container
            let _ = self
                .client
                .remove_container(
                    &container_id,
                    Some(bollard::container::RemoveContainerOptions {
                        force: true,
                        ..Default::default()
                    }),
                )
                .await;

            debug!(container_id, "temp container removed (podman)");

            let bytes = bytes_result?;
            extract_file_from_tar(&bytes, path)
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))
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

            let containers = self
                .client
                .list_containers(options)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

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
        })
    }

    fn container_logs<'a>(
        &'a self,
        container_id: &'a str,
        since: Option<i64>,
        follow: bool,
    ) -> std::pin::Pin<
        Box<dyn futures_util::Stream<Item = Result<LogStreamItem, RuntimeError>> + Send + 'a>,
    > {
        // Podman exposes the Docker-compatible socket API via bollard, so the
        // implementation is identical to DockerClient's. See the DockerClient
        // impl in `docker.rs` for the per-field rationale.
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
            .client
            .logs(container_id, Some(options))
            .map(move |item| {
                let log = item.map_err(|e| RuntimeError::ContainerError(e.to_string()))?;
                let (stream_kind, message) = match log {
                    LogOutput::StdOut { message } => (LogStream::StdOut, message),
                    LogOutput::StdErr { message } => (LogStream::StdErr, message),
                    LogOutput::Console { message } => (LogStream::Console, message),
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

    // ── Service-safe operations (SLIP-106 Part 3) ───────────────────────────

    fn is_rootful(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        // Rootful = /run/podman/podman.sock or /var/run/podman/podman.sock.
        // XDG_RUNTIME_DIR-derived = rootless.
        let is_root = self.socket_path == "/run/podman/podman.sock"
            || self.socket_path == "/var/run/podman/podman.sock";
        Box::pin(async move { is_root })
    }

    fn create_and_start_service<'a>(
        &'a self,
        spec: &'a crate::runtime::ServiceContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
        Box::pin(async move {
            let image_ref = spec.image().repo_digest();

            // Use HostConfig.binds (not Mounts) for bind mounts. Podman's
            // Docker-compatible API processes the ":Z" SELinux relabel
            // suffix only from the binds string format, not from the
            // structured Mounts array. On SELinux-enforcing hosts (e.g.
            // Fedora CoreOS), bind-mounted files without ":Z" get the
            // host's SELinux label and are inaccessible to the container
            // process, causing "Permission denied" on secret/data reads.
            // ":Z" tells Podman to relabel the mount source with
            // container_file_t (private to this container). This is
            // Podman-specific; the Docker backend uses the structured
            // Mounts API which handles labels differently.
            // Validate bind string components before serialization.
            // The bind string format "source:dest:opts" uses ':' as a
            // delimiter. A colon, NUL, or newline in the source or dest
            // would corrupt the bind grammar. Reject before the daemon
            // request. Do not relax ro/Z options.
            for m in spec.mounts() {
                if m.host_source.contains(':')
                    || m.host_source.contains('\0')
                    || m.host_source.contains('\n')
                {
                    return Err(RuntimeError::ContainerError(
                        "bind source contains illegal character (colon, NUL, or newline)"
                            .to_string(),
                    ));
                }
                if m.dest.contains(':') || m.dest.contains('\0') || m.dest.contains('\n') {
                    return Err(RuntimeError::ContainerError(
                        "bind destination contains illegal character (colon, NUL, or newline)"
                            .to_string(),
                    ));
                }
            }

            let binds: Vec<String> = spec
                .mounts()
                .iter()
                .map(|m| {
                    // Format: "source:dest[:opts]" where opts is a
                    // comma-separated list. Always include "Z" for SELinux
                    // relabel (idempotent on non-SELinux hosts).
                    let mut opts = vec!["Z".to_string()];
                    if m.read_only {
                        opts.insert(0, "ro".to_string());
                    }
                    format!("{}:{}:{}", m.host_source, m.dest, opts.join(","))
                })
                .collect();

            let healthcheck = bollard::models::HealthConfig {
                test: Some(spec.healthcheck().test_cmd.clone()),
                interval: Some(spec.healthcheck().interval_secs * 1_000_000_000),
                timeout: Some(spec.healthcheck().timeout_secs * 1_000_000_000),
                retries: Some(spec.healthcheck().retries),
                start_period: Some(spec.healthcheck().start_period_secs * 1_000_000_000),
                ..Default::default()
            };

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
                port_bindings: None,
                network_mode: Some(spec.network().to_string()),
                binds: Some(binds),
                mounts: None,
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

            // Set network aliases via NetworkingConfig. The Docker/Podman API
            // requires network aliases to be set in the NetworkingConfig at
            // create time, not just in HostConfig.network_mode. Without this,
            // the container has no DNS aliases on the network and
            // verify_ownership fails (inspected aliases don't match expected).
            let mut endpoints = HashMap::new();
            endpoints.insert(
                spec.network().to_string(),
                EndpointSettings {
                    aliases: if spec.network_aliases().is_empty() {
                        None
                    } else {
                        Some(spec.network_aliases().to_vec())
                    },
                    ..Default::default()
                },
            );

            let config: Config<String> = Config {
                image: Some(image_ref),
                env: Some(env_vec),
                labels: Some(spec.labels().clone().into_iter().collect()),
                host_config: Some(host_config),
                hostname: Some(spec.hostname().to_string()),
                healthcheck: Some(healthcheck),
                networking_config: Some(NetworkingConfig {
                    endpoints_config: endpoints,
                }),
                ..Default::default()
            };

            let create_opts = CreateContainerOptions {
                name: spec.name().to_string(),
                platform: None::<String>,
            };

            debug!(name = %spec.name(), "creating service container (podman)");
            let response = self
                .client
                .create_container(Some(create_opts), config)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            let container_id = response.id;
            debug!(container_id = %container_id, "service container created, starting (podman)");
            self.client
                .start_container(&container_id, None::<StartContainerOptions<String>>)
                .await
                .map_err(|e| RuntimeError::ContainerError(e.to_string()))?;

            info!(container_id = %container_id, "service container started (podman)");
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
                .client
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
                        .collect::<std::collections::BTreeMap<String, String>>()
                })
                .unwrap_or_default();

            let repo_digests = if let Some(image_id) = info.image.as_ref() {
                match self.client.inspect_image(image_id).await {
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

            let (network, network_aliases) = info
                .network_settings
                .as_ref()
                .and_then(|ns| ns.networks.as_ref())
                .and_then(|nets| nets.iter().next())
                .map(|(net_name, ep)| (net_name.clone(), ep.aliases.clone().unwrap_or_default()))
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

            // Use the daemon-returned full container ID. Require it to
            // be present and valid; do NOT fall back to the caller-supplied
            // argument. A missing daemon ID is a hard error.
            let daemon_id = info.id.clone().ok_or_else(|| {
                RuntimeError::ContainerError(
                    "daemon-returned container ID is missing from inspect response".to_string(),
                )
            })?;
            if daemon_id.len() != 64
                || !daemon_id
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            {
                return Err(RuntimeError::ContainerError(format!(
                    "daemon-returned container ID is not a valid 64-char lowercase hex ID (got len={})",
                    daemon_id.len()
                )));
            }

            // Require the daemon-returned ID to exactly match the
            // requested (persisted) container ID. This prevents a
            // different container from being inspected by name
            // collision or lookup ambiguity.
            if daemon_id != container_id {
                return Err(RuntimeError::ContainerError(format!(
                    "daemon-returned container ID does not match requested ID: got {daemon_id}, expected {container_id}"
                )));
            }

            // Security-relevant fields from HostConfig.
            let host_config = info.host_config.as_ref();
            let privileged = host_config.and_then(|hc| hc.privileged).unwrap_or(false);
            let read_only_rootfs = host_config
                .and_then(|hc| hc.readonly_rootfs)
                .unwrap_or(false);
            let memory_limit = host_config.and_then(|hc| hc.memory).unwrap_or(0);
            let nano_cpus = host_config.and_then(|hc| hc.nano_cpus).unwrap_or(0);
            let pids_limit = host_config.and_then(|hc| hc.pids_limit).unwrap_or(0);

            // Podman's Docker-compatible inspect does not faithfully
            // represent cap_drop/cap_add: it returns the resolved default
            // dropped caps (not "ALL") and an empty cap_add (not the caps
            // we added). Use the Podman native CLI bound to the SAME socket
            // as the Bollard client to get the container ID and
            // EffectiveCaps, which is the actual set of capabilities the
            // container process has.
            //
            // The native inspect returns BOTH the native container ID
            // and EffectiveCaps. The native ID must match the compat
            // (Docker API) ID and the requested ID. This triple equality
            // proves the same container was inspected by both engines.
            //
            // This is fail-closed: any spawn failure, timeout, non-zero
            // exit, malformed output, ID mismatch, or truncation returns
            // an error. We do NOT fabricate cap_drop and do NOT fall back
            // to Docker-compat cap_add.
            let (native_id, effective_caps) = self.native_inspect_id_and_caps(&daemon_id).await?;

            // Triple ID equality: native ID == compat ID == requested ID.
            // daemon_id already validated == container_id above.
            // native_id already validated == container_id inside
            // native_inspect_id_and_caps. Assert native_id == daemon_id
            // as a defense-in-depth check.
            if native_id != daemon_id {
                return Err(RuntimeError::ContainerError(format!(
                    "native inspect ID does not match compat inspect ID: native={native_id}, compat={daemon_id}"
                )));
            }

            let cap_drop: Vec<String> = Vec::new();
            let cap_add = effective_caps;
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

            let hostname = info.config.as_ref().and_then(|c| c.hostname.clone());
            let name = info.name.clone();

            Ok(crate::runtime::ServiceContainerInspect {
                backend_name: "podman".to_string(),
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
        let podman_path = self.podman_path.clone();
        let url = format!("unix://{}", self.socket_path);
        Box::pin(async move {
            // Build a static argv with no shell. --url binds the CLI to
            // the same socket as the Bollard client, preventing ambient
            // connection to a different engine. Podman exec syntax:
            //   podman --url <socket> exec [OPTIONS] CONTAINER COMMAND [ARG...]
            // --env must come BEFORE the container ID, not after.
            let mut cmd = tokio::process::Command::new(&podman_path);
            cmd.arg("--url").arg(&url);
            cmd.arg("exec");
            for (k, v) in env {
                cmd.arg("--env").arg(format!("{k}={v}"));
            }
            cmd.arg(container_id);
            cmd.args(argv);
            // Discard stdout/stderr entirely: output is never returned to
            // callers and may contain secret-adjacent text. Using null()
            // prevents unbounded buffering (OOM protection).
            cmd.stdout(std::process::Stdio::null());
            cmd.stderr(std::process::Stdio::null());
            cmd.kill_on_drop(true);

            let mut child = cmd
                .spawn()
                .map_err(|_| RuntimeError::ExecFailed("failed to spawn podman exec".to_string()))?;

            // Wait with timeout. Output is discarded (null stdio).
            let _ = max_output_bytes; // accepted for API symmetry; output is null
            let status = tokio::time::timeout(timeout, child.wait())
                .await
                .map_err(|_| RuntimeError::ExecFailed("exec timed out".to_string()))?
                .map_err(|_| RuntimeError::ExecFailed("exec failed".to_string()))?;

            if status.success() {
                Ok(())
            } else {
                let code = status.code().unwrap_or(-1);
                Err(RuntimeError::ExecFailed(format!(
                    "exec exited with code {code}"
                )))
            }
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
        let podman_path = self.podman_path.clone();
        let url = format!("unix://{}", self.socket_path);
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;

            // Build a static argv with no shell. --url binds the CLI to
            // the same socket as the Bollard client. --interactive pipes
            // our stdin payload to the command. Podman exec syntax:
            //   podman --url <socket> exec --interactive [OPTIONS] CT CMD...
            let mut cmd = tokio::process::Command::new(&podman_path);
            cmd.arg("--url").arg(&url);
            cmd.arg("exec");
            cmd.arg("--interactive");
            for (k, v) in env {
                cmd.arg("--env").arg(format!("{k}={v}"));
            }
            cmd.arg(container_id);
            cmd.args(argv);
            // Discard stdout/stderr entirely: output is never returned to
            // callers and may contain secret-adjacent text. Using null()
            // prevents unbounded buffering (OOM protection).
            cmd.stdout(std::process::Stdio::null());
            cmd.stderr(std::process::Stdio::null());
            // stdin is piped from our payload.
            cmd.stdin(std::process::Stdio::piped());
            cmd.kill_on_drop(true);

            let mut child = cmd
                .spawn()
                .map_err(|_| RuntimeError::ExecFailed("failed to spawn podman exec".to_string()))?;

            // Bound both the secret-bearing stdin write and process exit.
            let _ = max_output_bytes; // output goes directly to null
            let status = tokio::time::timeout(timeout, async {
                if let Some(mut stdin) = child.stdin.take() {
                    stdin
                        .write_all(stdin_input)
                        .await
                        .map_err(|_| RuntimeError::ExecFailed("stdin write failed".into()))?;
                    drop(stdin);
                }
                child
                    .wait()
                    .await
                    .map_err(|_| RuntimeError::ExecFailed("exec failed".into()))
            })
            .await
            .map_err(|_| RuntimeError::ExecFailed("exec timed out".to_string()))??;

            if status.success() {
                Ok(())
            } else {
                let code = status.code().unwrap_or(-1);
                Err(RuntimeError::ExecFailed(format!(
                    "exec exited with code {code}"
                )))
            }
        })
    }

    fn run_oneshot<'a>(
        &'a self,
        spec: &'a OneShotSpec,
    ) -> Pin<Box<dyn Future<Output = Result<OneShotResult, RuntimeError>> + Send + 'a>> {
        Box::pin(async move { run_oneshot_bollard(&self.client, "podman", spec).await })
    }
}

// ─── Pod CLI output parsers ──────────────────────────────────────────────────

/// Parse `podman kube play` stdout to extract pod info.
///
/// Podman outputs lines like:
/// ```text
/// Pod:
/// 52182abc...
/// Containers:
/// d53fabc...
/// abc1234...
/// ```
///
/// We parse the pod ID and container IDs from this output.
fn parse_kube_play_output(stdout: &str, pod_name: &str) -> Result<PodInfo, RuntimeError> {
    let mut containers: Vec<String> = Vec::new();
    let mut in_containers = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if trimmed.eq_ignore_ascii_case("containers:") || trimmed.eq_ignore_ascii_case("container:")
        {
            in_containers = true;
            continue;
        }

        if trimmed.ends_with(':') {
            // New section header — stop collecting containers
            in_containers = false;
            continue;
        }

        if in_containers {
            containers.push(trimmed.to_string());
        }
    }

    Ok(PodInfo {
        name: pod_name.to_string(),
        containers,
    })
}

/// Parse `podman port` stdout to extract a host port.
///
/// Output format: `0.0.0.0:54321\n` or `[::]:54321\n`
/// We take the last `:` and parse the port number after it.
fn parse_port_output(stdout: &str) -> Result<u16, RuntimeError> {
    let trimmed = stdout.trim();

    // Handle multiple lines — take the first valid one
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(colon_pos) = line.rfind(':')
            && let Ok(port) = line[colon_pos + 1..].parse::<u16>()
        {
            return Ok(port);
        }
    }

    Err(RuntimeError::NoPortAssigned)
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // ── parse_kube_play_output ────────────────────────────────────────────

    #[test]
    fn parse_kube_play_single_container() {
        let output = "\
Pod:
52182abcdef0123456789
Containers:
d53fabc123456789
";
        let info = parse_kube_play_output(output, "my-pod-01abc").unwrap();
        assert_eq!(info.name, "my-pod-01abc");
        assert_eq!(info.containers, vec!["d53fabc123456789"]);
    }

    #[test]
    fn parse_kube_play_multiple_containers() {
        let output = "\
Pod:
52182abcdef0
Containers:
d53fabc12345
abc123456789
fff000111222
";
        let info = parse_kube_play_output(output, "demo-stream-01abc").unwrap();
        assert_eq!(info.name, "demo-stream-01abc");
        assert_eq!(info.containers.len(), 3);
        assert_eq!(info.containers[0], "d53fabc12345");
        assert_eq!(info.containers[1], "abc123456789");
        assert_eq!(info.containers[2], "fff000111222");
    }

    #[test]
    fn parse_kube_play_empty_output() {
        let info = parse_kube_play_output("", "my-pod").unwrap();
        assert_eq!(info.name, "my-pod");
        assert!(info.containers.is_empty());
    }

    #[test]
    fn parse_kube_play_with_extra_sections() {
        let output = "\
Pod:
52182abcdef0
Containers:
d53fabc12345
Volumes:

Secrets:
";
        let info = parse_kube_play_output(output, "my-pod").unwrap();
        assert_eq!(info.containers, vec!["d53fabc12345"]);
    }

    #[test]
    fn parse_kube_play_with_whitespace() {
        let output = "  Pod:  \n  52182abc  \n  Containers:  \n  d53fabc  \n  abc123  \n";
        let info = parse_kube_play_output(output, "test").unwrap();
        assert_eq!(info.containers, vec!["d53fabc", "abc123"]);
    }

    // ── parse_port_output ────────────────────────────────────────────────

    #[test]
    fn parse_port_ipv4() {
        let port = parse_port_output("0.0.0.0:54321\n").unwrap();
        assert_eq!(port, 54321);
    }

    #[test]
    fn parse_port_ipv6() {
        let port = parse_port_output("[::]:8080\n").unwrap();
        assert_eq!(port, 8080);
    }

    #[test]
    fn parse_port_127001() {
        let port = parse_port_output("127.0.0.1:3000\n").unwrap();
        assert_eq!(port, 3000);
    }

    #[test]
    fn parse_port_multiple_lines() {
        // podman port can output both IPv4 and IPv6 bindings
        let output = "0.0.0.0:54321\n[::]:54321\n";
        let port = parse_port_output(output).unwrap();
        assert_eq!(port, 54321);
    }

    #[test]
    fn parse_port_empty_fails() {
        let result = parse_port_output("");
        assert!(matches!(result, Err(RuntimeError::NoPortAssigned)));
    }

    #[test]
    fn parse_port_no_colon_fails() {
        let result = parse_port_output("garbage");
        assert!(matches!(result, Err(RuntimeError::NoPortAssigned)));
    }

    #[test]
    fn parse_port_non_numeric_fails() {
        let result = parse_port_output("0.0.0.0:notaport\n");
        assert!(matches!(result, Err(RuntimeError::NoPortAssigned)));
    }
}
