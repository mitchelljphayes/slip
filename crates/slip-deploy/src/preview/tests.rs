use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use tempfile::TempDir;
use tokio::sync::RwLock;

use super::*;
use crate::health::HealthCheck;
use slip_config::config::{
    AppConfig, AppInfo, AppPreviewConfig, AuthConfig, CaddyConfig, DeployConfig, HealthConfig,
    RegistriesConfig, ResourceConfig, RoutingConfig, RuntimeConfig, ServerConfig,
    ServerPreviewConfig, SlipConfig, StorageConfig,
};
use slip_core::error::{HealthError, RuntimeError};
use slip_proxy::CaddyError;
use slip_proxy::caddy::{ReverseProxy, Route};
use slip_runtime::runtime::{PodInfo, RegistryCredentials, RuntimeBackend};

// ── Mock: RuntimeBackend ──────────────────────────────────────────────────

struct MockDocker {
    pull_ok: bool,
    hung: bool,
    container_id: String,
    container_port: u16,
    stop_count: Arc<AtomicU32>,
    extract_result: Result<Option<Vec<u8>>, RuntimeError>,
    manifest_extract_result: Option<Result<Option<Vec<u8>>, RuntimeError>>,
    pod_port: Option<u16>,
    teardown_count: Arc<AtomicU32>,
    /// Queued results for `exec_in_container` calls (front = next call).
    exec_results: std::sync::Mutex<std::collections::VecDeque<Result<String, RuntimeError>>>,
    /// Count of `exec_in_container` calls made.
    exec_call_count: Arc<AtomicU32>,
    /// Commands received by `exec_in_container` (for ordering tests).
    exec_commands: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
}

impl MockDocker {
    fn new() -> Self {
        Self {
            pull_ok: true,
            hung: false,
            container_id: "preview-container-id".to_string(),
            container_port: 54321,
            stop_count: Arc::new(AtomicU32::new(0)),
            extract_result: Err(RuntimeError::Unsupported("mock".to_string())),
            manifest_extract_result: None,
            pod_port: None,
            teardown_count: Arc::new(AtomicU32::new(0)),
            exec_results: std::sync::Mutex::new(std::collections::VecDeque::new()),
            exec_call_count: Arc::new(AtomicU32::new(0)),
            exec_commands: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn with_repo_config(bytes: Vec<u8>) -> Self {
        Self {
            extract_result: Ok(Some(bytes)),
            ..Self::new()
        }
    }

    fn failing_pull() -> Self {
        Self {
            pull_ok: false,
            ..Self::new()
        }
    }

    fn hung_pull() -> Self {
        Self {
            hung: true,
            ..Self::new()
        }
    }

    /// Build a mock with queued exec results.
    ///
    /// Results are consumed in order (first result → first call, etc.).
    /// If the queue is exhausted, subsequent calls return `Ok("")`.
    fn with_exec_results(
        repo_config_bytes: Vec<u8>,
        exec_results: Vec<Result<String, RuntimeError>>,
    ) -> Self {
        let mut deque = std::collections::VecDeque::new();
        for r in exec_results {
            deque.push_back(r);
        }
        Self {
            extract_result: Ok(Some(repo_config_bytes)),
            exec_results: std::sync::Mutex::new(deque),
            ..Self::new()
        }
    }

    fn stop_count(&self) -> Arc<AtomicU32> {
        self.stop_count.clone()
    }

    #[allow(dead_code)]
    fn teardown_count(&self) -> Arc<AtomicU32> {
        self.teardown_count.clone()
    }

    fn exec_call_count(&self) -> Arc<AtomicU32> {
        self.exec_call_count.clone()
    }

    fn exec_commands(&self) -> Arc<std::sync::Mutex<Vec<Vec<String>>>> {
        self.exec_commands.clone()
    }
}

fn clone_runtime_error(e: &RuntimeError) -> RuntimeError {
    match e {
        RuntimeError::Unsupported(msg) => RuntimeError::Unsupported(msg.clone()),
        RuntimeError::Connection(msg) => RuntimeError::Connection(msg.clone()),
        RuntimeError::PullFailed(msg) => RuntimeError::PullFailed(msg.clone()),
        RuntimeError::ContainerError(msg) => RuntimeError::ContainerError(msg.clone()),
        RuntimeError::NetworkError(msg) => RuntimeError::NetworkError(msg.clone()),
        RuntimeError::ContainerNotRunning(msg) => RuntimeError::ContainerNotRunning(msg.clone()),
        RuntimeError::NoPortAssigned => RuntimeError::NoPortAssigned,
        RuntimeError::ExecFailed(msg) => RuntimeError::ExecFailed(msg.clone()),
    }
}

impl RuntimeBackend for MockDocker {
    fn name(&self) -> &str {
        "mock"
    }

    fn ping(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + '_>>
    {
        Box::pin(async { Ok(()) })
    }

    fn ensure_network<'a>(
        &'a self,
        _name: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn pull_image<'a>(
        &'a self,
        _image: &'a str,
        _tag: &'a str,
        _credentials: Option<RegistryCredentials>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        if self.hung {
            return Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_secs(u64::MAX)).await;
                Ok(())
            });
        }
        let result = if self.pull_ok {
            Ok(())
        } else {
            Err(RuntimeError::PullFailed("mock pull failure".to_string()))
        };
        Box::pin(async move { result })
    }

    fn create_and_start<'a>(
        &'a self,
        _opts: ContainerStartOptions<'a>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(String, u16), RuntimeError>> + Send + 'a>,
    > {
        let result = Ok((self.container_id.clone(), self.container_port));
        Box::pin(async move { result })
    }

    fn stop_and_remove<'a>(
        &'a self,
        _container_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        self.stop_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn stop_container<'a>(
        &'a self,
        _container_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn start_container<'a>(
        &'a self,
        _container_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn inspect_container_port<'a>(
        &'a self,
        _container_id: &'a str,
        _container_port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>>
    {
        Box::pin(async { Ok(self.container_port) })
    }

    fn container_is_running<'a>(
        &'a self,
        _container_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>>
    {
        Box::pin(async { Ok(true) })
    }

    fn container_exists<'a>(
        &'a self,
        _container_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, RuntimeError>> + Send + 'a>>
    {
        Box::pin(async { Ok(true) })
    }

    fn extract_file<'a>(
        &'a self,
        _image: &'a str,
        _tag: &'a str,
        path: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<Vec<u8>>, RuntimeError>> + Send + 'a>,
    > {
        let result = if let Some(ref manifest_result) = self.manifest_extract_result
            && path != "/slip/slip.toml"
        {
            match manifest_result {
                Ok(opt) => Ok(opt.clone()),
                Err(e) => Err(clone_runtime_error(e)),
            }
        } else {
            match &self.extract_result {
                Ok(opt) => Ok(opt.clone()),
                Err(e) => Err(clone_runtime_error(e)),
            }
        };
        Box::pin(async move { result })
    }

    fn deploy_pod<'a>(
        &'a self,
        _manifest: &'a std::path::Path,
        _name: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<PodInfo, RuntimeError>> + Send + 'a>,
    > {
        if self.pod_port.is_some() {
            let info = PodInfo {
                name: _name.to_string(),
                containers: vec!["web".to_string()],
            };
            Box::pin(async move { Ok(info) })
        } else {
            Box::pin(async {
                Err(RuntimeError::Unsupported(
                    "pod operations require Podman".to_string(),
                ))
            })
        }
    }

    fn teardown_pod<'a>(
        &'a self,
        _manifest: &'a std::path::Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RuntimeError>> + Send + 'a>>
    {
        if self.pod_port.is_some() {
            self.teardown_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        } else {
            Box::pin(async {
                Err(RuntimeError::Unsupported(
                    "pod operations require Podman".to_string(),
                ))
            })
        }
    }

    fn pod_container_port<'a>(
        &'a self,
        _pod: &'a str,
        _container: &'a str,
        _container_port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u16, RuntimeError>> + Send + 'a>>
    {
        let result = match self.pod_port {
            Some(port) => Ok(port),
            None => Err(RuntimeError::Unsupported(
                "pod operations require Podman".to_string(),
            )),
        };
        Box::pin(async move { result })
    }

    fn exec_in_container<'a>(
        &'a self,
        _container_id: &'a str,
        command: &'a [&'a str],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<String, RuntimeError>> + Send + 'a>,
    > {
        self.exec_call_count.fetch_add(1, Ordering::SeqCst);
        // Record the command for ordering verification.
        {
            let mut cmds = self.exec_commands.lock().unwrap();
            cmds.push(command.iter().map(|s| s.to_string()).collect());
        }
        // Pop the next queued result, defaulting to Ok("") if exhausted.
        let result = {
            let mut queue = self.exec_results.lock().unwrap();
            queue.pop_front().unwrap_or(Ok(String::new()))
        };
        Box::pin(async move { result })
    }

    fn list_by_label<'a>(
        &'a self,
        _label_key: &'a str,
        _label_value: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Vec<slip_runtime::runtime::ContainerInfo>, RuntimeError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn container_logs<'a>(
        &'a self,
        _container_id: &'a str,
        _since: Option<i64>,
        _follow: bool,
    ) -> std::pin::Pin<
        Box<
            dyn futures_util::Stream<
                    Item = Result<slip_runtime::runtime::LogStreamItem, RuntimeError>,
                > + Send
                + 'a,
        >,
    > {
        // Preview tests don't exercise log streaming; return an empty stream.
        Box::pin(futures_util::stream::empty())
    }
}

struct MockCaddy {
    ok: bool,
    set_route_count: Arc<AtomicU32>,
    remove_route_count: Arc<AtomicU32>,
}

impl MockCaddy {
    fn success() -> Self {
        Self {
            ok: true,
            set_route_count: Arc::new(AtomicU32::new(0)),
            remove_route_count: Arc::new(AtomicU32::new(0)),
        }
    }

    #[allow(dead_code)]
    fn failing() -> Self {
        Self {
            ok: false,
            set_route_count: Arc::new(AtomicU32::new(0)),
            remove_route_count: Arc::new(AtomicU32::new(0)),
        }
    }

    fn remove_count(&self) -> Arc<AtomicU32> {
        self.remove_route_count.clone()
    }
}

impl ReverseProxy for MockCaddy {
    fn set_route<'a>(
        &'a self,
        _app_name: &'a str,
        _domain: &'a str,
        _upstream_port: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        self.set_route_count.fetch_add(1, Ordering::SeqCst);
        let result = if self.ok {
            Ok(())
        } else {
            Err(CaddyError::RouteUpdateFailed(
                "mock caddy failure".to_string(),
            ))
        };
        Box::pin(async move { result })
    }

    fn remove_route<'a>(
        &'a self,
        _app_name: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        self.remove_route_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn set_routes<'a>(
        &'a self,
        _app_name: &'a str,
        _routes: &'a [Route],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        self.set_route_count.fetch_add(1, Ordering::SeqCst);
        let result = if self.ok {
            Ok(())
        } else {
            Err(CaddyError::RouteUpdateFailed(
                "mock caddy failure".to_string(),
            ))
        };
        Box::pin(async move { result })
    }

    fn remove_routes<'a>(
        &'a self,
        _app_name: &'a str,
        _route_count: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        self.remove_route_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn remove_route_range<'a>(
        &'a self,
        _app_name: &'a str,
        _start: usize,
        _end: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CaddyError>> + Send + 'a>>
    {
        self.remove_route_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

// ── Mock: HealthCheck ─────────────────────────────────────────────────────

struct MockHealth {
    ok: bool,
    /// When `ok == false`, return `UnexpectedStatus` instead of `Unhealthy`.
    unexpected_status: bool,
}

impl MockHealth {
    fn passing() -> Self {
        Self {
            ok: true,
            unexpected_status: false,
        }
    }

    fn failing() -> Self {
        Self {
            ok: false,
            unexpected_status: false,
        }
    }

    /// Return `HealthError::UnexpectedStatus` from `check`.
    fn unexpected_status() -> Self {
        Self {
            ok: false,
            unexpected_status: true,
        }
    }
}

impl HealthCheck for MockHealth {
    fn check<'a>(
        &'a self,
        _host_port: u16,
        _config: &'a HealthConfig,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), HealthError>> + Send + 'a>>
    {
        let result = if self.ok {
            Ok(())
        } else if self.unexpected_status {
            Err(HealthError::UnexpectedStatus {
                expected: "200".to_string(),
                actual: 307,
                url: "http://127.0.0.1:54321/health".to_string(),
                attempts: 3,
            })
        } else {
            Err(HealthError::Unhealthy {
                retries: 3,
                url: "http://127.0.0.1:54321/health".to_string(),
            })
        };
        Box::pin(async move { result })
    }
}

// ── Test helpers ──────────────────────────────────────────────────────────

fn test_slip_config(storage_path: std::path::PathBuf) -> SlipConfig {
    SlipConfig {
        providers: Default::default(),
        server: ServerConfig::default(),
        caddy: CaddyConfig::default(),
        auth: AuthConfig {
            secret: "test-secret".to_string(),
        },
        registries: RegistriesConfig::default(),
        storage: StorageConfig { path: storage_path },
        runtime: RuntimeConfig::default(),
        // Include a default server preview config so existing tests work.
        // Tests that need to verify "no domain configured" create their own config.
        preview: Some(ServerPreviewConfig {
            domain: "preview.example.com".to_string(),
            max_per_app: None,
            default_ttl: None,
            max_memory: None,
            max_cpus: None,
        }),
        deploy: None,
    }
}

fn test_app_config() -> AppConfig {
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
            interval: Duration::from_millis(1),
            timeout: Duration::from_millis(10),
            retries: 1,
            start_period: Duration::ZERO,
            expect_status: None,
        },
        deploy: DeployConfig {
            strategy: "blue-green".to_string(),
            drain_timeout: Duration::ZERO,
            timeout: None,
            hooks: None,
        },
        env: HashMap::new(),
        env_file: None,
        resources: ResourceConfig::default(),
        security: slip_config::config::AppSecurityConfig::default(),
        network: slip_config::config::NetworkConfig::default(),
        preview: None,
        volumes: Vec::new(),
        needs: Default::default(),
    }
}

fn make_preview_repo_config_toml(enabled: bool) -> Vec<u8> {
    format!(
        r#"
[app]
name = "testapp"

[preview]
enabled = {enabled}
"#
    )
    .into_bytes()
}

fn make_shared(
    tmp: &TempDir,
    app_config: AppConfig,
    preview_states: Arc<DashMap<String, PreviewState>>,
) -> PreviewSharedState {
    let config = test_slip_config(tmp.path().to_path_buf());
    PreviewSharedState {
        config: config.clone(),
        app_config,
        preview_states,
        storage_path: tmp.path().to_path_buf(),
        registries: Vec::new(),
        secrets_store: None,
    }
}

fn test_preview_ctx() -> PreviewDeployContext {
    PreviewDeployContext {
        deploy_id: "dep_preview001".to_string(),
        app_name: "testapp".to_string(),
        image: "ghcr.io/org/testapp".to_string(),
        tag: "sha-abc123".to_string(),
        preview_id: "pr-42".to_string(),
        sha: "abc123def456".to_string(),
        images: HashMap::new(),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────

/// Happy path: pull → config (preview enabled) → start container → health → caddy route → complete.
#[tokio::test]
async fn test_preview_deploy_happy_path() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_ok(), "preview deploy should succeed: {result:?}");

    // Preview state should be Running.
    let state = preview_states
        .get("testapp:pr-42")
        .expect("state should exist");
    assert_eq!(state.status, AppStatus::Running);
    assert_eq!(state.container_id.as_deref(), Some("preview-container-id"));
    assert_eq!(state.port, Some(54321));
    assert_eq!(state.tag.as_deref(), Some("sha-abc123"));
    assert_eq!(state.preview_id, "pr-42");
    assert_eq!(state.app, "testapp");

    // Caddy route should have been set.
    assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 1);

    // State file should have been persisted.
    let state_file = tmp
        .path()
        .join("state")
        .join("previews")
        .join("testapp")
        .join("pr-42.json");
    assert!(
        state_file.exists(),
        "preview state should be persisted to disk"
    );
}

/// Preview deploy with preview.enabled = false → abort with error.
#[tokio::test]
async fn test_preview_deploy_disabled_in_repo_config() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(false);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err(), "should fail when preview is disabled");
    let err_msg = result.unwrap_err().message().to_string();
    assert!(
        err_msg.contains("disabled"),
        "error should mention 'disabled': {err_msg}"
    );

    // State should be Failed.
    let state = preview_states
        .get("testapp:pr-42")
        .expect("state should be inserted");
    assert_eq!(state.status, AppStatus::Failed);

    // No container should have been started → no caddy route.
    assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
}

/// Preview deploy when no repo config exists → abort.
#[tokio::test]
async fn test_preview_deploy_no_repo_config() {
    let tmp = tempfile::tempdir().unwrap();
    // Docker returns Unsupported for extract_file (default MockDocker).
    let docker = MockDocker::new();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err(), "should fail without repo config");

    let state = preview_states.get("testapp:pr-42").expect("state inserted");
    assert_eq!(state.status, AppStatus::Failed);
}

/// Preview redeploy: same preview_id already has a container → old container stopped first.
#[tokio::test]
async fn test_preview_redeploy_stops_old_container() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let stop_count = docker.stop_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::<String, PreviewState>::new());

    // Pre-populate state with an existing container for this preview.
    preview_states.insert(
        "testapp:pr-42".to_string(),
        PreviewState {
            preview_id: "pr-42".to_string(),
            app: "testapp".to_string(),
            sha: "old-sha".to_string(),
            status: AppStatus::Running,
            container_id: Some("old-container-id".to_string()),
            pod_name: None,
            port: Some(11111),
            tag: Some("sha-old".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-42.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: Some("dep_old".to_string()),
        },
    );

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_ok(), "redeploy should succeed: {result:?}");

    // Old container should have been stopped.
    assert_eq!(
        stop_count.load(Ordering::SeqCst),
        1,
        "old container should be stopped exactly once"
    );

    // New container should be current.
    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(state.status, AppStatus::Running);
    assert_eq!(state.container_id.as_deref(), Some("preview-container-id"));
}

/// Image pull failure → preview marked Failed, no container started.
#[tokio::test]
async fn test_preview_deploy_pull_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let docker = MockDocker::failing_pull();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err());
    let err = result.unwrap_err().message().to_string();
    assert!(err.contains("image pull failed"), "error: {err}");

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(state.status, AppStatus::Failed);
}

/// Health check failure → container stopped, preview marked Failed.
#[tokio::test]
async fn test_preview_deploy_health_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let stop_count = docker.stop_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::failing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err());
    let err = result.unwrap_err().message().to_string();
    assert!(err.contains("health check failed"), "error: {err}");

    // Container should have been stopped on health failure.
    assert_eq!(
        stop_count.load(Ordering::SeqCst),
        1,
        "container should be stopped after health failure"
    );

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(state.status, AppStatus::Failed);
}

/// `HealthError::UnexpectedStatus` propagates as the
/// `[health_unexpected_status]` SLIP-91 terminal tag for preview deploys.
#[tokio::test]
async fn test_preview_deploy_unexpected_status_propagates_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let stop_count = docker.stop_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::unexpected_status();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err());
    let err = result.unwrap_err().message().to_string();
    assert!(
        err.contains("[health_unexpected_status]"),
        "must carry the unexpected_status tag, got: {err}"
    );
    assert!(err.contains("got 307"), "must carry actual: {err}");

    // Container should have been stopped on health failure.
    assert_eq!(
        stop_count.load(Ordering::SeqCst),
        1,
        "container should be stopped after health failure"
    );

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(state.status, AppStatus::Failed);
}

/// Happy path teardown: container stopped, route removed, state cleared.
#[tokio::test]
async fn test_teardown_preview_happy_path() {
    let tmp = tempfile::tempdir().unwrap();
    let docker = MockDocker::new();
    let stop_count = docker.stop_count();
    let caddy = MockCaddy::success();
    let remove_count = caddy.remove_count();
    let preview_states: DashMap<String, PreviewState> = DashMap::new();

    // Insert a running preview.
    preview_states.insert(
        "testapp:pr-1".to_string(),
        PreviewState {
            preview_id: "pr-1".to_string(),
            app: "testapp".to_string(),
            sha: "abc".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-preview-001".to_string()),
            pod_name: None,
            port: Some(54000),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-1.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    // Persist a state file so we can verify deletion.
    let state_dir = tmp.path().join("state");
    let state_ref = preview_states.get("testapp:pr-1").unwrap();
    state::save_preview_state(&state_dir, "testapp", "pr-1", &state_ref).unwrap();
    drop(state_ref);

    let result = teardown_preview(
        &docker,
        &caddy,
        &preview_states,
        tmp.path(),
        "testapp",
        "pr-1",
    )
    .await;

    assert!(result.is_ok(), "teardown should succeed: {result:?}");

    // Container should have been stopped.
    assert_eq!(stop_count.load(Ordering::SeqCst), 1);

    // Caddy route should have been removed.
    assert_eq!(remove_count.load(Ordering::SeqCst), 1);

    // In-memory state should be gone.
    assert!(
        preview_states.get("testapp:pr-1").is_none(),
        "preview state should be removed from DashMap"
    );

    // Persisted file should be deleted.
    let state_file = state_dir.join("previews").join("testapp").join("pr-1.json");
    assert!(
        !state_file.exists(),
        "persisted state file should be deleted"
    );
}

/// Teardown on non-existent preview → Ok (idempotent).
#[tokio::test]
async fn test_teardown_preview_nonexistent_is_ok() {
    let tmp = tempfile::tempdir().unwrap();
    let docker = MockDocker::new();
    let caddy = MockCaddy::success();
    let preview_states: DashMap<String, PreviewState> = DashMap::new();

    let result = teardown_preview(
        &docker,
        &caddy,
        &preview_states,
        tmp.path(),
        "testapp",
        "nonexistent",
    )
    .await;

    assert!(
        result.is_ok(),
        "teardown of nonexistent preview should succeed"
    );
}

// ── State type tests (from Phase 1) ───────────────────────────────────────

fn sample_preview_state() -> PreviewState {
    PreviewState {
        preview_id: "pr-42".to_string(),
        app: "myapp".to_string(),
        sha: "abc123def456".to_string(),
        status: AppStatus::Running,
        container_id: Some("ctr-abc123".to_string()),
        pod_name: None,
        port: Some(54321),
        tag: Some("sha-abc123".to_string()),
        deployed_at: Utc::now(),
        expires_at: None,
        domain: Some("pr-42.preview.example.com".to_string()),
        manifest_path: None,
        deploy_id: Some("dep_transient".to_string()),
    }
}

#[test]
fn test_preview_state_to_persisted_omits_deploy_id() {
    let state = sample_preview_state();
    let persisted = PersistedPreviewState::from(&state);

    assert_eq!(persisted.preview_id, "pr-42");
    assert_eq!(persisted.app, "myapp");
    assert_eq!(persisted.sha, "abc123def456");
    assert_eq!(persisted.container_id.as_deref(), Some("ctr-abc123"));
    assert_eq!(persisted.port, Some(54321));
    assert_eq!(
        persisted.domain.as_deref(),
        Some("pr-42.preview.example.com")
    );

    // deploy_id is NOT in PersistedPreviewState — compile-time guarantee.
}

#[test]
fn test_persisted_to_preview_state_infers_status_running() {
    let persisted = PersistedPreviewState {
        preview_id: "pr-1".to_string(),
        app: "app".to_string(),
        sha: "sha1".to_string(),
        container_id: Some("ctr-xyz".to_string()),
        pod_name: None,
        port: Some(9000),
        tag: Some("v1".to_string()),
        deployed_at: Utc::now(),
        expires_at: None,
        domain: Some("pr-1.preview.example.com".to_string()),
        manifest_path: None,
    };

    let state = PreviewState::from(persisted);
    assert_eq!(state.status, AppStatus::Running);
    assert!(
        state.deploy_id.is_none(),
        "deploy_id must be None after load"
    );
}

#[test]
fn test_persisted_to_preview_state_infers_status_not_deployed() {
    let persisted = PersistedPreviewState {
        preview_id: "pr-2".to_string(),
        app: "app".to_string(),
        sha: "sha2".to_string(),
        container_id: None,
        pod_name: None,
        port: None,
        tag: None,
        deployed_at: Utc::now(),
        expires_at: None,
        domain: Some("pr-2.preview.example.com".to_string()),
        manifest_path: None,
    };

    let state = PreviewState::from(persisted);
    assert_eq!(state.status, AppStatus::NotDeployed);
}

#[test]
fn test_round_trip_preserves_key_fields() {
    let original = sample_preview_state();
    let persisted = PersistedPreviewState::from(&original);
    let restored = PreviewState::from(persisted);

    assert_eq!(restored.preview_id, original.preview_id);
    assert_eq!(restored.app, original.app);
    assert_eq!(restored.sha, original.sha);
    assert_eq!(restored.container_id, original.container_id);
    assert_eq!(restored.port, original.port);
    assert_eq!(restored.tag, original.tag);
    assert_eq!(restored.domain, original.domain);
    // deploy_id is transient and not persisted
    assert!(restored.deploy_id.is_none());
}

#[test]
fn test_persisted_preview_state_serializes_to_json() {
    let state = sample_preview_state();
    let persisted = PersistedPreviewState::from(&state);

    let json = serde_json::to_string(&persisted).expect("should serialize");
    let deserialized: PersistedPreviewState =
        serde_json::from_str(&json).expect("should deserialize");

    assert_eq!(deserialized.preview_id, "pr-42");
    assert_eq!(deserialized.container_id.as_deref(), Some("ctr-abc123"));
}

// ── Phase 3: resolve_preview_domain tests ─────────────────────────────────

fn server_preview_config(domain: &str) -> Option<ServerPreviewConfig> {
    Some(ServerPreviewConfig {
        domain: domain.to_string(),
        max_per_app: None,
        default_ttl: None,
        max_memory: None,
        max_cpus: None,
    })
}

fn app_preview_config(domain: Option<&str>) -> Option<AppPreviewConfig> {
    Some(AppPreviewConfig {
        domain: domain.map(|d| d.to_string()),
        max: None,
    })
}

/// App-level domain override takes precedence over server-level.
#[test]
fn test_resolve_domain_app_override_wins() {
    let result = resolve_preview_domain(
        "pr-42",
        "testapp",
        &server_preview_config("preview.server.com"),
        &app_preview_config(Some("preview.app.com")),
    );
    assert_eq!(result.unwrap(), "pr-42.preview.app.com");
}

/// Server-level domain is used when app has no domain override.
#[test]
fn test_resolve_domain_server_fallback() {
    let result = resolve_preview_domain(
        "pr-42",
        "testapp",
        &server_preview_config("preview.server.com"),
        &None, // no app preview config
    );
    assert_eq!(result.unwrap(), "pr-42.preview.server.com");
}

/// App-level config exists but without domain → falls back to server.
#[test]
fn test_resolve_domain_app_config_no_domain_falls_back_to_server() {
    let result = resolve_preview_domain(
        "pr-7",
        "testapp",
        &server_preview_config("preview.server.com"),
        &app_preview_config(None), // app config exists but domain is None
    );
    assert_eq!(result.unwrap(), "pr-7.preview.server.com");
}

/// Neither app nor server has preview domain → error.
#[test]
fn test_resolve_domain_neither_configured_returns_error() {
    let result = resolve_preview_domain(
        "pr-42", "testapp", &None, // no server preview config
        &None, // no app preview config
    );
    assert!(
        result.is_err(),
        "should return error when no domain configured"
    );
    let err = result.unwrap_err().message().to_string();
    assert!(
        err.contains("not configured") || err.contains("domain"),
        "error should mention domain config: {err}"
    );
}

/// Preview ID is correctly included as subdomain prefix.
#[test]
fn test_resolve_domain_uses_preview_id_as_subdomain() {
    let result = resolve_preview_domain(
        "feature-foo-bar",
        "testapp",
        &server_preview_config("preview.example.com"),
        &None,
    );
    assert_eq!(result.unwrap(), "feature-foo-bar.preview.example.com");
}

// ── Phase 3: deploy uses correct domain ──────────────────────────────────

/// execute_preview_deploy_inner sets the correct domain when server preview config
/// has a domain set.
#[tokio::test]
async fn test_deploy_sets_correct_domain_from_server_config() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let mut config = test_slip_config(tmp.path().to_path_buf());
    config.preview = Some(ServerPreviewConfig {
        domain: "preview.example.com".to_string(),
        max_per_app: None,
        default_ttl: None,
        max_memory: None,
        max_cpus: None,
    });

    let shared = PreviewSharedState {
        config,
        app_config: test_app_config(),
        preview_states: preview_states.clone(),
        storage_path: tmp.path().to_path_buf(),
        registries: Vec::new(),
        secrets_store: None,
    };
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_ok(), "deploy should succeed: {result:?}");

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(
        state.domain.as_deref(),
        Some("pr-42.preview.example.com"),
        "domain should be pr-42.preview.example.com"
    );

    assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_deploy_uses_app_level_domain_override() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let mut config = test_slip_config(tmp.path().to_path_buf());
    config.preview = Some(ServerPreviewConfig {
        domain: "preview.server.com".to_string(),
        max_per_app: None,
        default_ttl: None,
        max_memory: None,
        max_cpus: None,
    });

    let mut app_config = test_app_config();
    app_config.preview = Some(AppPreviewConfig {
        domain: Some("preview.app.com".to_string()),
        max: None,
    });

    let shared = PreviewSharedState {
        config,
        app_config,
        preview_states: preview_states.clone(),
        storage_path: tmp.path().to_path_buf(),
        registries: Vec::new(),
        secrets_store: None,
    };
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_ok(), "deploy should succeed: {result:?}");

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(
        state.domain.as_deref(),
        Some("pr-42.preview.app.com"),
        "app-level domain should override server domain"
    );
}

#[tokio::test]
async fn test_deploy_fails_when_no_preview_domain_configured() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let mut config = test_slip_config(tmp.path().to_path_buf());
    config.preview = None;
    let shared = PreviewSharedState {
        config,
        app_config: test_app_config(),
        preview_states: preview_states.clone(),
        storage_path: tmp.path().to_path_buf(),
        registries: Vec::new(),
        secrets_store: None,
    };
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err(), "should fail when no domain configured");
    let err = result.unwrap_err().message().to_string();
    assert!(
        err.contains("domain") || err.contains("not configured"),
        "error should mention domain configuration: {err}"
    );
    assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
}

// ── Phase 3: teardown uses correct route name ─────────────────────────────

/// teardown_preview calls remove_route with "{app}-preview-{preview_id}" as the route name.
#[tokio::test]
async fn test_teardown_calls_remove_route_with_correct_name() {
    let tmp = tempfile::tempdir().unwrap();
    let docker = MockDocker::new();
    let caddy = MockCaddy::success();
    let remove_count = caddy.remove_count();
    let preview_states: DashMap<String, PreviewState> = DashMap::new();

    preview_states.insert(
        "testapp:pr-42".to_string(),
        PreviewState {
            preview_id: "pr-42".to_string(),
            app: "testapp".to_string(),
            sha: "abc".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-001".to_string()),
            pod_name: None,
            port: Some(54000),
            tag: Some("v1".to_string()),
            deployed_at: Utc::now(),
            expires_at: None,
            domain: Some("pr-42.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let result = teardown_preview(
        &docker,
        &caddy,
        &preview_states,
        tmp.path(),
        "testapp",
        "pr-42",
    )
    .await;

    assert!(result.is_ok(), "teardown should succeed: {result:?}");

    assert_eq!(
        remove_count.load(Ordering::SeqCst),
        1,
        "remove_route should be called once"
    );

    assert!(preview_states.get("testapp:pr-42").is_none());
}

// ── Phase 4: parse_ttl tests ──────────────────────────────────────────────

#[test]
fn test_parse_ttl_hours() {
    let dur = parse_ttl("72h").unwrap();
    assert_eq!(dur, ChronoDuration::hours(72));
}

#[test]
fn test_parse_ttl_days() {
    let dur = parse_ttl("3d").unwrap();
    assert_eq!(dur, ChronoDuration::days(3));
}

#[test]
fn test_parse_ttl_minutes() {
    let dur = parse_ttl("30m").unwrap();
    assert_eq!(dur, ChronoDuration::minutes(30));
}

#[test]
fn test_parse_ttl_seconds() {
    let dur = parse_ttl("3600s").unwrap();
    assert_eq!(dur, ChronoDuration::seconds(3600));
}

#[test]
fn test_parse_ttl_invalid() {
    let err = parse_ttl("invalid").unwrap_err();
    assert!(
        err.message().contains("invalid TTL"),
        "error should mention TTL: {}",
        err.message()
    );
}

#[test]
fn test_parse_ttl_no_suffix() {
    assert!(parse_ttl("42").is_err());
}

// ── Phase 4: compute_expires_at tests ────────────────────────────────────

#[test]
fn test_compute_expires_at_repo_ttl_takes_priority() {
    let now = Utc::now();
    let repo_ttl = Some(StdDuration::from_secs(3600)); // 1 hour
    let server_ttl = Some("24h");

    let expires = compute_expires_at(now, repo_ttl, server_ttl).unwrap();

    // Should use repo TTL (1h), not server TTL (24h).
    let expected = now + ChronoDuration::hours(1);
    let expires = expires.expect("should have expires_at");
    // Allow ±1 second for test timing.
    let diff = (expires - expected).num_seconds().abs();
    assert!(
        diff <= 1,
        "expires_at should be ~1h from now, diff: {diff}s"
    );
}

#[test]
fn test_compute_expires_at_falls_back_to_server_default() {
    let now = Utc::now();
    let repo_ttl: Option<StdDuration> = None; // no repo TTL
    let server_ttl = Some("24h");

    let expires = compute_expires_at(now, repo_ttl, server_ttl)
        .unwrap()
        .expect("should have expires_at from server default");

    let expected = now + ChronoDuration::hours(24);
    let diff = (expires - expected).num_seconds().abs();
    assert!(
        diff <= 1,
        "expires_at should be ~24h from now, diff: {diff}s"
    );
}

#[test]
fn test_compute_expires_at_none_when_no_ttl_configured() {
    let now = Utc::now();
    let result = compute_expires_at(now, None, None).unwrap();
    assert!(result.is_none(), "expires_at should be None when no TTL");
}

// ── Phase 4: collect_expired_previews tests ───────────────────────────────

/// Expired preview (expires_at in the past) is returned by collect_expired_previews.
#[test]
fn test_collect_expired_previews_returns_expired() {
    let preview_states: DashMap<String, PreviewState> = DashMap::new();
    let past = Utc::now() - ChronoDuration::hours(1);

    preview_states.insert(
        "app1:pr-expired".to_string(),
        PreviewState {
            preview_id: "pr-expired".to_string(),
            app: "app1".to_string(),
            sha: "sha1".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-expired".to_string()),
            pod_name: None,
            port: Some(9001),
            tag: Some("v1".to_string()),
            deployed_at: past - ChronoDuration::hours(1),
            expires_at: Some(past), // already expired
            domain: Some("pr-expired.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let expired = collect_expired_previews(&preview_states);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].0, "app1");
    assert_eq!(expired[0].1, "pr-expired");
}

/// Non-expired preview (expires_at in the future) is NOT returned.
#[test]
fn test_collect_expired_previews_keeps_non_expired() {
    let preview_states: DashMap<String, PreviewState> = DashMap::new();
    let future = Utc::now() + ChronoDuration::hours(24);

    preview_states.insert(
        "app1:pr-fresh".to_string(),
        PreviewState {
            preview_id: "pr-fresh".to_string(),
            app: "app1".to_string(),
            sha: "sha2".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-fresh".to_string()),
            pod_name: None,
            port: Some(9002),
            tag: Some("v2".to_string()),
            deployed_at: Utc::now(),
            expires_at: Some(future), // not yet expired
            domain: Some("pr-fresh.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let expired = collect_expired_previews(&preview_states);
    assert!(
        expired.is_empty(),
        "fresh preview should not be collected for reaping"
    );
}

/// Preview with no expires_at (no TTL) is never expired.
#[test]
fn test_collect_expired_previews_ignores_no_expiry() {
    let preview_states: DashMap<String, PreviewState> = DashMap::new();

    preview_states.insert(
        "app1:pr-no-ttl".to_string(),
        PreviewState {
            preview_id: "pr-no-ttl".to_string(),
            app: "app1".to_string(),
            sha: "sha3".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-no-ttl".to_string()),
            pod_name: None,
            port: Some(9003),
            tag: Some("v3".to_string()),
            deployed_at: Utc::now() - ChronoDuration::days(100),
            expires_at: None, // no TTL configured
            domain: Some("pr-no-ttl.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let expired = collect_expired_previews(&preview_states);
    assert!(
        expired.is_empty(),
        "preview with no TTL should never be reaped"
    );
}

// ── Phase 4: max-limit eviction in execute_preview_deploy_inner ───────────

fn make_preview_repo_config_with_max_toml(max: u32) -> Vec<u8> {
    format!(
        r#"
[app]
name = "testapp"

[preview]
enabled = true
max = {max}
"#
    )
    .into_bytes()
}

#[tokio::test]
async fn preview_never_receives_a_production_provider_binding() {
    let tmp = tempfile::tempdir().unwrap();
    let states = Arc::new(DashMap::new());
    let mut shared = make_shared(&tmp, test_app_config(), states.clone());
    shared.config.providers.onepassword.apps.insert(
        "testapp".into(),
        slip_config::config::EnvironmentBinding {
            credential: None,
            alias: None,
            environment: "abcdefghijklmnopqrstuvwxyz".into(),
            keys: vec![],
        },
    );
    let err = execute_preview_deploy_inner(
        shared,
        &MockDocker::with_repo_config(make_preview_repo_config_with_max_toml(1)),
        &MockCaddy::success(),
        &MockHealth::passing(),
        test_preview_ctx(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("[preview_provider_disabled]"));
    assert!(states.is_empty());
}

#[tokio::test]
async fn failed_preview_pull_preserves_serving_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let states = Arc::new(DashMap::new());
    let old = sample_preview_state();
    states.insert("testapp:pr-42".to_string(), old.clone());
    let result = execute_preview_deploy_inner(
        make_shared(&tmp, test_app_config(), states.clone()),
        &MockDocker::failing_pull(),
        &MockCaddy::success(),
        &MockHealth::passing(),
        test_preview_ctx(),
    )
    .await;
    assert!(result.is_err());
    let serving = states.get("testapp:pr-42").unwrap();
    assert_eq!(serving.status, AppStatus::Running);
    assert_eq!(serving.container_id, old.container_id);
    assert_eq!(serving.deploy_id, old.deploy_id);
}

#[tokio::test]
async fn secret_failure_precedes_eviction_and_preserves_running_preview() {
    let tmp = tempfile::tempdir().unwrap();
    let docker = MockDocker::with_repo_config(make_preview_repo_config_with_max_toml(1));
    let states = Arc::new(DashMap::new());
    for id in ["pr-42", "pr-43"] {
        states.insert(
            format!("testapp:{id}"),
            PreviewState {
                app: "testapp".into(),
                preview_id: id.into(),
                ..sample_preview_state()
            },
        );
    }
    let mut shared = make_shared(&tmp, test_app_config(), states.clone());
    let root = tmp.path().join("secrets");
    shared.secrets_store = Some(slip_secrets::secrets::SecretsStore::new(root.clone()).unwrap());
    std::fs::write(root.join("testapp"), "wrong type").unwrap();
    let err = execute_preview_deploy_inner(
        shared,
        &docker,
        &MockCaddy::success(),
        &MockHealth::passing(),
        test_preview_ctx(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("[secrets_read_failed]"));
    assert_eq!(docker.stop_count().load(Ordering::SeqCst), 0);
    assert_eq!(states.len(), 2);
    let current = states.get("testapp:pr-42").unwrap();
    assert_eq!(current.status, AppStatus::Running);
    assert_eq!(current.container_id.as_deref(), Some("ctr-abc123"));
}

/// Deploying when max=2 and 2 existing previews → oldest is evicted.
#[tokio::test]
async fn test_max_limit_eviction_evicts_oldest_when_at_max() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_with_max_toml(2);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let stop_count = docker.stop_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::<String, PreviewState>::new());

    let old_time = Utc::now() - ChronoDuration::hours(2);
    let newer_time = Utc::now() - ChronoDuration::hours(1);

    // Insert 2 existing previews: one older, one newer.
    preview_states.insert(
        "testapp:pr-old".to_string(),
        PreviewState {
            preview_id: "pr-old".to_string(),
            app: "testapp".to_string(),
            sha: "sha-old".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-old".to_string()),
            pod_name: None,
            port: Some(51001),
            tag: Some("old-tag".to_string()),
            deployed_at: old_time, // oldest
            expires_at: None,
            domain: Some("pr-old.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );
    preview_states.insert(
        "testapp:pr-newer".to_string(),
        PreviewState {
            preview_id: "pr-newer".to_string(),
            app: "testapp".to_string(),
            sha: "sha-newer".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-newer".to_string()),
            pod_name: None,
            port: Some(51002),
            tag: Some("newer-tag".to_string()),
            deployed_at: newer_time, // not oldest
            expires_at: None,
            domain: Some("pr-newer.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    // Deploy a new preview (pr-42) — this is the 3rd, but max=2.
    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx(); // preview_id = "pr-42"

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(
        result.is_ok(),
        "deploy should succeed despite eviction: {result:?}"
    );

    // The oldest preview (pr-old) should have been evicted.
    assert!(
        preview_states.get("testapp:pr-old").is_none(),
        "oldest preview should be evicted"
    );

    // The newer preview should survive.
    assert!(
        preview_states.get("testapp:pr-newer").is_some(),
        "newer preview should survive"
    );

    // The new preview should be running.
    let new_state = preview_states
        .get("testapp:pr-42")
        .expect("new preview should be in state");
    assert_eq!(new_state.status, AppStatus::Running);

    // stop_and_remove should have been called at least once (for the evicted preview).
    assert!(
        stop_count.load(Ordering::SeqCst) >= 1,
        "at least one container should be stopped for eviction"
    );
}

/// Deploying when max=3 and only 1 existing preview → no eviction needed.
#[tokio::test]
async fn test_max_limit_no_eviction_when_under_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_with_max_toml(3);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let stop_count = docker.stop_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::<String, PreviewState>::new());

    // Insert 1 existing preview — well under max=3.
    preview_states.insert(
        "testapp:pr-existing".to_string(),
        PreviewState {
            preview_id: "pr-existing".to_string(),
            app: "testapp".to_string(),
            sha: "sha-existing".to_string(),
            status: AppStatus::Running,
            container_id: Some("ctr-existing".to_string()),
            pod_name: None,
            port: Some(51003),
            tag: Some("existing-tag".to_string()),
            deployed_at: Utc::now() - ChronoDuration::hours(1),
            expires_at: None,
            domain: Some("pr-existing.preview.example.com".to_string()),
            manifest_path: None,
            deploy_id: None,
        },
    );

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx(); // preview_id = "pr-42"

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_ok(), "deploy should succeed: {result:?}");

    // Existing preview should still be there (no eviction).
    assert!(
        preview_states.get("testapp:pr-existing").is_some(),
        "existing preview should survive when under limit"
    );

    // New preview should be deployed.
    let new_state = preview_states
        .get("testapp:pr-42")
        .expect("new preview in state");
    assert_eq!(new_state.status, AppStatus::Running);

    // No container should be stopped for eviction (only the new one's health check would stop it on failure).
    // stop_and_remove should be 0 since health passes.
    assert_eq!(
        stop_count.load(Ordering::SeqCst),
        0,
        "no eviction should occur when under limit"
    );
}

// ── Phase 4: TTL set on deployed preview ──────────────────────────────────

/// When server default_ttl is configured, preview gets expires_at set.
#[tokio::test]
async fn test_deploy_sets_expires_at_from_server_default_ttl() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true); // no repo TTL
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let mut config = test_slip_config(tmp.path().to_path_buf());
    config.preview = Some(ServerPreviewConfig {
        domain: "preview.example.com".to_string(),
        max_per_app: None,
        default_ttl: Some("24h".to_string()),
        max_memory: None,
        max_cpus: None,
    });

    let shared = PreviewSharedState {
        config,
        app_config: test_app_config(),
        preview_states: preview_states.clone(),
        storage_path: tmp.path().to_path_buf(),
        registries: Vec::new(),
        secrets_store: None,
    };
    let ctx = test_preview_ctx();

    let before = Utc::now();
    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;
    assert!(result.is_ok(), "deploy should succeed: {result:?}");

    let state = preview_states.get("testapp:pr-42").unwrap();
    let expires_at = state.expires_at.expect("expires_at should be set");
    let expected = before + ChronoDuration::hours(24);

    // expires_at should be roughly 24h from now (allow 5s tolerance).
    let diff = (expires_at - expected).num_seconds().abs();
    assert!(
        diff <= 5,
        "expires_at should be ~24h from deploy, diff: {diff}s"
    );
}

/// When no TTL is configured (repo or server), preview gets no expires_at.
#[tokio::test]
async fn test_deploy_no_expires_at_when_no_ttl_configured() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_preview_repo_config_toml(true); // no repo TTL
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    // Server config has no default_ttl.
    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;
    assert!(result.is_ok(), "deploy should succeed: {result:?}");

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert!(
        state.expires_at.is_none(),
        "no expires_at when no TTL configured"
    );
}

// ── Phase 5: effective_preview_resources tests ────────────────────────────

fn make_resource_config(memory: Option<&str>, cpus: Option<&str>) -> ResourceConfig {
    ResourceConfig {
        memory: memory.map(|s| s.to_string()),
        cpus: cpus.map(|s| s.to_string()),
        pids_limit: None,
    }
}

fn make_repo_resource(memory: Option<&str>, cpus: Option<&str>) -> Option<ResourceConfig> {
    Some(make_resource_config(memory, cpus))
}

#[test]
fn effective_preview_resources_caps_pids_limit_at_app_default() {
    let app_defaults = ResourceConfig {
        memory: Some("512m".into()),
        cpus: Some("1.0".into()),
        pids_limit: Some(64),
    };
    let raise = Some(ResourceConfig {
        pids_limit: Some(256),
        ..Default::default()
    });
    assert_eq!(
        effective_preview_resources(&raise, &None, &app_defaults).pids_limit,
        Some(64),
        "preview must not raise app-level pids_limit"
    );

    let tighten = Some(ResourceConfig {
        pids_limit: Some(32),
        ..Default::default()
    });
    assert_eq!(
        effective_preview_resources(&tighten, &None, &app_defaults).pids_limit,
        Some(32),
        "preview may tighten app-level pids_limit"
    );

    let uncapped = ResourceConfig::default();
    assert_eq!(
        effective_preview_resources(&raise, &None, &uncapped).pids_limit,
        Some(256)
    );
}

fn make_server_preview_config_with_limits(
    max_memory: Option<&str>,
    max_cpus: Option<&str>,
) -> Option<ServerPreviewConfig> {
    Some(ServerPreviewConfig {
        domain: "preview.example.com".to_string(),
        max_per_app: None,
        default_ttl: None,
        max_memory: max_memory.map(|s| s.to_string()),
        max_cpus: max_cpus.map(|s| s.to_string()),
    })
}

/// Only repo resources set — no server caps — should use repo values.
#[test]
fn test_effective_preview_resources_repo_only() {
    let result = effective_preview_resources(
        &make_repo_resource(Some("256m"), Some("0.5")),
        &None, // no server caps
        &make_resource_config(Some("512m"), Some("1.0")),
    );
    assert_eq!(result.memory.as_deref(), Some("256m"));
    assert_eq!(result.cpus.as_deref(), Some("0.5"));
}

/// Repo requests more than server allows → capped at server maximum.
#[test]
fn test_effective_preview_resources_server_caps_memory() {
    let result = effective_preview_resources(
        &make_repo_resource(Some("1g"), Some("2.0")),
        &make_server_preview_config_with_limits(Some("512m"), Some("1.0")),
        &make_resource_config(None, None),
    );
    // 1g > 512m → capped to 512m
    assert_eq!(result.memory.as_deref(), Some("512m"));
    // 2.0 > 1.0 → capped to 1.0
    assert_eq!(result.cpus.as_deref(), Some("1.0"));
}

/// Neither repo nor server limits set → falls back to app defaults.
#[test]
fn test_effective_preview_resources_neither() {
    let app_default = make_resource_config(Some("128m"), Some("0.25"));
    let result = effective_preview_resources(
        &None, // no repo preview resources
        &None, // no server caps
        &app_default,
    );
    assert_eq!(result.memory.as_deref(), Some("128m"));
    assert_eq!(result.cpus.as_deref(), Some("0.25"));
}

/// Repo requests less than server cap → repo value is used (no artificial lowering).
#[test]
fn test_effective_preview_resources_repo_under_cap() {
    let result = effective_preview_resources(
        &make_repo_resource(Some("256m"), Some("0.5")),
        &make_server_preview_config_with_limits(Some("1g"), Some("2.0")),
        &make_resource_config(Some("512m"), Some("1.0")),
    );
    // repo (256m) < cap (1g) → use repo value
    assert_eq!(result.memory.as_deref(), Some("256m"));
    // repo (0.5) < cap (2.0) → use repo value
    assert_eq!(result.cpus.as_deref(), Some("0.5"));
}

/// No repo resources, server has a cap → cap applies to app default.
#[test]
fn test_effective_preview_resources_no_repo_cap_on_default() {
    // App default is 2g, server cap is 512m → result is 512m
    let result = effective_preview_resources(
        &None,
        &make_server_preview_config_with_limits(Some("512m"), None),
        &make_resource_config(Some("2g"), Some("1.0")),
    );
    assert_eq!(result.memory.as_deref(), Some("512m"));
    // No CPU cap set → keeps app default
    assert_eq!(result.cpus.as_deref(), Some("1.0"));
}

// ── Phase 5: hook tests ───────────────────────────────────────────────────

fn make_repo_config_with_hooks_toml(migrate: Option<&str>, seed: Option<&str>) -> Vec<u8> {
    let mut toml = r#"
[app]
name = "testapp"

[preview]
enabled = true
"#
    .to_string();

    if migrate.is_some() || seed.is_some() {
        toml.push_str("\n[preview.hooks]\n");
        if let Some(m) = migrate {
            toml.push_str(&format!("migrate = \"{m}\"\n"));
        }
        if let Some(s) = seed {
            toml.push_str(&format!("seed = \"{s}\"\n"));
        }
    }

    toml.into_bytes()
}

/// Both migrate and seed succeed → preview reaches Running.
#[tokio::test]
async fn test_preview_deploy_hooks_success() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes =
        make_repo_config_with_hooks_toml(Some("rails db:migrate"), Some("rails db:seed"));
    let docker = MockDocker::with_exec_results(
        repo_config_bytes,
        vec![Ok("Migrated OK".to_string()), Ok("Seeded OK".to_string())],
    );
    let exec_count = docker.exec_call_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_ok(), "should succeed when hooks pass: {result:?}");

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(state.status, AppStatus::Running);

    // Both hooks should have been called.
    assert_eq!(
        exec_count.load(Ordering::SeqCst),
        2,
        "both hooks should be executed"
    );
}

/// Migrate hook fails → preview not Running, container stopped.
#[tokio::test]
async fn test_preview_deploy_migrate_hook_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes =
        make_repo_config_with_hooks_toml(Some("rails db:migrate"), Some("rails db:seed"));
    let docker = MockDocker::with_exec_results(
        repo_config_bytes,
        vec![Err(RuntimeError::ExecFailed("migration error".to_string()))],
    );
    let stop_count = docker.stop_count();
    let exec_count = docker.exec_call_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err(), "should fail when migrate hook fails");
    let err = result.unwrap_err();
    assert!(
        matches!(err, DeployError::HookFailed(_)),
        "error should be HookFailed"
    );
    assert!(
        err.message().contains("migrate"),
        "error should mention 'migrate': {}",
        err.message()
    );

    // Container should be stopped on hook failure.
    assert!(
        stop_count.load(Ordering::SeqCst) >= 1,
        "container should be stopped after hook failure"
    );

    // Only migrate should have been called (seed should not run after failure).
    assert_eq!(
        exec_count.load(Ordering::SeqCst),
        1,
        "only migrate hook should be called"
    );

    // Preview should be in Failed state.
    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(state.status, AppStatus::Failed);

    // Caddy route should NOT have been set.
    assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
}

/// Seed hook fails after migrate succeeds → preview not Running.
#[tokio::test]
async fn test_preview_deploy_seed_hook_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes =
        make_repo_config_with_hooks_toml(Some("rails db:migrate"), Some("rails db:seed"));
    let docker = MockDocker::with_exec_results(
        repo_config_bytes,
        vec![
            Ok("Migrated OK".to_string()),
            Err(RuntimeError::ExecFailed("seed error".to_string())),
        ],
    );
    let stop_count = docker.stop_count();
    let exec_count = docker.exec_call_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_err(), "should fail when seed hook fails");
    let err = result.unwrap_err();
    assert!(
        matches!(err, DeployError::HookFailed(_)),
        "error should be HookFailed"
    );
    assert!(
        err.message().contains("seed"),
        "error should mention 'seed': {}",
        err.message()
    );

    // Both hooks should have been called (migrate succeeded, seed failed).
    assert_eq!(
        exec_count.load(Ordering::SeqCst),
        2,
        "migrate and seed hooks should both be called"
    );

    // Container should be stopped after seed failure.
    assert!(
        stop_count.load(Ordering::SeqCst) >= 1,
        "container should be stopped after seed failure"
    );

    // Caddy route should NOT have been set.
    assert_eq!(caddy.set_route_count.load(Ordering::SeqCst), 0);
}

/// No hooks configured → deploy succeeds without any exec calls.
#[tokio::test]
async fn test_preview_deploy_no_hooks() {
    let tmp = tempfile::tempdir().unwrap();
    // Repo config with preview enabled but no hooks section.
    let repo_config_bytes = make_preview_repo_config_toml(true);
    let docker = MockDocker::with_repo_config(repo_config_bytes);
    let exec_count = docker.exec_call_count();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;

    assert!(result.is_ok(), "should succeed with no hooks: {result:?}");
    assert_eq!(
        exec_count.load(Ordering::SeqCst),
        0,
        "no exec calls when no hooks configured"
    );

    let state = preview_states.get("testapp:pr-42").unwrap();
    assert_eq!(state.status, AppStatus::Running);
}

/// Migrate runs before seed (ordering guarantee).
#[tokio::test]
async fn test_hook_ordering_migrate_before_seed() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_config_bytes = make_repo_config_with_hooks_toml(Some("migrate-cmd"), Some("seed-cmd"));
    let docker = MockDocker::with_exec_results(
        repo_config_bytes,
        vec![Ok("ok".to_string()), Ok("ok".to_string())],
    );
    let exec_commands = docker.exec_commands();
    let caddy = MockCaddy::success();
    let health = MockHealth::passing();
    let preview_states = Arc::new(DashMap::new());

    let shared = make_shared(&tmp, test_app_config(), preview_states.clone());
    let ctx = test_preview_ctx();

    let result = execute_preview_deploy_inner(shared, &docker, &caddy, &health, ctx).await;
    assert!(result.is_ok(), "should succeed: {result:?}");

    let commands = exec_commands.lock().unwrap();
    assert_eq!(commands.len(), 2, "exactly two exec calls");

    // First command should contain the migrate command.
    let first = &commands[0];
    assert!(
        first.last().map(|s| s.as_str()) == Some("migrate-cmd"),
        "first exec should be migrate: {first:?}"
    );

    // Second command should contain the seed command.
    let second = &commands[1];
    assert!(
        second.last().map(|s| s.as_str()) == Some("seed-cmd"),
        "second exec should be seed: {second:?}"
    );
}

// ── Preview volume tests ──────────────────────────────────────────────────

#[test]
fn derive_preview_volumes_transforms_host_path() {
    let volumes = vec![
        slip_config::merge::MergedVolume {
            host_path: "/data/myapp".to_string(),
            mount_path: "/app/data".to_string(),
            read_only: false,
        },
        slip_config::merge::MergedVolume {
            host_path: "/var/lib/slip/config".to_string(),
            mount_path: "/app/config".to_string(),
            read_only: true,
        },
    ];

    let preview = super::derive_preview_volumes(&volumes, "pr-42");

    assert_eq!(preview.len(), 2);
    assert_eq!(preview[0].host_path, "/data/myapp/previews/pr-42/");
    assert_eq!(preview[0].mount_path, "/app/data");
    assert!(!preview[0].read_only);
    assert_eq!(preview[1].host_path, "/var/lib/slip/config/previews/pr-42/");
    assert_eq!(preview[1].mount_path, "/app/config");
    assert!(preview[1].read_only);
}

#[test]
fn derive_preview_volumes_empty_input() {
    let volumes: Vec<slip_config::merge::MergedVolume> = vec![];
    let preview = super::derive_preview_volumes(&volumes, "pr-42");
    assert!(preview.is_empty());
}

#[test]
fn derive_preview_volumes_preserves_read_only() {
    let volumes = vec![slip_config::merge::MergedVolume {
        host_path: "/data/app".to_string(),
        mount_path: "/mnt".to_string(),
        read_only: true,
    }];
    let preview = super::derive_preview_volumes(&volumes, "test-1");
    assert!(preview[0].read_only);
}

// ── Preview deploy timeout tests ──────────────────────────────────────────

/// Build an `DeploymentEngine` for preview timeout tests.
fn make_preview_timeout_test_state(
    docker: MockDocker,
    timeout_secs: u64,
) -> Arc<crate::DeploymentEngine> {
    let mut apps = HashMap::new();
    apps.insert("testapp".to_string(), test_app_config());

    let secrets_tmp = tempfile::tempdir().expect("tempdir for secrets");
    let secrets_path = secrets_tmp.path().to_path_buf();
    Box::leak(Box::new(secrets_tmp));

    let mut config = test_slip_config(tempfile::tempdir().unwrap().path().to_path_buf());
    config.deploy = Some(slip_config::config::ServerDeployConfig {
        timeout: Duration::from_secs(timeout_secs),
        preview_timeout: Duration::from_secs(timeout_secs),
        ..Default::default()
    });

    Arc::new(crate::DeploymentEngine {
        config,
        apps: Arc::new(RwLock::new(apps)),
        deploy_locks: DashMap::new(),
        runtime: Arc::new(docker),
        caddy: slip_proxy::caddy::CaddyClient::new("http://127.0.0.1:19999".to_string()),
        health: crate::health::HealthChecker::new(),
        app_states: RwLock::new(HashMap::new()),
        deploys: DashMap::new(),
        db: slip_storage::db::Db::open_in_memory().unwrap(),
        preview_states: Arc::new(DashMap::new()),
        preview_locks: DashMap::new(),
        secrets_store: slip_secrets::secrets::SecretsStore::new(secrets_path).unwrap(),
        services: None,
    })
}

/// A hung preview pull should time out and mark the preview as Failed.
#[tokio::test(start_paused = true)]
async fn test_preview_deploy_timeout() {
    let docker = MockDocker::hung_pull();
    let state = make_preview_timeout_test_state(docker, 1);

    let ctx = PreviewDeployContext {
        deploy_id: "dep_preview_timeout".to_string(),
        app_name: "testapp".to_string(),
        image: "ghcr.io/org/testapp".to_string(),
        tag: "sha-abc123".to_string(),
        preview_id: "pr-timeout".to_string(),
        sha: "abc123def456".to_string(),
        images: HashMap::new(),
    };

    execute_preview_deploy(state.clone(), ctx).await;

    // Preview state should be Failed.
    let state_entry = state.preview_states.get("testapp:pr-timeout");
    assert!(
        state_entry.is_some(),
        "preview state should exist after deploy attempt"
    );
    assert_eq!(
        state_entry.unwrap().status,
        AppStatus::Failed,
        "preview should be marked as Failed after timeout"
    );
}
