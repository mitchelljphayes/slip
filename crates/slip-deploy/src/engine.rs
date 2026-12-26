use dashmap::DashMap;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::{Mutex, RwLock};

use crate::{AppRuntimeState, DeployContext, HealthChecker, PreviewState};
use slip_config::config::{AppConfig, SlipConfig};
use slip_config::secret_spec::{SecretCheck, SecretSpec};
use slip_core::{AppStatus, TriggerSource};
use slip_proxy::CaddyClient;
use slip_runtime::runtime::RuntimeBackend;
use slip_secrets::{SecretsStore, resolution};
use slip_storage::Db;

#[derive(Debug, PartialEq, Eq)]
pub enum RedeployError {
    Unavailable,
    Timeout,
}

pub struct DeploymentEngine {
    /// Daemon-level configuration (auth secret, Caddy URL, etc.).
    pub config: SlipConfig,
    /// Per-application configurations keyed by app name.
    pub apps: Arc<RwLock<HashMap<String, AppConfig>>>,
    pub deploy_locks: DashMap<String, Arc<Mutex<()>>>,
    /// Container runtime backend (Docker, Podman, etc.).
    pub runtime: Arc<dyn RuntimeBackend>,
    /// Caddy admin API client.
    pub caddy: CaddyClient,
    /// HTTP health checker.
    pub health: HealthChecker,
    /// Runtime state for each app (current container, port, tag, etc.).
    pub app_states: RwLock<HashMap<String, AppRuntimeState>>,
    /// Recent deploy contexts keyed by app name (latest deploy per app).
    ///
    /// This is a write-through cache: every deploy is persisted to SQLite and
    /// also stored here for fast reads.  On daemon startup the cache is
    /// populated from SQLite.
    pub deploys: DashMap<String, DeployContext>,
    /// SQLite-backed deploy history store.
    pub db: Db,
    /// Active preview deployment states keyed by `"{app}:{preview_id}"`.
    pub preview_states: Arc<DashMap<String, PreviewState>>,
    /// Per-preview deploy locks; prevents concurrent deploys for the same preview.
    ///
    /// Keyed by `"{app}:{preview_id}"`. Allows preview deploys to run concurrently
    /// with production deploys and other previews.
    pub preview_locks: DashMap<String, Arc<Mutex<()>>>,
    /// File-system backed secret storage (one file per secret with 0o600 perms).
    pub secrets_store: SecretsStore,
    /// Managed-service controller (SLIP-106 Part 3). None when services
    /// framework is not configured (non-rootful runtime or unsupported platform).
    pub services: Option<Arc<slip_services::services::ServiceController>>,
}

impl DeploymentEngine {
    pub fn try_lock_app(
        &self,
        name: &str,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, tokio::sync::TryLockError> {
        let lock = self
            .deploy_locks
            .entry(name.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();
        lock.try_lock_owned()
    }

    pub fn record_deploy(&self, ctx: &DeployContext) {
        crate::deploy::record_transition(&self.deploys, &self.db, ctx);
    }

    pub async fn check_secrets(
        &self,
        name: &str,
        requested: Option<&SecretSpec>,
    ) -> Result<SecretCheck, String> {
        let deployed = self
            .app_states
            .read()
            .await
            .get(name)
            .and_then(|s| s.secret_revision.clone());
        let spec = requested.or_else(|| deployed.as_ref()?.declaration.as_ref());
        let snapshot = resolution::load(
            name,
            Some(&self.secrets_store),
            spec,
            self.config.providers.onepassword.apps.get(name),
            "production",
            resolution::read,
        )
        .await?;
        Ok(snapshot.check(deployed.as_ref()))
    }

    /// The caller must hold the app lock from inspection through rollout.
    pub async fn prepare_redeploy(
        &self,
        name: String,
        deploy_id: String,
    ) -> Result<DeployContext, RedeployError> {
        let current = self
            .app_states
            .read()
            .await
            .get(&name)
            .cloned()
            .ok_or(RedeployError::Unavailable)?;
        if current.status != AppStatus::Running
            || current.current_pod_name.is_some()
            || current.kind.as_deref() == Some("pod")
        {
            return Err(RedeployError::Unavailable);
        }
        let id = current
            .current_container_id
            .ok_or(RedeployError::Unavailable)?;
        let tag = current.current_tag.ok_or(RedeployError::Unavailable)?;
        let image = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.runtime.running_image_id(&id, &name, &tag),
        )
        .await
        .map_err(|_| RedeployError::Timeout)?
        .map_err(|_| RedeployError::Unavailable)?;
        if !slip_runtime::runtime::is_image_id(&image) {
            return Err(RedeployError::Unavailable);
        }
        Ok(DeployContext::new(
            deploy_id,
            name,
            image,
            tag,
            TriggerSource::Cli,
        ))
    }

    pub fn launch(self: &Arc<Self>, guard: tokio::sync::OwnedMutexGuard<()>, ctx: DeployContext) {
        self.record_deploy(&ctx);
        let engine = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            crate::execute_deploy(engine, ctx).await;
        });
    }
}
