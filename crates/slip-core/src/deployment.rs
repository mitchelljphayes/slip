use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, path::PathBuf};
// ─── Status types ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployStatus {
    Accepted,
    Pulling,
    /// Extracting and merging repo config from the image.
    Configuring,
    /// Running the one-shot pre-swap deploy hook.
    RunningHook,
    Starting,
    HealthChecking,
    Switching,
    /// Recreate: stopping old container (downtime begins).
    StoppingOld,
    /// Recreate: removing Caddy route during downtime.
    RemovingRoute,
    /// Recreate: rollback — restarting old container.
    RestartingOld,
    Completed,
    Failed,
}

impl<'de> serde::Deserialize<'de> for DeployStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "accepted" => Ok(Self::Accepted),
            "pulling" => Ok(Self::Pulling),
            "configuring" => Ok(Self::Configuring),
            "running_hook" => Ok(Self::RunningHook),
            "starting" => Ok(Self::Starting),
            "health_checking" => Ok(Self::HealthChecking),
            "switching" => Ok(Self::Switching),
            "stopping_old" => Ok(Self::StoppingOld),
            "removing_route" => Ok(Self::RemovingRoute),
            "restarting_old" => Ok(Self::RestartingOld),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            // Unknown variants from older persisted state map to Failed
            _ => Ok(Self::Failed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerSource {
    Webhook,
    Cli,
    Rollback,
}

// ─── Deploy context ───────────────────────────────────────────────────────────

/// All data describing a single deploy attempt.
#[derive(Debug, Clone, Serialize)]
pub struct DeployContext {
    pub id: String,
    pub app: String,
    pub image: String,
    pub tag: String,
    /// Optional per-container image overrides: container_name → full image reference.
    #[serde(default)]
    pub images: HashMap<String, String>,
    pub status: DeployStatus,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
    pub triggered_by: TriggerSource,
    pub new_container_id: Option<String>,
    pub new_port: Option<u16>,
    /// Pod name created during pod deploys (None for container deploys).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_pod_name: Option<String>,
    /// Path to the rendered manifest written during pod deploys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_manifest_path: Option<PathBuf>,
    /// Set when rollback cannot restore the previous workload or its routes.
    #[serde(default)]
    pub rollback_failed: bool,
}

impl DeployContext {
    pub fn new(
        id: String,
        app: String,
        image: String,
        tag: String,
        triggered_by: TriggerSource,
    ) -> Self {
        Self {
            id,
            app,
            image,
            tag,
            images: HashMap::new(),
            status: DeployStatus::Accepted,
            started_at: Utc::now(),
            finished_at: None,
            error: None,
            triggered_by,
            new_container_id: None,
            new_port: None,
            new_pod_name: None,
            new_manifest_path: None,
            rollback_failed: false,
        }
    }

    /// Mark the deploy as failed, recording the error message and finish time.
    pub fn fail(&mut self, error: &str) {
        self.status = DeployStatus::Failed;
        self.finished_at = Some(Utc::now());
        self.error = Some(error.to_string());
        tracing::error!(
            deploy_id = %self.id,
            app = %self.app,
            error = error,
            "deploy failed"
        );
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub enum AppStatus {
    #[default]
    NotDeployed,
    Running,
    Deploying,
    Failed,
}
