use slip_core::error::RuntimeError;

/// Errors that can occur when interacting with the Docker daemon.
#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    #[error("docker API error: {0}")]
    Api(#[from] bollard::errors::Error),
    #[error("image pull failed: {0}")]
    PullFailed(String),
    #[error("no host port assigned to container")]
    NoPortAssigned,
    #[error("container {0} is not running after start")]
    ContainerNotRunning(String),
    #[error("invalid container configuration: {0}")]
    InvalidConfig(String),
}

impl From<DockerError> for RuntimeError {
    fn from(e: DockerError) -> Self {
        match e {
            DockerError::Api(e) => RuntimeError::ContainerError(e.to_string()),
            DockerError::PullFailed(msg) => RuntimeError::PullFailed(msg),
            DockerError::NoPortAssigned => RuntimeError::NoPortAssigned,
            DockerError::ContainerNotRunning(id) => RuntimeError::ContainerNotRunning(id),
            DockerError::InvalidConfig(msg) => RuntimeError::ContainerError(msg),
        }
    }
}
