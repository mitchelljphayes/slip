/// Errors that can occur during container health checking.
#[derive(Debug, thiserror::Error)]
pub enum HealthError {
    #[error("unhealthy after {retries} attempts at {url}")]
    Unhealthy { retries: u32, url: String },
    /// At least one probe attempt received an HTTP response whose status was
    /// not in `expect_status`. Carries the canonical `expected` string, the
    /// `actual` status code of the last attempt that received a response, the
    /// probe `url`, and the number of `attempts` made. **No response bodies or
    /// headers are ever stored** (SLIP-103 D6).
    #[error(
        "health check failed: expected {expected}, got {actual} at {url} after {attempts} attempts"
    )]
    UnexpectedStatus {
        expected: String,
        actual: u16,
        url: String,
        attempts: u32,
    },
}

/// Runtime-agnostic errors for container/pod operations.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("runtime connection error: {0}")]
    Connection(String),
    #[error("image pull failed: {0}")]
    PullFailed(String),
    #[error("container operation failed: {0}")]
    ContainerError(String),
    #[error("no host port assigned")]
    NoPortAssigned,
    #[error("container {0} is not running")]
    ContainerNotRunning(String),
    #[error("network error: {0}")]
    NetworkError(String),
    #[error("operation not supported by this runtime: {0}")]
    Unsupported(String),
    #[error("exec in container failed: {0}")]
    ExecFailed(String),
}
