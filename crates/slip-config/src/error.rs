use std::path::PathBuf;

/// Errors that can occur when loading or parsing configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read {path}: {source}")]
    ReadFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("failed to parse {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },

    #[error("missing environment variable ${var} in {context}")]
    MissingEnvVar { var: String, context: String },

    #[error("app name mismatch: filename '{filename}' but config says '{config_name}'")]
    NameMismatch {
        filename: String,
        config_name: String,
    },

    #[error("failed to serialize config: {0}")]
    Serialize(String),

    #[error("failed to write {path}: {source}")]
    WriteFile {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("failed to delete {path}: {source}")]
    DeleteFile {
        path: PathBuf,
        source: std::io::Error,
    },

    /// A volume declared in the repo config has no matching `host_path` in the
    /// server config.
    #[error(
        "volume mount '{mount_path}' declared in repo config has no corresponding host_path in server config"
    )]
    VolumeMissingHostPath { mount_path: String },

    /// A merge error occurred (e.g., route count mismatch).
    #[error("merge error: {0}")]
    Merge(String),

    /// Invalid deploy strategy value.
    #[error("invalid deploy strategy '{strategy}': valid values are {valid:?}")]
    InvalidStrategy {
        strategy: String,
        valid: Vec<&'static str>,
    },

    /// Internal error (e.g. crypto RNG failure).
    #[error("internal error: {0}")]
    Internal(String),
}
