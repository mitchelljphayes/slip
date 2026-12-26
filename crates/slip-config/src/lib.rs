mod error;
pub use error::ConfigError;
pub mod config;
pub mod merge;
pub mod needs;
pub mod repo_config;
pub mod secret_spec;
pub mod status_expectation;
pub mod validate;

pub use config::{
    AppConfig, AppInfo, AppPreviewConfig, AppSecurityConfig, AuthConfig, CaddyConfig,
    CaddyTlsConfig, DEFAULT_HOOK_TIMEOUT, DeployConfig, DeployHooksConfig, DeployUpdate,
    EnvFileConfig, EnvironmentBinding, HealthConfig, NetworkConfig, PreSwapHookConfig,
    ReconcileConfig, RegistriesConfig, RegistryEntry, ResolveMode, ResourceConfig, RouteEntry,
    RoutingConfig, RuntimeConfig, ServerConfig, ServerDeployConfig, ServerPreviewConfig,
    SlipConfig, StorageConfig, TlsStrategy, VolumeConfig, format_duration, is_ts_net_host,
    load_config, load_config_check, load_config_with_mode, normalize_registry_url, parse_env_file,
    parse_tmpfs_entry, resolve_acme_email, resolve_env_vars, resolve_env_vars_warn,
    validate_app_command, validate_pre_swap_hook, validate_resource_config,
    validate_security_config, validate_tls_strategy,
};
pub use merge::{MergedConfig, MergedVolume, merge_config};
pub use needs::{
    CANONICAL_KV_ENV, CANONICAL_PG_ENV, CANONICAL_S3_ENV, MAX_ALIAS_LEN, Need, NeedError, NeedType,
    validate_alias, validate_needs,
};
pub use repo_config::{
    PreviewConfig, RemoteConfig, RepoConfig, RepoDeployConfig, RepoVolume, parse_repo_config,
};
pub use secret_spec::{Revision, SecretSpec};
pub use validate::{
    ValidationError, ValidationResult, parse_and_validate, validate_image_refs,
    validate_merged_volumes, validate_pod_manifest, validate_repo_config, validate_volumes,
};
