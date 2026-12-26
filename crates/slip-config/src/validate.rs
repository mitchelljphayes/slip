//! Validation module for slip.toml config files and pod manifests.
//!
//! Provides comprehensive validation for repo-side configuration including:
//! - TOML parsing with error location reporting
//! - Config field validation (app name, kind, manifest paths)
//! - Pod manifest YAML validation (K8s required fields)
//! - Container reference validation
//! - Preview configuration validation
//! - Image reference validation (strict mode)

use std::path::Path;

use serde::Serialize;
use serde_yaml::Value;

use crate::repo_config::{PreviewConfig, RepoConfig, parse_repo_config};

// ─── Error Types ──────────────────────────────────────────────────────────────

/// Errors that can occur during validation.
#[derive(Debug, Clone, thiserror::Error, Serialize)]
#[serde(tag = "type")]
pub enum ValidationError {
    /// TOML parse error with location information.
    #[error("TOML parse error at line {line}, column {column}: {message}")]
    TomlParse {
        message: String,
        line: usize,
        column: usize,
    },

    /// Pod manifest file not found.
    #[error("pod manifest not found: {path}")]
    ManifestNotFound { path: String },

    /// Pod manifest YAML parse error.
    #[error("pod manifest parse error: {message}")]
    ManifestParse { message: String },

    /// Required Kubernetes field missing from pod manifest.
    #[error("pod manifest missing required field: {field}")]
    ManifestMissingField { field: String },

    /// Pod manifest has wrong kind (not "Pod").
    #[error("pod manifest has invalid kind: expected '{expected}', got '{got}'")]
    ManifestInvalidKind { expected: String, got: String },

    /// Referenced container not found in pod manifest.
    #[error("container '{name}' not found in pod manifest{context}")]
    ContainerNotFound { name: String, context: String },

    /// Pod kind specified but no manifest path provided.
    #[error("kind is 'pod' but no manifest path specified")]
    MissingManifest,

    /// Invalid app name.
    #[error("invalid app name: {message}")]
    InvalidAppName { message: String },

    /// Preview configuration is inconsistent.
    #[error("preview configuration issue: {message}")]
    PreviewInconsistent { message: String },

    /// Invalid image reference (strict mode).
    #[error("invalid image reference '{image}': {reason}")]
    InvalidImageRef { image: String, reason: String },

    /// Volume validation error.
    #[error("volume error: {message}")]
    VolumeValidationError { message: String },

    /// Unknown app kind.
    #[error("unknown app kind '{kind}'; expected 'container', 'pod', or 'worker'")]
    InvalidKind { kind: String },

    /// A `[needs.<alias>]` binding is invalid (bad alias, env conflict, collision,
    /// or canonical/type mismatch). See `needs::NeedError` for the precise rule.
    #[error("needs binding error: {message}")]
    NeedsValidationError { message: String },

    /// A `[deploy.hooks.*]` configuration is invalid.
    #[error("deploy hook error: {message}")]
    HookValidationError { message: String },

    /// Invalid routing configuration (e.g. non-loopback `listen` or conflicting `domain` + `listen`).
    #[error("routing error: {message}")]
    InvalidRouting { message: String },

    /// Container security hardening configuration (`[security]`) is invalid.
    #[error("security config error: {message}")]
    SecurityValidationError { message: String },

    /// Container resource limit (`[defaults.resources]` / `[preview.resources]`) is invalid.
    #[error("resource config error: {message}")]
    ResourceValidationError { message: String },

    /// Exec-form `[app].command` override is invalid.
    #[error("app command error: {message}")]
    CommandValidationError { message: String },
}

// ─── Validation Result ────────────────────────────────────────────────────────

/// Accumulated validation results (errors and warnings).
#[derive(Debug, Clone, Default, Serialize)]
pub struct ValidationResult {
    /// Validation errors (cause validation to fail).
    pub errors: Vec<ValidationError>,
    /// Validation warnings (do not cause failure).
    pub warnings: Vec<String>,
}

impl ValidationResult {
    /// Create a new empty validation result.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an error to the result.
    pub fn add_error(&mut self, error: ValidationError) {
        self.errors.push(error);
    }

    /// Add a warning to the result.
    pub fn add_warning(&mut self, warning: String) {
        self.warnings.push(warning);
    }

    /// Check if validation passed (no errors).
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }

    /// Merge another validation result into this one.
    pub fn merge(&mut self, other: ValidationResult) {
        self.errors.extend(other.errors);
        self.warnings.extend(other.warnings);
    }
}

// ─── Config Validation ────────────────────────────────────────────────────────

/// Validate a repo config.
///
/// Checks:
/// - If kind is "pod" and manifest is None → error
/// - If kind is "pod" and manifest is Some → check file exists
/// - If kind is "container" and manifest is Some → warning
/// - App name is not empty and is a valid DNS label
/// - Preview database strategy "branch" requires provider
/// - Preview enabled without routing.port → warning
pub fn validate_repo_config(config: &RepoConfig, base_dir: &Path) -> ValidationResult {
    let mut result = ValidationResult::new();

    // Validate app name
    validate_app_name(&config.app.name, &mut result);

    // Validate kind and manifest
    let kind = config.app.kind.to_lowercase();
    match kind.as_str() {
        "pod" => {
            match &config.app.manifest {
                None => {
                    result.add_error(ValidationError::MissingManifest);
                }
                Some(manifest_path) => {
                    let full_path = base_dir.join(manifest_path);
                    if !full_path.exists() {
                        result.add_error(ValidationError::ManifestNotFound {
                            path: manifest_path.clone(),
                        });
                    }
                }
            }
            if !config.security.is_empty() {
                result.add_warning(
                    "[security] is ignored for pod kind; configure securityContext in pod.yaml"
                        .to_string(),
                );
            }
            if config.app.command.is_some() {
                result.add_warning(
                    "app.command is ignored for pod kind; configure command in pod.yaml"
                        .to_string(),
                );
            }
            if config
                .defaults
                .resources
                .as_ref()
                .and_then(|r| r.pids_limit)
                .is_some()
            {
                result.add_warning(
                    "defaults.resources.pids_limit is ignored for pod kind; configure limits in pod.yaml"
                        .to_string(),
                );
            }
        }
        "container" if config.app.manifest.is_some() => {
            result.add_warning("manifest is ignored for container kind".to_string());
        }
        "container" => {
            // No additional validation needed for container kind without manifest.
        }
        "worker" => {
            if config.app.manifest.is_some() {
                result.add_warning("manifest is ignored for worker kind".to_string());
            }
            if config.routing.port.is_some() {
                result.add_warning("routing.port is ignored for worker kind".to_string());
            }
            if config.routing.listen.is_some() {
                result.add_warning("routing.listen is ignored for worker kind".to_string());
            }
        }
        _ => {
            result.add_error(ValidationError::InvalidKind {
                kind: config.app.kind.clone(),
            });
        }
    }

    // Validate routing configuration
    validate_routing_config(&config.routing, &mut result);

    // Validate preview configuration
    if let Some(ref preview) = config.preview {
        validate_preview_config(preview, &config.routing, &mut result);
    }

    // Validate volumes
    if !config.volumes.is_empty() {
        result.merge(validate_volumes(&config.volumes));
    }

    // Validate needs bindings (alias format, env conflicts, collisions,
    // canonical/type consistency). The repo env map is the relevant one here
    // because needs-env conflicts are about the env the app itself declares.
    if !config.needs.is_empty() {
        match crate::needs::validate_needs(&config.needs, &config.env) {
            Ok(()) => {}
            Err(e) => result.add_error(ValidationError::NeedsValidationError {
                message: e.to_string(),
            }),
        }
    }

    // Validate deploy hooks (if configured).
    if let Some(hook) = config
        .deploy
        .as_ref()
        .and_then(|d| d.hooks.as_ref())
        .and_then(|h| h.pre_swap.as_ref())
        && let Err(e) = crate::config::validate_pre_swap_hook(hook)
    {
        result.add_error(ValidationError::HookValidationError {
            message: e.to_string(),
        });
    }

    // Validate optional exec-form [app].command.
    if let Err(e) = crate::config::validate_app_command(config.app.command.as_deref()) {
        result.add_error(ValidationError::CommandValidationError {
            message: e.to_string(),
        });
    }

    // Validate resource limits (defaults and preview).
    if let Some(ref resources) = config.defaults.resources
        && let Err(e) = crate::config::validate_resource_config(resources)
    {
        result.add_error(ValidationError::ResourceValidationError {
            message: e.to_string(),
        });
    }
    if let Some(ref preview) = config.preview
        && let Some(ref resources) = preview.resources
        && let Err(e) = crate::config::validate_resource_config(resources)
    {
        result.add_error(ValidationError::ResourceValidationError {
            message: e.to_string(),
        });
    }

    // Validate downward-only [security] hardening.
    if let Err(e) = crate::config::validate_security_config(&config.security) {
        result.add_error(ValidationError::SecurityValidationError {
            message: e.to_string(),
        });
    }

    // ── Health: warn on root-path readiness anti-pattern ──────────────────────
    // `/` typically returns 200 even when DB/dependencies are down (static SPA,
    // catch-all router, auth middleware 307, CDN cache). A dedicated readiness
    // endpoint that exercises dependencies is strongly preferred. See
    // docs/health.md for the canonical rationale.
    if config.health.path.as_deref() == Some("/") {
        result.add_warning(
            "health.path = \"/\" does not prove readiness — the root endpoint often returns 200 \
             even when DB/dependencies are down. Set a dedicated readiness endpoint (e.g. \
             /healthz) that pings your DB/ORM pool. See docs/health.md."
                .to_string(),
        );
    }

    result
}

/// Validate app name is a valid DNS label.
fn validate_app_name(name: &str, result: &mut ValidationResult) {
    if name.is_empty() {
        result.add_error(ValidationError::InvalidAppName {
            message: "app name cannot be empty".to_string(),
        });
        return;
    }

    // DNS label: lowercase alphanumeric and hyphens, must start and end with alphanumeric
    let chars: Vec<char> = name.chars().collect();

    // Check first char
    if !chars[0].is_ascii_lowercase() && !chars[0].is_ascii_digit() {
        result.add_error(ValidationError::InvalidAppName {
            message: format!("'{name}' must start with a lowercase letter or digit"),
        });
        return;
    }

    // Check last char
    if let Some(&last) = chars.last()
        && !last.is_ascii_lowercase()
        && !last.is_ascii_digit()
    {
        result.add_error(ValidationError::InvalidAppName {
            message: format!("'{name}' must end with a lowercase letter or digit"),
        });
        return;
    }

    // Check all chars
    for &c in &chars {
        if !c.is_ascii_lowercase() && !c.is_ascii_digit() && c != '-' {
            result.add_error(ValidationError::InvalidAppName {
                message: format!(
                    "'{name}' contains invalid character '{c}'; \
                     only lowercase letters, digits, and hyphens are allowed"
                ),
            });
            return;
        }
    }

    // Check length (DNS labels max 63 chars)
    if name.len() > 63 {
        result.add_error(ValidationError::InvalidAppName {
            message: format!("'{name}' exceeds 63 character limit"),
        });
    }
}

/// Validate repo-side routing configuration.
///
/// Checks:
/// - `domain` and `listen` are mutually exclusive.
/// - `listen` addresses parse as loopback `SocketAddr` with non-zero port.
/// - No duplicate `listen` addresses within `routing.routes`.
/// - If `routes` is non-empty, each entry should have `port` or `container` (at least one).
/// - If both `routes` and flat `port`/`container` are set, warn about ambiguity.
fn validate_routing_config(
    routing: &crate::repo_config::RepoRoutingConfig,
    result: &mut ValidationResult,
) {
    let flat_domain = routing.domain.as_deref().filter(|d| !d.is_empty());
    if let Some(ref listen) = routing.listen {
        if let Err(e) = crate::config::parse_loopback_listen_addr(listen) {
            result.add_error(ValidationError::InvalidRouting {
                message: e.to_string(),
            });
        }
        if flat_domain.is_some() {
            result.add_error(ValidationError::InvalidRouting {
                message: "routing.domain and routing.listen are mutually exclusive — \
                          set either domain or listen (or use [[routing.routes]])"
                    .to_string(),
            });
        }
    }

    if !routing.routes.is_empty() {
        // Multi-route mode
        if routing.port.is_some() || routing.container.is_some() {
            result.add_warning(
                "both 'routing.routes' and flat 'routing.port'/'routing.container' are set; \
                 'routing.routes' takes precedence"
                    .to_string(),
            );
        }
        let mut seen_listens = std::collections::HashSet::new();
        for (i, route) in routing.routes.iter().enumerate() {
            if route.port.is_none() && route.container.is_none() {
                result.add_warning(format!(
                    "routing.routes[{}] has neither port nor container; \
                         route may not be functional",
                    i
                ));
            }
            let has_host = route.hostname.as_deref().is_some_and(|h| !h.is_empty());
            if let Some(ref listen) = route.listen {
                if has_host {
                    result.add_error(ValidationError::InvalidRouting {
                        message: format!(
                            "routing.routes[{i}] sets both hostname and listen — \
                             they are mutually exclusive"
                        ),
                    });
                }
                match crate::config::parse_loopback_listen_addr(listen) {
                    Ok(addr) => {
                        if !seen_listens.insert(addr) {
                            result.add_error(ValidationError::InvalidRouting {
                                message: format!(
                                    "duplicate routing.listen address '{addr}' in routing.routes[{i}] — \
                                     each loopback route must use a distinct loopback address:port"
                                ),
                            });
                        }
                    }
                    Err(e) => {
                        result.add_error(ValidationError::InvalidRouting {
                            message: e.to_string(),
                        });
                    }
                }
            }
        }
    }
}

/// Validate preview configuration.
fn validate_preview_config(
    preview: &PreviewConfig,
    routing: &crate::repo_config::RepoRoutingConfig,
    result: &mut ValidationResult,
) {
    // Check database strategy
    if let Some(ref db) = preview.database
        && db.strategy == "branch"
        && db.provider.is_none()
    {
        result.add_error(ValidationError::PreviewInconsistent {
            message: "preview database strategy 'branch' requires provider to be set".to_string(),
        });
    }

    // Warn if preview enabled but no routing port
    if preview.enabled && routing.port.is_none() {
        result.add_warning(
            "preview is enabled but no routing.port is specified; \
             previews may not be accessible"
                .to_string(),
        );
    }
}

// ─── Volume Validation ─────────────────────────────────────────────────────────

/// Blocked host-path prefixes that could enable container escape or host
/// compromise.  Sub-paths of these prefixes are also blocked.
const BLOCKED_PATH_PREFIXES: &[&str] = &[
    "/",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/var/run",
    "/run",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/run/docker.sock",
    "/run/docker.sock",
];

/// Validate repo-side volume declarations.
///
/// Checks:
/// - Every `mount_path` is absolute (starts with `/`).
/// - No duplicate `mount_path` values.
pub fn validate_volumes(volumes: &[crate::repo_config::RepoVolume]) -> ValidationResult {
    let mut result = ValidationResult::new();

    let mut seen_mount_paths: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for vol in volumes {
        // Check mount_path is absolute
        if !vol.mount_path.starts_with('/') {
            result.add_error(ValidationError::VolumeValidationError {
                message: format!(
                    "volume mount_path '{}' is not an absolute path",
                    vol.mount_path
                ),
            });
        }

        // Check for duplicate mount_path
        if !seen_mount_paths.insert(vol.mount_path.as_str()) {
            result.add_error(ValidationError::VolumeValidationError {
                message: format!("duplicate volume mount_path '{}'", vol.mount_path),
            });
        }
    }

    result
}

/// Validate merged (repo + server) volumes.
///
/// Checks:
/// - Every `host_path` is absolute.
/// - No `host_path` matches a blocked prefix.
/// - No duplicate `mount_path` values in the merged list.
pub fn validate_merged_volumes(volumes: &[crate::merge::MergedVolume]) -> ValidationResult {
    let mut result = ValidationResult::new();

    let mut seen_mount_paths: std::collections::HashSet<&str> = std::collections::HashSet::new();

    for vol in volumes {
        // Check host_path is absolute
        if !vol.host_path.starts_with('/') {
            result.add_error(ValidationError::VolumeValidationError {
                message: format!(
                    "volume host_path '{}' is not an absolute path",
                    vol.host_path
                ),
            });
        }

        // Check host_path against blocklist
        let normalized = vol.host_path.trim_end_matches('/');
        // Special case: "/" is always blocked (root filesystem)
        if normalized.is_empty() {
            result.add_error(ValidationError::VolumeValidationError {
                message: format!(
                    "volume host_path '{}' is blocked (root filesystem)",
                    vol.host_path
                ),
            });
            continue;
        }
        for blocked in BLOCKED_PATH_PREFIXES {
            if *blocked != "/"
                && (normalized == *blocked || normalized.starts_with(&format!("{blocked}/")))
            {
                result.add_error(ValidationError::VolumeValidationError {
                    message: format!(
                        "volume host_path '{}' is blocked (matches '{}')",
                        vol.host_path, blocked
                    ),
                });
            }
        }

        // Check for duplicate mount_path
        if !seen_mount_paths.insert(vol.mount_path.as_str()) {
            result.add_error(ValidationError::VolumeValidationError {
                message: format!(
                    "duplicate volume mount_path '{}' in merged volumes",
                    vol.mount_path
                ),
            });
        }
    }

    result
}

// ─── Pod Manifest Validation ──────────────────────────────────────────────────

/// Validate a pod manifest YAML.
///
/// Checks:
/// - apiVersion exists
/// - kind == "Pod" (warn if different)
/// - metadata.name exists
/// - spec.containers exists and is non-empty
/// - routing.container references valid container (if set)
/// - health.container references valid container (if set)
pub fn validate_pod_manifest(yaml_bytes: &[u8], config: &RepoConfig) -> ValidationResult {
    let mut result = ValidationResult::new();

    let doc: Value = match serde_yaml::from_slice(yaml_bytes) {
        Ok(doc) => doc,
        Err(e) => {
            result.add_error(ValidationError::ManifestParse {
                message: e.to_string(),
            });
            return result;
        }
    };

    // Check apiVersion
    if doc.get("apiVersion").is_none() {
        result.add_error(ValidationError::ManifestMissingField {
            field: "apiVersion".to_string(),
        });
    }

    // Check kind
    if let Some(kind_val) = doc.get("kind") {
        if let Some(kind_str) = kind_val.as_str() {
            if kind_str != "Pod" {
                result.add_error(ValidationError::ManifestInvalidKind {
                    expected: "Pod".to_string(),
                    got: kind_str.to_string(),
                });
            }
        } else {
            result.add_error(ValidationError::ManifestMissingField {
                field: "kind (must be a string)".to_string(),
            });
        }
    } else {
        result.add_error(ValidationError::ManifestMissingField {
            field: "kind".to_string(),
        });
    }

    // Check metadata.name
    let has_metadata_name = doc.get("metadata").and_then(|m| m.get("name")).is_some();
    if !has_metadata_name {
        result.add_error(ValidationError::ManifestMissingField {
            field: "metadata.name".to_string(),
        });
    }

    // Check spec.containers
    let containers = doc
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(|c| c.as_sequence());

    match containers {
        None => {
            result.add_error(ValidationError::ManifestMissingField {
                field: "spec.containers".to_string(),
            });
        }
        Some(containers) if containers.is_empty() => {
            result.add_error(ValidationError::ManifestMissingField {
                field: "spec.containers (must be non-empty)".to_string(),
            });
        }
        Some(_) => {}
    }

    // Extract container names for reference validation
    let container_names: Vec<String> = containers
        .iter()
        .flat_map(|seq| seq.iter())
        .filter_map(|c| c.get("name")?.as_str().map(|s| s.to_string()))
        .collect();

    // Validate routing.container reference
    if let Some(ref container_name) = config.routing.container
        && !container_names.contains(container_name)
    {
        result.add_error(ValidationError::ContainerNotFound {
            name: container_name.clone(),
            context: " (referenced in routing.container)".to_string(),
        });
    }

    // Validate health.container reference
    if let Some(ref container_name) = config.health.container
        && !container_names.contains(container_name)
    {
        result.add_error(ValidationError::ContainerNotFound {
            name: container_name.clone(),
            context: " (referenced in health.container)".to_string(),
        });
    }

    result
}

// ─── Image Reference Validation ──────────────────────────────────────────────

/// Validate image references in pod manifest (strict mode).
///
/// Checks:
/// - Each container has a well-formed image reference
/// - Warns about `:latest` tag usage
pub fn validate_image_refs(yaml_bytes: &[u8]) -> ValidationResult {
    let mut result = ValidationResult::new();

    let doc: Value = match serde_yaml::from_slice(yaml_bytes) {
        Ok(doc) => doc,
        Err(e) => {
            result.add_error(ValidationError::ManifestParse {
                message: e.to_string(),
            });
            return result;
        }
    };

    // Get all container lists (containers and initContainers)
    let spec = match doc.get("spec") {
        Some(s) => s,
        None => return result,
    };

    for list_key in ["containers", "initContainers"] {
        if let Some(containers) = spec.get(list_key).and_then(|c| c.as_sequence()) {
            for container in containers {
                if let Some(image_val) = container.get("image") {
                    if let Some(image) = image_val.as_str() {
                        validate_single_image_ref(image, &mut result);
                    } else {
                        result.add_error(ValidationError::InvalidImageRef {
                            image: "non-string".to_string(),
                            reason: "image must be a string".to_string(),
                        });
                    }
                }
                // Missing image is not an error here - could be validated separately
            }
        }
    }

    result
}

/// Validate a single image reference.
fn validate_single_image_ref(image: &str, result: &mut ValidationResult) {
    // Check empty
    if image.is_empty() {
        result.add_error(ValidationError::InvalidImageRef {
            image: image.to_string(),
            reason: "image reference cannot be empty".to_string(),
        });
        return;
    }

    // Basic validation: must have at least a name
    // Image format: [registry/][namespace/]name[:tag][@digest]
    let image_without_digest = image.split('@').next().unwrap_or(image);
    let image_without_tag = image_without_digest.split(':').next().unwrap_or(image);

    // The name part should be non-empty
    let name_part = image_without_tag
        .rsplit('/')
        .next()
        .unwrap_or(image_without_tag);

    if name_part.is_empty() {
        result.add_error(ValidationError::InvalidImageRef {
            image: image.to_string(),
            reason: "image reference must include an image name".to_string(),
        });
        return;
    }

    // Warn about :latest tag (explicit or implicit via no tag)
    let has_digest = image.contains('@');
    let has_tag = image_without_digest.contains(':');
    if image.contains(":latest") || image.ends_with(':') {
        result.add_warning(format!(
            "image '{image}' uses ':latest' tag; consider pinning to a specific version"
        ));
    } else if !has_tag && !has_digest {
        result.add_warning(format!(
            "image '{image}' has no tag (implies :latest); consider pinning to a specific version"
        ));
    }
}

// ─── Convenience Function ─────────────────────────────────────────────────────

/// Parse and validate a slip.toml file.
///
/// This is the main entry point for the CLI. It:
/// 1. Parses the TOML content
/// 2. Validates the config
/// 3. Validates the pod manifest if applicable
/// 4. Runs strict validation if enabled
///
/// Returns the parsed config (if successful) and the validation result.
pub fn parse_and_validate(
    toml_content: &str,
    base_dir: &Path,
    strict: bool,
) -> (Option<RepoConfig>, ValidationResult) {
    let mut result = ValidationResult::new();

    // Parse TOML
    let config = match parse_repo_config(toml_content.as_bytes()) {
        Ok(config) => config,
        Err(e) => {
            // Extract line/column from toml error
            let (line, col) = extract_toml_error_location(&e);
            result.add_error(ValidationError::TomlParse {
                message: e.to_string(),
                line,
                column: col,
            });
            return (None, result);
        }
    };

    // Validate config
    let config_result = validate_repo_config(&config, base_dir);
    result.merge(config_result);

    // Validate pod manifest if applicable
    if config.app.kind.to_lowercase() == "pod"
        && let Some(ref manifest_path) = config.app.manifest
    {
        let full_path = base_dir.join(manifest_path);
        if let Ok(yaml_bytes) = std::fs::read(&full_path) {
            let manifest_result = validate_pod_manifest(&yaml_bytes, &config);
            result.merge(manifest_result);

            // Strict mode: validate image refs
            if strict && result.is_valid() {
                let image_result = validate_image_refs(&yaml_bytes);
                result.merge(image_result);
            }
        }
        // If file doesn't exist, error already added by validate_repo_config
    }

    (Some(config), result)
}

/// Extract line and column from a toml::de::Error.
fn extract_toml_error_location(e: &toml::de::Error) -> (usize, usize) {
    // toml errors have line/col info in their Display output
    // Format: "TOML parse error at line X, column Y"
    let msg = e.to_string();

    // Try to parse line number
    let line = if let Some(line_start) = msg.find("line ") {
        let rest = &msg[line_start + 5..];
        let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        num_str.parse().unwrap_or(1)
    } else {
        1
    };

    // Try to parse column number
    let col = if let Some(col_start) = msg.find("column ") {
        let rest = &msg[col_start + 7..];
        let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        num_str.parse().unwrap_or(1)
    } else {
        1
    };

    (line, col)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    // 1. valid_minimal_config — minimal [app] section passes
    #[test]
    fn valid_minimal_config() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert!(config.is_some());
        let cfg = config.unwrap();
        assert_eq!(cfg.app.name, "myapp");
        assert_eq!(cfg.app.kind, "container");
    }

    // 2. valid_pod_config_with_manifest — use tempfile/tempdir for manifest file
    #[test]
    fn valid_pod_config_with_manifest() {
        let temp = TempDir::new().unwrap();
        let manifest_content = r#"
apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec:
  containers:
    - name: web
      image: myapp:latest
"#;
        let manifest_path = temp.path().join("pod.yaml");
        fs::write(&manifest_path, manifest_content).unwrap();

        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "pod.yaml"
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(
            result.is_valid(),
            "errors: {:?}, warnings: {:?}",
            result.errors,
            result.warnings
        );
        assert!(config.is_some());
    }

    // 3. pod_kind_without_manifest_errors — kind=pod, no manifest → error
    #[test]
    fn pod_kind_without_manifest_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"
kind = "pod"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::MissingManifest))
        );
    }

    // 4. container_kind_with_manifest_warns — kind=container with manifest → warning
    #[test]
    fn container_kind_with_manifest_warns() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"
kind = "container"
manifest = "pod.yaml"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid());
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("manifest is ignored"))
        );
    }

    // 5. manifest_not_found_errors — pod kind, manifest path doesn't exist
    #[test]
    fn manifest_not_found_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "nonexistent.yaml"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::ManifestNotFound { .. }))
        );
    }

    // 6. manifest_invalid_yaml_errors — garbage YAML
    #[test]
    fn manifest_invalid_yaml_errors() {
        let temp = TempDir::new().unwrap();
        let manifest_content = "this is not valid yaml: [[[";
        let manifest_path = temp.path().join("pod.yaml");
        fs::write(&manifest_path, manifest_content).unwrap();

        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "pod.yaml"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::ManifestParse { .. }))
        );
    }

    // 7. manifest_wrong_kind_errors — kind=Deployment instead of Pod
    #[test]
    fn manifest_wrong_kind_errors() {
        let temp = TempDir::new().unwrap();
        let manifest_content = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: myapp
spec:
  containers:
    - name: web
      image: myapp:latest
"#;
        let manifest_path = temp.path().join("pod.yaml");
        fs::write(&manifest_path, manifest_content).unwrap();

        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "pod.yaml"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::ManifestInvalidKind { .. }))
        );
    }

    // 8. manifest_missing_containers_errors — no spec.containers
    #[test]
    fn manifest_missing_containers_errors() {
        let temp = TempDir::new().unwrap();
        let manifest_content = r#"
apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec: {}
"#;
        let manifest_path = temp.path().join("pod.yaml");
        fs::write(&manifest_path, manifest_content).unwrap();

        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "pod.yaml"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::ManifestMissingField { .. }))
        );
    }

    // 9. container_name_not_found_errors — routing.container references non-existent container
    #[test]
    fn container_name_not_found_errors() {
        let temp = TempDir::new().unwrap();
        let manifest_content = r#"
apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec:
  containers:
    - name: web
      image: myapp:latest
"#;
        let manifest_path = temp.path().join("pod.yaml");
        fs::write(&manifest_path, manifest_content).unwrap();

        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "pod.yaml"

[routing]
container = "api"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::ContainerNotFound { .. }))
        );
    }

    // 10. preview_branch_without_provider_errors — database strategy=branch but no provider
    #[test]
    fn preview_branch_without_provider_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[preview]
enabled = true

[preview.database]
strategy = "branch"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::PreviewInconsistent { .. }))
        );
    }

    // 11. strict_mode_catches_latest_tag — warns about :latest
    #[test]
    fn strict_mode_catches_latest_tag() {
        let temp = TempDir::new().unwrap();
        let manifest_content = r#"
apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec:
  containers:
    - name: web
      image: myapp:latest
"#;
        let manifest_path = temp.path().join("pod.yaml");
        fs::write(&manifest_path, manifest_content).unwrap();

        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "pod.yaml"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), true);
        assert!(result.is_valid()); // warnings don't fail validation
        assert!(result.warnings.iter().any(|w| w.contains(":latest")));
    }

    // 12. invalid_app_name_errors — app name with spaces/uppercase
    #[test]
    fn invalid_app_name_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "My App"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::InvalidAppName { .. }))
        );
    }

    // 13. toml_parse_error_has_location — bad TOML reports line/column
    #[test]
    fn toml_parse_error_has_location() {
        let temp = TempDir::new().unwrap();
        let bad_toml = r#"
[app
name = "myapp"
"#;
        let (_, result) = parse_and_validate(bad_toml, temp.path(), false);
        assert!(!result.is_valid());
        match result.errors.first() {
            Some(ValidationError::TomlParse { line, column, .. }) => {
                assert!(*line > 0);
                assert!(*column > 0);
            }
            _ => panic!("expected TomlParse error"),
        }
    }

    // ── Volume validation tests ────────────────────────────────────────────────

    #[test]
    fn validate_volumes_valid_absolute_paths() {
        let vols = vec![
            crate::repo_config::RepoVolume {
                mount_path: "/data".to_string(),
                read_only: false,
            },
            crate::repo_config::RepoVolume {
                mount_path: "/app/config".to_string(),
                read_only: true,
            },
        ];
        let result = validate_volumes(&vols);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn validate_volumes_relative_mount_path_errors() {
        let vols = vec![crate::repo_config::RepoVolume {
            mount_path: "data".to_string(),
            read_only: false,
        }];
        let result = validate_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("not an absolute path")
        )));
    }

    #[test]
    fn validate_volumes_duplicate_mount_path_errors() {
        let vols = vec![
            crate::repo_config::RepoVolume {
                mount_path: "/data".to_string(),
                read_only: false,
            },
            crate::repo_config::RepoVolume {
                mount_path: "/data".to_string(),
                read_only: true,
            },
        ];
        let result = validate_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("duplicate")
        )));
    }

    #[test]
    fn validate_volumes_empty_list_passes() {
        let vols: Vec<crate::repo_config::RepoVolume> = vec![];
        let result = validate_volumes(&vols);
        assert!(result.is_valid());
    }

    #[test]
    fn validate_merged_volumes_blocked_host_path() {
        let vols = vec![crate::merge::MergedVolume {
            host_path: "/etc/passwd".to_string(),
            mount_path: "/app/config".to_string(),
            read_only: true,
        }];
        let result = validate_merged_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("blocked")
        )));
    }

    #[test]
    fn validate_merged_volumes_blocked_root() {
        let vols = vec![crate::merge::MergedVolume {
            host_path: "/".to_string(),
            mount_path: "/host".to_string(),
            read_only: true,
        }];
        let result = validate_merged_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("blocked")
        )));
    }

    #[test]
    fn validate_merged_volumes_blocked_proc() {
        let vols = vec![crate::merge::MergedVolume {
            host_path: "/proc".to_string(),
            mount_path: "/host/proc".to_string(),
            read_only: true,
        }];
        let result = validate_merged_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("blocked")
        )));
    }

    #[test]
    fn validate_merged_volumes_blocked_docker_sock() {
        let vols = vec![crate::merge::MergedVolume {
            host_path: "/var/run/docker.sock".to_string(),
            mount_path: "/docker.sock".to_string(),
            read_only: true,
        }];
        let result = validate_merged_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("blocked")
        )));
    }

    #[test]
    fn validate_merged_volumes_allowed_paths() {
        let vols = vec![
            crate::merge::MergedVolume {
                host_path: "/data/app".to_string(),
                mount_path: "/app/data".to_string(),
                read_only: false,
            },
            crate::merge::MergedVolume {
                host_path: "/var/lib/slip/volumes/foo".to_string(),
                mount_path: "/foo".to_string(),
                read_only: true,
            },
        ];
        let result = validate_merged_volumes(&vols);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn validate_merged_volumes_relative_host_path_errors() {
        let vols = vec![crate::merge::MergedVolume {
            host_path: "relative/path".to_string(),
            mount_path: "/app/data".to_string(),
            read_only: false,
        }];
        let result = validate_merged_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("not an absolute path")
        )));
    }

    #[test]
    fn validate_merged_volumes_duplicate_mount_path_errors() {
        let vols = vec![
            crate::merge::MergedVolume {
                host_path: "/data/one".to_string(),
                mount_path: "/app/data".to_string(),
                read_only: false,
            },
            crate::merge::MergedVolume {
                host_path: "/data/two".to_string(),
                mount_path: "/app/data".to_string(),
                read_only: true,
            },
        ];
        let result = validate_merged_volumes(&vols);
        assert!(!result.is_valid());
        assert!(result.errors.iter().any(|e| matches!(
            e,
            ValidationError::VolumeValidationError { message } if message.contains("duplicate")
        )));
    }

    #[test]
    fn validate_merged_volumes_empty_list_passes() {
        let vols: Vec<crate::merge::MergedVolume> = vec![];
        let result = validate_merged_volumes(&vols);
        assert!(result.is_valid());
    }

    // ── Worker kind validation tests ──────────────────────────────────────────

    #[test]
    fn worker_kind_valid() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "workerapp"
kind = "worker"
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(
            result.is_valid(),
            "worker kind should be valid, errors: {:?}",
            result.errors
        );
        assert!(config.is_some());
        assert_eq!(config.unwrap().app.kind, "worker");
    }

    #[test]
    fn worker_kind_with_manifest_warns() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "workerapp"
kind = "worker"
manifest = "pod.yaml"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid());
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("manifest is ignored for worker kind")),
            "should warn that manifest is ignored for workers"
        );
    }

    #[test]
    fn worker_kind_with_routing_port_warns() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "workerapp"
kind = "worker"

[routing]
port = 8080
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid());
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("routing.port is ignored for worker kind")),
            "should warn that routing.port is ignored for workers"
        );
    }

    #[test]
    fn unknown_kind_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"
kind = "unknown_kind"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result.errors.iter().any(
                |e| matches!(e, ValidationError::InvalidKind { kind } if kind == "unknown_kind")
            ),
            "should error on unknown kind"
        );
    }

    // ── Multi-route validation tests ──────────────────────────────────────────

    #[test]
    fn multi_route_valid() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "multiapp"

[[routing.routes]]
port = 3000
container = "web"

[[routing.routes]]
port = 3001
container = "admin"
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(
            result.is_valid(),
            "multi-route config should be valid, errors: {:?}",
            result.errors
        );
        let cfg = config.unwrap();
        assert_eq!(cfg.routing.routes.len(), 2);
    }

    #[test]
    fn multi_route_with_flat_routing_warns() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "multiapp"

[routing]
port = 8080
container = "old"

[[routing.routes]]
port = 3000
container = "new"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid());
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("both 'routing.routes' and flat")),
            "should warn about both routes and flat routing being set"
        );
    }

    #[test]
    fn multi_route_empty_entry_warns() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "multiapp"

[[routing.routes]]
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid());
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("has neither port nor container")),
            "should warn about empty route entry"
        );
    }

    // ── Health path validation ───────────────────────────────────────────────

    #[test]
    fn validate_warns_on_root_health_path() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[health]
path = "/"
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid(), "root path is a warning, not an error");
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.contains("does not prove readiness") && w.contains("docs/health.md")),
            "should warn about root-path with doc link: {:?}",
            result.warnings
        );
        let cfg = config.expect("config parsed");
        assert_eq!(cfg.health.path.as_deref(), Some("/"));
    }

    #[test]
    fn validate_does_not_warn_on_healthz_path() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[health]
path = "/healthz"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid());
        assert!(
            result
                .warnings
                .iter()
                .all(|w| !w.contains("does not prove readiness")),
            "/healthz should not trigger the root-path warning"
        );
    }

    #[test]
    fn validate_no_warning_when_health_path_absent() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid());
        assert!(
            result
                .warnings
                .iter()
                .all(|w| !w.contains("does not prove readiness")),
            "no health path → no root-path warning"
        );
    }

    // ── Needs validation ───────────────────────────────────────────────────────

    #[test]
    fn validate_needs_valid_binding_passes() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[needs.db]
type = "postgres"
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        let cfg = config.expect("config parsed");
        assert!(cfg.needs.contains_key("db"));
    }

    #[test]
    fn validate_needs_unknown_type_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[needs.db]
type = "mysql"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::TomlParse { .. })
                    | matches!(e, ValidationError::NeedsValidationError { .. }))
        );
    }

    #[test]
    fn validate_needs_env_conflict_errors() {
        let temp = TempDir::new().unwrap();
        // `db` need injects DATABASE_URL; [env] also sets it → conflict.
        let toml = r#"
[app]
name = "myapp"

[env]
DATABASE_URL = "manual"

[needs.db]
type = "postgres"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::NeedsValidationError { .. })),
            "env conflict should be a NeedsValidationError"
        );
    }

    #[test]
    fn validate_needs_canonical_type_mismatch_errors() {
        let temp = TempDir::new().unwrap();
        // `db` is canonical for postgres; using s3 is wrong.
        let toml = r#"
[app]
name = "myapp"

[needs.db]
type = "s3"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::NeedsValidationError { .. }))
        );
    }

    #[test]
    fn validate_needs_unknown_field_rejected_by_serde() {
        let temp = TempDir::new().unwrap();
        // Need struct has deny_unknown_fields; `provider` is not a field.
        let toml = r#"
[app]
name = "myapp"

[needs.db]
type = "postgres"
provider = "neon"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid(), "unknown field must be rejected");
    }

    #[test]
    fn validate_needs_multiple_distinct_ok() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[needs.db]
type = "postgres"

[needs.cache]
type = "kv"

[needs.storage]
type = "s3"

[needs.analytics]
type = "postgres"
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        let cfg = config.expect("config parsed");
        assert_eq!(cfg.needs.len(), 4);
    }

    #[test]
    fn validate_needs_invalid_alias_errors() {
        let temp = TempDir::new().unwrap();
        // Uppercase alias is invalid.
        let toml = r#"
[app]
name = "myapp"

[needs."My DB"]
type = "postgres"
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
    }

    #[test]
    fn validate_needs_empty_table_passes() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[needs]
"#;
        let (config, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        let cfg = config.expect("config parsed");
        assert!(cfg.needs.is_empty());
    }

    #[test]
    fn validate_pre_swap_hook_valid() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[deploy.hooks.pre_swap]
command = ["node", "server/migrate.mjs"]
timeout = "2m"
env_from_secrets = { DATABASE_URL = "MIGRATION_DATABASE_URL" }
"#;
        let (_cfg, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
    }

    #[test]
    fn validate_pre_swap_hook_empty_command_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[deploy.hooks.pre_swap]
command = []
"#;
        let (_cfg, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::HookValidationError { .. }))
        );
    }

    #[test]
    fn validate_pre_swap_hook_zero_timeout_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[deploy.hooks.pre_swap]
command = ["./migrate"]
timeout = "0s"
"#;
        let (_cfg, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::HookValidationError { .. }))
        );
    }

    #[test]
    fn validate_pre_swap_hook_invalid_env_key_errors() {
        let temp = TempDir::new().unwrap();
        let toml = r#"
[app]
name = "myapp"

[deploy.hooks.pre_swap]
command = ["./migrate"]
env_from_secrets = { "1INVALID" = "MIGRATION_DATABASE_URL" }
"#;
        let (_cfg, result) = parse_and_validate(toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::HookValidationError { .. }))
        );
    }

    #[test]
    fn validate_routing_listen_valid_and_invalid() {
        let temp = TempDir::new().unwrap();

        let valid = r#"
[app]
name = "myapp"

[routing]
listen = "127.0.0.1:14889"
port = 3000
"#;
        let (_, res) = parse_and_validate(valid, temp.path(), false);
        assert!(res.is_valid(), "errors: {:?}", res.errors);

        let non_loopback = r#"
[app]
name = "myapp"

[routing]
listen = "0.0.0.0:14889"
port = 3000
"#;
        let (_, res) = parse_and_validate(non_loopback, temp.path(), false);
        assert!(!res.is_valid(), "0.0.0.0 must be rejected");
        assert!(
            res.errors
                .iter()
                .any(|e| matches!(e, ValidationError::InvalidRouting { .. }))
        );

        let both = r#"
[app]
name = "myapp"

[routing]
domain = "app.example.com"
listen = "127.0.0.1:14889"
port = 3000
"#;
        let (_, res) = parse_and_validate(both, temp.path(), false);
        assert!(!res.is_valid(), "domain + listen must be rejected");

        let dup_routes = r#"
[app]
name = "myapp"

[[routing.routes]]
listen = "127.0.0.1:14889"
port = 3000

[[routing.routes]]
listen = "127.0.0.1:14889"
port = 3001
"#;
        let (_, res) = parse_and_validate(dup_routes, temp.path(), false);
        assert!(
            !res.is_valid(),
            "duplicate listen in routes must be rejected"
        );
    }

    #[test]
    fn validate_security_pids_limit_and_command_errors() {
        let temp = TempDir::new().unwrap();
        let bad_toml = r#"
[app]
name = "myapp"
command = []

[defaults.resources]
pids_limit = 0

[security]
user = "bad user"
cap_drop = ["all"]
tmpfs = ["relative/path"]
"#;
        let (_, result) = parse_and_validate(bad_toml, temp.path(), false);
        assert!(!result.is_valid());
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::CommandValidationError { .. })),
            "expected CommandValidationError: {:?}",
            result.errors
        );
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::ResourceValidationError { .. })),
            "expected ResourceValidationError: {:?}",
            result.errors
        );
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, ValidationError::SecurityValidationError { .. })),
            "expected SecurityValidationError: {:?}",
            result.errors
        );
    }

    #[test]
    fn validate_pod_kind_warns_on_container_only_hardening_fields() {
        let temp = TempDir::new().unwrap();
        fs::write(
            temp.path().join("pod.yaml"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: myapp\nspec:\n  containers:\n    - name: web\n      image: myapp:v1\n",
        )
        .unwrap();
        let toml = r#"
[app]
name = "myapp"
kind = "pod"
manifest = "pod.yaml"
command = ["node", "server.js"]

[defaults.resources]
pids_limit = 64

[security]
read_only = true
"#;
        let (_, result) = parse_and_validate(toml, temp.path(), false);
        assert!(result.is_valid(), "errors: {:?}", result.errors);
        assert!(result.warnings.iter().any(|w| w.contains("[security]")));
        assert!(result.warnings.iter().any(|w| w.contains("app.command")));
        assert!(result.warnings.iter().any(|w| w.contains("pids_limit")));
    }
}
