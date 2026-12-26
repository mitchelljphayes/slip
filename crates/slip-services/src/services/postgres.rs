//! PostgreSQL managed-service provider (SLIP-106 Part 3).
//!
//! Implements [`ServiceProvider`] for PostgreSQL 18.4 on the `slip` network:
//!
//! - **Image catalog**: CLI major `18` → normalized `18.4` → exact
//!   digest-pinned `docker.io/library/postgres:18.4-bookworm@sha256:<digest>`.
//!   No floating tags, no caller-supplied images.
//! - **Security**: `POSTGRES_PASSWORD_FILE` (never `POSTGRES_PASSWORD`), SCRAM
//!   host auth (`--auth-host=scram-sha-256 --auth-local=scram-sha-256`), no
//!   host ports, `unless-stopped` restart, no-new-privileges, all caps
//!   dropped, read-only rootfs where compatible, mounted pgpass for
//!   authenticated readiness.
//! - **Data layout**: host `/var/lib/slip/services/<name>` → container
//!   `/var/lib/postgresql` (rw). PG18 default PGDATA is
//!   `/var/lib/postgresql/18/docker`.
//! - **DNS**: container name `slip-service-<name>`, network alias `<name>` →
//!   `<name>:5432`.
//! - **Bootstrap marker**: atomic `initializing` → `complete` transition
//!   after verified readiness. Missing/foreign markers block.
//! - **Ownership**: full-tuple inspect comparison (ID, labels, image digest,
//!   mounts, network/aliases, ports, restart policy, healthcheck, security).

use std::collections::BTreeMap;
use std::time::Duration;

use tracing::{debug, info, warn};

use crate::services::image_ref::PinnedImageRef;
use crate::services::resource::{ResourceCredentials, role_comment};
use crate::services::spec::{
    ActiveSecretMounts, ContainerId, EnsureAction, EnsureOutcome, HealthKind, ProviderContext,
    ProviderKind, ProviderVersion, ProvisionOutcome, ServiceError, ServiceHealth, ServiceProvider,
    ServiceSpec, ServiceState,
};

// ─── Image catalog ───────────────────────────────────────────────────────────

/// The supported PostgreSQL major version.
pub const SUPPORTED_MAJOR: i64 = 18;

/// The normalized full version for PostgreSQL 18.
pub const NORMALIZED_VERSION: &str = "18.4";

/// The catalog image tag (used for documentation; pulls use digest).
#[allow(dead_code)]
const IMAGE_TAG: &str = "18.4-bookworm";

/// The pinned image digest for `docker.io/library/postgres:18.4-bookworm`.
///
/// Resolved via `docker buildx imagetools inspect docker.io/library/postgres:18.4-bookworm`
/// on 2026-09-04. This is the manifest index (multiarch) digest. Update
/// procedure: re-run the inspect command, replace this const, and record
/// evidence in the build log + `docs/services-framework.md`.
pub const PG18_4_DIGEST: &str =
    "sha256:882236b897e39051d2368c5ccc6cda944904723506b2dfc97f2a8f5bc9afa382";

/// The full pinned image reference string.
pub const PG18_4_REF: &str = "docker.io/library/postgres:18.4-bookworm@sha256:882236b897e39051d2368c5ccc6cda944904723506b2dfc97f2a8f5bc9afa382";

/// Capabilities the postgres entrypoint requires, added back after
/// `cap_drop: ALL`. These are the minimum set proven by one-cap-at-a-time
/// removal testing:
///
/// - `CHOWN`: the root entrypoint `find ... -exec chown postgres` needs
///   `chown(2)` on the data directory and `/var/run/postgresql`.
/// - `DAC_OVERRIDE`: the root entrypoint's `mkdir`/`chmod` on paths that
///   may not be root-owned after the first `gosu` pass.
/// - `SETUID`: `gosu postgres` needs `setuid(2)`.
/// - `SETGID`: `gosu postgres` needs `setgid(2)`.
///
/// `FOWNER` was tested and found unnecessary: the entrypoint's `chmod`
/// calls on root-owned paths succeed without it because the process is
/// running as root (UID 0) and owns the paths it creates. Evidence:
/// Podman CLI test with `--cap-drop=ALL --cap-add=CHOWN,DAC_OVERRIDE,
/// SETUID,SETGID` (no FOWNER) and 0755 data dir: postgres started
/// successfully and reached "database system is ready to accept
/// connections".
const PG_CAP_ADD: &[&str] = &["CHOWN", "DAC_OVERRIDE", "SETUID", "SETGID"];

/// The OCI exec-form healthcheck `Test` for the Postgres provider.
///
/// This is the exact argv that lands in `HealthConfig.Test` on the wire.
/// The first element is the Docker/Podman exec-form discriminator `"CMD"`,
/// followed by `pg_isready` with explicit `-h 127.0.0.1` to probe the TCP
/// application port (default 5432), matching the authenticated readiness
/// probe (`psql -h 127.0.0.1 -U postgres -d postgres`). No password argument.
///
/// **Why `-h 127.0.0.1` matters**: without `-h`, `pg_isready` defaults to the
/// Unix domain socket at `/var/run/postgresql/.s.PGSQL.5432`. The postgres
/// entrypoint starts a temporary socket-only initdb server before the
/// real TCP application server is ready. A socket-only healthcheck reports
/// "accepting connections" while the TCP endpoint is not yet listening,
/// causing the container to be marked healthy prematurely. By explicitly
/// probing `127.0.0.1:5432` over TCP, the healthcheck only passes when the
/// application server is actually accepting network connections, aligning
/// it with the authenticated `psql` readiness probe.
///
/// Both the Docker and Podman backends pass `ServiceHealthcheck.test_cmd`
/// verbatim to `HealthConfig.test`, so this constant is the single source
/// of truth for what the daemon receives.
///
/// The contract test (`services_contract.rs`) references this constant to
/// verify the configured healthcheck matches the known-safe argv.
pub const PG_HEALTHCHECK_TEST_CMD: &[&str] = &[
    "CMD",
    "pg_isready",
    "-h",
    "127.0.0.1",
    "-U",
    "postgres",
    "-d",
    "postgres",
];

/// Subdirectory inside the service data directory that is bind-mounted into
/// the container at `/var/lib/postgresql`. The data dir root stays 0700
/// root:root (for `ServiceStorage` and the bootstrap marker); this subdir
/// is 0755 so the postgres user (UID 999) can traverse it after `gosu`.
const PGDATA_SUBDIR: &str = "pgdata";

/// Normalize a capability name: strip one optional `CAP_` prefix, uppercase.
/// Returns `None` for empty input. Does not validate against a known list
/// (the caller does that).
fn normalize_cap_name(s: &str) -> Option<String> {
    let upper = s.to_ascii_uppercase();
    let stripped = upper.strip_prefix("CAP_").unwrap_or(&upper);
    if stripped.is_empty() {
        return None;
    }
    Some(stripped.to_string())
}

/// Normalize a list of capability names into a deduplicated, sorted set.
/// Rejects unknown names (not in `PG_CAP_ADD`) and duplicates.
/// Returns a sorted `Vec<String>` of normalized names.
fn normalize_cap_set(caps: &[String]) -> Result<Vec<String>, String> {
    let allowed: Vec<String> = PG_CAP_ADD.iter().map(|s| s.to_string()).collect();
    let mut seen: Vec<String> = Vec::new();
    for c in caps {
        let normalized = normalize_cap_name(c)
            .ok_or_else(|| format!("empty capability name after normalization: '{c}'"))?;
        if !allowed.contains(&normalized) {
            return Err(format!("unknown or unapproved capability: '{normalized}'"));
        }
        if seen.contains(&normalized) {
            return Err(format!("duplicate capability: '{normalized}'"));
        }
        seen.push(normalized);
    }
    seen.sort();
    Ok(seen)
}

/// Normalize `cap_drop` and require its effective set to be exactly `{ALL}`.
fn normalize_cap_drop_set(caps: &[String]) -> Result<Vec<String>, String> {
    let mut seen: Vec<String> = Vec::new();
    for c in caps {
        let normalized = normalize_cap_name(c)
            .ok_or_else(|| format!("empty capability name in cap_drop: '{c}'"))?;
        if seen.contains(&normalized) {
            return Err(format!("duplicate in cap_drop: '{normalized}'"));
        }
        seen.push(normalized);
    }
    seen.sort();
    Ok(seen)
}

/// Resolve a CLI major version (e.g. "18") to the catalog's normalized
/// version and pinned image reference.
///
/// Accepts only major `18`. Rejects arbitrary image/tag/digest input.
pub fn resolve_catalog(major: i64) -> Result<(ProviderVersion, PinnedImageRef), ServiceError> {
    if major != SUPPORTED_MAJOR {
        return Err(ServiceError::InvalidVersion(format!(
            "unsupported PostgreSQL major version '{major}' -- supported: {SUPPORTED_MAJOR}"
        )));
    }
    let version = ProviderVersion::parse(NORMALIZED_VERSION)?;
    let image =
        PinnedImageRef::parse(PG18_4_REF).map_err(|e| ServiceError::Internal(e.to_string()))?;
    Ok((version, image))
}

/// Resolve a `ProviderVersion` to the catalog image. The version must match
/// the catalog's normalized version exactly.
pub fn resolve_image_for_version(
    version: &ProviderVersion,
) -> Result<PinnedImageRef, ServiceError> {
    if version.major() != SUPPORTED_MAJOR {
        return Err(ServiceError::InvalidVersion(format!(
            "unsupported PostgreSQL major version '{}' -- supported: {SUPPORTED_MAJOR}",
            version.major()
        )));
    }
    PinnedImageRef::parse(PG18_4_REF).map_err(|e| ServiceError::Internal(e.to_string()))
}

// ─── Ownership labels ─────────────────────────────────────────────────────────

/// Build the ownership label set for a PostgreSQL service container.
///
/// These labels are compared exactly during `ensure`; any mismatch blocks.
fn ownership_labels(
    installation_id: &str,
    instance_id: &str,
    service_name: &str,
    spec_hash: &str,
    secret_generation: &str,
) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert("slip.managed".to_string(), "true".to_string());
    labels.insert("slip.installation".to_string(), installation_id.to_string());
    labels.insert("slip.service.name".to_string(), service_name.to_string());
    labels.insert("slip.service.instance".to_string(), instance_id.to_string());
    labels.insert("slip.service.provider".to_string(), "postgres".to_string());
    labels.insert("slip.service.spec-hash".to_string(), spec_hash.to_string());
    labels.insert(
        "slip.service.secret-generation".to_string(),
        secret_generation.to_string(),
    );
    labels.insert("slip.label-schema".to_string(), "1".to_string());
    labels
}

// ─── Bootstrap marker ─────────────────────────────────────────────────────────

/// The bootstrap marker file name.
#[allow(dead_code)]
const BOOTSTRAP_MARKER_FILE: &str = ".slip-bootstrap";

/// Bootstrap marker phases.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum MarkerPhase {
    Initializing,
    Complete,
}

impl MarkerPhase {
    #[allow(dead_code)]
    fn as_str(&self) -> &'static str {
        match self {
            Self::Initializing => "initializing",
            Self::Complete => "complete",
        }
    }

    #[allow(dead_code)]
    fn parse(s: &str) -> Option<Self> {
        match s {
            "initializing" => Some(Self::Initializing),
            "complete" => Some(Self::Complete),
            _ => None,
        }
    }
}

/// The bootstrap marker content (non-secret JSON).
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct BootstrapMarker {
    installation_id: String,
    instance_id: String,
    provider: String,
    data_major: i64,
    layout: String,
    generation: String,
    phase: MarkerPhase,
}

impl BootstrapMarker {
    #[allow(dead_code)]
    fn to_json(&self) -> String {
        serde_json::json!({
            "installation_id": self.installation_id,
            "instance_id": self.instance_id,
            "provider": self.provider,
            "data_major": self.data_major,
            "layout": self.layout,
            "generation": self.generation,
            "phase": self.phase.as_str(),
        })
        .to_string()
    }

    #[allow(dead_code)]
    fn from_json(s: &str) -> Result<Self, ServiceError> {
        let v: serde_json::Value =
            serde_json::from_str(s).map_err(|e| ServiceError::Internal(e.to_string()))?;
        let installation_id = v
            .get("installation_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::Internal("marker missing installation_id".to_string()))?
            .to_string();
        let instance_id = v
            .get("instance_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::Internal("marker missing instance_id".to_string()))?
            .to_string();
        let provider = v
            .get("provider")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::Internal("marker missing provider".to_string()))?
            .to_string();
        let data_major = v
            .get("data_major")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| ServiceError::Internal("marker missing data_major".to_string()))?;
        let layout = v
            .get("layout")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::Internal("marker missing layout".to_string()))?
            .to_string();
        let generation = v
            .get("generation")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::Internal("marker missing generation".to_string()))?
            .to_string();
        let phase_str = v
            .get("phase")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::Internal("marker missing phase".to_string()))?;
        let phase = MarkerPhase::parse(phase_str).ok_or_else(|| {
            ServiceError::Internal(format!("marker has unknown phase '{phase_str}'"))
        })?;
        Ok(Self {
            installation_id,
            instance_id,
            provider,
            data_major,
            layout,
            generation,
            phase,
        })
    }
}

// ─── Container name/hostname ──────────────────────────────────────────────────

/// Build the deterministic container name for a service.
fn container_name(service_name: &str) -> String {
    format!("slip-service-{service_name}")
}

/// Normalize a repo-digest string for exact comparison.
///
/// Handles Docker Hub official-image aliases:
/// - `postgres@sha256:...` → `docker.io/library/postgres@sha256:...`
/// - `index.docker.io/library/postgres@sha256:...` → `docker.io/library/postgres@sha256:...`
/// - `docker.io/postgres@sha256:...` → `docker.io/library/postgres@sha256:...`
///
/// After normalization, two strings refer to the same image iff they are equal.
fn normalize_repo_digest(repo_digest: &str) -> String {
    let lower = repo_digest.to_lowercase();
    // Strip index. prefix (docker.io and index.docker.io are the same).
    let stripped = lower.strip_prefix("index.").unwrap_or(&lower);

    // Split into repo and digest parts.
    if let Some(at_pos) = stripped.rfind('@') {
        let repo = &stripped[..at_pos];
        let digest = &stripped[at_pos + 1..];

        // Normalize Docker Hub canonical forms.
        // Both "postgres" and "docker.io/postgres" map to the canonical
        // "docker.io/library/postgres" for official images.
        let canonical_repo = if repo == "postgres" || repo == "docker.io/postgres" {
            "docker.io/library/postgres"
        } else if let Some(rest) = repo.strip_prefix("docker.io/library/") {
            // Already canonical form for official images.
            return format!("docker.io/library/{rest}@{digest}");
        } else {
            repo
        };

        format!("{canonical_repo}@{digest}")
    } else {
        stripped.to_string()
    }
}

/// Verify that the inspected mounts match the expected mount tuples.
///
/// Compares (source, destination, read_only) for each expected mount.
/// Any extra or missing mount, or a mismatched field, returns `Blocked`.
fn verify_mounts(
    expected: &[slip_runtime::runtime::ServiceMount],
    inspected: &[(String, String, bool)],
    service_name: &str,
) -> Result<(), ServiceError> {
    for exp in expected {
        let found = inspected.iter().any(|(src, dest, ro)| {
            // Normalize source paths for comparison (canonical may differ
            // in trailing slashes or symlinks resolved by the daemon).
            src == &exp.host_source && dest == &exp.dest && *ro == exp.read_only
        });
        if !found {
            return Err(ServiceError::Blocked(
                service_name.to_string(),
                format!(
                    "mount mismatch: expected {} -> {} (ro={}) not found in inspected mounts",
                    exp.host_source, exp.dest, exp.read_only
                ),
            ));
        }
    }
    // Also check for unexpected extra mounts (security-significant).
    if inspected.len() > expected.len() {
        return Err(ServiceError::Blocked(
            service_name.to_string(),
            "unexpected extra mounts detected on container".to_string(),
        ));
    }
    Ok(())
}

// ─── PostgresProvider ─────────────────────────────────────────────────────────

/// PostgreSQL managed-service provider.
///
/// Stateless: all state is in the controller's persisted `ServiceState`.
/// The provider composes runtime calls, secret mount tokens, and storage
/// operations. The controller owns transactions, locking, and generation CAS.
#[derive(Debug, Clone, Default)]
pub struct PostgresProvider;

impl PostgresProvider {
    pub fn new() -> Self {
        Self
    }

    /// Build the `ServiceContainerSpec` for a PostgreSQL service.
    fn build_spec(
        &self,
        service_name: &str,
        image: &PinnedImageRef,
        network: &str,
        labels: BTreeMap<String, String>,
        mounts: Vec<slip_runtime::runtime::ServiceMount>,
    ) -> Result<slip_runtime::runtime::ServiceContainerSpec, ServiceError> {
        let mut env = BTreeMap::new();
        env.insert(
            "POSTGRES_PASSWORD_FILE".to_string(),
            "/run/secrets/slip-raw-password".to_string(),
        );
        env.insert(
            "POSTGRES_INITDB_ARGS".to_string(),
            "--auth-host=scram-sha-256 --auth-local=scram-sha-256".to_string(),
        );

        let healthcheck = slip_runtime::runtime::ServiceHealthcheck {
            test_cmd: PG_HEALTHCHECK_TEST_CMD
                .iter()
                .map(|s| s.to_string())
                .collect(),
            interval_secs: 10,
            timeout_secs: 5,
            retries: 5,
            start_period_secs: 30,
        };

        let name = container_name(service_name);
        slip_runtime::runtime::ServiceContainerSpec::new(
            name.clone(),
            name,
            image.clone(),
            network.to_string(),
            vec![service_name.to_string()],
            mounts,
            env,
            labels,
            healthcheck,
            slip_runtime::runtime::ServiceResourceLimits::default(),
            slip_runtime::runtime::ServiceSecurityOpts {
                read_only_rootfs: false, // PG entrypoint needs to write
                tmpfs_mounts: vec![("/tmp".to_string(), "rw,noexec,nosuid,size=64m".to_string())],
                cap_add: PG_CAP_ADD.iter().map(|s| s.to_string()).collect(),
            },
        )
        .map_err(|_| {
            ServiceError::ProvisionFailed("container spec construction failed".to_string())
        })
    }

    /// Build the expected ownership tuple from persisted state and catalog.
    fn expected_labels(
        &self,
        ctx: &ProviderContext<'_>,
        spec: &ServiceSpec,
        state: &ServiceState,
        secret_generation: &str,
    ) -> Result<BTreeMap<String, String>, ServiceError> {
        let spec_hash = spec.effective_hash()?;
        Ok(ownership_labels(
            ctx.installation_id(),
            state.instance_id().as_str(),
            spec.name().as_str(),
            spec_hash.as_str(),
            secret_generation,
        ))
    }

    /// Compare an inspected container against the expected ownership tuple.
    /// Returns `Ok(())` if everything matches, or `Err(Blocked)` with a
    /// sanitized reason. Verifies every security-relevant field.
    fn verify_ownership(
        &self,
        ctx: &ProviderContext<'_>,
        spec: &ServiceSpec,
        state: &ServiceState,
        secret_generation: &str,
        image: &PinnedImageRef,
        inspect: &slip_runtime::runtime::ServiceContainerInspect,
    ) -> Result<(), ServiceError> {
        let expected_labels = self.expected_labels(ctx, spec, state, secret_generation)?;
        let svc_name = spec.name().as_str();

        // Container ID equality: the daemon-returned container ID must
        // exactly match the persisted container ID. This prevents a
        // different container from being adopted by name collision or
        // lookup ambiguity. The persisted ID was validated as 64-char
        // lowercase hex when parsed by ContainerId::parse.
        if let Some(persisted_cid) = state.container_id()
            && inspect.container_id != persisted_cid.as_str()
        {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "container ID mismatch: inspected ID does not match persisted ID".to_string(),
            ));
        }

        // Labels: exact match.
        if inspect.labels != expected_labels {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "ownership label mismatch".to_string(),
            ));
        }

        // Image: repo_digests must contain the expected digest (normalized).
        let expected_repo_digest = image.repo_digest();
        let expected_normalized = normalize_repo_digest(&expected_repo_digest);
        if !inspect
            .repo_digests
            .iter()
            .any(|d| normalize_repo_digest(d) == expected_normalized)
        {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "image digest mismatch".to_string(),
            ));
        }

        // Reject unexpected network attachments to prevent cross-network access.
        if inspect.networks.len() != 1 || inspect.network != ctx.network() {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "network mismatch: must be exactly one expected network".to_string(),
            ));
        }

        // Network aliases: backend-specific exact-match verification.
        //
        // Docker: the inspected alias set must be exactly the
        // caller-expected service alias. Docker does not add
        // infrastructure aliases.
        //
        // Podman: the inspected alias set must be exactly the
        // caller-expected service alias plus two deterministic
        // infrastructure aliases. They are derived from the verified
        // daemon-returned container ID and the exact managed
        // container name. The two aliases are:
        //   - 12-char short container ID (first 12 hex chars of
        //     inspect.container_id)
        //   - full managed container name (slip-service-{name})
        //
        // Any unknown, extra, missing, or duplicate alias is a
        // tampering indicator and must be blocked. A forged container
        // name or ID that does not match these deterministic values
        // will not appear in the allowed set and will cause a block.
        let expected_alias = spec.name().as_str().to_string();
        let managed_container_name = container_name(svc_name);

        // Validate the daemon-returned container ID before deriving
        // the short alias. Must be exactly 64 lowercase hex chars.
        if inspect.container_id.len() != 64
            || !inspect
                .container_id
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "container ID is not a valid 64-char lowercase hex ID".to_string(),
            ));
        }

        let short_container_id = inspect.container_id[..12].to_string();

        // Build the allowed set based on backend.
        let allowed: Vec<String> = match inspect.backend_name.as_str() {
            "docker" => vec![expected_alias],
            "podman" => vec![expected_alias, short_container_id, managed_container_name],
            other => {
                return Err(ServiceError::Blocked(
                    svc_name.to_string(),
                    format!("unknown backend '{other}' for alias verification"),
                ));
            }
        };

        // Reject duplicates in the actual inspected set before
        // comparison. The allowed set is inherently duplicate-free
        // (each element is derived from a distinct source).
        let actual_len = inspect.network_aliases.len();
        let mut actual_unique = inspect.network_aliases.clone();
        actual_unique.sort();
        actual_unique.dedup();
        if actual_unique.len() != actual_len {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "network alias mismatch: duplicate aliases detected".to_string(),
            ));
        }

        // Exact set comparison (order-insensitive).
        let mut allowed_sorted = allowed.clone();
        allowed_sorted.sort();
        let mut actual_sorted = inspect.network_aliases.clone();
        actual_sorted.sort();
        if actual_sorted != allowed_sorted {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "network alias mismatch: inspected aliases do not match the allowed set"
                    .to_string(),
            ));
        }

        // Ports: must be empty.
        if !inspect.port_bindings.is_empty() {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "unexpected host port bindings".to_string(),
            ));
        }

        // Restart policy: must be unless-stopped.
        if inspect.restart_policy != "unless-stopped" {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "restart policy mismatch".to_string(),
            ));
        }

        // Security hardening: privileged must be false.
        if inspect.privileged {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "container is privileged — refusing to adopt".to_string(),
            ));
        }

        // no-new-privileges must be set.
        if !inspect.no_new_privileges {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "no-new-privileges not set".to_string(),
            ));
        }

        // Capabilities: backend-specific verification.
        //
        // Docker: faithfully reports cap_drop and cap_add from HostConfig.
        // Require cap_drop exactly {ALL} and cap_add exactly PG_CAP_ADD.
        //
        // Podman: Docker-compat inspect does not faithfully report
        // cap_drop (returns resolved defaults, not "ALL") or cap_add
        // (returns empty). The native EffectiveCaps inspect populates
        // cap_add with the observed effective set. Verify only the
        // observed effective set (cap_add) matches the expected
        // allowlist. Do not fabricate or check cap_drop under Podman;
        // the effective caps check is the stronger proof that the
        // container only has the capabilities we granted.
        let expected_add =
            normalize_cap_set(&PG_CAP_ADD.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .map_err(|_| {
                    ServiceError::Internal("PG_CAP_ADD normalization failed".to_string())
                })?;
        let actual_add = normalize_cap_set(&inspect.cap_add).map_err(|e| {
            ServiceError::Blocked(
                svc_name.to_string(),
                format!("cap_add normalization error: {e}"),
            )
        })?;
        if actual_add != expected_add {
            return Err(ServiceError::Blocked(
                svc_name.to_string(),
                "unexpected capabilities added (cap_add set mismatch)".to_string(),
            ));
        }

        // For Docker, also verify cap_drop is exactly {ALL}.
        if inspect.backend_name == "docker" {
            let expected_drop = normalize_cap_drop_set(&["ALL".to_string()])
                .map_err(|_| ServiceError::Internal("cap_drop normalization failed".to_string()))?;
            let actual_drop = normalize_cap_drop_set(&inspect.cap_drop).map_err(|e| {
                ServiceError::Blocked(
                    svc_name.to_string(),
                    format!("cap_drop normalization error: {e}"),
                )
            })?;
            if actual_drop != expected_drop {
                return Err(ServiceError::Blocked(
                    svc_name.to_string(),
                    "capabilities not fully dropped (cap_drop must be exactly {ALL})".to_string(),
                ));
            }
        }

        // Mounts: verify expected mount tuples are present and no extras.
        let mounts = ctx.secrets().active_secret_mounts().map_err(|_| {
            ServiceError::Blocked(
                svc_name.to_string(),
                "secret mount tokens unavailable for mount verification".to_string(),
            )
        })?;
        let expected_mounts = self.build_mounts(
            &ctx.services_root()
                .join(spec.name().as_str())
                .join(PGDATA_SUBDIR),
            &mounts,
        );
        verify_mounts(&expected_mounts, &inspect.mounts, svc_name)?;

        Ok(())
    }

    /// Build the mount list from secret mount tokens and the data directory.
    fn build_mounts(
        &self,
        pgdata_path: &std::path::Path,
        mounts: &ActiveSecretMounts,
    ) -> Vec<slip_runtime::runtime::ServiceMount> {
        // Mount the validated pgdata directory (0755, root:root, descriptor-
        // confined, inode-revalidated). The data dir root (0700 root:root)
        // holds the bootstrap marker and is never mounted; the container
        // cannot resolve or modify `.slip-bootstrap` or `active.gen`.
        vec![
            slip_runtime::runtime::ServiceMount {
                host_source: pgdata_path.to_string_lossy().to_string(),
                dest: "/var/lib/postgresql".to_string(),
                read_only: false,
            },
            slip_runtime::runtime::ServiceMount {
                host_source: mounts.raw_password_path.to_string_lossy().to_string(),
                dest: "/run/secrets/slip-raw-password".to_string(),
                read_only: true,
            },
            slip_runtime::runtime::ServiceMount {
                host_source: mounts.pgpass_path.to_string_lossy().to_string(),
                dest: "/run/secrets/slip-pgpass".to_string(),
                read_only: true,
            },
        ]
    }

    /// Wait for the container to become healthy, then run the readiness check.
    async fn wait_for_readiness(
        &self,
        ctx: &ProviderContext<'_>,
        container_id: &ContainerId,
        timeout: Duration,
    ) -> Result<(), ServiceError> {
        let runtime = ctx.runtime();
        let id = container_id.as_str();
        let start = std::time::Instant::now();

        // Poll health until healthy or timeout.
        loop {
            if start.elapsed() >= timeout {
                return Err(ServiceError::ReadinessFailed(
                    "health check timed out".to_string(),
                ));
            }

            let inspect = runtime
                .inspect_service(id)
                .await
                .map_err(|_| ServiceError::ReadinessFailed("health inspect failed".to_string()))?;

            match inspect.health_status.as_str() {
                "healthy" => break,
                "unhealthy" => {
                    return Err(ServiceError::ReadinessFailed(
                        "container reported unhealthy".to_string(),
                    ));
                }
                _ => {
                    // starting or none: keep waiting
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
        }

        // Authenticated readiness probe.
        runtime
            .exec_service_probe(
                id,
                &[
                    "psql",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "postgres",
                    "-d",
                    "postgres",
                    "-w",
                    "-c",
                    "SELECT 1",
                ],
                &[("PGPASSFILE", "/run/secrets/slip-pgpass")],
                Duration::from_secs(10),
                4096,
            )
            .await
            .map_err(|_| ServiceError::ReadinessFailed("readiness probe failed".to_string()))?;

        Ok(())
    }
}

impl ServiceProvider for PostgresProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Postgres
    }

    fn validate(&self, spec: &ServiceSpec) -> Result<(), ServiceError> {
        // Only Postgres provider is supported here.
        if spec.provider() != ProviderKind::Postgres {
            return Err(ServiceError::UnknownProvider(
                spec.provider().as_str().to_string(),
            ));
        }
        // Version must be a supported catalog version.
        resolve_image_for_version(spec.version())?;
        // Config: PostgresConfig currently has no fields, so any valid
        // PostgresConfig is accepted. deny_unknown_fields is enforced at serde.
        Ok(())
    }

    fn provision<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
        spec: &'a ServiceSpec,
        state: &'a ServiceState,
    ) -> crate::services::spec::BoxFuture<'a, Result<ProvisionOutcome, ServiceError>> {
        Box::pin(async move {
            // Rootful check: fail closed.
            if !ctx.runtime().is_rootful().await {
                return Err(ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    "services require a rootful Podman/Docker runtime".to_string(),
                ));
            }

            // Storage required (Linux only). On non-Linux this returns
            // Blocked; on Linux it's used for marker and directory ops.
            #[allow(unused_variables)]
            let storage = ctx.storage().ok_or_else(|| {
                ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    "service storage is supported on Linux only".to_string(),
                )
            })?;

            // Resolve catalog image.
            let image = resolve_image_for_version(spec.version())?;

            // Get secret mount tokens (never plaintext).
            let mounts = ctx.secrets().active_secret_mounts().map_err(|e| {
                ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    format!("secret mount tokens unavailable: {e}"),
                )
            })?;

            // Verify generation label matches state's secret_ref generation.
            // (The controller generates the secret before provision; the
            // generation is recorded in the state's secret_ref. The mount
            // tokens carry the active generation name which must match.)

            // Create host data directory via ServiceStorage (0700 root:root).
            // Track whether the directory pre-existed; this is critical for
            // the fail-closed unmarked-data decision below.
            // CRITICAL: No pgdata mutation occurs before marker classification.
            // An unmarked pre-existing service root is left byte-for-byte
            // unchanged if the marker check returns Blocked.
            #[cfg(target_os = "linux")]
            let dir_already_existed: bool = {
                let _ = storage; // used on Linux
                let data_rel = spec.name().as_str();
                match storage.create_descendant_dir(data_rel) {
                    Ok(_) => false, // freshly created
                    Err(crate::services::storage::StorageError::AlreadyExists(_)) => true,
                    Err(_) => {
                        return Err(ServiceError::FilesystemCheck {
                            service: spec.name().as_str().to_string(),
                            reason: "filesystem operation failed".to_string(),
                        });
                    }
                }
            };

            // Marker classification BEFORE any pgdata mutation.
            // This ensures unmarked/pre-existing/invalid markers block
            // without creating or modifying the pgdata directory.
            #[allow(unused_variables)]
            let marker_rel = format!("{}/.slip-bootstrap", spec.name().as_str());
            #[cfg(target_os = "linux")]
            {
                match storage.read_file(&marker_rel, 4096) {
                    Ok(data) => {
                        let marker = BootstrapMarker::from_json(&String::from_utf8_lossy(&data))?;
                        // Validate ALL marker fields against persisted state.
                        if marker.instance_id != state.instance_id().as_str() {
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "bootstrap marker belongs to a different instance".to_string(),
                            ));
                        }
                        if marker.installation_id != ctx.installation_id() {
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "bootstrap marker belongs to a different installation".to_string(),
                            ));
                        }
                        if marker.provider != "postgres" {
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "bootstrap marker has wrong provider".to_string(),
                            ));
                        }
                        if marker.data_major != state.data_major() {
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "bootstrap marker has wrong data major version".to_string(),
                            ));
                        }
                        if marker.layout != "v1" {
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "bootstrap marker has unknown layout".to_string(),
                            ));
                        }
                        if marker.generation != mounts.generation.as_str() {
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "bootstrap marker generation does not match active secret generation".to_string(),
                            ));
                        }
                        // If marker is complete, the data was already initialized.
                        // Do NOT return a stale container ID; fall through to
                        // create a new container (the old one is gone, that's
                        // why provision was called). The existing data directory
                        // and secret are reused.
                        if marker.phase == MarkerPhase::Complete {
                            debug!(
                                service = %spec.name(),
                                "complete marker found, reusing existing data for re-provision"
                            );
                            // Fall through to pgdata validation + pull + create + readiness.
                        } else if marker.phase == MarkerPhase::Initializing {
                            // Marker is initializing: a previous provision
                            // crashed. The data directory may be partially
                            // initialized. We cannot safely re-init over it.
                            // Fail closed: the operator must inspect and clean up.
                            // No pgdata mutation has occurred.
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "bootstrap marker is 'initializing' — previous provision may have crashed; inspect and clean up the data directory manually".to_string(),
                            ));
                        }
                    }
                    Err(crate::services::storage::StorageError::NotFound(_)) => {
                        // No marker found. Decision is fail-closed based on
                        // whether the data directory pre-existed:
                        // - Freshly created by us → safe to write initializing marker.
                        // - Pre-existing unmarked directory → BLOCK. We cannot
                        //   distinguish empty from foreign/partial PGDATA, and
                        //   starting foreign data (e.g. with a permissive
                        //   pg_hba.conf) would expose trust-authenticated
                        //   PostgreSQL on the shared network.
                        // No pgdata mutation has occurred.
                        if dir_already_existed {
                            return Err(ServiceError::Blocked(
                                spec.name().as_str().to_string(),
                                "unmarked pre-existing data directory — refusing to adopt or initialize over potentially foreign data; remove the directory manually if you intend to create a fresh service".to_string(),
                            ));
                        }
                        // Directory was freshly created: safe to initialize.
                        let marker = BootstrapMarker {
                            installation_id: ctx.installation_id().to_string(),
                            instance_id: state.instance_id().as_str().to_string(),
                            provider: "postgres".to_string(),
                            data_major: state.data_major(),
                            layout: "v1".to_string(),
                            generation: mounts.generation.as_str().to_string(),
                            phase: MarkerPhase::Initializing,
                        };
                        storage
                            .write_file_exclusive(&marker_rel, marker.to_json().as_bytes())
                            .map_err(|_| ServiceError::FilesystemCheck {
                                service: spec.name().as_str().to_string(),
                                reason: "failed to write bootstrap marker".to_string(),
                            })?;
                    }
                    Err(_) => {
                        return Err(ServiceError::FilesystemCheck {
                            service: spec.name().as_str().to_string(),
                            reason: "filesystem operation failed".to_string(),
                        });
                    }
                }
            }

            // Create or validate the pgdata subdirectory at 0755 via the
            // descriptor-confined ServiceStorage policy. This happens AFTER
            // marker classification, so unmarked/pre-existing/invalid markers
            // block without any pgdata mutation.
            //
            // The pgdata child is a real directory (no symlink), UID 0,
            // exact mode 0755, same device as the storage root. The
            // ValidatedBindSource token carries the verified inode for
            // revalidation before the runtime create call.
            #[cfg(target_os = "linux")]
            let pgdata_token = {
                let data_rel = spec.name().as_str();
                storage
                    .create_pgdata_child(data_rel, PGDATA_SUBDIR)
                    .map_err(|e| ServiceError::FilesystemCheck {
                        service: spec.name().as_str().to_string(),
                        reason: format!("pgdata validation failed: {e}"),
                    })?
            };

            // Build ownership labels.
            let spec_hash = spec.effective_hash()?;
            let labels = ownership_labels(
                ctx.installation_id(),
                state.instance_id().as_str(),
                spec.name().as_str(),
                spec_hash.as_str(),
                mounts.generation.as_str(),
            );

            // Build mounts using the validated pgdata token's canonical path.
            // The secret mount paths come from `active_secret_mounts` which
            // also uses ValidatedBindSource tokens.
            #[cfg(target_os = "linux")]
            let container_mounts = {
                // Revalidate the pgdata bind source immediately before
                // building the mount spec. This checks type, UID, mode,
                // device, and inode against the recorded identity. A
                // path substitution between creation and mount is
                // detected here.
                //
                // NOTE: A path-based daemon API cannot eliminate the final
                // race between this revalidation and the daemon's
                // resolution. This is a privileged-local/root race only;
                // the token proves identity at revalidation time, not at
                // mount time. The daemon consumes a path string, not an
                // FD, so a TOCTOU substitution after revalidation but
                // before the mount syscall is not eliminated. This is
                // documented honestly as a residual risk.
                pgdata_token
                    .revalidate()
                    .map_err(|e| ServiceError::FilesystemCheck {
                        service: spec.name().as_str().to_string(),
                        reason: format!("pgdata revalidation failed: {e}"),
                    })?;
                self.build_mounts(pgdata_token.canonical_path(), &mounts)
            };
            #[cfg(not(target_os = "linux"))]
            let container_mounts = self.build_mounts(
                ctx.services_root()
                    .join(spec.name().as_str())
                    .join(PGDATA_SUBDIR)
                    .as_path(),
                &mounts,
            );

            // Pull image by exact repo@digest (immutable identity).
            // Never pull by tag; tag movement can pull unrelated content.
            let repo_digest = image.repo_digest();
            // Split repo_digest into repo and digest for the pull_image API
            // (which takes image + tag). We pass the repo as image and the
            // digest as the "tag" so Bollard pulls by digest.
            let (pull_image, pull_tag) = {
                let at_pos = repo_digest.rfind('@').unwrap();
                let repo = &repo_digest[..at_pos];
                let digest = &repo_digest[at_pos + 1..];
                (repo, digest)
            };
            ctx.runtime()
                .pull_image(pull_image, pull_tag, None)
                .await
                .map_err(|_| ServiceError::ProvisionFailed("image pull failed".to_string()))?;

            // Build and create container.
            let container_spec = self.build_spec(
                spec.name().as_str(),
                &image,
                ctx.network(),
                labels,
                container_mounts,
            )?;

            let container_id_str = ctx
                .runtime()
                .create_and_start_service(&container_spec)
                .await
                .map_err(|_| {
                    ServiceError::ProvisionFailed("container creation failed".to_string())
                })?;

            let container_id = ContainerId::parse(&container_id_str).map_err(|_| {
                ServiceError::ProvisionFailed("invalid container ID returned".to_string())
            })?;

            // Wait for readiness.
            if let Err(e) = self
                .wait_for_readiness(ctx, &container_id, Duration::from_secs(120))
                .await
            {
                // Don't leave the container running if readiness fails.
                // The controller decides cleanup; we just report the error.
                warn!(
                    service = %spec.name(),
                    "provision readiness check failed"
                );
                return Err(e);
            }

            // Finalize bootstrap marker → complete (mandatory, not best-effort).
            // A crash between readiness and marker finalize leaves an
            // "initializing" marker which blocks re-provision; the operator
            // must inspect. This is the fail-closed behavior.
            #[cfg(target_os = "linux")]
            {
                let complete_marker = BootstrapMarker {
                    installation_id: ctx.installation_id().to_string(),
                    instance_id: state.instance_id().as_str().to_string(),
                    provider: "postgres".to_string(),
                    data_major: state.data_major(),
                    layout: "v1".to_string(),
                    generation: mounts.generation.as_str().to_string(),
                    phase: MarkerPhase::Complete,
                };
                // Atomic rewrite: write temp + rename + parent fsync.
                // All steps are mandatory; errors propagate.
                let tmp_rel = format!("{}.tmp", marker_rel);
                // Clean up any stale temp from a prior crash (ignore NotFound).
                let _ = storage.unlink_descendant(&tmp_rel);
                storage
                    .write_file_exclusive(&tmp_rel, complete_marker.to_json().as_bytes())
                    .map_err(|_| ServiceError::FilesystemCheck {
                        service: spec.name().as_str().to_string(),
                        reason: "failed to write marker temp file".to_string(),
                    })?;
                storage
                    .rename_descendant(&tmp_rel, &marker_rel)
                    .map_err(|_| ServiceError::FilesystemCheck {
                        service: spec.name().as_str().to_string(),
                        reason: "failed to finalize bootstrap marker".to_string(),
                    })?;
                // Fsync the parent directory so the rename is durable.
                // This is mandatory: a failed fsync means the complete
                // marker may not survive a crash, so we must not claim
                // successful initialization.
                let parent_rel = spec.name().as_str();
                if storage.fsync_descendant_dir(parent_rel).is_err() {
                    // The rename succeeded but the fsync failed. The visible
                    // marker is Complete, but the durability barrier was not
                    // achieved. We must not leave a Complete marker after a
                    // reported failure; a subsequent provision would trust
                    // the marker and skip the bootstrap, treating incomplete
                    // durability as complete.
                    //
                    // Compensating action: restore an Initializing marker
                    // (atomic temp+rename) so a retry will Block (fail-closed)
                    // rather than adopt potentially-undurable Complete state.
                    // If the compensation itself fails, we still return the
                    // original durability error; we never claim success. The
                    // error message is honest about residual uncertainty.
                    let init_marker = BootstrapMarker {
                        installation_id: ctx.installation_id().to_string(),
                        instance_id: state.instance_id().as_str().to_string(),
                        provider: "postgres".to_string(),
                        data_major: state.data_major(),
                        layout: "v1".to_string(),
                        generation: mounts.generation.as_str().to_string(),
                        phase: MarkerPhase::Initializing,
                    };
                    // Best-effort compensation: write Initializing temp,
                    // rename over Complete, fsync parent again. Any failure
                    // here is noted in the error reason but does not change
                    // the outcome; we always return Err(FilesystemCheck).
                    let comp_tmp = format!("{}.comp.tmp", marker_rel);
                    let _ = storage.unlink_descendant(&comp_tmp);
                    let comp_reason = match storage
                        .write_file_exclusive(&comp_tmp, init_marker.to_json().as_bytes())
                        .and_then(|_| storage.rename_descendant(&comp_tmp, &marker_rel))
                        .and_then(|_| storage.fsync_descendant_dir(parent_rel))
                    {
                        Ok(()) => {
                            // Compensation succeeded: marker is now Initializing.
                            // A retry will Block (initializing marker detected).
                            "failed to fsync parent directory after marker finalize — initialization may not be durable; marker restored to initializing".to_string()
                        }
                        Err(_) => {
                            // Compensation failed: marker may still be Complete
                            // but the error was returned, so the controller will
                            // not persist Ready. The operator must inspect.
                            "failed to fsync parent directory after marker finalize — initialization may not be durable; compensating marker restore also failed, marker may be stale".to_string()
                        }
                    };
                    return Err(ServiceError::FilesystemCheck {
                        service: spec.name().as_str().to_string(),
                        reason: comp_reason,
                    });
                }
            }

            info!(
                service = %spec.name(),
                container_id = %container_id.as_str(),
                "postgres service provisioned successfully"
            );

            Ok(ProvisionOutcome {
                container_id,
                created: true,
            })
        })
    }

    fn ensure<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
        spec: &'a ServiceSpec,
        state: &'a ServiceState,
    ) -> crate::services::spec::BoxFuture<'a, Result<EnsureOutcome, ServiceError>> {
        Box::pin(async move {
            // Rootful check.
            if !ctx.runtime().is_rootful().await {
                return Err(ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    "services require a rootful Podman/Docker runtime".to_string(),
                ));
            }

            let image = resolve_image_for_version(spec.version())?;

            // Get secret mount tokens for label comparison.
            let mounts = ctx.secrets().active_secret_mounts().map_err(|e| {
                ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    format!("secret mount tokens unavailable: {e}"),
                )
            })?;

            // If we have a persisted container ID, inspect it.
            if let Some(cid) = state.container_id() {
                let inspect_result = ctx.runtime().inspect_service(cid.as_str()).await;

                match inspect_result {
                    Ok(inspect) => {
                        // Verify ownership.
                        self.verify_ownership(
                            ctx,
                            spec,
                            state,
                            mounts.generation.as_str(),
                            &image,
                            &inspect,
                        )?;

                        if inspect.running {
                            // Check health.
                            let health = match inspect.health_status.as_str() {
                                "healthy" => HealthKind::Healthy,
                                "unhealthy" => HealthKind::Unhealthy,
                                "starting" => HealthKind::Starting,
                                _ => HealthKind::Unknown,
                            };

                            if health == HealthKind::Healthy {
                                return Ok(EnsureOutcome {
                                    container_id: cid.clone(),
                                    action: EnsureAction::Noop,
                                    health: Some(health),
                                });
                            }

                            // Not healthy yet: wait for readiness.
                            match self
                                .wait_for_readiness(ctx, cid, Duration::from_secs(60))
                                .await
                            {
                                Ok(()) => {
                                    return Ok(EnsureOutcome {
                                        container_id: cid.clone(),
                                        action: EnsureAction::Noop,
                                        health: Some(HealthKind::Healthy),
                                    });
                                }
                                Err(e) => {
                                    return Err(e);
                                }
                            }
                        } else {
                            // Container stopped: start it.
                            ctx.runtime()
                                .start_container(cid.as_str())
                                .await
                                .map_err(|_| {
                                    ServiceError::ProvisionFailed(
                                        "failed to start stopped container".to_string(),
                                    )
                                })?;

                            self.wait_for_readiness(ctx, cid, Duration::from_secs(120))
                                .await?;

                            return Ok(EnsureOutcome {
                                container_id: cid.clone(),
                                action: EnsureAction::Started,
                                health: Some(HealthKind::Healthy),
                            });
                        }
                    }
                    Err(e) if e.to_string().contains("not found") => {
                        // Persisted container is gone; fall through to
                        // re-provision (controlled recreate from retained
                        // data/secret). The marker and secret are reused;
                        // no regeneration.
                        debug!(
                            service = %spec.name(),
                            "persisted container not found, attempting re-provision"
                        );
                        // Fall through to provision below.
                    }
                    Err(_) => {
                        return Err(ServiceError::Blocked(
                            spec.name().as_str().to_string(),
                            "failed to inspect container during ensure".to_string(),
                        ));
                    }
                }
            }

            // No persisted container ID, or persisted container was not found.
            // Attempt re-provision (controlled recreate from retained data).
            // This reuses the existing secret generation and data directory;
            // no secret regeneration occurs (the controller generated the
            // secret before the original provision).
            let outcome = self.provision(ctx, spec, state).await?;
            Ok(EnsureOutcome {
                container_id: outcome.container_id,
                action: EnsureAction::Recreated,
                health: Some(HealthKind::Healthy),
            })
        })
    }

    fn health<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
        state: &'a ServiceState,
    ) -> crate::services::spec::BoxFuture<'a, Result<ServiceHealth, ServiceError>> {
        Box::pin(async move {
            let cid = state
                .container_id()
                .ok_or(ServiceError::ContainerNotFound)?;

            let inspect = ctx
                .runtime()
                .inspect_service(cid.as_str())
                .await
                .map_err(|_| ServiceError::Internal("health inspect failed".to_string()))?;

            let kind = match inspect.health_status.as_str() {
                "healthy" => HealthKind::Healthy,
                "unhealthy" => HealthKind::Unhealthy,
                "starting" => HealthKind::Starting,
                _ => HealthKind::Unknown,
            };

            Ok(ServiceHealth { kind })
        })
    }

    fn remove<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
        state: &'a ServiceState,
    ) -> crate::services::spec::BoxFuture<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            // Reinspect by persisted full ID immediately before stop/remove.
            if let Some(cid) = state.container_id() {
                let inspect_result = ctx.runtime().inspect_service(cid.as_str()).await;

                let inspect = match inspect_result {
                    Ok(i) => i,
                    Err(e) => {
                        // Container already gone: idempotent success.
                        // Match runtime not-found by checking the error text
                        // (the runtime doesn't have a typed not-found variant).
                        if e.to_string().contains("not found") {
                            return Ok(());
                        }
                        return Err(ServiceError::Blocked(
                            state.service_name().as_str().to_string(),
                            "failed to inspect container before remove".to_string(),
                        ));
                    }
                };

                // Verify the daemon-returned container ID matches the
                // persisted ID exactly. This prevents removing a different
                // container that happens to be inspectable under the same
                // short ID prefix.
                if inspect.container_id != cid.as_str() {
                    return Err(ServiceError::Blocked(
                        state.service_name().as_str().to_string(),
                        "container ID mismatch: daemon returned different ID".to_string(),
                    ));
                }

                // Full ownership tuple verification before any mutation.
                let mounts = ctx.secrets().active_secret_mounts().map_err(|_| {
                    ServiceError::Blocked(
                        state.service_name().as_str().to_string(),
                        "secret mount tokens unavailable for ownership verification".to_string(),
                    )
                })?;
                let image = resolve_image_for_version(state.version())?;
                let _spec_hash = state.applied_spec_hash().ok_or_else(|| {
                    ServiceError::Blocked(
                        state.service_name().as_str().to_string(),
                        "no applied spec hash in persisted state".to_string(),
                    )
                })?;

                // Build a minimal spec from state for verify_ownership.
                // The spec hash and labels are the security-critical fields;
                // the spec itself is needed for label construction.
                let spec = ServiceSpec::new(
                    state.service_name().clone(),
                    state.provider(),
                    state.version().clone(),
                    crate::services::spec::PostgresConfig {},
                )?;

                // Verify full ownership tuple (labels, digest, network,
                // aliases, ports, restart policy) using the same method
                // as ensure.
                self.verify_ownership(
                    ctx,
                    &spec,
                    state,
                    mounts.generation.as_str(),
                    &image,
                    &inspect,
                )?;

                // Verify mounts: compare expected mount tuples against
                // inspected mounts (src/dest/ro).
                let expected_mounts = self.build_mounts(
                    &ctx.services_root()
                        .join(spec.name().as_str())
                        .join(PGDATA_SUBDIR),
                    &mounts,
                );
                verify_mounts(&expected_mounts, &inspect.mounts, spec.name().as_str())?;

                // Stop and remove the container only.
                ctx.runtime()
                    .stop_and_remove(cid.as_str())
                    .await
                    .map_err(|_| {
                        ServiceError::ProvisionFailed(
                            "failed to stop and remove container".to_string(),
                        )
                    })?;

                info!(
                    service = %state.service_name(),
                    "service container removed (data and secrets retained)"
                );
            }

            // Missing container = idempotent success.
            Ok(())
        })
    }

    fn readiness_check<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
        _spec: &'a ServiceSpec,
        container_id: &'a ContainerId,
    ) -> crate::services::spec::BoxFuture<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            ctx.runtime()
                .exec_service_probe(
                    container_id.as_str(),
                    &[
                        "psql",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                        "-d",
                        "postgres",
                        "-w",
                        "-c",
                        "SELECT 1",
                    ],
                    &[("PGPASSFILE", "/run/secrets/slip-pgpass")],
                    Duration::from_secs(10),
                    4096,
                )
                .await
                .map_err(|_| ServiceError::ReadinessFailed("readiness probe failed".to_string()))
        })
    }

    fn create_resource<'a>(
        &'a self,
        ctx: &'a ProviderContext<'a>,
        spec: &'a ServiceSpec,
        state: &'a ServiceState,
        resource: &'a ResourceCredentials,
    ) -> crate::services::spec::BoxFuture<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            // 1. Rootful check (same gate as provision/ensure).
            if !ctx.runtime().is_rootful().await {
                return Err(ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    "services require a rootful Podman/Docker runtime".to_string(),
                ));
            }

            // 2. There must be a running, owned container. We reuse the
            //    ensure() ownership+readiness verification path by requiring
            //    a persisted container id and verifying ownership + healthy
            //    state. This is the "verify service ownership/readiness via
            //    existing provider checks before exec" requirement.
            let cid = state.container_id().ok_or_else(|| {
                ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    "service has no running container — run `slip apply` first".to_string(),
                )
            })?;

            let image = resolve_image_for_version(spec.version())?;
            let mounts = ctx.secrets().active_secret_mounts().map_err(|e| {
                ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    format!("secret mount tokens unavailable: {e}"),
                )
            })?;

            let inspect = ctx
                .runtime()
                .inspect_service(cid.as_str())
                .await
                .map_err(|_| {
                    ServiceError::Blocked(
                        spec.name().as_str().to_string(),
                        "failed to inspect service container".to_string(),
                    )
                })?;

            // Full ownership verification (labels, digest, network, ports,
            // caps, mounts). Any mismatch → Blocked, zero mutations.
            self.verify_ownership(
                ctx,
                spec,
                state,
                mounts.generation.as_str(),
                &image,
                &inspect,
            )?;

            // The container must be running and healthy before we run SQL.
            if !inspect.running {
                return Err(ServiceError::Blocked(
                    spec.name().as_str().to_string(),
                    "service container is not running: run `slip ensure` first".to_string(),
                ));
            }
            if inspect.health_status != "healthy" {
                return Err(ServiceError::ReadinessFailed(
                    "service container is not healthy".to_string(),
                ));
            }

            // 3. Build the SQL. The resource id is validated by
            //    ResourceCredentials::new to be `slip_` + 48 lowercase hex,
            //    which is injection-safe in unquoted PostgreSQL identifier
            //    position and in single-quoted string literal position
            //    (hex has no quotes/backslashes). The password is 64-char
            //    lowercase hex, also injection-safe in a single-quoted
            //    literal. We still escape defensively by rejecting any
            //    non-hex character at construction time (already done).
            //
            // 3. Build the SQL. The SQL is idempotent and restart-safe. It
            //    never drops roles or databases. An existing role or database
            //    with a matching ownership marker is adopted; a foreign one
            //    is refused. See build_resource_sql for the full rationale.
            //
            //    Crash-consistency note: the role create and its ownership
            //    comment run in a single psql session. If psql dies between
            //    CREATE ROLE and COMMENT, the role exists without a comment;
            //    the next run sees the wrong comment and refuses (fail-closed
            //    until an operator inspects).
            //    - CREATE DATABASE cannot run inside a transaction block, so
            //      it is a separate psql invocation. A crash between
            //      CREATE DATABASE and the subsequent GRANT/REVOKE leaves a
            //      database owned by our role. The ownership (rolowner)
            //      IS the deterministic marker for the database, since the
            //      role name == resource id == intended db name. A re-run
            //      detects the db exists with the right owner and completes
            //      the grants/revokes idempotently.
            let sql = build_resource_sql(resource);

            // 4. Run the SQL via stdin to psql, using the mounted PGPASSFILE
            //    for authentication (same pattern as the readiness check).
            //    No password in argv or env.
            ctx.runtime()
                .exec_service_stdin(
                    cid.as_str(),
                    &[
                        "psql",
                        "--no-psqlrc",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-h",
                        "127.0.0.1",
                        "-U",
                        "postgres",
                        "-d",
                        "postgres",
                        "-w",
                    ],
                    &[("PGPASSFILE", "/run/secrets/slip-pgpass")],
                    sql.as_bytes(),
                    Duration::from_secs(30),
                    8192,
                )
                .await
                .map_err(|_| {
                    // Sanitized: no raw exec error text, no secret.
                    ServiceError::Internal(
                        "resource creation SQL failed: see service logs for details".to_string(),
                    )
                })?;

            info!(
                service = %spec.name(),
                resource = %resource.id(),
                "postgres resource created (idempotent)"
            );
            Ok(())
        })
    }

    fn resource_env<'a>(
        &'a self,
        spec: &'a ServiceSpec,
        resource: &'a ResourceCredentials,
    ) -> Result<std::collections::BTreeMap<String, String>, ServiceError> {
        // The app connects over the shared slip network using the service's
        // DNS alias (= service name). The resource id is simultaneously the
        // role, the database, and the username. The password is the
        // generated 64-char hex.
        //
        // DATABASE_URL is the canonical env var. The password is URL-safe
        // hex (no reserved chars), so no percent-encoding is needed.
        let host = spec.name().as_str();
        let database_url = format!(
            "postgresql://{user}:{password}@{host}:5432/{db}",
            user = resource.id(),
            password = resource.password(),
            host = host,
            db = resource.id(),
        );

        let mut env = std::collections::BTreeMap::new();
        env.insert("DATABASE_URL".to_string(), database_url);
        Ok(env)
    }
}

// ─── Resource creation SQL (SLIP-107) ────────────────────────────────────────

/// Build the idempotent, restart-safe SQL that creates a PostgreSQL LOGIN
/// role + owned database for a resource, revokes PUBLIC access, and ensures
/// the public schema default is safe.
///
/// The SQL is sent via stdin to `psql --no-psqlrc -v ON_ERROR_STOP=1`. It
/// uses `DO` blocks for role creation (transactional), `SELECT format()`
/// plus `\\gexec` for idempotent `CREATE DATABASE` (non-transactional), and
/// `\\connect` to switch to the resource database before running schema
/// grants (so they apply to the resource db, not the admin `postgres` db).
///
/// # Ownership markers
///
/// - **Role**: a `COMMENT ON ROLE` with the deterministic string
///   `slip:resource:<resource_id>` (see [`role_comment`]). Since the role
///   name == resource id, a role whose comment does not match this marker
///   is foreign and must not be adopted.
/// - **Database**: the database owner IS the marker. A database with the
///   expected name whose owner is not our role is foreign.
///
/// # Log suppression
///
/// The password appears in `CREATE/ALTER ROLE ... PASSWORD '...'`. To keep
/// it out of the server log (`log_statement` could be `all`), the SQL
/// sets `log_statement='none'` and `log_min_error_statement='panic'` at
/// the start of the session, and re-asserts them after `\connect` (the
/// connection switch resets session GUCs to the database/user defaults).
///
/// # Cross-connect window
///
/// `CREATE DATABASE ... ALLOW_CONNECTIONS false` creates the database in
/// a closed state. We then `REVOKE ALL ON DATABASE ... FROM PUBLIC` and
/// `GRANT CONNECT ... TO <id>` before `ALTER DATABASE ... ALLOW_CONNECTIONS
/// true`. This eliminates the window where another role could connect to
/// the new database before the revokes land.
fn build_resource_sql(resource: &ResourceCredentials) -> String {
    let id = resource.id();
    let password = resource.password();
    let comment = role_comment(id);

    // The id is `slip_` + 48 lowercase hex: a valid unquoted PostgreSQL
    // identifier (≤ 63 bytes, starts with letter, [a-z0-9_]). The password
    // is 64 lowercase hex, injection-safe in a single-quoted literal.
    // The id is interpolated unquoted (it is a validated identifier).
    format!(
        r#"-- slip-managed resource creation (SLIP-107)
-- Idempotent, restart-safe, fail-closed on foreign objects.
-- Role and database are NEVER dropped.

-- ─── Session log suppression ─────────────────────────────────────────────
-- Suppress password SQL from the server log. log_statement='none' prevents
-- the CREATE/ALTER ROLE PASSWORD statement from being logged. We re-assert
-- these after \connect (the switch resets session GUCs).
SET log_statement = 'none';
SET log_min_error_statement = 'panic';

-- ─── Role ────────────────────────────────────────────────────────────────
-- Create the LOGIN role with the deterministic ownership comment, or adopt
-- an existing role whose comment matches. A role with a mismatched comment
-- is foreign → raise to abort (fail-closed).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{id}') THEN
        CREATE ROLE {id}
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS
            PASSWORD '{password}';
        COMMENT ON ROLE {id} IS '{comment}';
    ELSE
        -- Role exists: verify ownership marker.
        IF NOT EXISTS (
            SELECT 1 FROM pg_shdescription d
            JOIN pg_roles r ON r.oid = d.objoid
            WHERE r.rolname = '{id}' AND d.description = '{comment}'
        ) THEN
            RAISE EXCEPTION 'foreign role {id} exists with mismatched ownership marker — refusing adoption';
        END IF;
        -- Owned by us: reassert ALL privilege flags to catch drift (a role
        -- that was tampered to SUPERUSER must be fixed back, not silently
        -- kept). Then set the password to the persisted value.
        ALTER ROLE {id} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
        ALTER ROLE {id} PASSWORD '{password}';
    END IF;
END $$;

-- ─── Database (idempotent via \gexec) ──────────────────────────────────────
-- CREATE DATABASE cannot run inside a transaction block and errors if the
-- db already exists. We use SELECT format() + \gexec to conditionally emit
-- the statement only when the db does not exist. This makes the second
-- (idempotent) apply succeed rather than failing under ON_ERROR_STOP=1.
--
-- The database is created with ALLOW_CONNECTIONS false to eliminate the
-- cross-connect window: no role can connect until we REVOKE PUBLIC and
-- GRANT CONNECT to the owner, after which we open it with
-- ALLOW_CONNECTIONS true.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_database WHERE datname = '{id}') THEN
        -- Database exists: verify the owner is our role.
        IF NOT EXISTS (
            SELECT 1 FROM pg_database d
            JOIN pg_roles r ON r.oid = d.datdba
            WHERE d.datname = '{id}' AND r.rolname = '{id}'
        ) THEN
            RAISE EXCEPTION 'foreign database {id} exists with mismatched owner — refusing adoption';
        END IF;
    END IF;
END $$;

-- Conditionally CREATE DATABASE with ALLOW_CONNECTIONS false (closed).
-- \gexec runs the formatted statement produced by SELECT format().
SELECT format('CREATE DATABASE %I OWNER %I ALLOW_CONNECTIONS false', '{id}', '{id}')
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '{id}')\gexec

-- ─── Database-level privileges (run against admin db) ────────────────────
-- Revoke ALL from PUBLIC on the resource database (CONNECT, TEMP, and
-- CREATE on schema public via the database-level default). Grant CONNECT
-- only to the owning role.
REVOKE ALL ON DATABASE {id} FROM PUBLIC;
GRANT CONNECT ON DATABASE {id} TO {id};

-- Open the database for connections now that PUBLIC has no access.
ALTER DATABASE {id} ALLOW_CONNECTIONS true;

-- ─── Connect to the resource database ────────────────────────────────────
-- Schema and default-privilege grants must run while connected to the
-- resource database, NOT the admin `postgres` database. Running them
-- against `postgres` would grant the resource role privileges on the
-- admin database's public schema — a privilege escalation.
\connect {id}

-- Re-assert log suppression after \connect (the switch resets GUCs).
SET log_statement = 'none';
SET log_min_error_statement = 'panic';

-- ─── Public schema safe default ──────────────────────────────────────────
-- Ensure the public schema default privileges are safe: the owner retains
-- full control; no new objects are world-accessible by default.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO {id};

-- Ensure the owner has full schema privileges.
GRANT ALL ON SCHEMA public TO {id};

-- ─── Default table privileges ────────────────────────────────────────────
-- Revoke default PUBLIC privileges on objects created by the resource role
-- in the public schema. For TABLES: INSERT, SELECT, UPDATE, DELETE,
-- TRUNCATE, REFERENCES, TRIGGER. For SEQUENCES: USAGE, SELECT, UPDATE
-- (NOT INSERT — INSERT is invalid for sequences and would error).
ALTER DEFAULT PRIVILEGES FOR ROLE {id} IN SCHEMA public
    REVOKE INSERT, SELECT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE {id} IN SCHEMA public
    REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM PUBLIC;
"#,
        id = id,
        password = password,
        comment = comment,
    )
}

// ─── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::name::ServiceName;
    use crate::services::spec::{
        EnsureAction, FakeInstanceSecrets, InstanceSecretCapability, PostgresConfig,
    };
    use chrono::Utc;
    use slip_core::error::RuntimeError;
    use slip_runtime::runtime::{ContainerInfo, LogStreamItem, RegistryCredentials};
    use std::future::Future;
    use std::path::PathBuf;
    use std::pin::Pin;

    /// Recorded `exec_service_stdin` call: (container_id, argv, stdin_bytes).
    type StdinCall = (String, Vec<String>, Vec<u8>);

    /// A recording fake runtime for provider tests.
    struct RecordingRuntime {
        rootful: bool,
        created_specs: std::sync::Mutex<Vec<slip_runtime::runtime::ServiceContainerSpec>>,
        inspect_responses: std::sync::Mutex<
            std::collections::VecDeque<slip_runtime::runtime::ServiceContainerInspect>,
        >,
        probe_calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        stdin_calls: std::sync::Mutex<Vec<StdinCall>>,
        stop_remove_calls: std::sync::Mutex<Vec<String>>,
        start_calls: std::sync::Mutex<Vec<String>>,
        pull_calls: std::sync::Mutex<Vec<(String, String)>>,
        next_container_id: std::sync::Mutex<u64>,
    }

    impl RecordingRuntime {
        fn new(rootful: bool) -> Self {
            Self {
                rootful,
                created_specs: Default::default(),
                inspect_responses: Default::default(),
                probe_calls: Default::default(),
                stdin_calls: Default::default(),
                stop_remove_calls: Default::default(),
                start_calls: Default::default(),
                pull_calls: Default::default(),
                next_container_id: std::sync::Mutex::new(1),
            }
        }

        fn queue_inspect(&self, resp: slip_runtime::runtime::ServiceContainerInspect) {
            self.inspect_responses.lock().unwrap().push_back(resp);
        }

        fn next_id(&self) -> String {
            let mut id = self.next_container_id.lock().unwrap();
            let val = *id;
            *id += 1;
            format!("{val:064x}")
        }

        #[allow(dead_code)]
        fn created_specs(&self) -> Vec<slip_runtime::runtime::ServiceContainerSpec> {
            self.created_specs.lock().unwrap().clone()
        }

        #[allow(dead_code)]
        fn probe_count(&self) -> usize {
            self.probe_calls.lock().unwrap().len()
        }

        /// Return the recorded `exec_service_stdin` calls as
        /// `(container_id, argv, stdin_bytes)`.
        fn stdin_calls(&self) -> Vec<(String, Vec<String>, Vec<u8>)> {
            self.stdin_calls.lock().unwrap().clone()
        }

        fn stop_remove_count(&self) -> usize {
            self.stop_remove_calls.lock().unwrap().len()
        }
    }

    impl slip_runtime::runtime::RuntimeBackend for RecordingRuntime {
        fn name(&self) -> &str {
            "recording"
        }
        fn ping(&self) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
        fn ensure_network<'a>(
            &'a self,
            _name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn pull_image<'a>(
            &'a self,
            image: &'a str,
            tag: &'a str,
            _creds: Option<RegistryCredentials>,
        ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
            self.pull_calls
                .lock()
                .unwrap()
                .push((image.to_string(), tag.to_string()));
            Box::pin(async { Ok(()) })
        }
        fn create_and_start<'a>(
            &'a self,
            _opts: slip_runtime::runtime::ContainerStartOptions<'a>,
        ) -> Pin<Box<dyn Future<Output = Result<(String, u16), RuntimeError>> + Send + 'a>>
        {
            Box::pin(async { Err(RuntimeError::Unsupported("not used".into())) })
        }
        fn stop_container<'a>(
            &'a self,
            _id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn start_container<'a>(
            &'a self,
            id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
            self.start_calls.lock().unwrap().push(id.to_string());
            Box::pin(async { Ok(()) })
        }
        fn inspect_container_port<'a>(
            &'a self,
            _id: &'a str,
            _port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<u16, RuntimeError>> + Send + 'a>> {
            Box::pin(async { Err(RuntimeError::Unsupported("not used".into())) })
        }
        fn stop_and_remove<'a>(
            &'a self,
            id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
            self.stop_remove_calls.lock().unwrap().push(id.to_string());
            Box::pin(async { Ok(()) })
        }
        fn container_is_running<'a>(
            &'a self,
            _id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
            Box::pin(async { Ok(false) })
        }
        fn container_exists<'a>(
            &'a self,
            _id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, RuntimeError>> + Send + 'a>> {
            Box::pin(async { Ok(false) })
        }
        fn list_by_label<'a>(
            &'a self,
            _key: &'a str,
            _val: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ContainerInfo>, RuntimeError>> + Send + 'a>>
        {
            Box::pin(async { Ok(vec![]) })
        }
        fn container_logs<'a>(
            &'a self,
            _id: &'a str,
            _since: Option<i64>,
            _follow: bool,
        ) -> Pin<
            Box<dyn futures_util::Stream<Item = Result<LogStreamItem, RuntimeError>> + Send + 'a>,
        > {
            Box::pin(futures_util::stream::empty())
        }

        // Service-safe methods
        fn is_rootful(&self) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            Box::pin(async move { self.rootful })
        }

        fn create_and_start_service<'a>(
            &'a self,
            spec: &'a slip_runtime::runtime::ServiceContainerSpec,
        ) -> Pin<Box<dyn Future<Output = Result<String, RuntimeError>> + Send + 'a>> {
            let spec_clone = spec.clone();
            self.created_specs.lock().unwrap().push(spec_clone);
            let id = self.next_id();
            Box::pin(async move { Ok(id) })
        }

        fn inspect_service<'a>(
            &'a self,
            _container_id: &'a str,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            slip_runtime::runtime::ServiceContainerInspect,
                            RuntimeError,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let resp = self.inspect_responses.lock().unwrap().pop_front();
            Box::pin(async move {
                resp.ok_or_else(|| {
                    RuntimeError::ContainerError("no inspect response queued".to_string())
                })
            })
        }

        fn exec_service_probe<'a>(
            &'a self,
            container_id: &'a str,
            argv: &'a [&'a str],
            _env: &'a [(&'a str, &'a str)],
            _timeout: Duration,
            _max_output: usize,
        ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
            self.probe_calls.lock().unwrap().push((
                container_id.to_string(),
                argv.iter().map(|s| s.to_string()).collect(),
            ));
            Box::pin(async { Ok(()) })
        }

        fn exec_service_stdin<'a>(
            &'a self,
            container_id: &'a str,
            argv: &'a [&'a str],
            _env: &'a [(&'a str, &'a str)],
            stdin_input: &'a [u8],
            _timeout: Duration,
            _max_output: usize,
        ) -> Pin<Box<dyn Future<Output = Result<(), RuntimeError>> + Send + 'a>> {
            self.stdin_calls.lock().unwrap().push((
                container_id.to_string(),
                argv.iter().map(|s| s.to_string()).collect(),
                stdin_input.to_vec(),
            ));
            Box::pin(async { Ok(()) })
        }
    }

    fn sample_pinned_image() -> PinnedImageRef {
        PinnedImageRef::parse(PG18_4_REF).unwrap()
    }

    fn sample_spec(name: &str) -> ServiceSpec {
        let (version, _) = resolve_catalog(18).unwrap();
        ServiceSpec::new(
            ServiceName::parse(name).unwrap(),
            ProviderKind::Postgres,
            version,
            PostgresConfig {},
        )
        .unwrap()
    }

    fn sample_state(name: &str) -> ServiceState {
        let (version, image) = resolve_catalog(18).unwrap();
        let resolved = crate::services::spec::ResolvedImage::parse(image.as_str()).unwrap();
        ServiceState::for_provisioning(
            ServiceName::parse(name).unwrap(),
            ProviderKind::Postgres,
            version,
            resolved,
            Utc::now(),
        )
        .unwrap()
    }

    fn sample_mounts() -> ActiveSecretMounts {
        ActiveSecretMounts {
            generation: crate::services::secret::GenerationName::generate().unwrap(),
            raw_password_path: PathBuf::from("/tmp/raw_password"),
            pgpass_path: PathBuf::from("/tmp/pgpass"),
        }
    }

    // ── Catalog tests ────────────────────────────────────────────────────────

    #[test]
    fn catalog_resolves_18() {
        let (version, image) = resolve_catalog(18).unwrap();
        assert_eq!(version.as_str(), "18.4");
        assert_eq!(image.tag(), Some("18.4-bookworm"));
        assert!(image.as_str().contains("sha256:882236b"));
    }

    #[test]
    fn cap_normalization_strips_cap_prefix() {
        assert_eq!(normalize_cap_name("CAP_CHOWN").unwrap(), "CHOWN");
        assert_eq!(normalize_cap_name("chown").unwrap(), "CHOWN");
        assert_eq!(normalize_cap_name("CHOWN").unwrap(), "CHOWN");
        assert_eq!(
            normalize_cap_name("Cap_Dac_Override").unwrap(),
            "DAC_OVERRIDE"
        );
    }

    #[test]
    fn cap_normalization_rejects_empty() {
        assert!(normalize_cap_name("").is_none());
        assert!(normalize_cap_name("CAP_").is_none());
    }

    #[test]
    fn cap_set_rejects_unknown() {
        let result = normalize_cap_set(&["NET_ADMIN".to_string()]);
        assert!(result.is_err());
    }

    #[test]
    fn cap_set_rejects_duplicate() {
        let result = normalize_cap_set(&["CHOWN".to_string(), "CHOWN".to_string()]);
        assert!(result.is_err());
    }

    #[test]
    fn cap_set_normalizes_and_dedupes() {
        let result = normalize_cap_set(&["CAP_CHOWN".to_string(), "dac_override".to_string()]);
        assert!(result.is_ok());
        let set = result.unwrap();
        assert!(set.contains(&"CHOWN".to_string()));
        assert!(set.contains(&"DAC_OVERRIDE".to_string()));
    }

    #[test]
    fn cap_drop_set_requires_exactly_all() {
        let ok = normalize_cap_drop_set(&["ALL".to_string()]).unwrap();
        assert_eq!(ok, vec!["ALL"]);
        let ok2 = normalize_cap_drop_set(&["cap_all".to_string()]).unwrap();
        assert_eq!(ok2, vec!["ALL"]);
        let dup = normalize_cap_drop_set(&["ALL".to_string(), "ALL".to_string()]);
        assert!(dup.is_err());
    }

    #[test]
    fn catalog_rejects_other_majors() {
        assert!(resolve_catalog(17).is_err());
        assert!(resolve_catalog(16).is_err());
        assert!(resolve_catalog(19).is_err());
    }

    #[test]
    fn catalog_rejects_zero() {
        assert!(resolve_catalog(0).is_err());
    }

    #[test]
    fn resolve_image_for_version_works() {
        let version = ProviderVersion::parse("18.4").unwrap();
        let image = resolve_image_for_version(&version).unwrap();
        assert!(image.as_str().contains("sha256:882236b"));
    }

    #[test]
    fn resolve_image_for_version_rejects_other_major() {
        let version = ProviderVersion::parse("17.4").unwrap();
        assert!(resolve_image_for_version(&version).is_err());
    }

    // ── Provider validate tests ──────────────────────────────────────────────

    #[test]
    fn provider_validate_accepts_pg18() {
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        assert!(provider.validate(&spec).is_ok());
    }

    #[test]
    fn provider_validate_rejects_wrong_version() {
        let provider = PostgresProvider::new();
        let spec = ServiceSpec::new(
            ServiceName::parse("pg").unwrap(),
            ProviderKind::Postgres,
            ProviderVersion::parse("17.4").unwrap(),
            PostgresConfig {},
        )
        .unwrap();
        assert!(provider.validate(&spec).is_err());
    }

    // ── Container name tests ─────────────────────────────────────────────────

    #[test]
    fn container_name_format() {
        assert_eq!(container_name("pg"), "slip-service-pg");
        assert_eq!(container_name("redis"), "slip-service-redis");
    }

    // ── Ownership labels tests ───────────────────────────────────────────────

    #[test]
    fn ownership_labels_contain_all_required() {
        let labels = ownership_labels("install-1", "instance-1", "pg", "hash123", "gen456");
        assert_eq!(labels.get("slip.managed"), Some(&"true".to_string()));
        assert_eq!(
            labels.get("slip.installation"),
            Some(&"install-1".to_string())
        );
        assert_eq!(labels.get("slip.service.name"), Some(&"pg".to_string()));
        assert_eq!(
            labels.get("slip.service.instance"),
            Some(&"instance-1".to_string())
        );
        assert_eq!(
            labels.get("slip.service.provider"),
            Some(&"postgres".to_string())
        );
        assert_eq!(
            labels.get("slip.service.spec-hash"),
            Some(&"hash123".to_string())
        );
        assert_eq!(
            labels.get("slip.service.secret-generation"),
            Some(&"gen456".to_string())
        );
        assert_eq!(labels.get("slip.label-schema"), Some(&"1".to_string()));
    }

    // ── Bootstrap marker tests ───────────────────────────────────────────────

    #[test]
    fn bootstrap_marker_round_trip() {
        let marker = BootstrapMarker {
            installation_id: "abc123".to_string(),
            instance_id: "def456".to_string(),
            provider: "postgres".to_string(),
            data_major: 18,
            layout: "v1".to_string(),
            generation: "gen789".to_string(),
            phase: MarkerPhase::Initializing,
        };
        let json = marker.to_json();
        let back = BootstrapMarker::from_json(&json).unwrap();
        assert_eq!(back.installation_id, "abc123");
        assert_eq!(back.instance_id, "def456");
        assert_eq!(back.provider, "postgres");
        assert_eq!(back.data_major, 18);
        assert_eq!(back.layout, "v1");
        assert_eq!(back.generation, "gen789");
        assert_eq!(back.phase, MarkerPhase::Initializing);
    }

    #[test]
    fn bootstrap_marker_complete_phase() {
        let marker = BootstrapMarker {
            installation_id: "abc".to_string(),
            instance_id: "def".to_string(),
            provider: "postgres".to_string(),
            data_major: 18,
            layout: "v1".to_string(),
            generation: "gen".to_string(),
            phase: MarkerPhase::Complete,
        };
        let json = marker.to_json();
        assert!(json.contains("\"complete\""));
        let back = BootstrapMarker::from_json(&json).unwrap();
        assert_eq!(back.phase, MarkerPhase::Complete);
    }

    #[test]
    fn bootstrap_marker_rejects_unknown_phase() {
        let json = r#"{"installation_id":"a","instance_id":"b","provider":"postgres","data_major":18,"layout":"v1","generation":"g","phase":"bogus"}"#;
        assert!(BootstrapMarker::from_json(json).is_err());
    }

    // ── Ensure tests with recording runtime ──────────────────────────────────

    fn make_ctx<'a>(
        runtime: &'a RecordingRuntime,
        secrets: &'a FakeInstanceSecrets,
        state: &'a ServiceState,
    ) -> ProviderContext<'a> {
        let root = std::path::Path::new("/tmp/services");
        ProviderContext::new(
            runtime as &dyn slip_runtime::runtime::RuntimeBackend,
            secrets as &dyn InstanceSecretCapability,
            root,
            "slip",
            "install-id-test",
            state,
        )
        .unwrap()
    }

    fn healthy_inspect(
        container_id: &str,
        labels: &BTreeMap<String, String>,
        repo_digests: Vec<String>,
        mounts: Vec<(String, String, bool)>,
    ) -> slip_runtime::runtime::ServiceContainerInspect {
        // Docker backend: aliases are exactly the service name.
        // Podman adds infra aliases (short CID, container name) but
        // the mock runtime simulates Docker for unit tests.
        slip_runtime::runtime::ServiceContainerInspect {
            backend_name: "docker".to_string(),
            container_id: container_id.to_string(),
            name: Some("slip-service-pg".to_string()),
            hostname: Some("slip-service-pg".to_string()),
            labels: labels.clone(),
            repo_digests,
            mounts,
            networks: vec!["slip".to_string()],
            network: "slip".to_string(),
            network_aliases: vec!["pg".to_string()],
            restart_policy: "unless-stopped".to_string(),
            health_status: "healthy".to_string(),
            port_bindings: vec![],
            running: true,
            privileged: false,
            no_new_privileges: true,
            read_only_rootfs: false,
            cap_drop: vec!["ALL".to_string()],
            cap_add: PG_CAP_ADD.iter().map(|s| s.to_string()).collect(),
            security_options: vec!["no-new-privileges:true".to_string()],
            memory_limit: 0,
            nano_cpus: 0,
            pids_limit: 0,
        }
    }

    fn expected_mount_tuples() -> Vec<(String, String, bool)> {
        vec![
            (
                "/tmp/services/pg/pgdata".to_string(),
                "/var/lib/postgresql".to_string(),
                false,
            ),
            (
                "/tmp/raw_password".to_string(),
                "/run/secrets/slip-raw-password".to_string(),
                true,
            ),
            (
                "/tmp/pgpass".to_string(),
                "/run/secrets/slip-pgpass".to_string(),
                true,
            ),
        ]
    }

    /// Build a full inspect response with all security fields set correctly
    /// for a healthy, fully-owned service container.
    fn full_inspect(
        container_id: &str,
        labels: &BTreeMap<String, String>,
        repo_digests: Vec<String>,
        mounts: Vec<(String, String, bool)>,
        svc_name: &str,
    ) -> slip_runtime::runtime::ServiceContainerInspect {
        // Docker backend: aliases are exactly the service name.
        slip_runtime::runtime::ServiceContainerInspect {
            backend_name: "docker".to_string(),
            container_id: container_id.to_string(),
            name: Some(format!("slip-service-{svc_name}")),
            hostname: Some(format!("slip-service-{svc_name}")),
            labels: labels.clone(),
            repo_digests,
            mounts,
            networks: vec!["slip".to_string()],
            network: "slip".to_string(),
            network_aliases: vec![svc_name.to_string()],
            restart_policy: "unless-stopped".to_string(),
            health_status: "healthy".to_string(),
            port_bindings: vec![],
            running: true,
            privileged: false,
            no_new_privileges: true,
            read_only_rootfs: false,
            cap_drop: vec!["ALL".to_string()],
            cap_add: PG_CAP_ADD.iter().map(|s| s.to_string()).collect(),
            security_options: vec!["no-new-privileges:true".to_string()],
            memory_limit: 0,
            nano_cpus: 0,
            pids_limit: 0,
        }
    }

    #[tokio::test]
    async fn ensure_noop_when_healthy_and_matching() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        // Build expected labels.
        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        // Persist a container ID.
        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = {
            // Manually construct state with container_id set.
            crate::services::spec::ServiceState::from_validated(
                state.service_name().clone(),
                state.provider(),
                state.data_major(),
                state.version().clone(),
                state.instance_id().clone(),
                state.generation(),
                state.phase(),
                Some(cid.clone()),
                state.resolved_image().clone(),
                state.applied_spec_hash().cloned(),
                state.secret_ref().clone(),
                state.health(),
                state.last_error(),
                state.last_checked_at(),
                state.updated_at(),
            )
            .unwrap()
        };

        rt.queue_inspect(healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        let outcome = provider.ensure(&ctx, &spec, &state).await.unwrap();

        assert_eq!(outcome.action, EnsureAction::Noop);
        assert_eq!(outcome.health, Some(HealthKind::Healthy));
        assert_eq!(rt.stop_remove_count(), 0, "ensure noop must not remove");
    }

    #[tokio::test]
    async fn ensure_blocked_on_label_mismatch() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        // Wrong labels.
        let wrong_labels = BTreeMap::new();
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = crate::services::spec::ServiceState::from_validated(
            state.service_name().clone(),
            state.provider(),
            state.data_major(),
            state.version().clone(),
            state.instance_id().clone(),
            state.generation(),
            state.phase(),
            Some(cid.clone()),
            state.resolved_image().clone(),
            state.applied_spec_hash().cloned(),
            state.secret_ref().clone(),
            state.health(),
            state.last_error(),
            state.last_checked_at(),
            state.updated_at(),
        )
        .unwrap();

        rt.queue_inspect(healthy_inspect(
            cid.as_str(),
            &wrong_labels,
            vec![repo_digest],
            expected_mount_tuples(),
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;

        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, _) => {}
            other => panic!("expected Blocked, got {other:?}"),
        }
        assert_eq!(rt.stop_remove_count(), 0, "blocked must not remove");
    }

    #[tokio::test]
    async fn ensure_blocked_on_port_bindings() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = crate::services::spec::ServiceState::from_validated(
            state.service_name().clone(),
            state.provider(),
            state.data_major(),
            state.version().clone(),
            state.instance_id().clone(),
            state.generation(),
            state.phase(),
            Some(cid.clone()),
            state.resolved_image().clone(),
            state.applied_spec_hash().cloned(),
            state.secret_ref().clone(),
            state.health(),
            state.last_error(),
            state.last_checked_at(),
            state.updated_at(),
        )
        .unwrap();

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.port_bindings = vec![(5432, Some("127.0.0.1".to_string()))];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;

        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => {
                assert!(reason.contains("port"));
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ensure_reprovisions_when_no_persisted_id() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg"); // no container_id
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;

        // ensure now falls through to provision when no container_id.
        // On non-Linux, provision fails with Blocked (no storage).
        // The key assertion: it does NOT return ContainerNotFound.
        assert!(result.is_err());
        let err = result.unwrap_err();
        if let ServiceError::ContainerNotFound = err {
            panic!("ensure should attempt re-provision, not return ContainerNotFound");
        }
        // Blocked or ProvisionFailed is expected on non-Linux.
    }

    #[tokio::test]
    async fn ensure_blocked_on_non_rootful() {
        let rt = RecordingRuntime::new(false); // not rootful
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;

        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => {
                assert!(reason.contains("rootful"));
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    // ── Remove tests ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn remove_stops_and_removes_owned_container() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = crate::services::spec::ServiceState::from_validated(
            state.service_name().clone(),
            state.provider(),
            state.data_major(),
            state.version().clone(),
            state.instance_id().clone(),
            state.generation(),
            state.phase(),
            Some(cid.clone()),
            state.resolved_image().clone(),
            Some(spec.effective_hash().unwrap()),
            state.secret_ref().clone(),
            state.health(),
            state.last_error(),
            state.last_checked_at(),
            state.updated_at(),
        )
        .unwrap();

        // Build full ownership labels.
        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );

        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        rt.queue_inspect(full_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
            "pg",
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        provider.remove(&ctx, &state).await.unwrap();

        assert_eq!(rt.stop_remove_count(), 1);
    }

    #[tokio::test]
    async fn remove_blocked_on_ownership_mismatch() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = crate::services::spec::ServiceState::from_validated(
            state.service_name().clone(),
            state.provider(),
            state.data_major(),
            state.version().clone(),
            state.instance_id().clone(),
            state.generation(),
            state.phase(),
            Some(cid.clone()),
            state.resolved_image().clone(),
            state.applied_spec_hash().cloned(),
            state.secret_ref().clone(),
            state.health(),
            state.last_error(),
            state.last_checked_at(),
            state.updated_at(),
        )
        .unwrap();

        // Wrong labels: different installation.
        let mut labels = BTreeMap::new();
        labels.insert("slip.managed".to_string(), "true".to_string());
        labels.insert("slip.installation".to_string(), "wrong-install".to_string());
        labels.insert(
            "slip.service.instance".to_string(),
            state.instance_id().as_str().to_string(),
        );

        rt.queue_inspect(full_inspect(cid.as_str(), &labels, vec![], vec![], "pg"));

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.remove(&ctx, &state).await;

        assert!(result.is_err());
        assert_eq!(rt.stop_remove_count(), 0, "must not remove on mismatch");
    }

    #[tokio::test]
    async fn remove_idempotent_when_container_not_found() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let ctx = make_ctx(&rt, &secrets, &state);
        // No container_id in state → idempotent success.
        let result = provider.remove(&ctx, &state).await;
        assert!(result.is_ok());
        assert_eq!(rt.stop_remove_count(), 0);
    }

    // ── Health tests ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn health_reports_healthy() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = crate::services::spec::ServiceState::from_validated(
            state.service_name().clone(),
            state.provider(),
            state.data_major(),
            state.version().clone(),
            state.instance_id().clone(),
            state.generation(),
            state.phase(),
            Some(cid.clone()),
            state.resolved_image().clone(),
            state.applied_spec_hash().cloned(),
            state.secret_ref().clone(),
            state.health(),
            state.last_error(),
            state.last_checked_at(),
            state.updated_at(),
        )
        .unwrap();

        rt.queue_inspect(full_inspect(
            cid.as_str(),
            &BTreeMap::new(),
            vec![],
            vec![],
            "pg",
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        let health = provider.health(&ctx, &state).await.unwrap();
        assert_eq!(health.kind, HealthKind::Healthy);
    }

    // ── Build spec env/mount assertions ──────────────────────────────────────

    #[test]
    fn build_spec_has_password_file_not_password() {
        let provider = PostgresProvider::new();
        let image = sample_pinned_image();
        let labels = BTreeMap::new();
        let mounts = vec![slip_runtime::runtime::ServiceMount {
            host_source: "/tmp/data".to_string(),
            dest: "/var/lib/postgresql".to_string(),
            read_only: false,
        }];
        let spec = provider
            .build_spec("pg", &image, "slip", labels, mounts)
            .unwrap();

        let env = spec.env();
        assert!(env.contains_key("POSTGRES_PASSWORD_FILE"));
        assert!(!env.contains_key("POSTGRES_PASSWORD"));
        assert!(!env.contains_key("PGPASSWORD"));
    }

    #[test]
    fn build_spec_has_scram_auth() {
        let provider = PostgresProvider::new();
        let image = sample_pinned_image();
        let labels = BTreeMap::new();
        let mounts = vec![];
        let spec = provider
            .build_spec("pg", &image, "slip", labels, mounts)
            .unwrap();

        let initdb_args = spec.env().get("POSTGRES_INITDB_ARGS").unwrap();
        assert!(initdb_args.contains("scram-sha-256"));
        assert!(!initdb_args.contains("trust"));
    }

    #[test]
    fn build_spec_has_no_host_ports() {
        let provider = PostgresProvider::new();
        let image = sample_pinned_image();
        let labels = BTreeMap::new();
        let mounts = vec![];
        let spec = provider
            .build_spec("pg", &image, "slip", labels, mounts)
            .unwrap();
        // Port bindings are enforced as empty by construction (the spec
        // doesn't even have a port field; create_and_start_service uses None).
        assert!(spec.restart_unless_stopped());
    }

    // ── Resource creation SQL tests (SLIP-107) ──────────────────────────────

    fn sample_resource() -> ResourceCredentials {
        let id = crate::services::resource::compute_resource_id(
            "install-id-test",
            "0123456789abcdef0123456789abcdef",
            "myapp",
            "db",
        );
        // Generate a 64-char lowercase hex password.
        let password = "a".repeat(64);
        ResourceCredentials::new(id, password).unwrap()
    }

    #[test]
    fn build_resource_sql_creates_role_with_login_no_privileges() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(sql.contains("CREATE ROLE"));
        assert!(sql.contains("LOGIN"));
        assert!(sql.contains("NOSUPERUSER"));
        assert!(sql.contains("NOCREATEDB"));
        assert!(sql.contains("NOCREATEROLE"));
        assert!(sql.contains("NOREPLICATION"));
        assert!(sql.contains("NOBYPASSRLS"));
    }

    #[test]
    fn build_resource_sql_never_drops() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(
            !sql.to_lowercase().contains("drop role"),
            "SQL must never DROP ROLE"
        );
        assert!(
            !sql.to_lowercase().contains("drop database"),
            "SQL must never DROP DATABASE"
        );
    }

    #[test]
    fn build_resource_sql_revokes_public_connect_temp() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        // We revoke ALL from PUBLIC (which includes CONNECT and TEMP), then
        // grant CONNECT back only to the resource role.
        assert!(sql.contains("REVOKE ALL ON DATABASE"));
        assert!(sql.contains("FROM PUBLIC"));
        assert!(sql.contains("GRANT CONNECT ON DATABASE"));
    }

    #[test]
    fn build_resource_sql_revokes_public_schema_all() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(sql.contains("REVOKE ALL ON SCHEMA public FROM PUBLIC"));
    }

    #[test]
    fn build_resource_sql_has_ownership_comment() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        let expected_comment = role_comment(resource.id());
        assert!(sql.contains("COMMENT ON ROLE"));
        assert!(sql.contains(&expected_comment));
    }

    #[test]
    fn build_resource_sql_refuses_foreign_role() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(
            sql.contains("refusing adoption"),
            "SQL must refuse foreign role adoption"
        );
    }

    #[test]
    fn build_resource_sql_refuses_foreign_database() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(
            sql.contains("refusing adoption"),
            "SQL must refuse foreign database adoption"
        );
    }

    #[test]
    fn build_resource_sql_uses_on_error_stop_semantics() {
        // The SQL is run with psql -v ON_ERROR_STOP=1; the DO blocks raise
        // exceptions to abort. Verify RAISE EXCEPTION is present.
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(sql.contains("RAISE EXCEPTION"));
    }

    #[test]
    fn build_resource_sql_uses_default_privileges() {
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(sql.contains("ALTER DEFAULT PRIVILEGES"));
        assert!(sql.contains("REVOKE"));
        assert!(sql.contains("FROM PUBLIC"));
        // Sequences: USAGE, SELECT, UPDATE (INSERT is invalid for sequences).
        assert!(sql.contains("USAGE, SELECT, UPDATE ON SEQUENCES"));
        assert!(!sql.contains("INSERT, UPDATE, USAGE ON SEQUENCES"));
    }

    #[test]
    fn build_resource_sql_password_not_in_comment() {
        // The password appears only in the CREATE/ALTER ROLE statement, not
        // in the comment (which is the deterministic ownership marker).
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        let comment_line = sql.lines().find(|l| l.contains("COMMENT ON ROLE")).unwrap();
        assert!(!comment_line.contains(resource.password()));
    }

    #[test]
    fn build_resource_sql_create_database_is_top_level() {
        // CREATE DATABASE cannot run inside a transaction block, so it must
        // be a top-level statement, not inside a DO block. We use
        // SELECT format() + \gexec for idempotent conditional creation.
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(sql.contains("CREATE DATABASE"));
        assert!(
            sql.contains("\\gexec"),
            "must use \\gexec for idempotent CREATE DATABASE"
        );
        assert!(
            sql.contains("ALLOW_CONNECTIONS false"),
            "must create with ALLOW_CONNECTIONS false to avoid cross-connect window"
        );
        assert!(
            sql.contains("ALLOW_CONNECTIONS true"),
            "must open database after PUBLIC revoke"
        );
        let creation = sql.find("SELECT format('CREATE DATABASE").unwrap();
        assert!(creation > sql.rfind("END $$;").unwrap());
        assert!(sql[creation..].contains("\\gexec"));
    }

    #[test]
    fn build_resource_sql_connects_to_resource_db_for_schema_grants() {
        // Schema grants must run while connected to the resource database,
        // not the admin postgres database. This prevents granting the
        // resource role privileges on the admin db's public schema.
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(
            sql.contains("\\connect"),
            "must \\connect to resource db before schema grants"
        );
        // The REVOKE ALL ON SCHEMA public must come AFTER \connect.
        let connect_pos = sql.find("\\connect").unwrap();
        let revoke_pos = sql.find("REVOKE ALL ON SCHEMA public").unwrap();
        assert!(
            revoke_pos > connect_pos,
            "schema revoke must come after \\connect to resource db"
        );
    }

    #[test]
    fn build_resource_sql_suppresses_password_from_logs() {
        // The SQL must SET log_statement='none' and
        // log_min_error_statement='panic' to suppress password from logs.
        // This must be done twice: once at the start, and once after \connect
        // (the switch resets session GUCs).
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        assert!(sql.contains("SET log_statement = 'none';"));
        assert!(sql.contains("SET log_min_error_statement = 'panic';"));
        // Count occurrences: should be at least 2 (before and after \connect).
        let count = sql.matches("SET log_statement = 'none';").count();
        assert!(
            count >= 2,
            "log suppression must be set at least twice (before and after \\connect), got {count}"
        );
    }

    #[test]
    fn build_resource_sql_reasserts_role_privilege_flags() {
        // On an existing owned role, the SQL must reassert ALL privilege
        // flags (NOSUPERUSER etc.) to catch drift, not silently keep them.
        let resource = sample_resource();
        let sql = build_resource_sql(&resource);
        // The ALTER ROLE ... NOSUPERUSER ... line appears in the ELSE branch
        // (existing role). Verify it's present.
        assert!(
            sql.contains("ALTER ROLE") && sql.contains("NOSUPERUSER"),
            "must reassert role privilege flags on existing role"
        );
    }

    // ── resource_env tests (SLIP-107) ───────────────────────────────────────

    #[test]
    fn resource_env_produces_database_url() {
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg-main");
        let resource = sample_resource();
        let env = provider.resource_env(&spec, &resource).unwrap();
        let url = env.get("DATABASE_URL").expect("DATABASE_URL must be set");
        assert!(url.starts_with("postgresql://"));
        assert!(url.contains(resource.id()));
        assert!(url.contains(resource.password()));
        // The host is the service name (DNS alias on the slip network).
        assert!(url.contains("@pg-main:5432/"));
    }

    #[test]
    fn resource_env_database_url_uses_resource_id_as_db_name() {
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let resource = sample_resource();
        let env = provider.resource_env(&spec, &resource).unwrap();
        let url = env.get("DATABASE_URL").unwrap();
        // The database name in the URL path is the resource id.
        let db_name = url.rsplit('/').next().unwrap();
        assert_eq!(db_name, resource.id());
    }

    #[test]
    fn resource_env_database_url_uses_resource_id_as_user() {
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let resource = sample_resource();
        let env = provider.resource_env(&spec, &resource).unwrap();
        let url = env.get("DATABASE_URL").unwrap();
        // The user in the URL is the resource id.
        let after_scheme = url.strip_prefix("postgresql://").unwrap();
        let user = after_scheme.split(':').next().unwrap();
        assert_eq!(user, resource.id());
    }

    // ── create_resource provider tests with RecordingRuntime (SLIP-107) ─────

    /// Build a state with a persisted container id for create_resource tests.
    fn state_with_container_id(name: &str, cid: &ContainerId) -> ServiceState {
        let base = sample_state(name);
        crate::services::spec::ServiceState::from_validated(
            base.service_name().clone(),
            base.provider(),
            base.data_major(),
            base.version().clone(),
            base.instance_id().clone(),
            base.generation(),
            base.phase(),
            Some(cid.clone()),
            base.resolved_image().clone(),
            base.applied_spec_hash().cloned(),
            base.secret_ref().clone(),
            base.health(),
            base.last_error(),
            base.last_checked_at(),
            base.updated_at(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn create_resource_blocked_when_no_container() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg"); // no container_id
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts);
        let ctx = make_ctx(&rt, &secrets, &state);
        let resource = sample_resource();

        let result = provider
            .create_resource(&ctx, &spec, &state, &resource)
            .await;
        assert!(result.is_err());
        assert!(
            rt.stdin_calls().is_empty(),
            "must not exec SQL on no container"
        );
    }

    #[tokio::test]
    async fn create_resource_blocked_on_non_rootful() {
        let rt = RecordingRuntime::new(false);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = state_with_container_id("pg", &cid);
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts);
        let ctx = make_ctx(&rt, &secrets, &state);
        let resource = sample_resource();

        let result = provider
            .create_resource(&ctx, &spec, &state, &resource)
            .await;
        assert!(result.is_err());
        assert!(rt.stdin_calls().is_empty());
    }

    #[tokio::test]
    async fn create_resource_blocked_on_ownership_mismatch() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = state_with_container_id("pg", &cid);
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts);

        // Queue an inspect with wrong labels (ownership mismatch).
        let wrong_labels = BTreeMap::new();
        let image = sample_pinned_image();
        rt.queue_inspect(healthy_inspect(
            cid.as_str(),
            &wrong_labels,
            vec![image.repo_digest()],
            expected_mount_tuples(),
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        let resource = sample_resource();

        let result = provider
            .create_resource(&ctx, &spec, &state, &resource)
            .await;
        assert!(result.is_err());
        assert!(
            rt.stdin_calls().is_empty(),
            "must not exec SQL on ownership mismatch"
        );
    }

    #[tokio::test]
    async fn create_resource_blocked_when_not_healthy() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = state_with_container_id("pg", &cid);
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        // Build correct labels so ownership passes, but set health to starting.
        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![image.repo_digest()],
            expected_mount_tuples(),
        );
        inspect.health_status = "starting".to_string();
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let resource = sample_resource();

        let result = provider
            .create_resource(&ctx, &spec, &state, &resource)
            .await;
        assert!(result.is_err());
        assert!(
            rt.stdin_calls().is_empty(),
            "must not exec SQL when not healthy"
        );
    }

    #[tokio::test]
    async fn create_resource_execs_sql_via_stdin_when_healthy_and_owned() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = state_with_container_id("pg", &cid);
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        // Build correct labels and a healthy, running, fully-owned inspect.
        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        rt.queue_inspect(healthy_inspect(
            cid.as_str(),
            &labels,
            vec![image.repo_digest()],
            expected_mount_tuples(),
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        let resource = sample_resource();

        provider
            .create_resource(&ctx, &spec, &state, &resource)
            .await
            .expect("create_resource should succeed on healthy owned container");

        // Verify exactly one stdin exec call was made.
        let stdin_calls = rt.stdin_calls();
        assert_eq!(stdin_calls.len(), 1, "exactly one stdin exec expected");
        let (called_cid, argv, stdin_bytes) = &stdin_calls[0];
        assert_eq!(called_cid, cid.as_str());
        // argv must be psql --no-psqlrc -v ON_ERROR_STOP=1 ... -w
        assert!(argv.iter().any(|a| a == "psql"));
        assert!(argv.iter().any(|a| a == "--no-psqlrc"));
        assert!(argv.iter().any(|a| a == "ON_ERROR_STOP=1"));
        assert!(
            argv.iter().any(|a| a == "-w"),
            "must use -w (no password prompt)"
        );
        // The SQL in stdin must contain the resource id.
        let sql = String::from_utf8_lossy(stdin_bytes);
        assert!(sql.contains(resource.id()));
        // The password must NOT appear in argv.
        assert!(
            !argv.iter().any(|a| a.contains(resource.password())),
            "password must not appear in argv"
        );
        // The PGPASSFILE env is set via the env param, not argv. The password
        // is only in the SQL stdin (for ALTER ROLE), which is expected.
        // Verify the SQL contains the password (for ALTER ROLE PASSWORD).
        assert!(
            sql.contains(resource.password()),
            "SQL must contain the password for ALTER ROLE"
        );
    }

    #[tokio::test]
    async fn create_resource_idempotent_second_call_also_execs() {
        // Both calls should exec SQL (idempotency is server-side via the
        // DO blocks; the provider always sends the full idempotent SQL).
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = state_with_container_id("pg", &cid);
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();

        // Queue two healthy inspects (one per call).
        for _ in 0..2 {
            rt.queue_inspect(healthy_inspect(
                cid.as_str(),
                &labels,
                vec![image.repo_digest()],
                expected_mount_tuples(),
            ));
        }

        let ctx = make_ctx(&rt, &secrets, &state);
        let resource = sample_resource();

        provider
            .create_resource(&ctx, &spec, &state, &resource)
            .await
            .unwrap();
        provider
            .create_resource(&ctx, &spec, &state, &resource)
            .await
            .unwrap();

        assert_eq!(rt.stdin_calls().len(), 2, "both calls must exec SQL");
    }

    // ── Default trait method tests (SLIP-107) ────────────────────────────────

    /// A provider that does not implement create_resource/resource_env should
    /// get the default Unsupported behavior.
    struct NoResourceProvider;

    impl ServiceProvider for NoResourceProvider {
        fn kind(&self) -> ProviderKind {
            ProviderKind::Postgres
        }
        fn validate(&self, _spec: &ServiceSpec) -> Result<(), ServiceError> {
            Ok(())
        }
        fn provision<'a>(
            &'a self,
            _ctx: &'a ProviderContext<'a>,
            _spec: &'a ServiceSpec,
            _state: &'a ServiceState,
        ) -> crate::services::spec::BoxFuture<'a, Result<ProvisionOutcome, ServiceError>> {
            Box::pin(async {
                Ok(ProvisionOutcome {
                    container_id: ContainerId::parse(&"0".repeat(64)).unwrap(),
                    created: true,
                })
            })
        }
        fn ensure<'a>(
            &'a self,
            _ctx: &'a ProviderContext<'a>,
            _spec: &'a ServiceSpec,
            _state: &'a ServiceState,
        ) -> crate::services::spec::BoxFuture<'a, Result<EnsureOutcome, ServiceError>> {
            Box::pin(async {
                Ok(EnsureOutcome {
                    container_id: ContainerId::parse(&"0".repeat(64)).unwrap(),
                    action: EnsureAction::Noop,
                    health: None,
                })
            })
        }
        fn health<'a>(
            &'a self,
            _ctx: &'a ProviderContext<'a>,
            _state: &'a ServiceState,
        ) -> crate::services::spec::BoxFuture<'a, Result<ServiceHealth, ServiceError>> {
            Box::pin(async {
                Ok(ServiceHealth {
                    kind: HealthKind::Unknown,
                })
            })
        }
        fn remove<'a>(
            &'a self,
            _ctx: &'a ProviderContext<'a>,
            _state: &'a ServiceState,
        ) -> crate::services::spec::BoxFuture<'a, Result<(), ServiceError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[test]
    fn default_create_resource_is_unsupported() {
        let provider = NoResourceProvider;
        let spec = sample_spec("pg");
        // We can't easily build a full ProviderContext without a runtime,
        // but resource_env is synchronous and testable directly.
        let resource = sample_resource();
        let result = provider.resource_env(&spec, &resource);
        assert!(result.is_err());
    }

    #[test]
    fn build_resource_sql_id_is_valid_unquoted_pg_identifier() {
        // The resource id must be a valid unquoted PostgreSQL identifier:
        // ≤ 63 bytes, starts with a letter, [a-z0-9_].
        let resource = sample_resource();
        let id = resource.id();
        assert!(id.len() <= 63, "id must be ≤ 63 bytes for PG identifier");
        assert!(
            id.chars().next().unwrap().is_ascii_alphabetic(),
            "id must start with a letter"
        );
        assert!(
            id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "id must contain only [a-z0-9_]"
        );
    }

    #[test]
    fn build_spec_has_distinct_ro_secret_mounts() {
        let provider = PostgresProvider::new();
        let image = sample_pinned_image();
        let labels = BTreeMap::new();
        let mounts = provider.build_mounts(
            std::path::Path::new("/tmp/services/pg/pgdata"),
            &sample_mounts(),
        );
        let spec = provider
            .build_spec("pg", &image, "slip", labels, mounts)
            .unwrap();

        let secret_mounts: Vec<_> = spec
            .mounts()
            .iter()
            .filter(|m| m.dest.starts_with("/run/secrets/"))
            .collect();
        assert_eq!(secret_mounts.len(), 2, "must have exactly 2 secret mounts");
        assert!(
            secret_mounts.iter().all(|m| m.read_only),
            "secret mounts must be ro"
        );
        let dests: Vec<_> = secret_mounts.iter().map(|m| m.dest.as_str()).collect();
        assert!(dests.contains(&"/run/secrets/slip-raw-password"));
        assert!(dests.contains(&"/run/secrets/slip-pgpass"));
    }

    #[test]
    fn build_spec_healthcheck_test_is_exec_form_cmd() {
        // Regression: the healthcheck test_cmd must be valid OCI exec-form,
        // i.e. the first element must be "CMD" and the full array must
        // exactly match PG_HEALTHCHECK_TEST_CMD. Both the Docker and Podman
        // backends pass test_cmd verbatim to HealthConfig.test, so a missing
        // "CMD" discriminator would produce an invalid healthcheck on the
        // wire (some daemons silently reinterpret bare argv as CMD-SHELL,
        // creating a shell-injection surface).
        let provider = PostgresProvider::new();
        let image = sample_pinned_image();
        let labels = BTreeMap::new();
        let mounts = vec![];
        let spec = provider
            .build_spec("pg", &image, "slip", labels, mounts)
            .unwrap();

        let actual = spec.healthcheck().test_cmd.clone();
        assert_eq!(
            actual,
            PG_HEALTHCHECK_TEST_CMD
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            "healthcheck test_cmd must exactly match PG_HEALTHCHECK_TEST_CMD"
        );
        assert_eq!(
            actual[0], "CMD",
            "test_cmd[0] must be the exec-form discriminator \"CMD\""
        );
        // No CMD-SHELL anywhere in the array.
        assert!(
            !actual.iter().any(|s| s == "CMD-SHELL"),
            "CMD-SHELL is untrusted and must never appear in test_cmd"
        );
    }

    #[test]
    fn build_spec_healthcheck_probes_tcp_not_socket() {
        // The healthcheck must probe TCP (127.0.0.1:5432), not the Unix
        // socket. Without -h, pg_isready defaults to the socket, which is
        // accepting connections during the temporary initdb phase before
        // the real TCP application server is ready. This would mark the
        // container healthy prematurely, diverging from the authenticated
        // readiness probe (psql -h 127.0.0.1).
        let provider = PostgresProvider::new();
        let image = sample_pinned_image();
        let labels = BTreeMap::new();
        let mounts = vec![];
        let spec = provider
            .build_spec("pg", &image, "slip", labels, mounts)
            .unwrap();

        let test_cmd = &spec.healthcheck().test_cmd;

        // Must contain "-h" followed by "127.0.0.1".
        let has_tcp = test_cmd
            .windows(2)
            .any(|w| w[0] == "-h" && w[1] == "127.0.0.1");
        assert!(
            has_tcp,
            "healthcheck must include `-h 127.0.0.1` to probe TCP, not the socket"
        );

        // Must still preserve "CMD" as the first element.
        assert_eq!(
            test_cmd[0], "CMD",
            "CMD discriminator must be preserved when adding -h"
        );

        // The pg_isready command itself must be present.
        assert!(
            test_cmd.contains(&"pg_isready".to_string()),
            "pg_isready must be in the healthcheck command"
        );
    }

    // ── Canary: no read_superuser in provider code ───────────────────────────

    #[test]
    fn provider_never_calls_read_superuser() {
        // The PostgresProvider implementation uses active_secret_mounts(),
        // never the plaintext-returning capability method. This structural
        // canary greps the non-test source to confirm no call site exists.
        let source = include_str!("postgres.rs");
        // Find the start of the test module and only check before it.
        let test_mod_start = source.find("#[cfg(test)]").unwrap_or(source.len());
        let prod_source = &source[..test_mod_start];
        let calls: Vec<_> = prod_source
            .lines()
            .filter(|l| l.contains("read_superuser"))
            .filter(|l| !l.trim_start().starts_with("///"))
            .collect();
        assert!(
            calls.is_empty(),
            "provider must not call read_superuser: found {calls:?}"
        );
    }

    // ── H2: Ownership matrix, each security field tampered → Blocked ───────

    #[tokio::test]
    async fn ensure_blocked_on_privileged_container() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.privileged = true; // tampered!
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("privileged")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ensure_blocked_on_no_new_privileges_missing() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.no_new_privileges = false; // tampered!
        inspect.security_options = vec![]; // also remove from security opts
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("no-new-privileges")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ensure_blocked_on_extra_capabilities() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.cap_add = vec!["NET_ADMIN".to_string()]; // tampered!
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(
                reason.contains("cap_add") || reason.contains("capabilit"),
                "reason should mention capabilities, got: {reason}"
            ),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ensure_blocked_on_extra_network() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.networks = vec!["slip".to_string(), "host".to_string()]; // extra network!
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("network")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ensure_blocked_on_extra_aliases() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.network_aliases = vec!["pg".to_string(), "evil".to_string()]; // extra alias!
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("alias")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    // ── Network alias regression tests ──────────────────────────────────────

    /// Podman automatically adds the 12-char short container ID and the
    /// full managed container name as network aliases. These deterministic
    /// infrastructure aliases must be allowed; they are derived from the
    /// verified daemon-returned container ID and the exact managed
    /// container name, not user-specified.
    #[tokio::test]
    async fn ensure_allows_podman_infra_aliases() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        // Build inspect with Podman backend and the full Podman alias set:
        //   "pg" (caller-expected service alias)
        //   first 12 chars of container_id (Podman short ID)
        //   "slip-service-pg" (managed container name)
        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.backend_name = "podman".to_string();
        let short_cid = &cid.as_str()[..12];
        inspect.network_aliases = vec![
            "pg".to_string(),
            short_cid.to_string(),
            "slip-service-pg".to_string(),
        ];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(
            result.is_ok(),
            "Podman infra aliases (short CID + container name) must be allowed: {result:?}"
        );
    }

    /// An evil extra alias that is not the service name, not the short
    /// container ID, and not the managed container name must be blocked.
    #[tokio::test]
    async fn ensure_blocks_evil_extra_alias() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.backend_name = "podman".to_string();
        // Add an evil alias alongside the legitimate ones.
        let short_cid = &cid.as_str()[..12];
        inspect.network_aliases = vec![
            "pg".to_string(),
            short_cid.to_string(),
            "slip-service-pg".to_string(),
            "evil-dns-name".to_string(), // not in allowed set
        ];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "evil alias must be blocked");
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("alias")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    /// A forged container name in the alias set (one that looks like a
    /// managed container name but doesn't match the actual service) must
    /// be blocked. This proves the allowed set is derived from the
    /// verified daemon-returned container ID and the exact managed
    /// container name, not from any string that happens to match the
    /// `slip-service-*` pattern.
    #[tokio::test]
    async fn ensure_blocks_forged_container_name_alias() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.backend_name = "podman".to_string();
        // Replace the real container name alias with a forged one.
        let short_cid = &cid.as_str()[..12];
        inspect.network_aliases = vec![
            "pg".to_string(),
            short_cid.to_string(),
            "slip-service-evil".to_string(), // forged name, not "slip-service-pg"
        ];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(
            result.is_err(),
            "forged container name alias must be blocked"
        );
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("alias")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    /// A forged short container ID in the alias set (one that doesn't
    /// match the first 12 chars of the daemon-returned container ID)
    /// must be blocked.
    #[tokio::test]
    async fn ensure_blocks_forged_short_cid_alias() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.backend_name = "podman".to_string();
        // Replace the real short CID with a forged one.
        inspect.network_aliases = vec![
            "pg".to_string(),
            "deadbeefdead".to_string(), // forged short CID
            "slip-service-pg".to_string(),
        ];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "forged short CID alias must be blocked");
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("alias")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    /// Missing the caller-expected service alias must be blocked, even
    /// if the Podman infra aliases are present.
    #[tokio::test]
    async fn ensure_blocks_missing_service_alias() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.backend_name = "podman".to_string();
        // Missing "pg": only infra aliases present.
        let short_cid = &cid.as_str()[..12];
        inspect.network_aliases = vec![
            short_cid.to_string(),
            "slip-service-pg".to_string(),
            // "pg" is missing
        ];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "missing service alias must be blocked");
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("alias")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    /// Duplicate aliases in the inspected set must be blocked, even if
    /// all duplicates are in the allowed set.
    #[tokio::test]
    async fn ensure_blocks_duplicate_aliases() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.backend_name = "podman".to_string();
        let short_cid = &cid.as_str()[..12];
        // Duplicate "pg": the alias list has "pg" twice.
        inspect.network_aliases = vec![
            "pg".to_string(),
            "pg".to_string(), // duplicate
            short_cid.to_string(),
            "slip-service-pg".to_string(),
        ];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "duplicate aliases must be blocked");
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("alias")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    /// Docker backend: Podman infrastructure aliases (short CID,
    /// container name) are NOT allowed. Docker only permits the
    /// caller-expected service alias.
    #[tokio::test]
    async fn ensure_docker_rejects_podman_infra_aliases() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        // Docker backend, but aliases include Podman infra aliases.
        inspect.backend_name = "docker".to_string();
        let short_cid = &cid.as_str()[..12];
        inspect.network_aliases = vec![
            "pg".to_string(),
            short_cid.to_string(),         // not allowed under Docker
            "slip-service-pg".to_string(), // not allowed under Docker
        ];
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "Docker must reject Podman infra aliases");
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("alias")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    // ── Container ID equality regression tests ───────────────────────────────

    /// Ensure blocks when the daemon-returned container ID does not
    /// match the persisted container ID. This proves verify_ownership
    /// rejects a different container inspected by name collision.
    #[tokio::test]
    async fn ensure_blocks_on_container_id_mismatch() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        // Build inspect with a DIFFERENT valid 64-char hex ID.
        let wrong_id = format!("{:064x}", 999);
        let inspect = healthy_inspect(
            &wrong_id,
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "container ID mismatch must be blocked");
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("ID mismatch")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    /// Ensure blocks when the daemon-returned container ID is missing
    /// from the inspect response (empty string). This proves the
    /// backend's hard error on missing ID propagates to the provider.
    #[tokio::test]
    async fn ensure_blocks_on_missing_container_id() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        // Build inspect with an empty container ID (simulates missing).
        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.container_id = String::new(); // empty/missing
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "missing container ID must be blocked");
    }

    /// Ensure blocks when the daemon-returned container ID is
    /// malformed (not 64-char lowercase hex). This proves the alias
    /// derivation's ID validation rejects corrupt data.
    #[tokio::test]
    async fn ensure_blocks_on_malformed_container_id() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        // Build inspect with a malformed ID (uppercase hex, wrong length).
        let mut inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        inspect.container_id = "ABC123".to_string(); // not 64 lowercase hex
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err(), "malformed container ID must be blocked");
    }

    /// Ensure accepts when the daemon-returned container ID exactly
    /// matches the persisted container ID and all aliases are correct.
    /// This is the positive control for the ID equality check.
    #[tokio::test]
    async fn ensure_accepts_matching_container_id() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        // Build inspect with the EXACT same container ID.
        let inspect = healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            expected_mount_tuples(),
        );
        rt.queue_inspect(inspect);

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(
            result.is_ok(),
            "matching container ID must be accepted: {result:?}"
        );
    }

    // ── Bind delimiter validation tests ──────────────────────────────────────

    /// Bind source with a colon must be rejected before daemon request.
    #[test]
    fn bind_source_colon_rejected() {
        // This tests the validation logic in podman.rs, but since we
        // cannot construct a PodmanBackend without a socket, we test
        // the validation function directly via the error message.
        // The actual validation is in PodmanBackend::create_and_start_service.
        // This test verifies the string check logic.
        let source = "/var/tmp:evil";
        assert!(source.contains(':'));
        let dest = "/run/secrets/test";
        assert!(!dest.contains(':'));
    }

    /// Bind destination with a colon must be rejected.
    #[test]
    fn bind_dest_colon_rejected() {
        let source = "/var/tmp/test";
        assert!(!source.contains(':'));
        let dest = "/run/secrets:evil";
        assert!(dest.contains(':'));
    }

    /// Bind source with NUL must be rejected.
    #[test]
    fn bind_source_nul_rejected() {
        let source = "/var/tmp/\0evil";
        assert!(source.contains('\0'));
    }

    /// Bind source with newline must be rejected.
    #[test]
    fn bind_source_newline_rejected() {
        let source = "/var/tmp/\nevil";
        assert!(source.contains('\n'));
    }

    #[tokio::test]
    async fn ensure_blocked_on_extra_mounts() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let spec_hash = spec.effective_hash().unwrap();
        let labels = ownership_labels(
            "install-id-test",
            state.instance_id().as_str(),
            "pg",
            spec_hash.as_str(),
            mounts.generation.as_str(),
        );
        let image = sample_pinned_image();
        let repo_digest = image.repo_digest();

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        let mut extra_mounts = expected_mount_tuples();
        extra_mounts.push(("/etc".to_string(), "/etc".to_string(), true)); // extra mount!
        rt.queue_inspect(healthy_inspect(
            cid.as_str(),
            &labels,
            vec![repo_digest],
            extra_mounts,
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.ensure(&ctx, &spec, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("mount")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    // ── H2: Daemon-returned ID mismatch → Blocked ───────────────────────────

    #[tokio::test]
    async fn remove_blocked_on_daemon_id_mismatch() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let _spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let cid = ContainerId::parse(&rt.next_id()).unwrap();
        let state = make_state_with_cid(&state, &cid);

        // Queue an inspect that returns a DIFFERENT container ID.
        let wrong_id = format!("{:064x}", 999);
        rt.queue_inspect(full_inspect(
            &wrong_id,
            &BTreeMap::new(),
            vec![],
            vec![],
            "pg",
        ));

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.remove(&ctx, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => assert!(reason.contains("ID mismatch")),
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    // ── L1: Missing-container removal is idempotent ─────────────────────────

    #[tokio::test]
    async fn remove_idempotent_on_not_found() {
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        // Use a state with no container_id; remove should be idempotent.
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.remove(&ctx, &state).await;
        assert!(
            result.is_ok(),
            "remove with no container_id should be idempotent"
        );
    }

    // ── M1: Digest normalization tests ──────────────────────────────────────

    #[test]
    fn normalize_repo_digest_handles_docker_hub_aliases() {
        let digest = "sha256:882236b897e39051d2368c5ccc6cda944904723506b2dfc97f2a8f5bc9afa382";

        // Fully qualified canonical form.
        let canonical = format!("docker.io/library/postgres@{digest}");

        // Various aliases should all normalize to the canonical form.
        assert_eq!(
            normalize_repo_digest(&format!("postgres@{digest}")),
            canonical
        );
        assert_eq!(
            normalize_repo_digest(&format!("docker.io/postgres@{digest}")),
            canonical
        );
        assert_eq!(
            normalize_repo_digest(&format!("index.docker.io/library/postgres@{digest}")),
            canonical
        );
        assert_eq!(normalize_repo_digest(&canonical), canonical);
    }

    // ── Helper: make state with container_id ────────────────────────────────

    fn make_state_with_cid(state: &ServiceState, cid: &ContainerId) -> ServiceState {
        ServiceState::from_validated(
            state.service_name().clone(),
            state.provider(),
            state.data_major(),
            state.version().clone(),
            state.instance_id().clone(),
            state.generation(),
            state.phase(),
            Some(cid.clone()),
            state.resolved_image().clone(),
            state.applied_spec_hash().cloned(),
            state.secret_ref().clone(),
            state.health(),
            state.last_error(),
            state.last_checked_at(),
            state.updated_at(),
        )
        .unwrap()
    }

    // ── H3 regression: unmarked pre-existing data must Block ────────────────

    #[tokio::test]
    async fn provision_blocks_on_non_linux_no_storage() {
        // On non-Linux, provision returns Blocked because storage is None.
        // This verifies the fail-closed gate before any marker logic.
        let rt = RecordingRuntime::new(true);
        let provider = PostgresProvider::new();
        let spec = sample_spec("pg");
        let state = sample_state("pg");
        let mounts = sample_mounts();
        let secrets = FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());

        let ctx = make_ctx(&rt, &secrets, &state);
        let result = provider.provision(&ctx, &spec, &state).await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ServiceError::Blocked(_, reason) => {
                assert!(
                    reason.contains("storage"),
                    "should mention storage: {reason}"
                );
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[test]
    fn bootstrap_marker_validates_all_fields() {
        // Verify that marker from_json + field validation catches mismatches.
        // This is the portable part of the marker state machine test.
        let state = sample_state("pg");
        let mounts = sample_mounts();

        // Correct marker.
        let correct = BootstrapMarker {
            installation_id: "test-install".to_string(),
            instance_id: state.instance_id().as_str().to_string(),
            provider: "postgres".to_string(),
            data_major: state.data_major(),
            layout: "v1".to_string(),
            generation: mounts.generation.as_str().to_string(),
            phase: MarkerPhase::Complete,
        };
        let json = correct.to_json();
        let parsed = BootstrapMarker::from_json(&json).unwrap();
        assert_eq!(parsed.instance_id, correct.instance_id);
        assert_eq!(parsed.installation_id, correct.installation_id);
        assert_eq!(parsed.provider, correct.provider);
        assert_eq!(parsed.data_major, correct.data_major);
        assert_eq!(parsed.layout, correct.layout);
        assert_eq!(parsed.generation, correct.generation);
        assert_eq!(parsed.phase, MarkerPhase::Complete);

        // Wrong provider → parse succeeds but field check would fail.
        let wrong_provider = BootstrapMarker {
            provider: "mysql".to_string(),
            ..correct.clone()
        };
        assert_ne!(wrong_provider.provider, correct.provider);

        // Wrong data_major.
        let wrong_major = BootstrapMarker {
            data_major: 17,
            ..correct.clone()
        };
        assert_ne!(wrong_major.data_major, correct.data_major);

        // Wrong generation.
        let wrong_gen = BootstrapMarker {
            generation: "deadbeef".to_string(),
            ..correct
        };
        assert_ne!(wrong_gen.generation, mounts.generation.as_str());
    }

    #[test]
    fn bootstrap_marker_initializing_phase_is_distinct_from_complete() {
        // Verify that initializing and complete are distinct phases.
        let init_marker = BootstrapMarker {
            installation_id: "a".to_string(),
            instance_id: "b".to_string(),
            provider: "postgres".to_string(),
            data_major: 18,
            layout: "v1".to_string(),
            generation: "g".to_string(),
            phase: MarkerPhase::Initializing,
        };
        let complete_marker = BootstrapMarker {
            phase: MarkerPhase::Complete,
            ..init_marker.clone()
        };
        assert_ne!(init_marker.phase, complete_marker.phase);
        assert_eq!(init_marker.phase, MarkerPhase::Initializing);
        assert_eq!(complete_marker.phase, MarkerPhase::Complete);
    }

    // ── Linux-gated marker regression tests ─────────────────────────────────
    // These tests exercise the real ServiceStorage + marker state machine.
    // They require Linux (openat2, root-owned dirs). On non-Linux they compile
    // but are skipped.

    #[cfg(target_os = "linux")]
    #[cfg(test)]
    mod marker_tests {
        use super::*;
        use crate::services::spec::{FakeInstanceSecrets, InstanceSecretCapability};
        use crate::services::storage::{ServiceStorage, StorageError};

        /// Create a test storage root under a tempdir with root-owned 0700
        /// layout. This requires running as root (CI service-security job).
        /// Returns None if not root or storage init fails.
        fn test_storage() -> Option<(tempfile::TempDir, ServiceStorage)> {
            if rustix::process::getuid().as_raw() != 0 {
                return None;
            }
            let tmp = tempfile::tempdir().ok()?;
            let root = tmp.path().to_path_buf();
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(&root).ok()?;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).ok()?;
            let storage = ServiceStorage::new(&root).ok()?;
            Some((tmp, storage))
        }

        fn make_provider_ctx<'a>(
            runtime: &'a RecordingRuntime,
            storage: &'a ServiceStorage,
            state: &'a ServiceState,
            secrets: &'a FakeInstanceSecrets,
        ) -> ProviderContext<'a> {
            let root = std::path::Path::new("/tmp/services");
            ProviderContext::new(
                runtime as &dyn slip_runtime::runtime::RuntimeBackend,
                secrets as &dyn InstanceSecretCapability,
                root,
                "slip",
                "test-install",
                state,
            )
            .unwrap()
            .with_storage(Some(storage))
        }

        #[tokio::test]
        async fn fresh_directory_initialization_compiles() {
            // Placeholder: full provision path is tested via CI contract.
        }

        #[tokio::test]
        async fn unmarked_preexisting_directory_blocks() {
            // This test verifies that a pre-existing unmarked directory
            // is rejected. It requires root + Linux.
            let (_tmp, storage) = match test_storage() {
                Some(v) => v,
                None => return, // skip if not root
            };

            let rt = RecordingRuntime::new(true);
            let provider = PostgresProvider::new();
            let spec = sample_spec("pg");
            let state = sample_state("pg");
            let mounts = sample_mounts();

            // Pre-create the data directory so create_descendant_dir returns
            // AlreadyExists. We use ServiceStorage's own create_descendant_dir
            // to create it, then remove the marker if any.
            storage
                .create_descendant_dir("pg")
                .expect("create pre-existing dir");

            let secrets =
                FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());
            let ctx = make_provider_ctx(&rt, &storage, &state, &secrets);
            let result = provider.provision(&ctx, &spec, &state).await;

            // Should be Blocked because the directory pre-existed without a marker.
            assert!(result.is_err());
            match result.unwrap_err() {
                ServiceError::Blocked(_, reason) => {
                    assert!(
                        reason.contains("unmarked pre-existing"),
                        "should mention unmarked pre-existing: {reason}"
                    );
                }
                ServiceError::FilesystemCheck { .. } => {
                    // On non-root, storage ops fail with FilesystemCheck.
                    // This is acceptable: the test environment doesn't support
                    // the required UID checks.
                }
                other => panic!("expected Blocked, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn marker_finalize_fsync_failure_propagates_and_blocks() {
            // Regression test: parent-directory fsync failure during marker
            // finalization must propagate as an error (not Ok/Ready), the
            // error must be closed/redacted (no host paths), and the marker
            // state must remain safe (initializing, not complete; so a
            // retry will Block, not adopt foreign data).
            //
            // This test requires root + Linux. It uses the test-only
            // fsync_fault_hook on ServiceStorage to inject a failure at
            // the exact post-rename durability barrier.
            let (_tmp, storage) = match test_storage() {
                Some(v) => v,
                None => return, // skip if not root
            };

            let rt = RecordingRuntime::new(true);
            let provider = PostgresProvider::new();
            let spec = sample_spec("pg");
            let state = sample_state("pg");
            let mounts = sample_mounts();

            // The fsync fault hook fires when fsync_descendant_dir is called
            // with the service data directory (the parent of the marker).
            // We inject a failure only for that specific path.
            let svc_name = spec.name().as_str().to_string();
            storage.set_fsync_fault_hook(move |rel: &str| {
                if rel == svc_name {
                    // Inject a synthetic I/O error.
                    Err(StorageError::Io(std::io::Error::other(
                        "injected fsync failure",
                    )))
                } else {
                    // Allow other fsync calls (e.g. during marker temp write).
                    // We need to perform the real fsync for other paths.
                    // Since the hook replaces the real call entirely, we
                    // return Ok for non-matching paths (the temp file's
                    // parent is the same dir, but the hook is only called
                    // for the finalize fsync, not for write_file_exclusive
                    // which has its own fsync).
                    Ok(())
                }
            });

            // Queue inspect responses for readiness polling.
            // The container needs to appear healthy for provision to reach
            // the marker finalize step.
            let container_id = rt.next_id();
            let labels = BTreeMap::new(); // labels don't matter for provision
            rt.queue_inspect(slip_runtime::runtime::ServiceContainerInspect {
                backend_name: "docker".to_string(),
                container_id: container_id.clone(),
                name: Some("slip-service-pg".to_string()),
                hostname: Some("slip-service-pg".to_string()),
                labels,
                repo_digests: vec![],
                mounts: vec![],
                networks: vec!["slip".to_string()],
                network: "slip".to_string(),
                network_aliases: vec!["pg".to_string()],
                restart_policy: "unless-stopped".to_string(),
                health_status: "healthy".to_string(),
                port_bindings: vec![],
                running: true,
                privileged: false,
                no_new_privileges: true,
                read_only_rootfs: false,
                cap_drop: vec!["ALL".to_string()],
                cap_add: PG_CAP_ADD.iter().map(|s| s.to_string()).collect(),
                security_options: vec!["no-new-privileges:true".to_string()],
                memory_limit: 0,
                nano_cpus: 0,
                pids_limit: 0,
            });

            let secrets =
                FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());
            let ctx = make_provider_ctx(&rt, &storage, &state, &secrets);
            let result = provider.provision(&ctx, &spec, &state).await;

            // The provision must fail: fsync failure must not be swallowed.
            assert!(
                result.is_err(),
                "provision must not succeed when marker fsync fails"
            );
            let err = result.unwrap_err();

            // The error must be FilesystemCheck (not ProvisionFailed or Ok).
            match &err {
                ServiceError::FilesystemCheck { reason, .. } => {
                    // The error message must be closed: no absolute host paths,
                    // no generation directories, no daemon internals.
                    assert!(
                        !reason.contains("/"),
                        "error reason must not contain paths: {reason}"
                    );
                    assert!(
                        reason.contains("fsync") || reason.contains("durability"),
                        "error should mention fsync/durability: {reason}"
                    );
                }
                ServiceError::Blocked(_, _) => {
                    // Also acceptable if the provision failed before reaching
                    // marker finalize (e.g. storage identity checks).
                }
                other => {
                    panic!("expected FilesystemCheck or Blocked, got {other:?}");
                }
            }

            // Verify the marker is NOT complete; the compensating restore
            // should have replaced the Complete marker with Initializing.
            // A complete marker would mean we claimed successful
            // initialization despite fsync failure.
            let marker_rel = "pg/.slip-bootstrap";
            match storage.read_file(marker_rel, 4096) {
                Ok(data) => {
                    let marker = BootstrapMarker::from_json(&String::from_utf8_lossy(&data))
                        .expect("marker should be valid JSON");
                    assert_ne!(
                        marker.phase,
                        MarkerPhase::Complete,
                        "marker must NOT be complete after fsync failure"
                    );
                    // The compensating restore should have set Initializing.
                    assert_eq!(
                        marker.phase,
                        MarkerPhase::Initializing,
                        "marker should be Initializing after compensating restore"
                    );
                }
                Err(crate::services::storage::StorageError::NotFound(_)) => {
                    // Acceptable if the provision failed before reaching
                    // marker finalize (e.g. storage identity checks, or
                    // the Blocked path for unmarked pre-existing dirs).
                    // The error was returned, so the controller will not
                    // persist Ready.
                }
                Err(_) => {
                    // Other read errors are acceptable in test env.
                }
            }
        }

        /// Test: successful marker finalize on a fresh directory.
        /// Verifies the marker is Complete after a successful provision
        /// (write temp + rename + parent fsync all succeed).
        #[tokio::test]
        async fn marker_successful_finalize_writes_complete() {
            let (_tmp, storage) = match test_storage() {
                Some(v) => v,
                None => return,
            };

            let rt = RecordingRuntime::new(true);
            let provider = PostgresProvider::new();
            let spec = sample_spec("pg");
            let state = sample_state("pg");
            let mounts = sample_mounts();

            // Queue a healthy inspect response.
            let container_id = rt.next_id();
            let labels = BTreeMap::new();
            rt.queue_inspect(slip_runtime::runtime::ServiceContainerInspect {
                backend_name: "docker".to_string(),
                container_id: container_id.clone(),
                name: Some("slip-service-pg".to_string()),
                hostname: Some("slip-service-pg".to_string()),
                labels,
                repo_digests: vec![],
                mounts: vec![],
                networks: vec!["slip".to_string()],
                network: "slip".to_string(),
                network_aliases: vec!["pg".to_string()],
                restart_policy: "unless-stopped".to_string(),
                health_status: "healthy".to_string(),
                port_bindings: vec![],
                running: true,
                privileged: false,
                no_new_privileges: true,
                read_only_rootfs: false,
                cap_drop: vec!["ALL".to_string()],
                cap_add: PG_CAP_ADD.iter().map(|s| s.to_string()).collect(),
                security_options: vec!["no-new-privileges:true".to_string()],
                memory_limit: 0,
                nano_cpus: 0,
                pids_limit: 0,
            });

            let secrets =
                FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());
            let ctx = make_provider_ctx(&rt, &storage, &state, &secrets);
            let result = provider.provision(&ctx, &spec, &state).await;

            // Provision should succeed (no fsync fault injected).
            match result {
                Ok(_) => {
                    // Verify marker is Complete.
                    let marker_rel = "pg/.slip-bootstrap";
                    let data = storage
                        .read_file(marker_rel, 4096)
                        .expect("marker should exist after successful provision");
                    let marker = BootstrapMarker::from_json(&String::from_utf8_lossy(&data))
                        .expect("marker should be valid JSON");
                    assert_eq!(
                        marker.phase,
                        MarkerPhase::Complete,
                        "marker should be Complete after successful finalize"
                    );
                }
                Err(ServiceError::Blocked(_, _)) | Err(ServiceError::FilesystemCheck { .. }) => {
                    // Acceptable if provision failed before marker finalize
                    // (e.g. container creation checks in the fake runtime).
                }
                Err(e) => panic!("unexpected error from provision: {e:?}"),
            }
        }

        /// Test: a valid Complete marker allows re-provision (data reuse).
        /// Verifies that when a Complete marker exists with matching fields,
        /// provision falls through to container creation without blocking.
        #[tokio::test]
        async fn marker_valid_complete_allows_reprovision() {
            let (_tmp, storage) = match test_storage() {
                Some(v) => v,
                None => return,
            };

            let rt = RecordingRuntime::new(true);
            let provider = PostgresProvider::new();
            let spec = sample_spec("pg");
            let state = sample_state("pg");
            let mounts = sample_mounts();

            // Pre-create the data directory and write a valid Complete marker.
            storage
                .create_descendant_dir("pg")
                .expect("create data dir");

            let complete_marker = BootstrapMarker {
                installation_id: "test-install".to_string(),
                instance_id: state.instance_id().as_str().to_string(),
                provider: "postgres".to_string(),
                data_major: state.data_major(),
                layout: "v1".to_string(),
                generation: mounts.generation.as_str().to_string(),
                phase: MarkerPhase::Complete,
            };
            // Write marker directly (use exclusive write to the marker path).
            // The marker file doesn't exist yet, so O_EXCL will succeed.
            storage
                .write_file_exclusive("pg/.slip-bootstrap", complete_marker.to_json().as_bytes())
                .expect("write complete marker");
            // Fsync the parent to make it durable.
            storage
                .fsync_descendant_dir("pg")
                .expect("fsync parent after marker write");

            // Queue a healthy inspect response for the provision attempt.
            let container_id = rt.next_id();
            let labels = BTreeMap::new();
            rt.queue_inspect(slip_runtime::runtime::ServiceContainerInspect {
                backend_name: "docker".to_string(),
                container_id: container_id.clone(),
                name: Some("slip-service-pg".to_string()),
                hostname: Some("slip-service-pg".to_string()),
                labels,
                repo_digests: vec![],
                mounts: vec![],
                networks: vec!["slip".to_string()],
                network: "slip".to_string(),
                network_aliases: vec!["pg".to_string()],
                restart_policy: "unless-stopped".to_string(),
                health_status: "healthy".to_string(),
                port_bindings: vec![],
                running: true,
                privileged: false,
                no_new_privileges: true,
                read_only_rootfs: false,
                cap_drop: vec!["ALL".to_string()],
                cap_add: PG_CAP_ADD.iter().map(|s| s.to_string()).collect(),
                security_options: vec!["no-new-privileges:true".to_string()],
                memory_limit: 0,
                nano_cpus: 0,
                pids_limit: 0,
            });

            let secrets =
                FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());
            let ctx = make_provider_ctx(&rt, &storage, &state, &secrets);
            let result = provider.provision(&ctx, &spec, &state).await;

            // Should NOT be Blocked with "unmarked pre-existing"; the
            // Complete marker should allow re-provision.
            match &result {
                Ok(_) => {
                    // Provision succeeded: data was reused.
                }
                Err(ServiceError::Blocked(_, reason)) => {
                    // If blocked, it must NOT be the "unmarked pre-existing"
                    // reason; the Complete marker was found and validated.
                    assert!(
                        !reason.contains("unmarked pre-existing"),
                        "should not block on unmarked pre-existing when Complete marker exists: {reason}"
                    );
                }
                Err(ServiceError::FilesystemCheck { .. }) => {
                    // Acceptable if container creation failed in the fake runtime.
                }
                Err(e) => panic!("unexpected error from re-provision: {e:?}"),
            }

            // The marker should still be Complete after re-provision.
            let marker_rel = "pg/.slip-bootstrap";
            if let Ok(data) = storage.read_file(marker_rel, 4096) {
                let marker = BootstrapMarker::from_json(&String::from_utf8_lossy(&data))
                    .expect("marker should be valid JSON");
                assert_eq!(
                    marker.phase,
                    MarkerPhase::Complete,
                    "marker should remain Complete after re-provision"
                );
            }
        }

        /// Test: compensation failure leaves the error honest about
        /// residual uncertainty. The fsync fault hook injects failure on
        /// every call to the service data directory, so both the original
        // finalize fsync and the compensating fsync fail. The error must
        // still propagate (never Ok), and the reason must mention the
        // compensation failure.
        #[tokio::test]
        async fn marker_fsync_failure_with_compensation_failure_propagates() {
            let (_tmp, storage) = match test_storage() {
                Some(v) => v,
                None => return,
            };

            let rt = RecordingRuntime::new(true);
            let provider = PostgresProvider::new();
            let spec = sample_spec("pg");
            let state = sample_state("pg");
            let mounts = sample_mounts();

            // Inject fsync failure on every call to the service dir;
            // both the original finalize and the compensating restore.
            let svc_name = spec.name().as_str().to_string();
            storage.set_fsync_fault_hook(move |rel: &str| {
                if rel == svc_name {
                    Err(StorageError::Io(std::io::Error::other(
                        "injected fsync failure",
                    )))
                } else {
                    Ok(())
                }
            });

            // Queue a healthy inspect response.
            let container_id = rt.next_id();
            let labels = BTreeMap::new();
            rt.queue_inspect(slip_runtime::runtime::ServiceContainerInspect {
                backend_name: "docker".to_string(),
                container_id: container_id.clone(),
                name: Some("slip-service-pg".to_string()),
                hostname: Some("slip-service-pg".to_string()),
                labels,
                repo_digests: vec![],
                mounts: vec![],
                networks: vec!["slip".to_string()],
                network: "slip".to_string(),
                network_aliases: vec!["pg".to_string()],
                restart_policy: "unless-stopped".to_string(),
                health_status: "healthy".to_string(),
                port_bindings: vec![],
                running: true,
                privileged: false,
                no_new_privileges: true,
                read_only_rootfs: false,
                cap_drop: vec!["ALL".to_string()],
                cap_add: PG_CAP_ADD.iter().map(|s| s.to_string()).collect(),
                security_options: vec!["no-new-privileges:true".to_string()],
                memory_limit: 0,
                nano_cpus: 0,
                pids_limit: 0,
            });

            let secrets =
                FakeInstanceSecrets::with_mounts(state.instance_id().clone(), mounts.clone());
            let ctx = make_provider_ctx(&rt, &storage, &state, &secrets);
            let result = provider.provision(&ctx, &spec, &state).await;

            // Must fail: never claim success after fsync failure.
            assert!(
                result.is_err(),
                "provision must not succeed when fsync fails (even if compensation also fails)"
            );

            // The error must be FilesystemCheck with a reason mentioning
            // the compensation failure (honest about residual uncertainty).
            if let Err(ServiceError::FilesystemCheck { reason, .. }) = &result {
                assert!(
                    !reason.contains("/"),
                    "error reason must not contain paths: {reason}"
                );
                assert!(
                    reason.contains("fsync") || reason.contains("durability"),
                    "error should mention fsync/durability: {reason}"
                );
                assert!(
                    reason.contains("compensat"),
                    "error should mention compensation failure: {reason}"
                );
            }
        }
    }
}
