//! Managed service-provider framework (SLIP-106, Part 1/3 + Part 2/3).
//!
//! A *service* is desired server state backed by a Slip-owned rootful Podman
//! container on the shared `slip` network, with stable DNS, persistent data,
//! no host ports, and startup plus periodic reconciliation.
//!
//! Part 1 defines the domain contracts and persistence foundation:
//!
//! - [`name`]: canonical `ServiceName` newtype used at every boundary.
//! - [`spec`]: exportable `ServiceSpec`, internal `ServiceState`, provider
//!   kinds, version representation, opaque state newtypes, and the
//!   object-safe `ServiceProvider` trait.
//! - [`repository`]: typed SQLite persistence for desired and control state.
//!
//! Part 2 adds the secure service foundations:
//!
//! - [`image_ref`]: strict `ImageDigest`/`PinnedImageRef` value types.
//! - [`storage`]: Linux descriptor-confined `ServiceStorage` and
//!   `ValidatedBindSource`.
//! - [`secret`]: atomic instance-scoped `InstanceSecretBundle` implementing
//!   the Part 1 `InstanceSecretCapability`.
//!
//! The PostgreSQL 18 provider and controller implement lifecycle reconciliation.
//! [`bindings`] retains app-scoped credentials; [`resource`] defines validated
//! resource identities used by provider operations.

pub mod bindings;
pub mod controller;
pub use slip_runtime::image_ref;
pub mod name;
pub mod postgres;
pub mod repository;
pub mod resource;
pub mod secret;
pub mod spec;
pub mod storage;

pub use controller::{
    AppConfigUsageReader, FakeUsageReader, ServiceController, ServiceRemovalResult, ServiceStatus,
    ServiceSummary, ServiceUsageReader,
};
pub use image_ref::{ImageDigest, PinnedImageRef};
pub use name::{ServiceName, ServiceNameError, validate_service_name};
pub use postgres::{
    PG_HEALTHCHECK_TEST_CMD, PG18_4_DIGEST, PG18_4_REF, PostgresProvider, resolve_catalog,
    resolve_image_for_version,
};
pub use repository::{ServiceRepository, ServiceRepositoryError, ServiceRow, ServiceStateRow};
pub use resource::{
    ResourceCredentials, compute_resource_id, role_comment, validate_resource_component,
};
#[cfg(target_os = "linux")]
pub use secret::InstanceSecretBundle;
pub use secret::{GenerationName, SecretBundleError, SecretBytes};
pub use spec::{
    ActiveSecretMounts, ContainerId, EnsureAction, EnsureOutcome, FailureCode, FakeInstanceSecrets,
    HealthKind, InstanceId, InstanceSecretCapability, LifecyclePhase, PostgresConfig,
    ProviderContext, ProviderKind, ProviderVersion, ProvisionOutcome, ResolvedImage, SecretPurpose,
    SecretRef, ServiceError, ServiceHealth, ServiceProvider, ServiceSpec, ServiceState, SpecHash,
};
#[cfg(target_os = "linux")]
pub use storage::ServiceStorage;
pub use storage::{BindObjectKind, StorageError, ValidatedBindSource};
