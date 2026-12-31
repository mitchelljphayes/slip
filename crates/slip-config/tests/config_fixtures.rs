//! Integration tests for config fixture files.
//!
//! Parses each fixture from `tests/fixtures/` using the public API
//! (`slip_config::SlipConfig` / `slip_config::AppConfig`) and asserts key fields.

use std::fs;
use std::time::Duration;

fn assert_http_health(
    health: &slip_config::HealthConfig,
    path: &str,
    interval: u64,
    timeout: u64,
    start: u64,
) {
    assert_eq!(health.path.as_deref(), Some(path));
    assert_eq!(health.interval, Duration::from_secs(interval));
    assert_eq!(health.timeout, Duration::from_secs(timeout));
    assert_eq!(health.retries, 5);
    assert_eq!(health.start_period, Duration::from_secs(start));
    assert!(health.expect_status.is_none());
}

#[test]
fn smoke_fixture_probes_nginx_root() {
    let app: slip_config::AppConfig =
        toml::from_str(include_str!("../../../tests/fixtures/smoke-test.toml")).unwrap();
    assert_http_health(&app.health, "/", 1, 3, 2);
}

/// Parse the full daemon config fixture.
#[test]
fn slip_config_fixture_parses() {
    let raw =
        fs::read_to_string("tests/fixtures/slip.toml").expect("slip.toml fixture should exist");
    let config: slip_config::SlipConfig =
        toml::from_str(&raw).expect("slip.toml should parse as SlipConfig");

    assert_eq!(config.server.listen.to_string(), "127.0.0.1:7890");
    assert_eq!(config.caddy.admin_api, "http://localhost:2019");
    assert_eq!(config.storage.path.to_string_lossy(), "/var/lib/slip");
    // `${SLIP_SECRET}` deserializes as a literal string — no env var needed.
    assert_eq!(config.auth.secret, "${SLIP_SECRET}");
}

/// Parse the single-container app fixture.
#[test]
fn app_container_fixture_parses() {
    let raw = fs::read_to_string("tests/fixtures/app-container.toml")
        .expect("app-container.toml fixture should exist");
    let app: slip_config::AppConfig =
        toml::from_str(&raw).expect("app-container.toml should parse as AppConfig");

    assert_eq!(app.app.name, "my-app");
    assert_http_health(&app.health, "/health", 2, 5, 10);
    assert_eq!(app.app.image, "ghcr.io/youruser/my-app");
    assert_eq!(app.deploy.strategy, "blue-green");
    assert_eq!(app.routing.domain.as_deref(), Some("myapp.yourdomain.com"));
    assert_eq!(app.routing.port, Some(8080));
    assert!(app.volumes.is_empty());
}

/// Parse the worker app fixture (no `[routing]` table).
#[test]
fn app_worker_fixture_parses() {
    let raw = fs::read_to_string("tests/fixtures/app-worker.toml")
        .expect("app-worker.toml fixture should exist");
    let app: slip_config::AppConfig =
        toml::from_str(&raw).expect("app-worker.toml should parse as AppConfig");

    assert_eq!(app.app.name, "pipeline");
    assert_eq!(app.health.path, None);
    assert_eq!(app.routing.port, None);
    assert_eq!(app.deploy.strategy, "recreate");
    assert_eq!(app.volumes.len(), 1);
    assert_eq!(
        app.volumes[0].host_path,
        "/var/lib/slip/volumes/pipeline/dlt-state"
    );
    assert_eq!(app.volumes[0].mount_path, "/app/data");
    assert!(!app.volumes[0].read_only);
}

/// Parse the pod app fixture.
#[test]
fn app_pod_fixture_parses() {
    let raw = fs::read_to_string("tests/fixtures/app-pod.toml")
        .expect("app-pod.toml fixture should exist");
    let app: slip_config::AppConfig =
        toml::from_str(&raw).expect("app-pod.toml should parse as AppConfig");

    assert_eq!(app.app.name, "analytics");
    assert_http_health(&app.health, "/health", 2, 5, 10);
    assert_eq!(app.deploy.strategy, "recreate");
    // Two routes (the `container` field is repo-config-only and silently ignored
    // by serde when parsing as AppConfig).
    assert_eq!(app.routing.routes.len(), 2);
    assert_eq!(
        app.routing.routes[0].hostname.as_deref(),
        Some("analytics.example.com")
    );
    assert_eq!(
        app.routing.routes[1].hostname.as_deref(),
        Some("dagster.yourdomain.com")
    );
    // Two volumes.
    assert_eq!(app.volumes.len(), 2);
    assert_eq!(
        app.volumes[0].host_path,
        "/var/lib/slip/volumes/analytics/dagster-home"
    );
    assert_eq!(
        app.volumes[1].host_path,
        "/var/lib/slip/volumes/analytics/catalog"
    );
}
