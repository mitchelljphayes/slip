//! Real Docker daemon integration tests for `DockerClient::run_oneshot`.
//!
//! Marked `#[ignore]` so `cargo test --workspace` stays hermetic without a
//! Docker daemon. Run explicitly with:
//! `cargo test -p slip-core --test oneshot_docker -- --ignored`

use std::sync::{Arc, Mutex};
use std::time::Duration;

use slip_core::{
    DEFAULT_HOOK_MAX_OUTPUT_BYTES, DockerClient, OneShotResult, OneShotSpec, ResourceConfig,
    RuntimeBackend,
};

fn base_spec(
    app_name: &str,
    command: Vec<&str>,
    env_vars: Vec<&str>,
    timeout: Duration,
) -> OneShotSpec {
    OneShotSpec {
        app_name: app_name.to_string(),
        hook_name: "pre_swap".to_string(),
        image: "alpine".to_string(),
        tag: "latest".to_string(),
        command: command.into_iter().map(str::to_string).collect(),
        env_vars: env_vars.into_iter().map(str::to_string).collect(),
        network: "bridge".to_string(),
        resources: ResourceConfig::default(),
        volumes: Vec::new(),
        timeout,
        max_output_bytes: DEFAULT_HOOK_MAX_OUTPUT_BYTES,
        container_id_slot: Some(Arc::new(Mutex::new(None))),
    }
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with alpine:latest"]
async fn docker_oneshot_success_and_cleanup() {
    let client = DockerClient::new().expect("connect to docker daemon");
    let app = format!(
        "oneshot-ok-{}",
        ulid::Ulid::new().to_string()[..8].to_lowercase()
    );
    let spec = base_spec(
        &app,
        vec![
            "sh",
            "-c",
            "test \"$DATABASE_URL\" = \"postgres://mig@db/app\"",
        ],
        vec!["DATABASE_URL=postgres://mig@db/app"],
        Duration::from_secs(30),
    );

    let result = client.run_oneshot(&spec).await.expect("run_oneshot");
    assert_eq!(result, OneShotResult::Succeeded);

    // Slot cleared and container removed after completion; never labeled slip.app.
    assert!(spec.container_id_slot.unwrap().lock().unwrap().is_none());
    let remaining = client.list_by_label("slip.hook_app", &app).await.unwrap();
    assert!(
        remaining.is_empty(),
        "hook container must be removed: {remaining:?}"
    );
    let app_labeled = client.list_by_label("slip.app", &app).await.unwrap();
    assert!(app_labeled.is_empty());
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with alpine:latest"]
async fn docker_oneshot_nonzero_captures_bounded_tail_and_cleans_up() {
    let client = DockerClient::new().expect("connect to docker daemon");
    let app = format!(
        "oneshot-fail-{}",
        ulid::Ulid::new().to_string()[..8].to_lowercase()
    );
    let mut spec = base_spec(
        &app,
        vec![
            "sh",
            "-c",
            "echo stdout-marker; echo stderr-marker >&2; exit 42",
        ],
        vec![],
        Duration::from_secs(30),
    );
    spec.max_output_bytes = 512;

    let result = client.run_oneshot(&spec).await.expect("run_oneshot");
    match result {
        OneShotResult::Failed {
            exit_code,
            output_tail,
        } => {
            assert_eq!(exit_code, 42);
            assert!(output_tail.contains("stdout-marker"), "tail: {output_tail}");
            assert!(output_tail.contains("stderr-marker"), "tail: {output_tail}");
            assert!(output_tail.len() <= 512);
        }
        other => panic!("expected Failed, got {other:?}"),
    }

    let remaining = client.list_by_label("slip.hook_app", &app).await.unwrap();
    assert!(
        remaining.is_empty(),
        "failed hook container must be removed: {remaining:?}"
    );
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with alpine:latest"]
async fn docker_oneshot_timeout_stops_and_removes_container() {
    let client = DockerClient::new().expect("connect to docker daemon");
    let app = format!(
        "oneshot-to-{}",
        ulid::Ulid::new().to_string()[..8].to_lowercase()
    );
    let spec = base_spec(
        &app,
        vec!["sleep", "30"],
        vec![],
        Duration::from_millis(600),
    );

    let result = client.run_oneshot(&spec).await.expect("run_oneshot");
    assert_eq!(
        result,
        OneShotResult::TimedOut {
            duration: Duration::from_millis(600)
        }
    );

    let remaining = client.list_by_label("slip.hook_app", &app).await.unwrap();
    assert!(
        remaining.is_empty(),
        "timed-out hook container must be stopped and removed: {remaining:?}"
    );
}
