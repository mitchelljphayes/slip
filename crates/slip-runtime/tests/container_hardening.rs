//! Real container runtime integration tests for default app container
//! hardening, restart policies, log rotation, `pids_limit`, and `[app].command`.
//!
//! These tests are `#[ignore]`d by default because they require a live Docker
//! or rootful Podman daemon. CI executes both:
//! - Docker: `cargo test -p slip-runtime --test container_hardening docker_ -- --ignored --test-threads=1`
//! - Podman: `cargo test -p slip-runtime --test container_hardening podman_ -- --ignored --test-threads=1`

use bollard::Docker;
use bollard::models::RestartPolicyNameEnum;
use slip_config::AppSecurityConfig;
use slip_config::ResourceConfig;
use slip_runtime::ContainerStartOptions;
use slip_runtime::DockerClient;
use slip_runtime::RuntimeBackend;

fn hardened_inputs() -> (ResourceConfig, AppSecurityConfig, Vec<String>) {
    let resources = ResourceConfig {
        memory: None,
        cpus: None,
        pids_limit: Some(64),
    };
    let security = AppSecurityConfig {
        user: Some("1000:1000".to_string()),
        read_only: true,
        no_new_privileges: true,
        cap_drop: vec!["ALL".to_string()],
        tmpfs: vec!["/tmp:rw,nosuid,nodev,size=16m,uid=1000,gid=1000".to_string()],
    };
    let cmd = vec!["sleep".to_string(), "30".to_string()];
    (resources, security, cmd)
}

async fn ensure_alpine_image(runtime: &dyn RuntimeBackend, inspect: &Docker, image: &str) {
    let image_ref = format!("{image}:latest");
    if inspect.inspect_image(&image_ref).await.is_err() {
        runtime
            .pull_image(image, "latest", None)
            .await
            .expect("pull alpine:latest");
    }
}

async fn verify_hardening_on_runtime(
    runtime: &dyn RuntimeBackend,
    inspect: &Docker,
    image: &str,
    is_docker: bool,
) {
    runtime
        .ensure_network("slip")
        .await
        .expect("ensure slip network");
    ensure_alpine_image(runtime, inspect, image).await;

    let (resources, security, cmd) = hardened_inputs();
    let env_vars = vec!["SLIP_TEST=1".to_string()];

    // 1. Production container: unless-stopped + full hardening + pids_limit + command.
    let (prod_id, host_port) = runtime
        .create_and_start(ContainerStartOptions {
            app_name: "hardening-prod",
            image,
            tag: "latest",
            container_port: 0,
            env_vars: &env_vars,
            network: "slip",
            resources: &resources,
            volumes: &[],
            security: &security,
            command: Some(&cmd),
            restart_unless_stopped: true,
        })
        .await
        .expect("create_and_start hardened prod container");

    let prod_check = async {
        assert_eq!(host_port, 0);

        let info = inspect
            .inspect_container(&prod_id, None)
            .await
            .expect("inspect prod container");
        let hc = info.host_config.as_ref().expect("host_config present");
        let cfg = info.config.as_ref().expect("config present");

        assert_eq!(
            hc.restart_policy.as_ref().and_then(|r| r.name),
            Some(RestartPolicyNameEnum::UNLESS_STOPPED),
            "production container must use unless-stopped"
        );
        assert_eq!(hc.readonly_rootfs, Some(true), "readonly_rootfs");
        assert_eq!(hc.pids_limit, Some(64), "pids_limit");
        assert_eq!(cfg.user.as_deref(), Some("1000:1000"), "user");
        assert_eq!(cfg.cmd.as_deref(), Some(cmd.as_slice()), "cmd override");

        let sec_opts = hc.security_opt.as_deref().unwrap_or(&[]);
        assert!(
            sec_opts.iter().any(|s| s.contains("no-new-privileges")),
            "expected no-new-privileges in security_opt, got {sec_opts:?}"
        );

        if is_docker {
            assert!(
                sec_opts.iter().any(|s| s == "no-new-privileges:true"),
                "expected exact no-new-privileges:true on Docker, got {sec_opts:?}"
            );
            assert_eq!(
                hc.cap_drop.as_deref(),
                Some(&["ALL".to_string()][..]),
                "cap_drop on Docker"
            );
            let tmpfs = hc.tmpfs.as_ref().expect("tmpfs present on Docker");
            assert!(
                tmpfs.contains_key("/tmp"),
                "expected /tmp in tmpfs, got {tmpfs:?}"
            );
            let log_cfg = hc.log_config.as_ref().expect("log_config present");
            assert_eq!(log_cfg.typ.as_deref(), Some("json-file"));
            let log_opts = log_cfg.config.as_ref().expect("log_config options");
            assert_eq!(log_opts.get("max-size").map(String::as_str), Some("10m"));
            assert_eq!(log_opts.get("max-file").map(String::as_str), Some("3"));
        }

        // Verify live kernel enforcement inside the container (works identically
        // on Docker and Podman). Asserting CapBnd == 0 proves cap_drop=["ALL"]
        // cleared the capability bounding set even as non-root UID 1000.
        let probe = runtime
            .exec_in_container(
                &prod_id,
                &[
                    "sh",
                    "-c",
                    "echo UID=$(id -u) GID=$(id -g); \
                     grep -E '^(NoNewPrivs|CapEff|CapBnd):' /proc/self/status; \
                     echo TMP_OWNER=$(stat -c '%u:%g' /tmp); \
                     grep ' /tmp tmpfs ' /proc/mounts; \
                     touch /ro-probe 2>/dev/null && echo RO_FAIL || echo RO_OK; \
                     touch /tmp/rw-probe && echo TMPFS_OK",
                ],
            )
            .await
            .expect("exec hardening probe inside container");
        assert!(probe.contains("UID=1000 GID=1000"), "probe:\n{probe}");
        assert!(probe.contains("NoNewPrivs:\t1"), "probe:\n{probe}");
        assert!(
            probe.contains("CapEff:\t0000000000000000"),
            "expected zero effective caps, probe:\n{probe}"
        );
        assert!(
            probe.contains("CapBnd:\t0000000000000000"),
            "expected empty bounding capability set, probe:\n{probe}"
        );
        assert!(
            probe.contains("TMP_OWNER=1000:1000"),
            "expected /tmp owned by 1000:1000, probe:\n{probe}"
        );
        let tmp_mount_line = probe
            .lines()
            .find(|line| line.contains(" /tmp tmpfs "))
            .unwrap_or("");
        assert!(
            tmp_mount_line.contains("nosuid") && tmp_mount_line.contains("nodev"),
            "expected nosuid and nodev on /tmp mount, probe:\n{probe}"
        );
        assert!(probe.contains("RO_OK"), "probe:\n{probe}");
        assert!(probe.contains("TMPFS_OK"), "probe:\n{probe}");
    };

    let prod_result =
        futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(prod_check)).await;
    let _ = runtime.stop_and_remove(&prod_id).await;
    if let Err(payload) = prod_result {
        std::panic::resume_unwind(payload);
    }

    // 2. Preview container: restart_policy stays `no` (ephemeral).
    let (preview_id, _) = runtime
        .create_and_start(ContainerStartOptions {
            app_name: "hardening-preview",
            image,
            tag: "latest",
            container_port: 0,
            env_vars: &env_vars,
            network: "slip",
            resources: &resources,
            volumes: &[],
            security: &security,
            command: Some(&cmd),
            restart_unless_stopped: false,
        })
        .await
        .expect("create_and_start preview container");

    let preview_check = async {
        let info = inspect
            .inspect_container(&preview_id, None)
            .await
            .expect("inspect preview container");
        let policy = info
            .host_config
            .as_ref()
            .and_then(|hc| hc.restart_policy.as_ref())
            .and_then(|rp| rp.name);
        assert!(
            matches!(
                policy,
                None | Some(RestartPolicyNameEnum::EMPTY) | Some(RestartPolicyNameEnum::NO)
            ),
            "preview container must not restart automatically, got {policy:?}"
        );
    };

    let preview_result =
        futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(preview_check)).await;
    let _ = runtime.stop_and_remove(&preview_id).await;
    if let Err(payload) = preview_result {
        std::panic::resume_unwind(payload);
    }
}

#[tokio::test]
#[ignore]
async fn docker_app_container_hardening_and_defaults() {
    let runtime = DockerClient::new().expect("connect to Docker daemon");
    let inspect = Docker::connect_with_socket_defaults().expect("bollard Docker socket");
    verify_hardening_on_runtime(&runtime, &inspect, "docker.io/library/alpine", true).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore]
async fn podman_app_container_hardening_and_defaults() {
    let runtime = slip_runtime::PodmanBackend::new().expect("connect to Podman socket");
    let socket = ["/run/podman/podman.sock", "/var/run/podman/podman.sock"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .expect("rootful Podman socket exists");
    let inspect = Docker::connect_with_unix(
        &format!("unix://{socket}"),
        120,
        bollard::API_DEFAULT_VERSION,
    )
    .expect("bollard Podman socket");
    verify_hardening_on_runtime(&runtime, &inspect, "docker.io/library/alpine", false).await;
}
