use std::{fs, os::unix::fs::PermissionsExt, process::Command};

use assert_fs::TempDir;
use axum::{Json, Router, http::HeaderMap, routing::put};
use serde_json::{Value, json};

const ID: &str = "6ijsqfxvdxlwjcpsx7yrzs3tka";

fn fixture() -> TempDir {
    let dir = TempDir::new().unwrap();
    let op = dir.join("op");
    fs::write(
        &op,
        r#"#!/bin/sh
echo "$@" >> calls
echo private-diagnostic >&2
test -z "$SLIP_TOKEN$SLIP_SECRET" || exit 5
case "$4" in
  API_KEY) echo '{"name":"API_KEY","value":"private-api","concealed":true}' ;;
  SESSION) printf '%s\n' '{"name":"SESSION","value":"private-line\nx=y\n"}' ;;
  BAD) echo private-invalid ;;
  OTHER) echo '{"name":"API_KEY","value":"private-wrong"}' ;;
  EMPTY) echo '{"name":"EMPTY","value":""}' ;;
  MASKED) echo '{"name":"MASKED","value":"[use --reveal to reveal]"}' ;;
  NUL) printf '%s\n' '{"name":"NUL","value":"private-\u0000"}' ;;
  *) echo private-failure; exit 1 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(op, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn sync(dir: &TempDir, server: &str, keys: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_slip"));
    cmd.current_dir(dir.path())
        .env_clear()
        .env("PATH", dir.path())
        .env("SLIP_SECRET", "private-webhook")
        .env("MISSING", "private-ambient")
        .args([
            "--server",
            server,
            "secrets",
            "sync",
            "web",
            "--provider",
            "1password",
            "--environment",
            ID,
        ]);
    for key in keys {
        cmd.args(["--key", key]);
    }
    cmd
}

fn run(cmd: &mut Command, code: i32) -> String {
    let result = cmd.output().unwrap();
    let stdout = String::from_utf8(result.stdout).unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(!stdout.contains("private-") && !stderr.contains("private-"));
    assert_eq!(result.status.code(), Some(code), "{stdout} {stderr}");
    stdout
}

#[test]
fn preview_reads_only_selected_keys_without_token_or_api() {
    let dir = fixture();
    let stdout = run(
        sync(&dir, "http://localhost:1", &["SESSION", "API_KEY"]).args(["--dry-run", "--json"]),
        0,
    );
    assert_eq!(
        serde_json::from_str::<Value>(&stdout).unwrap(),
        json!({
            "app":"web", "keys":["API_KEY","SESSION"], "provider":"1password", "dry_run":true
        })
    );
    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert_eq!(
        calls,
        ["API_KEY", "SESSION"]
            .map(|key| format!(
                "environment secret get {key} --environment {ID} --reveal --format=json\n"
            ))
            .concat()
    );
}

#[test]
fn repo_remote_cannot_authorize_a_sync_destination() {
    let dir = fixture();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    fs::write(
        dir.join("slip.toml"),
        format!(
            "[remote]\napp = 'web'\nserver = 'http://{}'\n",
            listener.local_addr().unwrap()
        ),
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_slip"));
    cmd.current_dir(dir.path())
        .env_clear()
        .env("PATH", dir.path())
        .env("SLIP_TOKEN", "private-token")
        .args([
            "secrets",
            "sync",
            "web",
            "--provider",
            "1password",
            "--environment",
            ID,
            "--key",
            "API_KEY",
        ]);
    run(&mut cmd, 2);
    assert!(!dir.join("calls").exists());
    let preview = run(cmd.env_remove("SLIP_TOKEN").arg("--dry-run"), 0);
    assert!(preview.contains("Would set for 'web': API_KEY"));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn invalid_inputs_fail_before_provider() {
    let dir = fixture();
    for (app, provider, environment) in [
        ("../web", "1password", ID),
        ("web", "other", ID),
        ("web", "1password", "Staging"),
        ("web", "1password", "foo,bar"),
    ] {
        run(
            Command::new(env!("CARGO_BIN_EXE_slip"))
                .current_dir(dir.path())
                .env_clear()
                .env("PATH", dir.path())
                .args([
                    "secrets",
                    "sync",
                    app,
                    "--provider",
                    provider,
                    "--environment",
                    environment,
                    "--key",
                    "API_KEY",
                    "--dry-run",
                ]),
            2,
        );
    }
    for keys in [
        &[][..],
        &["API_KEY", "__deploy_key"],
        &["BAD-NAME"],
        &["API_KEY", "API_KEY"],
    ] {
        run(sync(&dir, "http://localhost", keys).arg("--dry-run"), 2);
    }
    for server in [
        "http://remote.example",
        "http://localhost.example",
        "https://private-user@example.com",
        "https://example.com/?private-key",
    ] {
        run(&mut sync(&dir, server, &["API_KEY"]), 2);
    }
    run(&mut sync(&dir, "https://example.com", &["API_KEY"]), 3);
    assert!(!dir.join("calls").exists());
}

#[test]
fn provider_errors_never_fall_back_or_upload_partial_results() {
    let dir = fixture();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = format!("http://{}", listener.local_addr().unwrap());
    for key in ["MISSING", "BAD", "OTHER", "EMPTY", "MASKED", "NUL"] {
        let stdout = run(
            sync(&dir, &server, &["API_KEY", key]).env("SLIP_TOKEN", "private-token"),
            1,
        );
        assert!(stdout.is_empty());
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_batch_and_redacted_responses() {
    let dir = fixture();
    let app = Router::new()
        .route(
            "/v1/apps/web/secrets",
            put(|headers: HeaderMap, Json(body): Json<Value>| async move {
                assert_eq!(headers["authorization"], "Bearer private-token");
                assert_eq!(
                    body,
                    json!({"secrets":{"API_KEY":"private-api","SESSION":"private-line\nx=y\n"}})
                );
                Json(json!({"set":["SESSION","API_KEY"]}))
            }),
        )
        .route(
            "/reject/v1/apps/web/secrets",
            put(|| async { (axum::http::StatusCode::UNAUTHORIZED, "private-error") }),
        )
        .route(
            "/redirect/v1/apps/web/secrets",
            put(|| async { axum::response::Redirect::temporary("/v1/apps/web/secrets") }),
        )
        .route(
            "/wrong/v1/apps/web/secrets",
            put(|| async { Json(json!({"set":["private-unexpected"]})) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for (path, code) in [("/", 0), ("/reject", 3), ("/redirect", 1), ("/wrong", 1)] {
        let stdout = run(
            sync(&dir, &format!("{base}{path}"), &["API_KEY", "SESSION"])
                .env("SLIP_TOKEN", "private-token"),
            code,
        );
        if code == 0 {
            assert!(stdout.contains("API_KEY, SESSION"));
        } else {
            assert!(stdout.is_empty());
        }
    }
}
