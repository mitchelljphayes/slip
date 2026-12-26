use std::{fs, os::unix::fs::PermissionsExt, process::Command};

use assert_fs::TempDir;
use axum::{
    Json, Router,
    http::HeaderMap,
    routing::{get, post},
};
use serde_json::{Value, json};

fn slip(dir: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_slip"));
    cmd.current_dir(dir.path())
        .env_clear()
        .env("PATH", dir.path())
        .env("SLIP_TOKEN", "private-admin")
        .env("SLIP_SECRET", "private-deploy")
        .env("OP_SERVICE_ACCOUNT_TOKEN", "private-service")
        .env("OP_SESSION_work", "private-session");
    cmd
}

fn run(cmd: &mut Command, code: i32) -> String {
    let output = cmd.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains("private-") && !stderr.contains("private-"));
    assert_eq!(output.status.code(), Some(code), "{stdout} {stderr}");
    stdout
}

#[test]
fn personal_auth_requires_confirmation_and_passes_only_selected_values() {
    let dir = TempDir::new().unwrap();
    fs::write(
        dir.join("slip.toml"),
        r#"
[secrets]
provider = "1password"
required = ["DATABASE_URL"]
optional = ["SESSION"]
[secrets.mapping]
DATABASE_URL = "DB"
[secrets.development]
environment = "My Dev"
"#,
    )
    .unwrap();
    let op = dir.join("op");
    fs::write(
        &op,
        r#"#!/bin/sh
echo private-diagnostic >&2
test "$*" = 'environment secret list My Dev --reveal --format=json' || exit 1
test -z "$SLIP_TOKEN$SLIP_SECRET$OP_SERVICE_ACCOUNT_TOKEN" || exit 2
test -n "$OP_SESSION_work" || exit 3
printf '%s' '[{"name":"DB","value":"private-db\nline"},{"name":"OTHER","value":"private-other"}]'
"#,
    )
    .unwrap();
    fs::set_permissions(&op, fs::Permissions::from_mode(0o700)).unwrap();
    run(slip(&dir).args(["run", "--", "/bin/true"]), 2);
    run(
        slip(&dir).args(["run", "--environment", "Prod", "--", "/bin/true"]),
        2,
    );
    run(slip(&dir).env("SESSION","private-fallback").args(["run","--environment","My Dev","--","/bin/sh","-c",r#"
test "$DATABASE_URL" = "private-db
line" && test -z "$DB$SESSION$OTHER$SLIP_TOKEN$SLIP_SECRET$OP_SESSION_work$OP_SERVICE_ACCOUNT_TOKEN" && test "$1" = "--json" && exit 37
exit 1"#,"child","--json"]),37);
    assert!(!dir.join(".env").exists());
    fs::write(
        &op,
        "#!/bin/sh\necho private-bad-json\necho private-error >&2\n",
    )
    .unwrap();
    run(
        slip(&dir).args(["run", "--environment", "My Dev", "--", "/bin/true"]),
        1,
    );
}

#[test]
fn local_check_and_run_apply_mappings_and_reject_unsafe_targets() {
    let dir = TempDir::new().unwrap();
    let path = dir.join("slip.toml");
    fs::write(
        &path,
        r#"
[secrets]
provider = "local"
required = ["API_KEY"]
optional = ["EXTRA"]
[secrets.mapping]
API_KEY = "SOURCE"
"#,
    )
    .unwrap();
    let stdout = run(
        slip(&dir).args(["secrets", "check", "--development", "--json"]),
        1,
    );
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["missing_required"], json!(["API_KEY"]));
    assert_eq!(report["missing_optional"], json!(["EXTRA"]));
    run(
        slip(&dir).env("SOURCE", "private-api").args([
            "run",
            "--",
            "/bin/sh",
            "-c",
            r#"test "$API_KEY" = private-api && test -z "$OP_SESSION_work$SLIP_TOKEN""#,
        ]),
        0,
    );
    for key in [
        "PATH",
        "LD_PRELOAD",
        "BASH_ENV",
        "NODE_OPTIONS",
        "OP_SESSION_work",
        "SLIP_SECRET",
    ] {
        fs::write(
            &path,
            format!("[secrets]\nprovider='local'\noptional=['{key}']"),
        )
        .unwrap();
        run(slip(&dir).args(["run", "--", "/bin/true"]), 2);
    }
}

#[test]
fn repository_cannot_choose_the_admin_token_destination() {
    let dir = TempDir::new().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    fs::write(
        dir.join("slip.toml"),
        format!(
            "[remote]\napp='web'\nserver='http://{}'",
            listener.local_addr().unwrap()
        ),
    )
    .unwrap();
    run(slip(&dir).args(["secrets", "check"]), 2);
    run(slip(&dir).args(["redeploy", "web"]), 2);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_check_and_redeploy_use_admin_auth() {
    let dir = TempDir::new().unwrap();
    let router = Router::new()
        .route(
            "/v1/apps/denied/secrets/check",
            post(|| async { (axum::http::StatusCode::UNAUTHORIZED, "private-response") }),
        )
        .route(
            "/v1/apps/local/secrets/check",
            post(|Json(body): Json<Value>| async move {
                assert_eq!(body["secrets"]["provider"], "local");
                assert_eq!(body["secrets"]["required"], json!(["DB"]));
                assert!(!body.to_string().contains("private-"));
                Json(json!({
                    "provider":"local", "required":["DB"], "optional":[],
                    "missing_required":["DB"], "missing_optional":[], "drift":"unknown"
                }))
            }),
        )
        .route(
            "/v1/apps/web/secrets/check",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                assert_eq!(headers["authorization"], "Bearer private-admin");
                assert_eq!(body, json!({"secrets":null}));
                Json(json!({
                    "provider":"1password", "required":[], "optional":[],
                    "missing_required":[], "missing_optional":[], "drift":"outdated",
                    "deployed_version":1, "available_version":2
                }))
            }),
        )
        .route(
            "/v1/apps/web/redeploy",
            post(|headers: HeaderMap| async move {
                assert_eq!(headers["authorization"], "Bearer private-admin");
                Json(json!({"app":"web","tag":"latest","deploy_id":"abc","status":"pending"}))
            }),
        )
        .route(
            "/v1/deploys/abc",
            get(|| async {
                Json(json!({
                    "app":"web", "tag":"latest", "deploy_id":"abc",
                    "status":"completed", "started_at":"now"
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let report = run(
        slip(&dir).args(["--server", &url, "secrets", "check", "web", "--json"]),
        0,
    );
    assert_eq!(
        serde_json::from_str::<Value>(&report).unwrap()["drift"],
        "outdated"
    );
    let events = run(
        slip(&dir).args([
            "--server",
            &url,
            "redeploy",
            "web",
            "--wait",
            "--wait-timeout",
            "5s",
            "--json",
        ]),
        0,
    );
    assert!(events.contains("\"event\":\"completed\""));
    let denied = run(
        slip(&dir).args(["--server", &url, "secrets", "check", "denied", "--json"]),
        3,
    );
    assert!(serde_json::from_str::<Value>(&denied).unwrap()["remedy"].is_string());
    fs::write(
        dir.join("slip.toml"),
        "[app]\nname='local'\n[secrets]\nprovider='local'\nrequired=['DB']",
    )
    .unwrap();
    run(
        slip(&dir)
            .env("DB", "private-local")
            .args(["--server", &url, "secrets", "check", "--json"]),
        1,
    );
    let doctor = slip(&dir)
        .args([
            "--server",
            &url,
            "doctor",
            "--check-provider",
            "web",
            "--json",
        ])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert!(
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| { check["name"] == "secrets.provider" && check["status"] == "warn" })
    );
}
