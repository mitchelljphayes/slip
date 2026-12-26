use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::Deserialize;
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

const CREDENTIAL_ERROR: &str = "check the systemd op-service-account-token credential";
const READ_ERROR: &str = "could not read 1Password secrets; check op and Environment access";
const INVALID: &str = "invalid 1Password response; check Environment names and values";
const MAX_OUTPUT: u64 = 1024 * 1024;

pub(crate) fn valid_key(key: &str) -> bool {
    crate::secrets::validate_secret_key(key).is_ok()
        && !key.starts_with("__")
        && !matches!(key, "OP_SERVICE_ACCOUNT_TOKEN" | "SLIP_TOKEN")
}

struct ConfigDir(PathBuf);

impl ConfigDir {
    fn create() -> Result<Self, &'static str> {
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| READ_ERROR)?;
        let path = std::env::temp_dir().join(format!("slip-op-{}", hex::encode(nonce)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| READ_ERROR)?;
        Ok(Self(path))
    }
}

impl Drop for ConfigDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) async fn read(
    environment: &str,
    keys: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(CREDENTIAL_ERROR)?;
    let directory = Path::new(&directory);
    if !directory.is_absolute() {
        return Err(CREDENTIAL_ERROR.into());
    }
    read_from(
        Path::new("/usr/bin/op"),
        directory,
        environment,
        keys,
        Duration::from_secs(30),
    )
    .await
}

async fn read_from(
    op: &Path,
    directory: &Path,
    environment: &str,
    keys: &[String],
    deadline: Duration,
) -> Result<BTreeMap<String, String>, String> {
    let output = timeout(deadline, async {
        let file = tokio::fs::File::open(directory.join("op-service-account-token"))
            .await
            .map_err(|_| CREDENTIAL_ERROR)?;
        let mut token = String::new();
        file.take(16385)
            .read_to_string(&mut token)
            .await
            .map_err(|_| CREDENTIAL_ERROR)?;
        if token.len() > 16384
            || token.trim().is_empty()
            || token.trim().contains(['\0', '\r', '\n'])
        {
            return Err(CREDENTIAL_ERROR);
        }

        let config = ConfigDir::create()?;
        let mut child = Command::new(op)
            .args([
                "environment",
                "secret",
                "list",
                environment,
                "--reveal",
                "--format=json",
            ])
            .env_clear()
            .env("OP_CONFIG_DIR", &config.0)
            .env("OP_CACHE", "false")
            .env("OP_SERVICE_ACCOUNT_TOKEN", token.trim())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| READ_ERROR)?;
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .ok_or(READ_ERROR)?
            .take(MAX_OUTPUT + 1)
            .read_to_end(&mut output)
            .await
            .map_err(|_| READ_ERROR)?;
        if output.len() as u64 > MAX_OUTPUT {
            return Err("1Password output exceeds 1 MiB; reduce the Environment size");
        }
        if !child.wait().await.map_err(|_| READ_ERROR)?.success() {
            return Err(READ_ERROR);
        }
        Ok(output)
    })
    .await
    .map_err(|_| "1Password timed out; check connectivity and retry")??;
    select(&output, keys)
}

#[derive(Deserialize)]
struct Secret {
    name: String,
    value: String,
}

fn select(output: &[u8], keys: &[String]) -> Result<BTreeMap<String, String>, String> {
    let rows: Vec<Secret> = serde_json::from_slice(output).map_err(|_| INVALID)?;
    let mut secrets = BTreeMap::new();
    for Secret { name, value } in rows {
        if !valid_key(&name)
            || (name == "SLIP_SECRET" && keys.is_empty())
            || value.is_empty()
            || value.contains('\0')
            || matches!(
                value.as_str(),
                "<concealed by 1Password>" | "[use --reveal to reveal]"
            )
            || secrets.insert(name, value).is_some()
        {
            return Err(INVALID.into());
        }
    }
    if secrets.is_empty() {
        return Err(INVALID.into());
    }
    if keys.is_empty() {
        return Ok(secrets);
    }
    keys.iter()
        .map(|key| {
            secrets
                .remove(key)
                .map(|value| (key.clone(), value))
                .ok_or_else(|| "check for missing or duplicate requested 1Password keys".into())
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    async fn run(
        body: &str,
        token: Option<&str>,
        keys: &[String],
        deadline: Duration,
    ) -> Result<BTreeMap<String, String>, String> {
        let dir = tempfile::tempdir().unwrap();
        if let Some(token) = token {
            fs::write(dir.path().join("op-service-account-token"), token).unwrap();
        }
        let op = dir.path().join("op");
        fs::write(&op, format!("#!/bin/sh\nset -e\n{body}\n")).unwrap();
        fs::set_permissions(&op, fs::Permissions::from_mode(0o700)).unwrap();
        read_from(
            &op,
            dir.path(),
            "6ijsqfxvdxlwjcpsx7yrzs3tka",
            keys,
            deadline,
        )
        .await
    }

    const LIMIT: Duration = Duration::from_secs(5);
    const LIST: &str = r#"
        test "$#" = 6
        test "$*" = 'environment secret list 6ijsqfxvdxlwjcpsx7yrzs3tka --reveal --format=json'
        test "$OP_SERVICE_ACCOUNT_TOKEN" = private
        test "$OP_CACHE" = false
        test -z "${HOME+x}"
        test -d "$OP_CONFIG_DIR"
        test -w "$OP_CONFIG_DIR"
        test -z "${CARGO_MANIFEST_DIR+x}${SLIP_TOKEN+x}${SLIP_SECRET+x}${CREDENTIALS_DIRECTORY+x}"
        printf '%s' '[{"name":"A","value":"first\nsecond\n","concealed":true},{"name":"B","value":"b"}]'
    "#;

    #[tokio::test]
    async fn isolates_token_and_preserves_revealed_values() {
        let all = run(LIST, Some("private\n"), &[], LIMIT).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all["A"], "first\nsecond\n");
        let selected = run(LIST, Some("private"), &["B".into()], LIMIT)
            .await
            .unwrap();
        assert_eq!(selected, BTreeMap::from([("B".into(), "b".into())]));
        assert!(
            run(LIST, Some("private"), &["C".into()], LIMIT)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn fails_closed_without_disclosing_diagnostics() {
        for token in [None, Some("\n"), Some("private\nother")] {
            assert_eq!(
                run("exit 0", token, &[], LIMIT).await.unwrap_err(),
                CREDENTIAL_ERROR
            );
        }
        for body in [
            "echo \"$OP_SERVICE_ACCOUNT_TOKEN\" >&2; echo private; exit 1",
            "echo private",
            r#"echo '[{"name":"A","value":"private"},{"name":"A","value":"other"}]'"#,
        ] {
            let error = run(body, Some("private"), &[], LIMIT).await.unwrap_err();
            assert!(!error.contains("private"));
        }
    }

    #[tokio::test]
    async fn bounds_runtime_and_stdout() {
        let error = run(
            "exec /bin/sleep 10",
            Some("token"),
            &[],
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(error.contains("timed out"));
        let error = run("exec /usr/bin/yes", Some("token"), &[], LIMIT)
            .await
            .unwrap_err();
        assert!(error.contains("exceeds"));
    }

    #[test]
    fn legacy_slip_secret_requires_explicit_selection() {
        let output = br#"[{"name":"SLIP_SECRET","value":"legacy"},{"name":"A","value":"a"}]"#;
        assert!(valid_key("SLIP_SECRET"));
        assert!(select(output, &[]).is_err());
        assert_eq!(
            select(output, &["A".into()]).unwrap(),
            BTreeMap::from([("A".into(), "a".into())])
        );
        assert_eq!(
            select(output, &["SLIP_SECRET".into()]).unwrap()["SLIP_SECRET"],
            "legacy"
        );
    }

    #[test]
    fn rejects_invalid_rows_even_outside_selection() {
        assert!(select(b"[]", &[]).is_err());
        for row in [
            r#"{"name":"B"}"#,
            r#"{"name":"B","value":""}"#,
            r#"{"name":"B","value":"a\u0000b"}"#,
            r#"{"name":"B","value":"[use --reveal to reveal]"}"#,
            r#"{"name":"B","value":"<concealed by 1Password>"}"#,
            r#"{"name":"bad-key","value":"x"}"#,
            r#"{"name":"__deploy_key","value":"x"}"#,
            r#"{"name":"OP_SERVICE_ACCOUNT_TOKEN","value":"x"}"#,
            r#"{"name":"SLIP_TOKEN","value":"x"}"#,
        ] {
            let output = format!(r#"[{{"name":"A","value":"a"}},{row}]"#);
            assert!(select(output.as_bytes(), &["A".into()]).is_err());
        }
    }
}
