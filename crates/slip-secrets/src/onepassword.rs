use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::Deserialize;
use slip_config::{EnvironmentBinding, secret_spec::valid_key};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

const DEFAULT_CREDENTIAL: &str = "op-service-account-token";
const CREDENTIAL_ERROR: &str = "check the systemd LoadCredential for this 1Password binding";
const READ_ERROR: &str = "could not read 1Password secrets; check op and Environment access";
const INVALID: &str = "invalid 1Password response; check Environment names and values";
const MAX_OUTPUT: u64 = 1024 * 1024;

/// Check access without returning secret contents or changing app state.
pub async fn check_access(binding: &EnvironmentBinding) -> Result<usize, String> {
    fetch(binding, Mode::Read).await.map(|(map, _)| map.len())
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

pub(crate) async fn snapshot(
    binding: &EnvironmentBinding,
) -> Result<(BTreeMap<String, String>, Option<u64>), String> {
    fetch(binding, Mode::Snapshot).await
}

enum Mode {
    Read,
    Snapshot,
}

async fn fetch(
    binding: &EnvironmentBinding,
    mode: Mode,
) -> Result<(BTreeMap<String, String>, Option<u64>), String> {
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(CREDENTIAL_ERROR)?;
    let directory = Path::new(&directory);
    if !directory.is_absolute() {
        return Err(CREDENTIAL_ERROR.into());
    }
    read_from(
        Path::new("/usr/bin/op"),
        directory,
        binding,
        mode,
        Duration::from_secs(30),
    )
    .await
}

async fn read_from(
    op: &Path,
    directory: &Path,
    binding: &EnvironmentBinding,
    mode: Mode,
    deadline: Duration,
) -> Result<(BTreeMap<String, String>, Option<u64>), String> {
    binding.validate().map_err(|e| e.to_string())?;
    let environment = binding.environment.as_str();
    let keys = &binding.keys;
    let credential = binding.credential.as_deref().unwrap_or(DEFAULT_CREDENTIAL);
    timeout(deadline, async {
        let file = tokio::fs::File::open(directory.join(credential))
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
            return Err(CREDENTIAL_ERROR.into());
        }

        let config = ConfigDir::create()?;
        let client = Client {
            op,
            config,
            token: token.trim(),
        };
        let before = match mode {
            Mode::Read => None,
            Mode::Snapshot => client.version(environment).await?,
        };
        let output = client
            .run(&[
                "environment",
                "secret",
                "list",
                environment,
                "--reveal",
                "--format=json",
            ])
            .await?
            .ok_or(READ_ERROR)?;
        match mode {
            Mode::Read => Ok((select(&output, keys)?, None)),
            Mode::Snapshot => {
                let after = client.version(environment).await?;
                if let (Some(a), Some(b)) = (before, after)
                    && a != b
                {
                    return Err("1Password Environment changed while reading secrets; retry".into());
                }
                let mut values = parse(&output, keys)?;
                if !keys.is_empty() {
                    values.retain(|name, _| keys.contains(name));
                }
                Ok((values, before.and(after)))
            }
        }
    })
    .await
    .map_err(|_| "1Password timed out; check connectivity and retry")?
}

struct Client<'a> {
    op: &'a Path,
    config: ConfigDir,
    token: &'a str,
}

impl Client<'_> {
    async fn version(&self, environment: &str) -> Result<Option<u64>, &'static str> {
        #[derive(Deserialize)]
        struct Metadata {
            id: String,
            #[serde(alias = "contentVersion")]
            content_version: u64,
        }

        let Some(output) = self
            .run(&["environment", "get", environment, "--format=json"])
            .await?
        else {
            return Ok(None);
        };
        let metadata: Metadata = serde_json::from_slice(&output).map_err(|_| INVALID)?;
        if metadata.id != environment {
            return Err(INVALID);
        }
        Ok(Some(metadata.content_version))
    }

    async fn run(&self, args: &[&str]) -> Result<Option<Vec<u8>>, &'static str> {
        let mut child = Command::new(self.op)
            .args(args)
            .env_clear()
            .env("OP_CONFIG_DIR", &self.config.0)
            .env("OP_CACHE", "false")
            .env("OP_SERVICE_ACCOUNT_TOKEN", self.token)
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
        let status = child.wait().await.map_err(|_| READ_ERROR)?;
        Ok(status.success().then_some(output))
    }
}

#[derive(Deserialize)]
struct Secret {
    name: String,
    value: String,
}

fn parse(output: &[u8], keys: &[String]) -> Result<BTreeMap<String, String>, String> {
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
    Ok(secrets)
}

fn select(output: &[u8], keys: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut secrets = parse(output, keys)?;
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
        fake_op(body, token, keys, Mode::Read, deadline)
            .await
            .map(|(values, _)| values)
    }

    async fn fake_op(
        body: &str,
        token: Option<&str>,
        keys: &[String],
        mode: Mode,
        deadline: Duration,
    ) -> Result<(BTreeMap<String, String>, Option<u64>), String> {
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
            &EnvironmentBinding {
                environment: "6ijsqfxvdxlwjcpsx7yrzs3tka".into(),
                alias: None,
                keys: keys.to_vec(),
                credential: None,
            },
            mode,
            deadline,
        )
        .await
    }

    const LIMIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn explicit_credential_is_required_for_checks_and_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let op = dir.path().join("op");
        let script = format!(
            r#"#!/bin/sh
            set -e
            test "$OP_SERVICE_ACCOUNT_TOKEN" = private
            if test "$2" = get; then
                printf '{{"id":"%s","content_version":7}}' "$3"
                exit 0
            fi
            {LIST}
        "#
        );
        fs::write(&op, script).unwrap();
        fs::set_permissions(&op, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join(DEFAULT_CREDENTIAL), "shared").unwrap();
        let binding = EnvironmentBinding {
            environment: "6ijsqfxvdxlwjcpsx7yrzs3tka".into(),
            alias: None,
            keys: vec!["B".into()],
            credential: Some("op-web".into()),
        };
        for mode in [Mode::Read, Mode::Snapshot] {
            assert_eq!(
                read_from(&op, dir.path(), &binding, mode, LIMIT)
                    .await
                    .unwrap_err(),
                CREDENTIAL_ERROR
            );
        }
        fs::write(dir.path().join("op-web"), "private").unwrap();
        for (mode, expected) in [(Mode::Read, None), (Mode::Snapshot, Some(7))] {
            let (values, version) = read_from(&op, dir.path(), &binding, mode, LIMIT)
                .await
                .unwrap();
            assert_eq!(values["B"], "b");
            assert_eq!(version, expected);
        }
    }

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
    async fn snapshot_checks_versions_around_one_list_and_allows_missing_keys() {
        let body = format!(
            r#"
            test "$OP_SERVICE_ACCOUNT_TOKEN" = private
            test "$OP_CACHE" = false
            test -z "${{HOME+x}}${{CREDENTIALS_DIRECTORY+x}}"
            if test "$2" = get; then
                test "$*" = 'environment get 6ijsqfxvdxlwjcpsx7yrzs3tka --format=json'
                if test -f "$OP_CONFIG_DIR/listed"; then
                    printf '{{"id":"%s","contentVersion":42}}' "$3"
                else
                    touch "$OP_CONFIG_DIR/before"
                    printf '{{"id":"%s","content_version":42}}' "$3"
                fi
                exit 0
            fi
            test -f "$OP_CONFIG_DIR/before"
            test ! -f "$OP_CONFIG_DIR/listed"
            touch "$OP_CONFIG_DIR/listed"
            {LIST}
        "#
        );
        let keys = ["B".into(), "C".into()];
        let (values, version) = fake_op(&body, Some("private"), &keys, Mode::Snapshot, LIMIT)
            .await
            .unwrap();
        assert_eq!(values, BTreeMap::from([("B".into(), "b".into())]));
        assert_eq!(version, Some(42));

        let changed = body.replace("contentVersion\":42", "contentVersion\":43");
        let error = fake_op(&changed, Some("private"), &keys, Mode::Snapshot, LIMIT)
            .await
            .unwrap_err();
        assert!(error.contains("changed"));
    }

    #[tokio::test]
    async fn snapshot_rejects_invalid_metadata() {
        for metadata in [
            r#"{"id":"wrong","content_version":1}"#,
            r#"{"id":"6ijsqfxvdxlwjcpsx7yrzs3tka","content_version":-1}"#,
            r#"{"id":"6ijsqfxvdxlwjcpsx7yrzs3tka"}"#,
            "private",
        ] {
            let body = format!(r#"if test "$2" = get; then echo '{metadata}'; else echo '[]'; fi"#);
            assert_eq!(
                fake_op(&body, Some("private"), &[], Mode::Snapshot, LIMIT)
                    .await
                    .unwrap_err(),
                INVALID
            );
        }
    }

    #[tokio::test]
    async fn snapshot_without_metadata_accepts_empty_lists_and_requires_explicit_slip_secret() {
        let empty = r#"if test "$2" = get; then exit 1; fi; echo '[]'"#;
        let keys = ["SLIP_SECRET".into()];
        assert_eq!(
            fake_op(empty, Some("private"), &keys, Mode::Snapshot, LIMIT)
                .await
                .unwrap(),
            (BTreeMap::new(), None)
        );
        let legacy = empty.replace("[]", r#"[{"name":"SLIP_SECRET","value":"legacy"}]"#);
        assert!(
            fake_op(&legacy, Some("private"), &[], Mode::Snapshot, LIMIT)
                .await
                .is_err()
        );
        let (values, version) = fake_op(&legacy, Some("private"), &keys, Mode::Snapshot, LIMIT)
            .await
            .unwrap();
        assert_eq!(values["SLIP_SECRET"], "legacy");
        assert_eq!(version, None);
    }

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
