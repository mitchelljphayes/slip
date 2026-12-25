use std::{collections::BTreeMap, process::Stdio, time::Duration};

use reqwest::Url;
use serde::Deserialize;
use tokio::process::Command;

use crate::{SetSecretsResponse, output, resolve_token};

#[derive(clap::Args)]
pub struct SyncArgs {
    app: String,
    #[arg(long, value_parser = ["1password"])]
    provider: String,
    /// 1Password Environment ID (26 characters).
    #[arg(long, value_name = "ID")]
    environment: String,
    /// Exact secret name. Repeat to select multiple keys.
    #[arg(long = "key", required = true, value_name = "KEY")]
    keys: Vec<String>,
    /// Read and validate the selected secrets without contacting slipd.
    #[arg(long)]
    dry_run: bool,
}

impl SyncArgs {
    pub async fn run(mut self, server: Option<&str>, token: Option<String>, json: bool) {
        self.keys.sort();
        self.validate();
        let url = server.map(|server| endpoint(server, &self.app));
        let destination = (!self.dry_run).then(|| {
            let url = url.unwrap_or_else(|| {
                output::fail(
                    output::USAGE,
                    "secret sync requires an explicit --server",
                    "pass --server with a trusted slipd URL or use --dry-run",
                )
            });
            let token = resolve_token(token);
            if token.trim().is_empty() {
                output::fail(output::AUTH, "empty admin token", "set SLIP_TOKEN");
            }
            (url, token)
        });

        let mut secrets = BTreeMap::new();
        for key in &self.keys {
            secrets.insert(key.as_str(), read_secret(&self.environment, key).await);
        }
        if let Some((url, token)) = destination {
            upload(url, &token, secrets, &self.keys).await;
        }
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "app": self.app, "provider": self.provider,
                    "keys": self.keys, "dry_run": self.dry_run,
                })
            );
        } else {
            let action = if self.dry_run { "Would set" } else { "Set" };
            println!("{action} for '{}': {}", self.app, self.keys.join(", "));
        }
    }

    fn validate(&self) {
        if self.app.is_empty()
            || self.app.len() > 63
            || self.app.starts_with('-')
            || self.app.ends_with('-')
            || !self
                .app
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            output::fail(
                output::USAGE,
                "invalid app name",
                "use a registered Slip app name",
            );
        }
        if self.environment.len() != 26
            || !self
                .environment
                .bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
        {
            output::fail(
                output::USAGE,
                "invalid environment ID",
                "copy the Environment ID from 1Password",
            );
        }
        if self.keys.windows(2).any(|pair| pair[0] == pair[1])
            || self.keys.iter().any(|key| {
                key.starts_with("__") || slip_core::secrets::validate_secret_key(key).is_err()
            })
        {
            output::fail(
                output::USAGE,
                "invalid, duplicate or reserved secret key",
                "use unique environment variable names without the __ prefix",
            );
        }
    }
}

fn endpoint(server: &str, app: &str) -> Url {
    let invalid = || -> ! {
        output::fail(
            output::USAGE,
            "unsafe server URL",
            "use HTTPS or loopback HTTP without credentials, query or fragment",
        )
    };
    let mut url = Url::parse(server).unwrap_or_else(|_| invalid());
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        invalid();
    }
    match (url.scheme(), url.host_str()) {
        ("https", Some(_)) | ("http", Some("127.0.0.1" | "[::1]")) => {}
        ("http", Some("localhost")) => url
            .set_host(Some("127.0.0.1"))
            .unwrap_or_else(|_| invalid()),
        _ => invalid(),
    }
    url.set_path(&format!(
        "{}/v1/apps/{app}/secrets",
        url.path().trim_end_matches('/')
    ));
    url
}

#[derive(Deserialize)]
struct Secret {
    name: String,
    value: String,
}

// Never run a helper with provider-controlled loader, PATH or shell variables.
// Only the requested name is read. Neither op diagnostics nor parse errors are safe to print.
async fn read_secret(environment: &str, key: &str) -> String {
    let failed = || -> ! {
        output::fail(
            output::GENERIC,
            &format!("could not read secret '{key}'"),
            "check op supports environment secret get, sign in and verify the key and Environment ID",
        )
    };
    let child = Command::new("op")
        .args([
            "environment",
            "secret",
            "get",
            key,
            "--environment",
            environment,
            "--reveal",
            "--format=json",
        ])
        .env_remove("SLIP_TOKEN")
        .env_remove("SLIP_SECRET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap_or_else(|_| failed());
    let result = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .unwrap_or_else(|_| {
            output::fail(
                output::TIMEOUT,
                "1Password timed out",
                "unlock 1Password and retry",
            )
        })
        .unwrap_or_else(|_| failed());
    if !result.status.success() {
        failed();
    }
    let secret: Secret = serde_json::from_slice(&result.stdout).unwrap_or_else(|_| failed());
    if secret.name != key
        || secret.value.is_empty()
        || secret.value.contains('\0')
        || matches!(
            secret.value.as_str(),
            "<concealed by 1Password>" | "[use --reveal to reveal]"
        )
    {
        failed();
    }
    secret.value
}

async fn upload(url: Url, token: &str, secrets: BTreeMap<&str, String>, keys: &[String]) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| {
            output::fail(
                output::GENERIC,
                "cannot initialize HTTP client",
                "check local TLS configuration",
            )
        });
    let response = client
        .put(url)
        .bearer_auth(token)
        .json(&BTreeMap::from([("secrets", secrets)]))
        .send()
        .await
        .unwrap_or_else(|err| {
            let code = if err.is_timeout() {
                output::TIMEOUT
            } else {
                output::GENERIC
            };
            output::fail(
                code,
                "secret upload failed",
                "check --server, TLS and connectivity before retrying",
            );
        });
    // Never echo a server response, even on rejection or malformed JSON.
    match response.status().as_u16() {
        200 => {}
        401 | 403 => output::fail(output::AUTH, "authorization failed", "check SLIP_TOKEN"),
        404 => output::fail(
            output::NOT_FOUND,
            "app not found",
            "run `slip apply` to register it",
        ),
        _ => output::fail(
            output::GENERIC,
            "secret upload rejected",
            "check --server and app binding conflicts",
        ),
    }
    let unconfirmed = || -> ! {
        output::fail(
            output::GENERIC,
            "secret update unconfirmed",
            "check `slip secrets list` before retrying",
        )
    };
    let mut result: SetSecretsResponse = response.json().await.unwrap_or_else(|_| unconfirmed());
    result.set.sort();
    if result.set != keys {
        unconfirmed();
    }
}
