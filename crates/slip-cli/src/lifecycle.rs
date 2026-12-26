use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::Duration,
};

use serde::Deserialize;
use slip_client::{AppClient, ClientError};
use slip_config::secret_spec::SecretSpec;
use slip_doctor::doctor::{CheckStatus, VerificationCheck};
use slip_protocol::{CheckSecretsRequest, CheckSecretsResponse as Report};
use tokio::io::AsyncReadExt;

use crate::output;

type Values = BTreeMap<String, String>;

#[derive(Default, Deserialize)]
struct Manifest {
    app: Option<App>,
    remote: Option<slip_config::RemoteConfig>,
    secrets: Option<SecretSpec>,
}

#[derive(Deserialize)]
struct App {
    name: String,
}

fn manifest() -> Manifest {
    let invalid = || -> ! {
        output::fail(
            output::USAGE,
            "cannot read slip.toml",
            "check file access, TOML syntax and [secrets] fields",
        )
    };
    let text = match std::fs::read_to_string("slip.toml") {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Manifest::default(),
        Err(_) => invalid(),
    };
    let config: Manifest = toml::from_str(&text).unwrap_or_else(|_| invalid());
    if let Some(spec) = &config.secrets
        && let Err(remedy) = spec.validate()
    {
        output::fail(output::USAGE, "invalid [secrets]", &remedy);
    }
    config
}

fn summary(report: &Report) -> String {
    let mut text = format!(
        "{}: {} required, {} optional; drift: {}",
        report.provider,
        report.required.len(),
        report.optional.len(),
        report.drift
    );
    if !report.missing_required.is_empty() {
        text.push_str(&format!(
            "; missing required: {}",
            report.missing_required.join(", ")
        ));
    }
    if !report.missing_optional.is_empty() {
        text.push_str(&format!(
            "; missing optional: {}",
            report.missing_optional.join(", ")
        ));
    }
    text
}

fn protected(key: &str) -> bool {
    key.starts_with("SLIP_") || key.starts_with("OP_")
}

fn unsafe_target(key: &str) -> bool {
    let key = key.to_ascii_uppercase();
    protected(&key)
        || [
            "LD_",
            "DYLD_",
            "BASH_",
            "PYTHON",
            "PERL",
            "RUBY",
            "GIT_",
            "NODE_",
            "BUNDLE_",
            "NPM_CONFIG_",
            "CARGO_",
            "RUSTC_",
            "BUN_",
            "LUA_",
            "PHP_",
            "JAVA_",
            "JDK_",
        ]
        .iter()
        .any(|prefix| key.starts_with(prefix))
        || matches!(
            key.as_str(),
            "PATH"
                | "HOME"
                | "SHELL"
                | "ENV"
                | "IFS"
                | "CDPATH"
                | "FPATH"
                | "ZDOTDIR"
                | "GCONV_PATH"
                | "LOCPATH"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "PS4"
                | "PROMPT_COMMAND"
                | "TERMINFO"
                | "CLASSPATH"
                | "_JAVA_OPTIONS"
                | "RUSTC"
                | "RUSTDOC"
                | "RUSTFLAGS"
                | "GEM_HOME"
                | "GEM_PATH"
                | "PHPRC"
                | "OPENSSL_CONF"
                | "XDG_CONFIG_HOME"
        )
}

#[derive(Deserialize)]
struct Row {
    name: String,
    value: String,
}

async fn personal_values(environment: &str) -> Values {
    let failed = || -> ! {
        output::fail(
            output::GENERIC,
            "cannot read 1Password development secrets",
            "sign in with your personal account, verify the Environment and use op with environment secret list support",
        )
    };
    let read = async {
        let mut child = tokio::process::Command::new("op")
            .args([
                "environment",
                "secret",
                "list",
                environment,
                "--reveal",
                "--format=json",
            ])
            .env_remove("SLIP_TOKEN")
            .env_remove("SLIP_SECRET")
            .env_remove("SLIP_ADMIN_SECRET")
            .env_remove("SLIP_DEPLOY_SECRET")
            .env_remove("OP_SERVICE_ACCOUNT_TOKEN")
            .env_remove("OP_CONNECT_HOST")
            .env_remove("OP_CONNECT_TOKEN")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut bytes = Vec::new();
        const LIMIT: u64 = 1024 * 1024;
        let mut stdout = child.stdout.take().expect("piped stdout").take(LIMIT + 1);
        if stdout.read_to_end(&mut bytes).await? as u64 > LIMIT || !child.wait().await?.success() {
            return Err(std::io::Error::other("invalid op response"));
        }
        Ok(bytes)
    };
    let bytes = tokio::time::timeout(Duration::from_secs(60), read)
        .await
        .unwrap_or_else(|_| {
            output::fail(
                output::TIMEOUT,
                "1Password timed out",
                "unlock 1Password and retry",
            )
        })
        .unwrap_or_else(|_| failed());
    let rows: Vec<Row> = serde_json::from_slice(&bytes).unwrap_or_else(|_| failed());
    let mut values = Values::new();
    for Row { name, value } in rows {
        if value.contains('\0')
            || matches!(
                value.as_str(),
                "<concealed by 1Password>" | "[use --reveal to reveal]"
            )
            || values.insert(name, value).is_some()
        {
            failed();
        }
    }
    values
}

async fn development(
    spec: Option<&SecretSpec>,
    environment: Option<String>,
) -> (&SecretSpec, Values) {
    let spec = spec.unwrap_or_else(|| {
        output::fail(
            output::USAGE,
            "missing [secrets]",
            "declare a local or 1password provider and keys in slip.toml",
        )
    });
    let targets = spec.required.iter().chain(&spec.optional);
    for key in targets.clone() {
        if unsafe_target(key) || protected(spec.source(key)) {
            output::fail(
                output::USAGE,
                "unsafe development secret",
                "remove credential and process control variables from [secrets] and use application-specific names",
            );
        }
    }
    let mut values = if spec.provider == "local" {
        if environment.is_some() {
            output::fail(
                output::USAGE,
                "local secrets use inherited variables",
                "omit --environment",
            );
        }
        targets
            .filter_map(|key| {
                let source = spec.source(key);
                env::var(source)
                    .ok()
                    .map(|value| (source.to_owned(), value))
            })
            .collect()
    } else {
        let name = environment
            .filter(|name| {
                !name.starts_with('-') && spec.environment("development") == Some(name.as_str())
            })
            .unwrap_or_else(|| {
                output::fail(
                    output::USAGE,
                    "unconfirmed development Environment",
                    "pass --environment with the exact development name or ID declared in slip.toml",
                )
            });
        personal_values(&name).await
    };
    values.retain(|_, value| !value.is_empty());
    (spec, values)
}

pub async fn run(environment: Option<String>, command: Vec<OsString>) -> ! {
    let config = manifest();
    let (spec, values) = development(config.secrets.as_ref(), environment).await;
    let selected = spec.select(&values).unwrap_or_else(|remedy| {
        output::fail(output::GENERIC, "missing development secrets", &remedy)
    });
    let mut child = Command::new(&command[0]);
    for (name, _) in env::vars_os() {
        if protected(&name.to_string_lossy()) {
            child.env_remove(name);
        }
    }
    for key in &spec.optional {
        child.env_remove(key);
    }
    child.args(&command[1..]).envs(selected);
    let err = child.exec();
    output::fail(
        output::GENERIC,
        &format!("cannot start command: {err}"),
        "check the executable path and permissions",
    );
}

struct Failure(i32, &'static str, &'static str);

impl Failure {
    fn exit(self, json: bool) -> ! {
        if json {
            println!("{}", serde_json::json!({"error": self.1, "remedy": self.2}));
        }
        output::fail(self.0, self.1, self.2)
    }
}

fn trusted_server(server: Option<&str>) -> &str {
    if server.is_none() && crate::resolve_remote().is_some() {
        output::fail(
            output::USAGE,
            "repository server is unconfirmed",
            "pass --server with a trusted slipd URL",
        );
    }
    server.unwrap_or("http://localhost:7890")
}

fn admin_token(token: Option<&str>) -> Result<String, Failure> {
    token
        .map(str::to_owned)
        .or_else(|| env::var("SLIP_TOKEN").ok())
        .filter(|v| !v.trim().is_empty())
        .ok_or(Failure(
            output::AUTH,
            "no admin token",
            "set SLIP_TOKEN or pass --token",
        ))
}

impl From<ClientError> for Failure {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::InvalidApp => Self(
                output::USAGE,
                "invalid app name",
                "pass a registered Slip app name",
            ),
            ClientError::UnsafeServer => Self(
                output::USAGE,
                "unsafe server URL",
                "use HTTPS or loopback HTTP without credentials, query or fragment",
            ),
            ClientError::Initialization => Self(
                output::GENERIC,
                "cannot initialize HTTP client",
                "check local TLS configuration",
            ),
            ClientError::Timeout | ClientError::Transport => Self(
                if matches!(error, ClientError::Timeout) {
                    output::TIMEOUT
                } else {
                    output::GENERIC
                },
                "slipd request failed",
                "check --server, TLS and connectivity",
            ),
            ClientError::InvalidResponse => Self(
                output::GENERIC,
                "invalid slipd response",
                "check slipd version and app status",
            ),
            ClientError::Rejected(401 | 403) => {
                Self(output::AUTH, "authorization failed", "check SLIP_TOKEN")
            }
            ClientError::Rejected(404) => Self(
                output::NOT_FOUND,
                "app or release not found",
                "run `slip apply` and deploy the app first",
            ),
            ClientError::Rejected(_) => Self(
                output::GENERIC,
                "slipd rejected request",
                "check app status, provider binding and daemon credentials",
            ),
        }
    }
}

pub fn app_client(server: &str, app: &str) -> AppClient {
    AppClient::new(server, app).unwrap_or_else(|err| Failure::from(err).exit(false))
}

async fn production(
    server: &str,
    token: Option<&str>,
    app: &str,
    spec: Option<&SecretSpec>,
) -> Result<Report, Failure> {
    let client = AppClient::new(server, app)?;
    let request = CheckSecretsRequest {
        secrets: spec.cloned(),
    };
    Ok(client.check_secrets(&admin_token(token)?, &request).await?)
}

pub async fn check(
    server: Option<&str>,
    token: Option<String>,
    app: Option<String>,
    local: bool,
    environment: Option<String>,
    json: bool,
) {
    let config = manifest();
    let report = if local {
        let (spec, values) = development(config.secrets.as_ref(), environment).await;
        let missing = |keys: &[String]| {
            keys.iter()
                .filter(|key| !values.contains_key(spec.source(key)))
                .cloned()
                .collect()
        };
        Report {
            provider: spec.provider.clone(),
            required: spec.required.clone(),
            optional: spec.optional.clone(),
            missing_required: missing(&spec.required),
            missing_optional: missing(&spec.optional),
            deployed_version: None,
            available_version: None,
            drift: "untracked".into(),
        }
    } else {
        let app = app
            .or_else(|| config.remote.map(|r| r.app))
            .or_else(|| config.app.map(|a| a.name))
            .unwrap_or_else(|| {
                output::fail(
                    output::USAGE,
                    "no app name",
                    "pass an app or set [app].name in slip.toml",
                )
            });
        production(
            trusted_server(server),
            token.as_deref(),
            &app,
            config.secrets.as_ref(),
        )
        .await
        .unwrap_or_else(|err| err.exit(json))
    };
    if json {
        println!("{}", serde_json::json!(report));
    } else {
        println!("{}", summary(&report));
        if report.drift == "outdated" {
            println!("Run `slip redeploy <app>` to load the latest secrets.");
        }
    }
    if !report.missing_required.is_empty() {
        output::fail(
            output::GENERIC,
            "missing required secrets",
            "set the missing keys in the selected provider and rerun `slip secrets check`",
        );
    }
}

pub async fn diagnose(server: &str, token: Option<&str>, app: &str) -> VerificationCheck {
    let (status, message, remedy) = match production(server, token, app, None).await {
        Err(Failure(_, message, remedy)) => {
            (CheckStatus::Fail, message.into(), Some(remedy.into()))
        }
        Ok(report) if !report.missing_required.is_empty() => (
            CheckStatus::Fail,
            summary(&report),
            Some("Set missing required keys in the production provider".into()),
        ),
        Ok(report) if report.drift == "outdated" => (
            CheckStatus::Warn,
            summary(&report),
            Some(format!("Run `slip redeploy {app}`")),
        ),
        Ok(report) => (CheckStatus::Pass, summary(&report), None),
    };
    VerificationCheck::new(
        "secrets.provider",
        "Production secrets",
        status,
        message,
        remedy,
    )
}

pub async fn redeploy(
    server: Option<&str>,
    token: Option<String>,
    app: &str,
    wait: bool,
    timeout: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let server = trusted_server(server).trim_end_matches('/');
    if let Some(duration) = &timeout
        && crate::parse_duration(duration).is_err()
    {
        output::fail(
            output::USAGE,
            "invalid --wait-timeout",
            "use e.g. 10m or 300s",
        );
    }
    let client = app_client(server, app);
    let token = admin_token(token.as_deref()).unwrap_or_else(|err| err.exit(json));
    let response = client.redeploy(&token).await.unwrap_or_else(|err| {
        match err {
            ClientError::Rejected(409) => Failure(
                output::GENERIC,
                "cannot redeploy the current release",
                "wait for active deploys to finish or use `slip deploy` to start a container or worker",
            ),
            other => Failure::from(other),
        }.exit(json)
    });
    crate::report_deploy(client.http(), server, response, wait, timeout, json).await
}
