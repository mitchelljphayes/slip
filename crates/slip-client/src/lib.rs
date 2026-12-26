//! HTTP clients for Slip management and lifecycle operations.

use anyhow::Context as _;
use reqwest::{Client, RequestBuilder, Url};
use serde::de::DeserializeOwned;
use slip_protocol::{
    CheckSecretsRequest, CheckSecretsResponse, DeployResponse, SetSecretsRequest,
    SetSecretsResponse,
};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("invalid app name")]
    InvalidApp,
    #[error("unsafe server URL")]
    UnsafeServer,
    #[error("cannot initialize HTTP client")]
    Initialization,
    #[error("request timed out")]
    Timeout,
    #[error("slipd request failed")]
    Transport,
    #[error("invalid slipd response")]
    InvalidResponse,
    #[error("slipd rejected request ({0})")]
    Rejected(u16),
}

pub fn valid_app(app: &str) -> bool {
    !app.is_empty()
        && app.len() <= 63
        && !app.starts_with('-')
        && !app.ends_with('-')
        && app
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub struct AppClient {
    base: Url,
    http: Client,
}

impl AppClient {
    pub fn new(server: &str, app: &str) -> Result<Self, ClientError> {
        if !valid_app(app) {
            return Err(ClientError::InvalidApp);
        }
        let mut base = Url::parse(server).map_err(|_| ClientError::UnsafeServer)?;
        if !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(ClientError::UnsafeServer);
        }
        match (base.scheme(), base.host_str()) {
            ("https", Some(_)) | ("http", Some("127.0.0.1" | "[::1]")) => {}
            ("http", Some("localhost")) => base
                .set_host(Some("127.0.0.1"))
                .map_err(|_| ClientError::UnsafeServer)?,
            _ => return Err(ClientError::UnsafeServer),
        }
        base.set_path(&format!(
            "{}/v1/apps/{app}",
            base.path().trim_end_matches('/')
        ));
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|_| ClientError::Initialization)?;
        Ok(Self { base, http })
    }

    pub fn http(&self) -> &Client {
        &self.http
    }

    pub async fn check_secrets(
        &self,
        token: &str,
        body: &CheckSecretsRequest,
    ) -> Result<CheckSecretsResponse, ClientError> {
        let request = self
            .http
            .post(format!("{}/secrets/check", self.base))
            .json(body);
        send(request, token, 200..=299).await
    }

    pub async fn redeploy(&self, token: &str) -> Result<DeployResponse, ClientError> {
        send(
            self.http.post(format!("{}/redeploy", self.base)),
            token,
            200..=299,
        )
        .await
    }

    pub async fn set_secrets(
        &self,
        token: &str,
        body: &SetSecretsRequest,
    ) -> Result<SetSecretsResponse, ClientError> {
        let request = self.http.put(format!("{}/secrets", self.base)).json(body);
        send(request, token, 200..=200).await
    }
}

// Never propagate secrets, response bodies or provider diagnostics in errors.
async fn send<T: DeserializeOwned>(
    request: RequestBuilder,
    token: &str,
    accepted: std::ops::RangeInclusive<u16>,
) -> Result<T, ClientError> {
    let response = request.bearer_auth(token).send().await.map_err(|err| {
        if err.is_timeout() {
            ClientError::Timeout
        } else {
            ClientError::Transport
        }
    })?;
    if !accepted.contains(&response.status().as_u16()) {
        return Err(ClientError::Rejected(response.status().as_u16()));
    }
    response
        .json()
        .await
        .map_err(|_| ClientError::InvalidResponse)
}

pub fn create_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("failed to create HTTP client")
}

/// Limit connection time without cutting off a running log stream.
pub fn create_streaming_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("failed to create streaming HTTP client")
}

pub async fn api_request(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &str,
    token: &str,
    body: Option<&serde_json::Value>,
) -> Result<reqwest::Response, anyhow::Error> {
    let mut req = client
        .request(method, url)
        .header("Authorization", format!("Bearer {token}"));

    if let Some(b) = body {
        req = req.json(b);
    }

    let resp = req.send().await.context("HTTP request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!("API error ({}): {}", status, text);
    }

    Ok(resp)
}
