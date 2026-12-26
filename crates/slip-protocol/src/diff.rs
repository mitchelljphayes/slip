//! Diff engine for `slip apply` — compares repo config against server state.
//!
//! Computes an RFC 6902 JSON Patch between the pushable subset of a repo
//! `slip.toml` and the server's `AppResponse`, renders human-readable diffs,
//! and builds API payloads for create/update.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::AppResponse;
use slip_config::config::{AppSecurityConfig, ResourceConfig, format_duration};
use slip_config::repo_config::RepoConfig;

// ─── Pushable subset ──────────────────────────────────────────────────────────

/// The canonical shape of fields that can be pushed from repo to server.
///
/// Both sides (repo config and server response) are normalized into this shape
/// before diffing. Fields that exist only on one side (e.g. `app.kind`,
/// `app.manifest`, `routing.container`) are excluded — they are not pushable.
#[derive(Debug, Serialize)]
struct Pushable {
    image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<Vec<String>>,
    domain: Option<String>,
    listen: Option<String>,
    port: Option<u16>,
    health: PushableHealth,
    resources: ResourceConfig,
    security: AppSecurityConfig,
    deploy: PushableDeploy,
    env: BTreeMap<String, String>,
    volumes: Vec<PushableVolume>,
    routes: Vec<PushableRoute>,
    needs: BTreeMap<String, PushableNeed>,
}

#[derive(Debug, Serialize)]
struct PushableHealth {
    path: Option<String>,
    interval_secs: Option<f64>,
    timeout_secs: Option<f64>,
    retries: Option<u32>,
    start_period_secs: Option<f64>,
    /// Canonical string form (e.g. `"200-399"`), or `None` when unset.
    expect_status: Option<String>,
}

#[derive(Debug, Serialize)]
struct PushableDeploy {
    strategy: Option<String>,
    drain_timeout_secs: Option<f64>,
    timeout_secs: Option<f64>,
    hooks: Option<slip_config::config::DeployHooksConfig>,
}

#[derive(Debug, Serialize)]
struct PushableVolume {
    mount_path: String,
    read_only: bool,
}

#[derive(Debug, Serialize)]
struct PushableRoute {
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    listen: Option<String>,
    port: Option<u16>,
}

#[derive(Debug, Serialize)]
struct PushableNeed {
    #[serde(rename = "type")]
    r#type: String,
}

// ─── Normalization ────────────────────────────────────────────────────────────

fn repo_has_route_targets(cfg: &RepoConfig) -> bool {
    !cfg.routing.routes.is_empty()
        && cfg.routing.routes.iter().all(|r| {
            r.kind != "worker"
                && (r.hostname.as_deref().is_some_and(|h| !h.is_empty())
                    || r.listen.as_deref().is_some_and(|l| !l.is_empty()))
        })
}

fn repo_routes_to_json(cfg: &RepoConfig) -> Vec<Value> {
    cfg.routing
        .routes
        .iter()
        .map(|r| {
            let mut obj = serde_json::Map::new();
            if let Some(ref h) = r.hostname
                && !h.is_empty()
            {
                obj.insert("hostname".to_string(), Value::String(h.clone()));
            }
            if let Some(ref l) = r.listen
                && !l.is_empty()
            {
                obj.insert("listen".to_string(), Value::String(l.clone()));
            }
            if let Some(p) = r.port {
                obj.insert("port".to_string(), Value::Number(p.into()));
            }
            Value::Object(obj)
        })
        .collect()
}

fn repo_pushable(cfg: &RepoConfig) -> Pushable {
    let has_route_targets = repo_has_route_targets(cfg);
    let (domain, listen, routes) = if has_route_targets {
        (
            None,
            None,
            cfg.routing
                .routes
                .iter()
                .map(|r| PushableRoute {
                    hostname: r.hostname.as_ref().filter(|h| !h.is_empty()).cloned(),
                    listen: r.listen.as_ref().filter(|l| !l.is_empty()).cloned(),
                    port: r.port,
                })
                .collect(),
        )
    } else {
        (
            cfg.routing
                .domain
                .as_ref()
                .filter(|d| !d.is_empty())
                .cloned(),
            cfg.routing
                .listen
                .as_ref()
                .filter(|l| !l.is_empty())
                .cloned(),
            Vec::new(),
        )
    };

    Pushable {
        image: cfg.app.image.clone(),
        command: cfg.app.command.clone(),
        domain,
        listen,
        port: cfg.routing.port,
        health: PushableHealth {
            path: cfg.health.path.clone(),
            interval_secs: cfg.health.interval.map(|d| d.as_secs_f64()),
            timeout_secs: cfg.health.timeout.map(|d| d.as_secs_f64()),
            retries: cfg.health.retries,
            start_period_secs: cfg.health.start_period.map(|d| d.as_secs_f64()),
            expect_status: cfg
                .health
                .expect_status
                .as_ref()
                .map(slip_config::status_expectation::StatusExpectation::canonical),
        },
        resources: cfg.defaults.resources.clone().unwrap_or_default(),
        security: cfg.security.clone(),
        deploy: PushableDeploy {
            strategy: cfg.deploy.as_ref().and_then(|d| d.strategy.clone()),
            drain_timeout_secs: cfg
                .deploy
                .as_ref()
                .and_then(|d| d.drain_timeout.map(|t| t.as_secs_f64())),
            timeout_secs: cfg
                .deploy
                .as_ref()
                .and_then(|d| d.timeout.map(|t| t.as_secs_f64())),
            hooks: cfg
                .deploy
                .as_ref()
                .and_then(|d| d.hooks.as_ref())
                .filter(|h| h.pre_swap.is_some())
                .cloned(),
        },
        env: cfg
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        volumes: cfg
            .volumes
            .iter()
            .map(|v| PushableVolume {
                mount_path: v.mount_path.clone(),
                read_only: v.read_only,
            })
            .collect(),
        routes,
        needs: cfg
            .needs
            .iter()
            .map(|(alias, need)| {
                (
                    alias.clone(),
                    PushableNeed {
                        r#type: need.r#type.as_str().to_string(),
                    },
                )
            })
            .collect(),
    }
}

fn server_pushable(resp: &AppResponse) -> Pushable {
    // Normalize domain/listen/port defaults: "" and 0 mean "unset"
    let port = if resp.port == 0 {
        None
    } else {
        Some(resp.port)
    };
    let domain = if resp.domain.is_empty() {
        None
    } else {
        Some(resp.domain.clone())
    };
    let listen = resp.listen.as_ref().filter(|l| !l.is_empty()).cloned();

    Pushable {
        image: Some(resp.image.clone()),
        command: resp.command.clone(),
        domain,
        listen,
        port,
        health: PushableHealth {
            path: resp.health.path.clone(),
            interval_secs: Some(resp.health.interval.as_secs_f64()),
            timeout_secs: Some(resp.health.timeout.as_secs_f64()),
            retries: Some(resp.health.retries),
            start_period_secs: Some(resp.health.start_period.as_secs_f64()),
            expect_status: resp
                .health
                .expect_status
                .as_ref()
                .map(slip_config::status_expectation::StatusExpectation::canonical),
        },
        resources: resp.resources.clone(),
        security: resp.security.clone(),
        deploy: PushableDeploy {
            strategy: Some(resp.deploy.strategy.clone()),
            drain_timeout_secs: Some(resp.deploy.drain_timeout.as_secs_f64()),
            timeout_secs: resp.deploy.timeout.map(|t| t.as_secs_f64()),
            hooks: resp
                .deploy
                .hooks
                .as_ref()
                .filter(|h| h.pre_swap.is_some())
                .cloned(),
        },
        env: resp
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        volumes: resp
            .volumes
            .iter()
            .map(|v| PushableVolume {
                mount_path: v.mount_path.clone(),
                read_only: v.read_only,
            })
            .collect(),
        routes: resp
            .routes
            .iter()
            .map(|r| PushableRoute {
                hostname: r.hostname.as_ref().filter(|h| !h.is_empty()).cloned(),
                listen: r.listen.as_ref().filter(|l| !l.is_empty()).cloned(),
                port: r.port,
            })
            .collect(),
        needs: resp
            .needs
            .iter()
            .map(|(alias, need)| {
                (
                    alias.clone(),
                    PushableNeed {
                        r#type: need.r#type.as_str().to_string(),
                    },
                )
            })
            .collect(),
    }
}

/// Normalize the server pushable to match repo semantics: when the repo has
/// `None` for a field, set the server side to `None` too (so it doesn't show
/// as a diff — the repo is saying "use server defaults").
///
/// Fields the repo doesn't specify are left as-is on the server (not managed by apply).
fn normalize_server_to_repo(repo: &Pushable, server: &mut Pushable) {
    // Image: if repo has None, server should also be None (unmanaged)
    if repo.image.is_none() {
        server.image = None;
    }
    // Routing targets (domain / listen / routes): if the repo specifies NONE of
    // them, server-side routing is unmanaged (preserve without diffing). When
    // the repo DOES specify any routing target, leave the server's routing
    // fields intact so switching domain <-> listen or single <-> multi-route
    // diffs cleanly.
    let repo_manages_routing =
        repo.domain.is_some() || repo.listen.is_some() || !repo.routes.is_empty();
    if !repo_manages_routing {
        server.domain = None;
        server.listen = None;
        server.routes.clear();
    }
    // Port: if repo has None, server should also be None (no diff)
    if repo.port.is_none() {
        server.port = None;
    }
    // Health: if repo has None, server should also be None (no diff)
    if repo.health.path.is_none() {
        server.health.path = None;
    }
    if repo.health.interval_secs.is_none() {
        server.health.interval_secs = None;
    }
    if repo.health.timeout_secs.is_none() {
        server.health.timeout_secs = None;
    }
    if repo.health.retries.is_none() {
        server.health.retries = None;
    }
    if repo.health.start_period_secs.is_none() {
        server.health.start_period_secs = None;
    }
    if repo.health.expect_status.is_none() {
        server.health.expect_status = None;
    }
    // Resources: memory and cpus are unmanaged when repo leaves them None.
    // `pids_limit` uses full-replace/explicit-clear semantics (like env/needs)
    // so removals appear in the diff and are never silently wiped.
    if repo.resources.memory.is_none() {
        server.resources.memory = None;
    }
    if repo.resources.cpus.is_none() {
        server.resources.cpus = None;
    }
    // Security and command use full-replace/explicit-clear semantics (like env
    // and needs): the repo is authoritative so removals appear in the diff and
    // an unrelated apply never silently resets them without showing up in the diff.
    // Deploy: if repo has None, server should also be None
    if repo.deploy.strategy.is_none() {
        server.deploy.strategy = None;
    }
    if repo.deploy.drain_timeout_secs.is_none() {
        server.deploy.drain_timeout_secs = None;
    }
    if repo.deploy.timeout_secs.is_none() {
        server.deploy.timeout_secs = None;
    }
    // Deploy hooks: full-replace semantics (like env and needs). Removing
    // [deploy.hooks.pre_swap] from slip.toml must surface as a diff and clear
    // it on the server, never be hidden or silently wiped by an unrelated edit.
    // Needs: full-replace semantics, same as env. The repo's `[needs]` is the
    // desired state; the server's current needs are diffed against it directly.
    // An empty repo `[needs]` produces Remove ops for every server need: that
    // is the signal to clear bindings that were removed from the repo. We do
    // NOT null the server side here (unlike health/resources where repo-None
    // means "unmanaged"), because needs are always fully replaced on apply.
}

// ─── Stable JSON value with sorted keys ───────────────────────────────────────

/// Recursively sort the keys of a `serde_json::Value` for deterministic ordering.
fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<String, Value> =
                m.iter().map(|(k, v)| (k.clone(), sort_value(v))).collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

// ─── ApplyDiff output ────────────────────────────────────────────────────────

/// Stable `--json` diff output envelope.
///
/// Schema: `slip.apply.diff/v1`
///
/// Fields:
/// - `schema`: always `"slip.apply.diff/v1"`
/// - `app`: the app name
/// - `changed`: whether there are changes
/// - `ops`: RFC 6902 patch operations (empty when `changed` is false)
/// - `create`: present and `true` when the app would be created (dry-run only)
/// - `message`: human-readable message (present for create/terminal states)
///
/// Terminal states (after apply):
/// - `status`: `"created"` or `"applied"`
#[derive(Debug, Clone, Serialize)]
pub struct ApplyDiff {
    pub schema: String,
    pub app: String,
    pub changed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ops: Vec<json_patch::PatchOperation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub create: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

impl ApplyDiff {
    /// Return a copy with environment variable values redacted to `"(redacted)"`.
    ///
    /// Replaces the value of any `Add` or `Replace` operation whose path starts
    /// with `/env/` or equals `/env`. The wire PATCH payload is never redacted —
    /// this is for display (human and `--json`) only.
    pub fn redacted(&self) -> Self {
        let redacted_ops: Vec<json_patch::PatchOperation> = self
            .ops
            .iter()
            .map(|op| match op {
                json_patch::PatchOperation::Add(a) => {
                    if a.path.to_string().starts_with("/env/") || a.path == "/env" {
                        json_patch::PatchOperation::Add(json_patch::AddOperation {
                            path: a.path.clone(),
                            value: serde_json::Value::String("(redacted)".to_string()),
                        })
                    } else {
                        op.clone()
                    }
                }
                json_patch::PatchOperation::Replace(r) => {
                    if r.path.to_string().starts_with("/env/") || r.path == "/env" {
                        json_patch::PatchOperation::Replace(json_patch::ReplaceOperation {
                            path: r.path.clone(),
                            value: serde_json::Value::String("(redacted)".to_string()),
                        })
                    } else {
                        op.clone()
                    }
                }
                _ => op.clone(),
            })
            .collect();

        ApplyDiff {
            ops: redacted_ops,
            ..self.clone()
        }
    }
}

// ─── Public API ───────────────────────────────────────────────────────────────

/// Compute the diff between a repo config and the server's current state.
///
/// Returns an `ApplyDiff` with the RFC 6902 operations needed to make the
/// server match the repo. If the two are already identical, `changed` is
/// `false` and `ops` is empty.
pub fn compute_diff(
    repo: &RepoConfig,
    server: &AppResponse,
) -> Result<ApplyDiff, serde_json::Error> {
    let repo_p = repo_pushable(repo);
    let mut server_p = server_pushable(server);

    // Normalize server defaults to None where repo doesn't specify them
    normalize_server_to_repo(&repo_p, &mut server_p);

    let repo_val = sort_value(&serde_json::to_value(&repo_p)?);
    let server_val = sort_value(&serde_json::to_value(&server_p)?);

    let patch = json_patch::diff(&server_val, &repo_val);
    let changed = !patch.0.is_empty();

    Ok(ApplyDiff {
        schema: "slip.apply.diff/v1".to_string(),
        app: repo.app.name.clone(),
        changed,
        ops: patch.0,
        create: None,
        message: None,
        status: None,
    })
}

/// Render a human-readable diff summary.
///
/// Uses `~` for replace, `+` for add, `-` for remove markers with dotted paths.
/// Environment variable values are shown as `(redacted)` unless `redact_env` is
/// `false`. Removed env keys are grouped under a "will remove env vars" header.
///
/// When `redact_env` is true, the diff is redacted first (same as `redacted()`)
/// so both human and `--json` paths use the same redaction logic.
pub fn render_human_diff(diff: &ApplyDiff, redact_env: bool) -> String {
    let effective = if redact_env {
        diff.redacted()
    } else {
        diff.clone()
    };

    if !effective.changed {
        return "no changes — up to date".to_string();
    }

    let mut lines: Vec<String> = Vec::new();
    let mut removed_env: Vec<String> = Vec::new();

    for op in &effective.ops {
        let path = op.path().to_string();
        let is_env = path.starts_with("/env/") || path == "/env";

        match op {
            json_patch::PatchOperation::Add(a) => {
                lines.push(format!("+ {path} = {}", a.value));
            }
            json_patch::PatchOperation::Remove(_) => {
                if is_env {
                    // Extract the env key name from the path
                    if let Some(key) = path.strip_prefix("/env/") {
                        removed_env.push(key.to_string());
                        continue; // Don't add to main lines yet
                    }
                }
                lines.push(format!("- {path}"));
            }
            json_patch::PatchOperation::Replace(r) => {
                lines.push(format!("~ {path} = {}", r.value));
            }
            _ => {
                lines.push(format!("? {path} (unknown operation)"));
            }
        }
    }

    // Group removed env vars
    if !removed_env.is_empty() {
        lines.push(String::new());
        lines.push("will remove env vars (not in slip.toml):".to_string());
        for key in &removed_env {
            lines.push(format!("  - {key}"));
        }
    }

    lines.join("\n")
}

/// Build a PATCH against the observed server state, including PID limit removals.
pub fn build_update_payload_for_server(repo: &RepoConfig, server: &AppResponse) -> Value {
    let mut payload = build_update_payload(repo);
    let current = &server.resources;
    if current.pids_limit.is_some() {
        if payload["resources"].get("pids_limit").is_none() {
            payload["resources"]["pids_limit"] = Value::Null;
        }
    } else if let Some(Value::Object(resources)) = payload.get_mut("resources") {
        // Older servers replace the entire resources object and ignore pids_limit.
        // Carry forward unmanaged siblings when sending a partial update.
        for (key, value) in [("memory", &current.memory), ("cpus", &current.cpus)] {
            if let Some(value) = value {
                resources
                    .entry(key)
                    .or_insert_with(|| Value::String(value.clone()));
            }
        }
    }
    payload
}

/// Build an `UpdateAppRequest` JSON payload from repo config fields.
///
/// Uses full-replace semantics for env, volumes, and routes.
pub fn build_update_payload(repo: &RepoConfig) -> Value {
    let mut payload = serde_json::json!({});

    // Image
    if let Some(ref image) = repo.app.image {
        payload["image"] = Value::String(image.clone());
    }

    // Command (explicit-clear: null clears server command, array sets it)
    payload["command"] =
        serde_json::to_value(&repo.app.command).expect("Option<Vec<String>> is serializable");

    // Routing targets: only sent when explicitly declared in repo config so
    // unrelated updates (e.g. env-only apply) preserve server-configured routes.
    if repo_has_route_targets(repo) {
        payload["routes"] = Value::Array(repo_routes_to_json(repo));
    } else {
        let domain = repo.routing.domain.as_deref().filter(|d| !d.is_empty());
        let listen = repo.routing.listen.as_deref().filter(|l| !l.is_empty());
        if let Some(d) = domain {
            payload["domain"] = Value::String(d.to_string());
        }
        if let Some(l) = listen {
            payload["listen"] = Value::String(l.to_string());
        }
        if domain.is_some() || listen.is_some() {
            // Switching from multi-route to single-route clears server routes.
            payload["routes"] = Value::Array(Vec::new());
        }
    }

    // Port
    if let Some(port) = repo.routing.port {
        payload["port"] = Value::Number(port.into());
    }

    // Health
    let mut health: Option<Value> = None;
    if repo.health.path.is_some()
        || repo.health.interval.is_some()
        || repo.health.timeout.is_some()
        || repo.health.retries.is_some()
        || repo.health.start_period.is_some()
        || repo.health.expect_status.is_some()
    {
        let mut h = serde_json::json!({});
        if let Some(ref path) = repo.health.path {
            h["path"] = Value::String(path.clone());
        }
        if let Some(interval) = repo.health.interval {
            h["interval"] = Value::String(format_duration(&interval));
        }
        if let Some(timeout) = repo.health.timeout {
            h["timeout"] = Value::String(format_duration(&timeout));
        }
        if let Some(retries) = repo.health.retries {
            h["retries"] = Value::Number(retries.into());
        }
        if let Some(start) = repo.health.start_period {
            h["start_period"] = Value::String(format_duration(&start));
        }
        if let Some(ref expect) = repo.health.expect_status {
            h["expect_status"] = Value::String(expect.canonical());
        }
        health = Some(h);
    }
    if let Some(h) = health {
        payload["health"] = h;
    }

    // Even an empty object resets all limits on legacy servers.
    if let Some(ref res) = repo.defaults.resources
        && res != &ResourceConfig::default()
    {
        payload["resources"] = serde_json::to_value(res).expect("ResourceConfig is serializable");
    }

    // Security (full replace: default empty config clears server hardening)
    payload["security"] =
        serde_json::to_value(&repo.security).expect("AppSecurityConfig is serializable");

    // Deploy: always send explicit hooks (full-replace semantics) so removing
    // [deploy.hooks.pre_swap] clears it on the server even when no other
    // [deploy] fields remain in slip.toml.
    let mut dep = serde_json::json!({});
    if let Some(ref d) = repo.deploy {
        if let Some(ref strategy) = d.strategy {
            dep["strategy"] = Value::String(strategy.clone());
        }
        if let Some(dt) = d.drain_timeout {
            dep["drain_timeout"] = Value::String(format_duration(&dt));
        }
        if let Some(t) = d.timeout {
            dep["timeout"] = Value::String(format_duration(&t));
        }
        if let Some(ref hooks) = d.hooks
            && hooks.pre_swap.is_some()
        {
            dep["hooks"] = serde_json::to_value(hooks).expect("DeployHooksConfig serializes");
        } else {
            dep["hooks"] = Value::Null;
        }
    } else {
        dep["hooks"] = Value::Null;
    }
    payload["deploy"] = dep;

    // Env (full replace)
    if !repo.env.is_empty() {
        let env_map: Value = repo
            .env
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        payload["env"] = env_map;
    } else {
        // Send empty map to clear server env
        payload["env"] = Value::Object(Default::default());
    }

    // Volumes (full replace)
    if !repo.volumes.is_empty() {
        let vols: Vec<Value> = repo
            .volumes
            .iter()
            .map(|v| {
                serde_json::json!({
                    "mount_path": v.mount_path,
                    "read_only": v.read_only,
                })
            })
            .collect();
        payload["volumes"] = Value::Array(vols);
    } else {
        payload["volumes"] = Value::Array(Vec::new());
    }

    // Needs (full replace; an empty map clears server needs)
    if !repo.needs.is_empty() {
        let needs_map: Value = repo
            .needs
            .iter()
            .map(|(alias, need)| {
                (
                    alias.clone(),
                    serde_json::json!({ "type": need.r#type.as_str() }),
                )
            })
            .collect();
        payload["needs"] = needs_map;
    } else {
        // Send empty map to clear server needs (full-replace semantics).
        payload["needs"] = Value::Object(Default::default());
    }

    payload
}

/// Build a `CreateAppRequest` JSON payload from repo config fields.
///
/// Returns an error if required fields (`image`, and one of `domain`, `listen`,
/// or `[[routing.routes]]`) are missing or invalid.
pub fn build_create_payload(repo: &RepoConfig) -> Result<Value, String> {
    let image = repo.app.image.as_deref().unwrap_or("");
    let domain = repo.routing.domain.as_deref().filter(|d| !d.is_empty());
    let listen = repo.routing.listen.as_deref().filter(|l| !l.is_empty());
    let has_routes = repo_has_route_targets(repo);

    if image.is_empty() {
        return Err(format!(
            "cannot create app '{}': slip.toml is missing [app] image — \
             add `image = \"ghcr.io/you/{}\"` (and [routing] domain or listen) \
             or register the app first with the API",
            repo.app.name, repo.app.name
        ));
    }
    if domain.is_some() && listen.is_some() {
        return Err(format!(
            "cannot create app '{}': [routing] sets both domain and listen — \
             they are mutually exclusive",
            repo.app.name
        ));
    }
    if let Some(l) = listen {
        slip_config::config::parse_loopback_listen_addr(l).map_err(|e| e.to_string())?;
    }
    if has_routes {
        let mut seen_listen = std::collections::HashSet::new();
        for (i, r) in repo.routing.routes.iter().enumerate() {
            let has_host = r.hostname.as_deref().is_some_and(|h| !h.is_empty());
            let listen_val = r.listen.as_deref().filter(|l| !l.is_empty());
            if has_host && listen_val.is_some() {
                return Err(format!(
                    "cannot create app '{}': routing.routes[{i}] sets both hostname and listen — \
                     they are mutually exclusive",
                    repo.app.name
                ));
            }
            if let Some(l) = listen_val {
                let addr = slip_config::config::parse_loopback_listen_addr(l)
                    .map_err(|e| e.to_string())?;
                if !seen_listen.insert(addr) {
                    return Err(format!(
                        "cannot create app '{}': duplicate routing.routes listen address '{addr}'",
                        repo.app.name
                    ));
                }
            }
        }
    }
    if !has_routes && domain.is_none() && listen.is_none() {
        return Err(format!(
            "cannot create app '{}': slip.toml is missing [routing] domain (or listen / [[routing.routes]]) — \
             add `domain = \"{}.example.com\"` or `listen = \"127.0.0.1:14889\"` under [routing] \
             or register the app first with the API",
            repo.app.name, repo.app.name
        ));
    }

    let mut payload = serde_json::json!({
        "name": repo.app.name,
        "image": image,
    });

    if has_routes {
        payload["routes"] = Value::Array(repo_routes_to_json(repo));
    } else {
        if let Some(d) = domain {
            payload["domain"] = Value::String(d.to_string());
        }
        if let Some(l) = listen {
            payload["listen"] = Value::String(l.to_string());
        }
    }

    if let Some(port) = repo.routing.port {
        payload["port"] = Value::Number(port.into());
    }

    if let Some(ref command) = repo.app.command {
        payload["command"] = serde_json::to_value(command).expect("Vec<String> is serializable");
    }

    // Health
    let mut health: Option<Value> = None;
    if repo.health.path.is_some()
        || repo.health.interval.is_some()
        || repo.health.timeout.is_some()
        || repo.health.retries.is_some()
        || repo.health.start_period.is_some()
        || repo.health.expect_status.is_some()
    {
        let mut h = serde_json::json!({});
        if let Some(ref path) = repo.health.path {
            h["path"] = Value::String(path.clone());
        }
        if let Some(interval) = repo.health.interval {
            h["interval"] = Value::String(format_duration(&interval));
        }
        if let Some(timeout) = repo.health.timeout {
            h["timeout"] = Value::String(format_duration(&timeout));
        }
        if let Some(retries) = repo.health.retries {
            h["retries"] = Value::Number(retries.into());
        }
        if let Some(start) = repo.health.start_period {
            h["start_period"] = Value::String(format_duration(&start));
        }
        if let Some(ref expect) = repo.health.expect_status {
            h["expect_status"] = Value::String(expect.canonical());
        }
        health = Some(h);
    }
    if let Some(h) = health {
        payload["health"] = h;
    }

    // Resources
    if let Some(ref res) = repo.defaults.resources {
        payload["resources"] = serde_json::to_value(res).expect("ResourceConfig is serializable");
    }

    // Security
    if !repo.security.is_empty() {
        payload["security"] =
            serde_json::to_value(&repo.security).expect("AppSecurityConfig is serializable");
    }

    // Deploy
    if let Some(ref d) = repo.deploy {
        let mut dep = serde_json::json!({});
        if let Some(ref strategy) = d.strategy {
            dep["strategy"] = Value::String(strategy.clone());
        }
        if let Some(dt) = d.drain_timeout {
            dep["drain_timeout"] = Value::String(format_duration(&dt));
        }
        if let Some(t) = d.timeout {
            dep["timeout"] = Value::String(format_duration(&t));
        }
        if let Some(ref hooks) = d.hooks
            && hooks.pre_swap.is_some()
        {
            dep["hooks"] = serde_json::to_value(hooks).expect("DeployHooksConfig serializes");
        }
        payload["deploy"] = dep;
    }

    // Env
    if !repo.env.is_empty() {
        let env_map: Value = repo
            .env
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        payload["env"] = env_map;
    }

    // Volumes
    if !repo.volumes.is_empty() {
        let vols: Vec<Value> = repo
            .volumes
            .iter()
            .map(|v| {
                serde_json::json!({
                    "mount_path": v.mount_path,
                    "read_only": v.read_only,
                })
            })
            .collect();
        payload["volumes"] = Value::Array(vols);
    }

    // Needs
    if !repo.needs.is_empty() {
        let needs_map: Value = repo
            .needs
            .iter()
            .map(|(alias, need)| {
                (
                    alias.clone(),
                    serde_json::json!({ "type": need.r#type.as_str() }),
                )
            })
            .collect();
        payload["needs"] = needs_map;
    }

    Ok(payload)
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::AppResponse;
    use slip_config::config::{DeployConfig, HealthConfig, ResourceConfig};
    use slip_config::repo_config::{RepoDefaults, RepoHealthConfig, RepoRoutingConfig, RepoVolume};

    fn make_repo(overrides: impl FnOnce(&mut RepoConfig)) -> RepoConfig {
        let mut cfg = RepoConfig {
            secrets: None,
            app: slip_config::repo_config::RepoAppInfo {
                name: "testapp".to_string(),
                kind: "container".to_string(),
                manifest: None,
                image: None,
                command: None,
            },
            health: RepoHealthConfig::default(),
            routing: RepoRoutingConfig::default(),
            defaults: RepoDefaults::default(),
            preview: None,
            volumes: Vec::new(),
            env: HashMap::new(),
            deploy: None,
            remote: slip_config::repo_config::RemoteConfig::default(),
            needs: BTreeMap::new(),
            security: AppSecurityConfig::default(),
        };
        overrides(&mut cfg);
        cfg
    }

    fn make_server(overrides: impl FnOnce(&mut AppResponse)) -> AppResponse {
        let mut resp = AppResponse {
            needs: Default::default(),
            name: "testapp".to_string(),
            image: "nginx:latest".to_string(),
            command: None,
            domain: "testapp.example.com".to_string(),
            listen: None,
            port: 8080,
            secret: None,
            env: HashMap::new(),
            resources: ResourceConfig::default(),
            security: AppSecurityConfig::default(),
            network: slip_config::config::NetworkConfig::default(),
            health: HealthConfig::default(),
            deploy: DeployConfig::default(),
            preview: None,
            volumes: Vec::new(),
            routes: Vec::new(),
            tls: None,
        };
        overrides(&mut resp);
        resp
    }

    #[test]
    fn identical_configs_no_changes() {
        let repo = make_repo(|_| {});
        let server = make_server(|_| {});
        let diff = compute_diff(&repo, &server).unwrap();
        if diff.changed {
            for op in &diff.ops {
                eprintln!("  unexpected op: path={:?}", op.path());
            }
        }
        assert!(!diff.changed);
        assert!(diff.ops.is_empty());
        assert_eq!(diff.schema, "slip.apply.diff/v1");
        assert_eq!(diff.app, "testapp");
    }

    #[test]
    fn health_path_change_shows_replace() {
        let repo = make_repo(|r| {
            r.health.path = Some("/api/healthz".to_string());
        });
        let server = make_server(|s| {
            s.health.path = Some("/".to_string());
        });
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Replace(r) if r.path == "/health/path")
        }));
    }

    #[test]
    fn env_add_remove_ops() {
        let repo = make_repo(|r| {
            r.env.insert("NEW_KEY".to_string(), "new_val".to_string());
            r.env.insert("KEPT_KEY".to_string(), "kept_val".to_string());
        });
        let mut server_env = HashMap::new();
        server_env.insert("OLD_KEY".to_string(), "old_val".to_string());
        server_env.insert("KEPT_KEY".to_string(), "kept_val".to_string());
        let server = make_server(|s| {
            s.env = server_env;
        });
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);

        // Should have add for NEW_KEY and remove for OLD_KEY
        let has_add = diff
            .ops
            .iter()
            .any(|op| matches!(op, json_patch::PatchOperation::Add(a) if a.path == "/env/NEW_KEY"));
        let has_remove = diff.ops.iter().any(
            |op| matches!(op, json_patch::PatchOperation::Remove(r) if r.path == "/env/OLD_KEY"),
        );
        assert!(has_add, "should have add for NEW_KEY");
        assert!(has_remove, "should have remove for OLD_KEY");
    }

    #[test]
    fn port_change_detected() {
        let repo = make_repo(|r| {
            r.routing.port = Some(3000);
        });
        let server = make_server(|s| {
            s.port = 8080;
        });
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Replace(r) if r.path == "/port")
        }));
    }

    #[test]
    fn redaction_on_off() {
        let repo = make_repo(|r| {
            r.env.insert("SECRET".to_string(), "s3cret!".to_string());
        });
        let server = make_server(|_| {});
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);

        let redacted = render_human_diff(&diff, true);
        assert!(redacted.contains("(redacted)"));
        assert!(!redacted.contains("s3cret!"));

        let unredacted = render_human_diff(&diff, false);
        assert!(unredacted.contains("s3cret!"));
    }

    #[test]
    fn stable_ordering() {
        let repo = make_repo(|r| {
            r.env.insert("b".to_string(), "2".to_string());
            r.env.insert("a".to_string(), "1".to_string());
            r.health.path = Some("/healthz".to_string());
        });
        let server = make_server(|_| {});

        let diff1 = compute_diff(&repo, &server).unwrap();
        let diff2 = compute_diff(&repo, &server).unwrap();

        // Same input should produce identical patch
        let json1 = serde_json::to_string(&diff1.ops).unwrap();
        let json2 = serde_json::to_string(&diff2.ops).unwrap();
        assert_eq!(json1, json2, "diff should be deterministic");
    }

    #[test]
    fn build_update_payload_contains_env() {
        let repo = make_repo(|r| {
            r.env.insert("KEY".to_string(), "val".to_string());
        });
        let payload = build_update_payload(&repo);
        assert_eq!(payload["env"]["KEY"], "val");
    }

    #[test]
    fn build_update_payload_contains_health() {
        let repo = make_repo(|r| {
            r.health.path = Some("/healthz".to_string());
        });
        let payload = build_update_payload(&repo);
        assert_eq!(payload["health"]["path"], "/healthz");
    }

    #[test]
    fn build_update_payload_contains_expect_status() {
        let repo = make_repo(|r| {
            r.health.expect_status =
                Some(slip_config::status_expectation::StatusExpectation::parse("200,204").unwrap());
        });
        let payload = build_update_payload(&repo);
        assert_eq!(payload["health"]["expect_status"], "200,204");
    }

    #[test]
    fn build_create_payload_contains_expect_status() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
            r.routing.domain = Some("app.example.com".to_string());
            r.health.expect_status = Some(
                slip_config::status_expectation::StatusExpectation::parse("200-299,503").unwrap(),
            );
        });
        let payload = build_create_payload(&repo).unwrap();
        assert_eq!(payload["health"]["expect_status"], "200-299,503");
    }

    /// Highest-risk regression guard (Q3): a repo *without* `expect_status`
    /// applied against a server *with* one must NOT produce a diff — the
    /// `normalize_server_to_repo` step nulls the server's field when the repo
    /// leaves it unset.
    #[test]
    fn apply_repo_without_expect_status_against_server_with_one_has_no_diff() {
        let repo = make_repo(|r| {
            r.health.path = Some("/healthz".to_string());
        });
        let server = make_server(|s| {
            s.health.path = Some("/healthz".to_string());
            s.health.expect_status =
                Some(slip_config::status_expectation::StatusExpectation::parse("200,204").unwrap());
        });
        let diff = compute_diff(&repo, &server).unwrap();
        if diff.changed {
            for op in &diff.ops {
                eprintln!("  unexpected op: path={:?}", op.path());
            }
        }
        assert!(
            !diff.changed,
            "repo without expect_status must not diff against a server with one"
        );
    }

    /// When the repo *does* set `expect_status`, a diff is produced against a
    /// server with a different (or absent) expectation.
    #[test]
    fn expect_status_change_shows_replace() {
        let repo = make_repo(|r| {
            r.health.path = Some("/healthz".to_string());
            r.health.expect_status =
                Some(slip_config::status_expectation::StatusExpectation::parse("200").unwrap());
        });
        let server = make_server(|s| {
            s.health.path = Some("/healthz".to_string());
            s.health.expect_status =
                Some(slip_config::status_expectation::StatusExpectation::parse("200-399").unwrap());
        });
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Replace(r) if r.path == "/health/expect_status")
        }));
    }

    #[test]
    fn build_update_payload_contains_deploy() {
        let repo = make_repo(|r| {
            r.deploy = Some(slip_config::repo_config::RepoDeployConfig {
                strategy: Some("blue-green".to_string()),
                drain_timeout: Some(std::time::Duration::from_secs(30)),
                timeout: None,
                hooks: None,
            });
        });
        let payload = build_update_payload(&repo);
        assert_eq!(payload["deploy"]["strategy"], "blue-green");
    }

    /// Durations must go over the wire as strings, not floats.
    ///
    /// Regression test for the `slip apply` 422: the CLI emitted
    /// `"drain_timeout": 30.0` while `DeployConfig` deserializes durations
    /// through `duration_serde`, which reads a string. Every payload the CLI
    /// builds must deserialize into the request types the daemon uses, so this
    /// asserts the round-trip rather than just the wire shape.
    #[test]
    fn build_payloads_emit_durations_the_daemon_can_deserialize() {
        let repo = make_repo(|r| {
            r.app.image = Some("nginx:latest".to_string());
            r.routing.domain = Some("testapp.example.com".to_string());
            r.routing.port = Some(8080);
            r.health.path = Some("/healthz".to_string());
            r.health.interval = Some(std::time::Duration::from_secs(2));
            r.health.timeout = Some(std::time::Duration::from_secs(5));
            r.health.start_period = Some(std::time::Duration::from_millis(1500));
            r.deploy = Some(slip_config::repo_config::RepoDeployConfig {
                strategy: Some("blue-green".to_string()),
                drain_timeout: Some(std::time::Duration::from_secs(30)),
                timeout: Some(std::time::Duration::from_secs(600)),
                hooks: None,
            });
        });

        let update = build_update_payload(&repo);
        assert_eq!(update["deploy"]["drain_timeout"], "30s");
        assert_eq!(update["deploy"]["timeout"], "600s");
        assert_eq!(update["health"]["interval"], "2s");
        assert_eq!(update["health"]["start_period"], "1500ms");

        let parsed: crate::UpdateAppRequest = serde_json::from_value(update)
            .expect("update payload must deserialize into UpdateAppRequest");
        let deploy = parsed.deploy.expect("deploy present");
        assert_eq!(
            deploy.drain_timeout,
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(
            deploy.timeout,
            Some(Some(std::time::Duration::from_secs(600)))
        );
        let health = parsed.health.expect("health present");
        assert_eq!(health.interval, std::time::Duration::from_secs(2));
        assert_eq!(health.start_period, std::time::Duration::from_millis(1500));

        let create = build_create_payload(&repo).expect("create payload builds");
        let parsed: crate::CreateAppRequest = serde_json::from_value(create)
            .expect("create payload must deserialize into CreateAppRequest");
        assert_eq!(
            parsed.deploy.expect("deploy present").drain_timeout,
            std::time::Duration::from_secs(30)
        );
    }

    #[test]
    fn build_update_payload_contains_volumes() {
        let repo = make_repo(|r| {
            r.volumes = vec![RepoVolume {
                mount_path: "/app/data".to_string(),
                read_only: true,
            }];
        });
        let payload = build_update_payload(&repo);
        assert_eq!(payload["volumes"][0]["mount_path"], "/app/data");
        assert_eq!(payload["volumes"][0]["read_only"], true);
    }

    #[test]
    fn build_create_payload_has_name() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
            r.routing.domain = Some("app.example.com".to_string());
        });
        let payload = build_create_payload(&repo).unwrap();
        assert_eq!(payload["name"], "testapp");
    }

    #[test]
    fn render_human_diff_empty() {
        let diff = ApplyDiff {
            schema: "slip.apply.diff/v1".to_string(),
            app: "testapp".to_string(),
            changed: false,
            ops: vec![],
            create: None,
            message: None,
            status: None,
        };
        let output = render_human_diff(&diff, true);
        assert_eq!(output, "no changes — up to date");
    }

    #[test]
    fn render_human_diff_shows_changes() {
        let diff = ApplyDiff {
            schema: "slip.apply.diff/v1".to_string(),
            app: "testapp".to_string(),
            changed: true,
            ops: vec![json_patch::PatchOperation::Replace(
                json_patch::ReplaceOperation {
                    path: "/port".to_string().try_into().unwrap(),
                    value: Value::Number(3000.into()),
                },
            )],
            create: None,
            message: None,
            status: None,
        };
        let output = render_human_diff(&diff, true);
        assert!(output.contains("~ /port"));
    }

    #[test]
    fn zero_port_normalized_to_none() {
        // Server port=0 should be treated as "unset" — no spurious diff
        let repo = make_repo(|r| {
            r.routing.port = None;
        });
        let server = make_server(|s| {
            s.port = 0;
        });
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(!diff.changed, "port=0 should normalize to None");
    }

    #[test]
    fn empty_domain_normalized_to_none() {
        // Server domain="" should not cause spurious diffs
        let repo = make_repo(|_| {});
        let server = make_server(|s| {
            s.domain = String::new();
        });
        // domain is not in Pushable, so this should be no diff
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(!diff.changed);
    }

    #[test]
    fn redacted_method_obscures_env_values() {
        let diff = ApplyDiff {
            schema: "slip.apply.diff/v1".to_string(),
            app: "testapp".to_string(),
            changed: true,
            ops: vec![
                json_patch::PatchOperation::Add(json_patch::AddOperation {
                    path: "/env/SECRET".to_string().try_into().unwrap(),
                    value: Value::String("s3cret!".to_string()),
                }),
                json_patch::PatchOperation::Replace(json_patch::ReplaceOperation {
                    path: "/env/OTHER".to_string().try_into().unwrap(),
                    value: Value::String("other_val".to_string()),
                }),
                json_patch::PatchOperation::Replace(json_patch::ReplaceOperation {
                    path: "/port".to_string().try_into().unwrap(),
                    value: Value::Number(3000.into()),
                }),
            ],
            create: None,
            message: None,
            status: None,
        };

        let redacted = diff.redacted();
        let json = serde_json::to_string(&redacted).unwrap();
        assert!(
            json.contains(r#""(redacted)""#),
            "redacted JSON should contain (redacted)"
        );
        assert!(
            !json.contains("s3cret!"),
            "redacted JSON should not contain raw env value"
        );
        assert!(
            !json.contains("other_val"),
            "redacted JSON should not contain other env value"
        );
        // Non-env ops should be unchanged
        assert!(json.contains("3000"), "non-env ops should be unchanged");
    }

    #[test]
    fn build_create_payload_missing_image_errors() {
        let repo = make_repo(|_| {});
        let result = build_create_payload(&repo);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("[app] image"),
            "error should mention [app] image"
        );
    }

    #[test]
    fn build_create_payload_missing_domain_errors() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
        });
        let result = build_create_payload(&repo);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("[routing] domain"),
            "error should mention [routing] domain"
        );
    }

    #[test]
    fn build_create_payload_with_image_and_domain_succeeds() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
            r.routing.domain = Some("app.example.com".to_string());
        });
        let payload = build_create_payload(&repo).unwrap();
        assert_eq!(payload["name"], "testapp");
        assert_eq!(payload["image"], "ghcr.io/org/app:latest");
        assert_eq!(payload["domain"], "app.example.com");
    }

    #[test]
    fn image_and_domain_in_diff() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:v2".to_string());
            r.routing.domain = Some("new.example.com".to_string());
        });
        let server = make_server(|s| {
            s.image = "ghcr.io/org/app:v1".to_string();
            s.domain = "old.example.com".to_string();
        });
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Replace(r) if r.path == "/image")
        }));
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Replace(r) if r.path == "/domain")
        }));
    }

    // ── Needs diff (full replace, removals show) ──────────────────────────────

    fn server_with_needs(needs: &[(&str, slip_config::needs::NeedType)]) -> AppResponse {
        let mut resp = make_server(|_| {});
        resp.needs = needs
            .iter()
            .map(|(a, t)| (a.to_string(), slip_config::needs::Need::new(*t)))
            .collect();
        resp
    }

    #[test]
    fn needs_matching_repo_and_server_no_diff() {
        let repo = make_repo(|r| {
            r.needs.insert(
                "db".to_string(),
                slip_config::needs::Need::new(slip_config::needs::NeedType::Postgres),
            );
        });
        let server = server_with_needs(&[("db", slip_config::needs::NeedType::Postgres)]);
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(
            !diff.changed,
            "identical needs → no diff, ops: {:?}",
            diff.ops
        );
    }

    #[test]
    fn needs_add_detected() {
        // Repo declares a need; server has none → Add op.
        let repo = make_repo(|r| {
            r.needs.insert(
                "db".to_string(),
                slip_config::needs::Need::new(slip_config::needs::NeedType::Postgres),
            );
        });
        let server = make_server(|_| {});
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Add(a) if a.path.to_string().starts_with("/needs/"))
        }));
    }

    #[test]
    fn needs_removal_shows_remove_ops() {
        // Repo has no needs; server has `db` → Remove op (full-replace clears).
        let repo = make_repo(|_| {});
        let server = server_with_needs(&[("db", slip_config::needs::NeedType::Postgres)]);
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(
            diff.ops.iter().any(|op| {
                matches!(op, json_patch::PatchOperation::Remove(r) if r.path.to_string().starts_with("/needs/"))
            }),
            "empty repo needs must produce Remove ops for server needs, ops: {:?}",
            diff.ops
        );
    }

    #[test]
    fn needs_alias_change_shows_remove_and_add() {
        // Repo declares `analytics`; server has `db` (same type, different
        // alias). Full-replace → Remove /needs/db + Add /needs/analytics.
        let repo = make_repo(|r| {
            r.needs.insert(
                "analytics".to_string(),
                slip_config::needs::Need::new(slip_config::needs::NeedType::Postgres),
            );
        });
        let server = server_with_needs(&[("db", slip_config::needs::NeedType::Postgres)]);
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Remove(r) if r.path == "/needs/db")
        }));
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Add(a) if a.path == "/needs/analytics")
        }));
    }

    #[test]
    fn needs_type_change_shows_replace() {
        // Same alias, different type → Replace op on /needs/<alias>/type.
        let repo = make_repo(|r| {
            r.needs.insert(
                "db".to_string(),
                slip_config::needs::Need::new(slip_config::needs::NeedType::S3),
            );
        });
        let server = server_with_needs(&[("db", slip_config::needs::NeedType::Postgres)]);
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| {
            matches!(op, json_patch::PatchOperation::Replace(r) if r.path.to_string().starts_with("/needs/db"))
        }));
    }

    #[test]
    fn build_update_payload_contains_needs() {
        let repo = make_repo(|r| {
            r.needs.insert(
                "db".to_string(),
                slip_config::needs::Need::new(slip_config::needs::NeedType::Postgres),
            );
            r.needs.insert(
                "cache".to_string(),
                slip_config::needs::Need::new(slip_config::needs::NeedType::Kv),
            );
        });
        let payload = build_update_payload(&repo);
        assert_eq!(payload["needs"]["db"]["type"], "postgres");
        assert_eq!(payload["needs"]["cache"]["type"], "kv");
    }

    #[test]
    fn build_update_payload_empty_needs_clears_server() {
        // Full-replace: empty repo needs → empty map sent to clear server needs.
        let repo = make_repo(|_| {});
        let payload = build_update_payload(&repo);
        assert_eq!(
            payload["needs"],
            serde_json::Value::Object(Default::default())
        );
    }

    #[test]
    fn build_create_payload_contains_needs() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
            r.routing.domain = Some("app.example.com".to_string());
            r.needs.insert(
                "storage".to_string(),
                slip_config::needs::Need::new(slip_config::needs::NeedType::S3),
            );
        });
        let payload = build_create_payload(&repo).unwrap();
        assert_eq!(payload["needs"]["storage"]["type"], "s3");
    }

    // ── Pre-swap hook diff & payload round-trip ──────────────────────────────

    #[test]
    fn pre_swap_hook_diff_and_payload_round_trip() {
        let env_from_secrets = BTreeMap::from([(
            "DATABASE_URL".to_string(),
            "MIGRATION_DATABASE_URL".to_string(),
        )]);
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app".to_string());
            r.routing.domain = Some("app.example.com".to_string());
            r.deploy = Some(slip_config::repo_config::RepoDeployConfig {
                strategy: Some("blue-green".to_string()),
                hooks: Some(slip_config::config::DeployHooksConfig {
                    pre_swap: Some(slip_config::config::PreSwapHookConfig {
                        command: vec!["node".to_string(), "server/migrate.mjs".to_string()],
                        timeout: std::time::Duration::from_secs(120),
                        env_from_secrets: env_from_secrets.clone(),
                    }),
                }),
                ..Default::default()
            });
        });

        let server_without = make_server(|s| {
            s.image = "ghcr.io/org/app".to_string();
            s.domain = "app.example.com".to_string();
        });
        let diff = compute_diff(&repo, &server_without).unwrap();
        assert!(diff.changed, "adding pre_swap hook must produce a diff");

        let update = build_update_payload(&repo);
        assert_eq!(update["deploy"]["hooks"]["pre_swap"]["timeout"], "120s");
        let parsed_update: crate::UpdateAppRequest =
            serde_json::from_value(update).expect("UpdateAppRequest round-trip");
        let mut applied_deploy = DeployConfig::default();
        parsed_update
            .deploy
            .expect("deploy present")
            .apply_to(&mut applied_deploy);
        let hook = applied_deploy.pre_swap_hook().expect("pre_swap present");
        assert_eq!(hook.command, vec!["node", "server/migrate.mjs"]);
        assert_eq!(hook.timeout, std::time::Duration::from_secs(120));
        assert_eq!(hook.env_from_secrets, env_from_secrets);

        let create = build_create_payload(&repo).expect("create payload");
        assert_eq!(create["deploy"]["hooks"]["pre_swap"]["timeout"], "120s");
        let parsed_create: crate::CreateAppRequest =
            serde_json::from_value(create).expect("CreateAppRequest round-trip");
        assert_eq!(
            parsed_create.deploy.expect("deploy").pre_swap_hook(),
            Some(hook)
        );

        let server_with = make_server(|s| {
            s.image = "ghcr.io/org/app".to_string();
            s.domain = "app.example.com".to_string();
            s.deploy = applied_deploy.clone();
        });
        let diff_after = compute_diff(&repo, &server_with).unwrap();
        assert!(
            !diff_after.changed,
            "second apply must have no diff, ops: {:?}",
            diff_after.ops
        );
    }

    #[test]
    fn pre_swap_hook_removal_diffs_and_clears_on_apply() {
        let server_with_hook = make_server(|s| {
            s.deploy.hooks = Some(slip_config::config::DeployHooksConfig {
                pre_swap: Some(slip_config::config::PreSwapHookConfig {
                    command: vec!["./migrate".to_string()],
                    timeout: slip_config::config::DEFAULT_HOOK_TIMEOUT,
                    env_from_secrets: BTreeMap::new(),
                }),
            });
        });

        // Repo with no [deploy] section at all must surface hook removal in diff
        // and send hooks: null so PATCH clears it (never silently wiped).
        let repo_no_deploy = make_repo(|_| {});
        let diff = compute_diff(&repo_no_deploy, &server_with_hook).unwrap();
        assert!(
            diff.changed,
            "server-only hook must surface as a diff when absent from slip.toml"
        );
        assert!(
            diff.ops
                .iter()
                .any(|op| op.path().to_string().starts_with("/deploy/hooks")),
            "expected diff under /deploy/hooks, got: {:?}",
            diff.ops
        );

        let update = build_update_payload(&repo_no_deploy);
        assert_eq!(update["deploy"]["hooks"], Value::Null);
        assert!(update["deploy"].get("strategy").is_none());
        assert!(update["deploy"].get("drain_timeout").is_none());
        assert!(update["deploy"].get("timeout").is_none());
        let parsed: crate::UpdateAppRequest = serde_json::from_value(update).unwrap();
        let mut applied = server_with_hook.deploy.clone();
        applied.strategy = "recreate".to_string();
        applied.drain_timeout = std::time::Duration::from_secs(15);
        applied.timeout = Some(std::time::Duration::from_secs(240));
        parsed
            .deploy
            .expect("deploy present")
            .apply_to(&mut applied);
        assert!(applied.pre_swap_hook().is_none());
        assert_eq!(applied.strategy, "recreate");
        assert_eq!(applied.drain_timeout, std::time::Duration::from_secs(15));
        assert_eq!(applied.timeout, Some(std::time::Duration::from_secs(240)));

        // Repo with [deploy] but hooks removed also diffs and clears hooks.
        let repo_deploy_without_hook = make_repo(|r| {
            r.deploy = Some(slip_config::repo_config::RepoDeployConfig {
                strategy: Some("blue-green".to_string()),
                ..Default::default()
            });
        });
        let diff2 = compute_diff(&repo_deploy_without_hook, &server_with_hook).unwrap();
        assert!(diff2.changed);
        let update2 = build_update_payload(&repo_deploy_without_hook);
        assert_eq!(update2["deploy"]["hooks"], Value::Null);
        let parsed2: crate::UpdateAppRequest = serde_json::from_value(update2).unwrap();
        let mut applied2 = server_with_hook.deploy.clone();
        parsed2
            .deploy
            .expect("deploy present")
            .apply_to(&mut applied2);
        assert!(applied2.pre_swap_hook().is_none());
    }

    // ── Loopback listen diff & payload tests ──────────────────────────────────

    #[test]
    fn env_only_apply_preserves_server_listen_and_routes() {
        // Server has routing.listen configured; repo only changes env.
        let repo = make_repo(|r| {
            r.env.insert("LOG_LEVEL".to_string(), "info".to_string());
        });
        let server = make_server(|s| {
            s.domain = String::new();
            s.listen = Some("127.0.0.1:14889".to_string());
        });

        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(
            diff.ops
                .iter()
                .all(|op| op.path().as_str().starts_with("/env")),
            "env-only apply must not emit routing ops, got: {:?}",
            diff.ops
        );

        let payload = build_update_payload(&repo);
        assert!(payload.get("domain").is_none());
        assert!(payload.get("listen").is_none());
        assert!(payload.get("routes").is_none());
    }

    #[test]
    fn diff_switch_domain_to_listen_and_back() {
        // Switch domain -> listen
        let repo_listen = make_repo(|r| {
            r.routing.listen = Some("127.0.0.1:14889".to_string());
            r.routing.port = Some(3000);
        });
        let server_domain = make_server(|s| {
            s.domain = "app.example.com".to_string();
            s.listen = None;
            s.port = 3000;
        });
        let diff = compute_diff(&repo_listen, &server_domain).unwrap();
        assert!(diff.changed);
        assert!(
            diff.ops.iter().any(|op| op.path() == "/listen"),
            "switching domain->listen must diff /listen: {:?}",
            diff.ops
        );
        assert!(
            diff.ops.iter().any(|op| op.path() == "/domain"),
            "switching domain->listen must diff /domain: {:?}",
            diff.ops
        );
        let payload = build_update_payload(&repo_listen);
        assert_eq!(payload["listen"], "127.0.0.1:14889");
        assert!(payload.get("domain").is_none());
        let parsed: crate::UpdateAppRequest =
            serde_json::from_value(payload).expect("valid UpdateAppRequest");
        assert_eq!(parsed.listen.as_deref(), Some("127.0.0.1:14889"));

        // Switch listen -> domain
        let repo_domain = make_repo(|r| {
            r.routing.domain = Some("app.example.com".to_string());
            r.routing.port = Some(3000);
        });
        let server_listen = make_server(|s| {
            s.domain = String::new();
            s.listen = Some("127.0.0.1:14889".to_string());
            s.port = 3000;
        });
        let diff_back = compute_diff(&repo_domain, &server_listen).unwrap();
        assert!(diff_back.changed);
        assert!(diff_back.ops.iter().any(|op| op.path() == "/domain"));
        assert!(diff_back.ops.iter().any(|op| op.path() == "/listen"));
    }

    #[test]
    fn build_create_payload_with_listen_succeeds_and_deserializes() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
            r.routing.listen = Some("127.0.0.1:14889".to_string());
            r.routing.port = Some(3000);
        });
        let payload = build_create_payload(&repo).unwrap();
        assert_eq!(payload["listen"], "127.0.0.1:14889");
        assert!(payload.get("domain").is_none());
        let parsed: crate::CreateAppRequest =
            serde_json::from_value(payload).expect("valid CreateAppRequest");
        assert_eq!(parsed.listen.as_deref(), Some("127.0.0.1:14889"));
        assert!(parsed.domain.is_none());
    }

    #[test]
    fn diff_multi_route_listen_routes() {
        let repo = make_repo(|r| {
            r.routing.routes = vec![slip_config::repo_config::RepoRouteEntry {
                hostname: None,
                listen: Some("127.0.0.1:14889".to_string()),
                port: Some(3000),
                container: None,
                kind: "http".to_string(),
            }];
        });
        let server = make_server(|s| {
            s.domain = String::new();
            s.listen = None;
            s.routes = vec![slip_config::config::RouteEntry {
                hostname: None,
                listen: Some("127.0.0.1:14889".to_string()),
                port: Some(3000),
                tls: None,
            }];
        });
        let diff = compute_diff(&repo, &server).unwrap();
        assert!(
            !diff.changed,
            "matching multi-route listen should produce no diff, ops: {:?}",
            diff.ops
        );
    }

    #[test]
    fn mixed_http_and_worker_routes_leave_server_routing_unmanaged() {
        let repo = make_repo(|r| {
            r.routing.routes = vec![
                slip_config::repo_config::RepoRouteEntry {
                    hostname: Some("demo-stream.example.com".to_string()),
                    listen: None,
                    port: Some(8000),
                    container: Some("web".to_string()),
                    kind: "http".to_string(),
                },
                slip_config::repo_config::RepoRouteEntry {
                    hostname: None,
                    listen: None,
                    port: Some(0),
                    container: Some("worker".to_string()),
                    kind: "worker".to_string(),
                },
            ];
            r.env.insert("LOG_LEVEL".to_string(), "debug".to_string());
        });
        let server = make_server(|s| {
            s.domain = "demo-stream.example.com".to_string();
            s.listen = None;
        });

        let diff = compute_diff(&repo, &server).unwrap();
        assert!(diff.changed);
        assert!(
            diff.ops
                .iter()
                .all(|op| op.path().as_str().starts_with("/env")),
            "mixed HTTP+worker pod routes must not emit routing ops, got: {:?}",
            diff.ops
        );
        let payload = build_update_payload(&repo);
        assert!(payload.get("routes").is_none());
    }

    #[test]
    fn build_create_payload_validates_route_listen_addrs() {
        let bad_repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
            r.routing.routes = vec![slip_config::repo_config::RepoRouteEntry {
                hostname: None,
                listen: Some("0.0.0.0:14889".to_string()),
                port: Some(3000),
                container: None,
                kind: "http".to_string(),
            }];
        });
        let err = build_create_payload(&bad_repo).unwrap_err();
        assert!(err.contains("loopback"), "unexpected error: {err}");

        let dup_repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/app:latest".to_string());
            r.routing.routes = vec![
                slip_config::repo_config::RepoRouteEntry {
                    hostname: None,
                    listen: Some("127.0.0.1:14889".to_string()),
                    port: Some(3000),
                    container: None,
                    kind: "http".to_string(),
                },
                slip_config::repo_config::RepoRouteEntry {
                    hostname: None,
                    listen: Some("127.0.0.1:14889".to_string()),
                    port: Some(3001),
                    container: None,
                    kind: "http".to_string(),
                },
            ];
        });
        let err = build_create_payload(&dup_repo).unwrap_err();
        assert!(err.contains("duplicate"), "unexpected error: {err}");
    }

    // ── Security, pids_limit, and command diff + payload tests ───────────────

    fn sample_hardened_security() -> AppSecurityConfig {
        AppSecurityConfig {
            user: Some("1000:1000".to_string()),
            read_only: true,
            no_new_privileges: true,
            cap_drop: vec!["ALL".to_string()],
            tmpfs: vec!["/tmp:rw,nosuid,nodev,size=128m,uid=1000,gid=1000".to_string()],
        }
    }

    #[test]
    fn hardening_set_idempotent_and_remove_diff() {
        let sec = sample_hardened_security();
        let cmd = vec!["node".to_string(), "dist/jobs.cjs".to_string()];

        // 1. Set all three on a blank server.
        let repo = make_repo(|r| {
            r.app.command = Some(cmd.clone());
            r.defaults.resources = Some(ResourceConfig {
                pids_limit: Some(64),
                ..Default::default()
            });
            r.security = sec.clone();
        });
        let blank_server = make_server(|_| {});
        let diff = compute_diff(&repo, &blank_server).unwrap();
        assert!(diff.changed);
        assert!(diff.ops.iter().any(|op| op.path() == "/command"));
        assert!(
            diff.ops
                .iter()
                .any(|op| op.path() == "/resources/pids_limit")
        );
        assert!(
            diff.ops
                .iter()
                .any(|op| op.path().to_string().starts_with("/security/"))
        );

        // 2. Identical server state -> zero diff (idempotent).
        let matching_server = make_server(|s| {
            s.command = Some(cmd.clone());
            s.resources.pids_limit = Some(64);
            s.security = sec.clone();
        });
        let zero = compute_diff(&repo, &matching_server).unwrap();
        assert!(!zero.changed, "expected zero diff, got {:?}", zero.ops);

        // 3. Removing all three from slip.toml shows explicit diff ops and
        //    emits explicit clear payload without touching unmanaged memory/cpus.
        let env_only_repo = make_repo(|r| {
            r.env.insert("FOO".to_string(), "bar".to_string());
        });
        let server_with_mem = make_server(|s| {
            s.command = Some(cmd.clone());
            s.resources = ResourceConfig {
                memory: Some("512m".to_string()),
                cpus: Some("1.0".to_string()),
                pids_limit: Some(64),
            };
            s.security = sec.clone();
        });
        let remove_diff = compute_diff(&env_only_repo, &server_with_mem).unwrap();
        assert!(remove_diff.changed);
        assert!(remove_diff.ops.iter().any(|op| op.path() == "/command"));
        assert!(
            remove_diff
                .ops
                .iter()
                .any(|op| op.path() == "/resources/pids_limit")
        );
        assert!(
            remove_diff
                .ops
                .iter()
                .any(|op| op.path().to_string().starts_with("/security/"))
        );
        // Unmanaged memory/cpus must NOT appear in diff or payload.
        assert!(
            !remove_diff
                .ops
                .iter()
                .any(|op| op.path() == "/resources/memory" || op.path() == "/resources/cpus")
        );

        let update = build_update_payload_for_server(&env_only_repo, &server_with_mem);
        assert_eq!(update["command"], Value::Null);
        assert_eq!(update["resources"]["pids_limit"], Value::Null);
        assert!(update["resources"].get("memory").is_none());
        assert!(update["resources"].get("cpus").is_none());
        assert_eq!(update["security"]["read_only"], false);
        assert_eq!(update["security"]["no_new_privileges"], false);
        let parsed: crate::UpdateAppRequest =
            serde_json::from_value(update).expect("update payload deserializes");
        assert_eq!(parsed.command, Some(None));
        let res = parsed.resources.expect("resources patch present");
        assert_eq!(res.memory, None);
        assert_eq!(res.cpus, None);
        assert_eq!(res.pids_limit, Some(None));
        assert_eq!(parsed.security, Some(Some(AppSecurityConfig::default())));
    }

    #[test]
    fn legacy_resource_replacement_preserves_unmanaged_limits() {
        let server = make_server(|s| {
            s.resources.memory = Some("512m".into());
            s.resources.cpus = Some("1.0".into());
        });
        let mut repo = make_repo(|r| {
            r.env.insert("FOO".into(), "bar".into());
        });
        let update = build_update_payload_for_server(&repo, &server);
        assert!(update.get("resources").is_none());
        repo.defaults.resources = Some(ResourceConfig {
            pids_limit: Some(64),
            ..Default::default()
        });
        let update = build_update_payload_for_server(&repo, &server);
        assert_eq!(update["resources"]["memory"], "512m");
        assert_eq!(update["resources"]["cpus"], "1.0");
        assert_eq!(update["resources"]["pids_limit"], 64);
    }

    #[test]
    fn build_create_payload_includes_security_pids_limit_and_command() {
        let repo = make_repo(|r| {
            r.app.image = Some("ghcr.io/org/jobs:v1".to_string());
            r.app.command = Some(vec!["node".into(), "dist/jobs.cjs".into()]);
            r.routing.domain = Some("jobs.example.com".to_string());
            r.defaults.resources = Some(ResourceConfig {
                memory: Some("256m".into()),
                cpus: None,
                pids_limit: Some(64),
            });
            r.security = sample_hardened_security();
        });
        let payload = build_create_payload(&repo).unwrap();
        let parsed: crate::CreateAppRequest =
            serde_json::from_value(payload).expect("create payload deserializes");
        assert_eq!(
            parsed.command.as_deref(),
            Some(&["node".to_string(), "dist/jobs.cjs".to_string()][..])
        );
        assert_eq!(
            parsed.resources.as_ref().and_then(|r| r.pids_limit),
            Some(64)
        );
        assert_eq!(parsed.security, Some(sample_hardened_security()));
    }
}
