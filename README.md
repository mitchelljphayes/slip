# slip

> Zero-downtime container deploys from CI, without Kubernetes.

**slip** is a lightweight deployment daemon written in Rust. It runs on your server, accepts signed webhooks from CI, and manages zero-downtime container deployments using Caddy as the reverse proxy.

No SSH keys in CI. No PaaS overhead. No Kubernetes.

```
GitHub Actions → signed webhook → slipd → pull → health check → swap route → stop old
```

## Features

- **Zero-downtime deploys** — blue-green (start new, swap, drain old) or recreate (stop old, start new)
- **HMAC-SHA256 auth** — CI gets one secret per app, no SSH keys on runners
- **Caddy integration** — automatic HTTPS, dynamic route management via admin API
- **Pod support** — multi-container pods via `podman kube play` (init containers, shared volumes, per-container env)
- **Worker apps** — non-HTTP workloads (pipelines, daemons) with container-liveness health checks
- **Multiple routes** — one app, multiple Caddy hostnames (e.g. `api.example.com` + `dagster.example.com`)
- **Persistent volumes** — host-path bind mounts that survive redeploys
- **Multi-image deploys** — one webhook, multiple container images (`${tag}` placeholders + per-container overrides)
- **Preview environments** — ephemeral deploys with TTL, subdomain routing, wildcard TLS
- **SQLite deploy history** — STRICT tables, survives restarts, queryable via API
- **Secrets management** — per-app secret store with restrictive file permissions
- **Per-container health** — mixed HTTP + worker containers in a single pod
- **Structured logging** — JSON logs via `tracing`
- **`slip init`** — scaffolds a repo's `slip.toml`, CI workflow, and agent contract
- **`slip status`** — daemon overview (uptime, Caddy/runtime health, app table) and per-app detail (tag, container state, health probe, last deploy, routes, cert issuer, secret keys, config drift)
- **`slip logs`** — remote container log tail/follow via the management API
- **`slip doctor`** — host diagnostics (DNS, UFW, runtime, registry, Caddy, TLS) with prescriptive remedies
- **`slip apply`** — the repo's `slip.toml` becomes the source of truth (validate → diff → push)
- **Service bindings**: `[needs.db]` provisions an isolated PostgreSQL database and injects `DATABASE_URL`; see the [env and retention contract](docs/services-framework.md#app-bindings-needs)

## Install

```bash
curl -sSL https://raw.githubusercontent.com/mitchelljphayes/slip/main/install.sh | bash
```

On **Linux x86_64/aarch64** this downloads a prebuilt static (musl) binary,
creates a `slip` service user, sets up directories, and installs a systemd
unit.

On **all other hosts** (macOS today, or when no prebuilt binary exists for
the detected OS+arch) the installer builds from source via `cargo`. That path
requires the [Rust toolchain](https://rustup.rs) and `git` to be present —
the script will fail with a prescriptive error naming the remedy if they're
missing. Pass `--version <tag>` to pin a release, or run the script from
inside a slip checkout to build the current working tree without pinning.

**Manual install** (build from source, the explicit alternative):

```bash
git clone https://github.com/mitchelljphayes/slip.git
cd slip
cargo build --release
sudo cp target/release/slipd target/release/slip /usr/local/bin/
```

See [docs/getting-started.md](docs/getting-started.md) for the full setup guide.

## Quick start

### 1. Configure slipd

```bash
sudo tee /etc/slip/slip.toml > /dev/null << 'EOF'
[server]
listen = "127.0.0.1:7890"

[runtime]
backend = "auto"          # auto-detects Podman or Docker

[auth]
secret = "${SLIP_SECRET}"  # global HMAC fallback; per-app [app] secret overrides it

[registries.ghcr]
url = "ghcr.io"
# username = "slip"              # optional: anonymous pull if absent
# token = "${GHCR_TOKEN}"        # optional: prefer `slip registry login ghcr.io`

[caddy]
admin_api = "http://localhost:2019"
acme_email = "you@example.com"   # required for the acme / cloudflare-dns01 TLS strategies

[storage]
path = "/var/lib/slip"

[deploy]
domain = "deploy.example.com"    # slipd registers the webhook route + TLS policy itself
# tls = "acme"                   # default: publicly trusted, so CI can verify it.
                                 # Alternatives: cloudflare-dns01, tailscale, internal
EOF
```

> The `[auth]` section is **required**. `[registries.<name>]` is optional (omit
> for anonymous pulls); `[auth].secret` is the fallback webhook secret; a per-app `[app] secret`
> in the app TOML overrides it. **`slip secrets set <app> SLIP_SECRET=...` does
> NOT affect webhook auth** — it injects the value as a container env var only.
> See [getting-started.md §6](docs/getting-started.md) for the full distinction.

### 2. Create an app config

```bash
sudo tee /etc/slip/apps/myapp.toml > /dev/null << 'EOF'
[app]
name = "myapp"
image = "ghcr.io/you/myapp"

[routing]
domain = "myapp.example.com"
port = 8080

[health]
path = "/health"
interval = "2s"
timeout = "5s"
retries = 5
start_period = "10s"

[deploy]
strategy = "blue-green"
drain_timeout = "30s"

[resources]
memory = "512m"
cpus = "1.0"
EOF
```

> Each app is a separate file in `/etc/slip/apps/` with a single `[app]` table
> (not `[[apps]]`). The `[health]` section is required; omit `path` to skip the
> HTTP probe and health-check on "container running" instead.

### 3. Set the webhook secret

The webhook signing key is either the **global** `[auth].secret` from `slip.toml`
or a **per-app** `[app] secret` in the app TOML. To set a per-app secret, add
`secret` under `[app]` in the app config:

```toml
[app]
name = "myapp"
image = "ghcr.io/you/myapp"
secret = "your-hmac-key"   # overrides global [auth].secret for this app

# ... rest of the app config unchanged
```

> **`slip secrets set <app> SLIP_SECRET=...` does NOT affect webhook auth.**
> That command injects the value as a container environment variable only.
> See [getting-started.md §6](docs/getting-started.md) for the full distinction.

### 4. Start the daemon

```bash
sudo slipd --config /etc/slip --check    # validate config
sudo systemctl enable --now slipd       # start the service
```

### 5. Deploy from CI

```bash
PAYLOAD='{"app":"myapp","tag":"sha-abc123f"}'
SIG=$(echo -n "$PAYLOAD" | openssl dgst -sha256 -hmac "$SLIP_SECRET" | cut -d' ' -f2)

curl -X POST https://deploy.example.com/v1/deploy \
  -H "Content-Type: application/json" \
  -H "X-Slip-Signature: sha256=$SIG" \
  -d "$PAYLOAD"
```

Or use the CLI:

```bash
slip deploy myapp sha-abc123f \
  --server https://deploy.example.com \
  --secret "$SLIP_SECRET"
```

## Read 1Password secrets at deploy time

For an existing container or worker, install the 1Password CLI at `/usr/bin/op`
on the daemon host. Use a version with `op environment secret list --reveal`
(tested with CLI 2.44.0). Create a [service account](https://www.1password.dev/service-accounts/get-started)
per app with read access only to that app's production Environment.

Store the token outside the app directories in a root-owned file with mode
`0600`. Add this systemd override with `sudo systemctl edit slipd`:

```ini
[Service]
LoadCredential=op-web:/etc/credstore/slip-op-web
```

In `/etc/slip/slip.toml`, bind the registered app `web` to its 26-character
Environment ID. Only the daemon config grants access. An image, repo config
or deploy request cannot select a different Environment or credential.

```toml
[providers.1password.apps.web]
environment = "abcdefghijklmnopqrstuvwxyz"
credential = "op-web"
keys = ["DATABASE_URL", "SESSION_SECRET"]
```

`credential` is the systemd credential ID to the left of `:`, never a token
or path. Use `op-` followed by ASCII letters, digits, dots, underscores or
hyphens (255 bytes maximum including the prefix). Add a `LoadCredential=`
line for each token. For previews, use a separate preview Environment and
credential under `[providers.1password.previews.web]`.

Omitting `credential` retains the shared `op-service-account-token` default.
Checks and deployments never retry with the shared token if the selected
credential fails. The daemon itself can read all credentials loaded into it.

Replace the example ID. Without a project declaration, Slip passes the whole
Environment if you omit `keys` and requires every listed key otherwise.
With a declaration, `keys` limits which source names the project can request.
Use a separate Environment
per app: `op` reads the whole Environment even when Slip selects fewer keys.
Treat anyone who can deploy an image or change a hook as having access to
the selected values.

Check access before restarting the daemon. This example assumes the daemon
uses `/etc/slip/slipd.env` for configuration variables. Adjust or omit the
`--env-file` argument for your installation.

```sh
sudo systemd-run --wait --pipe --collect \
  -p LoadCredential=op-web:/etc/credstore/slip-op-web \
  /usr/local/bin/slipd --check --env-file /etc/slip/slipd.env --check-provider web
```

After a successful check, restart `slipd` and deploy the app. Each deploy
reads a fresh snapshot before stopping a running container. A failed read
stops the deploy, with no fallback to local secrets. A container restart
alone uses the previous values. Restart `slipd` after replacing the service
account token.

Provider values override matching app environment variables. The pre-swap
hook uses the same snapshot. Keys listed as hook-only sources stay out of
the app container. Slip does not copy provider values into its local store.
Container administrators can still inspect the runtime environment.

Bound apps cannot accept `slip secrets set` or sync uploads. Local secrets
remain on disk until you remove them. Check the deployment before removing
old keys. To return to local secrets, remove the binding, restart `slipd`,
check the local values and redeploy. Remove the binding before deleting the app.

Previews cannot use production bindings. Pods cannot use them either because
Slip saves rendered pod manifests on disk.

## Declare what a project needs

Put names, not values, in the project's `slip.toml`. Include this file at
`/slip/slip.toml` in the image. This example exposes `SESSION_SECRET` to
the process as `SESSION_KEY` and allows `TRACE_TOKEN` to be absent.

```toml
[secrets]
provider = "1password"
required = ["DATABASE_URL", "SESSION_KEY"]
optional = ["TRACE_TOKEN"]

[secrets.mapping]
SESSION_KEY = "SESSION_SECRET"

[secrets.development]
environment = "web-dev"

[secrets.production]
environment = "web-prod"

[secrets.preview]
environment = "web-preview"
```

For this project, replace the earlier daemon binding with the following.
Replace both example IDs with real, distinct Environment IDs. An alias is a
name the daemon accepts for that ID, not permission to look up arbitrary
Environments. Omit the preview binding and `[secrets.preview]` if you don't
deploy previews. Only grant preview access to data safe for preview code.

```toml
[providers.1password.apps.web]
environment = "abcdefghijklmnopqrstuvwxyz"
alias = "web-prod"
keys = ["DATABASE_URL", "SESSION_SECRET", "TRACE_TOKEN"]

[providers.1password.previews.web]
environment = "zyxwvutsrqponmlkjihgfedcba"
alias = "web-preview"
keys = ["DATABASE_URL", "SESSION_SECRET", "TRACE_TOKEN"]
```

For development, sign in to `op` with your personal account. Confirm the
declared name or ID explicitly. Replace `./start` with your startup command.

```sh
slip secrets check --development --environment web-dev
slip run --environment web-dev -- ./start
```

For local secrets instead, set `provider = "local"`, omit the Environment
tables and remove the daemon binding. `slip run -- ./start` reads the
parent process environment. Deployments read Slip's local store. Projects
without `[secrets]` keep their existing behaviour.

### Check and rotate production secrets

Set `SLIP_TOKEN` to an admin token and `SLIP_URL` to your trusted daemon URL.
The first command checks the declaration in the working directory, or the
deployed declaration if none is present. Doctor checks the deployed app.

```sh
slip --server "$SLIP_URL" secrets check web --json
slip --server "$SLIP_URL" doctor --check-provider web
slip --server "$SLIP_URL" redeploy web --wait
```

Checks report key names and Environment content versions, never values.
`current` and `outdated` compare the serving snapshot with the provider.
`unknown` means a version is unavailable. Local secrets are `untracked`.
A version change does not restart the app and may affect an unrelated key.

After rotation, `redeploy` verifies the running container or worker and
uses its exact local image ID, even if the tag now points elsewhere.
It reads fresh secrets and runs the normal rollout, including hooks.
To change the declaration itself, build and deploy an updated image.

## Copy secrets into the local store instead

Install a trusted `op` with `environment secret get` (available in 2.44.0),
sign in, and copy the 26-character Environment ID from 1Password. Choose the
keys explicitly. Preview reads and validates every selected value locally;
it needs neither `--server` nor a Slip token and makes no request to slipd.

```sh
slip secrets sync web --provider 1password --environment "$ENVIRONMENT_ID" \
  --key API_KEY --key SESSION_SECRET --dry-run

# Supply the admin token via SLIP_TOKEN in your environment.
slip --server https://slip.example.com secrets sync web \
  --provider 1password --environment "$ENVIRONMENT_ID" \
  --key API_KEY --key SESSION_SECRET --json
```

**Pass `--server` explicitly for every upload.** Sync ignores `[remote].server`
in `slip.toml` so a repository cannot choose where your secrets and admin token go.
Sync uses HTTPS or local HTTP (`localhost`, `127.0.0.1`, `[::1]`), bypasses
proxies and refuses redirects. It reads each key separately as JSON from
`op`, without running code in the Environment or falling back to shell values.
Missing, empty, masked or invalid values stop the upload. Duplicate keys
and internal `__` keys are rejected. Preview cannot check server permissions
or conflicts with service bindings.

One authenticated request sets or overwrites the selected keys. Other keys
remain untouched. Output lists names only; `--json` returns `app`, `provider`,
`keys` and `dry_run`. The daemon stores a copy on disk in its per-app secret
store. Values do not refresh automatically. Rerun sync after rotation and
deploy to pick up the new values.

**Upgrade `slipd` as well as the CLI** for reserved-key protection, rollback
on batch write failures, and deploys and previews that stop before replacing
running workloads if app secrets or a configured env file cannot be read.

## Comparison

| Feature | slip | Dokku | CapRover | Kamal | k8s |
|---------|------|-------|---------|-------|-----|
| Signed webhooks (no SSH in CI) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Single binary, no runtime deps | ✅ | ❌ | ❌ | ❌ | ❌ |
| Blue-green + recreate strategies | ✅ | ❌ | ❌ | ✅ (blue-green) | ✅ |
| Pod support (kube play) | ✅ | ❌ | ❌ | ❌ | ✅ |
| Worker / non-HTTP apps | ✅ | ❌ | ❌ | ❌ | ✅ |
| Preview deployments | ✅ | ❌ | ✅ | ❌ | ✅ |
| Persistent volumes | ✅ | ✅ | ✅ | ✅ | ✅ |
| Multiple routes per deploy | ✅ | ❌ | ✅ | ❌ | ✅ |
| Cost | Free | Free | Free | Free | $73+/mo |

## App types

### Single-container (blue-green)

```toml
[app]
name = "api"
image = "ghcr.io/you/api"

[routing]
domain = "api.example.com"
port = 8080

[health]
path = "/health"

[deploy]
strategy = "blue-green"
```

### Private listener behind another proxy

If an existing proxy handles TLS and access control, point it at a stable local
address instead of the container's changing host port. In the app's `slip.toml`:

```toml
[routing]
listen = "127.0.0.1:14889"
port = 3000
```

Caddy serves plain HTTP on the loopback address. The listener has no built-in
authentication. Use `listen` instead of `domain` and omit `tls` on this route.
For multiple routes, give each listener its own address and port.

### Container settings

For an image that supports running without root and writing only to `/tmp`:

```toml
[security]
user = "1000:1000"
read_only = true
no_new_privileges = true
cap_drop = ["ALL"]
tmpfs = ["/tmp:rw,nosuid,nodev,size=64m"]

[defaults.resources]
pids_limit = 128
```

These settings apply to application and preview containers. Configure pod
members in their manifest instead. To override the image's default command,
set `command = ["node", "server.js"]` in `[app]`. Newly created production
containers use `unless-stopped`; previews do not restart automatically.

### Worker (non-HTTP, e.g. a single-writer service)

The repo's `slip.toml` declares `kind = "worker"`. No domain, no port, health = container running. Pair with `strategy = "recreate"` for single-writer state.

```toml
[app]
name = "pipeline"
image = "ghcr.io/you/pipeline"

[health]
# no path → health-check on "container running"

[deploy]
strategy = "recreate"

[[volumes]]
host_path = "/var/lib/slip/volumes/pipeline/state"
mount_path = "/app/data"
read_only = false
```

### Pod (multi-container)

The repo declares `kind = "pod"` with a `pod.yaml` manifest. slip renders it and runs via `podman kube play`. Multiple routes target containers by name.

```toml
[app]
name = "analytics"
image = "ghcr.io/you/analytics-api"

[health]
path = "/health"

[deploy]
strategy = "recreate"

[[routing.routes]]
hostname = "analytics.example.com"
container = "api"

[[routing.routes]]
hostname = "dagster.example.com"
container = "dagster-webserver"

[[volumes]]
host_path = "/var/lib/slip/volumes/analytics/dagster-home"
mount_path = "/opt/dagster/dagster_home"
```

## Project structure

The workspace builds two executables: `slip` and `slipd`. The internal
libraries share one release version and lockfile.

| Crate | Description |
|-------|-------------|
| `slipd` | Assemble the daemon, verify saved workloads and start background tasks |
| `slip-cli` | Parse commands and present results in the `slip` executable |
| `slip-core` | Deployment identity, lifecycle state and shared errors |
| `slip-config` | Parse, validate and merge server and project declarations |
| `slip-protocol` | HTTP request and response types, apply diffs and webhook signing |
| `slip-client` | HTTP client and typed app operations |
| `slip-api` | Authenticate requests and serve management and webhook routes |
| `slip-deploy` | Coordinate deployments, previews, health checks, recovery and reconciliation |
| `slip-runtime` | Docker and Podman backends, image references and pod manifests |
| `slip-proxy` | Caddy routes, TLS and Tailscale checks |
| `slip-secrets` | Resolve local and 1Password secrets |
| `slip-storage` | Persist serving state and SQLite deployment history |
| `slip-services` | Manage PostgreSQL and application bindings |
| `slip-doctor` | Shared diagnostic checks and reports |

## API

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/deploy` | POST | Trigger a deploy (signed webhook) |
| `/v1/status` | GET | Daemon health + all app statuses |
| `/v1/deploys/{id}` | GET | Deploy progress and status |
| `/v1/apps/{name}` | GET/PATCH/DELETE | App config management |
| `/v1/apps/{name}/rollback` | POST | Rollback to previous deploy |
| `/v1/apps/{name}/redeploy` | POST | Redeploy the verified running image |
| `/v1/apps/{name}/secrets/check` | POST | Check secret requirements and provider drift |
| `/v1/apps/{app}/secrets` | PUT/GET | Set secrets or list their names |
| `/v1/apps/{app}/secrets/{key}` | DELETE | Remove one secret |

## Development

```bash
# Run tests
cargo test

# Check formatting + lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Run smoke test (requires Docker + Caddy)
./scripts/smoke-test.sh
```

## Documentation

- [Getting Started Guide](docs/getting-started.md)
- [Network Coexistence (external infra)](docs/network-coexistence.md)
- [Design Doc (Phase 1)](docs/slip-design.md)
- [Pod Deploys Design (Phase 2)](docs/design-v2-pod-deploys.md)
- [PRD](docs/prd.md)
- [Tech Spec](docs/tech-spec.md)

## Roadmap

See the [product roadmap](ROADMAP.md) for the deployment refactor, monitoring,
alert delivery, backup and disaster recovery milestones.

## License

[MIT](LICENSE)
