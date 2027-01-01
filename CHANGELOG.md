# Changelog

All notable changes to slip are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.2] - 2027-01-01

### Added

- 1Password app and preview bindings can select a systemd `credential` for
  provider checks and deployments. Existing bindings keep the shared default.

## [0.4.1] - 2026-12-31

### Fixed

- Rapid redeployments of the same tag could reuse a container name while
  the previous release was still serving. Runtime names now use random
  suffixes for app containers, image extraction and hooks.

### Tests

- Check health settings in the container, pod, worker and smoke fixtures.
- Exercise immutable redeployments on Docker and Podman. Check that failed
  HTTP probes and early container exits leave the serving release intact.

## [0.4.0] - 2026-12-26

### Secrets and development

- Declare required and optional keys, mappings and stage-specific Environments
  in `slip.toml`. The daemon controls access. Preview deployments require
  a separate grant when using 1Password.
- Run commands with development secrets using `slip run`. Check requirements
  with `slip secrets check` and provider drift with `slip doctor --check-provider APP`.
- Rotate secrets with `slip redeploy APP --wait` without pulling a mutable tag.
  Serving state records declarations and provider versions, not secret values.

### Deployment internals

- Split the workspace into focused libraries behind the same two binaries.
  The CLI builds without the daemon, container runtime or SQLite. The deployment
  engine runs without the HTTP server. Both sides use shared protocol types.
- Share image configuration and secret resolution across production and
  previews. Separate candidate startup, hooks, routing, rollback and request
  handling. Use the same saved routes for recovery and reconciliation.
- Preserve the serving preview on preflight failure and keep deployment
  history writes in transition order. Recreate rollback selects secrets
  for the previous image rather than forwarding the failed candidate's keys.

## [0.3.1] - 2026-12-26

- `slipd` can read a 1Password Environment at deploy time for a container or
  worker. Bind each app to an Environment ID in the daemon config and supply
  a read-only service account through a systemd credential. No sync is needed.
- Run `slipd --check --check-provider APP` to verify access without deploying.
  A failed read stops deployment before the existing workload is replaced.
- Bound apps reject local secret uploads, previews and pod deployments.
  Apps without a binding keep the previous local store and sync behaviour.

## [0.3.0] - 2026-12-25

### Added

- `slip secrets sync` copies explicitly selected 1Password Environment keys
  into an app's on-disk secret store. Uploads require `--server`. Use
  `--dry-run` to validate the selection locally and rerun sync after rotation.
  Sync never prunes other keys.

### Security

- Upgrade `slipd` to enable the server safeguards. The public secrets API
  rejects writes and deletes for reserved `__` keys. Batch updates stage
  all values first and attempt rollback on write failures.
- Deploys and previews fail closed if app secrets or a configured env file
  cannot be read, before stopping existing workloads or evicting previews.

## [0.2.5] - 2026-12-25

### Added

- **Container controls (#74, Brandon Cook).** Docker and Podman apps can set
  `[app].command` as an argument array and limit the number of processes with
  `pids_limit`. The optional `[security]` section supports a non-root user,
  a read-only root filesystem, `no_new_privileges`, dropped capabilities,
  and tmpfs mounts. These controls also apply to preview containers.
- **Loopback HTTP routing (#75, Brandon Cook).** Set `routing.listen` to an
  address such as `127.0.0.1:14889` to serve an app through Caddy without a
  public domain. Individual `[[routing.routes]]` entries also accept `listen`.
  Listeners require a unique IPv4 or IPv6 loopback address and port, and
  cannot share a route with a hostname or TLS settings.

### Changed

- **Container restarts (#74, Brandon Cook).** Newly created app containers
  use the `unless-stopped` restart policy. Preview containers use `no`
  because Slip manages their expiry.

### Fixed

- Test the same conditional Caddy configuration writes in the Podman
  deployment contract that Slip uses in production.
- Reject workers that restart during startup before replacing the previous worker.
- Preserve memory and CPU limits when `slip apply` updates older servers.
- Use the previous image’s configuration during recreate fallback.
- Honor Podman tmpfs ownership when both IDs match the configured container user.
- Prevented Caddy route ID collisions between loopback listeners and apps
  whose names start with `listen-` (#75).
- Made listener swaps and removals atomic per app, preserving concurrent
  Caddy edits. Switching to loopback now fails if Slip cannot remove the
  public route (#75).

## [0.2.1] - 2026-12-25

- Keep the replacement running if the deploy deadline passes while draining
  the previous container. Clean up failed candidates, including pods, and
  attempt rollback if a recreate deployment times out.
- Give cleanup its own timeout of at least 30 seconds. Report deployment
  completion only after the previous workload's drain period ends.
- Track the serving deployment separately from the latest failed attempt and
  save the restored container and routes after a successful rollback.
- Verify the current deployment before restoring its routes. With
  `slipd --recover-stopped`, also try to restart previously active, owned
  application containers and workers at daemon startup. See
  [startup recovery](docs/getting-started.md#startup-recovery) before enabling it.
- Replace deployment state files atomically and preserve the last applied
  configuration when updating a deployment.
- Restore each hostname to its own Caddy route slot during startup and
  periodic reconciliation. Previously the last hostname could replace the first.
- Preserve existing directory ownership when rerunning the installer, including
  managed PostgreSQL data and application volumes.
- Add the `pre_swap` one-shot deploy hook. It runs before starting the replacement
  and is skipped on rollback. Use backwards-compatible migrations: switching
  back to a previous image does not undo the hook's effects.

Upgrading from 0.1.x? Follow the 0.2.0 database backup and migration notes below
before starting the new daemon.

## [0.2.0] - 2026-12-07

Slip can now run managed PostgreSQL 18.4 and provision isolated databases
for apps that declare a dependency on it. PostgreSQL is the only provider;
S3, KV, and preview bindings are not available in this release.

### Platform and upgrade notes

- **Back up before upgrading.** On first start, `slipd` applies an additive
  SQLite migration to `slip.db`. Take a consistent backup of the database,
  configuration, and secrets before starting the new daemon. To roll back to
  0.1.1, restore the pre-upgrade database and configuration rather than
  pointing the old daemon at the migrated database.
- **Managed services require Linux with `openat2` and a rootful runtime.**
  The managed-service contract tests run against rootful Podman, not native
  macOS or rootless Podman. Before enabling services, ensure
  `<storage.path>/services` already exists, is owned by root with mode
  `0700`, and is accessible to `slipd`. Do not put symlinks in its path or
  mount other volumes beneath it. If you rerun `install.sh`, recheck the
  directory ownership: the installer recursively changes ownership of the
  data directory to the Slip service user.
- **Ubuntu 26.04 with Podman 5.7.0:** use the distro `runc` runtime for managed
  services. In testing, `crun` stalled during PostgreSQL startup with
  AppArmor denials; `runc` passed with AppArmor still enforcing. See the
  [managed service guide](docs/services-framework.md#supported-platforms)
  for the tested configurations.
- **Removal is not an upgrade or purge.** `slip services rm` refuses active
  bindings unless forced. Both forms retain data and secrets. Re-add the
  same name, version, and configuration to reattach the retained instance.
  Back up service data and secrets, including app-binding credentials, with
  `slip.db`. Host-reboot persistence is a manual release check, not a CI
  test.

### Added

- **Managed PostgreSQL (SLIP-106, #69 and #70).** Use `slip services add
  postgres` to provision a digest-pinned PostgreSQL 18.4 instance on Slip's
  network, with no published host ports. Use `slip services list`,
  `slip services status`, or `slip services rm` to manage it. These
  operations are also available through the authenticated management API.
  Slip reconciles the service at startup and periodically afterward, and
  verifies container ownership before changing or removing it.
- **App service bindings (SLIP-107, #71).** Add `[needs.db]` with
  `type = "postgres"` to an app's `slip.toml` and run `slip apply` to
  provision a database and role. The next deploy injects `DATABASE_URL`;
  other aliases get a prefix, such as `ANALYTICS_DATABASE_URL`. Status
  shows key names, not credentials. Detaching and reattaching the same app
  need preserves its data and credentials.

## [0.1.1] - 2026-08-16

Patch release of three backward-compatible fixes to `0.1.0`. **Upgrade every
`0.1.0` install that shares a Caddy instance with Slip. SLIP-125 stops Slip
from deleting TLS automation policies it does not own, but upgrading cannot
restore external policies that `0.1.0` already removed. Re-add those by
hand.**

### Fixed

- **Fix false `tailscale.manager_module` fail in `slip doctor` (SLIP-124).** `slip doctor` now checks the Tailscale Caddy certificate manager via `caddy list-modules` instead of the undocumented admin API `/modules/` endpoint (always 404 on standard Caddy). A present module passes, a confirmed absence fails, and an unavailable inspection warns rather than fails.

- **Preserve externally managed Caddy TLS policies during reconciliation (SLIP-125).** Slip now updates only TLS automation policies it owns, preventing certificate renewal configuration for unrelated routes from being deleted. Upgrading prevents future deletion but does not restore policies already removed by `0.1.0`; re-add those manually.
- **Verify prebuilt archive checksums independent of local filename (SLIP-123).** `install.sh` downloaded the release archive as `slip.tar.gz` while the published `.sha256` sidecar named the release asset (`slip-<target>.tar.gz`), so `sha256sum -c` looked for a file that did not exist and verification always failed. The installer now extracts the expected digest from the sidecar, computes the archive digest under its local name, and compares them directly: the sidecar filename field is treated as untrusted and ignored. Malformed or mismatched digests fail with a prescriptive error before extraction or installation.

## [0.1.0] - 2026-08-15

First tagged release. Everything below describes changes made during
pre-release development on `main`, so the "Changed (breaking)" entries are
relative to earlier unreleased states rather than to a published version —
a fresh install of 0.1.0 has nothing to migrate.

### Changed (breaking)

- **`[deploy] tls` now defaults to `acme`, was `internal` (#53).** The deploy
  webhook is called from CI, and `internal` issues a Caddy self-signed
  certificate that public runners cannot verify — so the default configuration
  was incompatible with the workflow slip exists to serve. The new default
  issues a publicly trusted Let's Encrypt certificate.

  Current behaviour replaced: `[deploy] domain` with no `tls` set produced a
  self-signed certificate. It now attempts ACME issuance, which requires the
  domain to resolve to the host with ports 80/443 reachable, and requires
  `[caddy] acme_email` — slipd refuses to start without it rather than falling
  back to self-signed. Hosts that cannot satisfy that must set `tls`
  explicitly: `cloudflare-dns01` (no inbound reachability needed),
  `tailscale` (`*.ts.net` hosts), or `internal` (local/private use).

  `slip server init --tls` defaults to `acme` to match. See
  `docs/getting-started.md` §5 for the strategy table.

- **`[registry]` → `[registries.<name>]` (SLIP-105).** The single
  `[registry] ghcr_token` field is **removed**. Replace it with a named
  `[registries.<name>]` table:

  ```toml
  # before (removed)
  [registry]
  ghcr_token = "${GHCR_TOKEN}"

  # after
  [registries.ghcr]
  url = "ghcr.io"
  username = "slip"
  token = "${GHCR_TOKEN}"
  ```

  `url` is `host[:port]` (no scheme, no trailing slash, no path). `username`
  is optional (anonymous pulls if absent). `token` is an env-ref like
  `"${GHCR_TOKEN}"` or a literal, resolved at load time. An empty map (no
  `[registries]` table) is valid — anonymous pulls. Multiple named registries
  are supported. See `docs/registry-runbook.md` and `slip registry login --help`.

### Fixed

- **`slip apply` 422 on any config with a duration (#52).** The CLI serialized
  durations as floats (`"drain_timeout": 30.0`) while the daemon deserializes
  them through `duration_serde`, which reads a string (`"30s"`) — so a
  `slip.toml` that passed `slip validate` could not be pushed. Create and
  update payloads now emit the canonical string form. This affected
  `deploy.drain_timeout`, `deploy.timeout`, and `health.interval` /
  `health.timeout` / `health.start_period`.
- **`SLIP_TOKEN` is now read (#51).** `resolve_token` only ever checked the
  `--token` flag, while the help text, `docs/cli.md`, and
  `docs/getting-started.md` all documented an env fallback. An
  exported-but-empty `SLIP_TOKEN` still fails the auth check rather than
  sending an empty bearer token.
- **Sub-second durations survive serialization.** `duration_serde` serialized
  via `as_secs()`, so a `500ms` health interval came back as `"0s"`. Values
  below a second now render as milliseconds, so `slip apply` no longer reports
  drift that cannot converge.
- **`acme` / `cloudflare-dns01` on a `*.ts.net` host now fail at config load**
  with a pointer to `tls = "tailscale"`, instead of failing later at issuance:
  a public CA cannot validate a Tailscale domain.

### Added

- `slip_core::format_duration(&Duration) -> String` — renders the canonical
  wire form (`"30s"`, `"1500ms"`) that `parse_duration` accepts.

- `slip_core::RegistriesConfig` / `RegistryEntry` config types (replace
  `RegistryConfig`).
- `slip_core::normalize_registry_url(url) -> Result<String, ConfigError>` —
  normalizes a registry URL (strips scheme + trailing slash, rejects path
  components).
- **`slip registry login` / `logout` / `list` (SLIP-105)** — CLI to store
  registry credentials in the daemon secrets store (0600, `__registry`
  namespace). `login <url> [--username <u>] [--token-stdin]` reads the token
  from stdin (preferred) or an interactive `dialoguer::Password` prompt; no
  `--token`/`--password` value flag (anti-leak). `logout <url>` removes;
  `list` prints a table or `--json` array (never the token). Exit codes:
  0 ok · 2 usage (bad url) · 3 auth · 4 not-found · 1 generic/conn-error.
- **Management API: `PUT/DELETE/GET /v1/registries[...]` (SLIP-105)** —
  store/list/remove registry credentials (Bearer admin auth). `GET
  /v1/registries` merges TOML-declared + store creds; `hasCredential` +
  `credentialSource` (camelCase `--json`); never echoes the password.
- **Per-image credential resolution (SLIP-105)** — slip resolves the correct
  credential for each image at pull time via host match against the merged
  registry table (TOML tokens + store creds). Store creds override TOML
  tokens on URL-match; the merged table is recomputed every deploy so
  `slip registry login` takes effect without a daemon restart. Two
  registries in one deploy cycle (main on `ghcr.io`, sidecar on
  `localhost:5000`) each get their own resolved credential. See
  `docs/registry-runbook.md`.
- **`slipd --check` warn-mode + `--env-file` (SLIP-105)** — `--check` now
  warns (exit 0) on unresolved `${ENV}` instead of hard-failing (exit 1),
  matching the `resolve_env_vars_warn` doc comment.
  New `--env-file <path>` parses a systemd `KEY=value` EnvironmentFile and
  pre-populates the process env before resolving config placeholders, so
  `--check --env-file /etc/slip/slip.env` fully resolves and exits 0 clean.
  Structural errors (parse fail, name mismatch) still hard-fail (exit 1).
  Production `load_config` (non-check) is unchanged.
- `slip_core::load_config_check`, `load_config_with_mode`, `parse_env_file`,
  `ResolveMode` (config API for warn-mode + env-file parsing).
- `docs/registry-runbook.md` — GHCR + multi-registry runbook, the
  `[registries.<name>]` migration, and the "don't bootstrap with manual
  `podman push`" anti-pattern warning.
