# Slip roadmap

Slip should make it easy to answer three questions: What is running? What
changed? Can I recover it on another machine? We plan to answer those before
adding more managed services. These milestones describe intent, not release
dates or guarantees. See the [changelog](CHANGELOG.md) for shipped behaviour.

| Milestone | Operator outcome |
| --- | --- |
| 0.2.x | Recover verified deployments, protect serving workloads and control container access. |
| 0.3.x | Sync secrets explicitly or read them directly from 1Password at deploy time. |
| 0.4.0 | Declare and rotate secrets without a rebuild. Separate deployment, recovery and provider code. |
| 0.5.0 | Detect failures and deliver useful deployment and recovery events. |
| 0.6.0 | Restore an application on a replacement host from a verified backup. |
| 1.0.0 | Publish stable configuration, CLI, API, upgrade and recovery contracts. |

## 0.4.0: Secrets

The project declares the keys it needs. The operator grants access to a
specific provider and Environment. A project can request fewer keys, but
cannot extend that grant.

- Required and optional keys, stage selection, preflight checks
  and separate preview permissions.
- Key aliases, local development and redeployment of the running
  image after rotation.
- Provider diagnostics and content version comparisons. A change
  should prompt an operator decision, not restart an application.

## 0.4.0: Deployment architecture

Separate request handling from rollout, workload creation, traffic switching,
retirement and recovery. Keep desired configuration distinct from observed
runtime state. Give production and preview deployments the same validation
and provider rules, with explicit differences in access and lifetime.

The tests should show which workload serves traffic after a timeout, a failed
health check, an interrupted route update or a restart. Keep existing config
files and persisted state readable across upgrades.

## 0.5.0: Monitoring and alerts

Slip should report what it observes. Existing monitoring tools should own
dashboards, paging schedules and long-term retention.

- **Deployment history:** Record accepted, started, switched, completed,
  failed and rolled-back events. Include event ID, app, deployment ID, time,
  image identity, duration and a safe reason code. Separate a failed attempt
  from an outage of the serving release.
- **Health after deployment:** Check container exits, worker restart loops,
  repeated HTTP probe failures and proxy route drift. Distinguish an
  unreachable runtime from a confirmed outage. Use consecutive failures and
  recovery thresholds to avoid alerting on a single missed probe.
- **Delivery:** Send signed webhooks for state changes and recovery. Bound
  retry attempts and queue size. Expose failed deliveries and support replay
  with the same event ID so receivers can discard duplicates. A broken
  receiver must not block a deployment.
- **Metrics:** Offer a protected Prometheus endpoint for deploy outcomes and
  duration, app health, reconciliation failures and notification backlog.
  Keep deployment IDs and image tags out of metric labels. Exclude secret
  values, command output and raw provider errors from every channel.

**Acceptance drill:** Deploy a bad image behind a healthy release. Expect a
deployment failure, not a downtime alert. Stop the serving container, verify
one outage notification, restore it and verify one recovery notification.
Repeat with the receiver offline and check delivery after it returns.

## 0.6.0: Backup and disaster recovery

Startup recovery assumes the host and its data still exist. Disaster recovery
must also work when the original host is gone.

- **Scope:** Inventory app configuration, deployment state, image digests,
  SQLite history, persistent volumes, managed PostgreSQL databases and
  external dependencies. Report anything the backup cannot recover. Record
  provider references, never resolved 1Password values or service tokens.
  Give local secrets a separate encrypted recovery path.
- **Consistency:** Use SQLite's backup mechanism and database-aware PostgreSQL
  backups. Require a snapshot or a documented pause for writable volumes.
  Record the consistency point and application version in a versioned manifest.
- **Storage:** Support scheduled encrypted backups to S3-compatible storage,
  integrity checks, retention policies and optional immutable copies. Keep
  recovery keys off the original host. Retain the last verified backup when
  a new run fails. Report failures and backup age through the event system.
- **Restore:** Preview the restore plan before writing. Check available disk,
  image availability, runtime compatibility, credentials and dependency order.
  Restore to an isolated target by default. Verify checksums, database
  connectivity, app health and worker behaviour before routing traffic.
  Require explicit confirmation before overwriting data or switching traffic.

**Acceptance drill:** Start with a clean host and no access to the original
disk. Restore from off-host storage, supply credentials separately, verify
known records and files, then switch traffic. Measure data loss against the
recovery point objective and elapsed restoration time against the recovery
time objective. Repeat with a corrupt archive and missing credentials.
Neither failure should overwrite a working deployment.

## 1.0.0: Operational guarantees

Publish the supported runtime matrix, schema and API compatibility policy,
upgrade and rollback procedures, and tested recovery limits. Make the
monitoring and restore drills repeatable release checks. Document which
failures Slip can repair automatically and which need operator action.
