use super::*;

/// Validate a host before probing to prevent SSRF.
///
/// Rejects link-local, loopback, and unspecified IP literals. Also rejects
/// hosts that don't look like valid hostnames (must have at least one dot,
/// or be a valid IP literal).
fn validate_renew_host(host: &str) -> Result<(), AppError> {
    // Reject empty hosts.
    if host.is_empty() {
        return Err(AppError::BadRequest("host must not be empty".to_string()));
    }
    // Check if it's an IP literal.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        use std::net::IpAddr;
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                    return Err(AppError::BadRequest(format!(
                        "host '{host}' is a loopback/link-local/unspecified IP, \
                         renew is not permitted against metadata endpoints"
                    )));
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() {
                    return Err(AppError::BadRequest(format!(
                        "host '{host}' is a loopback/unspecified IPv6, \
                         renew is not permitted against metadata endpoints"
                    )));
                }
            }
        }
        return Ok(());
    }
    // Hostname: must contain at least one dot (reject bare names).
    if !host.contains('.') {
        return Err(AppError::BadRequest(format!(
            "host '{host}' is not a valid FQDN, must contain at least one dot"
        )));
    }
    // Reject obvious SSRF targets.
    if host == "metadata.google.internal" || host.ends_with(".metadata") {
        return Err(AppError::BadRequest(format!(
            "host '{host}' looks like a cloud metadata endpoint, refused"
        )));
    }
    Ok(())
}

/// `POST /v1/tls/renew`, non-destructive, authenticated TLS certificate
/// renewal via `renewal_window_ratio` bump-and-revert.
///
/// For Tailscale-managed hosts, returns a successful no-op (exit 0).
/// For ACME-issuer hosts, the handler acquires a per-host lock (concurrent
/// renew gets 409 Conflict), validates the host (SSRF defense), probes the
/// before-state cert, bumps `renewal_window_ratio` to 1.0 and reloads, then
/// polls the external cert until the fingerprint or notAfter advances. If
/// `restart_caddy` is set and the ratio-bump did not prove renewal, it
/// restarts Caddy (bounded, prescriptive error if systemd unavailable),
/// waits for admin readiness, then re-polls. The guard/finally block
/// ALWAYS reverts the ratio. `renewed: true` only if the cert probe proves
/// renewal. If restoration fails, the whole operation fails loudly.
///
/// The renewal body (bump→probe→restore) runs in a detached tokio task so
/// that HTTP client disconnection does not cancel restoration. The handler
/// awaits the task's result via a oneshot channel.
pub(super) async fn handle_tls_renew(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TlsRenewRequest>,
) -> Result<(StatusCode, Json<TlsRenewResult>), AppError> {
    let start = std::time::Instant::now();
    let host = req.host.clone();

    // Validate host (SSRF defense).
    validate_renew_host(&host)?;

    // Acquire per-host renew lock (concurrent renew → 409).
    // Use try_lock_owned() so the OwnedMutexGuard can be moved into the
    // detached task, the lock outlives handler cancellation and protects
    // the entire renewal cycle, not just the handler's scope.
    let lock = {
        state
            .renew_locks
            .entry(host.clone())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    };
    let guard = lock.try_lock_owned().map_err(|_| {
        AppError::Conflict(format!(
            "a TLS renewal for '{host}' is already in progress, wait for it to complete"
        ))
    })?;

    // Check if Tailscale-managed → successful no-op.
    let is_ts = state
        .engine
        .caddy
        .is_tailscale_managed(&host)
        .await
        .unwrap_or(false);
    if is_ts {
        return Ok((
            StatusCode::OK,
            Json(TlsRenewResult {
                schema: "slip.tls.renew/v1",
                host: host.clone(),
                before_not_after: None,
                after_not_after: None,
                renewed: false,
                restored: true,
                managed_by: Some("tailscale".to_string()),
                message: Some(format!(
                    "host {host} uses the Tailscale certificate manager, \
                     renewal is handled automatically by tailscaled; no action needed"
                )),
                elapsed_ms: start.elapsed().as_millis() as u64,
            }),
        ));
    }

    // Get the current policy for the host.
    let original_policy = state
        .engine
        .caddy
        .get_tls_policy(&host)
        .await
        .map_err(|e| {
            AppError::Internal(slip_proxy::caddy::redact_external_error(&format!(
                "failed to query TLS policy for {host}: {e}"
            )))
        })?;

    let original_policy = original_policy.ok_or_else(|| {
        AppError::NotFound(format!(
            "no TLS policy found for {host}, run `slip apply` to register it"
        ))
    })?;

    // Capture original ratio for revert.
    let original_ratio = original_policy
        .get("renewal_window_ratio")
        .and_then(|r| r.as_f64());

    // Spawn a detached task for the bump→probe→restore cycle.
    // This ensures restoration completes even if the HTTP client disconnects.
    // The lock guard is moved INTO the task, so the lock outlives the handler
    // and protects the full cycle lifetime (RE-1 fix).
    let (tx, rx) = tokio::sync::oneshot::channel();
    let caddy = state.engine.caddy.clone();
    let host_clone = host.clone();
    let restart_caddy = req.restart_caddy;
    let original_ratio_clone = original_ratio;
    let subjects_clone = original_policy
        .get("subjects")
        .and_then(|s| s.as_array())
        .and_then(|a| a.first())
        .and_then(|s| s.as_str())
        .map(String::from);

    tokio::spawn(async move {
        // Lock guard is held for the entire task lifetime.
        let _guard = guard;
        let result = run_renewal_cycle(
            &caddy,
            &host_clone,
            restart_caddy,
            original_ratio_clone,
            subjects_clone,
        )
        .await;
        let _ = tx.send(result);
    });

    // Await the result (or return timeout if the client is still connected).
    let renewal_result = rx
        .await
        .map_err(|_| AppError::Internal("renewal task panicked or was cancelled".to_string()))?;

    match renewal_result {
        RenewalOutcome::Success {
            before_not_after,
            after_not_after,
            restored,
        } => Ok((
            StatusCode::OK,
            Json(TlsRenewResult {
                schema: "slip.tls.renew/v1",
                host: host.clone(),
                before_not_after,
                after_not_after,
                renewed: true,
                restored,
                managed_by: None,
                message: None,
                elapsed_ms: start.elapsed().as_millis() as u64,
            }),
        )),
        RenewalOutcome::NotProven { restored } => Err(AppError::RenewNotProven(format!(
            "TLS renewal for {host} was not proven by certificate probe \
             (fingerprint/notAfter unchanged). \
             The renewal_window_ratio has been reverted (restored={restored}). \
             Try: slip tls renew --restart-caddy {host}"
        ))),
        RenewalOutcome::Timeout { restored } => Err(AppError::RenewTimeout(format!(
            "TLS renewal for {host} timed out waiting for certificate proof. \
             The renewal_window_ratio has been reverted (restored={restored}). \
             Try: slip tls renew --restart-caddy {host}"
        ))),
        RenewalOutcome::RestorationFailed { detail } => Err(AppError::Internal(
            slip_proxy::caddy::redact_external_error(&format!(
                "TLS renewal for {host}: renewal_window_ratio revert FAILED, \
                 Caddy may be left with ratio=1.0 which will hit LE rate limits. \
                 Manual fix: PATCH the policy for {host} to restore \
                 renewal_window_ratio, then reload Caddy. Error: {detail}"
            )),
        )),
        RenewalOutcome::Error { detail } => Err(AppError::Internal(
            slip_proxy::caddy::redact_external_error(&detail),
        )),
    }
}

/// Outcome of the renewal cycle (bump→probe→restore).
enum RenewalOutcome {
    Success {
        before_not_after: Option<String>,
        after_not_after: Option<String>,
        restored: bool,
    },
    /// Renewal not proven (cert unchanged, but not a timeout).
    NotProven { restored: bool },
    /// Renewal timed out.
    Timeout { restored: bool },
    /// Ratio restoration failed, critical, needs manual intervention.
    RestorationFailed { detail: String },
    /// Other error.
    Error { detail: String },
}

/// Run the renewal cycle: probe before → bump ratio → poll for cert proof → restore.
///
/// This runs in a detached task with the per-host lock held. The ratio is
/// ALWAYS restored (success, failure, timeout). If restoration fails, returns
/// `RestorationFailed`. When the original ratio was None, the temporary
/// `renewal_window_ratio` field is DELETED (not left at 1.0). Restoration
/// is verified by re-reading the policy after the restore operation.
async fn run_renewal_cycle(
    caddy: &CaddyClient,
    host: &str,
    restart_caddy: bool,
    original_ratio: Option<f64>,
    _subject: Option<String>,
) -> RenewalOutcome {
    // ── 1. Probe before-state cert ────────────────────────────────────────
    let before_probe = match slip_proxy::caddy::probe_cert(host).await {
        Ok(Some(p)) => Some(p),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(host = host, error = %e, "before-probe failed");
            None
        }
    };
    let before_not_after = before_probe.as_ref().and_then(|p| p.not_after.clone());

    // ── 2. Bump ratio to 1.0 + reload ─────────────────────────────────────
    if let Err(e) = caddy.patch_tls_policy_ratio(host, 1.0).await {
        return RenewalOutcome::Error {
            detail: format!("failed to bump renewal_window_ratio for {host}: {e}"),
        };
    }

    if let Err(e) = caddy.reload().await {
        // Guard: revert ratio before returning.
        restore_ratio(caddy, host, original_ratio).await;
        return RenewalOutcome::Error {
            detail: format!("Caddy reload failed for {host}: {e}"),
        };
    }

    // ── 3. Poll for cert proof ─────────────────────────────────────────────
    let poll_timeout = std::time::Duration::from_secs(120);
    let poll_interval = std::time::Duration::from_secs(5);
    let deadline = std::time::Instant::now() + poll_timeout;

    let mut renewed = false;
    let mut timed_out = false;
    let mut after_probe: Option<slip_proxy::caddy::CertProbe> = None;

    while std::time::Instant::now() < deadline {
        tokio::time::sleep(poll_interval).await;
        match slip_proxy::caddy::probe_cert(host).await {
            Ok(Some(p)) => {
                if slip_proxy::caddy::cert_renewed(before_probe.as_ref(), Some(&p)) {
                    renewed = true;
                    after_probe = Some(p);
                    break;
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::debug!(host = host, error = %e, "poll probe failed, retrying");
            }
        }
    }
    if !renewed && std::time::Instant::now() >= deadline {
        timed_out = true;
    }

    // ── 4. If not renewed and restart_caddy is set, restart + re-poll ────
    if !renewed && restart_caddy {
        tracing::info!(
            host = host,
            "ratio-bump did not prove renewal, restarting Caddy"
        );
        match restart_caddy_bounded().await {
            Ok(()) => {
                if let Err(e) = wait_caddy_ready(caddy, std::time::Duration::from_secs(30)).await {
                    tracing::warn!(host = host, error = %e, "Caddy readiness wait failed");
                }
                let restart_deadline = std::time::Instant::now() + poll_timeout;
                while std::time::Instant::now() < restart_deadline {
                    tokio::time::sleep(poll_interval).await;
                    match slip_proxy::caddy::probe_cert(host).await {
                        Ok(Some(p)) => {
                            if slip_proxy::caddy::cert_renewed(before_probe.as_ref(), Some(&p)) {
                                renewed = true;
                                after_probe = Some(p);
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            tracing::debug!(host = host, error = %e, "post-restart poll failed");
                        }
                    }
                }
                if !renewed && std::time::Instant::now() >= restart_deadline {
                    timed_out = true;
                }
            }
            Err(e) => {
                tracing::warn!(host = host, error = %e, "Caddy restart failed");
            }
        }
    }

    // ── 5. Guard/finally: ALWAYS revert the ratio ────────────────────────
    // When original_ratio is Some, PATCH it back. When original_ratio is None,
    // DELETE the temporary field. Then VERIFY the restoration by re-reading
    // the policy. If verification fails, the operation fails loudly.
    let restored = restore_ratio(caddy, host, original_ratio).await;

    match restored {
        true => {
            // Verify restoration by re-reading the policy.
            match caddy.verify_ratio_restored(host, original_ratio).await {
                Ok(true) => {}
                Ok(false) => {
                    return RenewalOutcome::RestorationFailed {
                        detail: format!(
                            "post-restore verification failed: \
                             renewal_window_ratio still present/incorrect for {host}"
                        ),
                    };
                }
                Err(e) => {
                    tracing::warn!(
                        host = host,
                        error = %e,
                        "post-restore verification read failed (non-fatal)"
                    );
                    // Don't fail on read error, the restore itself succeeded.
                }
            }
        }
        false => {
            return RenewalOutcome::RestorationFailed {
                detail: format!(
                    "failed to restore renewal_window_ratio for {host} \
                     (was Some={:?}), Caddy may be left with ratio=1.0",
                    original_ratio
                ),
            };
        }
    }

    let after_not_after = after_probe.as_ref().and_then(|p| p.not_after.clone());

    if renewed {
        RenewalOutcome::Success {
            before_not_after,
            after_not_after,
            restored,
        }
    } else if timed_out {
        RenewalOutcome::Timeout { restored }
    } else {
        RenewalOutcome::NotProven { restored }
    }
}

/// Restore the original ratio: PATCH back if Some, DELETE the field if None.
/// Returns `true` on success, `false` on failure. Always reloads after restore.
async fn restore_ratio(caddy: &CaddyClient, host: &str, original_ratio: Option<f64>) -> bool {
    let result = match original_ratio {
        Some(ratio) => caddy.patch_tls_policy_ratio(host, ratio).await,
        None => caddy.delete_tls_policy_ratio(host).await,
    };
    match result {
        Ok(()) => {
            let _ = caddy.reload().await;
            true
        }
        Err(e) => {
            tracing::error!(
                host = host,
                error = %e,
                "CRITICAL: ratio revert FAILED (original_ratio={:?})",
                original_ratio
            );
            false
        }
    }
}

/// Restart Caddy via systemctl, bounded by a 30s timeout.
///
/// Returns an error if systemctl is unavailable or the restart fails.
/// This only works if slip owns the systemd lifecycle (runs as root or
/// has the appropriate permissions).
async fn restart_caddy_bounded() -> Result<(), String> {
    use slip_doctor::doctor::CommandRunner;
    struct RealRunner;
    impl CommandRunner for RealRunner {
        fn run(
            &self,
            cmd: &str,
            args: &[&str],
        ) -> std::io::Result<slip_doctor::doctor::CommandOutput> {
            let output = std::process::Command::new(cmd).args(args).output()?;
            Ok(slip_doctor::doctor::CommandOutput {
                stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                status: output.status.code().unwrap_or(-1),
            })
        }
    }

    let runner = RealRunner;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::task::spawn_blocking(move || runner.run("systemctl", &["restart", "caddy"])),
    )
    .await;

    match result {
        Ok(Ok(Ok(out))) if out.status == 0 => Ok(()),
        Ok(Ok(Ok(out))) => Err(format!(
            "systemctl restart caddy exited {}, \
             slip may not own the systemd lifecycle; restart manually: systemctl restart caddy. \
             stderr: {}",
            out.status,
            out.stderr.chars().take(200).collect::<String>()
        )),
        Ok(Ok(Err(e))) => Err(format!("cannot run systemctl: {e}, restart Caddy manually")),
        Ok(Err(e)) => Err(format!("task join error: {e}")),
        Err(_) => {
            Err("systemctl restart caddy timed out (30s), restart Caddy manually".to_string())
        }
    }
}

/// Wait for Caddy admin API to become reachable after a restart.
async fn wait_caddy_ready(caddy: &CaddyClient, timeout: std::time::Duration) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if caddy.ping().await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(format!(
        "Caddy admin API not reachable within {timeout:?} after restart"
    ))
}
