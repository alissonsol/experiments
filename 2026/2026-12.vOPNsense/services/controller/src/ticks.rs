//! Requirements: APP-005, DAT-001, MON-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c77ead-347c-46cb-b0d6-28f0904bca14
//!
//! Periodic core work: the state tick (keeps the snapshot's freshness
//! current for stream clients), the runtime-root health check every 10 s
//! (design 6.2: a failing root marks `RuntimeStorage` failed and raises a
//! critical alarm; recovery clears it), approval pruning, the daily admin
//! server certificate renewal and the systemd watchdog keep-alive.
//!
//! The health check does blocking filesystem I/O, so the loop runs it on
//! the blocking pool with a time limit: a hung device (for example a pulled
//! USB drive) marks the root failed instead of stalling the loop that sends
//! the watchdog keep-alive, and no second check is started while one is
//! still stuck.

use crate::admin_tls::{self, AdminTlsError};
use crate::app::AppState;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::{CapStatus, CapabilityId};
use vop_domain::policy::{FailurePolicy, ObservedFailure};
use vop_domain::security::Component;
use vop_recovery::Event;
use vop_storage::runtime_root::{HealthStatus, RuntimeRoot, Subdir};

/// Alarm raised while the runtime root is unhealthy.
pub const ROOT_ALARM: &str = "runtime_root_unhealthy";
/// State tick interval.
pub const STATE_TICK: Duration = Duration::from_secs(5);
/// Runtime-root health interval.
pub const HEALTH_TICK: Duration = Duration::from_secs(10);
/// Time limit of one runtime-root health check.
pub const HEALTH_LIMIT: Duration = Duration::from_secs(5);
/// Admin certificate renewal check interval.
pub const TLS_TICK: Duration = Duration::from_secs(24 * 3600);
/// Decided approvals are kept this long in memory.
pub const APPROVAL_KEEP_MS: i64 = 3_600_000;

/// Outcome of a bounded health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthOutcome {
    /// The check finished.
    Checked(HealthStatus),
    /// The check did not finish within the limit (or an earlier one is
    /// still stuck).
    TimedOut,
}

impl HealthOutcome {
    /// True for a finished, healthy check.
    pub fn is_ok(&self) -> bool {
        matches!(self, HealthOutcome::Checked(s) if s.is_ok())
    }
}

fn record_root_health(ctx: &AppState, root: &RuntimeRoot, outcome: &HealthOutcome) {
    let now = ctx.clock.now();
    let ok = outcome.is_ok();
    let detail = match outcome {
        HealthOutcome::Checked(_) if ok => format!("{} healthy", root.path().display()),
        HealthOutcome::Checked(status) => {
            format!("{}: {} ({status:?})", root.path().display(), status.code())
        }
        HealthOutcome::TimedOut => format!(
            "{}: health check did not finish within {} s (storage not responding)",
            root.path().display(),
            HEALTH_LIMIT.as_secs()
        ),
    };
    ctx.state
        .update_capability(CapabilityId::RuntimeStorage, |c| {
            c.status = if ok {
                CapStatus::Verified
            } else {
                CapStatus::Failed
            };
            c.detail = detail.clone();
            c.last_verified = Some(now);
        });
    if ok {
        ctx.state.clear_alarm(ROOT_ALARM);
    } else {
        ctx.state.raise_alarm(
            ROOT_ALARM,
            AlarmSeverity::Critical,
            Component::Controller,
            &detail,
        );
    }
}

/// Runs one runtime-root health check inline and records the outcome.
/// Returns `None` when no runtime root is configured (setup mode).
pub fn check_runtime_root(ctx: &AppState) -> Option<HealthStatus> {
    let root = ctx.runtime_root()?;
    let status = root.health_check();
    record_root_health(ctx, &root, &HealthOutcome::Checked(status.clone()));
    // Startup check: recovery is not running yet; it learns the condition
    // from the first periodic check after it starts (within HEALTH_TICK).
    set_root_error(ctx, status.is_ok());
    Some(status)
}

/// Runs the health check on the blocking pool, bounded by `limit`.
/// `in_flight` is set while a check runs; when an earlier check is still
/// stuck, no new one is started and the outcome is [`HealthOutcome::TimedOut`].
pub async fn check_runtime_root_bounded(
    ctx: &AppState,
    in_flight: &Arc<AtomicBool>,
    limit: Duration,
) -> Option<HealthOutcome> {
    check_root_with(ctx, in_flight, limit, |root| root.health_check()).await
}

async fn check_root_with(
    ctx: &AppState,
    in_flight: &Arc<AtomicBool>,
    limit: Duration,
    check: impl FnOnce(&RuntimeRoot) -> HealthStatus + Send + 'static,
) -> Option<HealthOutcome> {
    let root = ctx.runtime_root()?;
    let outcome = if in_flight.swap(true, Ordering::SeqCst) {
        HealthOutcome::TimedOut
    } else {
        let flag = Arc::clone(in_flight);
        let probe = root.clone();
        let task = tokio::task::spawn_blocking(move || {
            let status = check(&probe);
            flag.store(false, Ordering::SeqCst);
            status
        });
        match tokio::time::timeout(limit, task).await {
            Ok(Ok(status)) => HealthOutcome::Checked(status),
            Ok(Err(e)) => {
                in_flight.store(false, Ordering::SeqCst);
                tracing::error!(error = %e, "runtime-root health check failed to run");
                HealthOutcome::TimedOut
            }
            Err(_) => HealthOutcome::TimedOut,
        }
    };
    record_root_health(ctx, &root, &outcome);
    report_root_condition(ctx, outcome.is_ok()).await;
    Some(outcome)
}

/// Prefix of the `Error` reason set while the runtime root is missing in
/// fail-closed (design 7.1).
pub const ROOT_ERROR_PREFIX: &str = "runtime root missing or unwritable";

/// Shows `Error` while the root is missing under the fail-closed policy
/// (design 7.1), and clears it otherwise. The reason lives in its own
/// state input ([`crate::state::StateService::set_storage_error`]) whose
/// only writer is this function, so recovery status updates never clear it.
fn set_root_error(ctx: &AppState, ok: bool) {
    let fail_closed = matches!(
        ctx.config_txn.applied(),
        Ok(Some((_, ref cfg, _))) if cfg.failure.policy == FailurePolicy::FailClosed
    );
    let want = (!ok && fail_closed).then(|| {
        format!("{ROOT_ERROR_PREFIX} (fail-closed): restore the runtime storage, then retry")
    });
    if ctx.state.storage_error() != want {
        ctx.state.set_storage_error(want);
    }
}

/// Forwards the runtime-storage condition to recovery, which classifies
/// it as `FailureClass::RuntimeStorage`, blocks configuration changes and
/// applies the selected policy when the guest heartbeat stops too (design
/// 5.1, DAT-001), and updates the `Error` condition.
async fn report_root_condition(ctx: &AppState, ok: bool) {
    ctx.areas
        .lifecycle
        .send(Event::Condition {
            failure: ObservedFailure::RuntimeStorage,
            active: !ok,
        })
        .await;
    set_root_error(ctx, ok);
}

/// Reissues the admin server certificate when it is in its renewal
/// window (persisted under the runtime root in normal mode) and installs
/// it for new HTTPS connections. Returns whether it was reissued.
pub async fn renew_admin_tls(
    ctx: &AppState,
    now: time::OffsetDateTime,
) -> Result<bool, AdminTlsError> {
    let current = ctx.admin_tls();
    let dir = ctx.runtime_root().map(|r| r.dir(Subdir::CaAdmin));
    let renewed =
        tokio::task::spawn_blocking(move || admin_tls::renew_if_due(&current, dir.as_deref(), now))
            .await
            .map_err(|e| AdminTlsError::Io {
                path: "admin TLS renewal".into(),
                source: std::io::Error::other(e.to_string()),
            })??;
    match renewed {
        Some(fresh) => {
            ctx.set_admin_tls(fresh);
            tracing::info!("admin server certificate reissued");
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Runs the periodic work until shutdown.
pub async fn run(ctx: AppState, watchdog: Option<Duration>) {
    let mut state_tick = tokio::time::interval(STATE_TICK);
    let mut health_tick = tokio::time::interval(HEALTH_TICK);
    let mut tls_tick = tokio::time::interval(TLS_TICK);
    let mut watchdog_tick = tokio::time::interval(watchdog.unwrap_or(Duration::from_secs(3600)));
    let in_flight = Arc::new(AtomicBool::new(false));
    loop {
        tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            _ = state_tick.tick() => {
                ctx.state.tick();
                ctx.approvals.prune(APPROVAL_KEEP_MS);
            }
            _ = health_tick.tick() => {
                check_runtime_root_bounded(&ctx, &in_flight, HEALTH_LIMIT).await;
            }
            _ = tls_tick.tick() => {
                if let Err(e) = renew_admin_tls(&ctx, time::OffsetDateTime::now_utc()).await {
                    tracing::error!(error = %e, "admin server certificate renewal failed");
                }
            }
            _ = watchdog_tick.tick(), if watchdog.is_some() => crate::sys::notify::watchdog(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use std::sync::Arc;
    use vop_storage::fsprobe::FakeFsProbe;
    use vop_storage::runtime_root::{RootPolicy, RuntimeRoot};

    #[tokio::test]
    async fn root_health_drives_capability_and_alarm() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(&dir.path().join("state")).expect("fake");
        let ctx = app.ctx.clone();
        assert!(check_runtime_root(&ctx).is_none());
        let probe = Arc::new(FakeFsProbe::ext4(dir.path(), 1 << 40));
        let root_dir = dir.path().join("root");
        let root = RuntimeRoot::initialize_new_with(
            &root_dir,
            probe.clone(),
            RootPolicy::new(None, None, 0),
        )
        .expect("root");
        ctx.set_runtime_root(root);
        assert!(check_runtime_root(&ctx).expect("status").is_ok());
        let cap = ctx
            .state
            .capability(CapabilityId::RuntimeStorage)
            .expect("cap");
        assert_eq!(cap.status, CapStatus::Verified);
        probe.update(dir.path(), |i| i.read_only = true);
        let st = check_runtime_root(&ctx).expect("status");
        assert_eq!(st.code(), "read-only");
        assert_eq!(
            ctx.state
                .capability(CapabilityId::RuntimeStorage)
                .expect("cap")
                .status,
            CapStatus::Failed
        );
        assert!(
            ctx.state
                .alarms()
                .iter()
                .any(|a| a.code == ROOT_ALARM && a.is_active())
        );
        probe.update(dir.path(), |i| i.read_only = false);
        assert!(check_runtime_root(&ctx).expect("status").is_ok());
        assert!(
            !ctx.state
                .alarms()
                .iter()
                .any(|a| a.code == ROOT_ALARM && a.is_active())
        );
    }

    #[tokio::test]
    async fn bounded_checks_survive_hung_storage() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(&dir.path().join("state")).expect("fake");
        let ctx = app.ctx.clone();
        let in_flight = Arc::new(AtomicBool::new(false));
        assert!(
            check_runtime_root_bounded(&ctx, &in_flight, HEALTH_LIMIT)
                .await
                .is_none()
        );
        let probe = Arc::new(FakeFsProbe::ext4(dir.path(), 1 << 40));
        let root = RuntimeRoot::initialize_new_with(
            dir.path().join("root"),
            probe,
            RootPolicy::new(None, None, 0),
        )
        .expect("root");
        ctx.set_runtime_root(root);
        let ok = check_runtime_root_bounded(&ctx, &in_flight, HEALTH_LIMIT)
            .await
            .expect("outcome");
        assert!(ok.is_ok(), "{ok:?}");
        // A hanging check times out and marks the root failed.
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let hung = check_root_with(&ctx, &in_flight, Duration::from_millis(50), move |r| {
            let _ = release_rx.recv();
            r.health_check()
        })
        .await
        .expect("outcome");
        assert_eq!(hung, HealthOutcome::TimedOut);
        assert!(!hung.is_ok());
        let cap = ctx
            .state
            .capability(CapabilityId::RuntimeStorage)
            .expect("cap");
        assert_eq!(cap.status, CapStatus::Failed);
        assert!(cap.detail.contains("did not finish"), "{}", cap.detail);
        // While it is stuck no second check is started.
        assert_eq!(
            check_runtime_root_bounded(&ctx, &in_flight, HEALTH_LIMIT).await,
            Some(HealthOutcome::TimedOut)
        );
        release_tx.send(()).expect("release");
        for _ in 0..200 {
            if !in_flight.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            check_runtime_root_bounded(&ctx, &in_flight, HEALTH_LIMIT)
                .await
                .expect("outcome")
                .is_ok()
        );
        assert!(
            !ctx.state
                .alarms()
                .iter()
                .any(|a| a.code == ROOT_ALARM && a.is_active())
        );
        // A panicking check is reported, not propagated.
        let panicked = check_root_with(&ctx, &in_flight, HEALTH_LIMIT, |_| panic!("probe"))
            .await
            .expect("outcome");
        assert_eq!(panicked, HealthOutcome::TimedOut);
        assert!(!in_flight.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn admin_certificate_is_renewed_while_running() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let now = time::OffsetDateTime::now_utc();
        let before = ctx.admin_tls().server_fingerprint().grouped();
        assert!(!renew_admin_tls(&ctx, now).await.expect("not due"));
        assert_eq!(ctx.auth.admin_cert_fp(), before);
        assert!(
            renew_admin_tls(&ctx, now + time::Duration::days(380))
                .await
                .expect("due")
        );
        let after = ctx.admin_tls().server_fingerprint().grouped();
        assert_ne!(after, before);
        assert_eq!(ctx.auth.admin_cert_fp(), after);
    }

    #[tokio::test]
    async fn run_stops_on_shutdown() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let task = tokio::spawn(run(ctx.clone(), Some(Duration::from_millis(10))));
        tokio::time::sleep(Duration::from_millis(50)).await;
        ctx.shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("stops")
            .expect("join");
    }
}
