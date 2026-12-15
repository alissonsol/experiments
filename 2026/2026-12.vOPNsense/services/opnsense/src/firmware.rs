//! Requirements: IMG-003, UPD-001, UPD-003, UPD-004, PRE-004, PRE-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b01c9c-e0fc-4b52-947d-334986b7bbbd
//!
//! Guest firmware updates through the supported OPNsense mechanism (design
//! 22): a downloaded installer image never replaces a working VM (IMG-003).
//!
//! [`plan_update`] builds an approval-required plan only for a candidate the
//! qualification matrix declares eligible (UPD-003); it always starts with
//! a controller backup, a guest `config.xml` backup and a disk-only VM
//! snapshot, and carries its rollback steps. [`execute`] drives the plan
//! through the [`FirmwareApi`] (implemented by [`OpnApiClient`]) and the
//! controller-provided [`UpdateHooks`], rolling back on failure after the
//! update started. [`inventory_entry`] distinguishes installed, available,
//! compatible and qualified versions for the version inventory.

use crate::api::{ActionProgress, FirmwareStatus, OpnApiClient};
use crate::compat::{QualificationMatrix, UpgradeDecision};
use async_trait::async_trait;
use std::time::Duration;
use vop_domain::UtcTimestamp;
use vop_domain::versions::{Advisory, CheckStatus, VersionInventoryEntry};

/// Kind of firmware action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateKind {
    /// Update within the release series.
    Minor,
    /// Series upgrade.
    Major,
}

/// One plan step, in execution order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirmwareStep {
    /// Controller state backup (DAT-004).
    ControllerBackup,
    /// Guest `config.xml` backup.
    GuestConfigBackup,
    /// `virsh snapshot-create-as --disk-only` of the system disk only.
    VmSnapshot,
    /// Start the firmware action.
    Start(UpdateKind),
    /// Poll until done.
    WaitForCompletion,
    /// Reboot the guest if the action requires it.
    RebootIfRequired,
    /// Check the installed version.
    VerifyVersion(String),
    /// Verify every guest capability/service.
    VerifyServices,
}

/// Rollback step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackStep {
    /// Discard the overlay / block-commit back to the snapshot.
    RevertSnapshot,
    /// Restore the guest configuration backup.
    RestoreGuestConfig,
}

/// An approval-required firmware plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareUpdatePlan {
    /// Installed version.
    pub from: String,
    /// Target version.
    pub to: String,
    /// Kind.
    pub kind: UpdateKind,
    /// Steps.
    pub steps: Vec<FirmwareStep>,
    /// Rollback after a failure once started.
    pub rollback: Vec<RollbackStep>,
    /// Interrupts forwarding.
    pub disruptive: bool,
    /// Expected interruption.
    pub expected_interruption: Duration,
}

/// Firmware errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FirmwareError {
    /// No update is offered.
    #[error("no firmware update is available")]
    NothingToUpdate,
    /// The installed version is unknown.
    #[error("installed firmware version unknown")]
    UnknownInstalled,
    /// The candidate is not eligible; the current combination is kept.
    #[error("candidate not eligible, keeping the current combination: {0}")]
    NotEligible(String),
}

/// Builds the plan for `candidate_id` (a matrix record ID whose OPNsense
/// version is the target).
pub fn plan_update(
    status: &FirmwareStatus,
    matrix: &QualificationMatrix,
    current_id: Option<&str>,
    candidate_id: &str,
    advisories: &[Advisory],
) -> Result<FirmwareUpdatePlan, FirmwareError> {
    let from = status
        .product_version
        .clone()
        .ok_or(FirmwareError::UnknownInstalled)?;
    let (kind, to) = match (&status.upgrade_major_version, &status.product_latest) {
        (Some(major), _) if status.status == "upgrade" => (UpdateKind::Major, major.clone()),
        (_, Some(latest)) if *latest != from => (UpdateKind::Minor, latest.clone()),
        _ if !status.updates.is_empty() => (UpdateKind::Minor, from.clone()),
        _ => return Err(FirmwareError::NothingToUpdate),
    };
    match matrix.decide_upgrade(current_id, candidate_id, advisories) {
        UpgradeDecision::KeepCurrent { reason } => return Err(FirmwareError::NotEligible(reason)),
        UpgradeDecision::Eligible { .. } => {}
    }
    let target_in_matrix = matrix
        .get(candidate_id)
        .map(|e| e.record.opnsense.clone())
        .unwrap_or_default();
    if target_in_matrix != to {
        return Err(FirmwareError::NotEligible(format!(
            "offered version {to} differs from the qualified candidate {target_in_matrix}"
        )));
    }
    Ok(FirmwareUpdatePlan {
        steps: vec![
            FirmwareStep::ControllerBackup,
            FirmwareStep::GuestConfigBackup,
            FirmwareStep::VmSnapshot,
            FirmwareStep::Start(kind),
            FirmwareStep::WaitForCompletion,
            FirmwareStep::RebootIfRequired,
            FirmwareStep::VerifyVersion(to.clone()),
            FirmwareStep::VerifyServices,
        ],
        rollback: vec![
            RollbackStep::RevertSnapshot,
            RollbackStep::RestoreGuestConfig,
        ],
        disruptive: true,
        expected_interruption: match kind {
            UpdateKind::Minor if !status.needs_reboot => Duration::from_secs(120),
            UpdateKind::Minor => Duration::from_secs(300),
            UpdateKind::Major => Duration::from_secs(900),
        },
        from,
        to,
        kind,
    })
}

/// Firmware operations on the guest.
#[async_trait]
pub trait FirmwareApi: Send + Sync {
    /// Starts the action.
    async fn start(&self, kind: UpdateKind) -> Result<(), String>;
    /// Current progress.
    async fn progress(&self) -> Result<(ActionProgress, String), String>;
    /// Installed version.
    async fn installed_version(&self) -> Result<String, String>;
}

#[async_trait]
impl FirmwareApi for OpnApiClient {
    async fn start(&self, kind: UpdateKind) -> Result<(), String> {
        match kind {
            UpdateKind::Minor => self.firmware_update().await,
            UpdateKind::Major => self.firmware_upgrade().await,
        }
        .map_err(|e| e.to_string())
    }

    async fn progress(&self) -> Result<(ActionProgress, String), String> {
        self.upgrade_status()
            .await
            .map(|s| (s.progress, s.log))
            .map_err(|e| e.to_string())
    }

    async fn installed_version(&self) -> Result<String, String> {
        self.firmware_status()
            .await
            .map_err(|e| e.to_string())?
            .product_version
            .ok_or_else(|| "no product_version".to_owned())
    }
}

/// Controller-side side effects of an update.
#[async_trait]
pub trait UpdateHooks: Send + Sync {
    /// Controller backup.
    async fn controller_backup(&self) -> Result<(), String>;
    /// Guest `config.xml` backup.
    async fn guest_config_backup(&self) -> Result<(), String>;
    /// Disk-only snapshot of the system disk.
    async fn vm_snapshot(&self) -> Result<(), String>;
    /// Reboots the guest and waits for the API.
    async fn reboot_guest(&self) -> Result<(), String>;
    /// Verifies every capability.
    async fn verify_services(&self) -> Result<(), String>;
    /// Reverts the snapshot.
    async fn revert_snapshot(&self) -> Result<(), String>;
    /// Restores the guest configuration.
    async fn restore_guest_config(&self) -> Result<(), String>;
}

/// Result of [`execute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirmwareOutcome {
    /// Updated and verified.
    Updated {
        /// New version.
        version: String,
    },
    /// Failed before the guest was changed; nothing to roll back.
    Aborted {
        /// Failed step.
        step: String,
        /// Error.
        error: String,
    },
    /// Failed after the update started; rollback ran.
    RolledBack {
        /// Failed step.
        step: String,
        /// Error.
        error: String,
        /// Errors of rollback steps (empty = rollback complete).
        rollback_errors: Vec<String>,
    },
}

/// Executes an approved plan.
pub async fn execute(
    plan: &FirmwareUpdatePlan,
    api: &dyn FirmwareApi,
    hooks: &dyn UpdateHooks,
    poll: Duration,
    timeout: Duration,
) -> FirmwareOutcome {
    let mut started = false;
    let mut reboot = false;
    let mut baseline: Option<String> = None;
    for step in &plan.steps {
        let result: Result<(), String> = match step {
            FirmwareStep::ControllerBackup => hooks.controller_backup().await,
            FirmwareStep::GuestConfigBackup => hooks.guest_config_backup().await,
            FirmwareStep::VmSnapshot => hooks.vm_snapshot().await,
            FirmwareStep::Start(kind) => {
                started = true;
                // `upgradestatus` reports the last backend action: remember
                // its log so a stale `done` is not taken for this one.
                baseline = api.progress().await.ok().map(|(_, log)| log);
                api.start(*kind).await
            }
            FirmwareStep::WaitForCompletion => {
                match wait(api, baseline.as_deref(), poll, timeout).await {
                    Ok(r) => {
                        reboot = r;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            FirmwareStep::RebootIfRequired if reboot => hooks.reboot_guest().await,
            FirmwareStep::RebootIfRequired => Ok(()),
            FirmwareStep::VerifyVersion(expected) => match api.installed_version().await {
                Ok(v) if v == *expected => Ok(()),
                Ok(v) => Err(format!("installed version {v}, expected {expected}")),
                Err(e) => Err(e),
            },
            FirmwareStep::VerifyServices => hooks.verify_services().await,
        };
        if let Err(error) = result {
            let step = format!("{step:?}");
            if !started {
                return FirmwareOutcome::Aborted { step, error };
            }
            let mut rollback_errors = Vec::new();
            for r in &plan.rollback {
                let res = match r {
                    RollbackStep::RevertSnapshot => hooks.revert_snapshot().await,
                    RollbackStep::RestoreGuestConfig => hooks.restore_guest_config().await,
                };
                if let Err(e) = res {
                    rollback_errors.push(format!("{r:?}: {e}"));
                }
            }
            return FirmwareOutcome::RolledBack {
                step,
                error,
                rollback_errors,
            };
        }
    }
    FirmwareOutcome::Updated {
        version: plan.to.clone(),
    }
}

/// Waits for the action started after `baseline` (the log before the
/// start): a terminal status counts once `running` was seen or the log
/// changed.
async fn wait(
    api: &dyn FirmwareApi,
    baseline: Option<&str>,
    poll: Duration,
    timeout: Duration,
) -> Result<bool, String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut seen_running = false;
    loop {
        let (progress, log) = api.progress().await?;
        let fresh = seen_running || baseline.is_none_or(|b| b != log);
        match progress {
            ActionProgress::Running => seen_running = true,
            _ if !fresh => {}
            ActionProgress::Done => return Ok(false),
            ActionProgress::Reboot => return Ok(true),
            ActionProgress::Error => {
                return Err(format!(
                    "firmware action failed: {}",
                    log.lines().last().unwrap_or_default()
                ));
            }
        }
        if tokio::time::Instant::now() + poll > deadline {
            return Err(format!("timed out after {timeout:?}"));
        }
        tokio::time::sleep(poll).await;
    }
}

/// Version inventory entry for the OPNsense firmware (IMG-003, UPD-001).
pub fn inventory_entry(
    status: &FirmwareStatus,
    compatible: Option<bool>,
    qualified: bool,
    now: UtcTimestamp,
) -> VersionInventoryEntry {
    let available = match (
        status.status.as_str(),
        &status.upgrade_major_version,
        &status.product_latest,
    ) {
        ("upgrade", Some(m), _) => Some(m.clone()),
        (_, _, Some(l)) => Some(l.clone()),
        _ => status.product_version.clone(),
    };
    VersionInventoryEntry {
        component: "opnsense".into(),
        installed: status.product_version.clone(),
        available,
        compatible,
        qualified,
        checked_at: now,
        source: "/api/core/firmware/status".into(),
        status: if status.status == "error" {
            CheckStatus::CheckFailed {
                error: status.status_msg.clone(),
                last_success: None,
            }
        } else {
            CheckStatus::Ok
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use vop_domain::versions::{QualificationRecord, QualificationStatus};

    fn matrix() -> (QualificationMatrix, String, String) {
        let mut m = QualificationMatrix::default();
        let mk = |v: &str| QualificationRecord {
            opnsense: v.into(),
            freebsd: "15.0".into(),
            squid: "7".into(),
            suricata: "8".into(),
            clamav: "1.5".into(),
            c_icap: "0.6".into(),
            guest_bundle: "0.1.0".into(),
            status: QualificationStatus::Candidate,
        };
        let now = UtcTimestamp(1);
        let cur = m.add_candidate(mk("26.7"), now).expect("cur");
        let cand = m.add_candidate(mk("26.7.1"), now).expect("cand");
        for id in [&cur, &cand] {
            for s in [
                QualificationStatus::FunctionallyVerified,
                QualificationStatus::SecurityAssessed,
                QualificationStatus::Qualified,
            ] {
                m.advance(id, s, "ev", &[], now).expect("adv");
            }
        }
        (m, cur, cand)
    }

    fn status() -> FirmwareStatus {
        FirmwareStatus {
            status: "update".into(),
            product_version: Some("26.7".into()),
            product_latest: Some("26.7.1".into()),
            ..Default::default()
        }
    }

    #[test]
    fn planning_rules() {
        let (m, cur, cand) = matrix();
        let p = plan_update(&status(), &m, Some(&cur), &cand, &[]).expect("plan");
        assert_eq!(
            (p.from.as_str(), p.to.as_str(), p.kind),
            ("26.7", "26.7.1", UpdateKind::Minor)
        );
        assert_eq!(
            &p.steps[..3],
            &[
                FirmwareStep::ControllerBackup,
                FirmwareStep::GuestConfigBackup,
                FirmwareStep::VmSnapshot
            ]
        );
        assert_eq!(p.expected_interruption, Duration::from_secs(120));
        let mut s = status();
        s.needs_reboot = true;
        assert_eq!(
            plan_update(&s, &m, Some(&cur), &cand, &[])
                .expect("p")
                .expected_interruption,
            Duration::from_secs(300)
        );

        let mut s = status();
        s.product_version = None;
        assert_eq!(
            plan_update(&s, &m, Some(&cur), &cand, &[]),
            Err(FirmwareError::UnknownInstalled)
        );
        let mut s = status();
        s.product_latest = Some("26.7".into());
        assert_eq!(
            plan_update(&s, &m, Some(&cur), &cand, &[]),
            Err(FirmwareError::NothingToUpdate)
        );
        // Package-only updates within the same version: target is the same
        // version, which is not the candidate -> not eligible.
        s.updates.push(crate::api::PackageUpdate {
            name: "squid".into(),
            current: "1".into(),
            new: "2".into(),
        });
        assert!(matches!(
            plan_update(&s, &m, Some(&cur), &cand, &[]),
            Err(FirmwareError::NotEligible(_))
        ));
        // Major upgrade offered but candidate is 26.7.1.
        let s = FirmwareStatus {
            status: "upgrade".into(),
            upgrade_major_version: Some("27.1".into()),
            ..status()
        };
        assert!(matches!(
            plan_update(&s, &m, Some(&cur), &cand, &[]),
            Err(FirmwareError::NotEligible(_))
        ));
        // Unknown candidate keeps the current combination.
        assert!(matches!(
            plan_update(&status(), &m, Some(&cur), "nope", &[]),
            Err(FirmwareError::NotEligible(_))
        ));
    }

    #[derive(Default)]
    struct Fake {
        progress: Mutex<Vec<ActionProgress>>,
        version: Mutex<String>,
        fail: Mutex<Vec<&'static str>>,
        calls: Mutex<Vec<&'static str>>,
        polls: std::sync::atomic::AtomicUsize,
        static_log: bool,
    }

    impl Fake {
        fn hook(&self, name: &'static str) -> Result<(), String> {
            self.calls.lock().expect("l").push(name);
            if self.fail.lock().expect("l").contains(&name) {
                Err(format!("{name} failed"))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl FirmwareApi for Fake {
        async fn start(&self, _k: UpdateKind) -> Result<(), String> {
            self.hook("start")
        }
        async fn progress(&self) -> Result<(ActionProgress, String), String> {
            let mut p = self.progress.lock().expect("l");
            let n = self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let log = if self.static_log {
                "line1\nlast line".to_owned()
            } else {
                format!("line1\nlast line {n}")
            };
            Ok((
                if p.len() > 1 {
                    p.remove(0)
                } else {
                    p[0].clone()
                },
                log,
            ))
        }
        async fn installed_version(&self) -> Result<String, String> {
            self.hook("version")?;
            Ok(self.version.lock().expect("l").clone())
        }
    }

    #[async_trait]
    impl UpdateHooks for Fake {
        async fn controller_backup(&self) -> Result<(), String> {
            self.hook("backup")
        }
        async fn guest_config_backup(&self) -> Result<(), String> {
            self.hook("guest_backup")
        }
        async fn vm_snapshot(&self) -> Result<(), String> {
            self.hook("snapshot")
        }
        async fn reboot_guest(&self) -> Result<(), String> {
            self.hook("reboot")
        }
        async fn verify_services(&self) -> Result<(), String> {
            self.hook("verify")
        }
        async fn revert_snapshot(&self) -> Result<(), String> {
            self.hook("revert")
        }
        async fn restore_guest_config(&self) -> Result<(), String> {
            self.hook("restore")
        }
    }

    fn fake(progress: Vec<ActionProgress>, version: &str, fail: Vec<&'static str>) -> Fake {
        Fake {
            progress: Mutex::new(progress),
            version: Mutex::new(version.into()),
            fail: Mutex::new(fail),
            calls: Mutex::default(),
            polls: Default::default(),
            static_log: false,
        }
    }

    #[tokio::test]
    async fn stale_done_before_the_update_starts_is_ignored() {
        use ActionProgress::{Done, Running};
        let (m, cur, cand) = matrix();
        let plan = plan_update(&status(), &m, Some(&cur), &cand, &[]).expect("plan");
        // Baseline read, stale done (same log), running, done.
        let f = Fake {
            static_log: true,
            ..fake(vec![Done, Done, Running, Done], "26.7.1", vec![])
        };
        let out = execute(
            &plan,
            &f,
            &f,
            Duration::from_millis(1),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(
            out,
            FirmwareOutcome::Updated {
                version: "26.7.1".into()
            }
        );
        assert_eq!(f.polls.load(std::sync::atomic::Ordering::SeqCst), 4);
        // Only the stale status: timeout and rollback, never success.
        let f = Fake {
            static_log: true,
            ..fake(vec![Done], "26.7.1", vec![])
        };
        assert!(matches!(
            execute(
                &plan,
                &f,
                &f,
                Duration::from_millis(2),
                Duration::from_millis(20)
            )
            .await,
            FirmwareOutcome::RolledBack { .. }
        ));
    }

    #[tokio::test]
    async fn execute_success_with_reboot() {
        let (m, cur, cand) = matrix();
        let plan = plan_update(&status(), &m, Some(&cur), &cand, &[]).expect("plan");
        let f = fake(
            vec![ActionProgress::Running, ActionProgress::Reboot],
            "26.7.1",
            vec![],
        );
        let out = execute(
            &plan,
            &f,
            &f,
            Duration::from_millis(1),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(
            out,
            FirmwareOutcome::Updated {
                version: "26.7.1".into()
            }
        );
        assert_eq!(
            *f.calls.lock().expect("l"),
            vec![
                "backup",
                "guest_backup",
                "snapshot",
                "start",
                "reboot",
                "version",
                "verify"
            ]
        );
    }

    #[tokio::test]
    async fn execute_aborts_and_rolls_back() {
        let (m, cur, cand) = matrix();
        let plan = plan_update(&status(), &m, Some(&cur), &cand, &[]).expect("plan");
        // Snapshot failure: nothing changed, no rollback.
        let f = fake(vec![ActionProgress::Done], "26.7.1", vec!["snapshot"]);
        assert!(matches!(
            execute(
                &plan,
                &f,
                &f,
                Duration::from_millis(1),
                Duration::from_secs(1)
            )
            .await,
            FirmwareOutcome::Aborted { .. }
        ));
        assert!(!f.calls.lock().expect("l").contains(&"revert"));
        // Action error: rollback runs.
        let f = fake(vec![ActionProgress::Error], "26.7", vec![]);
        match execute(
            &plan,
            &f,
            &f,
            Duration::from_millis(1),
            Duration::from_secs(1),
        )
        .await
        {
            FirmwareOutcome::RolledBack {
                error,
                rollback_errors,
                ..
            } => {
                assert!(error.contains("last line"));
                assert!(rollback_errors.is_empty());
            }
            other => panic!("{other:?}"),
        }
        // Wrong version after update, rollback partially fails.
        let f = fake(vec![ActionProgress::Done], "26.7", vec!["restore"]);
        match execute(
            &plan,
            &f,
            &f,
            Duration::from_millis(1),
            Duration::from_secs(1),
        )
        .await
        {
            FirmwareOutcome::RolledBack {
                error,
                rollback_errors,
                ..
            } => {
                assert!(error.contains("expected 26.7.1"));
                assert_eq!(rollback_errors.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        // Timeout while running; version check failure.
        let f = fake(vec![ActionProgress::Running], "26.7.1", vec![]);
        assert!(matches!(
            execute(
                &plan,
                &f,
                &f,
                Duration::from_millis(5),
                Duration::from_millis(12)
            )
            .await,
            FirmwareOutcome::RolledBack { .. }
        ));
        let f = fake(vec![ActionProgress::Done], "26.7.1", vec!["version"]);
        assert!(matches!(
            execute(
                &plan,
                &f,
                &f,
                Duration::from_millis(1),
                Duration::from_secs(1)
            )
            .await,
            FirmwareOutcome::RolledBack { .. }
        ));
    }

    #[test]
    fn inventory_distinguishes_versions() {
        let e = inventory_entry(&status(), Some(true), false, UtcTimestamp(5));
        assert_eq!(
            (e.installed.as_deref(), e.available.as_deref()),
            (Some("26.7"), Some("26.7.1"))
        );
        assert!(e.update_available());
        assert_eq!(e.status, CheckStatus::Ok);
        let up = FirmwareStatus {
            status: "upgrade".into(),
            upgrade_major_version: Some("27.1".into()),
            ..status()
        };
        assert_eq!(
            inventory_entry(&up, None, false, UtcTimestamp(5))
                .available
                .as_deref(),
            Some("27.1")
        );
        let err = FirmwareStatus {
            status: "error".into(),
            status_msg: "dns".into(),
            product_latest: None,
            ..status()
        };
        let e = inventory_entry(&err, None, true, UtcTimestamp(5));
        assert!(matches!(e.status, CheckStatus::CheckFailed { .. }));
        assert_eq!(e.available.as_deref(), Some("26.7"));
    }

    #[tokio::test]
    async fn opn_api_client_implements_firmware_api() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        for (m, p, body) in [
            (
                "POST",
                "/api/core/firmware/update",
                serde_json::json!({"status": "ok"}),
            ),
            (
                "POST",
                "/api/core/firmware/upgrade",
                serde_json::json!({"status": "ok"}),
            ),
            (
                "GET",
                "/api/core/firmware/upgradestatus",
                serde_json::json!({"status": "done", "log": "x"}),
            ),
            (
                "GET",
                "/api/core/firmware/status",
                serde_json::json!({"status": "none"}),
            ),
        ] {
            Mock::given(method(m))
                .and(path(p))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        let c = OpnApiClient::with_client(
            url::Url::parse(&server.uri()).expect("u"),
            crate::api::ApiCredentials {
                key: "k".into(),
                secret: vop_domain::Secret::new("s".into()),
            },
            reqwest::Client::new(),
        );
        let api: &dyn FirmwareApi = &c;
        api.start(UpdateKind::Minor).await.expect("minor");
        api.start(UpdateKind::Major).await.expect("major");
        assert_eq!(api.progress().await.expect("p").0, ActionProgress::Done);
        assert!(api.installed_version().await.is_err());
    }
}
