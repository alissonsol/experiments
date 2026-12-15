//! Requirements: VM-002, VM-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42094988-77a2-42a0-b248-46c96837ba7c
//! Exclusivity at activation (design 10.4) and runtime foreign-VM alarms
//! (design 10.3, VM-003).
//!
//! [`ensure_exclusivity`] implements the `EnsureExclusivity` activation step:
//! detect running or paused foreign VMs with every detector, ask one
//! approval per VM for a graceful shutdown, shut each approved VM down
//! (through the privileged helper, `PrivOp::ShutdownForeignVm`), wait up to
//! 180 s per VM while re-checking, and abort if any VM remains, an approval
//! was denied, or a detector is `Inaccessible` (unless the operator
//! acknowledged that specific limitation and the profile permits it; the
//! qualification profile never does). Definitions, disks and snapshots of
//! foreign VMs are never touched.
//!
//! The controller provides detection, approvals and execution through the
//! [`ForeignVmDetector`], [`ShutdownApprover`] and [`ForeignVmShutdown`]
//! traits. [`RuntimeExclusivityMonitor`] turns periodic detections after
//! activation into a critical alarm, with no action against any VM.

use crate::error::VirtResult;
use crate::lifecycle::VmAlarm;
use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;
use vop_contracts::api;
use vop_contracts::privileged::{ForeignVmKind, PrivOp};
use vop_domain::alarm::AlarmSeverity;

/// Per-VM wait after a shutdown request (design 10.4).
pub const PER_VM_TIMEOUT: Duration = Duration::from_secs(180);
/// Re-check interval while waiting.
pub const RECHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Alarm code for a foreign VM running after activation (VM-003).
pub const ALARM_FOREIGN_VM: &str = "foreign-vm";
/// Alarm code for a detector that cannot verify exclusivity at runtime.
pub const ALARM_DETECTOR_INACCESSIBLE: &str = "foreign-vm-detector-inaccessible";

/// Run state of a foreign VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForeignRunState {
    /// Running.
    Running,
    /// Paused (still holds resources and blocks exclusivity).
    Paused,
}

/// A VM not managed by vOPNsense.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ForeignVm {
    /// Hypervisor kind.
    pub kind: ForeignVmKind,
    /// Identifier passed to the hypervisor (libvirt: UUID; VMware: `.vmx`).
    pub id: String,
    /// Display name.
    pub name: String,
    /// libvirt URI (`qemu:///system` / `qemu:///session`).
    pub uri: Option<String>,
    /// Owning user for per-user hypervisors.
    pub owner: Option<String>,
    /// State.
    pub state: ForeignRunState,
}

impl ForeignVm {
    /// Stable key (kind, uri, owner, id).
    pub fn key(&self) -> String {
        format!(
            "{:?}|{}|{}|{}",
            self.kind,
            self.uri.as_deref().unwrap_or_default(),
            self.owner.as_deref().unwrap_or_default(),
            self.id
        )
    }

    /// Hypervisor label for display.
    pub fn hypervisor_label(&self) -> &'static str {
        match self.kind {
            ForeignVmKind::Libvirt => "libvirt",
            ForeignVmKind::Virtualbox => "VirtualBox",
            ForeignVmKind::Vmware => "VMware",
            ForeignVmKind::Lxd => "LXD/Incus",
            ForeignVmKind::Multipass => "Multipass",
            ForeignVmKind::Incus => "Incus",
        }
    }

    /// The privileged operation that shuts it down gracefully.
    pub fn shutdown_op(&self) -> PrivOp {
        PrivOp::ShutdownForeignVm {
            kind: self.kind,
            id: self.id.clone(),
            uri: self.uri.clone(),
            owner: self.owner.clone(),
            project: None,
        }
    }

    /// API representation.
    pub fn to_api(&self) -> api::ForeignVm {
        api::ForeignVm {
            name: self.name.clone(),
            hypervisor: self.hypervisor_label().to_owned(),
            running: self.state == ForeignRunState::Running,
            conflicts: true,
        }
    }

    fn is_managed(&self, own_uuid: Uuid) -> bool {
        self.kind == ForeignVmKind::Libvirt
            && self.uri.as_deref() == Some(crate::virsh_cli::LIBVIRT_URI)
            && Uuid::parse_str(&self.id).ok() == Some(own_uuid)
    }
}

/// Result of one detector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionResult {
    /// Running or paused VMs found (may be empty).
    Detected(Vec<ForeignVm>),
    /// Hypervisor not installed.
    NotPresent,
    /// The detector could not verify (permissions, user session, ...).
    Inaccessible {
        /// Reason, shown as a limitation.
        reason: String,
    },
}

/// Report of one detector (e.g. `libvirt qemu:///session (alice)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectorReport {
    /// Detector name.
    pub detector: String,
    /// Result.
    pub result: DetectionResult,
}

/// Foreign VMs in `reports`, excluding the managed domain (matched by UUID
/// on `qemu:///system`, never by name), deduplicated, in report order.
pub fn conflicting_vms(reports: &[DetectorReport], own_uuid: Uuid) -> Vec<ForeignVm> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for r in reports {
        if let DetectionResult::Detected(vms) = &r.result {
            for vm in vms {
                if !vm.is_managed(own_uuid) && seen.insert(vm.key()) {
                    out.push(vm.clone());
                }
            }
        }
    }
    out
}

/// Inaccessible detectors as `(detector, reason)`.
pub fn inaccessible_detectors(reports: &[DetectorReport]) -> Vec<(String, String)> {
    reports
        .iter()
        .filter_map(|r| match &r.result {
            DetectionResult::Inaccessible { reason } => Some((r.detector.clone(), reason.clone())),
            _ => None,
        })
        .collect()
}

/// One approval request (one per VM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownApprovalRequest {
    /// Stable request key ([`ForeignVm::key`]).
    pub key: String,
    /// The VM.
    pub vm: ForeignVm,
    /// The privileged operation that will run once approved.
    pub op: PrivOp,
    /// Operator-facing text.
    pub message: String,
}

impl ShutdownApprovalRequest {
    /// Builds the request; fails if the identifier is not acceptable to the
    /// privileged helper.
    pub fn for_vm(vm: &ForeignVm) -> Result<Self, String> {
        let op = vm.shutdown_op();
        op.validate().map_err(|e| e.to_string())?;
        let state = match vm.state {
            ForeignRunState::Running => "running",
            ForeignRunState::Paused => "paused",
        };
        Ok(ShutdownApprovalRequest {
            key: vm.key(),
            message: format!(
                "Shut down the {state} {} VM '{}' gracefully so vOPNsense can run exclusively? \
                 Its definition, disks and snapshots are not deleted. Activation is aborted if you deny.",
                vm.hypervisor_label(),
                vm.name
            ),
            vm: vm.clone(),
            op,
        })
    }
}

/// Operator answer to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// Approved.
    Approved,
    /// Denied.
    Denied,
    /// No answer in time.
    TimedOut,
}

/// Detects foreign VMs (implemented by the controller over `vop-host`).
#[async_trait]
pub trait ForeignVmDetector: Send + Sync {
    /// Runs every detector once.
    async fn detect(&self) -> Vec<DetectorReport>;
}

/// Obtains operator approvals (controller approvals module).
#[async_trait]
pub trait ShutdownApprover: Send + Sync {
    /// Asks for one approval and waits for the answer.
    async fn request_approval(&self, request: &ShutdownApprovalRequest) -> ApprovalOutcome;
}

/// Executes an approved shutdown (privileged client with the approval
/// token kept by the controller for `request.key`).
#[async_trait]
pub trait ForeignVmShutdown: Send + Sync {
    /// Requests the graceful shutdown; returns once the request is sent.
    async fn shutdown(&self, request: &ShutdownApprovalRequest) -> VirtResult<()>;
}

/// Tuning of [`ensure_exclusivity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusivityOptions {
    /// Wait per VM after its shutdown request.
    pub per_vm_timeout: Duration,
    /// Re-check interval.
    pub recheck_interval: Duration,
    /// Inaccessible detectors the operator acknowledged as limitations.
    pub acknowledged_inaccessible: BTreeSet<String>,
    /// Whether acknowledgements are honored (false in the qualification
    /// profile).
    pub allow_acknowledgement: bool,
}

impl Default for ExclusivityOptions {
    fn default() -> Self {
        ExclusivityOptions {
            per_vm_timeout: PER_VM_TIMEOUT,
            recheck_interval: RECHECK_INTERVAL,
            acknowledged_inaccessible: BTreeSet::new(),
            allow_acknowledgement: false,
        }
    }
}

/// Why activation was aborted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbortReason {
    /// A detector cannot verify and the limitation is not acknowledged.
    DetectorInaccessible {
        /// Detector.
        detector: String,
        /// Reason.
        reason: String,
    },
    /// The VM identifier is not acceptable to the privileged helper.
    InvalidVm {
        /// VM.
        vm: ForeignVm,
        /// Reason.
        reason: String,
    },
    /// The operator denied the shutdown.
    Denied {
        /// VM.
        vm: ForeignVm,
    },
    /// No approval in time.
    ApprovalTimedOut {
        /// VM.
        vm: ForeignVm,
    },
    /// The shutdown request failed.
    ShutdownFailed {
        /// VM.
        vm: ForeignVm,
        /// Error.
        error: String,
    },
    /// Still running or paused after the per-VM wait.
    StillRunning {
        /// VM.
        vm: ForeignVm,
    },
    /// Present at the final re-check (e.g. started meanwhile).
    Remaining {
        /// VMs.
        vms: Vec<ForeignVm>,
    },
}

impl AbortReason {
    /// Operator-facing explanation.
    pub fn message(&self) -> String {
        match self {
            AbortReason::DetectorInaccessible { detector, reason } => {
                format!(
                    "exclusivity cannot be verified: detector {detector} is inaccessible ({reason})"
                )
            }
            AbortReason::InvalidVm { vm, reason } => {
                format!("VM '{}' cannot be addressed safely: {reason}", vm.name)
            }
            AbortReason::Denied { vm } => format!("shutdown of VM '{}' was denied", vm.name),
            AbortReason::ApprovalTimedOut { vm } => {
                format!("no approval for VM '{}' in time", vm.name)
            }
            AbortReason::ShutdownFailed { vm, error } => {
                format!("shutdown of VM '{}' failed: {error}", vm.name)
            }
            AbortReason::StillRunning { vm } => {
                format!("VM '{}' is still running after the wait", vm.name)
            }
            AbortReason::Remaining { vms } => format!(
                "VMs still present: {}",
                vms.iter()
                    .map(|v| v.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}

/// Result of the activation step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusivityReport {
    /// Exclusivity verified (activation may continue).
    pub verified: bool,
    /// Why it was aborted.
    pub abort: Option<AbortReason>,
    /// Foreign VMs found at the first detection.
    pub detected: Vec<ForeignVm>,
    /// VMs shut down by this step.
    pub shut_down: Vec<ForeignVm>,
    /// Disclosed limitations (acknowledged inaccessible detectors).
    pub limitations: Vec<String>,
}

impl ExclusivityReport {
    fn aborted(self, reason: AbortReason) -> Self {
        ExclusivityReport {
            verified: false,
            abort: Some(reason),
            ..self
        }
    }
}

/// Checks inaccessible detectors against the options; returns the first
/// blocking one, and records acknowledged ones as limitations.
fn check_inaccessible(
    reports: &[DetectorReport],
    opts: &ExclusivityOptions,
    limitations: &mut Vec<String>,
) -> Option<AbortReason> {
    for (detector, reason) in inaccessible_detectors(reports) {
        if opts.allow_acknowledgement && opts.acknowledged_inaccessible.contains(&detector) {
            let l = format!(
                "detector {detector} inaccessible ({reason}); acknowledged by the operator"
            );
            if !limitations.contains(&l) {
                limitations.push(l);
            }
        } else {
            return Some(AbortReason::DetectorInaccessible { detector, reason });
        }
    }
    None
}

/// The `EnsureExclusivity` activation step (VM-002).
pub async fn ensure_exclusivity(
    detector: &dyn ForeignVmDetector,
    approver: &dyn ShutdownApprover,
    shutdown: &dyn ForeignVmShutdown,
    own_uuid: Uuid,
    opts: &ExclusivityOptions,
) -> ExclusivityReport {
    let reports = detector.detect().await;
    let mut report = ExclusivityReport {
        verified: false,
        abort: None,
        detected: conflicting_vms(&reports, own_uuid),
        shut_down: Vec::new(),
        limitations: Vec::new(),
    };
    if let Some(reason) = check_inaccessible(&reports, opts, &mut report.limitations) {
        return report.aborted(reason);
    }
    // Build every request first: an unaddressable VM aborts before anything
    // is asked or shut down.
    let mut requests = Vec::new();
    for vm in &report.detected {
        match ShutdownApprovalRequest::for_vm(vm) {
            Ok(r) => requests.push(r),
            Err(reason) => {
                let vm = vm.clone();
                return report.aborted(AbortReason::InvalidVm { vm, reason });
            }
        }
    }
    // All approvals before any shutdown: a denial leaves every VM untouched.
    for req in &requests {
        match approver.request_approval(req).await {
            ApprovalOutcome::Approved => {}
            ApprovalOutcome::Denied => {
                return report.aborted(AbortReason::Denied { vm: req.vm.clone() });
            }
            ApprovalOutcome::TimedOut => {
                return report.aborted(AbortReason::ApprovalTimedOut { vm: req.vm.clone() });
            }
        }
    }
    for req in &requests {
        if let Err(e) = shutdown.shutdown(req).await {
            return report.aborted(AbortReason::ShutdownFailed {
                vm: req.vm.clone(),
                error: e.to_string(),
            });
        }
        let deadline = Instant::now() + opts.per_vm_timeout;
        loop {
            tokio::time::sleep(opts.recheck_interval).await;
            let now_reports = detector.detect().await;
            let still = conflicting_vms(&now_reports, own_uuid)
                .iter()
                .any(|v| v.key() == req.key);
            let verifiable =
                check_inaccessible(&now_reports, opts, &mut report.limitations).is_none();
            if !still && verifiable {
                report.shut_down.push(req.vm.clone());
                break;
            }
            if Instant::now() >= deadline {
                return report.aborted(AbortReason::StillRunning { vm: req.vm.clone() });
            }
        }
    }
    let final_reports = detector.detect().await;
    if let Some(reason) = check_inaccessible(&final_reports, opts, &mut report.limitations) {
        return report.aborted(reason);
    }
    let remaining = conflicting_vms(&final_reports, own_uuid);
    if !remaining.is_empty() {
        return report.aborted(AbortReason::Remaining { vms: remaining });
    }
    report.verified = true;
    report
}

/// Result of one runtime observation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuntimeObservation {
    /// VMs that appeared since the previous observation.
    pub new_conflicts: Vec<ForeignVm>,
    /// Keys of VMs whose detector verified that they are gone.
    pub cleared: Vec<String>,
    /// Alarm to raise (critical; no action against any VM).
    pub raise: Option<VmAlarm>,
    /// All conflicts are verified gone: clear the foreign-VM alarm. Never
    /// set while a detector that reported a conflict is inaccessible.
    pub clear_alarm: bool,
    /// Inaccessible detectors of this round as `(detector, reason)`.
    pub inaccessible: Vec<(String, String)>,
    /// Detectors became inaccessible: raise [`ALARM_DETECTOR_INACCESSIBLE`]
    /// (critical when it hides a known conflict, warning otherwise).
    pub raise_inaccessible: Option<VmAlarm>,
    /// Every detector is accessible again: clear
    /// [`ALARM_DETECTOR_INACCESSIBLE`].
    pub clear_inaccessible: bool,
}

/// Tracks foreign VMs after activation (VM-003): detectors poll every 30 s
/// and libvirt events trigger extra observations. Never stops anything.
///
/// A conflict is cleared only when the detector that reported it verifies
/// that it is gone; a detector that turns `Inaccessible` (or does not
/// report) keeps its known conflicts and the alarm, because being unable
/// to verify is not verified exclusivity (VM-002/003).
#[derive(Debug, Clone, Default)]
pub struct RuntimeExclusivityMonitor {
    /// Known conflicts by key, with the detector that reported them.
    known: BTreeMap<String, (String, ForeignVm)>,
    /// Detectors that were inaccessible in the previous round.
    inaccessible: BTreeSet<String>,
}

impl RuntimeExclusivityMonitor {
    /// New monitor with no known conflicts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Currently known conflicting VMs.
    pub fn current(&self) -> impl Iterator<Item = &ForeignVm> {
        self.known.values().map(|(_, v)| v)
    }

    /// Processes one detection round.
    pub fn observe(&mut self, reports: &[DetectorReport], own_uuid: Uuid) -> RuntimeObservation {
        let verified: BTreeSet<&str> = reports
            .iter()
            .filter(|r| !matches!(r.result, DetectionResult::Inaccessible { .. }))
            .map(|r| r.detector.as_str())
            .collect();
        let mut now: BTreeMap<String, (String, ForeignVm)> = BTreeMap::new();
        for r in reports {
            for vm in conflicting_vms(std::slice::from_ref(r), own_uuid) {
                now.entry(vm.key())
                    .or_insert_with(|| (r.detector.clone(), vm));
            }
        }
        let mut cleared = Vec::new();
        let mut held = Vec::new();
        for (k, (detector, vm)) in &self.known {
            if now.contains_key(k) {
                continue;
            }
            if verified.contains(detector.as_str()) {
                cleared.push(k.clone());
            } else {
                held.push(vm.name.clone());
                now.insert(k.clone(), (detector.clone(), vm.clone()));
            }
        }
        let new_conflicts: Vec<ForeignVm> = now
            .iter()
            .filter(|(k, _)| !self.known.contains_key(*k))
            .map(|(_, (_, v))| v.clone())
            .collect();
        let had_any = !self.known.is_empty();
        self.known = now;
        let raise = (!new_conflicts.is_empty()).then(|| VmAlarm {
            code: ALARM_FOREIGN_VM,
            severity: AlarmSeverity::Critical,
            message: format!(
                "Foreign VM(s) running alongside vOPNsense: {}. Network protection continues; \
                 no VM is stopped automatically.",
                new_conflicts
                    .iter()
                    .map(|v| format!("{} ({})", v.name, v.hypervisor_label()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            remediation: Some("Shut the listed VMs down to restore exclusivity.".into()),
        });

        let inaccessible = inaccessible_detectors(reports);
        let now_inaccessible: BTreeSet<String> =
            inaccessible.iter().map(|(d, _)| d.clone()).collect();
        let newly: Vec<&(String, String)> = inaccessible
            .iter()
            .filter(|(d, _)| !self.inaccessible.contains(d))
            .collect();
        let raise_inaccessible = (!newly.is_empty()).then(|| VmAlarm {
            code: ALARM_DETECTOR_INACCESSIBLE,
            severity: if held.is_empty() {
                AlarmSeverity::Warning
            } else {
                AlarmSeverity::Critical
            },
            message: format!(
                "VM exclusivity cannot be verified: {}{}",
                newly
                    .iter()
                    .map(|(d, r)| format!("{d} ({r})"))
                    .collect::<Vec<_>>()
                    .join(", "),
                if held.is_empty() {
                    String::new()
                } else {
                    format!("; known conflicts kept: {}", held.join(", "))
                }
            ),
            remediation: Some(
                "Restore access for the listed detectors (permissions, user sessions).".into(),
            ),
        });
        let clear_inaccessible = !self.inaccessible.is_empty() && now_inaccessible.is_empty();
        self.inaccessible = now_inaccessible;
        RuntimeObservation {
            clear_alarm: had_any && self.known.is_empty(),
            new_conflicts,
            cleared,
            raise,
            inaccessible,
            raise_inaccessible,
            clear_inaccessible,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::VirtError;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    fn own() -> Uuid {
        Uuid::parse_str("6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b").expect("uuid")
    }

    fn libvirt(name: &str, id: &str, uri: &str, state: ForeignRunState) -> ForeignVm {
        ForeignVm {
            kind: ForeignVmKind::Libvirt,
            id: id.into(),
            name: name.into(),
            uri: Some(uri.into()),
            owner: (uri == "qemu:///session").then(|| "alice".to_owned()),
            state,
        }
    }

    fn vbox(name: &str) -> ForeignVm {
        ForeignVm {
            kind: ForeignVmKind::Virtualbox,
            id: name.into(),
            name: name.into(),
            uri: None,
            owner: Some("alice".into()),
            state: ForeignRunState::Running,
        }
    }

    fn detected(detector: &str, vms: Vec<ForeignVm>) -> DetectorReport {
        DetectorReport {
            detector: detector.into(),
            result: DetectionResult::Detected(vms),
        }
    }

    /// Detector returning scripted rounds; the last round repeats.
    struct Script(Mutex<VecDeque<Vec<DetectorReport>>>);

    impl Script {
        fn new(rounds: Vec<Vec<DetectorReport>>) -> Self {
            Script(Mutex::new(rounds.into()))
        }
    }

    #[async_trait]
    impl ForeignVmDetector for Script {
        async fn detect(&self) -> Vec<DetectorReport> {
            let mut q = self.0.lock().expect("lock");
            if q.len() > 1 {
                q.pop_front().unwrap_or_default()
            } else {
                q.front().cloned().unwrap_or_default()
            }
        }
    }

    struct Approver(ApprovalOutcome, Mutex<Vec<String>>);

    #[async_trait]
    impl ShutdownApprover for Approver {
        async fn request_approval(&self, r: &ShutdownApprovalRequest) -> ApprovalOutcome {
            self.1.lock().expect("lock").push(r.key.clone());
            self.0
        }
    }

    struct Shutdowner(bool, Mutex<Vec<PrivOp>>);

    #[async_trait]
    impl ForeignVmShutdown for Shutdowner {
        async fn shutdown(&self, r: &ShutdownApprovalRequest) -> VirtResult<()> {
            self.1.lock().expect("lock").push(r.op.clone());
            if self.0 {
                Ok(())
            } else {
                Err(VirtError::Injected("denied by helper".into()))
            }
        }
    }

    fn opts() -> ExclusivityOptions {
        ExclusivityOptions {
            per_vm_timeout: Duration::from_millis(30),
            recheck_interval: Duration::from_millis(1),
            ..ExclusivityOptions::default()
        }
    }

    fn approver(o: ApprovalOutcome) -> Approver {
        Approver(o, Mutex::new(Vec::new()))
    }

    fn shutdowner(ok: bool) -> Shutdowner {
        Shutdowner(ok, Mutex::new(Vec::new()))
    }

    const OTHER: &str = "d2a7f4b0-9c1e-4b8a-a3f5-7e6d5c4b3a21";

    #[test]
    fn managed_domain_is_excluded_by_uuid_only() {
        let ours = libvirt(
            "vOPNsense",
            &own().to_string(),
            "qemu:///system",
            ForeignRunState::Running,
        );
        let same_name = libvirt(
            "vOPNsense",
            OTHER,
            "qemu:///system",
            ForeignRunState::Running,
        );
        let session = libvirt(
            "x",
            &own().to_string(),
            "qemu:///session",
            ForeignRunState::Paused,
        );
        let reports = vec![
            detected("libvirt system", vec![ours, same_name.clone()]),
            detected(
                "libvirt session alice",
                vec![session.clone(), session.clone()],
            ),
            DetectorReport {
                detector: "vmware".into(),
                result: DetectionResult::NotPresent,
            },
        ];
        assert_eq!(conflicting_vms(&reports, own()), vec![same_name, session]);
    }

    #[test]
    fn requests_and_api() {
        let vm = libvirt("win11", OTHER, "qemu:///system", ForeignRunState::Paused);
        let r = ShutdownApprovalRequest::for_vm(&vm).expect("req");
        assert!(r.message.contains("paused libvirt VM 'win11'"));
        assert!(r.message.contains("not deleted"));
        assert!(matches!(
            r.op,
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Libvirt,
                ..
            }
        ));
        let mut bad = vm.clone();
        bad.id = "-rf".into();
        assert!(ShutdownApprovalRequest::for_vm(&bad).is_err());
        let a = vm.to_api();
        assert_eq!(a.hypervisor, "libvirt");
        assert!(!a.running && a.conflicts);
        for k in [
            ForeignVmKind::Vmware,
            ForeignVmKind::Lxd,
            ForeignVmKind::Multipass,
            ForeignVmKind::Virtualbox,
        ] {
            let v = ForeignVm {
                kind: k,
                ..vm.clone()
            };
            assert!(!v.hypervisor_label().is_empty());
        }
    }

    #[tokio::test]
    async fn no_foreign_vms_verifies() {
        let d = Script::new(vec![vec![detected("libvirt", vec![])]]);
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Denied),
            &shutdowner(true),
            own(),
            &opts(),
        )
        .await;
        assert!(r.verified);
        assert!(r.abort.is_none());
    }

    #[tokio::test]
    async fn approved_vms_are_shut_down_and_rechecked() {
        let a = libvirt("win11", OTHER, "qemu:///system", ForeignRunState::Running);
        let b = vbox("ubuntu-dev");
        let d = Script::new(vec![
            vec![
                detected("libvirt", vec![a.clone()]),
                detected("vbox", vec![b.clone()]),
            ],
            // after a's shutdown request: a still there once, then gone
            vec![
                detected("libvirt", vec![a.clone()]),
                detected("vbox", vec![b.clone()]),
            ],
            vec![
                detected("libvirt", vec![]),
                detected("vbox", vec![b.clone()]),
            ],
            vec![detected("libvirt", vec![]), detected("vbox", vec![])],
        ]);
        let ap = approver(ApprovalOutcome::Approved);
        let sd = shutdowner(true);
        let r = ensure_exclusivity(&d, &ap, &sd, own(), &opts()).await;
        assert!(r.verified, "{:?}", r.abort);
        assert_eq!(r.detected.len(), 2);
        assert_eq!(r.shut_down, vec![a, b]);
        assert_eq!(ap.1.lock().expect("l").len(), 2, "one approval per VM");
        assert_eq!(sd.1.lock().expect("l").len(), 2);
    }

    #[tokio::test]
    async fn denial_aborts_without_any_shutdown() {
        let a = libvirt("win11", OTHER, "qemu:///system", ForeignRunState::Running);
        let d = Script::new(vec![vec![detected("libvirt", vec![a.clone()])]]);
        let sd = shutdowner(true);
        let r =
            ensure_exclusivity(&d, &approver(ApprovalOutcome::Denied), &sd, own(), &opts()).await;
        assert!(!r.verified);
        assert_eq!(r.abort, Some(AbortReason::Denied { vm: a.clone() }));
        assert!(sd.1.lock().expect("l").is_empty());
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::TimedOut),
            &sd,
            own(),
            &opts(),
        )
        .await;
        assert_eq!(r.abort, Some(AbortReason::ApprovalTimedOut { vm: a }));
        assert!(
            r.abort
                .as_ref()
                .is_some_and(|x| x.message().contains("in time"))
        );
    }

    #[tokio::test]
    async fn vm_still_running_after_wait_aborts() {
        let a = libvirt("stubborn", OTHER, "qemu:///system", ForeignRunState::Paused);
        let d = Script::new(vec![vec![detected("libvirt", vec![a.clone()])]]);
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Approved),
            &shutdowner(true),
            own(),
            &opts(),
        )
        .await;
        assert_eq!(r.abort, Some(AbortReason::StillRunning { vm: a }));
    }

    #[tokio::test]
    async fn shutdown_failure_and_invalid_id_abort() {
        let a = libvirt("win11", OTHER, "qemu:///system", ForeignRunState::Running);
        let d = Script::new(vec![vec![detected("libvirt", vec![a.clone()])]]);
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Approved),
            &shutdowner(false),
            own(),
            &opts(),
        )
        .await;
        assert!(
            matches!(r.abort, Some(AbortReason::ShutdownFailed { ref error, .. }) if error.contains("denied by helper"))
        );
        let mut bad = a;
        bad.uri = Some("qemu+ssh://x/system".into());
        let d = Script::new(vec![vec![detected("libvirt", vec![bad])]]);
        let ap = approver(ApprovalOutcome::Approved);
        let r = ensure_exclusivity(&d, &ap, &shutdowner(true), own(), &opts()).await;
        assert!(matches!(r.abort, Some(AbortReason::InvalidVm { .. })));
        assert!(ap.1.lock().expect("l").is_empty(), "nothing asked");
    }

    #[tokio::test]
    async fn inaccessible_detector_blocks_unless_acknowledged_and_allowed() {
        let inacc = DetectorReport {
            detector: "libvirt session bob".into(),
            result: DetectionResult::Inaccessible {
                reason: "no session bus".into(),
            },
        };
        let d = Script::new(vec![vec![inacc.clone(), detected("libvirt", vec![])]]);
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Approved),
            &shutdowner(true),
            own(),
            &opts(),
        )
        .await;
        assert!(matches!(
            r.abort,
            Some(AbortReason::DetectorInaccessible { .. })
        ));
        // Acknowledged but the (qualification) profile disallows it.
        let mut o = opts();
        o.acknowledged_inaccessible
            .insert("libvirt session bob".into());
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Approved),
            &shutdowner(true),
            own(),
            &o,
        )
        .await;
        assert!(!r.verified);
        o.allow_acknowledgement = true;
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Approved),
            &shutdowner(true),
            own(),
            &o,
        )
        .await;
        assert!(r.verified);
        assert_eq!(r.limitations.len(), 1);
        assert!(r.limitations[0].contains("acknowledged"));
    }

    #[tokio::test]
    async fn new_vm_at_final_check_aborts() {
        let a = libvirt("win11", OTHER, "qemu:///system", ForeignRunState::Running);
        let late = vbox("late");
        let d = Script::new(vec![
            vec![detected("libvirt", vec![a.clone()])],
            vec![detected("libvirt", vec![])],
            vec![
                detected("libvirt", vec![]),
                detected("vbox", vec![late.clone()]),
            ],
        ]);
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Approved),
            &shutdowner(true),
            own(),
            &opts(),
        )
        .await;
        assert_eq!(r.abort, Some(AbortReason::Remaining { vms: vec![late] }));
        // Final detection inaccessible also aborts.
        let d = Script::new(vec![
            vec![detected("libvirt", vec![a.clone()])],
            vec![detected("libvirt", vec![])],
            vec![DetectorReport {
                detector: "x".into(),
                result: DetectionResult::Inaccessible { reason: "r".into() },
            }],
        ]);
        let r = ensure_exclusivity(
            &d,
            &approver(ApprovalOutcome::Approved),
            &shutdowner(true),
            own(),
            &opts(),
        )
        .await;
        assert!(matches!(
            r.abort,
            Some(AbortReason::DetectorInaccessible { .. })
        ));
    }

    #[test]
    fn abort_messages() {
        let vm = vbox("v");
        for a in [
            AbortReason::DetectorInaccessible {
                detector: "d".into(),
                reason: "r".into(),
            },
            AbortReason::InvalidVm {
                vm: vm.clone(),
                reason: "r".into(),
            },
            AbortReason::Denied { vm: vm.clone() },
            AbortReason::ApprovalTimedOut { vm: vm.clone() },
            AbortReason::ShutdownFailed {
                vm: vm.clone(),
                error: "e".into(),
            },
            AbortReason::StillRunning { vm: vm.clone() },
            AbortReason::Remaining {
                vms: vec![vm.clone()],
            },
        ] {
            assert!(!a.message().is_empty());
        }
    }

    #[test]
    fn runtime_monitor_alarms_without_actions() {
        let mut m = RuntimeExclusivityMonitor::new();
        let a = libvirt("win11", OTHER, "qemu:///system", ForeignRunState::Running);
        let o = m.observe(&[detected("libvirt", vec![])], own());
        assert_eq!(o, RuntimeObservation::default());
        let o = m.observe(&[detected("libvirt", vec![a.clone()])], own());
        assert_eq!(o.new_conflicts, vec![a.clone()]);
        let alarm = o.raise.expect("alarm");
        assert_eq!(alarm.code, ALARM_FOREIGN_VM);
        assert_eq!(alarm.severity, AlarmSeverity::Critical);
        assert!(alarm.message.contains("protection continues"));
        assert_eq!(m.current().count(), 1);
        let o = m.observe(&[detected("libvirt", vec![a.clone()])], own());
        assert!(o.raise.is_none(), "no repeated alarm");
        // Another detector is inaccessible, but the one that reported the VM
        // verified it is gone: cleared, with a warning for the other one.
        let vbox_down = DetectorReport {
            detector: "vbox".into(),
            result: DetectionResult::Inaccessible { reason: "r".into() },
        };
        let o = m.observe(&[detected("libvirt", vec![]), vbox_down.clone()], own());
        assert_eq!(o.cleared, vec![a.key()]);
        assert!(o.clear_alarm);
        assert_eq!(o.inaccessible.len(), 1);
        let w = o.raise_inaccessible.expect("inaccessible alarm");
        assert_eq!(w.code, ALARM_DETECTOR_INACCESSIBLE);
        assert_eq!(w.severity, AlarmSeverity::Warning);
        assert!(w.message.contains("vbox (r)"));
        assert!(!o.clear_inaccessible);
        // Still inaccessible: no repeated alarm; recovered: cleared.
        let o = m.observe(&[detected("libvirt", vec![]), vbox_down], own());
        assert!(o.raise_inaccessible.is_none());
        let o = m.observe(
            &[detected("libvirt", vec![]), detected("vbox", vec![])],
            own(),
        );
        assert!(o.clear_inaccessible);
        assert!(o.inaccessible.is_empty());
    }

    #[test]
    fn runtime_monitor_keeps_conflicts_of_inaccessible_detectors() {
        let mut m = RuntimeExclusivityMonitor::new();
        let a = libvirt("win11", OTHER, "qemu:///system", ForeignRunState::Running);
        m.observe(&[detected("libvirt", vec![a.clone()])], own());
        // The detector that reported the VM fails: nothing is cleared.
        let down = DetectorReport {
            detector: "libvirt".into(),
            result: DetectionResult::Inaccessible {
                reason: "libvirtd unreachable".into(),
            },
        };
        let o = m.observe(std::slice::from_ref(&down), own());
        assert!(o.cleared.is_empty());
        assert!(!o.clear_alarm, "being unable to verify is not exclusivity");
        assert!(o.new_conflicts.is_empty() && o.raise.is_none());
        assert_eq!(m.current().cloned().collect::<Vec<_>>(), vec![a.clone()]);
        let alarm = o.raise_inaccessible.expect("alarm");
        assert_eq!(
            alarm.severity,
            AlarmSeverity::Critical,
            "it hides a known conflict"
        );
        assert!(alarm.message.contains("win11"));
        // A detector missing from the round does not clear either.
        let o = m.observe(&[detected("vbox", vec![])], own());
        assert!(o.cleared.is_empty() && !o.clear_alarm);
        assert!(o.clear_inaccessible);
        // Recovered and the VM is verified gone.
        let o = m.observe(&[detected("libvirt", vec![])], own());
        assert_eq!(o.cleared, vec![a.key()]);
        assert!(o.clear_alarm);
        assert_eq!(m.current().count(), 0);
    }
}
