//! Requirements: VM-002, VM-003, PRE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ccea56-36af-4191-8991-aa032edc32c3
//!
//! Foreign hypervisor detection (design 9, VM-002). Each detector reports
//! [`DetectionStatus::Detected`], [`DetectionStatus::NotPresent`] or
//! [`DetectionStatus::Inaccessible`]. Detectors combine two sources:
//!
//! * the hypervisor CLI run as the controller user (`virsh` for
//!   `qemu:///system` and the controller user's own `qemu:///session`,
//!   `VBoxManage list runningvms`, `vmrun list`, `lxc`/`incus list`,
//!   `multipass list`); a CLI that is not installed means the hypervisor is
//!   not present;
//! * the [`procscan`] of `/proc`, which sees every user's VMM processes
//!   (running and paused VMs keep a process) when it is conclusive (no
//!   `hidepid`/`subset=pid`, initial PID namespace, no unreadable entry).
//!
//! Rules (design 9):
//!
//! * a CLI that is installed but fails makes its detector `Inaccessible`
//!   (the scan's findings are still reported);
//! * environments whose CLI cannot be used without side effects or by the
//!   controller user (another user's `qemu:///session`, LXD/Incus whose
//!   socket the controller may not use) rely on the scan alone: with a
//!   conclusive scan they are `NotPresent` with
//!   [`DetectorReport::scan_only`] set, and the aggregate
//!   [`ExclusivityReport::verified_by_scan_only`] tells the controller to
//!   obtain operator acknowledgement of that limitation; with an
//!   inconclusive scan they are `Inaccessible`;
//! * per-user CLIs (VirtualBox, VMware) only cover the controller user, so
//!   an inconclusive scan makes them `Inaccessible` too.
//!
//! Raw QEMU and other VMMs are found by the scan only. Containers are
//! excluded (LXD/Incus containers are filtered out; no container runtime is
//! queried). The [`ExclusivityReport`] states whether exclusivity is
//! verified: no foreign VM and no inaccessible detector. The vOPNsense VM
//! itself ([`OwnVm`]) is never reported.
//!
//! Side effects are avoided: `lxc`/`incus` run only when the controller may
//! use the daemon socket directly and the daemon already runs (otherwise
//! the per-user socket would create a project and trust a certificate, or
//! socket activation would start the daemon), and `VBoxManage` runs only
//! when a `VBoxSVC` of the controller user already exists (otherwise it
//! would start one and create `~/.config/VirtualBox`).

pub mod parsers;
pub mod procscan;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vop_contracts::api::{ForeignVm, ForeignVmReport};
use vop_contracts::privileged::{ForeignVmKind, PrivOp};

use crate::source::{CommandError, CommandRunner, CommandSpec, FileSource, tools};
use crate::storage::parse_mountinfo;
use parsers::{
    parse_loginctl_users, parse_lxd_list, parse_multipass_list, parse_vbox_runningvms,
    parse_virsh_list, parse_vmrun_list,
};
use procscan::{
    ProcInfo, ProcStatus, VmProcess, VmmOwner, classify, parse_group, parse_passwd,
    pid_namespace_visibility, proc_visibility, read_processes, self_status,
};

/// libvirt system URI.
pub const LIBVIRT_SYSTEM_URI: &str = "qemu:///system";
/// libvirt session URI.
pub const LIBVIRT_SESSION_URI: &str = "qemu:///session";

/// Hypervisor environment a detector covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypervisorKind {
    /// libvirt `qemu:///system`.
    LibvirtSystem,
    /// libvirt `qemu:///session` (including GNOME Boxes).
    LibvirtSession,
    /// VirtualBox.
    VirtualBox,
    /// VMware Workstation/Player.
    Vmware,
    /// LXD VMs.
    Lxd,
    /// Incus VMs.
    Incus,
    /// Multipass.
    Multipass,
    /// QEMU or another KVM VMM started outside any manager.
    RawProcess,
}

impl HypervisorKind {
    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            Self::LibvirtSystem => "libvirt (qemu:///system)",
            Self::LibvirtSession => "libvirt (qemu:///session)",
            Self::VirtualBox => "VirtualBox",
            Self::Vmware => "VMware",
            Self::Lxd => "LXD",
            Self::Incus => "Incus",
            Self::Multipass => "Multipass",
            Self::RawProcess => "QEMU/KVM process",
        }
    }

    fn of_owner(owner: &VmmOwner) -> Self {
        match owner {
            VmmOwner::LibvirtSystem => Self::LibvirtSystem,
            VmmOwner::LibvirtSession => Self::LibvirtSession,
            VmmOwner::Lxd => Self::Lxd,
            VmmOwner::Incus => Self::Incus,
            VmmOwner::Multipass => Self::Multipass,
            VmmOwner::VirtualBox => Self::VirtualBox,
            VmmOwner::Vmware => Self::Vmware,
            VmmOwner::RawQemu | VmmOwner::OtherVmm(_) => Self::RawProcess,
        }
    }
}

/// Observed VM state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "detail")]
pub enum VmRunState {
    /// Running.
    Running,
    /// Paused / frozen.
    Paused,
    /// Known only to hold a VMM process (process scan).
    RunningOrPaused,
    /// Another active state reported by the CLI (e.g. `in shutdown`).
    Other(String),
}

/// Where a VM was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    /// Hypervisor CLI.
    Cli,
    /// `/proc` scan.
    ProcessScan,
}

/// A running or paused VM not managed by vOPNsense.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignVmEntry {
    /// Hypervisor.
    pub kind: HypervisorKind,
    /// Display name.
    pub name: String,
    /// Identifier for a graceful shutdown (name, UUID or `.vmx` path).
    pub id: String,
    /// State.
    pub state: VmRunState,
    /// Owning user for per-user hypervisors.
    pub owner: Option<String>,
    /// PID of the VMM process when known.
    pub pid: Option<u32>,
    /// Evidence.
    pub source: EvidenceSource,
    /// LXD/Incus project (CLI evidence only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl ForeignVmEntry {
    /// The privileged operation that shuts this VM down gracefully, when
    /// vOPNsense supports one. LXD and Incus VMs carry their project
    /// (`lxc|incus stop --project <p> <name>`). `None` for raw processes,
    /// for LXD/Incus VMs seen only by the process scan (the QEMU name is
    /// not the instance name and the project is unknown), and for
    /// identifiers the helper rejects; such VMs must be shut down by the
    /// operator ([`Self::manual_shutdown_hint`]). The returned op has passed
    /// [`PrivOp::validate`].
    pub fn shutdown_op(&self) -> Option<PrivOp> {
        let (kind, uri, owner, project) = match self.kind {
            HypervisorKind::LibvirtSystem => {
                (ForeignVmKind::Libvirt, Some(LIBVIRT_SYSTEM_URI), None, None)
            }
            HypervisorKind::LibvirtSession => (
                ForeignVmKind::Libvirt,
                Some(LIBVIRT_SESSION_URI),
                self.owner.clone(),
                None,
            ),
            HypervisorKind::VirtualBox => {
                (ForeignVmKind::Virtualbox, None, self.owner.clone(), None)
            }
            HypervisorKind::Vmware => (ForeignVmKind::Vmware, None, self.owner.clone(), None),
            HypervisorKind::Lxd | HypervisorKind::Incus => {
                if self.source != EvidenceSource::Cli {
                    return None;
                }
                let kind = if self.kind == HypervisorKind::Lxd {
                    ForeignVmKind::Lxd
                } else {
                    ForeignVmKind::Incus
                };
                (
                    kind,
                    None,
                    None,
                    Some(self.project.clone().unwrap_or_else(|| "default".to_owned())),
                )
            }
            HypervisorKind::Multipass => (ForeignVmKind::Multipass, None, None, None),
            HypervisorKind::RawProcess => return None,
        };
        let op = PrivOp::ShutdownForeignVm {
            kind,
            id: self.id.clone(),
            uri: uri.map(str::to_owned),
            owner,
            project,
        };
        op.validate().is_ok().then_some(op)
    }

    /// Operator instruction for a VM without a supported shutdown op.
    pub fn manual_shutdown_hint(&self) -> String {
        let pid = self
            .pid
            .map(|p| format!(" (VMM process {p})"))
            .unwrap_or_default();
        match (self.kind, &self.project) {
            (HypervisorKind::Lxd | HypervisorKind::Incus, Some(p)) => {
                let cli = if self.kind == HypervisorKind::Lxd {
                    "lxc"
                } else {
                    "incus"
                };
                format!(
                    "shut it down manually: {cli} stop --project {p} {}",
                    self.id
                )
            }
            (HypervisorKind::RawProcess, _) => format!(
                "shut down the guest operating system of {}{pid} manually",
                self.name
            ),
            _ => format!(
                "shut down {} manually with {}{pid}",
                self.name,
                self.kind.label()
            ),
        }
    }
}

/// Detector outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum DetectionStatus {
    /// Running or paused foreign VMs exist.
    Detected {
        /// The VMs.
        vms: Vec<ForeignVmEntry>,
    },
    /// No running or paused VM (or the hypervisor is not installed).
    NotPresent,
    /// The environment could not be verified.
    Inaccessible {
        /// Why.
        reason: String,
    },
}

/// One detector's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorReport {
    /// Hypervisor.
    pub kind: HypervisorKind,
    /// Scope (`libvirt (qemu:///session) of alice`).
    pub scope: String,
    /// Outcome.
    pub status: DetectionStatus,
    /// Methods used (`cli`, `process scan`).
    pub methods: Vec<String>,
    /// `NotPresent` rests on the process scan alone although the
    /// environment has a management interface that was not queried
    /// (another user's libvirt session, LXD/Incus socket not usable).
    pub scan_only: bool,
    /// Notes and limitations.
    pub notes: Vec<String>,
}

/// Aggregate VM-002 report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusivityReport {
    /// Every detector.
    pub detectors: Vec<DetectorReport>,
    /// All foreign running or paused VMs.
    pub conflicts: Vec<ForeignVmEntry>,
    /// Exclusivity verified: no conflict and no inaccessible detector.
    pub verified: bool,
    /// `verified` holds, but at least one environment was verified by the
    /// process scan alone ([`DetectorReport::scan_only`]): the controller
    /// must disclose this and obtain operator acknowledgement before
    /// treating exclusivity as established.
    pub verified_by_scan_only: bool,
    /// Detection limitations to disclose.
    pub limitations: Vec<String>,
}

impl ExclusivityReport {
    /// Builds the aggregate from detector reports.
    pub fn from_detectors(detectors: Vec<DetectorReport>) -> Self {
        let mut conflicts = Vec::new();
        let mut limitations = Vec::new();
        let mut inaccessible = false;
        for d in &detectors {
            match &d.status {
                DetectionStatus::Detected { vms } => conflicts.extend(vms.iter().cloned()),
                DetectionStatus::Inaccessible { reason } => {
                    inaccessible = true;
                    limitations.push(format!("{}: cannot be verified: {reason}", d.scope));
                }
                DetectionStatus::NotPresent => {}
            }
            limitations.extend(d.notes.iter().map(|n| format!("{}: {n}", d.scope)));
        }
        let verified = !inaccessible && conflicts.is_empty();
        let verified_by_scan_only = verified && detectors.iter().any(|d| d.scan_only);
        Self {
            verified,
            verified_by_scan_only,
            detectors,
            conflicts,
            limitations,
        }
    }

    /// Exclusivity is verified through management interfaces and a
    /// conclusive scan, with no scan-only environment: activation may
    /// proceed without a further acknowledgement.
    pub fn fully_verified(&self) -> bool {
        self.verified && !self.verified_by_scan_only
    }

    /// Detectors that could not verify their environment.
    pub fn inaccessible(&self) -> Vec<&DetectorReport> {
        self.detectors
            .iter()
            .filter(|d| matches!(d.status, DetectionStatus::Inaccessible { .. }))
            .collect()
    }

    /// One graceful-shutdown op per conflicting VM (`None` when the VM must
    /// be shut down by the operator).
    pub fn shutdown_plan(&self) -> Vec<(ForeignVmEntry, Option<PrivOp>)> {
        self.conflicts
            .iter()
            .map(|v| (v.clone(), v.shutdown_op()))
            .collect()
    }

    /// API view (`GET /vm/foreign`).
    pub fn to_api(&self) -> ForeignVmReport {
        ForeignVmReport {
            vms: self
                .conflicts
                .iter()
                .map(|v| ForeignVm {
                    name: v.name.clone(),
                    hypervisor: v.kind.label().to_owned(),
                    running: v.state != VmRunState::Paused,
                    conflicts: true,
                })
                .collect(),
        }
    }
}

/// The vOPNsense VM, excluded from detection.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OwnVm {
    /// libvirt domain name (`vOPNsense`).
    pub name: String,
    /// Domain UUID, when defined.
    pub uuid: Option<String>,
}

impl OwnVm {
    /// The default domain name with an optional UUID.
    pub fn new(uuid: Option<String>) -> Self {
        Self {
            name: "vOPNsense".into(),
            uuid,
        }
    }

    fn matches_process(&self, p: &VmProcess) -> bool {
        p.owner == VmmOwner::LibvirtSystem
            && match (&self.uuid, &p.uuid) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => p.name == self.name,
            }
    }
}

/// CLI outcome for one detector.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cli {
    /// The CLI is not installed.
    NotInstalled,
    /// The CLI listed these VMs.
    Listed(Vec<ForeignVmEntry>),
    /// The CLI was not run because its management daemon does not run, so
    /// it has no VM to list (conclusive for the CLI's scope).
    DaemonNotRunning(String),
    /// The CLI failed.
    Failed(String),
    /// The environment has a management interface that is not queried
    /// (why); the process scan is the only evidence.
    ScanOnly(String),
    /// The process scan is the defined method (raw VMM processes).
    None,
}

/// Process-scan state shared by all detectors.
#[derive(Debug, Clone)]
struct Scan {
    /// `None` when conclusive; otherwise why not.
    blocked: Option<String>,
    procs: Vec<ProcInfo>,
    vms: Vec<VmProcess>,
    users: BTreeMap<u32, String>,
}

impl Scan {
    fn entries(
        &self,
        pred: impl Fn(&VmProcess) -> bool,
        kind: HypervisorKind,
    ) -> Vec<ForeignVmEntry> {
        self.vms
            .iter()
            .filter(|p| pred(p))
            .map(|p| ForeignVmEntry {
                kind,
                name: p.name.clone(),
                id: p.uuid.clone().unwrap_or_else(|| p.name.clone()),
                state: VmRunState::RunningOrPaused,
                owner: self.users.get(&p.uid).cloned(),
                pid: Some(p.pid),
                source: EvidenceSource::ProcessScan,
                project: None,
            })
            .collect()
    }

    /// A process named `comm` (optionally of `uid`) is visible.
    fn has_process(&self, comm: &str, uid: Option<u32>) -> bool {
        self.procs
            .iter()
            .any(|p| p.comm == comm && uid.is_none_or(|u| p.uid == u))
    }
}

/// How much of the detector's scope the CLI covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coverage {
    /// Every VM of the environment (system daemons, the queried session).
    Full,
    /// Only the controller user's VMs (VirtualBox, VMware); other users'
    /// VMs depend on the scan.
    ControllerUser,
}

fn decide(
    kind: HypervisorKind,
    scope: String,
    cli: Cli,
    coverage: Coverage,
    scanned: Vec<ForeignVmEntry>,
    scan: &Scan,
) -> DetectorReport {
    let mut methods = Vec::new();
    let mut notes = Vec::new();
    let mut vms = Vec::new();
    match &cli {
        Cli::Listed(list) => {
            methods.push("cli".to_owned());
            vms.extend(list.iter().cloned());
        }
        Cli::Failed(e) => {
            methods.push("cli (failed)".to_owned());
            notes.push(format!("CLI query failed: {e}"));
        }
        Cli::NotInstalled => methods.push("cli (not installed)".to_owned()),
        Cli::DaemonNotRunning(why) => {
            methods.push("cli (not needed)".to_owned());
            notes.push(why.clone());
        }
        Cli::ScanOnly(why) => {
            methods.push("cli (not queried)".to_owned());
            notes.push(why.clone());
        }
        Cli::None => {}
    }
    if scan.blocked.is_none() {
        methods.push("process scan".to_owned());
    }
    let known: BTreeSet<String> = vms
        .iter()
        .flat_map(|v: &ForeignVmEntry| {
            let mut k = vec![v.name.clone(), v.id.clone()];
            // LXD/Incus name the QEMU process `<project>_<instance>`
            if let Some(p) = &v.project {
                k.push(format!("{p}_{}", v.id));
            }
            k
        })
        .collect();
    vms.extend(
        scanned
            .into_iter()
            .filter(|v| !known.contains(&v.name) && !known.contains(&v.id)),
    );
    let mut scan_only = false;
    let status = if !vms.is_empty() {
        DetectionStatus::Detected { vms }
    } else {
        match (&cli, &scan.blocked, coverage) {
            (Cli::NotInstalled, _, _) => DetectionStatus::NotPresent,
            (Cli::Listed(_) | Cli::DaemonNotRunning(_), None, _)
            | (Cli::Listed(_) | Cli::DaemonNotRunning(_), Some(_), Coverage::Full) => {
                DetectionStatus::NotPresent
            }
            (Cli::Listed(_) | Cli::DaemonNotRunning(_), Some(b), Coverage::ControllerUser) => {
                DetectionStatus::Inaccessible {
                    reason: format!(
                        "only the controller user's VMs could be listed; other users' VMs cannot be seen: {b}"
                    ),
                }
            }
            (Cli::Failed(e), None, _) => DetectionStatus::Inaccessible {
                reason: format!(
                    "{e} (the process scan found no VM, but the management interface could not confirm it)"
                ),
            },
            (Cli::Failed(e), Some(b), _) => DetectionStatus::Inaccessible {
                reason: format!("{e}; {b}"),
            },
            (Cli::ScanOnly(_), None, _) => {
                scan_only = true;
                notes.push("verified by the process scan only".to_owned());
                DetectionStatus::NotPresent
            }
            (Cli::ScanOnly(why), Some(b), _) => DetectionStatus::Inaccessible {
                reason: format!("{why}; {b}"),
            },
            (Cli::None, None, _) => DetectionStatus::NotPresent,
            (Cli::None, Some(b), _) => DetectionStatus::Inaccessible { reason: b.clone() },
        }
    };
    DetectorReport {
        kind,
        scope,
        status,
        methods,
        scan_only,
        notes,
    }
}

async fn run_cli(
    files: &dyn FileSource,
    cmds: &dyn CommandRunner,
    program: &str,
    args: &[&str],
) -> Result<Option<String>, String> {
    if !files.exists(program) {
        return Ok(None);
    }
    match cmds.run(&CommandSpec::new(program, args)).await {
        Ok(out) if out.success() => Ok(Some(out.stdout)),
        Ok(out) => Err(out.error_summary()),
        Err(CommandError::NotFound(_)) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn cli_from<T>(
    res: Result<Option<String>, String>,
    parse: impl FnOnce(&str) -> Result<T, parsers::CliParseError>,
    map: impl FnOnce(T) -> Vec<ForeignVmEntry>,
) -> Cli {
    match res {
        Ok(None) => Cli::NotInstalled,
        Ok(Some(text)) => match parse(&text) {
            Ok(v) => Cli::Listed(map(v)),
            Err(e) => Cli::Failed(e.to_string()),
        },
        Err(e) => Cli::Failed(e),
    }
}

fn virsh_state(state: &str) -> VmRunState {
    match state {
        "running" | "idle" | "blocked" => VmRunState::Running,
        "paused" | "pmsuspended" => VmRunState::Paused,
        other => VmRunState::Other(other.to_owned()),
    }
}

fn virsh_entries(
    kind: HypervisorKind,
    owner: Option<String>,
    own: Option<&OwnVm>,
) -> impl FnOnce(Vec<parsers::VirshDomain>) -> Vec<ForeignVmEntry> {
    let own_name = own.map(|o| o.name.clone());
    move |doms| {
        doms.into_iter()
            .filter(|d| d.is_active() && Some(&d.name) != own_name.as_ref())
            .map(|d| ForeignVmEntry {
                kind,
                id: d.name.clone(),
                state: virsh_state(&d.state),
                name: d.name,
                owner: owner.clone(),
                pid: None,
                source: EvidenceSource::Cli,
                project: None,
            })
            .collect()
    }
}

/// Unix socket and admin group of a daemon-backed VM manager.
struct DaemonAccess {
    socket: &'static str,
    group: &'static str,
    daemon_comm: &'static str,
}

const LXD_ACCESS: DaemonAccess = DaemonAccess {
    socket: "/var/snap/lxd/common/lxd/unix.socket",
    group: "lxd",
    daemon_comm: "lxd",
};
const INCUS_ACCESS: DaemonAccess = DaemonAccess {
    socket: "/var/lib/incus/unix.socket",
    group: "incus-admin",
    daemon_comm: "incusd",
};

/// Decides whether `lxc`/`incus list` may run without side effects.
/// `Ok(())` to run; `Err(cli)` with the outcome otherwise.
fn daemon_cli_gate(
    files: &dyn FileSource,
    program: &str,
    access: &DaemonAccess,
    me: Option<&ProcStatus>,
    groups: &BTreeMap<String, u32>,
    scan: &Scan,
) -> Result<(), Cli> {
    if !files.exists(program) {
        return Err(Cli::NotInstalled);
    }
    if scan.blocked.is_some() {
        return Err(Cli::ScanOnly(format!(
            "{program} is not run: whether its daemon runs cannot be determined, and running the client could start it"
        )));
    }
    if !scan.has_process(access.daemon_comm, None) {
        return Err(Cli::DaemonNotRunning(format!(
            "the {} daemon does not run, so it manages no running VM; {program} is not run because it could start the daemon",
            access.daemon_comm
        )));
    }
    let member = me.is_some_and(|m| {
        m.uid == 0
            || groups
                .get(access.group)
                .is_some_and(|g| m.gid == *g || m.groups.contains(g))
    });
    if !files.exists(access.socket) || !member {
        return Err(Cli::ScanOnly(format!(
            "{program} is not run: the controller cannot use {} directly (group {}), and the per-user socket would create a project and trust a client certificate",
            access.socket, access.group
        )));
    }
    Ok(())
}

/// Runs every detector and aggregates the result (VM-002). Never modifies
/// the host: only read-only CLI listings that cannot start daemons or
/// create per-user state, and `/proc` reads are used; the LXD installer
/// stub `/usr/sbin/lxc` is never executed.
pub async fn detect_foreign_vms(
    files: &dyn FileSource,
    cmds: &dyn CommandRunner,
    own: &OwnVm,
) -> ExclusivityReport {
    // ---- process scan
    let users = files
        .read_to_string("/etc/passwd")
        .map(|t| parse_passwd(&t))
        .unwrap_or_default();
    let groups = files
        .read_to_string("/etc/group")
        .map(|t| parse_group(&t))
        .unwrap_or_default();
    let mut blocked: Vec<String> = Vec::new();
    match files.read_to_string("/proc/self/mountinfo") {
        Ok(t) => match parse_mountinfo(&t) {
            Ok(m) => blocked.extend(proc_visibility(&m)),
            Err(e) => blocked.push(format!("mount table unreadable: {e}")),
        },
        Err(e) => blocked.push(format!("mount table unreadable: {e}")),
    }
    blocked.extend(pid_namespace_visibility(files));
    let (procs, vms) = match read_processes(files) {
        Ok(listing) => {
            if let Some(first) = listing.read_errors.first() {
                blocked.push(format!(
                    "{} process entr{} could not be read (first: {first})",
                    listing.read_errors.len(),
                    if listing.read_errors.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                ));
            }
            let vms = classify(&listing.procs)
                .into_iter()
                .filter(|p| !own.matches_process(p))
                .collect();
            (listing.procs, vms)
        }
        Err(e) => {
            blocked.push(format!("/proc cannot be listed: {e}"));
            (Vec::new(), Vec::new())
        }
    };
    let blocked =
        (!blocked.is_empty()).then(|| format!("process scan inconclusive: {}", blocked.join("; ")));
    let scan = Scan {
        blocked,
        procs,
        vms,
        users,
    };
    let me_status = self_status(files);
    let me = me_status.as_ref().map(|s| s.uid);
    let mut reports = Vec::new();

    // ---- libvirt system
    let res = run_cli(
        files,
        cmds,
        tools::VIRSH,
        &["-c", LIBVIRT_SYSTEM_URI, "list", "--all"],
    )
    .await;
    let cli = cli_from(
        res,
        parse_virsh_list,
        virsh_entries(HypervisorKind::LibvirtSystem, None, Some(own)),
    );
    let scanned = scan.entries(
        |p| p.owner == VmmOwner::LibvirtSystem,
        HypervisorKind::LibvirtSystem,
    );
    reports.push(decide(
        HypervisorKind::LibvirtSystem,
        HypervisorKind::LibvirtSystem.label().into(),
        cli,
        Coverage::Full,
        scanned,
        &scan,
    ));

    // ---- libvirt session: logged-in users plus owners of session VMMs
    let logged_in =
        match run_cli(files, cmds, tools::LOGINCTL, &["list-users", "--no-legend"]).await {
            Ok(Some(t)) => parse_loginctl_users(&t),
            _ => Vec::new(),
        };
    let mut session_uids: BTreeSet<u32> = logged_in.iter().map(|(u, _)| *u).collect();
    session_uids.extend(
        scan.vms
            .iter()
            .filter(|p| p.owner == VmmOwner::LibvirtSession)
            .map(|p| p.uid),
    );
    for uid in session_uids {
        let user = logged_in
            .iter()
            .find(|(u, _)| *u == uid)
            .map(|(_, n)| n.clone())
            .or_else(|| scan.users.get(&uid).cloned())
            .unwrap_or_else(|| format!("uid {uid}"));
        let cli = if Some(uid) == me {
            let res = run_cli(
                files,
                cmds,
                tools::VIRSH,
                &["-c", LIBVIRT_SESSION_URI, "list", "--all"],
            )
            .await;
            cli_from(
                res,
                parse_virsh_list,
                virsh_entries(HypervisorKind::LibvirtSession, Some(user.clone()), None),
            )
        } else {
            Cli::ScanOnly(
                "another user's libvirt session cannot be queried by the controller".into(),
            )
        };
        let scanned = scan.entries(
            |p| p.owner == VmmOwner::LibvirtSession && p.uid == uid,
            HypervisorKind::LibvirtSession,
        );
        let scope = format!("{} of {user}", HypervisorKind::LibvirtSession.label());
        reports.push(decide(
            HypervisorKind::LibvirtSession,
            scope,
            cli,
            Coverage::Full,
            scanned,
            &scan,
        ));
    }

    // ---- VirtualBox (CLI as the controller user; processes of all users)
    let me_name = me.and_then(|u| scan.users.get(&u).cloned());
    let cli = if !files.exists(tools::VBOXMANAGE) {
        Cli::NotInstalled
    } else if me.is_some_and(|u| scan.has_process("VBoxSVC", Some(u))) {
        let res = run_cli(files, cmds, tools::VBOXMANAGE, &["list", "runningvms"]).await;
        let owner = me_name.clone();
        cli_from(res, parse_vbox_runningvms, move |vms| {
            vms.into_iter()
                .map(|v| ForeignVmEntry {
                    kind: HypervisorKind::VirtualBox,
                    name: v.name,
                    id: v.uuid,
                    state: VmRunState::RunningOrPaused,
                    owner: owner.clone(),
                    pid: None,
                    source: EvidenceSource::Cli,
                    project: None,
                })
                .collect()
        })
    } else {
        Cli::DaemonNotRunning(
            "no VBoxSVC runs as the controller user, so it has no running VirtualBox VM; VBoxManage is not run because it would start VBoxSVC".into(),
        )
    };
    let scanned = scan.entries(
        |p| p.owner == VmmOwner::VirtualBox,
        HypervisorKind::VirtualBox,
    );
    reports.push(decide(
        HypervisorKind::VirtualBox,
        "VirtualBox".into(),
        cli,
        Coverage::ControllerUser,
        scanned,
        &scan,
    ));

    // ---- VMware
    let res = run_cli(files, cmds, tools::VMRUN, &["list"]).await;
    let owner = me_name.clone();
    let cli = cli_from(res, parse_vmrun_list, move |paths| {
        paths
            .into_iter()
            .map(|p| ForeignVmEntry {
                kind: HypervisorKind::Vmware,
                name: p.clone(),
                id: p,
                state: VmRunState::RunningOrPaused,
                owner: owner.clone(),
                pid: None,
                source: EvidenceSource::Cli,
                project: None,
            })
            .collect()
    });
    let scanned = scan.entries(|p| p.owner == VmmOwner::Vmware, HypervisorKind::Vmware);
    reports.push(decide(
        HypervisorKind::Vmware,
        "VMware".into(),
        cli,
        Coverage::ControllerUser,
        scanned,
        &scan,
    ));

    // ---- LXD / Incus (VMs only; containers excluded)
    for (kind, program, owner_kind, access) in [
        (HypervisorKind::Lxd, tools::LXC, VmmOwner::Lxd, &LXD_ACCESS),
        (
            HypervisorKind::Incus,
            tools::INCUS,
            VmmOwner::Incus,
            &INCUS_ACCESS,
        ),
    ] {
        let cli = match daemon_cli_gate(files, program, access, me_status.as_ref(), &groups, &scan)
        {
            Err(cli) => cli,
            Ok(()) => {
                let res = run_cli(
                    files,
                    cmds,
                    program,
                    &["list", "--all-projects", "--format", "json"],
                )
                .await;
                cli_from(res, parse_lxd_list, move |vms| {
                    vms.into_iter()
                        .map(|v| ForeignVmEntry {
                            kind,
                            id: v.name.clone(),
                            name: if v.project == "default" {
                                v.name
                            } else {
                                format!("{} (project {})", v.name, v.project)
                            },
                            state: if v.status == "Frozen" {
                                VmRunState::Paused
                            } else {
                                VmRunState::Running
                            },
                            owner: None,
                            pid: None,
                            source: EvidenceSource::Cli,
                            project: Some(v.project),
                        })
                        .collect()
                })
            }
        };
        let scanned = scan.entries(|p| p.owner == owner_kind, kind);
        let mut r = decide(
            kind,
            kind.label().into(),
            cli,
            Coverage::Full,
            scanned,
            &scan,
        );
        r.notes.push("containers are excluded (VM-002)".into());
        reports.push(r);
    }

    // ---- Multipass
    let res = run_cli(files, cmds, tools::MULTIPASS, &["list", "--format", "json"]).await;
    let cli = cli_from(res, parse_multipass_list, |vms| {
        vms.into_iter()
            .map(|(name, state)| ForeignVmEntry {
                kind: HypervisorKind::Multipass,
                id: name.clone(),
                name,
                state: if state == "Running" {
                    VmRunState::Running
                } else {
                    VmRunState::Other(state)
                },
                owner: None,
                pid: None,
                source: EvidenceSource::Cli,
                project: None,
            })
            .collect()
    });
    let scanned = scan.entries(
        |p| p.owner == VmmOwner::Multipass,
        HypervisorKind::Multipass,
    );
    reports.push(decide(
        HypervisorKind::Multipass,
        "Multipass".into(),
        cli,
        Coverage::Full,
        scanned,
        &scan,
    ));

    // ---- raw QEMU and other VMMs (process scan only)
    let scanned = scan.entries(
        |p| matches!(p.owner, VmmOwner::RawQemu | VmmOwner::OtherVmm(_)),
        HypervisorKind::RawProcess,
    );
    reports.push(decide(
        HypervisorKind::RawProcess,
        "QEMU/KVM processes outside any manager".into(),
        Cli::None,
        Coverage::Full,
        scanned,
        &scan,
    ));

    ExclusivityReport::from_detectors(reports)
}

/// Maps a scan owner to its detector kind (exposed for monitoring).
pub fn kind_of(owner: &VmmOwner) -> HypervisorKind {
    HypervisorKind::of_owner(owner)
}

#[cfg(test)]
mod tests;
