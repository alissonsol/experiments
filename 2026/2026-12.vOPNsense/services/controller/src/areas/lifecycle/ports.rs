//! Requirements: PRE-001, PRE-002, PRE-003, IMG-001, IMG-002, VM-002, NET-009, DEV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424287fa-c2c7-4b10-837a-24edefabd96c
//!
//! Side-effect ports of the lifecycle area. The controller-wide ports
//! (`ctx.ports`: hypervisor, privileged helper, guest links) are used
//! directly; the ports here cover what only the lifecycle needs:
//!
//! * [`HostPort`]: host discovery (design 9) over `vop-host`;
//! * [`Provisioner`]: image acquisition and verification, disks and the
//!   unattended console bootstrap (design 11.1–11.2) over `vop-opnsense`;
//! * [`ConsolePort`]: the redacted serial console tail;
//! * [`InstallerPort`]: the polkit installer used by setup mode (design
//!   4.3);
//! * the filesystem probe used to validate a runtime root (design 5.1).
//!
//! Production adapters live in `sys/`; in-memory fakes in `fakes`.

use crate::guest::{GuestLink, OpnApiLink};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use vop_contracts::api;
use vop_contracts::privileged::PrivOp;
use vop_domain::config::{DesiredConfig, VmResources};
use vop_host::advisories::HostChecks;
use vop_host::hypervisors::ExclusivityReport;
use vop_network::mgmt::MgmtDiscovery;
use vop_storage::fsprobe::FsProbe;

/// Progress reporter handed to long port calls (operation progress).
pub type Reporter = Arc<dyn Fn(String) + Send + Sync>;

/// A reporter that drops every message.
pub fn silent() -> Reporter {
    Arc::new(|_| {})
}

/// [`HostPort::nics`]: the NICs and the facts that could not be read
/// (`<component>: <message>`, e.g. `nmcli` failing while NetworkManager
/// runs), so a caller can say that its findings are incomplete instead of
/// reporting nothing.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct NicList {
    /// NICs in the API shape.
    pub nics: Vec<api::NicInfo>,
    /// Collection errors.
    pub errors: Vec<String>,
}

/// Result of the OS gate (DEV-001).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GateSummary {
    /// Every gate check passed.
    pub passed: bool,
    /// Operator-facing reasons with remedies (empty when passed).
    pub reasons: Vec<String>,
}

/// Prerequisite evaluation (PRE-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrereqSummary {
    /// `GET /host/prerequisites` body.
    pub report: api::PrerequisiteReport,
    /// Reasons that block activation (empty: activation may proceed).
    pub blocking: Vec<String>,
    /// Package installation to approve, if any.
    pub install_plan: Option<PrivOp>,
    /// Service remedies to approve (enable/restart libvirt, ...).
    pub service_plan: Vec<PrivOp>,
    /// The OS gate passed (DEV-001); set by
    /// [`LifecyclePorts::prerequisites_and_gate`].
    pub gate_passed: bool,
}

impl PrereqSummary {
    /// True when a mandatory item is unmet.
    pub fn blocks(&self) -> bool {
        !self.blocking.is_empty()
    }
}

/// Host discovery (design 9). Only reads; never modifies the host.
#[async_trait]
pub trait HostPort: Send + Sync + std::fmt::Debug {
    /// OS gate.
    async fn gate(&self) -> GateSummary;
    /// Prerequisites of the required package list.
    async fn prerequisites(&self) -> PrereqSummary;
    /// Inventory in the API shape; `roles` maps NIC stable ids to roles.
    async fn inventory(
        &self,
        runtime_root: Option<&Path>,
        own_vm: Option<Uuid>,
        roles: &BTreeMap<String, String>,
    ) -> api::HostInventory;
    /// Non-blocking host findings (advisories and the notes of facts that
    /// could not be read) from cheap facts only (no ethtool, no hypervisor
    /// scan); `roles` maps NIC stable ids to roles.
    async fn advisories(&self, roles: &BTreeMap<String, String>) -> HostChecks;
    /// Physical NICs in the API shape from cheap facts only (sysfs,
    /// addresses, default routes, and `networkd_file`/`nm_state`/
    /// `nm_connection` from `networkctl`/`nmcli` while those services run;
    /// no ethtool, no hypervisor scan); `roles` maps NIC stable ids to
    /// roles. No NICs and an error when the NIC list cannot be read; the
    /// unit states, `networkctl` or `nmcli` failing are errors next to the
    /// NICs.
    async fn nics(&self, roles: &BTreeMap<String, String>) -> NicList;
    /// Foreign hypervisor detection (VM-002/VM-003).
    async fn exclusivity(&self, own_vm: Option<Uuid>) -> ExclusivityReport;
    /// Host routes and addresses for the management proposal (NET-009).
    async fn mgmt_discovery(&self) -> MgmtDiscovery;
    /// Member interfaces of the host bridge `bridge` (`None`: the bridge
    /// does not exist). Read-only (design 4.4 T+3 topology check).
    async fn bridge_members(&self, bridge: &str) -> Option<Vec<String>>;
}

/// A downloaded and verified OPNsense image (IMG-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedImage {
    /// OPNsense version.
    pub version: String,
    /// Verified raw image.
    pub path: PathBuf,
    /// SHA-256 of the image (hex).
    pub sha256: String,
    /// SHA-256 of the selected offline IDS files prepared before handoff.
    pub ids_sha256: Option<[u8; 32]>,
    /// SHA-256 of the main, daily and bytecode ClamAV databases, in order.
    pub av_sha256: Option<[[u8; 32]; 3]>,
}

/// Inputs of the unattended bootstrap (design 11.2 step 3).
#[derive(Debug, Clone)]
pub struct BootstrapRequest {
    /// Configuration being activated.
    pub config: DesiredConfig,
    /// Runtime root.
    pub runtime_root: PathBuf,
    /// Managed domain UUID.
    pub vm_uuid: Uuid,
    /// The verified image the guest was created from.
    pub image: PreparedImage,
    /// Deadline per console stage and for guestd after the reboot
    /// (design 11.2: 600 s).
    pub stage_timeout: Duration,
    /// Poll interval while waiting for the guest.
    pub poll: Duration,
}

/// Unattended provisioning (design 11.1–11.2).
#[async_trait]
pub trait Provisioner: Send + Sync + std::fmt::Debug {
    /// Discovers, downloads and verifies the image and fills the offline
    /// plugin package cache through the current uplink (preflight,
    /// IMG-001..003, PRE-003).
    async fn prepare_image(
        &self,
        root: &Path,
        cfg: &DesiredConfig,
        report: Reporter,
    ) -> Result<PreparedImage, String>;
    /// Creates the system disk from the image and the cache disk (never
    /// overwrites an existing system disk).
    async fn prepare_disks(
        &self,
        root: &Path,
        image: &PreparedImage,
        resources: &VmResources,
        report: Reporter,
    ) -> Result<(), String>;
    /// Brings the disks of an installed VM to the approved `resources`:
    /// creates a missing cache disk and, unless the VM is `running`, grows
    /// disks smaller than approved. Disks are never shrunk.
    async fn ensure_disks(
        &self,
        root: &Path,
        resources: &VmResources,
        running: bool,
        report: Reporter,
    ) -> Result<(), String>;
    /// Runs the console automaton and first-boot bundle on the started VM,
    /// connects `guest` (guestd) and `opn` (OPNsense API) and installs the
    /// required plugins.
    async fn bootstrap(
        &self,
        req: &BootstrapRequest,
        guest: &GuestLink,
        opn: &OpnApiLink,
        report: Reporter,
    ) -> Result<(), String>;
    /// Stage the release's cache-capable agent and disk mount script before
    /// an explicitly requested maintenance restart of an existing guest.
    async fn stage_cache_agent(
        &self,
        _root: &Path,
        _cfg: &DesiredConfig,
        _health: &vop_contracts::guest::GuestHealth,
    ) -> Result<(), String> {
        Err("guest agent maintenance is not available".into())
    }
    /// Reconnects the links to an already provisioned guest (controller
    /// restart). `Ok(false)`: no stored guest credentials.
    async fn reconnect(
        &self,
        root: &Path,
        cfg: &DesiredConfig,
        guest: &GuestLink,
        opn: &OpnApiLink,
    ) -> Result<bool, String>;
}

/// Serial console tail (diagnostics).
#[async_trait]
pub trait ConsolePort: Send + Sync + std::fmt::Debug {
    /// The last `max_lines` lines, ANSI-stripped and redacted.
    async fn tail(&self, max_lines: usize) -> Result<api::ConsoleTail, String>;
}

/// Installs the system service from setup mode (design 4.3).
#[async_trait]
pub trait InstallerPort: Send + Sync + std::fmt::Debug {
    /// Runs the polkit installer for `runtime_root` and starts the service.
    async fn install_service(&self, runtime_root: &Path) -> Result<(), String>;
}

/// The lifecycle ports.
#[derive(Clone)]
pub struct LifecyclePorts {
    /// Host discovery.
    pub host: Arc<dyn HostPort>,
    /// Provisioning.
    pub provisioner: Arc<dyn Provisioner>,
    /// Console.
    pub console: Arc<dyn ConsolePort>,
    /// Setup-mode installer.
    pub installer: Arc<dyn InstallerPort>,
    /// Filesystem probe for runtime-root validation.
    pub fs_probe: Arc<dyn FsProbe>,
    /// Paths a runtime root must not be under (project tree, `$HOME/git`).
    pub forbidden_roots: Vec<PathBuf>,
}

impl std::fmt::Debug for LifecyclePorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifecyclePorts")
            .field("host", &self.host)
            .field("provisioner", &self.provisioner)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        let r = silent();
        r("ignored".into());
        let s = PrereqSummary {
            report: api::PrerequisiteReport {
                items: vec![],
                conditions: vec![],
                advisories: vec![],
                notes: vec![],
            },
            blocking: vec!["x".into()],
            install_plan: None,
            service_plan: vec![],
            gate_passed: true,
        };
        assert!(s.blocks());
        assert!(GateSummary::default().reasons.is_empty());
    }
}
