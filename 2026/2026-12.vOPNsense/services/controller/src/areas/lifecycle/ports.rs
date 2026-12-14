//! Requirements: PRE-001, PRE-002, PRE-003, IMG-001, IMG-002, VM-002, NET-009, DEV-006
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

use crate::guest::GuestLink;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;
use vop_contracts::api;
use vop_contracts::privileged::PrivOp;
use vop_domain::Secret;
use vop_domain::config::{DesiredConfig, VmResources};
use vop_host::hypervisors::ExclusivityReport;
use vop_network::mgmt::MgmtDiscovery;
use vop_storage::fsprobe::FsProbe;

/// Progress reporter handed to long port calls (operation progress).
pub type Reporter = Arc<dyn Fn(String) + Send + Sync>;

/// A reporter that drops every message.
pub fn silent() -> Reporter {
    Arc::new(|_| {})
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
    /// Foreign hypervisor detection (VM-002/VM-003).
    async fn exclusivity(&self, own_vm: Option<Uuid>) -> ExclusivityReport;
    /// Host routes and addresses for the management proposal (NET-009).
    async fn mgmt_discovery(&self) -> MgmtDiscovery;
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
}

/// How the controller reaches `vop-guestd` (mTLS on the management link).
#[derive(Clone)]
pub struct GuestEndpoint {
    /// Guest management address.
    pub addr: IpAddr,
    /// guestd port.
    pub port: u16,
    /// Management CA (PEM).
    pub ca_pem: String,
    /// Controller client certificate (PEM).
    pub cert_pem: String,
    /// Controller client key (PEM).
    pub key_pem: Secret<String>,
}

impl std::fmt::Debug for GuestEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestEndpoint")
            .field("addr", &self.addr)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Unattended provisioning (design 11.1–11.2).
#[async_trait]
pub trait Provisioner: Send + Sync + std::fmt::Debug {
    /// Discovers, downloads and verifies the image through the current
    /// uplink (preflight, IMG-001..003).
    async fn prepare_image(&self, root: &Path, report: Reporter) -> Result<PreparedImage, String>;
    /// Creates the system disk from the image and the cache disk (never
    /// overwrites an existing system disk).
    async fn prepare_disks(
        &self,
        root: &Path,
        image: &PreparedImage,
        resources: &VmResources,
        report: Reporter,
    ) -> Result<(), String>;
    /// Runs the console automaton and first-boot bundle on the started VM,
    /// waits for guestd and connects `link`.
    async fn bootstrap(
        &self,
        req: &BootstrapRequest,
        link: &GuestLink,
        report: Reporter,
    ) -> Result<(), String>;
    /// Reconnects `link` to an already provisioned guest (controller
    /// restart). `Ok(false)`: no stored guest credentials.
    async fn reconnect(&self, root: &Path, cfg: &DesiredConfig, link: &GuestLink) -> Result<bool, String>;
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
            },
            blocking: vec!["x".into()],
            install_plan: None,
            service_plan: vec![],
        };
        assert!(s.blocks());
        let ep = GuestEndpoint {
            addr: "10.0.0.2".parse().expect("ip"),
            port: 8443,
            ca_pem: String::new(),
            cert_pem: String::new(),
            key_pem: Secret::new("PRIVATE-KEY-MATERIAL".into()),
        };
        let dbg = format!("{ep:?}");
        assert!(dbg.contains("GuestEndpoint") && !dbg.contains("PRIVATE-KEY-MATERIAL"), "{dbg}");
        assert!(GateSummary::default().reasons.is_empty());
    }
}
