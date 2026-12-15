//! Requirements: VM-001, VM-003, VM-005, FAIL-006, MON-001, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4285035f-461b-4a42-8162-1404f64fd49a
//! The `Hypervisor` trait (design D06): every libvirt interaction of the
//! controller goes through it. The production implementation is
//! [`crate::sys::virsh::VirshHypervisor`]; [`crate::fake::FakeHypervisor`]
//! is the in-memory implementation for tests.
//!
//! Domain arguments are UUIDs (VM-001). Destructive calls ([`Hypervisor::destroy`],
//! [`Hypervisor::undefine_domain`]) require an explicit authorization value:
//! `undefine` only accepts an operator confirmation and is never used by
//! automatic paths.

use crate::domain_xml::{
    IdentityMetadata, LinkState, MgmtNetworkSpec, parse_network_xml, render_mgmt_network_xml,
};
use crate::error::{VirtError, VirtResult};
use crate::events::EventStream;
use crate::stats::DomStats;
use crate::virsh_cli::{DomInfo, NetworkInfo};
use async_trait::async_trait;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;
use vop_contracts::api::VmState;

/// Default ACPI shutdown timeout before a forced stop may be offered (design
/// 10.3).
pub const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(120);

/// libvirt domain state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainState {
    /// No state.
    NoState,
    /// Running.
    Running,
    /// Blocked on a resource (still running).
    Blocked,
    /// Paused.
    Paused,
    /// Shutting down.
    ShuttingDown,
    /// Shut off.
    ShutOff,
    /// Crashed.
    Crashed,
    /// Suspended by guest power management.
    PmSuspended,
    /// Unrecognized output.
    Unknown,
}

impl DomainState {
    /// Parses `virsh domstate` / `virsh list` spellings.
    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "running" => DomainState::Running,
            "idle" | "blocked" => DomainState::Blocked,
            "paused" => DomainState::Paused,
            "in shutdown" => DomainState::ShuttingDown,
            "shut off" => DomainState::ShutOff,
            "crashed" => DomainState::Crashed,
            "pmsuspended" => DomainState::PmSuspended,
            "no state" => DomainState::NoState,
            _ => DomainState::Unknown,
        }
    }

    /// Maps `virDomainState` numeric codes (`domstats state.state`).
    pub fn from_code(code: i64) -> Self {
        match code {
            0 => DomainState::NoState,
            1 => DomainState::Running,
            2 => DomainState::Blocked,
            3 => DomainState::Paused,
            4 => DomainState::ShuttingDown,
            5 => DomainState::ShutOff,
            6 => DomainState::Crashed,
            7 => DomainState::PmSuspended,
            _ => DomainState::Unknown,
        }
    }

    /// True if the domain holds CPU/memory (running, blocked, paused, shutting
    /// down or PM-suspended). These count as "running or paused" for VM-002.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            DomainState::Running
                | DomainState::Blocked
                | DomainState::Paused
                | DomainState::ShuttingDown
                | DomainState::PmSuspended
        )
    }

    /// API representation.
    pub fn to_api(self) -> VmState {
        match self {
            DomainState::Running | DomainState::Blocked => VmState::Running,
            DomainState::Paused | DomainState::PmSuspended => VmState::Paused,
            DomainState::ShuttingDown => VmState::ShuttingDown,
            DomainState::ShutOff | DomainState::NoState => VmState::ShutOff,
            DomainState::Crashed | DomainState::Unknown => VmState::Crashed,
        }
    }
}

/// One domain known to libvirt (`qemu:///system`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSummary {
    /// Display name.
    pub name: String,
    /// UUID.
    pub uuid: Uuid,
    /// State.
    pub state: DomainState,
    /// vOPNsense identity metadata, if present.
    pub identity: Option<IdentityMetadata>,
}

/// A disruptive action that needs an operator's typed confirmation
/// (VM-005, FAIL-006). Each action has its own phrase, so a confirmation for
/// one action never authorizes another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfirmableAction {
    /// Start while the fail-open fallback forwards.
    Start,
    /// Graceful stop.
    Stop,
    /// Graceful stop then start.
    Restart,
    /// Forced power-off ([`Hypervisor::destroy`]).
    ForceStop,
    /// Removal of the domain definition ([`Hypervisor::undefine_domain`]).
    Undefine,
    /// Replacement of the management network definition
    /// ([`update_mgmt_network`]).
    UpdateMgmtNetwork,
}

impl ConfirmableAction {
    /// Phrase the operator must type.
    pub fn confirmation_phrase(self) -> &'static str {
        match self {
            ConfirmableAction::Start => "start vOPNsense",
            ConfirmableAction::Stop => "stop vOPNsense",
            ConfirmableAction::Restart => "restart vOPNsense",
            ConfirmableAction::ForceStop => "force-stop vOPNsense",
            ConfirmableAction::Undefine => "undefine vOPNsense",
            ConfirmableAction::UpdateMgmtNetwork => "replace vOPNsense management network",
        }
    }

    /// Short name for logs and messages.
    pub fn as_str(self) -> &'static str {
        match self {
            ConfirmableAction::Start => "start",
            ConfirmableAction::Stop => "stop",
            ConfirmableAction::Restart => "restart",
            ConfirmableAction::ForceStop => "force-stop",
            ConfirmableAction::Undefine => "undefine",
            ConfirmableAction::UpdateMgmtNetwork => "update-mgmt-network",
        }
    }
}

/// An operator's typed confirmation of one disruptive action (VM-005).
/// It can only be built by [`OperatorConfirmation::verify`], which compares
/// the typed text with the action's own phrase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorConfirmation {
    actor: String,
    action: ConfirmableAction,
}

impl OperatorConfirmation {
    /// Accepts the confirmation only if `typed` equals
    /// `action.confirmation_phrase()` exactly (after trimming surrounding
    /// whitespace) and `actor` is a non-empty authenticated operator name.
    pub fn verify(actor: &str, action: ConfirmableAction, typed: &str) -> VirtResult<Self> {
        if actor.trim().is_empty() {
            return Err(VirtError::ConfirmationRequired(
                "an authenticated operator is required".into(),
            ));
        }
        let expected = action.confirmation_phrase();
        if typed.trim() != expected {
            return Err(VirtError::ConfirmationRequired(format!(
                "type {expected:?} to confirm {}",
                action.as_str()
            )));
        }
        Ok(OperatorConfirmation {
            actor: actor.to_owned(),
            action,
        })
    }

    /// Operator who confirmed.
    pub fn actor(&self) -> &str {
        &self.actor
    }

    /// Confirmed action.
    pub fn action(&self) -> ConfirmableAction {
        self.action
    }

    /// Fails unless this confirmation is for `action`.
    pub fn require(&self, action: ConfirmableAction) -> VirtResult<()> {
        if self.action == action {
            Ok(())
        } else {
            Err(VirtError::ConfirmationRequired(format!(
                "a confirmation of {} does not authorize {}",
                self.action.as_str(),
                action.as_str()
            )))
        }
    }
}

/// Why a forced stop is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopAuthorization {
    /// The operator confirmed it.
    Operator(OperatorConfirmation),
    /// Automatic recovery (VM-005: "unless covered by automatic recovery"):
    /// a restart attempt whose guest did not become healthy in time.
    AutomaticRecovery {
        /// Attempt number within the window (1–3).
        attempt: u32,
    },
}

impl StopAuthorization {
    /// Checks that this authorizes a forced stop: an operator confirmation
    /// must be for [`ConfirmableAction::ForceStop`].
    pub fn check_force_stop(&self) -> VirtResult<()> {
        match self {
            StopAuthorization::Operator(c) => c.require(ConfirmableAction::ForceStop),
            StopAuthorization::AutomaticRecovery { .. } => Ok(()),
        }
    }
}

/// Result of a graceful shutdown request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// The domain shut off within the timeout.
    Stopped,
    /// The domain was already shut off.
    AlreadyStopped,
    /// Still running after the timeout; the operator may confirm a forced
    /// stop.
    TimedOut,
}

/// Hypervisor operations used by the controller.
#[async_trait]
pub trait Hypervisor: Send + Sync {
    /// Defines (or updates, same UUID and name) a persistent domain.
    async fn define_domain(&self, xml: &str) -> VirtResult<()>;
    /// Renames an inactive domain (`virsh domrename`); libvirt refuses it
    /// for a running domain.
    async fn rename_domain(&self, uuid: Uuid, new_name: &str) -> VirtResult<()>;
    /// Removes a domain definition, keeping NVRAM and disks. Never used
    /// automatically: requires an operator confirmation of
    /// [`ConfirmableAction::Undefine`]; any other confirmation is rejected.
    async fn undefine_domain(
        &self,
        uuid: Uuid,
        confirmation: &OperatorConfirmation,
    ) -> VirtResult<()>;
    /// Starts the domain.
    async fn start(&self, uuid: Uuid) -> VirtResult<()>;
    /// ACPI shutdown, waiting up to `timeout` for the domain to shut off.
    async fn shutdown_graceful(&self, uuid: Uuid, timeout: Duration)
    -> VirtResult<ShutdownOutcome>;
    /// Forced power-off; requires an explicit authorization (an operator
    /// confirmation must be for [`ConfirmableAction::ForceStop`], see
    /// [`StopAuthorization::check_force_stop`]).
    async fn destroy(&self, uuid: Uuid, authorization: &StopAuthorization) -> VirtResult<()>;
    /// Current state.
    async fn domain_state(&self, uuid: Uuid) -> VirtResult<DomainState>;
    /// Sets a NIC's link state (`domif-setlink`, live only). `iface` is the
    /// tap name or MAC.
    async fn set_link_state(&self, uuid: Uuid, iface: &str, state: LinkState) -> VirtResult<()>;
    /// Reads a NIC's link state.
    async fn link_state(&self, uuid: Uuid, iface: &str) -> VirtResult<LinkState>;
    /// Enables or disables libvirt autostart (vOPNsense keeps it off).
    async fn set_autostart(&self, uuid: Uuid, enabled: bool) -> VirtResult<()>;
    /// Every domain of `qemu:///system` with name, UUID, state and metadata.
    async fn list_all_domains(&self) -> VirtResult<Vec<DomainSummary>>;
    /// Current definition (`dumpxml`).
    async fn domain_xml(&self, uuid: Uuid) -> VirtResult<String>;
    /// `dominfo` for diagnostics.
    async fn dominfo(&self, uuid: Uuid) -> VirtResult<DomInfo>;
    /// Statistics (MON-001).
    async fn domstats(&self, uuid: Uuid) -> VirtResult<DomStats>;
    /// Defines a network.
    async fn define_network(&self, xml: &str) -> VirtResult<()>;
    /// Starts a network.
    async fn start_network(&self, name: &str) -> VirtResult<()>;
    /// Stops an active network (`net-destroy`; the definition stays).
    async fn stop_network(&self, name: &str) -> VirtResult<()>;
    /// Removes a network definition (`net-undefine`).
    async fn undefine_network(&self, name: &str) -> VirtResult<()>;
    /// Sets network autostart.
    async fn set_network_autostart(&self, name: &str, enabled: bool) -> VirtResult<()>;
    /// Network info, `None` if not defined.
    async fn network_info(&self, name: &str) -> VirtResult<Option<NetworkInfo>>;
    /// Network definition.
    async fn network_xml(&self, name: &str) -> VirtResult<String>;
    /// Subscribes to lifecycle events of all domains.
    async fn events(&self) -> VirtResult<EventStream>;
    /// Serial console socket of the managed domain.
    fn console_socket_path(&self) -> PathBuf;
}

/// What [`ensure_mgmt_network`] / [`update_mgmt_network`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MgmtNetworkOutcome {
    /// The network was newly defined (or redefined).
    pub defined: bool,
    /// The network was started.
    pub started: bool,
}

fn not_ours(spec: &MgmtNetworkSpec) -> VirtError {
    VirtError::NotManaged(format!(
        "network {} exists but is not the isolated vOPNsense management network",
        spec.name
    ))
}

async fn start_and_autostart(
    hv: &dyn Hypervisor,
    name: &str,
    outcome: &mut MgmtNetworkOutcome,
) -> VirtResult<()> {
    let info = hv
        .network_info(name)
        .await?
        .ok_or_else(|| VirtError::NetworkNotFound(name.to_owned()))?;
    if !info.active {
        hv.start_network(name).await?;
        outcome.started = true;
    }
    if !info.autostart {
        hv.set_network_autostart(name, true).await?;
    }
    Ok(())
}

/// Ensures the isolated management network exists exactly as `spec`
/// (addresses, no DHCP, DNS disabled, no forwarding), is active and
/// autostarts.
///
/// * A same-named network that is not isolated or uses another bridge is not
///   ours: [`VirtError::NotManaged`], left untouched.
/// * Our network with other addresses or services (e.g. a /30 changed by a
///   NET-009 re-proposal): [`VirtError::MgmtNetworkMismatch`] listing the
///   differences, left untouched; apply the change with
///   [`update_mgmt_network`] after an operator confirmation.
pub async fn ensure_mgmt_network(
    hv: &dyn Hypervisor,
    spec: &MgmtNetworkSpec,
) -> VirtResult<MgmtNetworkOutcome> {
    let xml = render_mgmt_network_xml(spec)?;
    let mut outcome = MgmtNetworkOutcome {
        defined: false,
        started: false,
    };
    if hv.network_info(&spec.name).await?.is_some() {
        let existing = parse_network_xml(&hv.network_xml(&spec.name).await?)?;
        if !spec.is_ours(&existing) {
            return Err(not_ours(spec));
        }
        let differences = spec.differences(&existing);
        if !differences.is_empty() {
            return Err(VirtError::MgmtNetworkMismatch {
                name: spec.name.clone(),
                differences,
            });
        }
    } else {
        hv.define_network(&xml).await?;
        outcome.defined = true;
    }
    start_and_autostart(hv, &spec.name, &mut outcome).await?;
    Ok(outcome)
}

/// Replaces our management network with `spec` after an operator
/// confirmation of [`ConfirmableAction::UpdateMgmtNetwork`] (the management
/// link between host and guest is interrupted briefly): stop, undefine,
/// define, start, autostart. A network that is not ours is never touched.
pub async fn update_mgmt_network(
    hv: &dyn Hypervisor,
    spec: &MgmtNetworkSpec,
    confirmation: &OperatorConfirmation,
) -> VirtResult<MgmtNetworkOutcome> {
    confirmation.require(ConfirmableAction::UpdateMgmtNetwork)?;
    let xml = render_mgmt_network_xml(spec)?;
    let mut outcome = MgmtNetworkOutcome {
        defined: true,
        started: false,
    };
    if let Some(info) = hv.network_info(&spec.name).await? {
        let existing = parse_network_xml(&hv.network_xml(&spec.name).await?)?;
        if !spec.is_ours(&existing) {
            return Err(not_ours(spec));
        }
        tracing::warn!(network = %spec.name, actor = confirmation.actor(), "replacing the management network");
        if info.active {
            hv.stop_network(&spec.name).await?;
        }
        hv.undefine_network(&spec.name).await?;
    }
    hv.define_network(&xml).await?;
    start_and_autostart(hv, &spec.name, &mut outcome).await?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeHypervisor;
    use vop_domain::config::MgmtCfg;

    #[test]
    fn state_mapping() {
        for (s, st) in [
            ("running", DomainState::Running),
            ("idle", DomainState::Blocked),
            ("paused", DomainState::Paused),
            ("in shutdown", DomainState::ShuttingDown),
            ("shut off", DomainState::ShutOff),
            ("crashed", DomainState::Crashed),
            ("pmsuspended", DomainState::PmSuspended),
            ("no state", DomainState::NoState),
            ("??", DomainState::Unknown),
        ] {
            assert_eq!(DomainState::parse(s), st);
        }
        for (c, st) in [
            (0, DomainState::NoState),
            (1, DomainState::Running),
            (2, DomainState::Blocked),
            (3, DomainState::Paused),
            (4, DomainState::ShuttingDown),
            (5, DomainState::ShutOff),
            (6, DomainState::Crashed),
            (7, DomainState::PmSuspended),
            (99, DomainState::Unknown),
        ] {
            assert_eq!(DomainState::from_code(c), st);
        }
        assert!(DomainState::Paused.is_active());
        assert!(!DomainState::ShutOff.is_active());
        assert!(!DomainState::Crashed.is_active());
        assert_eq!(DomainState::Blocked.to_api(), VmState::Running);
        assert_eq!(DomainState::PmSuspended.to_api(), VmState::Paused);
        assert_eq!(DomainState::ShuttingDown.to_api(), VmState::ShuttingDown);
        assert_eq!(DomainState::NoState.to_api(), VmState::ShutOff);
        assert_eq!(DomainState::Unknown.to_api(), VmState::Crashed);
    }

    #[test]
    fn confirmations() {
        let c = OperatorConfirmation::verify("alice", ConfirmableAction::Stop, " stop vOPNsense ")
            .expect("ok");
        assert_eq!(c.actor(), "alice");
        assert_eq!(c.action(), ConfirmableAction::Stop);
        assert!(c.require(ConfirmableAction::Stop).is_ok());
        assert!(matches!(
            c.require(ConfirmableAction::Undefine),
            Err(VirtError::ConfirmationRequired(_))
        ));
        assert!(OperatorConfirmation::verify("alice", ConfirmableAction::Stop, "yes").is_err());
        // The phrase comes from the action, not from the caller.
        assert!(
            OperatorConfirmation::verify("alice", ConfirmableAction::Undefine, "stop vOPNsense")
                .is_err()
        );
        assert!(
            OperatorConfirmation::verify(" ", ConfirmableAction::Stop, "stop vOPNsense").is_err()
        );
        let all = [
            ConfirmableAction::Start,
            ConfirmableAction::Stop,
            ConfirmableAction::Restart,
            ConfirmableAction::ForceStop,
            ConfirmableAction::Undefine,
            ConfirmableAction::UpdateMgmtNetwork,
        ];
        let phrases: std::collections::BTreeSet<&str> =
            all.iter().map(|a| a.confirmation_phrase()).collect();
        assert_eq!(phrases.len(), all.len(), "phrases are distinct");
        for a in all {
            assert!(!a.as_str().is_empty());
        }
        assert!(
            StopAuthorization::AutomaticRecovery { attempt: 1 }
                .check_force_stop()
                .is_ok()
        );
        assert!(StopAuthorization::Operator(c).check_force_stop().is_err());
        let f = OperatorConfirmation::verify(
            "alice",
            ConfirmableAction::ForceStop,
            "force-stop vOPNsense",
        )
        .expect("ok");
        assert!(StopAuthorization::Operator(f).check_force_stop().is_ok());
    }

    #[tokio::test]
    async fn mgmt_network_is_defined_started_and_autostarted() {
        let hv = FakeHypervisor::new();
        let spec = MgmtNetworkSpec::from_mgmt_cfg(&MgmtCfg::default()).expect("spec");
        let o = ensure_mgmt_network(&hv, &spec).await.expect("ensure");
        assert_eq!(
            o,
            MgmtNetworkOutcome {
                defined: true,
                started: true
            }
        );
        let info = hv
            .network_info(&spec.name)
            .await
            .expect("info")
            .expect("exists");
        assert!(info.active && info.autostart);
        // Idempotent.
        let o = ensure_mgmt_network(&hv, &spec).await.expect("ensure");
        assert_eq!(
            o,
            MgmtNetworkOutcome {
                defined: false,
                started: false
            }
        );
    }

    #[tokio::test]
    async fn mgmt_network_mismatch_needs_confirmed_update() {
        let hv = FakeHypervisor::new();
        let old = MgmtNetworkSpec::from_mgmt_cfg(&MgmtCfg::default()).expect("spec");
        ensure_mgmt_network(&hv, &old).await.expect("ensure");
        // NET-009 re-proposal: another /30.
        let cfg = MgmtCfg {
            v4: "10.255.252.0/30".parse().expect("net"),
            host4: "10.255.252.1".parse().expect("ip"),
            guest4: "10.255.252.2".parse().expect("ip"),
            ..MgmtCfg::default()
        };
        let new = MgmtNetworkSpec::from_mgmt_cfg(&cfg).expect("spec");
        let before = hv.network_xml(&new.name).await.expect("xml");
        match ensure_mgmt_network(&hv, &new).await.expect_err("mismatch") {
            VirtError::MgmtNetworkMismatch { name, differences } => {
                assert_eq!(name, new.name);
                assert!(
                    differences.iter().any(|d| d.contains("10.255.252.1/30")),
                    "{differences:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            hv.network_xml(&new.name).await.expect("xml"),
            before,
            "untouched"
        );
        // Wrong confirmation: refused before anything happens.
        let stop = OperatorConfirmation::verify("op", ConfirmableAction::Stop, "stop vOPNsense")
            .expect("c");
        assert!(matches!(
            update_mgmt_network(&hv, &new, &stop).await,
            Err(VirtError::ConfirmationRequired(_))
        ));
        let c = OperatorConfirmation::verify(
            "op",
            ConfirmableAction::UpdateMgmtNetwork,
            "replace vOPNsense management network",
        )
        .expect("c");
        let o = update_mgmt_network(&hv, &new, &c).await.expect("update");
        assert_eq!(
            o,
            MgmtNetworkOutcome {
                defined: true,
                started: true
            }
        );
        assert_eq!(
            hv.network_xml(&new.name).await.expect("xml"),
            render_mgmt_network_xml(&new).expect("xml")
        );
        let info = hv
            .network_info(&new.name)
            .await
            .expect("info")
            .expect("exists");
        assert!(info.active && info.autostart);
        assert_eq!(
            ensure_mgmt_network(&hv, &new).await.expect("ok"),
            MgmtNetworkOutcome {
                defined: false,
                started: false
            }
        );
        // Update of a missing network simply defines it.
        let hv2 = FakeHypervisor::new();
        assert!(
            update_mgmt_network(&hv2, &new, &c)
                .await
                .expect("define")
                .started
        );
    }

    #[tokio::test]
    async fn mgmt_network_with_dhcp_or_dns_is_a_mismatch() {
        let hv = FakeHypervisor::new();
        let spec = MgmtNetworkSpec::from_mgmt_cfg(&MgmtCfg::default()).expect("spec");
        let xml = "<network><name>vopnsense-mgmt</name><bridge name='vopmgmt0'/>\
                   <ip address='10.255.253.1' netmask='255.255.255.252'><dhcp><range start='10.255.253.2' end='10.255.253.2'/></dhcp></ip></network>";
        hv.define_network(xml).await.expect("define");
        match ensure_mgmt_network(&hv, &spec).await.expect_err("mismatch") {
            VirtError::MgmtNetworkMismatch { differences, .. } => {
                assert!(differences.iter().any(|d| d.contains("DHCP")));
                assert!(differences.iter().any(|d| d.contains("DNS")));
                assert!(
                    !differences.iter().any(|d| d.contains("addresses")),
                    "{differences:?}"
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        // A NAT network of the same name is not ours: never replaced.
        let hv = FakeHypervisor::new();
        hv.define_network("<network><name>vopnsense-mgmt</name><forward mode='nat'/><bridge name='vopmgmt0'/></network>")
            .await
            .expect("define");
        let c = OperatorConfirmation::verify(
            "op",
            ConfirmableAction::UpdateMgmtNetwork,
            "replace vOPNsense management network",
        )
        .expect("c");
        assert!(matches!(
            update_mgmt_network(&hv, &spec, &c).await,
            Err(VirtError::NotManaged(_))
        ));
    }

    #[tokio::test]
    async fn mgmt_network_conflict_is_not_modified() {
        let hv = FakeHypervisor::new();
        let nat = "<network><name>vopnsense-mgmt</name><forward mode='nat'/><bridge name='virbr9'/></network>";
        hv.define_network(nat).await.expect("define");
        let spec = MgmtNetworkSpec::from_mgmt_cfg(&MgmtCfg::default()).expect("spec");
        let err = ensure_mgmt_network(&hv, &spec).await.expect_err("conflict");
        assert!(matches!(err, VirtError::NotManaged(_)));
        assert_eq!(hv.network_xml("vopnsense-mgmt").await.expect("xml"), nat);
    }
}
