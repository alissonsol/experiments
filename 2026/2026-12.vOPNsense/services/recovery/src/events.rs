//! Requirements: FAIL-001, FAIL-002, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42138cae-c193-4ebc-a997-ff2de0f930ac
//!
//! Engine inputs ([`Event`], [`ActionResult`]) and outputs ([`Action`],
//! [`RecoveryEvent`]). The engine consumes events and emits actions; the
//! runtime executes actions through the [`crate::ports`] and feeds their
//! results back as [`Event::Result`].

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use vop_contracts::guest::{AliasUpdate, GuestHealth, Leases};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::capability::CapabilityId;
use vop_domain::config::IdsMode;
use vop_domain::policy::{FailureAction, FailureClass, FailurePolicy, ObservedFailure};
use vop_domain::security::Component;

use crate::classify::Signal;
use crate::health::LibvirtEvent;
use crate::ports::{FallbackVerifyReport, HostForwardingStatus, PortError, RestartPermit};
use crate::timing::{BootTiming, FailureEventRecord};
use vop_contracts::names;

/// pf table holding IPv4 sources blocked during a fail-closed inspection
/// outage (pre-installed `block quick on N from <vop_inspect_down4>` rule,
/// design 13.2/15.2): `vop_contracts::names::VOP_INSPECT_DOWN4`, shared
/// with `vop-proxy` and `vop-guestd`.
pub const ALIAS_INSPECT_DOWN4: &str = names::VOP_INSPECT_DOWN4;
/// IPv6 counterpart of [`ALIAS_INSPECT_DOWN4`].
pub const ALIAS_INSPECT_DOWN6: &str = names::VOP_INSPECT_DOWN6;
/// Enrolled IPv4 clients (transparent rdr source table).
pub const ALIAS_ENROLLED4: &str = names::VOP_ENROLLED4;
/// Enrolled IPv6 clients (transparent rdr source table).
pub const ALIAS_ENROLLED6: &str = names::VOP_ENROLLED6;
/// Enrolled clients routed directly during a fail-open inspection outage
/// (reporting only).
pub const ALIAS_FAILOPEN: &str = names::VOP_FAILOPEN;

/// Enrolled client addresses (from the enrollment module).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EnrolledSet {
    /// IPv4 addresses/prefixes.
    pub v4: Vec<Ipv4Net>,
    /// IPv6 addresses/prefixes.
    pub v6: Vec<Ipv6Net>,
}

impl EnrolledSet {
    /// IPv4 entries as [`IpNet`].
    pub fn v4_nets(&self) -> Vec<IpNet> {
        self.v4.iter().copied().map(IpNet::V4).collect()
    }

    /// IPv6 entries as [`IpNet`].
    pub fn v6_nets(&self) -> Vec<IpNet> {
        self.v6.iter().copied().map(IpNet::V6).collect()
    }

    /// Every entry, IPv4 first.
    pub fn all(&self) -> Vec<IpNet> {
        let mut v = self.v4_nets();
        v.extend(self.v6_nets());
        v
    }
}

/// A complete nftables table (rendered by `vop-network`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NftTable {
    /// Table name (`vopnsense_*`).
    pub table: String,
    /// Ruleset text.
    pub ruleset: String,
}

/// Why an nft table is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NftPurpose {
    /// Boot guard: drop bridge forwarding to/from the physical NICs.
    BootGuard,
    /// Normal bridge confinement (NIC ↔ VM tap); releases the boot guard.
    BridgeNormal,
    /// Route guard (`inet vopnsense_failclosed`): the host does not route
    /// to or from br-wan, br-lan, their VLAN devices, vop-ppp0 or
    /// vopmgmt0, whatever the forwarding sysctls say (FAIL-003). It stays
    /// loaded in normal operation; only `FallbackActivate` removes it.
    RouteGuard,
}

/// Readiness signals for the boot objective (design 4.4, FAIL-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    /// `vopnsensed` reached READY=1.
    UbuntuReady,
    /// WAN carrier up and upstream gateway reachable.
    WanReady,
}

/// Result of an executed [`Action`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "result", rename_all = "snake_case")]
pub enum ActionResult {
    /// [`Action::FallbackActivate`].
    FallbackActivated(Result<(), PortError>),
    /// [`Action::FallbackVerify`].
    FallbackVerified(Result<FallbackVerifyReport, PortError>),
    /// [`Action::FallbackDeactivate`].
    FallbackDeactivated(Result<Option<Leases>, PortError>),
    /// [`Action::NftApply`].
    NftApplied {
        /// Purpose.
        purpose: NftPurpose,
        /// Result.
        result: Result<(), PortError>,
    },
    /// [`Action::VerifyHostForwarding`].
    HostForwarding(Result<HostForwardingStatus, PortError>),
    /// [`Action::UpdateAlias`].
    AliasUpdated {
        /// Alias name.
        name: String,
        /// Result.
        result: Result<(), PortError>,
    },
    /// [`Action::KillStates`].
    StatesKilled(Result<(), PortError>),
    /// [`Action::ImportLeases`].
    LeasesImported(Result<(), PortError>),
    /// [`Action::SetCacheAdmission`].
    CacheAdmissionSet {
        /// Requested state.
        enabled: bool,
        /// Result.
        result: Result<(), PortError>,
    },
    /// [`Action::SetVmLinks`].
    LinksSet {
        /// Requested state.
        up: bool,
        /// Result.
        result: Result<(), PortError>,
    },
    /// [`Action::RestartVm`].
    Restart(RestartOutcome),
    /// [`Action::VerifyRouting`].
    RoutingVerified(Result<bool, PortError>),
}

/// Outcome of a restart request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RestartOutcome {
    /// The VM restart was issued (links down).
    Started {
        /// Attempt number (`0` for an operator restart).
        attempt: u32,
    },
    /// The limiter refused: operator intervention required.
    LimitReached,
    /// The limiter or the restart itself failed.
    Failed {
        /// Detail.
        detail: String,
    },
}

impl RestartOutcome {
    /// Maps a limiter decision.
    pub fn from_permit(p: RestartPermit) -> Option<u32> {
        match p {
            RestartPermit::Allowed { attempt } => Some(attempt),
            RestartPermit::LimitReached => None,
        }
    }
}

/// An engine input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Periodic evaluation (1 s).
    Tick,
    /// guestd heartbeat result.
    Heartbeat {
        /// Answered within 1 s.
        ok: bool,
    },
    /// ARP/ND probe of the guest LAN gateway.
    ArpProbe {
        /// Answered.
        ok: bool,
    },
    /// libvirt lifecycle event.
    Libvirt(LibvirtEvent),
    /// guestd `/v1/health`.
    GuestHealth(Box<GuestHealth>),
    /// External condition (GUI/controller/telemetry fault, cache_dir error,
    /// carrier loss, runtime storage) became active or cleared.
    Condition {
        /// Condition.
        failure: ObservedFailure,
        /// Active or cleared.
        active: bool,
    },
    /// Per-object security signal (never a failure).
    Signal(Signal),
    /// The enrolled client set changed.
    EnrolledChanged(EnrolledSet),
    /// The protected network prefixes changed (e.g. a delegated IPv6 prefix
    /// became known). Replaces [`crate::policy::RecoveryConfig::protected`].
    ProtectedNetworksChanged(crate::failclosed::ProtectedNetworks),
    /// A fallback profile was rendered and stored.
    FallbackProfileReady {
        /// Profile identifier.
        profile_id: String,
    },
    /// The operator changed the policy (applies to the next episode; the
    /// current one keeps its policy, VM-005).
    PolicyChanged(FailurePolicy),
    /// IDS mode changed.
    IdsModeChanged(IdsMode),
    /// A readiness signal (boot objective).
    Readiness(Readiness),
    /// Operator intervention: restart the VM now (bypasses the automatic
    /// limiter; clears the error once healthy).
    OperatorRestart,
    /// Result of an action.
    Result(ActionResult),
}

/// An alarm to raise (the controller assigns the identifier).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlarmRequest {
    /// Stable code.
    pub code: String,
    /// Severity.
    pub severity: AlarmSeverity,
    /// Component.
    pub component: Component,
    /// Message.
    pub message: String,
}

impl AlarmRequest {
    /// Builds a request.
    pub fn new(
        code: &str,
        severity: AlarmSeverity,
        component: Component,
        message: impl Into<String>,
    ) -> Self {
        AlarmRequest {
            code: code.to_owned(),
            severity,
            component,
            message: message.into(),
        }
    }

    /// Converts into a domain [`Alarm`] raised at `at`.
    pub fn into_alarm(self, at: UtcTimestamp) -> Alarm {
        Alarm::raise(self.code, self.severity, self.component, self.message, at)
    }
}

/// An event published by recovery (bus, alarms, GUIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RecoveryEvent {
    /// A failure was detected and classified.
    FailureDetected {
        /// Episode.
        failure_id: String,
        /// Class.
        class: FailureClass,
        /// Observation.
        observed: ObservedFailure,
        /// Action.
        action: FailureAction,
        /// Policy retained for this episode.
        policy: FailurePolicy,
    },
    /// The failure policy is in effect (fail-open: with the exact absent
    /// protections, FAIL-004).
    PolicyEntered {
        /// Episode.
        failure_id: String,
        /// Class.
        class: FailureClass,
        /// Selected policy.
        policy: FailurePolicy,
        /// Policy in effect.
        effective: FailurePolicy,
        /// Unavailable protections.
        absent: Vec<CapabilityId>,
        /// Reason.
        reason: String,
    },
    /// Normal protection is restored.
    PolicyExited {
        /// Episode.
        failure_id: String,
        /// Class.
        class: FailureClass,
        /// Policy that was in effect.
        effective: FailurePolicy,
        /// Protections that had been absent.
        absent: Vec<CapabilityId>,
        /// Episode duration (detection to exit end).
        duration_ms: u64,
    },
    /// A report-only failure appeared (no forwarding action).
    Reported {
        /// Episode.
        failure_id: String,
        /// Class.
        class: FailureClass,
        /// Observation.
        observed: ObservedFailure,
        /// Action.
        action: FailureAction,
    },
    /// A report-only failure cleared.
    Cleared {
        /// Episode.
        failure_id: String,
        /// Class.
        class: FailureClass,
        /// Observation.
        observed: ObservedFailure,
    },
    /// Raise an alarm.
    Alarm(AlarmRequest),
    /// Clear alarms with this code.
    AlarmCleared {
        /// Code.
        code: String,
    },
    /// A VM restart was requested.
    RestartRequested {
        /// Automatic (limited) or operator.
        automatic: bool,
        /// Reason.
        reason: String,
    },
    /// The restart limit was reached; operator intervention required.
    RestartLimitReached {
        /// Reason.
        reason: String,
    },
    /// A per-object signal was seen and, by rule, ignored.
    NotAFailure {
        /// Signal.
        signal: Signal,
    },
    /// Boot reached full protection (design 4.4).
    BootCompleted {
        /// Timing.
        timing: BootTiming,
    },
}

/// An action for the runtime to execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// Privileged `FallbackActivate`.
    FallbackActivate {
        /// Profile.
        profile_id: String,
    },
    /// Run fallback verification.
    FallbackVerify,
    /// Privileged `FallbackDeactivate`.
    FallbackDeactivate,
    /// Privileged `NftApply`.
    NftApply {
        /// Purpose.
        purpose: NftPurpose,
        /// Table.
        table: NftTable,
    },
    /// Read the host forwarding state.
    VerifyHostForwarding,
    /// guestd alias update.
    UpdateAlias(AliasUpdate),
    /// Kill pf states from these sources.
    KillStates {
        /// Sources.
        sources: Vec<IpNet>,
    },
    /// Copy fallback leases into the guest.
    ImportLeases(Box<Leases>),
    /// Enable or disable cache admission.
    SetCacheAdmission {
        /// Enabled.
        enabled: bool,
    },
    /// VM links up/down.
    SetVmLinks {
        /// Up.
        up: bool,
    },
    /// Restart the VM with links down (automatic ⇒ through the limiter).
    RestartVm {
        /// Automatic (limited) or operator-initiated.
        automatic: bool,
        /// Reason.
        reason: String,
    },
    /// Record a restart attempt outcome with the limiter.
    RecordRestartOutcome {
        /// Guest healthy within the success window.
        success: bool,
    },
    /// Verify routing through the probe netns.
    VerifyRouting,
    /// Block/unblock configuration changes.
    BlockConfigChanges {
        /// Blocked.
        blocked: bool,
        /// Reason.
        reason: String,
    },
    /// Publish an event.
    Emit(RecoveryEvent),
    /// Persist a failure record (insert or update).
    RecordFailureEvent(Box<FailureEventRecord>),
}

impl Action {
    /// True for actions that can make traffic flow without the guest's
    /// enforcement in front of it, or that relax an enforcement block.
    /// Used by the fail-closed property test and by integrators' audits.
    pub fn may_enable_forwarding(&self) -> bool {
        match self {
            Action::FallbackActivate { .. }
            | Action::SetVmLinks { up: true }
            | Action::NftApply {
                purpose: NftPurpose::BridgeNormal,
                ..
            } => true,
            Action::UpdateAlias(u) => u.name != ALIAS_FAILOPEN,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrolled_set() {
        let e = EnrolledSet {
            v4: vec![
                "192.0.2.10/32"
                    .parse()
                    .unwrap_or_else(|_| Ipv4Net::default()),
            ],
            v6: vec![
                "2001:db8::10/128"
                    .parse()
                    .unwrap_or_else(|_| Ipv6Net::default()),
            ],
        };
        assert_eq!(e.all().len(), 2);
        assert!(matches!(e.all()[0], IpNet::V4(_)));
        assert_eq!(e.v6_nets().len(), 1);
    }

    #[test]
    fn alarm_conversion_and_restart_permit() {
        let a = AlarmRequest::new("x", AlarmSeverity::Critical, Component::Hypervisor, "m")
            .into_alarm(UtcTimestamp(5));
        assert_eq!(a.code, "x");
        assert_eq!(a.raised_at, UtcTimestamp(5));
        assert_eq!(
            RestartOutcome::from_permit(RestartPermit::Allowed { attempt: 2 }),
            Some(2)
        );
        assert_eq!(
            RestartOutcome::from_permit(RestartPermit::LimitReached),
            None
        );
    }

    #[test]
    fn forwarding_classification() {
        assert!(
            Action::FallbackActivate {
                profile_id: "p".into()
            }
            .may_enable_forwarding()
        );
        assert!(Action::SetVmLinks { up: true }.may_enable_forwarding());
        assert!(!Action::SetVmLinks { up: false }.may_enable_forwarding());
        assert!(
            Action::NftApply {
                purpose: NftPurpose::BridgeNormal,
                table: NftTable::default()
            }
            .may_enable_forwarding()
        );
        assert!(
            !Action::NftApply {
                purpose: NftPurpose::BootGuard,
                table: NftTable::default()
            }
            .may_enable_forwarding()
        );
        assert!(
            !Action::NftApply {
                purpose: NftPurpose::RouteGuard,
                table: NftTable::default()
            }
            .may_enable_forwarding()
        );
        let upd = |name: &str| {
            Action::UpdateAlias(AliasUpdate {
                name: name.into(),
                entries: vec![],
                persist: false,
                kill_removed_states: false,
            })
        };
        assert!(upd(ALIAS_INSPECT_DOWN4).may_enable_forwarding());
        assert!(!upd(ALIAS_FAILOPEN).may_enable_forwarding());
        assert!(!Action::VerifyRouting.may_enable_forwarding());
        let ser = serde_json::to_string(&Action::SetVmLinks { up: true }).unwrap_or_default();
        assert_eq!(ser, r#"{"action":"set_vm_links","up":true}"#);
    }
}
