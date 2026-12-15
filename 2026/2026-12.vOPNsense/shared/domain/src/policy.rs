//! Requirements: FAIL-001, FAIL-002, FAIL-003, FAIL-004, SEC-001, SEC-004, SEC-005, PRX-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4244eae8-3903-48b3-9660-d4a00759a8c7
//!
//! Failure policy and failure classification (design 13.1), plus policy
//! exceptions (SEC-004).
//!
//! [`classify`] is the pure mapping table from an observed failure to a
//! [`FailureClass`] and the action the recovery module takes. A single
//! object scan failure, a malware block or an IPS drop is never a failure
//! class (FAIL-002, SEC-005).

use crate::capability::CapabilityId;
use crate::config::IdsMode;
use crate::ids::{ClientId, ExceptionId};
use crate::units::UtcTimestamp;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use ts_rs::TS;

/// Selected behavior when enforcement is unavailable (FAIL-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum FailurePolicy {
    /// Nothing forwards without enforcement (default).
    #[default]
    FailClosed,
    /// Forward without unavailable protections, disclosed.
    FailOpen,
}

/// Failure classes (FAIL-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum FailureClass {
    /// GUI, controller, telemetry or guest agent only.
    GuiControlTelemetry,
    /// Cache store failure.
    Cache,
    /// Proxy / inspection service-wide outage.
    ProxyInspection,
    /// Network IDS/IPS.
    IdsIps,
    /// Firewall or routing in the guest.
    FirewallRouting,
    /// The VM.
    Vm,
    /// Physical link loss.
    LinkLoss,
    /// Runtime storage.
    RuntimeStorage,
}

/// Action the recovery module takes for a classified failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum FailureAction {
    /// Report only; forwarding continues.
    ReportOnly,
    /// Stop cache admission; proxied traffic continues fully inspected.
    DisableCacheAdmission,
    /// Apply the selected failure policy (13.2).
    ApplyPolicy,
    /// Apply the policy and engage the restart limiter.
    ApplyPolicyAndRestart,
    /// Report a degraded alert only (IDS mode does not gate forwarding).
    DegradedAlertOnly,
    /// Report; no fallback (fallback needs the link).
    ReportNoFallback,
    /// Runtime storage procedure (design 5.1).
    RuntimeStorageProcedure,
}

/// In-guest services whose failure is classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum GuestService {
    /// Squid.
    Squid,
    /// `vop-icapd`.
    Icapd,
    /// c-icap.
    CIcap,
    /// clamd.
    Clamd,
    /// Payload Suricata instance.
    PayloadSuricata,
    /// Network Suricata instance.
    NetworkSuricata,
    /// pf.
    Pf,
    /// Guest routing.
    Routing,
}

/// An observed failure, as reported by health probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ObservedFailure {
    /// GUI failure.
    Gui,
    /// Controller failure.
    Controller,
    /// Telemetry pipeline failure.
    Telemetry,
    /// Guest agent unreachable while the VM runs.
    GuestAgent,
    /// Squid `cache_dir` error.
    CacheDir,
    /// A guest service is down.
    ServiceDown {
        /// Which service.
        service: GuestService,
    },
    /// VM failure.
    Vm,
    /// Physical carrier loss.
    CarrierLoss {
        /// Interface name.
        iface: String,
    },
    /// Runtime storage missing or unwritable.
    RuntimeStorage,
    /// One object could not be scanned (never a failure class).
    SingleObjectScanFailure,
    /// Malware blocked (never a failure class).
    MalwareBlock,
    /// IPS drop (never a failure class).
    IpsDrop,
}

/// A classified failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Classification {
    /// Class.
    pub class: FailureClass,
    /// Action.
    pub action: FailureAction,
}

/// The FAIL-002 mapping table (design 13.1). Returns `None` for events
/// that are never a failure class.
pub fn classify(failure: &ObservedFailure, ids_mode: IdsMode) -> Option<Classification> {
    use FailureAction as A;
    use FailureClass as C;
    let c = |class, action| Some(Classification { class, action });
    match failure {
        ObservedFailure::Gui
        | ObservedFailure::Controller
        | ObservedFailure::Telemetry
        | ObservedFailure::GuestAgent => c(C::GuiControlTelemetry, A::ReportOnly),
        ObservedFailure::CacheDir => c(C::Cache, A::DisableCacheAdmission),
        ObservedFailure::ServiceDown { service } => match service {
            GuestService::Squid
            | GuestService::Icapd
            | GuestService::CIcap
            | GuestService::Clamd
            | GuestService::PayloadSuricata => c(C::ProxyInspection, A::ApplyPolicy),
            GuestService::NetworkSuricata => match ids_mode {
                IdsMode::Ips => c(C::IdsIps, A::ApplyPolicy),
                IdsMode::Ids => c(C::IdsIps, A::DegradedAlertOnly),
            },
            GuestService::Pf | GuestService::Routing => c(C::FirewallRouting, A::ApplyPolicy),
        },
        ObservedFailure::Vm => c(C::Vm, A::ApplyPolicyAndRestart),
        ObservedFailure::CarrierLoss { .. } => c(C::LinkLoss, A::ReportNoFallback),
        ObservedFailure::RuntimeStorage => c(C::RuntimeStorage, A::RuntimeStorageProcedure),
        ObservedFailure::SingleObjectScanFailure
        | ObservedFailure::MalwareBlock
        | ObservedFailure::IpsDrop => None,
    }
}

/// Protections absent while a policy is active for `class` in fail-open
/// mode (disclosed in entry/exit events, FAIL-004, design 13.2/13.3).
pub fn absent_protections(class: FailureClass) -> Vec<CapabilityId> {
    use CapabilityId as K;
    match class {
        FailureClass::ProxyInspection => {
            vec![K::TlsInspection, K::IdsPayload, K::Antivirus, K::Cache]
        }
        FailureClass::IdsIps => vec![K::IdsNetwork],
        FailureClass::Vm | FailureClass::FirewallRouting => vec![
            K::IdsNetwork,
            K::IdsPayload,
            K::TlsInspection,
            K::Antivirus,
            K::Proxy,
            K::Cache,
        ],
        FailureClass::Cache => vec![K::Cache],
        FailureClass::GuiControlTelemetry
        | FailureClass::LinkLoss
        | FailureClass::RuntimeStorage => Vec::new(),
    }
}

/// Scope of a policy exception (SEC-004).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ExceptionScope {
    /// A domain name (and its subdomains).
    Domain {
        /// Domain name.
        name: String,
    },
    /// A single address.
    Ip {
        /// Address.
        addr: IpAddr,
    },
    /// A network.
    Network {
        /// CIDR.
        #[ts(type = "string")]
        cidr: IpNet,
    },
    /// One client.
    Client {
        /// Client.
        client_id: ClientId,
    },
}

/// Which control an exception affects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ControlKind {
    /// Firewall rule.
    Fw,
    /// IDS rule suppression/disable.
    IdsRule,
    /// Antivirus.
    Av,
    /// HTTPS inspection (no-inspect).
    HttpsInspection,
    /// Explicit allow.
    Allow,
    /// Explicit block.
    Block,
}

/// An authored policy exception (SEC-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Exception {
    /// Identifier.
    pub id: ExceptionId,
    /// Scope.
    pub scope: ExceptionScope,
    /// Affected control.
    pub control: ControlKind,
    /// Control-specific value (e.g. `sid:2000001`).
    pub value: String,
    /// Author.
    pub author: String,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Expiry (`None` = until removed).
    pub expires_at: Option<UtcTimestamp>,
    /// Reason.
    pub reason: String,
    /// Recorded outcome of applying it.
    pub outcome: Option<String>,
}

impl Exception {
    /// True if in force at `now`.
    pub fn is_active(&self, now: UtcTimestamp) -> bool {
        now >= self.created_at && self.expires_at.is_none_or(|e| now < e)
    }

    /// True if the exception's scope matches the given domain (exact or
    /// subdomain, case-insensitive).
    pub fn matches_domain(&self, domain: &str) -> bool {
        match &self.scope {
            ExceptionScope::Domain { name } => {
                let d = domain.trim_end_matches('.').to_ascii_lowercase();
                let n = name.trim_end_matches('.').to_ascii_lowercase();
                d == n || d.ends_with(&format!(".{n}"))
            }
            _ => false,
        }
    }

    /// True if the exception's scope matches the given address.
    pub fn matches_addr(&self, addr: IpAddr) -> bool {
        match &self.scope {
            ExceptionScope::Ip { addr: a } => *a == addr,
            ExceptionScope::Network { cidr } => cidr.trunc().contains(&addr),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    fn all_failures() -> Vec<ObservedFailure> {
        let mut v = vec![
            ObservedFailure::Gui,
            ObservedFailure::Controller,
            ObservedFailure::Telemetry,
            ObservedFailure::GuestAgent,
            ObservedFailure::CacheDir,
            ObservedFailure::Vm,
            ObservedFailure::CarrierLoss {
                iface: "enp1s0".into(),
            },
            ObservedFailure::RuntimeStorage,
            ObservedFailure::SingleObjectScanFailure,
            ObservedFailure::MalwareBlock,
            ObservedFailure::IpsDrop,
        ];
        for s in [
            GuestService::Squid,
            GuestService::Icapd,
            GuestService::CIcap,
            GuestService::Clamd,
            GuestService::PayloadSuricata,
            GuestService::NetworkSuricata,
            GuestService::Pf,
            GuestService::Routing,
        ] {
            v.push(ObservedFailure::ServiceDown { service: s });
        }
        v
    }

    #[test]
    fn fail_002_mapping_table() {
        use FailureAction as A;
        use FailureClass as C;
        let cls = |f: ObservedFailure, m| classify(&f, m).map(|c| (c.class, c.action));
        assert_eq!(
            cls(ObservedFailure::Gui, IdsMode::Ids),
            Some((C::GuiControlTelemetry, A::ReportOnly))
        );
        assert_eq!(
            cls(ObservedFailure::GuestAgent, IdsMode::Ips),
            Some((C::GuiControlTelemetry, A::ReportOnly))
        );
        assert_eq!(
            cls(ObservedFailure::CacheDir, IdsMode::Ids),
            Some((C::Cache, A::DisableCacheAdmission))
        );
        for s in [
            GuestService::Squid,
            GuestService::Icapd,
            GuestService::CIcap,
            GuestService::Clamd,
            GuestService::PayloadSuricata,
        ] {
            assert_eq!(
                cls(ObservedFailure::ServiceDown { service: s }, IdsMode::Ids),
                Some((C::ProxyInspection, A::ApplyPolicy))
            );
        }
        let ns = ObservedFailure::ServiceDown {
            service: GuestService::NetworkSuricata,
        };
        assert_eq!(
            cls(ns.clone(), IdsMode::Ips),
            Some((C::IdsIps, A::ApplyPolicy))
        );
        assert_eq!(
            cls(ns, IdsMode::Ids),
            Some((C::IdsIps, A::DegradedAlertOnly))
        );
        assert_eq!(
            cls(
                ObservedFailure::ServiceDown {
                    service: GuestService::Pf
                },
                IdsMode::Ids
            ),
            Some((C::FirewallRouting, A::ApplyPolicy))
        );
        assert_eq!(
            cls(
                ObservedFailure::ServiceDown {
                    service: GuestService::Routing
                },
                IdsMode::Ids
            ),
            Some((C::FirewallRouting, A::ApplyPolicy))
        );
        assert_eq!(
            cls(ObservedFailure::Vm, IdsMode::Ids),
            Some((C::Vm, A::ApplyPolicyAndRestart))
        );
        assert_eq!(
            cls(
                ObservedFailure::CarrierLoss { iface: "x".into() },
                IdsMode::Ids
            ),
            Some((C::LinkLoss, A::ReportNoFallback))
        );
        assert_eq!(
            cls(ObservedFailure::RuntimeStorage, IdsMode::Ids),
            Some((C::RuntimeStorage, A::RuntimeStorageProcedure))
        );
    }

    #[test]
    fn non_failures_are_never_classified() {
        for f in [
            ObservedFailure::SingleObjectScanFailure,
            ObservedFailure::MalwareBlock,
            ObservedFailure::IpsDrop,
        ] {
            assert_eq!(classify(&f, IdsMode::Ips), None);
            assert_eq!(classify(&f, IdsMode::Ids), None);
        }
    }

    #[test]
    fn every_failure_round_trips_and_classifies_deterministically() {
        for f in all_failures() {
            json_round_trip(&f);
            assert_eq!(
                classify(&f, IdsMode::Ids),
                classify(&f.clone(), IdsMode::Ids)
            );
            if let Some(c) = classify(&f, IdsMode::Ips) {
                json_round_trip(&c);
            }
        }
    }

    #[test]
    fn absent_protection_sets() {
        assert_eq!(
            absent_protections(FailureClass::ProxyInspection),
            vec![
                CapabilityId::TlsInspection,
                CapabilityId::IdsPayload,
                CapabilityId::Antivirus,
                CapabilityId::Cache
            ]
        );
        assert_eq!(absent_protections(FailureClass::Vm).len(), 6);
        assert_eq!(absent_protections(FailureClass::FirewallRouting).len(), 6);
        assert_eq!(
            absent_protections(FailureClass::IdsIps),
            vec![CapabilityId::IdsNetwork]
        );
        assert_eq!(
            absent_protections(FailureClass::Cache),
            vec![CapabilityId::Cache]
        );
        assert!(absent_protections(FailureClass::LinkLoss).is_empty());
        assert!(absent_protections(FailureClass::GuiControlTelemetry).is_empty());
        assert!(absent_protections(FailureClass::RuntimeStorage).is_empty());
        assert_eq!(FailurePolicy::default(), FailurePolicy::FailClosed);
    }

    #[test]
    fn exceptions() {
        let mut e = Exception {
            id: ExceptionId::new(),
            scope: ExceptionScope::Domain {
                name: "Bank.example.".into(),
            },
            control: ControlKind::HttpsInspection,
            value: String::new(),
            author: "op".into(),
            created_at: UtcTimestamp(100),
            expires_at: Some(UtcTimestamp(200)),
            reason: "banking".into(),
            outcome: None,
        };
        assert!(!e.is_active(UtcTimestamp(99)));
        assert!(e.is_active(UtcTimestamp(100)));
        assert!(!e.is_active(UtcTimestamp(200)));
        assert!(e.matches_domain("www.bank.example"));
        assert!(e.matches_domain("BANK.example"));
        assert!(!e.matches_domain("notbank.example"));
        assert!(!e.matches_addr("10.0.0.1".parse().expect("a")));
        json_round_trip(&e);
        e.expires_at = None;
        assert!(e.is_active(UtcTimestamp(i64::MAX)));
        e.scope = ExceptionScope::Network {
            cidr: "10.0.0.0/8".parse().expect("n"),
        };
        assert!(e.matches_addr("10.1.2.3".parse().expect("a")));
        assert!(!e.matches_domain("x"));
        json_round_trip(&e);
        e.scope = ExceptionScope::Ip {
            addr: "10.0.0.1".parse().expect("a"),
        };
        assert!(e.matches_addr("10.0.0.1".parse().expect("a")));
        e.scope = ExceptionScope::Client {
            client_id: ClientId::new(),
        };
        assert!(!e.matches_addr("10.0.0.1".parse().expect("a")));
        json_round_trip(&e);
        json_round_trip(&ControlKind::IdsRule);
    }
}
