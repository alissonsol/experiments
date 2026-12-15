//! Requirements: SEC-005, PRX-005, PRX-006, PRX-008, FAIL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426795c4-f128-419c-adc2-b8b94f249f8a
//!
//! Inspection scope of a flow (design 14.4, 15.2, 15.7). Distinguishes the
//! mandatory inspection scope (enrolled clients' HTTP/HTTPS), approved
//! exclusions, direct routing and failure fallback, and reports QUIC
//! blocking for enrolled clients only.

use crate::classification::direct_reason;
use crate::exclusions::ExclusionMatch;
use serde::{Deserialize, Serialize};
use vop_domain::enrollment::{Client, DirectReason, FlowTreatment};

/// Transport of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// TCP to a destination port.
    Tcp(u16),
    /// UDP to a destination port.
    Udp(u16),
}

/// How a flow is handled and reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowScope {
    /// Treatment for reporting (PRX-008).
    pub treatment: FlowTreatment,
    /// Inside the mandatory inspection scope (SEC-005).
    pub mandatory_inspection: bool,
    /// Blocked by policy (QUIC on enrolled clients, PRX-005).
    pub blocked: bool,
    /// Why the flow is direct, when it is.
    pub direct_reason: Option<DirectReason>,
}

/// Decides the scope of a flow.
///
/// * `client`: the enrolled-table owner of the source, `None` if unknown;
/// * `explicit`: the request came through the explicit proxy port;
/// * `exclusion`: the approved exclusion matched, if any;
/// * `failure_fallback`: an active fail-open policy is forwarding the
///   client's traffic;
/// * `quic_excepted`: the destination is in `vop_quic_except`.
pub fn flow_scope(
    client: Option<&Client>,
    transport: Transport,
    explicit: bool,
    exclusion: Option<&ExclusionMatch>,
    failure_fallback: bool,
    quic_excepted: bool,
) -> FlowScope {
    let reason = direct_reason(client);
    let direct = |r: Option<DirectReason>| FlowScope {
        treatment: FlowTreatment::DirectRoute,
        mandatory_inspection: false,
        blocked: false,
        direct_reason: r,
    };
    if reason.is_some() {
        // Non-enrolled: plain routed traffic, never restricted by proxy
        // policy (PRX-006). Explicit-proxy use is denied by Squid only.
        return FlowScope {
            blocked: explicit,
            ..direct(reason)
        };
    }
    if failure_fallback {
        return FlowScope {
            treatment: FlowTreatment::FailureFallback,
            mandatory_inspection: false,
            blocked: false,
            direct_reason: None,
        };
    }
    match transport {
        Transport::Udp(443 | 80) if !quic_excepted => FlowScope {
            treatment: FlowTreatment::TransparentInterception,
            mandatory_inspection: true,
            blocked: true,
            direct_reason: None,
        },
        Transport::Tcp(port) if explicit || port == 80 || port == 443 => {
            if let Some(m) = exclusion {
                return FlowScope {
                    treatment: m.treatment,
                    ..direct(Some(m.direct_reason.clone()))
                };
            }
            FlowScope {
                treatment: if explicit {
                    FlowTreatment::ExplicitInterception
                } else {
                    FlowTreatment::TransparentInterception
                },
                mandatory_inspection: true,
                blocked: false,
                direct_reason: None,
            }
        }
        // Other ports and excepted QUIC are routed (network IDS only).
        _ => direct(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classification::tests::client;
    use crate::exclusions::APPROVED_FLOW_EXCLUSION;
    use vop_domain::config::ExclusionCategory;
    use vop_domain::enrollment::{ClientStatus, ProbeResult};

    #[test]
    fn scopes() {
        let a = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let s = flow_scope(Some(&a), Transport::Tcp(443), false, None, false, false);
        assert_eq!(s.treatment, FlowTreatment::TransparentInterception);
        assert!(s.mandatory_inspection && !s.blocked);
        let s = flow_scope(Some(&a), Transport::Tcp(8080), true, None, false, false);
        assert_eq!(s.treatment, FlowTreatment::ExplicitInterception);
        let s = flow_scope(Some(&a), Transport::Udp(443), false, None, false, false);
        assert!(s.blocked && s.mandatory_inspection);
        let s = flow_scope(Some(&a), Transport::Udp(443), false, None, false, true);
        assert!(!s.blocked && s.treatment == FlowTreatment::DirectRoute);
        let s = flow_scope(Some(&a), Transport::Tcp(22), false, None, false, false);
        assert_eq!(s.treatment, FlowTreatment::DirectRoute);
        let m = ExclusionMatch {
            category: ExclusionCategory::BankingFinance,
            entry_reason: "bank".into(),
            report_reason: APPROVED_FLOW_EXCLUSION.into(),
            direct_reason: DirectReason::ApprovedFlowExclusion,
            treatment: FlowTreatment::ApprovedTunnel,
        };
        let s = flow_scope(Some(&a), Transport::Tcp(443), true, Some(&m), false, false);
        assert_eq!(s.treatment, FlowTreatment::ApprovedTunnel);
        assert!(!s.mandatory_inspection);
        assert_eq!(s.direct_reason, Some(DirectReason::ApprovedFlowExclusion));
        let s = flow_scope(Some(&a), Transport::Tcp(443), false, None, true, false);
        assert_eq!(s.treatment, FlowTreatment::FailureFallback);
    }

    #[test]
    fn non_enrolled_is_never_restricted() {
        for c in [
            None,
            Some(client(ClientStatus::Pending, None)),
            Some(client(ClientStatus::Disabled, None)),
        ] {
            for t in [Transport::Udp(443), Transport::Tcp(443), Transport::Tcp(80)] {
                let s = flow_scope(c.as_ref(), t, false, None, false, false);
                assert_eq!(s.treatment, FlowTreatment::DirectRoute);
                assert!(!s.blocked && !s.mandatory_inspection);
                assert!(s.direct_reason.is_some());
            }
            assert!(
                flow_scope(c.as_ref(), Transport::Tcp(3128), true, None, false, false).blocked,
                "explicit proxy denied"
            );
        }
    }
}
