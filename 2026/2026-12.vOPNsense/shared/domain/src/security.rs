//! Requirements: FLT-001, FLT-002, SEC-001, SEC-003, SEC-005, AV-003, AV-005, AV-006, PRX-008, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ac6d2d-6b88-4809-a42d-e7de0158d734
//!
//! Normalized security events (FLT-001) and inspection outcomes. Every
//! event keeps the source timestamp separately from the ingest timestamp,
//! carries a source-derived [`EventId`] for dedupe (LOG-003), and
//! distinguishes alerts from blocks and partial delivery (FLT-001:
//! "do not mislabel a signature alert as a blocked flow").

use crate::enrollment::FlowTreatment;
use crate::ids::{ClientId, EventId, ExceptionId};
use crate::units::{Bytes, UtcTimestamp};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;
use ts_rs::TS;

/// Component that produced an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Component {
    /// Network Suricata (routed traffic).
    NetworkSuricata,
    /// Payload Suricata (decrypted content replay).
    PayloadSuricata,
    /// pf firewall.
    Firewall,
    /// Squid proxy.
    Proxy,
    /// `vop-icapd`.
    Icapd,
    /// c-icap + ClamAV.
    Antivirus,
    /// Host controller.
    Controller,
    /// Guest agent.
    GuestAgent,
    /// Host fail-open fallback.
    Fallback,
    /// Certificate authority management.
    Certificates,
    /// Client enrollment and the LAN download page.
    Enrollment,
    /// Host (Ubuntu) subsystem.
    Host,
    /// Hypervisor / VM lifecycle.
    Hypervisor,
    /// Updates and maintenance.
    Maintenance,
}

/// Event category (FLT-001 distinctions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum EventCategory {
    /// Ordinary routed IDS/IPS.
    RoutedIds,
    /// Decrypted application payload IDS/IPS.
    PayloadIds,
    /// Firewall.
    Firewall,
    /// Malware.
    Malware,
    /// TLS/inspection limitation.
    TlsLimitation,
    /// Policy exception applied.
    PolicyException,
    /// Failure-policy transition.
    FailurePolicy,
    /// Intentional direct routing (not a failure, PRX-006).
    DirectRouting,
    /// Enrollment workflow.
    Enrollment,
    /// CA lifecycle.
    Ca,
}

/// Event severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Severity {
    /// Informational.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
    /// Critical.
    Critical,
}

impl Severity {
    /// Maps a Suricata alert priority (1 = highest) to a severity.
    pub fn from_suricata_priority(priority: u8) -> Severity {
        match priority {
            1 => Severity::High,
            2 => Severity::Medium,
            3 => Severity::Low,
            _ => Severity::Info,
        }
    }

    /// Log level used when the event is also written to the service log.
    pub fn tracing_level(self) -> tracing::Level {
        match self {
            Severity::Info => tracing::Level::INFO,
            Severity::Low | Severity::Medium => tracing::Level::WARN,
            Severity::High | Severity::Critical => tracing::Level::ERROR,
        }
    }
}

/// What was done to the flow or object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Action {
    /// Alert only; delivery continued.
    Alerted,
    /// Blocked before delivery.
    Blocked,
    /// Terminated mid-transfer (partial delivery, see
    /// `bytes_before_action`).
    Terminated,
    /// Allowed.
    Allowed,
    /// Stored in quarantine, not delivered.
    Quarantined,
    /// Allowed under an approved exception.
    Excepted,
}

impl Action {
    /// True if the action prevented (further) delivery.
    pub fn is_blocking(self) -> bool {
        matches!(
            self,
            Action::Blocked | Action::Terminated | Action::Quarantined
        )
    }
}

/// Reference to a detection rule or signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct RuleRef {
    /// Rule source (e.g. `et-open`, `abuse.ch-sslbl`, `clamav`).
    pub source: String,
    /// Signature ID.
    pub sid: u32,
    /// Signature revision.
    pub rev: u32,
    /// Signature message, if known.
    pub msg: Option<String>,
    /// Suricata classtype, if known.
    pub classtype: Option<String>,
}

impl fmt::Display for RuleRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.source, self.sid, self.rev)
    }
}

/// Signature and policy versions bound to a recorded verdict (AV-006, D12).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct VerdictVersions {
    /// Payload Suricata rule inventory version.
    pub payload_rules_version: String,
    /// ClamAV signature version.
    pub av_sig_version: String,
    /// vOPNsense policy version.
    pub policy_version: String,
}

impl VerdictVersions {
    /// True if a verdict recorded under `self` is still valid under
    /// `current` (every version identical).
    pub fn is_current(&self, current: &VerdictVersions) -> bool {
        self == current
    }
}

/// Result of inspecting a flow, transaction or object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum InspectionOutcome {
    /// Inspected, nothing found.
    Clean,
    /// Malware found.
    MalwareDetected {
        /// Signature name.
        name: String,
    },
    /// Blocked by an approved IPS drop rule.
    IpsBlocked {
        /// Signature ID.
        sid: u32,
        /// Signature revision.
        rev: u32,
    },
    /// Signature alert (not blocked).
    Alerted {
        /// Signature ID.
        sid: u32,
        /// Signature revision.
        rev: u32,
    },
    /// Content could not be inspected (SEC-005).
    Uninspectable {
        /// Why.
        reason: String,
    },
    /// Known oversize (Content-Length above the effective limit).
    LimitExceededKnown,
    /// Oversize discovered while streaming.
    LimitExceededLate {
        /// Bytes released to the client before the abort, if known.
        released: Option<Bytes>,
    },
    /// Held in quarantine.
    Quarantined,
    /// Scanner error (treated as uninspectable under mandatory scope).
    ScanError {
        /// Error detail.
        detail: String,
    },
    /// Excluded by an approved exception.
    Excluded {
        /// The exception.
        exception_id: ExceptionId,
    },
    /// Cache hit served under a still-current recorded verdict (D12).
    CachedVerdict {
        /// Versions the verdict was recorded under.
        versions: VerdictVersions,
    },
    /// Inspection does not apply (e.g. direct-routed flow).
    NotApplicable,
}

/// Reason text of [`InspectionOutcome::no_recorded_verdict`].
pub const NO_RECORDED_VERDICT: &str = "no recorded verdict";

impl InspectionOutcome {
    /// The outcome of an object (e.g. a cache resident) for which no
    /// verdict was recorded. It is represented as
    /// [`InspectionOutcome::Uninspectable`] with the reason
    /// [`NO_RECORDED_VERDICT`] rather than a separate variant: an object
    /// without a verdict must be treated exactly like an uninspectable one
    /// (never reusable under mandatory scope, SEC-005), and a new variant
    /// would change the closed outcome set shared by security events,
    /// proxy transactions and both GUIs. `detail` is appended in
    /// parentheses when given.
    pub fn no_recorded_verdict(detail: Option<&str>) -> Self {
        let reason = match detail {
            Some(d) if !d.is_empty() => format!("{NO_RECORDED_VERDICT} ({d})"),
            _ => NO_RECORDED_VERDICT.to_owned(),
        };
        InspectionOutcome::Uninspectable { reason }
    }

    /// True for outcomes built by [`InspectionOutcome::no_recorded_verdict`].
    pub fn is_no_recorded_verdict(&self) -> bool {
        matches!(self, InspectionOutcome::Uninspectable { reason } if reason.starts_with(NO_RECORDED_VERDICT))
    }

    /// True if delivery must not complete under mandatory inspection scope
    /// (SEC-005: uninspectable and scan errors block).
    pub fn blocks_mandatory_delivery(&self) -> bool {
        matches!(
            self,
            InspectionOutcome::MalwareDetected { .. }
                | InspectionOutcome::IpsBlocked { .. }
                | InspectionOutcome::Uninspectable { .. }
                | InspectionOutcome::LimitExceededKnown
                | InspectionOutcome::LimitExceededLate { .. }
                | InspectionOutcome::Quarantined
                | InspectionOutcome::ScanError { .. }
        )
    }

    /// Short machine name of the outcome kind.
    pub fn kind_name(&self) -> &'static str {
        match self {
            InspectionOutcome::Clean => "clean",
            InspectionOutcome::MalwareDetected { .. } => "malware_detected",
            InspectionOutcome::IpsBlocked { .. } => "ips_blocked",
            InspectionOutcome::Alerted { .. } => "alerted",
            InspectionOutcome::Uninspectable { .. } => "uninspectable",
            InspectionOutcome::LimitExceededKnown => "limit_exceeded_known",
            InspectionOutcome::LimitExceededLate { .. } => "limit_exceeded_late",
            InspectionOutcome::Quarantined => "quarantined",
            InspectionOutcome::ScanError { .. } => "scan_error",
            InspectionOutcome::Excluded { .. } => "excluded",
            InspectionOutcome::CachedVerdict { .. } => "cached_verdict",
            InspectionOutcome::NotApplicable => "not_applicable",
        }
    }
}

/// A normalized security event (FLT-001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct SecurityEvent {
    /// Source-derived identifier (dedupe key).
    pub id: EventId,
    /// Timestamp given by the source.
    pub source_ts: UtcTimestamp,
    /// Time the controller ingested it.
    pub ingest_ts: UtcTimestamp,
    /// Producing component.
    pub component: Component,
    /// Category.
    pub category: EventCategory,
    /// Severity.
    pub severity: Severity,
    /// Source address and port.
    #[ts(type = "string | null")]
    pub src: Option<SocketAddr>,
    /// Destination address and port.
    #[ts(type = "string | null")]
    pub dst: Option<SocketAddr>,
    /// Protocol name (`tcp`, `udp`, `icmp`, ...).
    pub proto: Option<String>,
    /// Interface name.
    pub iface: Option<String>,
    /// VLAN ID.
    pub vlan: Option<u16>,
    /// Rule or signature.
    pub rule: Option<RuleRef>,
    /// Description.
    pub description: String,
    /// Action taken.
    pub action: Action,
    /// Inspection outcome.
    pub outcome: InspectionOutcome,
    /// Attributed client, if known.
    pub client_id: Option<ClientId>,
    /// Proxy transaction ID, if any.
    pub request_id: Option<String>,
    /// Bytes delivered before a block/termination (AV-003).
    pub bytes_before_action: Option<Bytes>,
    /// Flow treatment (PRX-008).
    pub treatment: Option<FlowTreatment>,
}

impl SecurityEvent {
    /// Delivery latency from source to ingest in ms (negative values mean
    /// clock skew between guest and host).
    pub fn ingest_latency_ms(&self) -> i64 {
        self.ingest_ts.millis_since(self.source_ts)
    }

    /// Label shown in the GUI for the action, e.g. `"terminated (1024 bytes
    /// delivered)"` (FLT-001).
    pub fn action_label(&self) -> String {
        match (self.action, self.bytes_before_action) {
            (Action::Terminated, Some(b)) => format!("terminated ({} bytes delivered)", b.get()),
            (Action::Terminated, None) => "terminated (bytes delivered unknown)".to_owned(),
            (a, _) => serde_json::to_value(a)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    #[test]
    fn severity_log_levels() {
        assert_eq!(Severity::Info.tracing_level(), tracing::Level::INFO);
        assert_eq!(Severity::Low.tracing_level(), tracing::Level::WARN);
        assert_eq!(Severity::Medium.tracing_level(), tracing::Level::WARN);
        assert_eq!(Severity::High.tracing_level(), tracing::Level::ERROR);
        assert_eq!(Severity::Critical.tracing_level(), tracing::Level::ERROR);
    }

    pub fn sample_event() -> SecurityEvent {
        SecurityEvent {
            id: EventId::derive("eve-payload", &["1", "alert"]),
            source_ts: UtcTimestamp(1_000),
            ingest_ts: UtcTimestamp(1_250),
            component: Component::PayloadSuricata,
            category: EventCategory::PayloadIds,
            severity: Severity::High,
            src: Some("192.168.1.10:50000".parse().expect("sa")),
            dst: Some("[2001:db8::1]:443".parse().expect("sa")),
            proto: Some("tcp".into()),
            iface: Some("vtnet1".into()),
            vlan: Some(20),
            rule: Some(RuleRef {
                source: "et-open".into(),
                sid: 2_000_001,
                rev: 3,
                msg: Some("ET TEST".into()),
                classtype: None,
            }),
            description: "test".into(),
            action: Action::Terminated,
            outcome: InspectionOutcome::IpsBlocked {
                sid: 2_000_001,
                rev: 3,
            },
            client_id: Some(ClientId::new()),
            request_id: Some("tx-1".into()),
            bytes_before_action: Some(Bytes(1024)),
            treatment: Some(FlowTreatment::TransparentInterception),
        }
    }

    #[test]
    fn event_round_trip_and_labels() {
        let mut e = sample_event();
        json_round_trip(&e);
        assert_eq!(e.ingest_latency_ms(), 250);
        assert_eq!(e.action_label(), "terminated (1024 bytes delivered)");
        e.bytes_before_action = None;
        assert_eq!(e.action_label(), "terminated (bytes delivered unknown)");
        e.action = Action::Alerted;
        assert_eq!(e.action_label(), "alerted");
        assert_eq!(
            e.rule.as_ref().map(|r| r.to_string()).as_deref(),
            Some("et-open:2000001:3")
        );
    }

    #[test]
    fn outcomes() {
        let all = vec![
            InspectionOutcome::Clean,
            InspectionOutcome::MalwareDetected {
                name: "Eicar".into(),
            },
            InspectionOutcome::IpsBlocked { sid: 1, rev: 1 },
            InspectionOutcome::Alerted { sid: 1, rev: 1 },
            InspectionOutcome::Uninspectable {
                reason: "zstd".into(),
            },
            InspectionOutcome::LimitExceededKnown,
            InspectionOutcome::LimitExceededLate {
                released: Some(Bytes(5)),
            },
            InspectionOutcome::Quarantined,
            InspectionOutcome::ScanError {
                detail: "timeout".into(),
            },
            InspectionOutcome::Excluded {
                exception_id: ExceptionId::new(),
            },
            InspectionOutcome::CachedVerdict {
                versions: VerdictVersions {
                    payload_rules_version: "r1".into(),
                    av_sig_version: "27000".into(),
                    policy_version: "p1".into(),
                },
            },
            InspectionOutcome::NotApplicable,
        ];
        let blocking: Vec<bool> = all.iter().map(|o| o.blocks_mandatory_delivery()).collect();
        assert_eq!(
            blocking,
            vec![
                false, true, true, false, true, true, true, true, true, false, false, false
            ]
        );
        let names: std::collections::HashSet<_> = all.iter().map(|o| o.kind_name()).collect();
        assert_eq!(names.len(), all.len());
        for o in &all {
            json_round_trip(o);
            let v = serde_json::to_value(o).expect("ser");
            assert_eq!(v["kind"], o.kind_name());
        }
    }

    #[test]
    fn no_recorded_verdict_is_uninspectable() {
        let o = InspectionOutcome::no_recorded_verdict(None);
        assert_eq!(
            o,
            InspectionOutcome::Uninspectable {
                reason: NO_RECORDED_VERDICT.into()
            }
        );
        assert!(o.is_no_recorded_verdict() && o.blocks_mandatory_delivery());
        let d = InspectionOutcome::no_recorded_verdict(Some("unavailable"));
        assert_eq!(
            d,
            InspectionOutcome::Uninspectable {
                reason: "no recorded verdict (unavailable)".into()
            }
        );
        assert!(d.is_no_recorded_verdict());
        assert_eq!(InspectionOutcome::no_recorded_verdict(Some("")), o);
        assert!(
            !InspectionOutcome::Uninspectable {
                reason: "zstd".into()
            }
            .is_no_recorded_verdict()
        );
        assert!(!InspectionOutcome::Clean.is_no_recorded_verdict());
    }

    #[test]
    fn severities_and_actions() {
        assert_eq!(Severity::from_suricata_priority(1), Severity::High);
        assert_eq!(Severity::from_suricata_priority(2), Severity::Medium);
        assert_eq!(Severity::from_suricata_priority(3), Severity::Low);
        assert_eq!(Severity::from_suricata_priority(4), Severity::Info);
        assert!(Severity::Critical > Severity::High);
        assert!(Action::Blocked.is_blocking());
        assert!(!Action::Alerted.is_blocking());
        let v = VerdictVersions {
            payload_rules_version: "a".into(),
            av_sig_version: "b".into(),
            policy_version: "c".into(),
        };
        let mut w = v.clone();
        assert!(v.is_current(&w));
        w.av_sig_version = "d".into();
        assert!(!v.is_current(&w));
        json_round_trip(&Component::Icapd);
        json_round_trip(&EventCategory::DirectRouting);
    }
}
