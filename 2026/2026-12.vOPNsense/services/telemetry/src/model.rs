//! Requirements: LOG-001, LOG-003, MON-001, FLT-001, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42baa15e-3478-46ed-9e4a-8f5986156a94
//!
//! Records accepted by the telemetry store. The controller bus already
//! normalizes guest and host sources into `vop-domain` types; this module
//! wraps them in [`TelemetryRecord`], derives the dedupe key
//! `(source, source_event_id)` (LOG-003) and defines [`OperationalEvent`],
//! the chronological administrative/operational event of MON-001, which
//! `vop-domain` does not provide.

use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::events::{DomainEvent, MetricSample, ProxyTransaction};
use vop_domain::ids::OperationId;
use vop_domain::operation::{OperationProgress, OperationState};
use vop_domain::security::{Component, SecurityEvent, Severity};

/// Dedupe source name used for proxy transactions (Squid access log txid).
pub const PROXY_SOURCE: &str = "squid_access";

/// A chronological administrative or operational event (MON-001: timestamp,
/// component, severity, description and outcome).
///
/// Defined locally because `vop-domain` has no operational-event type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalEvent {
    /// Producing source, e.g. `controller`, `libvirt`, `privileged`.
    pub source: String,
    /// Source-unique identifier (dedupe key together with `source`).
    pub id: String,
    /// Source timestamp.
    pub ts: UtcTimestamp,
    /// Component.
    pub component: Component,
    /// Severity.
    pub severity: Severity,
    /// Human-readable description (redacted before storage).
    pub description: String,
    /// Outcome (`succeeded`, `failed`, ...), when the event has one.
    pub outcome: Option<String>,
    /// Related long-running operation.
    pub operation_id: Option<OperationId>,
}

impl OperationalEvent {
    /// Event for a terminal operation state; `None` while it is still
    /// queued or running (progress updates are not timeline events).
    pub fn from_operation(p: &OperationProgress) -> Option<Self> {
        if !p.state.is_terminal() {
            return None;
        }
        let severity = match p.state {
            OperationState::Succeeded | OperationState::Cancelled => Severity::Info,
            _ => Severity::High,
        };
        let mut description = format!("operation {}", p.kind);
        if let Some(m) = &p.message {
            description.push_str(": ");
            description.push_str(m);
        }
        Some(OperationalEvent {
            source: "operation".into(),
            id: format!("{}:{}", p.operation_id, enum_name(&p.state)),
            ts: p.ts,
            component: Component::Controller,
            severity,
            description,
            outcome: Some(enum_name(&p.state)),
            operation_id: Some(p.operation_id),
        })
    }

    /// Event for an alarm transition (raised, acknowledged or cleared).
    pub fn from_alarm(a: &Alarm) -> Self {
        let (phase, ts) = match (a.cleared_at, a.acknowledged_at) {
            (Some(t), _) => ("cleared", t),
            (None, Some(t)) => ("acknowledged", t),
            (None, None) => ("raised", a.raised_at),
        };
        let severity = match a.severity {
            AlarmSeverity::Info => Severity::Info,
            AlarmSeverity::Warning => Severity::Medium,
            AlarmSeverity::Critical => Severity::Critical,
        };
        OperationalEvent {
            source: "alarm".into(),
            id: format!("{}:{phase}", a.id),
            ts,
            component: a.component,
            severity,
            description: format!("alarm {}: {}", a.code, a.message),
            outcome: Some(phase.to_owned()),
            operation_id: None,
        }
    }
}

/// One record for the telemetry store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum TelemetryRecord {
    /// Security event (FLT-001).
    Security(SecurityEvent),
    /// Proxy transaction (PXY-003).
    Proxy(ProxyTransaction),
    /// Operational/administrative event (MON-001).
    Operational(OperationalEvent),
    /// Metric sample (MON-001), stored at 1 s resolution.
    Metric(MetricSample),
}

/// Record family, one table (set) per kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// `security_event`.
    Security,
    /// `proxy_tx`.
    Proxy,
    /// `op_event`.
    Operational,
    /// `metric_1s` / `metric_1m`.
    Metric,
}

impl RecordKind {
    /// Stable name used in labels and statistics.
    pub fn name(self) -> &'static str {
        match self {
            RecordKind::Security => "security_event",
            RecordKind::Proxy => "proxy_tx",
            RecordKind::Operational => "op_event",
            RecordKind::Metric => "metric",
        }
    }
}

impl TelemetryRecord {
    /// Converts a bus event into a stored record. State, capability,
    /// client, cache and configuration events are not telemetry records
    /// (they are kept by their owning modules) and give `None`.
    pub fn from_domain_event(e: &DomainEvent) -> Option<Self> {
        match e {
            DomainEvent::SecurityEvent(s) => Some(TelemetryRecord::Security(s.clone())),
            DomainEvent::ProxyTx(p) => Some(TelemetryRecord::Proxy(p.clone())),
            DomainEvent::Metric(m) => Some(TelemetryRecord::Metric(m.clone())),
            DomainEvent::Operation(p) => {
                OperationalEvent::from_operation(p).map(TelemetryRecord::Operational)
            }
            DomainEvent::Alarm(a) => Some(TelemetryRecord::Operational(
                OperationalEvent::from_alarm(a),
            )),
            _ => None,
        }
    }

    /// Record kind.
    pub fn kind(&self) -> RecordKind {
        match self {
            TelemetryRecord::Security(_) => RecordKind::Security,
            TelemetryRecord::Proxy(_) => RecordKind::Proxy,
            TelemetryRecord::Operational(_) => RecordKind::Operational,
            TelemetryRecord::Metric(_) => RecordKind::Metric,
        }
    }

    /// Source timestamp (partition key).
    pub fn source_ts(&self) -> UtcTimestamp {
        match self {
            TelemetryRecord::Security(s) => s.source_ts,
            TelemetryRecord::Proxy(p) => p.ts,
            TelemetryRecord::Operational(o) => o.ts,
            TelemetryRecord::Metric(m) => m.ts,
        }
    }

    /// Dedupe key `(source, source_event_id)` (LOG-003).
    ///
    /// * security events: the [`vop_domain::EventId`] split at its first
    ///   `:` (`eve-network:<flow>:<type>:<ts>:<sid>` → `eve-network`, rest);
    /// * proxy transactions: ([`PROXY_SOURCE`], txid);
    /// * operational events: their own `(source, id)`;
    /// * metrics: (name + labels, timestamp).
    pub fn dedupe_key(&self) -> (String, String) {
        match self {
            TelemetryRecord::Security(s) => match s.id.as_str().split_once(':') {
                Some((src, rest)) if !src.is_empty() => (src.to_owned(), rest.to_owned()),
                _ => (enum_name(&s.component), s.id.as_str().to_owned()),
            },
            TelemetryRecord::Proxy(p) => (PROXY_SOURCE.to_owned(), p.txid.clone()),
            TelemetryRecord::Operational(o) => (o.source.clone(), o.id.clone()),
            TelemetryRecord::Metric(m) => (
                format!("{}{}", m.name, labels_json(&m.labels)),
                m.ts.as_millis().to_string(),
            ),
        }
    }
}

/// A record stamped with the time the controller accepted it.
#[derive(Debug, Clone, PartialEq)]
pub struct IngestRecord {
    /// The record.
    pub record: TelemetryRecord,
    /// Ingest time (controller clock).
    pub ingest_ts: UtcTimestamp,
}

/// Serde snake_case name of a unit-like enum value (`"payload_ids"`).
pub(crate) fn enum_name<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

/// Canonical JSON of a label map (sorted keys; `{}` when empty).
pub(crate) fn labels_json(labels: &std::collections::BTreeMap<String, String>) -> String {
    serde_json::to_string(labels).unwrap_or_else(|_| "{}".to_owned())
}

/// Numeric rank of a severity (Info = 0 … Critical = 4), stored for
/// `>=` filtering and sorting.
pub(crate) fn severity_rank(s: Severity) -> i64 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use vop_domain::Bytes;
    use vop_domain::enrollment::FlowTreatment;
    use vop_domain::events::{MetricUnit, ProxyResult};
    use vop_domain::ids::{AlarmId, EventId};
    use vop_domain::security::{Action, EventCategory, InspectionOutcome, RuleRef};

    pub fn security(id: &str, ts: i64) -> SecurityEvent {
        SecurityEvent {
            id: EventId(id.to_owned()),
            source_ts: UtcTimestamp(ts),
            ingest_ts: UtcTimestamp(ts + 100),
            component: Component::NetworkSuricata,
            category: EventCategory::RoutedIds,
            severity: Severity::Medium,
            src: Some("192.168.1.10:40000".parse().expect("sa")),
            dst: Some("203.0.113.5:443".parse().expect("sa")),
            proto: Some("tcp".into()),
            iface: Some("vtnet1".into()),
            vlan: None,
            rule: Some(RuleRef {
                source: "et-open".into(),
                sid: 2_000_001,
                rev: 2,
                msg: Some("ET TEST".into()),
                classtype: None,
            }),
            description: "ET TEST alert".into(),
            action: Action::Alerted,
            outcome: InspectionOutcome::Alerted {
                sid: 2_000_001,
                rev: 2,
            },
            client_id: None,
            request_id: None,
            bytes_before_action: None,
            treatment: Some(FlowTreatment::DirectRoute),
        }
    }

    pub fn proxy(txid: &str, ts: i64) -> ProxyTransaction {
        ProxyTransaction {
            txid: txid.to_owned(),
            ts: UtcTimestamp(ts),
            client_addr: Some("192.168.1.20".parse().expect("ip")),
            client_id: None,
            method: "GET".into(),
            sanitized_url: "https://example.com/a".into(),
            origin_host: "example.com".into(),
            status: 200,
            result: ProxyResult::Miss,
            bytes_to_client: Bytes(1000),
            bytes_from_origin: Bytes(1000),
            treatment: FlowTreatment::TransparentInterception,
            reason: None,
            outcome: InspectionOutcome::Clean,
        }
    }

    pub fn metric(name: &str, ts: i64, value: Option<f64>) -> MetricSample {
        MetricSample {
            name: name.to_owned(),
            ts: UtcTimestamp(ts),
            value,
            unit: MetricUnit::Percent,
            interval_ms: 1000,
            labels: BTreeMap::new(),
        }
    }

    pub fn op(id: &str, ts: i64) -> OperationalEvent {
        OperationalEvent {
            source: "controller".into(),
            id: id.to_owned(),
            ts: UtcTimestamp(ts),
            component: Component::Controller,
            severity: Severity::Info,
            description: "vm started".into(),
            outcome: Some("succeeded".into()),
            operation_id: None,
        }
    }

    #[test]
    fn dedupe_keys() {
        let s = TelemetryRecord::Security(security("eve-network:1:alert:5:9", 1));
        assert_eq!(s.dedupe_key(), ("eve-network".into(), "1:alert:5:9".into()));
        let s2 = TelemetryRecord::Security(security("plain", 1));
        assert_eq!(s2.dedupe_key(), ("network_suricata".into(), "plain".into()));
        let s3 = TelemetryRecord::Security(security(":x", 1));
        assert_eq!(s3.dedupe_key().0, "network_suricata");
        let p = TelemetryRecord::Proxy(proxy("tx9", 1));
        assert_eq!(p.dedupe_key(), (PROXY_SOURCE.into(), "tx9".into()));
        assert_eq!(p.kind(), RecordKind::Proxy);
        let o = TelemetryRecord::Operational(op("o1", 3));
        assert_eq!(o.dedupe_key(), ("controller".into(), "o1".into()));
        assert_eq!(o.source_ts(), UtcTimestamp(3));
        let mut m = metric("host.cpu.util", 7, Some(1.0));
        m.labels.insert("host".into(), "h".into());
        let m = TelemetryRecord::Metric(m);
        assert_eq!(
            m.dedupe_key(),
            ("host.cpu.util{\"host\":\"h\"}".into(), "7".into())
        );
        for k in [
            RecordKind::Security,
            RecordKind::Proxy,
            RecordKind::Operational,
            RecordKind::Metric,
        ] {
            assert!(!k.name().is_empty());
        }
    }

    #[test]
    fn domain_event_conversion() {
        let op_id = OperationId::new();
        let mut p = OperationProgress {
            operation_id: op_id,
            kind: "vm.start".into(),
            state: OperationState::Running,
            progress_pct: 50,
            step: None,
            pending_approval_id: None,
            message: None,
            ts: UtcTimestamp(5),
        };
        assert!(TelemetryRecord::from_domain_event(&DomainEvent::Operation(p.clone())).is_none());
        p.state = OperationState::Failed;
        p.message = Some("boom".into());
        let Some(TelemetryRecord::Operational(e)) =
            TelemetryRecord::from_domain_event(&DomainEvent::Operation(p.clone()))
        else {
            panic!("expected op event");
        };
        assert_eq!(e.severity, Severity::High);
        assert_eq!(e.outcome.as_deref(), Some("failed"));
        assert_eq!(e.description, "operation vm.start: boom");
        p.state = OperationState::Succeeded;
        p.message = None;
        let e = OperationalEvent::from_operation(&p).expect("terminal");
        assert_eq!(e.severity, Severity::Info);

        let mut a = Alarm::raise(
            "x",
            AlarmSeverity::Critical,
            Component::Host,
            "disk",
            UtcTimestamp(9),
        );
        let r = TelemetryRecord::from_domain_event(&DomainEvent::Alarm(a.clone()));
        let Some(TelemetryRecord::Operational(e)) = r else {
            panic!("alarm")
        };
        assert_eq!(e.severity, Severity::Critical);
        assert_eq!(e.outcome.as_deref(), Some("raised"));
        a.acknowledged_at = Some(UtcTimestamp(10));
        a.severity = AlarmSeverity::Warning;
        let e = OperationalEvent::from_alarm(&a);
        assert_eq!(
            (e.outcome.as_deref(), e.ts, e.severity),
            (Some("acknowledged"), UtcTimestamp(10), Severity::Medium)
        );
        a.cleared_at = Some(UtcTimestamp(11));
        a.severity = AlarmSeverity::Info;
        let e = OperationalEvent::from_alarm(&a);
        assert_eq!(
            (e.outcome.as_deref(), e.ts, e.severity),
            (Some("cleared"), UtcTimestamp(11), Severity::Info)
        );
        assert_ne!(a.id, AlarmId::new());

        let s = security("a:b", 1);
        assert!(matches!(
            TelemetryRecord::from_domain_event(&DomainEvent::SecurityEvent(s)),
            Some(TelemetryRecord::Security(_))
        ));
        let px = proxy("t", 1);
        assert!(matches!(
            TelemetryRecord::from_domain_event(&DomainEvent::ProxyTx(px)),
            Some(TelemetryRecord::Proxy(_))
        ));
        let m = metric("m", 1, None);
        assert!(matches!(
            TelemetryRecord::from_domain_event(&DomainEvent::Metric(m)),
            Some(TelemetryRecord::Metric(_))
        ));
        let r = DomainEvent::Resync(vop_domain::events::ResyncNotice {
            reason: "x".into(),
            skipped: None,
        });
        assert!(TelemetryRecord::from_domain_event(&r).is_none());
    }

    #[test]
    fn helpers() {
        assert_eq!(enum_name(&Severity::High), "high");
        assert_eq!(enum_name(&5u8), "5");
        assert_eq!(severity_rank(Severity::Info), 0);
        assert_eq!(severity_rank(Severity::Critical), 4);
        assert_eq!(severity_rank(Severity::Low), 1);
        assert_eq!(labels_json(&BTreeMap::new()), "{}");
    }
}
