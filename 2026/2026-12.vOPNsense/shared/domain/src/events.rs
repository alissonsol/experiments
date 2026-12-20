//! Requirements: GUI-001, GUI-002, LOG-003, MON-001, PXY-001, PXY-003, FLT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f57401-5aac-45a5-bfff-42826f728242
//!
//! The [`DomainEvent`] enum published on the controller's event bus and
//! delivered to both GUIs over SSE (design 7.4, 20.2). Each variant maps to
//! one SSE event name ([`DomainEvent::sse_name`]); the JSON form is
//! `{"type": "<name>", "data": {...}}`.

use crate::alarm::Alarm;
use crate::attention::AttentionItem;
use crate::cache::CacheObject;
use crate::capability::Capability;
use crate::enrollment::{Client, FlowTreatment};
use crate::ids::{ClientId, RevisionId};
use crate::operation::OperationProgress;
use crate::security::{InspectionOutcome, SecurityEvent};
use crate::state::StateSnapshot;
use crate::units::{Bytes, UtcTimestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use ts_rs::TS;

/// Proxy transaction result (PXY-003, design 21.2 Transactions view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ProxyResult {
    /// Served from cache.
    Hit,
    /// Fetched from origin.
    Miss,
    /// Revalidated with origin, served from cache.
    RevalidatedHit,
    /// Revalidated with origin, new content.
    RevalidatedMiss,
    /// Not cacheable by policy (privacy exclusion).
    Excluded,
    /// Rejected (403, policy).
    Rejected,
    /// Incomplete (aborted).
    Incomplete,
    /// Quarantined.
    Quarantined,
    /// Tunnel (CONNECT splice).
    Tunnel,
}

/// A proxy transaction record (LOG-002-redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ProxyTransaction {
    /// Transaction ID (`X-Vop-Txid`).
    pub txid: String,
    /// Source timestamp.
    pub ts: UtcTimestamp,
    /// Client address.
    pub client_addr: Option<IpAddr>,
    /// Attributed client.
    pub client_id: Option<ClientId>,
    /// HTTP method.
    pub method: String,
    /// Sanitized URL.
    pub sanitized_url: String,
    /// Origin host.
    pub origin_host: String,
    /// HTTP status (0 when none was sent).
    pub status: u16,
    /// Result.
    pub result: ProxyResult,
    /// Body bytes delivered to the client.
    pub bytes_to_client: Bytes,
    /// Body bytes received from origin.
    pub bytes_from_origin: Bytes,
    /// Treatment.
    pub treatment: FlowTreatment,
    /// Reason (exclusion, rejection, ...).
    pub reason: Option<String>,
    /// Inspection outcome.
    pub outcome: InspectionOutcome,
}

/// Unit of a metric sample (MON-001: units are always explicit).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum MetricUnit {
    /// Percent (0–100).
    Percent,
    /// Bytes.
    Bytes,
    /// Bits per second.
    BitsPerSecond,
    /// Count.
    Count,
    /// Per second.
    PerSecond,
    /// Milliseconds.
    Milliseconds,
    /// Seconds.
    Seconds,
    /// Ratio 0–1.
    Ratio,
    /// Degrees Celsius (hardware sensors, e.g. `host.cpu.temp`).
    Celsius,
    /// Hertz (clock frequencies, e.g. `host.cpu.freq.avg`).
    Hertz,
}

/// One metric sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct MetricSample {
    /// Metric name, e.g. `host.cpu.util`, `nic.rx.rate`.
    pub name: String,
    /// Collection time.
    pub ts: UtcTimestamp,
    /// Value; `None` = unavailable (never reported as 0).
    pub value: Option<f64>,
    /// Unit.
    pub unit: MetricUnit,
    /// Measurement interval in ms.
    pub interval_ms: u32,
    /// Labels (e.g. `iface`, `vlan`).
    pub labels: BTreeMap<String, String>,
}

/// Kind of change to an entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ChangeKind {
    /// Created or first seen.
    Added,
    /// Updated.
    Updated,
    /// Removed or evicted.
    Removed,
}

/// Cache inventory change (PXY-001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CacheObjectEvent {
    /// Change.
    pub change: ChangeKind,
    /// Object.
    pub object: CacheObject,
}

/// Client change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ClientEvent {
    /// Change.
    pub change: ChangeKind,
    /// Client.
    pub client: Client,
}

/// Configuration change kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ConfigChange {
    /// Draft created or edited.
    DraftUpdated,
    /// Draft discarded.
    DraftDiscarded,
    /// Revision approved.
    Approved,
    /// Revision applied.
    Applied,
    /// Apply failed.
    Failed,
    /// Rolled back.
    RolledBack,
}

/// Configuration event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ConfigEvent {
    /// Revision.
    pub revision: RevisionId,
    /// Change.
    pub change: ConfigChange,
    /// Time.
    pub ts: UtcTimestamp,
}

/// Why the client must reload its snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct ResyncNotice {
    /// Reason (e.g. `lagged`).
    pub reason: String,
    /// Events skipped, if known.
    #[ts(type = "number | null")]
    pub skipped: Option<u64>,
}

/// An event on the bus / SSE stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum DomainEvent {
    /// State snapshot changed.
    State(StateSnapshot),
    /// Capability changed.
    Capability(Capability),
    /// Alarm raised/acknowledged/cleared.
    Alarm(Alarm),
    /// Operation progress.
    Operation(OperationProgress),
    /// Security event.
    SecurityEvent(SecurityEvent),
    /// Proxy transaction.
    ProxyTx(ProxyTransaction),
    /// Metric sample.
    Metric(MetricSample),
    /// Cache inventory change.
    CacheObject(CacheObjectEvent),
    /// Client change.
    Client(ClientEvent),
    /// Configuration change.
    Config(ConfigEvent),
    /// Attention item created or acknowledged.
    Attention(AttentionItem),
    /// Reload snapshot.
    Resync(ResyncNotice),
}

/// Event kinds, for filtering (`GET /events?kind=`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum EventKind {
    /// `state`.
    State,
    /// `capability`.
    Capability,
    /// `alarm`.
    Alarm,
    /// `operation`.
    Operation,
    /// `security_event`.
    SecurityEvent,
    /// `proxy_tx`.
    ProxyTx,
    /// `metric`.
    Metric,
    /// `cache_object`.
    CacheObject,
    /// `client`.
    Client,
    /// `config`.
    Config,
    /// `attention`.
    Attention,
    /// `resync`.
    Resync,
}

impl EventKind {
    /// Every kind.
    pub const ALL: [EventKind; 12] = [
        EventKind::State,
        EventKind::Capability,
        EventKind::Alarm,
        EventKind::Operation,
        EventKind::SecurityEvent,
        EventKind::ProxyTx,
        EventKind::Metric,
        EventKind::CacheObject,
        EventKind::Client,
        EventKind::Config,
        EventKind::Attention,
        EventKind::Resync,
    ];

    /// SSE event name.
    pub fn sse_name(self) -> &'static str {
        match self {
            EventKind::State => "state",
            EventKind::Capability => "capability",
            EventKind::Alarm => "alarm",
            EventKind::Operation => "operation",
            EventKind::SecurityEvent => "security_event",
            EventKind::ProxyTx => "proxy_tx",
            EventKind::Metric => "metric",
            EventKind::CacheObject => "cache_object",
            EventKind::Client => "client",
            EventKind::Config => "config",
            EventKind::Attention => "attention",
            EventKind::Resync => "resync",
        }
    }

    /// Parses an SSE event name.
    pub fn from_sse_name(name: &str) -> Option<EventKind> {
        EventKind::ALL.into_iter().find(|k| k.sse_name() == name)
    }
}

impl DomainEvent {
    /// The event kind.
    pub fn kind(&self) -> EventKind {
        match self {
            DomainEvent::State(_) => EventKind::State,
            DomainEvent::Capability(_) => EventKind::Capability,
            DomainEvent::Alarm(_) => EventKind::Alarm,
            DomainEvent::Operation(_) => EventKind::Operation,
            DomainEvent::SecurityEvent(_) => EventKind::SecurityEvent,
            DomainEvent::ProxyTx(_) => EventKind::ProxyTx,
            DomainEvent::Metric(_) => EventKind::Metric,
            DomainEvent::CacheObject(_) => EventKind::CacheObject,
            DomainEvent::Client(_) => EventKind::Client,
            DomainEvent::Config(_) => EventKind::Config,
            DomainEvent::Attention(_) => EventKind::Attention,
            DomainEvent::Resync(_) => EventKind::Resync,
        }
    }

    /// The SSE event name (`event:` field).
    pub fn sse_name(&self) -> &'static str {
        self.kind().sse_name()
    }

    /// Serializes the `data` payload for the SSE `data:` field.
    pub fn sse_data(&self) -> Result<String, serde_json::Error> {
        let v = serde_json::to_value(self)?;
        serde_json::to_string(&v["data"])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alarm::AlarmSeverity;
    use crate::capability::CapabilityId;
    use crate::enrollment::{ClientKind, ClientStatus};
    use crate::ids::{AlarmId, OperationId};
    use crate::operation::OperationState;
    use crate::security::Component;
    use crate::state::{AppState, Availability};
    use crate::test_support::json_round_trip;

    pub(crate) fn all_events() -> Vec<DomainEvent> {
        let snapshot = StateSnapshot {
            state: AppState::Operational,
            reason: "ok".into(),
            since: UtcTimestamp(0),
            activity: None,
            failure_policy: crate::policy::FailurePolicy::FailClosed,
            capabilities: vec![],
            alarms: vec![],
            pending_approvals: 0,
            forwarding: Availability::Available,
            protection: Availability::Available,
        };
        let client = Client {
            id: ClientId::new(),
            display_name: "c".into(),
            kind: ClientKind::Device,
            status: ClientStatus::Pending,
            reason: None,
            policy_id: None,
            ca_generation: None,
            ca_fp_sha256: None,
            last_probe_at: None,
            last_probe_result: None,
            trust_failed: false,
            created_at: UtcTimestamp(0),
            updated_at: UtcTimestamp(0),
        };
        let obj = CacheObject {
            key_hash: "k".into(),
            sanitized_url: "https://e/".into(),
            origin_host: "e".into(),
            name: "f".into(),
            size: Bytes(1),
            first_retrieved: UtcTimestamp(0),
            last_request: None,
            last_hit: None,
            requests: 0,
            hits: 0,
            tracking_since: UtcTimestamp(0),
            freshness: crate::cache::Freshness::Unknown,
            inspection: InspectionOutcome::Clean,
            verdict_versions: None,
            state: crate::cache::CacheEntryState::Reusable,
            residency_verified_at: None,
        };
        vec![
            DomainEvent::State(snapshot),
            DomainEvent::Capability(Capability::unknown(CapabilityId::Dns, true, true)),
            DomainEvent::Alarm(Alarm::raise(
                "x",
                AlarmSeverity::Warning,
                Component::Controller,
                "m",
                UtcTimestamp(1),
            )),
            DomainEvent::Operation(OperationProgress {
                operation_id: OperationId::new(),
                kind: "vm.start".into(),
                state: OperationState::Running,
                progress_pct: 10,
                step: None,
                pending_approval_id: None,
                message: None,
                ts: UtcTimestamp(2),
            }),
            DomainEvent::SecurityEvent(crate::security::tests::sample_event()),
            DomainEvent::ProxyTx(ProxyTransaction {
                txid: "t".into(),
                ts: UtcTimestamp(3),
                client_addr: Some("192.168.1.5".parse().expect("a")),
                client_id: None,
                method: "GET".into(),
                sanitized_url: "https://e/f".into(),
                origin_host: "e".into(),
                status: 200,
                result: ProxyResult::Hit,
                bytes_to_client: Bytes(10),
                bytes_from_origin: Bytes(0),
                treatment: FlowTreatment::TransparentInterception,
                reason: None,
                outcome: InspectionOutcome::Clean,
            }),
            DomainEvent::Metric(MetricSample {
                name: "host.cpu.util".into(),
                ts: UtcTimestamp(4),
                value: Some(12.5),
                unit: MetricUnit::Percent,
                interval_ms: 2000,
                labels: BTreeMap::from([("host".to_owned(), "h".to_owned())]),
            }),
            DomainEvent::CacheObject(CacheObjectEvent {
                change: ChangeKind::Added,
                object: obj,
            }),
            DomainEvent::Client(ClientEvent {
                change: ChangeKind::Updated,
                client,
            }),
            DomainEvent::Config(ConfigEvent {
                revision: RevisionId(3),
                change: ConfigChange::Applied,
                ts: UtcTimestamp(5),
            }),
            DomainEvent::Attention(AttentionItem::for_alarm(AlarmId::new(), UtcTimestamp(6))),
            DomainEvent::Resync(ResyncNotice {
                reason: "lagged".into(),
                skipped: Some(5),
            }),
        ]
    }

    #[test]
    fn every_kind_has_one_event_and_round_trips() {
        let events = all_events();
        let kinds: Vec<EventKind> = events.iter().map(DomainEvent::kind).collect();
        assert_eq!(kinds, EventKind::ALL.to_vec());
        for e in &events {
            json_round_trip(e);
            let v = serde_json::to_value(e).expect("ser");
            assert_eq!(v["type"], e.sse_name());
            let data = e.sse_data().expect("data");
            assert!(data.starts_with('{'), "{data}");
            assert_eq!(EventKind::from_sse_name(e.sse_name()), Some(e.kind()));
            json_round_trip(&e.kind());
        }
        assert_eq!(EventKind::from_sse_name("nope"), None);
    }

    #[test]
    fn unavailable_metric_is_null() {
        let m = MetricSample {
            name: "x".into(),
            ts: UtcTimestamp(0),
            value: None,
            unit: MetricUnit::Ratio,
            interval_ms: 1000,
            labels: BTreeMap::new(),
        };
        let v = serde_json::to_value(&m).expect("ser");
        assert!(v["value"].is_null());
        json_round_trip(&m);
    }
}
