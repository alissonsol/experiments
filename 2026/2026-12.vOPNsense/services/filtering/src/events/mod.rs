//! Requirements: FLT-001, FLT-002, SEC-001, SEC-003, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a2d8d8-304a-42da-82bf-f92bf14c9061
//!
//! Event normalisation (FLT-001): Suricata eve JSON from both instances
//! ([`eve`]) and pf filterlog lines ([`filterlog`]) become
//! [`vop_domain::security::SecurityEvent`]s with the right category
//! (`RoutedIds`, `PayloadIds`, `Firewall`), an action that never labels an
//! alert as a block, the VLAN, client attribution through
//! [`EventContext`], and a source-derived dedupe key (LOG-003). Eve `flow`
//! records become [`FlowRecord`]s that feed the coverage counters
//! (FLT-002).

pub mod eve;
pub mod filterlog;

use crate::inventory::Inventory;
use crate::net::Cidr;
use crate::rules::RuleOrigin;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use time::{Date, Month, PrimitiveDateTime, Time, UtcOffset};
use vop_contracts::api::TrafficCounters;
use vop_contracts::guest::{StreamKind, StreamRecord, StreamSource};
use vop_domain::enrollment::FlowTreatment;
use vop_domain::ids::ClientId;
use vop_domain::security::SecurityEvent;
use vop_domain::units::{Bytes, UtcTimestamp};

/// Which Suricata instance produced an eve record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EveInstance {
    /// Network Suricata (routed traffic).
    Network,
    /// Payload Suricata (decrypted content replays).
    Payload,
}

impl EveInstance {
    /// Dedupe-key source name (`eve-network`, `eve-payload`).
    pub fn source_name(self) -> &'static str {
        match self {
            EveInstance::Network => "eve-network",
            EveInstance::Payload => "eve-payload",
        }
    }
}

/// Attribution of an address to a client and treatment.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Attribution {
    /// Client.
    pub client_id: Option<ClientId>,
    /// Treatment of the client's flows.
    pub treatment: Option<FlowTreatment>,
    /// VLAN of the client's network (used when the event carries none,
    /// e.g. payload replays on `tap0`).
    pub vlan: Option<u16>,
    /// Interface of the client's network.
    pub iface: Option<String>,
}

/// Hooks the controller provides for attribution and rule lookup.
pub trait EventContext {
    /// Attributes an address (seen on `vlan`, at `at`) to a client.
    fn attribute(
        &self,
        _addr: IpAddr,
        _vlan: Option<u16>,
        _at: UtcTimestamp,
    ) -> Option<Attribution> {
        None
    }

    /// Source of a signature when the event does not carry `vop_source`.
    fn rule_source(&self, _gid: u32, _sid: u32) -> Option<RuleOrigin> {
        None
    }

    /// Proxy transaction of a payload replay flow (icapd's flow table).
    fn request_for_flow(&self, _instance: EveInstance, _flow_id: u64) -> Option<String> {
        None
    }

    /// Description (`vop:` descr) of the pf rule a filterlog `tracker`
    /// (rule label) belongs to, from the rendered rule set. Recorded as
    /// the event's `RuleRef::msg`; without it the tracker itself is.
    fn pf_rule_descr(&self, _tracker: &str) -> Option<String> {
        None
    }
}

/// Marker in the descr of the fail-closed failure-policy block rules
/// (`RuleGroup::FailurePolicy`, the `vop_inspect_down*` tables, design
/// 13.2), e.g. `vop:prx:inspect-down:lan:inet`.
pub const FAIL_CLOSED_DESCR_MARKER: &str = "inspect-down";

/// True if `descr` is the description of a fail-closed failure-policy
/// rule: a `vop:` rule whose descr contains [`FAIL_CLOSED_DESCR_MARKER`].
/// Blocks by such a rule are `FilteringStats::failure_fallback_blocks`
/// (FLT-002). The SQL producer in vop-telemetry uses the same rule
/// (`rule_msg LIKE 'vop:%inspect-down%'`).
pub fn is_fail_closed_descr(descr: &str) -> bool {
    descr.starts_with("vop:") && descr.contains(FAIL_CLOSED_DESCR_MARKER)
}

/// True if `e` is a pf block by a fail-closed failure-policy rule
/// ([`is_fail_closed_descr`] on the rule message).
pub fn is_fail_closed_block(e: &SecurityEvent) -> bool {
    e.component == vop_domain::security::Component::Firewall
        && e.action.is_blocking()
        && e.rule
            .as_ref()
            .and_then(|r| r.msg.as_deref())
            .is_some_and(is_fail_closed_descr)
}

/// Context without attribution or lookup.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoContext;

impl EventContext for NoContext {}

/// Simple table-based context: SID→source from an inventory and address
/// ranges→attribution.
#[derive(Debug, Clone, Default)]
pub struct StaticContext {
    sids: BTreeMap<u32, RuleOrigin>,
    clients: Vec<(Cidr, Attribution)>,
    pf_rules: BTreeMap<String, String>,
}

impl StaticContext {
    /// Builds the SID table from an inventory (SIDs present in several
    /// sources are left unresolved).
    pub fn from_inventory(inv: &Inventory) -> StaticContext {
        let mut sids: BTreeMap<u32, Option<RuleOrigin>> = BTreeMap::new();
        for r in &inv.rules {
            sids.entry(r.sid)
                .and_modify(|v| *v = None)
                .or_insert_with(|| Some(r.source.clone()));
        }
        StaticContext {
            sids: sids
                .into_iter()
                .filter_map(|(k, v)| v.map(|o| (k, o)))
                .collect(),
            clients: Vec::new(),
            pf_rules: BTreeMap::new(),
        }
    }

    /// Maps a pf rule label (filterlog tracker) to its `vop:` descr.
    pub fn with_pf_rule(
        mut self,
        tracker: impl Into<String>,
        descr: impl Into<String>,
    ) -> StaticContext {
        self.pf_rules.insert(tracker.into(), descr.into());
        self
    }

    /// Adds an attribution for every address in `net` (first match wins).
    pub fn with_client(mut self, net: Cidr, a: Attribution) -> StaticContext {
        self.clients.push((net, a));
        self
    }
}

impl EventContext for StaticContext {
    fn attribute(
        &self,
        addr: IpAddr,
        _vlan: Option<u16>,
        _at: UtcTimestamp,
    ) -> Option<Attribution> {
        self.clients
            .iter()
            .find(|(n, _)| n.contains(addr))
            .map(|(_, a)| a.clone())
    }

    fn rule_source(&self, _gid: u32, sid: u32) -> Option<RuleOrigin> {
        self.sids.get(&sid).cloned()
    }

    fn pf_rule_descr(&self, tracker: &str) -> Option<String> {
        self.pf_rules.get(tracker).cloned()
    }
}

/// A Suricata flow record (FLT-002 counters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowRecord {
    /// Instance.
    pub instance: EveInstance,
    /// Suricata flow ID.
    pub flow_id: u64,
    /// Record timestamp.
    pub ts: UtcTimestamp,
    /// Flow start.
    pub start: Option<UtcTimestamp>,
    /// Flow end.
    pub end: Option<UtcTimestamp>,
    /// Source.
    pub src: Option<SocketAddr>,
    /// Destination.
    pub dst: Option<SocketAddr>,
    /// Protocol.
    pub proto: Option<String>,
    /// Application protocol.
    pub app_proto: Option<String>,
    /// Interface.
    pub iface: Option<String>,
    /// VLAN.
    pub vlan: Option<u16>,
    /// Packets client→server.
    pub pkts_toserver: u64,
    /// Packets server→client.
    pub pkts_toclient: u64,
    /// Bytes client→server.
    pub bytes_toserver: u64,
    /// Bytes server→client.
    pub bytes_toclient: u64,
    /// Flow state (`new`, `established`, `closed`, ...).
    pub state: Option<String>,
    /// End reason (`timeout`, `forced`, `shutdown`).
    pub reason: Option<String>,
    /// Suricata alerted on the flow.
    pub alerted: bool,
    /// Attributed client.
    pub client_id: Option<ClientId>,
    /// Treatment.
    pub treatment: Option<FlowTreatment>,
}

impl FlowRecord {
    /// The flow as traffic counters (one flow, no requests).
    pub fn counters(&self) -> TrafficCounters {
        TrafficCounters {
            bytes: Bytes(self.bytes_toserver.saturating_add(self.bytes_toclient)),
            packets: self.pkts_toserver.saturating_add(self.pkts_toclient),
            flows: 1,
            requests: 0,
        }
    }
}

/// Result of normalising one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Normalized {
    /// Alert, drop (not linked to a signature), anomaly or firewall event.
    /// Counted by [`crate::coverage::CoverageCounters::record`].
    Security(Box<SecurityEvent>),
    /// Informational protocol record (http, tls, fileinfo).
    Observation(Box<SecurityEvent>),
    /// Packet-level eve `drop` record of an enforcement that is already
    /// reported by its `alert` record with action `blocked` (the drop
    /// carries the alert, or is a later packet of a dropped flow). Stored
    /// as evidence with action `Blocked`, but never counted as another
    /// block (FLT-002).
    DropDetail(Box<SecurityEvent>),
    /// Flow counters.
    Flow(Box<FlowRecord>),
    /// Record type that carries no security information (stats, dns, ...).
    Ignored(String),
}

impl Normalized {
    /// The event, for `Security`, `Observation` and `DropDetail` (store
    /// all of them keyed by `id`).
    pub fn event(&self) -> Option<&SecurityEvent> {
        match self {
            Normalized::Security(e) | Normalized::Observation(e) | Normalized::DropDetail(e) => {
                Some(e)
            }
            _ => None,
        }
    }
}

/// Position of a record in a guestd log stream (`StreamRecord::inode`,
/// `StreamRecord::offset`): a deterministic dedupe key for lines without
/// their own timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StreamPosition {
    /// Inode of the source file.
    pub inode: u64,
    /// Byte offset of the line end.
    pub offset: u64,
}

impl StreamPosition {
    /// Position of a stream record.
    pub fn of(rec: &StreamRecord) -> StreamPosition {
        StreamPosition {
            inode: rec.inode,
            offset: rec.offset,
        }
    }
}

/// Normalisation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NormalizeError {
    /// Invalid JSON.
    #[error("invalid eve JSON: {0}")]
    Json(String),
    /// A required field is missing or invalid.
    #[error("missing or invalid field {0}")]
    Field(&'static str),
    /// Timestamp not parseable.
    #[error("invalid timestamp {0:?}")]
    Timestamp(String),
    /// Malformed filterlog line.
    #[error("invalid filterlog line: {0}")]
    Filterlog(String),
    /// A line without a timestamp and without a stream position: no
    /// deterministic dedupe key can be derived (LOG-003).
    #[error("record has no timestamp and no stream position")]
    NoDedupeKey,
    /// The stream source is not handled by this crate.
    #[error("stream source {0:?} is not a filtering source")]
    UnsupportedSource(StreamSource),
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM|±HHMM)` (eve and RFC 3339).
pub fn parse_timestamp(text: &str) -> Option<UtcTimestamp> {
    let t = text.trim();
    let b = t.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let s = t.get(r)?;
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let year = i32::try_from(num(0..4)?).ok()?;
    let month = Month::try_from(u8::try_from(num(5..7)?).ok()?).ok()?;
    let day = u8::try_from(num(8..10)?).ok()?;
    let hour = u8::try_from(num(11..13)?).ok()?;
    let minute = u8::try_from(num(14..16)?).ok()?;
    let second = u8::try_from(num(17..19)?).ok()?;
    let mut rest = &t[19..];
    let mut nanos = 0u32;
    if let Some(frac) = rest.strip_prefix('.') {
        let digits: String = frac.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            return None;
        }
        let mut padded: String = digits.chars().take(9).collect();
        while padded.len() < 9 {
            padded.push('0');
        }
        nanos = padded.parse().ok()?;
        rest = &frac[digits.len()..];
    }
    let offset = match rest {
        "Z" | "z" | "" => UtcOffset::UTC,
        r => {
            let sign: i8 = match r.as_bytes().first() {
                Some(b'+') => 1,
                Some(b'-') => -1,
                _ => return None,
            };
            let body: String = r[1..].chars().filter(|c| *c != ':').collect();
            if body.len() != 4 || !body.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let h: i8 = body[..2].parse().ok()?;
            let m: i8 = body[2..].parse().ok()?;
            UtcOffset::from_hms(sign * h, sign * m, 0).ok()?
        }
    };
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms_nano(hour, minute, second, nanos).ok()?;
    Some(UtcTimestamp::from_datetime(
        PrimitiveDateTime::new(date, time).assume_offset(offset),
    ))
}

/// Normalises one guestd stream record. Non-data records yield nothing.
pub fn normalize_stream_record(
    rec: &StreamRecord,
    ingest_ts: UtcTimestamp,
    ctx: &dyn EventContext,
) -> Result<Vec<Normalized>, NormalizeError> {
    if rec.kind != StreamKind::Data {
        return Ok(Vec::new());
    }
    match rec.source {
        StreamSource::EveNetwork => {
            eve::normalize_eve_line(&rec.payload, EveInstance::Network, ingest_ts, ctx)
                .map(|n| vec![n])
        }
        StreamSource::EvePayload => {
            eve::normalize_eve_line(&rec.payload, EveInstance::Payload, ingest_ts, ctx)
                .map(|n| vec![n])
        }
        StreamSource::Filterlog => filterlog::normalize_filterlog_line(
            &rec.payload,
            Some(StreamPosition::of(rec)),
            ingest_ts,
            ctx,
        )
        .map(|e| vec![Normalized::Security(Box::new(e))]),
        other => Err(NormalizeError::UnsupportedSource(other)),
    }
}

/// Looks up attribution for an event's endpoints: the client side
/// (`client`, decided by the caller from the flow orientation) first, the
/// other side only when the client side is not attributable.
pub(crate) fn attribute_endpoints(
    ctx: &dyn EventContext,
    client: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    vlan: Option<u16>,
    at: UtcTimestamp,
) -> Option<Attribution> {
    client
        .and_then(|s| ctx.attribute(s.ip(), vlan, at))
        .or_else(|| peer.and_then(|d| ctx.attribute(d.ip(), vlan, at)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{inv_rule, ts};

    #[test]
    fn timestamps() {
        let base = parse_timestamp("2026-12-13T10:15:42Z").expect("z");
        assert_eq!(base, ts());
        assert_eq!(
            parse_timestamp("2026-12-13T10:15:42.123456+0000"),
            Some(UtcTimestamp(base.0 + 123))
        );
        assert_eq!(
            parse_timestamp("2026-12-13T11:15:42.5+01:00"),
            Some(UtcTimestamp(base.0 + 500))
        );
        assert_eq!(parse_timestamp("2026-12-13T05:15:42-0500"), Some(base));
        assert_eq!(parse_timestamp("2026-12-13 10:15:42"), Some(base));
        assert_eq!(
            parse_timestamp("2026-12-13T10:15:42.1234567891Z"),
            Some(UtcTimestamp(base.0 + 123))
        );
        for bad in [
            "",
            "2026-13-13T10:15:42Z",
            "2026-12-13X10:15:42Z",
            "2026-12-13T10:15:42.Z",
            "2026-12-13T10:15:42+1",
            "2026-12-13T10:15:42*0000",
            "2026-12-32T10:15:42Z",
            "2026-12-13T25:15:42Z",
            "20a6-12-13T10:15:42Z",
            "2026-12-13T10:15:42+99:00",
        ] {
            assert_eq!(parse_timestamp(bad), None, "{bad}");
        }
    }

    #[test]
    fn static_context() {
        let inv = Inventory::build(
            vec![
                inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None),
                inv_rule(RuleOrigin::EtOpen, 2, 1, "b", None),
                inv_rule(RuleOrigin::AbuseChSslbl, 2, 1, "b", None),
            ],
            ts(),
        );
        let a = Attribution {
            client_id: Some(ClientId::new()),
            ..Attribution::default()
        };
        let ctx = StaticContext::from_inventory(&inv)
            .with_client("192.168.1.0/24".parse().expect("n"), a.clone());
        assert_eq!(ctx.rule_source(1, 1), Some(RuleOrigin::EtOpen));
        assert_eq!(ctx.rule_source(1, 2), None);
        assert_eq!(
            ctx.attribute("192.168.1.9".parse().expect("ip"), None, ts()),
            Some(a.clone())
        );
        assert_eq!(
            ctx.attribute("10.0.0.1".parse().expect("ip"), None, ts()),
            None
        );
        let got = attribute_endpoints(
            &ctx,
            Some("8.8.8.8:53".parse().expect("sa")),
            Some("192.168.1.9:1".parse().expect("sa")),
            None,
            ts(),
        );
        assert_eq!(got, Some(a));
        assert_eq!(NoContext.request_for_flow(EveInstance::Payload, 1), None);
        assert_eq!(NoContext.rule_source(1, 1), None);
    }

    #[test]
    fn stream_dispatch() {
        let mut rec = StreamRecord {
            source: StreamSource::SquidAccess,
            inode: 1,
            offset: 2,
            kind: StreamKind::Heartbeat,
            payload: String::new(),
        };
        assert!(
            normalize_stream_record(&rec, ts(), &NoContext)
                .expect("hb")
                .is_empty()
        );
        rec.kind = StreamKind::Data;
        assert_eq!(
            normalize_stream_record(&rec, ts(), &NoContext),
            Err(NormalizeError::UnsupportedSource(StreamSource::SquidAccess))
        );
        assert!(NormalizeError::Field("x").to_string().contains('x'));
        let n = Normalized::Ignored("stats".into());
        assert!(n.event().is_none());
        assert_eq!(
            StreamPosition::of(&rec),
            StreamPosition {
                inode: 1,
                offset: 2
            }
        );
        assert!(
            NormalizeError::NoDedupeKey
                .to_string()
                .contains("timestamp")
        );
    }
}
