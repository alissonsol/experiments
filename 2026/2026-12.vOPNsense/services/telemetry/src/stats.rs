//! Requirements: FLT-002, PXY-003, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b69e8e-17cc-47c6-b305-b24c75038d4c
//!
//! Aggregations over the telemetry store.
//!
//! **FLT-002 statistics** ([`filtering_stats`]): alerts, actual blocks,
//! malware detections, incomplete scans and exceptions; top rules,
//! categories and clients; and traffic counters kept **separately per flow
//! treatment** (proxied/inspected, direct-routed, approved tunnels, failure
//! fallback). Units are never mixed:
//!
//! * `requests` come from proxy transactions;
//! * `bytes` are proxy response body bytes for intercepting treatments and
//!   the routed `traffic.bytes` counter for the others (encrypted object
//!   metadata is never inferred from routed counters);
//! * `packets` and `flows` come from the routed counters
//!   [`TRAFFIC_PACKETS`] / [`TRAFFIC_FLOWS`] (label `treatment`).
//!
//! A measurement with no source in the window is listed in
//! [`FilterStatistics::unavailable`] rather than shown as a real zero.
//!
//! **PXY-003 proxy metrics** ([`proxy_metrics`]): request and byte hit
//! ratios with their denominators (completed eligible GET/HEAD responses of
//! intercepted clients), revalidations and tunnels counted separately,
//! results and exclusion reasons; direct and tunnelled traffic in separate
//! summaries. Zero denominators give `None` ("unavailable").

use rusqlite::types::Value;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use vop_contracts::api::{CountRow, FilteringStats, TrafficCounters};
use vop_domain::cache::{CacheMetrics, CacheMetricsReport};
use vop_domain::enrollment::FlowTreatment;
use vop_domain::{Bytes, UtcTimestamp};

use crate::error::TelemetryResult;
use crate::model::enum_name;
use crate::query::{
    ClientFilter, EventFilter, ProxyFilter, TimeRange, each_partition, event_where, proxy_where,
};
use crate::store::Store;

/// Routed byte counter (per-interval delta, label `treatment`).
pub const TRAFFIC_BYTES: &str = "traffic.bytes";
/// Routed packet counter (per-interval delta, label `treatment`).
pub const TRAFFIC_PACKETS: &str = "traffic.packets";
/// Routed flow counter (per-interval delta, label `treatment`).
pub const TRAFFIC_FLOWS: &str = "traffic.flows";
/// Label carrying the treatment snake-case name.
pub const TREATMENT_LABEL: &str = "treatment";

/// HTTP statuses whose responses are cacheable by default (RFC 9110).
pub const CACHEABLE_STATUSES: [u16; 12] =
    [200, 203, 204, 206, 300, 301, 304, 404, 405, 410, 414, 501];

const TREATMENTS: [FlowTreatment; 5] = [
    FlowTreatment::TransparentInterception,
    FlowTreatment::ExplicitInterception,
    FlowTreatment::ApprovedTunnel,
    FlowTreatment::DirectRoute,
    FlowTreatment::FailureFallback,
];

fn intercepting(t: FlowTreatment) -> bool {
    matches!(
        t,
        FlowTreatment::TransparentInterception | FlowTreatment::ExplicitInterception
    )
}

/// FLT-002 statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterStatistics {
    /// API shape (`GET /filtering/stats`): enrolled = transparent +
    /// explicit interception, direct = direct route, excluded = approved
    /// tunnels.
    /// Failure-fallback traffic is reported separately in
    /// `stats.failure_fallback` (routed counters of traffic forwarded under
    /// a failure-policy fallback); `stats.failure_fallback_blocks` counts
    /// the flows blocked by the fail-closed failure-policy rules (FLT-002).
    pub stats: FilteringStats,
    /// Counters per treatment (snake-case name).
    pub per_treatment: BTreeMap<String, TrafficCounters>,
    /// Security events matching the filter.
    pub events: u64,
    /// Events per treatment (`unknown` when not recorded).
    pub events_by_treatment: BTreeMap<String, u64>,
    /// Malware detections.
    pub malware_detections: u64,
    /// Incomplete scans (uninspectable, scan errors, limit exceeded).
    pub incomplete_scans: u64,
    /// Exceptions applied.
    pub exceptions: u64,
    /// Measurements without a source in the window, e.g.
    /// `direct_route.requests`.
    pub unavailable: Vec<String>,
}

#[derive(Default)]
struct EventAgg {
    by_shape: BTreeMap<(String, String, String, Option<String>), u64>,
    rules: BTreeMap<String, u64>,
    clients: BTreeMap<String, u64>,
    fail_closed_blocks: u64,
}

/// SQL condition selecting pf blocks by the fail-closed failure-policy
/// rules (`RuleGroup::FailurePolicy`, the `vop_inspect_down*` tables,
/// design 13.2): firewall events whose rule message is a `vop:` descr
/// containing `inspect-down` (e.g. `vop:prx:inspect-down:lan:inet`).
/// These are `FilteringStats::failure_fallback_blocks` ("flows blocked by
/// the failure policy"); vop-filtering's `is_fail_closed_block` applies
/// the same rule.
const FAIL_CLOSED_BLOCK_SQL: &str = "component = 'firewall' AND action IN ('blocked', 'terminated', 'quarantined') \
     AND rule_msg LIKE 'vop:%inspect-down%'";

fn add(map: &mut BTreeMap<String, u64>, k: String, n: u64) {
    *map.entry(k).or_default() += n;
}

fn top(map: &BTreeMap<String, u64>, n: usize) -> Vec<CountRow> {
    let mut v: Vec<CountRow> = map
        .iter()
        .map(|(k, c)| CountRow {
            key: k.clone(),
            count: *c,
        })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    v.truncate(n);
    v
}

fn as_u64(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// Sums routed counter `name` per treatment over 1 s and 1 min data.
fn metric_sums(
    store: &Store,
    range: &TimeRange,
    name: &str,
) -> TelemetryResult<BTreeMap<String, f64>> {
    let mut out: BTreeMap<String, f64> = BTreeMap::new();
    let mut w = crate::query::Where::default();
    w.range(range);
    let cond = w.sql();
    let n = w.params.len() + 1;
    let mut params = w.params.clone();
    params.push(Value::Text(name.to_owned()));
    let q1 = format!(
        "SELECT labels, total(value), count(value) FROM metric_1s WHERE {cond} AND name = ?{n} GROUP BY labels"
    );
    let q2 = format!(
        "SELECT labels, total(sum), sum(samples - unavailable) FROM metric_1m WHERE {cond} AND name = ?{n} GROUP BY labels"
    );
    each_partition(store, range, |_, c| {
        for q in [&q1, &q2] {
            let mut stmt = c.prepare(q)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                ))
            })?;
            for row in rows {
                let (labels, total, samples) = row?;
                if samples == 0 {
                    continue;
                }
                let labels: BTreeMap<String, String> =
                    serde_json::from_str(&labels).unwrap_or_default();
                if let Some(t) = labels.get(TREATMENT_LABEL) {
                    *out.entry(t.clone()).or_default() += total;
                }
            }
        }
        Ok(())
    })?;
    Ok(out)
}

fn f2u(v: f64) -> u64 {
    if v.is_finite() && v > 0.0 {
        v.round() as u64
    } else {
        0
    }
}

/// FLT-002 statistics for `filter` (time, severity, client, destination,
/// component, action, ...). `now` closes an open-ended range; `top_n`
/// bounds the top lists.
pub fn filtering_stats(
    store: &Store,
    filter: &EventFilter,
    top_n: usize,
    now: UtcTimestamp,
) -> TelemetryResult<FilterStatistics> {
    let w = event_where(filter, store.fts_enabled());
    let mut agg = EventAgg::default();
    let q_shape = format!(
        "SELECT action, category, outcome, treatment, count(*) FROM security_event WHERE {} GROUP BY 1, 2, 3, 4",
        w.sql()
    );
    let q_rules = format!(
        "SELECT rule_key, count(*) FROM security_event WHERE {} AND rule_key IS NOT NULL GROUP BY 1",
        w.sql()
    );
    let q_clients = format!(
        "SELECT coalesce(client_id, src_ip), count(*) FROM security_event WHERE {} AND coalesce(client_id, src_ip) IS NOT NULL GROUP BY 1",
        w.sql()
    );
    let q_fail_closed = format!(
        "SELECT count(*) FROM security_event WHERE {} AND {FAIL_CLOSED_BLOCK_SQL}",
        w.sql()
    );
    each_partition(store, &filter.range, |_, c| {
        let p = rusqlite::params_from_iter(w.params.iter());
        let mut stmt = c.prepare(&q_shape)?;
        let rows = stmt.query_map(p, |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (a, cat, o, t, n) = row?;
            *agg.by_shape.entry((a, cat, o, t)).or_default() += as_u64(n);
        }
        let n: i64 = c.query_row(
            &q_fail_closed,
            rusqlite::params_from_iter(w.params.iter()),
            |r| r.get(0),
        )?;
        agg.fail_closed_blocks += as_u64(n);
        for (q, map) in [(&q_rules, &mut agg.rules), (&q_clients, &mut agg.clients)] {
            let mut stmt = c.prepare(q)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(w.params.iter()), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (k, n) = row?;
                add(map, k, as_u64(n));
            }
        }
        Ok(())
    })?;

    let mut stats = FilterStatistics {
        stats: FilteringStats {
            from: filter.range.from.unwrap_or(UtcTimestamp::EPOCH),
            to: filter.range.to.unwrap_or(now),
            enrolled: TrafficCounters::default(),
            direct: TrafficCounters::default(),
            excluded: TrafficCounters::default(),
            alerts: 0,
            blocks: 0,
            failure_fallback: TrafficCounters::default(),
            failure_fallback_blocks: agg.fail_closed_blocks,
            top_rules: top(&agg.rules, top_n),
            top_categories: Vec::new(),
            top_clients: top(&agg.clients, top_n),
        },
        per_treatment: BTreeMap::new(),
        events: 0,
        events_by_treatment: BTreeMap::new(),
        malware_detections: 0,
        incomplete_scans: 0,
        exceptions: 0,
        unavailable: Vec::new(),
    };
    let mut categories = BTreeMap::new();
    for ((action, cat, outcome, treatment), n) in &agg.by_shape {
        let n = *n;
        stats.events += n;
        add(
            &mut stats.events_by_treatment,
            treatment.clone().unwrap_or_else(|| "unknown".into()),
            n,
        );
        add(&mut categories, cat.clone(), n);
        match action.as_str() {
            "alerted" => stats.stats.alerts += n,
            "blocked" | "terminated" | "quarantined" => stats.stats.blocks += n,
            _ => {}
        }
        // A detection is an outcome, not a category: a Malware-category
        // scan error is an incomplete scan only (FLT-001/FLT-002).
        if outcome == "malware_detected" || (outcome == "quarantined" && cat == "malware") {
            stats.malware_detections += n;
        }
        if matches!(
            outcome.as_str(),
            "uninspectable" | "scan_error" | "limit_exceeded_known" | "limit_exceeded_late"
        ) {
            stats.incomplete_scans += n;
        }
        if action == "excepted" || cat == "policy_exception" || outcome == "excluded" {
            stats.exceptions += n;
        }
    }
    stats.stats.top_categories = top(&categories, top_n);

    // Traffic counters per treatment.
    let pf = ProxyFilter {
        range: filter.range,
        client: filter.client.or(filter.addr.map(ClientFilter::Addr)),
        treatment: filter.treatment,
        ..Default::default()
    };
    let pw = proxy_where(&pf);
    let mut proxy: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let q_proxy = format!(
        "SELECT treatment, count(*), total(bytes_to_client) FROM proxy_tx WHERE {} GROUP BY 1",
        pw.sql()
    );
    each_partition(store, &filter.range, |_, c| {
        let mut stmt = c.prepare(&q_proxy)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(pw.params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, f64>(2)?,
            ))
        })?;
        for row in rows {
            let (t, n, b) = row?;
            let e = proxy.entry(t).or_default();
            e.0 += as_u64(n);
            e.1 += f2u(b);
        }
        Ok(())
    })?;
    let bytes_m = metric_sums(store, &filter.range, TRAFFIC_BYTES)?;
    let packets_m = metric_sums(store, &filter.range, TRAFFIC_PACKETS)?;
    let flows_m = metric_sums(store, &filter.range, TRAFFIC_FLOWS)?;
    for t in TREATMENTS {
        if filter.treatment.is_some_and(|f| f != t) {
            continue;
        }
        let name = enum_name(&t);
        let (requests, proxy_bytes) = proxy.get(&name).copied().unwrap_or_default();
        let mut c = TrafficCounters {
            requests,
            ..Default::default()
        };
        if intercepting(t) {
            c.bytes = Bytes(proxy_bytes);
        } else {
            match bytes_m.get(&name) {
                Some(v) => c.bytes = Bytes(f2u(*v)),
                None => stats.unavailable.push(format!("{name}.bytes")),
            }
        }
        if matches!(
            t,
            FlowTreatment::DirectRoute | FlowTreatment::FailureFallback
        ) {
            stats.unavailable.push(format!("{name}.requests"));
        }
        match packets_m.get(&name) {
            Some(v) => c.packets = f2u(*v),
            None => stats.unavailable.push(format!("{name}.packets")),
        }
        match flows_m.get(&name) {
            Some(v) => c.flows = f2u(*v),
            None => stats.unavailable.push(format!("{name}.flows")),
        }
        stats.per_treatment.insert(name, c);
    }
    let get = |t: FlowTreatment| {
        stats
            .per_treatment
            .get(&enum_name(&t))
            .cloned()
            .unwrap_or_default()
    };
    let (tr, ex) = (
        get(FlowTreatment::TransparentInterception),
        get(FlowTreatment::ExplicitInterception),
    );
    stats.stats.enrolled = TrafficCounters {
        bytes: Bytes(tr.bytes.get() + ex.bytes.get()),
        packets: tr.packets + ex.packets,
        flows: tr.flows + ex.flows,
        requests: tr.requests + ex.requests,
    };
    stats.stats.direct = get(FlowTreatment::DirectRoute);
    stats.stats.excluded = get(FlowTreatment::ApprovedTunnel);
    stats.stats.failure_fallback = get(FlowTreatment::FailureFallback);
    Ok(stats)
}

/// PXY-003 proxy statistics over one window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProxyWindowStats {
    /// Window.
    pub range: TimeRange,
    /// Cache counters and ratios. Evictions, reclaimed bytes and resident
    /// objects are not proxy-log measurements and stay 0 here; the cache
    /// module fills them from the verified inventory.
    pub cache: CacheMetricsReport,
    /// All proxy requests (any treatment).
    pub requests: u64,
    /// Requests per result (snake-case name).
    pub by_result: BTreeMap<String, u64>,
    /// Exclusion reasons (`unknown` when not determinable).
    pub exclusion_reasons: BTreeMap<String, u64>,
    /// Origin body bytes of completed eligible responses.
    pub origin_bytes: Bytes,
    /// Direct-routed traffic summary (routed counters only).
    pub direct: TrafficCounters,
    /// Tunnelled traffic summary (CONNECT splices and approved tunnels).
    pub tunnelled: TrafficCounters,
}

/// PXY-003 metrics over `range` (`now` closes an open end).
pub fn proxy_metrics(
    store: &Store,
    range: TimeRange,
    now: UtcTimestamp,
) -> TelemetryResult<ProxyWindowStats> {
    let range = TimeRange {
        from: range.from.or(Some(UtcTimestamp::EPOCH)),
        to: range.to.or(Some(now)),
    };
    let w = proxy_where(&ProxyFilter {
        range,
        ..Default::default()
    });
    let q = format!(
        "SELECT treatment, method, result, status, count(*), total(bytes_to_client), total(bytes_from_origin) \
         FROM proxy_tx WHERE {} GROUP BY 1, 2, 3, 4",
        w.sql()
    );
    let q_reasons = format!(
        "SELECT coalesce(reason, 'unknown'), count(*) FROM proxy_tx WHERE {} AND result = 'excluded' GROUP BY 1",
        w.sql()
    );
    let mut m = CacheMetrics {
        window_start: range.from.unwrap_or(UtcTimestamp::EPOCH),
        window_end: range.to.unwrap_or(now),
        ..Default::default()
    };
    let mut out = ProxyWindowStats {
        range,
        cache: m.report(),
        requests: 0,
        by_result: BTreeMap::new(),
        exclusion_reasons: BTreeMap::new(),
        origin_bytes: Bytes::ZERO,
        direct: TrafficCounters::default(),
        tunnelled: TrafficCounters::default(),
    };
    let tunnel_name = enum_name(&FlowTreatment::ApprovedTunnel);
    let mut eligible_bytes = 0u64;
    let mut hit_bytes = 0u64;
    let mut origin = 0u64;
    let mut tunnel_bytes = 0u64;
    each_partition(store, &range, |_, c| {
        let mut stmt = c.prepare(&q)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(w.params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, f64>(5)?,
                r.get::<_, f64>(6)?,
            ))
        })?;
        for row in rows {
            let (treatment, method, result, status, n, to_client, from_origin) = row?;
            let n = as_u64(n);
            out.requests += n;
            add(&mut out.by_result, result.clone(), n);
            let is_tunnel = result == "tunnel" || treatment == tunnel_name;
            if is_tunnel {
                m.tunnel_requests += n;
                tunnel_bytes += f2u(to_client);
                continue;
            }
            if result == "revalidated_hit" || result == "revalidated_miss" {
                m.revalidations += n;
            }
            let treat_ok = treatment == enum_name(&FlowTreatment::TransparentInterception)
                || treatment == enum_name(&FlowTreatment::ExplicitInterception);
            let method_ok =
                method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");
            let completed = matches!(
                result.as_str(),
                "hit" | "miss" | "revalidated_hit" | "revalidated_miss"
            );
            let status_ok = u16::try_from(status).is_ok_and(|s| CACHEABLE_STATUSES.contains(&s));
            if treat_ok && method_ok && completed && status_ok {
                m.eligible_completed += n;
                eligible_bytes += f2u(to_client);
                origin += f2u(from_origin);
                if result == "hit" || result == "revalidated_hit" {
                    m.hits_completed += n;
                    hit_bytes += f2u(to_client);
                }
            }
        }
        let mut stmt = c.prepare(&q_reasons)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(w.params.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (k, n) = row?;
            add(
                &mut out.exclusion_reasons,
                crate::redact::redact_text(&k),
                as_u64(n),
            );
        }
        Ok(())
    })?;
    m.eligible_bytes = Bytes(eligible_bytes);
    m.hit_bytes = Bytes(hit_bytes);
    out.origin_bytes = Bytes(origin);
    out.cache = m.report();
    let direct = enum_name(&FlowTreatment::DirectRoute);
    let bytes_m = metric_sums(store, &range, TRAFFIC_BYTES)?;
    let packets_m = metric_sums(store, &range, TRAFFIC_PACKETS)?;
    let flows_m = metric_sums(store, &range, TRAFFIC_FLOWS)?;
    let routed = |t: &str| TrafficCounters {
        bytes: Bytes(bytes_m.get(t).copied().map(f2u).unwrap_or(0)),
        packets: packets_m.get(t).copied().map(f2u).unwrap_or(0),
        flows: flows_m.get(t).copied().map(f2u).unwrap_or(0),
        requests: 0,
    };
    out.direct = routed(&direct);
    let mut t = routed(&tunnel_name);
    t.requests = m.tunnel_requests;
    t.bytes = Bytes(t.bytes.get().max(tunnel_bytes));
    out.tunnelled = t;
    Ok(out)
}

/// [`proxy_metrics`] for several trailing windows ending at `now`
/// (e.g. 5 min, 1 h, 24 h).
pub fn proxy_metrics_windows(
    store: &Store,
    now: UtcTimestamp,
    windows: &[Duration],
) -> TelemetryResult<Vec<ProxyWindowStats>> {
    windows
        .iter()
        .map(|d| {
            let ms = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
            proxy_metrics(
                store,
                TimeRange::new(UtcTimestamp(now.as_millis().saturating_sub(ms)), now),
                now,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TelemetryRecord;
    use crate::model::tests::{metric, proxy, security};
    use crate::store::tests::{DAY1, rec};
    use vop_domain::events::{MetricUnit, ProxyResult};
    use vop_domain::security::{Action, EventCategory, InspectionOutcome, Severity};

    fn routed(name: &str, t: FlowTreatment, ts: i64, v: f64) -> TelemetryRecord {
        let mut m = metric(name, ts, Some(v));
        m.unit = MetricUnit::Count;
        m.labels.insert(TREATMENT_LABEL.into(), enum_name(&t));
        TelemetryRecord::Metric(m)
    }

    #[test]
    fn incomplete_malware_scans_are_not_detections() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let outcomes = [
            InspectionOutcome::ScanError {
                detail: "timeout".into(),
            },
            InspectionOutcome::Uninspectable {
                reason: "encrypted archive".into(),
            },
            InspectionOutcome::LimitExceededKnown,
            InspectionOutcome::Quarantined,
        ];
        let b: Vec<_> = outcomes
            .into_iter()
            .enumerate()
            .map(|(i, o)| {
                let mut e = security(&format!("clamav:{i}"), DAY1 + i as i64);
                e.category = EventCategory::Malware;
                e.action = Action::Blocked;
                e.outcome = o;
                rec(TelemetryRecord::Security(e))
            })
            .collect();
        store.write_batch(&b).expect("w");
        let s = filtering_stats(
            &store,
            &EventFilter::default(),
            10,
            UtcTimestamp(DAY1 + 86_400_000),
        )
        .expect("stats");
        assert_eq!(s.incomplete_scans, 3);
        assert_eq!(
            s.malware_detections, 1,
            "only the quarantine is a detection, not the incomplete scans"
        );
    }

    #[test]
    fn failure_fallback_blocks_count_fail_closed_pf_blocks() {
        use vop_domain::security::{Component, RuleRef};
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let pf = |i: i64, action: Action, msg: Option<&str>| {
            let mut e = security(&format!("pf:{i}"), DAY1 + i * 1000);
            e.component = Component::Firewall;
            e.category = EventCategory::Firewall;
            e.action = action;
            e.outcome = InspectionOutcome::NotApplicable;
            e.treatment = Some(FlowTreatment::TransparentInterception);
            e.rule = Some(RuleRef {
                source: "pf".into(),
                sid: 40,
                rev: 0,
                msg: msg.map(str::to_owned),
                classtype: None,
            });
            rec(TelemetryRecord::Security(e))
        };
        let b = vec![
            pf(1, Action::Blocked, Some("vop:prx:inspect-down:lan:inet")),
            pf(2, Action::Blocked, Some("vop:prx:inspect-down:opt2:inet6")),
            pf(3, Action::Allowed, Some("vop:prx:inspect-down:lan:inet")),
            pf(4, Action::Blocked, Some("vop:iso:opt2")),
            pf(5, Action::Blocked, Some("inspect-down")),
            pf(6, Action::Blocked, None),
        ];
        store.write_batch(&b).expect("w");
        let now = UtcTimestamp(DAY1 + 86_400_000);
        let s = filtering_stats(&store, &EventFilter::default(), 10, now).expect("stats");
        assert_eq!(s.stats.blocks, 5);
        assert_eq!(s.stats.failure_fallback_blocks, 2);
        // The event filter applies (here: a window holding only pf:2).
        let mut f = EventFilter::default();
        f.range.from = Some(UtcTimestamp(DAY1 + 1500));
        f.range.to = Some(UtcTimestamp(DAY1 + 2500));
        let s = filtering_stats(&store, &f, 10, now).expect("stats");
        assert_eq!(s.stats.failure_fallback_blocks, 1);
    }

    #[test]
    fn flt002_counters_are_separate_per_treatment() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let mut b = Vec::new();
        let mk = |i: i64,
                  action: Action,
                  cat: EventCategory,
                  outcome: InspectionOutcome,
                  t: Option<FlowTreatment>| {
            let mut e = security(&format!("s:{i}"), DAY1 + i * 1000);
            e.action = action;
            e.category = cat;
            e.outcome = outcome;
            e.treatment = t;
            e.src = Some(format!("10.0.0.{}:1", i % 2).parse().expect("sa"));
            rec(TelemetryRecord::Security(e))
        };
        b.push(mk(
            1,
            Action::Alerted,
            EventCategory::RoutedIds,
            InspectionOutcome::Alerted { sid: 1, rev: 1 },
            Some(FlowTreatment::DirectRoute),
        ));
        b.push(mk(
            2,
            Action::Alerted,
            EventCategory::RoutedIds,
            InspectionOutcome::Alerted { sid: 1, rev: 1 },
            Some(FlowTreatment::DirectRoute),
        ));
        b.push(mk(
            3,
            Action::Terminated,
            EventCategory::PayloadIds,
            InspectionOutcome::IpsBlocked { sid: 2, rev: 1 },
            Some(FlowTreatment::TransparentInterception),
        ));
        b.push(mk(
            4,
            Action::Quarantined,
            EventCategory::Malware,
            InspectionOutcome::MalwareDetected {
                name: "Eicar".into(),
            },
            Some(FlowTreatment::TransparentInterception),
        ));
        b.push(mk(
            5,
            Action::Blocked,
            EventCategory::TlsLimitation,
            InspectionOutcome::Uninspectable {
                reason: "zstd".into(),
            },
            None,
        ));
        b.push(mk(
            7,
            Action::Blocked,
            EventCategory::RoutedIds,
            InspectionOutcome::IpsBlocked { sid: 3, rev: 1 },
            Some(FlowTreatment::FailureFallback),
        ));
        b.push(mk(
            6,
            Action::Excepted,
            EventCategory::PolicyException,
            InspectionOutcome::NotApplicable,
            Some(FlowTreatment::ApprovedTunnel),
        ));
        for i in 0..4 {
            let mut p = proxy(&format!("t{i}"), DAY1 + i * 1000);
            p.bytes_to_client = Bytes(100);
            if i == 3 {
                p.treatment = FlowTreatment::ExplicitInterception;
            }
            b.push(rec(TelemetryRecord::Proxy(p)));
        }
        b.push(rec(routed(
            TRAFFIC_BYTES,
            FlowTreatment::DirectRoute,
            DAY1 + 1000,
            5000.0,
        )));
        b.push(rec(routed(
            TRAFFIC_PACKETS,
            FlowTreatment::DirectRoute,
            DAY1 + 1000,
            40.0,
        )));
        b.push(rec(routed(
            TRAFFIC_FLOWS,
            FlowTreatment::DirectRoute,
            DAY1 + 1000,
            3.0,
        )));
        b.push(rec(routed(
            TRAFFIC_FLOWS,
            FlowTreatment::DirectRoute,
            DAY1 + 2000,
            2.0,
        )));
        b.push(rec(routed(
            TRAFFIC_PACKETS,
            FlowTreatment::FailureFallback,
            DAY1 + 2000,
            7.0,
        )));
        store.write_batch(&b).expect("w");
        let now = UtcTimestamp(DAY1 + 86_400_000);
        let s = filtering_stats(&store, &EventFilter::default(), 10, now).expect("stats");
        assert_eq!(s.events, 7);
        assert_eq!(s.stats.alerts, 2);
        assert_eq!(
            s.stats.blocks, 4,
            "terminated + quarantined + 2 blocked; alerts are not blocks"
        );
        assert_eq!(
            s.stats.failure_fallback_blocks, 0,
            "an IDS block of fallback traffic is not a block by the failure policy"
        );
        assert_eq!(s.malware_detections, 1);
        assert_eq!(s.incomplete_scans, 1);
        assert_eq!(s.exceptions, 1);
        assert_eq!(s.stats.enrolled.requests, 4);
        assert_eq!(s.stats.enrolled.bytes, Bytes(400));
        assert_eq!(
            s.stats.direct,
            TrafficCounters {
                bytes: Bytes(5000),
                packets: 40,
                flows: 5,
                requests: 0
            }
        );
        assert_eq!(s.stats.failure_fallback.packets, 7);
        assert_eq!(s.stats.excluded, TrafficCounters::default());
        assert!(s.unavailable.contains(&"direct_route.requests".to_owned()));
        assert!(s.unavailable.contains(&"approved_tunnel.bytes".to_owned()));
        assert!(
            s.unavailable
                .contains(&"transparent_interception.packets".to_owned())
        );
        assert!(!s.unavailable.contains(&"direct_route.flows".to_owned()));
        assert_eq!(s.events_by_treatment["unknown"], 1);
        assert_eq!(
            s.stats.top_rules[0],
            CountRow {
                key: "et-open:2000001:2".into(),
                count: 7
            }
        );
        assert_eq!(s.stats.top_clients.len(), 2);
        assert_eq!(
            s.stats.top_categories[0],
            CountRow {
                key: "routed_ids".into(),
                count: 3
            }
        );
        assert_eq!(s.stats.to, now);
        // Filters apply: severity and treatment.
        let f = EventFilter {
            treatment: Some(FlowTreatment::DirectRoute),
            min_severity: Some(Severity::Medium),
            ..Default::default()
        };
        let s = filtering_stats(&store, &f, 1, now).expect("stats");
        assert_eq!(s.events, 2);
        assert_eq!(s.per_treatment.len(), 1);
        assert_eq!(s.stats.top_rules.len(), 1);
        assert_eq!(s.stats.enrolled, TrafficCounters::default());
    }

    #[test]
    fn pxy003_ratios_and_denominators() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let now = UtcTimestamp(DAY1 + 3_600_000);
        let empty = proxy_metrics(&store, TimeRange::default(), now).expect("m");
        assert_eq!(
            empty.cache.request_hit_ratio, None,
            "zero denominator is unavailable, not 0 %"
        );
        assert_eq!(empty.cache.byte_hit_ratio, None);
        let mut b = Vec::new();
        let mut i = 0;
        let mut push = |result: ProxyResult,
                        method: &str,
                        status: u16,
                        bytes: u64,
                        t: FlowTreatment,
                        reason: Option<&str>| {
            i += 1;
            let mut p = proxy(&format!("t{i}"), DAY1 + i * 1000);
            p.result = result;
            p.method = method.into();
            p.status = status;
            p.bytes_to_client = Bytes(bytes);
            p.bytes_from_origin = Bytes(if matches!(result, ProxyResult::Hit) {
                0
            } else {
                bytes
            });
            p.treatment = t;
            p.reason = reason.map(str::to_owned);
            b.push(rec(TelemetryRecord::Proxy(p)));
        };
        let tr = FlowTreatment::TransparentInterception;
        push(ProxyResult::Hit, "GET", 200, 1000, tr, None);
        push(ProxyResult::RevalidatedHit, "GET", 304, 0, tr, None);
        push(ProxyResult::Miss, "GET", 200, 3000, tr, None);
        push(ProxyResult::RevalidatedMiss, "HEAD", 200, 0, tr, None);
        push(ProxyResult::Miss, "POST", 200, 500, tr, None);
        push(ProxyResult::Miss, "GET", 500, 10, tr, None);
        push(ProxyResult::Excluded, "GET", 200, 10, tr, Some("cookie"));
        push(ProxyResult::Excluded, "GET", 200, 10, tr, None);
        push(
            ProxyResult::Tunnel,
            "CONNECT",
            200,
            9000,
            FlowTreatment::ApprovedTunnel,
            None,
        );
        push(ProxyResult::Rejected, "GET", 403, 0, tr, None);
        b.push(rec(routed(
            TRAFFIC_BYTES,
            FlowTreatment::DirectRoute,
            DAY1 + 5000,
            777.0,
        )));
        store.write_batch(&b).expect("w");
        let m = proxy_metrics(&store, TimeRange::default(), now).expect("m");
        let c = &m.cache.metrics;
        assert_eq!(c.eligible_completed, 4);
        assert_eq!(c.hits_completed, 2);
        assert_eq!(m.cache.request_hit_ratio, Some(0.5));
        assert_eq!(c.eligible_bytes, Bytes(4000));
        assert_eq!(c.hit_bytes, Bytes(1000));
        assert_eq!(m.cache.byte_hit_ratio, Some(0.25));
        assert_eq!(m.cache.savings_estimate, Bytes(1000));
        assert_eq!(c.revalidations, 2);
        assert_eq!(c.tunnel_requests, 1);
        assert_eq!(m.requests, 10);
        assert_eq!(m.by_result["excluded"], 2);
        assert_eq!(m.exclusion_reasons["cookie"], 1);
        assert_eq!(m.exclusion_reasons["unknown"], 1);
        assert_eq!(m.tunnelled.requests, 1);
        assert_eq!(m.tunnelled.bytes, Bytes(9000));
        assert_eq!(m.direct.bytes, Bytes(777));
        assert_eq!(m.origin_bytes, Bytes(3000));
        let ws = proxy_metrics_windows(
            &store,
            now,
            &[Duration::from_secs(5), Duration::from_secs(3600)],
        )
        .expect("w");
        assert_eq!(ws.len(), 2);
        assert_eq!(ws[0].requests, 0);
        assert_eq!(ws[1].requests, 10);
    }
}
