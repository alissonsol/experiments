//! Requirements: PXY-003, CACHE-001, CACHE-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4291282c-7cab-4b35-af9f-e7ccd99a2b3d
//!
//! Cache metrics from the `logformat vop` access log (design 18.5):
//!
//! * request hit ratio = completed cache-served requests / completed
//!   eligible requests, where cache-served = `TCP_HIT`, `TCP_MEM_HIT`, ...,
//!   and `TCP_REFRESH_UNMODIFIED` (served from cache after validation);
//! * byte hit ratio = body bytes served from cache / body bytes of
//!   completed eligible responses;
//! * eligible = method `GET`/`HEAD`, cacheable status, not denied by the
//!   privacy ACLs (the exclusion is supplied by the caller from icapd or
//!   the eligibility predicate), completed;
//! * revalidations (`TCP_REFRESH_*`) are also counted separately;
//! * tunnels (`CONNECT` splice) go to a separate bucket and never enter a
//!   denominator; bumped `CONNECT` setup records are ignored;
//! * the bandwidth saving is the hit body bytes, labelled an estimate;
//! * a zero denominator yields `None` ("unavailable");
//! * a record without a logged body byte count counts in the request
//!   ratio and in `bytes_unknown`, never as 0 bytes in the byte ratio.

use crate::access_log::{AccessClass, AccessRecord};
use crate::eligibility::{ExclusionReason, HEURISTIC_STATUSES, method_cacheable};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vop_domain::cache::{CacheMetrics, CacheMetricsReport};
use vop_domain::units::{Bytes, UtcTimestamp};

/// Label shown next to the savings figure (PXY-003).
pub const SAVINGS_LABEL: &str =
    "estimate (cache-served body bytes; not measured against origin bytes)";

/// Statuses counted in the eligible denominator: the heuristically
/// cacheable statuses plus `304` (a validation answered from cache).
pub fn status_counts_as_eligible(status: u16) -> bool {
    status == 304 || HEURISTIC_STATUSES.contains(&status)
}

/// Traffic outside the cache denominators, labelled separately.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSummary {
    /// Spliced/tunneled `CONNECT` requests (undecrypted).
    pub tunnel_requests: u64,
    /// Bytes sent to clients through tunnels.
    pub tunnel_bytes: Bytes,
    /// Misses among eligible requests.
    pub eligible_misses: u64,
    /// Revalidations served from cache.
    pub revalidated_hits: u64,
    /// Revalidations that fetched new content.
    pub revalidated_misses: u64,
    /// Denied requests.
    pub denied: u64,
    /// Errors.
    pub errors: u64,
    /// Incomplete (aborted/timed out) transfers.
    pub incomplete: u64,
    /// Completed eligible requests whose body byte count was not logged
    /// (`-`): counted in the request ratio, left out of both sides of the
    /// byte ratio rather than counted as 0 bytes.
    pub bytes_unknown: u64,
    /// Completed requests excluded from the denominators, by reason.
    pub excluded: BTreeMap<String, u64>,
}

/// What the GUI shows for the proxy metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsView {
    /// Counters with derived ratios (denominators included).
    pub report: CacheMetricsReport,
    /// Label of the savings figure.
    pub savings_label: String,
    /// Separately labelled traffic.
    pub traffic: TrafficSummary,
}

/// Accumulates metrics over a window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MetricsAccumulator {
    m: CacheMetrics,
    traffic: TrafficSummary,
    seen_any: bool,
}

impl MetricsAccumulator {
    /// New window starting at `start`.
    pub fn new(start: UtcTimestamp) -> Self {
        MetricsAccumulator {
            m: CacheMetrics {
                window_start: start,
                window_end: start,
                ..CacheMetrics::default()
            },
            traffic: TrafficSummary::default(),
            seen_any: false,
        }
    }

    fn bump_window(&mut self, ts: UtcTimestamp) {
        if !self.seen_any && self.m.window_start == UtcTimestamp::EPOCH {
            self.m.window_start = ts;
        }
        self.seen_any = true;
        if ts > self.m.window_end {
            self.m.window_end = ts;
        }
    }

    /// Observes one access record. `exclusion` is the privacy/policy
    /// exclusion determined for this transaction, if any.
    pub fn observe_access(&mut self, rec: &AccessRecord, exclusion: Option<ExclusionReason>) {
        self.bump_window(rec.ts);
        let class = rec.class();
        match class {
            AccessClass::ConnectSetup => return,
            AccessClass::Tunnel => {
                self.m.tunnel_requests += 1;
                self.traffic.tunnel_requests += 1;
                self.traffic.tunnel_bytes = self
                    .traffic
                    .tunnel_bytes
                    .saturating_add(Bytes(rec.reply_size));
                return;
            }
            AccessClass::Denied => {
                self.traffic.denied += 1;
                return;
            }
            AccessClass::Error => {
                self.traffic.errors += 1;
                return;
            }
            AccessClass::Incomplete => {
                self.traffic.incomplete += 1;
                return;
            }
            _ => {}
        }
        if class.is_revalidation() {
            self.m.revalidations += 1;
            if class.served_from_cache() {
                self.traffic.revalidated_hits += 1;
            } else {
                self.traffic.revalidated_misses += 1;
            }
        }
        if !rec.completed() {
            self.traffic.incomplete += 1;
            return;
        }
        let reason = exclusion.or_else(|| {
            if !method_cacheable(&rec.method) {
                Some(ExclusionReason::Method)
            } else if !status_counts_as_eligible(rec.status) {
                Some(ExclusionReason::Status)
            } else {
                None
            }
        });
        if let Some(r) = reason {
            *self.traffic.excluded.entry(format!("{r:?}")).or_insert(0) += 1;
            return;
        }
        self.m.eligible_completed += 1;
        let hit = class.served_from_cache();
        if hit {
            self.m.hits_completed += 1;
        } else {
            self.traffic.eligible_misses += 1;
        }
        match rec.body_to_client {
            Some(b) => {
                self.m.eligible_bytes = self.m.eligible_bytes.saturating_add(Bytes(b));
                if hit {
                    self.m.hit_bytes = self.m.hit_bytes.saturating_add(Bytes(b));
                }
            }
            None => self.traffic.bytes_unknown += 1,
        }
    }

    /// Records an eviction or removal of a resident object.
    pub fn observe_eviction(&mut self, size: Bytes) {
        self.m.evictions += 1;
        self.m.reclaimed_bytes = self.m.reclaimed_bytes.saturating_add(size);
    }

    /// Sets the verified resident totals (from the inventory).
    pub fn set_resident(&mut self, objects: u64, bytes: Bytes) {
        self.m.resident_objects = objects;
        self.m.resident_bytes = bytes;
    }

    /// Raw counters.
    pub fn metrics(&self) -> &CacheMetrics {
        &self.m
    }

    /// Counters, ratios and the labelled traffic summary.
    pub fn view(&self) -> MetricsView {
        MetricsView {
            report: self.m.report(),
            savings_label: SAVINGS_LABEL.to_owned(),
            traffic: self.traffic.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_log::tests::sample_records;

    #[test]
    fn zero_denominators_are_unavailable() {
        let a = MetricsAccumulator::new(UtcTimestamp(5));
        let v = a.view();
        assert_eq!(v.report.request_hit_ratio, None);
        assert_eq!(v.report.byte_hit_ratio, None);
        assert!(v.savings_label.starts_with("estimate"));
        let j = serde_json::to_value(&v).expect("json");
        assert!(j["report"]["request_hit_ratio"].is_null());
        assert_eq!(a.metrics().window_start, UtcTimestamp(5));
    }

    #[test]
    fn sample_log_metrics() {
        let mut a = MetricsAccumulator::default();
        for r in sample_records() {
            a.observe_access(&r, None);
        }
        let m = a.metrics().clone();
        // Eligible completed: miss(1), hit(2), mem hit(3), refresh unmod(4),
        // refresh mod(5), miss 206(6), hit 206(11), ims hit 304(14),
        // client refresh miss(15) = 9. POST(13) excluded by method.
        assert_eq!(m.eligible_completed, 9);
        assert_eq!(m.hits_completed, 5);
        assert_eq!(m.revalidations, 2);
        assert_eq!(m.tunnel_requests, 1);
        let hit_bytes = 1_048_576 + 12 + 5242 + 1000;
        assert_eq!(m.hit_bytes, Bytes(hit_bytes));
        let eligible_bytes = hit_bytes + 1_048_576 + 8600 + 1024 + 1_048_576;
        assert_eq!(m.eligible_bytes, Bytes(eligible_bytes));
        assert_eq!(m.window_start, UtcTimestamp::from_millis(1_765_584_000_123));
        assert_eq!(m.window_end, UtcTimestamp::from_millis(1_765_584_073_000));
        let v = a.view();
        assert_eq!(v.report.request_hit_ratio, Some(5.0 / 9.0));
        assert_eq!(
            v.report.byte_hit_ratio,
            Some(hit_bytes as f64 / eligible_bytes as f64)
        );
        assert_eq!(v.report.savings_estimate, Bytes(hit_bytes));
        let t = v.traffic;
        assert_eq!(t.tunnel_requests, 1);
        assert_eq!(t.tunnel_bytes, Bytes(88_000));
        assert_eq!((t.denied, t.errors, t.incomplete), (1, 1, 1));
        assert_eq!((t.revalidated_hits, t.revalidated_misses), (1, 1));
        assert_eq!(t.eligible_misses, 4);
        assert_eq!(t.excluded.get("Method"), Some(&1));
    }

    #[test]
    fn exclusions_status_evictions_resident() {
        let recs = sample_records();
        let mut a = MetricsAccumulator::new(UtcTimestamp::EPOCH);
        a.observe_access(&recs[0], Some(ExclusionReason::Cookie));
        assert_eq!(a.metrics().eligible_completed, 0);
        assert_eq!(a.view().traffic.excluded.get("Cookie"), Some(&1));
        let mut r = recs[0].clone();
        r.status = 302;
        a.observe_access(&r, None);
        assert_eq!(a.view().traffic.excluded.get("Status"), Some(&1));
        // A revalidation without a status is incomplete, not eligible.
        let mut r = recs[3].clone();
        r.status = 0;
        a.observe_access(&r, None);
        assert_eq!(a.view().traffic.incomplete, 1);
        assert_eq!(a.metrics().revalidations, 1);
        a.observe_eviction(Bytes(100));
        a.observe_eviction(Bytes(50));
        a.set_resident(3, Bytes(999));
        let m = a.metrics();
        assert_eq!((m.evictions, m.reclaimed_bytes), (2, Bytes(150)));
        assert_eq!((m.resident_objects, m.resident_bytes), (3, Bytes(999)));
        assert!(
            status_counts_as_eligible(304)
                && status_counts_as_eligible(200)
                && !status_counts_as_eligible(500)
        );
        // Body size unknown: counted for requests, kept out of the byte
        // ratio (not added as 0 to numerator and denominator).
        let mut r = recs[1].clone();
        r.body_to_client = None;
        let mut b = MetricsAccumulator::default();
        b.observe_access(&r, None);
        assert_eq!(b.metrics().hits_completed, 1);
        assert_eq!(b.view().traffic.bytes_unknown, 1);
        assert_eq!(b.view().report.byte_hit_ratio, None);
        // A known miss next to an unknown hit: the ratio covers known bytes only.
        let mut miss = recs[0].clone();
        miss.body_to_client = Some(1000);
        b.observe_access(&miss, None);
        assert_eq!(b.view().report.byte_hit_ratio, Some(0.0));
        assert_eq!(b.metrics().eligible_bytes, Bytes(1000));
        assert_eq!(b.view().report.request_hit_ratio, Some(0.5));
    }
}
