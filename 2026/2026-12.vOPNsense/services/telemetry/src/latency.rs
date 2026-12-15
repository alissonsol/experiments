//! Requirements: LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427e7bc9-0cba-4c40-8902-a88ac103f813
//!
//! Freshness tracking: a fixed-bucket histogram of the delay between a
//! record's source timestamp and the moment the controller ingested it.
//! The summary reports p50/p99 (bucket upper bounds), and the fractions
//! delivered within 10 s and 60 s, which map directly to the LOG-003 /
//! AT-23 objectives (≥ 99 % within 10 s, 100 % within 60 s). Negative
//! delays (guest clock ahead of the host) are counted separately as skew
//! and treated as zero.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::model::RecordKind;

/// Bucket upper bounds in milliseconds; a final overflow bucket follows.
pub const BUCKETS_MS: [i64; 12] = [
    50, 100, 250, 500, 1_000, 2_000, 3_000, 5_000, 10_000, 30_000, 60_000, 300_000,
];

/// LOG-003 first objective (ms).
pub const TARGET_10S_MS: i64 = 10_000;
/// LOG-003 reconciliation objective (ms).
pub const TARGET_60S_MS: i64 = 60_000;

/// Latency histogram.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LatencyHistogram {
    counts: [u64; BUCKETS_MS.len() + 1],
    count: u64,
    sum_ms: u128,
    max_ms: i64,
    skewed: u64,
    within_10s: u64,
    within_60s: u64,
}

/// Snapshot of a [`LatencyHistogram`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    /// Samples.
    pub count: u64,
    /// Mean delay (ms); `None` without samples.
    pub mean_ms: Option<f64>,
    /// Maximum delay (ms).
    pub max_ms: Option<i64>,
    /// Median, as the upper bound of its bucket (ms).
    pub p50_ms: Option<i64>,
    /// 99th percentile, as the upper bound of its bucket (ms; the observed
    /// maximum for the overflow bucket).
    pub p99_ms: Option<i64>,
    /// Fraction delivered within 10 s.
    pub within_10s: Option<f64>,
    /// Fraction delivered within 60 s.
    pub within_60s: Option<f64>,
    /// Samples with a negative delay (source clock ahead).
    pub skewed: u64,
    /// Bucket counts, keyed by upper bound in ms (`-1` = overflow).
    pub buckets: BTreeMap<i64, u64>,
}

impl LatencyHistogram {
    /// Records one delay.
    pub fn record(&mut self, delay_ms: i64) {
        let d = if delay_ms < 0 {
            self.skewed += 1;
            0
        } else {
            delay_ms
        };
        let idx = BUCKETS_MS
            .iter()
            .position(|b| d <= *b)
            .unwrap_or(BUCKETS_MS.len());
        self.counts[idx] += 1;
        self.count += 1;
        self.sum_ms += d as u128;
        self.max_ms = self.max_ms.max(d);
        if d <= TARGET_10S_MS {
            self.within_10s += 1;
        }
        if d <= TARGET_60S_MS {
            self.within_60s += 1;
        }
    }

    /// Number of samples.
    pub fn count(&self) -> u64 {
        self.count
    }

    fn quantile(&self, q: f64) -> Option<i64> {
        if self.count == 0 {
            return None;
        }
        let rank = ((self.count as f64) * q).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (i, c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                return Some(
                    BUCKETS_MS
                        .get(i)
                        .copied()
                        .unwrap_or(self.max_ms)
                        .min(self.max_ms),
                );
            }
        }
        Some(self.max_ms)
    }

    /// Summary.
    pub fn summary(&self) -> LatencySummary {
        let n = self.count;
        let frac = |x: u64| (n > 0).then(|| x as f64 / n as f64);
        let mut buckets = BTreeMap::new();
        for (i, c) in self.counts.iter().enumerate() {
            buckets.insert(BUCKETS_MS.get(i).copied().unwrap_or(-1), *c);
        }
        LatencySummary {
            count: n,
            mean_ms: (n > 0).then(|| self.sum_ms as f64 / n as f64),
            max_ms: (n > 0).then_some(self.max_ms),
            p50_ms: self.quantile(0.50),
            p99_ms: self.quantile(0.99),
            within_10s: frac(self.within_10s),
            within_60s: frac(self.within_60s),
            skewed: self.skewed,
            buckets,
        }
    }
}

/// Histograms overall and per record kind.
#[derive(Debug, Clone, Default)]
pub struct FreshnessTracker {
    all: LatencyHistogram,
    by_kind: BTreeMap<RecordKind, LatencyHistogram>,
}

/// Snapshot of a [`FreshnessTracker`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FreshnessReport {
    /// All records.
    pub all: LatencySummary,
    /// Per record kind.
    pub by_kind: BTreeMap<RecordKind, LatencySummary>,
}

impl FreshnessTracker {
    /// Records a delay for a kind.
    pub fn record(&mut self, kind: RecordKind, delay_ms: i64) {
        self.all.record(delay_ms);
        self.by_kind.entry(kind).or_default().record(delay_ms);
    }

    /// Report.
    pub fn report(&self) -> FreshnessReport {
        FreshnessReport {
            all: self.all.summary(),
            by_kind: self
                .by_kind
                .iter()
                .map(|(k, h)| (*k, h.summary()))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_summary_is_unavailable() {
        let s = LatencyHistogram::default().summary();
        assert_eq!(s.count, 0);
        assert!(
            s.p99_ms.is_none()
                && s.mean_ms.is_none()
                && s.within_10s.is_none()
                && s.max_ms.is_none()
        );
    }

    #[test]
    fn percentiles_and_targets() {
        let mut h = LatencyHistogram::default();
        // 98 fast, 1 at 8 s, 1 at 45 s: 99 % within 10 s, 100 % within 60 s.
        for _ in 0..98 {
            h.record(120);
        }
        h.record(8_000);
        h.record(45_000);
        let s = h.summary();
        assert_eq!(s.count, 100);
        assert_eq!(s.p50_ms, Some(250));
        assert_eq!(s.p99_ms, Some(10_000));
        assert_eq!(s.within_10s, Some(0.99));
        assert_eq!(s.within_60s, Some(1.0));
        assert_eq!(s.max_ms, Some(45_000));
        assert_eq!(s.buckets[&250], 98);
        let mean = s.mean_ms.expect("mean");
        assert!((mean - (98.0 * 120.0 + 8_000.0 + 45_000.0) / 100.0).abs() < 1e-9);
        assert_eq!(h.count(), 100);
    }

    #[test]
    fn skew_and_overflow() {
        let mut h = LatencyHistogram::default();
        h.record(-500);
        h.record(400_000);
        let s = h.summary();
        assert_eq!(s.skewed, 1);
        assert_eq!(s.buckets[&-1], 1);
        assert_eq!(s.buckets[&50], 1);
        assert_eq!(s.p99_ms, Some(400_000));
        assert_eq!(s.p50_ms, Some(50));
        assert_eq!(s.within_60s, Some(0.5));
        let mut one = LatencyHistogram::default();
        one.record(30);
        assert_eq!(
            one.summary().p99_ms,
            Some(30),
            "never above the observed maximum"
        );
    }

    #[test]
    fn tracker_by_kind() {
        let mut t = FreshnessTracker::default();
        t.record(RecordKind::Security, 100);
        t.record(RecordKind::Proxy, 2_500);
        let r = t.report();
        assert_eq!(r.all.count, 2);
        assert_eq!(r.by_kind[&RecordKind::Proxy].p99_ms, Some(2_500));
        assert_eq!(r.by_kind.len(), 2);
    }
}
