//! Requirements: TEST-P05, PERF-001, PERF-003, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c574eb-da16-43a5-b604-6caaf88879d1
//!
//! Exact TEST-P05 goodput arithmetic as pure functions.
//!
//! * goodput = 8 x unique, correct body bytes delivered inside the measured
//!   window / window length (300 s for a conformant trial);
//! * only responses that completed and were verified (status, length and
//!   SHA-256) count; failed, truncated or unverified responses count zero;
//! * a response spanning the end of the window counts only its in-window
//!   bytes, and only after it completed and verified;
//! * bytes delivered during warm-up (before the window) never count;
//! * each response is counted once (records with a repeated id are ignored)
//!   and never for more bytes than its verified body length (duplicates);
//! * the pass decision compares one trial with 1,000,000,000 bit/s using
//!   exact integer arithmetic; there is no averaging across trials.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Measured window length required by TEST-P01..P05.
pub const MEASURED_SECONDS: u64 = 300;
/// Minimum warm-up preceding the measured window.
pub const WARMUP_SECONDS: u64 = 30;
/// PERF-001 target, payload bits per second.
pub const TARGET_BITS_PER_SECOND: u64 = 1_000_000_000;
/// Independent trials required per matrix cell.
pub const REQUIRED_TRIALS: u32 = 3;
/// Concurrent flows required by the workload.
pub const REQUIRED_FLOWS: usize = 8;
/// TEST-P02..P04 object size (32 MiB).
pub const OBJECT_SIZE: u64 = 33_554_432;

const NS_PER_SEC: u64 = 1_000_000_000;

/// Overall result category (QUAL-003): only `Pass` is a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Requirement demonstrated.
    Pass,
    /// Not demonstrated (missing, invalid or non-conformant evidence).
    Blocked,
    /// Requirement not met (dominates when verdicts are combined).
    Fail,
}

/// A verdict with the reasons behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Judgement {
    /// Verdict.
    pub verdict: Verdict,
    /// Human-readable reasons (empty for a clean pass).
    pub reasons: Vec<String>,
}

impl Judgement {
    /// A pass without remarks.
    pub fn pass() -> Self {
        Self {
            verdict: Verdict::Pass,
            reasons: Vec::new(),
        }
    }

    /// A verdict with one reason.
    pub fn with(verdict: Verdict, reason: impl Into<String>) -> Self {
        Self {
            verdict,
            reasons: vec![reason.into()],
        }
    }
}

/// Measured interval `[start_ns, end_ns)` in nanoseconds since trial start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    /// Window start (end of warm-up).
    pub start_ns: u64,
    /// Window end (exclusive).
    pub end_ns: u64,
}

impl Window {
    /// Window after `warmup_s` seconds lasting `measured_s` seconds.
    pub fn from_secs(warmup_s: u64, measured_s: u64) -> Self {
        let start_ns = warmup_s.saturating_mul(NS_PER_SEC);
        Self {
            start_ns,
            end_ns: start_ns.saturating_add(measured_s.saturating_mul(NS_PER_SEC)),
        }
    }

    /// The protocol window: 30 s warm-up then 300 s measured.
    pub fn protocol() -> Self {
        Self::from_secs(WARMUP_SECONDS, MEASURED_SECONDS)
    }

    /// Window length in nanoseconds.
    pub fn duration_ns(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }

    /// Whether `t_ns` lies inside the window.
    pub fn contains(&self, t_ns: u64) -> bool {
        t_ns >= self.start_ns && t_ns < self.end_ns
    }

    /// Reasons this window does not satisfy TEST-P05 (empty if conformant).
    pub fn conformance_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if self.duration_ns() != MEASURED_SECONDS * NS_PER_SEC {
            issues.push(format!(
                "measured window is {:.3} s; TEST-P05 requires exactly {MEASURED_SECONDS} s",
                self.duration_ns() as f64 / NS_PER_SEC as f64
            ));
        }
        if self.start_ns < WARMUP_SECONDS * NS_PER_SEC {
            issues.push(format!(
                "warm-up is {:.3} s; at least {WARMUP_SECONDS} s is required",
                self.start_ns as f64 / NS_PER_SEC as f64
            ));
        }
        issues
    }
}

/// `bytes` of body delivered at `t_ns` (nanoseconds since trial start).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// Arrival time.
    pub t_ns: u64,
    /// Body bytes in this chunk.
    pub bytes: u64,
}

/// Why a response did or did not verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum ResponseOutcome {
    /// Completed with the expected status, length and SHA-256.
    Verified,
    /// Body hash differs from the origin's.
    HashMismatch,
    /// Body length differs from the expected length.
    LengthMismatch,
    /// Unexpected HTTP status.
    BadStatus(u16),
    /// Did not complete (deadline, reset, truncation).
    Incomplete(String),
    /// Request or verification error.
    Error(String),
}

/// One HTTP(S) response with its byte timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseRecord {
    /// Unique request id within the trial.
    pub id: u64,
    /// Flow (connection worker) index.
    pub flow: usize,
    /// Requested URL.
    pub url: String,
    /// Object key `<size>/<seed>`.
    pub object: String,
    /// Request start, ns since trial start.
    pub request_ns: u64,
    /// First body byte, ns since trial start.
    pub first_byte_ns: Option<u64>,
    /// Completion, ns since trial start (`None` if not completed).
    pub completed_ns: Option<u64>,
    /// HTTP status.
    pub status: Option<u16>,
    /// Expected body length.
    pub expected_len: u64,
    /// Expected SHA-256 hex (from the origin's `/hash`).
    pub expected_sha256: Option<String>,
    /// Body bytes received.
    pub received_len: u64,
    /// SHA-256 hex of the received body.
    pub received_sha256: Option<String>,
    /// Verification result.
    pub outcome: ResponseOutcome,
    /// Cache-related response headers (`X-Cache`, `Age`, `Via`...).
    pub cache_headers: BTreeMap<String, String>,
    /// Body arrival timeline.
    pub timeline: Vec<Sample>,
    /// SHA-256 hex of the TLS peer (leaf) certificate the client saw, for
    /// HTTPS responses.
    #[serde(default)]
    pub peer_cert_sha256: Option<String>,
}

impl ResponseRecord {
    /// Whether the response completed and verified.
    pub fn is_verified(&self) -> bool {
        self.outcome == ResponseOutcome::Verified && self.completed_ns.is_some()
    }

    /// Request-to-completion latency.
    pub fn latency_ns(&self) -> Option<u64> {
        self.completed_ns.map(|c| c.saturating_sub(self.request_ns))
    }
}

/// Determines the outcome of a finished response.
pub fn classify(
    status: u16,
    expected_len: u64,
    received_len: u64,
    expected_sha256: Option<&str>,
    received_sha256: &str,
) -> ResponseOutcome {
    if status != 200 {
        ResponseOutcome::BadStatus(status)
    } else if received_len != expected_len {
        ResponseOutcome::LengthMismatch
    } else {
        match expected_sha256 {
            None => ResponseOutcome::Error("expected hash unavailable".into()),
            Some(e) if e.eq_ignore_ascii_case(received_sha256) => ResponseOutcome::Verified,
            Some(_) => ResponseOutcome::HashMismatch,
        }
    }
}

/// Bytes of one response that count inside `window` (0 unless verified).
pub fn counted_bytes(record: &ResponseRecord, window: &Window) -> u64 {
    if !record.is_verified() {
        return 0;
    }
    let in_window: u64 = record
        .timeline
        .iter()
        .filter(|s| window.contains(s.t_ns))
        .map(|s| s.bytes)
        .sum();
    in_window.min(record.expected_len)
}

/// Latency distribution summary (nearest-rank percentiles).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencySummary {
    /// Number of samples.
    pub count: usize,
    /// Minimum, ms.
    pub min_ms: Option<f64>,
    /// Median, ms.
    pub p50_ms: Option<f64>,
    /// 90th percentile, ms.
    pub p90_ms: Option<f64>,
    /// 99th percentile, ms.
    pub p99_ms: Option<f64>,
    /// Maximum, ms.
    pub max_ms: Option<f64>,
}

/// Nearest-rank percentile of sorted values (`p` in 0..=100).
pub fn percentile(sorted: &[u64], p: u32) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let n = sorted.len();
    let rank = (u64::from(p.min(100)) * n as u64).div_ceil(100).max(1);
    let idx = usize::try_from(rank).unwrap_or(n).min(n) - 1;
    Some(sorted[idx])
}

/// Summarizes latencies given in nanoseconds.
pub fn summarize_latency(mut ns: Vec<u64>) -> LatencySummary {
    ns.sort_unstable();
    let ms = |v: Option<u64>| v.map(|x| x as f64 / 1e6);
    LatencySummary {
        count: ns.len(),
        min_ms: ms(ns.first().copied()),
        p50_ms: ms(percentile(&ns, 50)),
        p90_ms: ms(percentile(&ns, 90)),
        p99_ms: ms(percentile(&ns, 99)),
        max_ms: ms(ns.last().copied()),
    }
}

/// A response left out of the count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    /// Response id.
    pub id: u64,
    /// Reason.
    pub reason: String,
}

/// Goodput of one trial.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoodputResult {
    /// Window used.
    pub window: Window,
    /// Counted body bytes inside the window.
    pub counted_bytes: u64,
    /// Responses contributing at least one byte.
    pub counted_responses: usize,
    /// Responses observed (unique ids).
    pub total_responses: usize,
    /// Responses excluded and why (including zero-contribution failures).
    pub exclusions: Vec<Exclusion>,
    /// 8 x counted bytes / window seconds.
    pub goodput_bits_per_second: f64,
    /// Exact comparison with [`TARGET_BITS_PER_SECOND`].
    pub meets_target: bool,
    /// Request-to-completion latency of counted responses.
    pub latency: LatencySummary,
}

/// Whether `bytes` in a window of `window_ns` reach the target exactly:
/// `8 * bytes * 1e9 >= target * window_ns`.
pub fn meets_target(bytes: u64, window_ns: u64) -> bool {
    if window_ns == 0 {
        return false;
    }
    let lhs = u128::from(bytes) * 8 * u128::from(NS_PER_SEC);
    let rhs = u128::from(TARGET_BITS_PER_SECOND) * u128::from(window_ns);
    lhs >= rhs
}

/// Goodput in bit/s for `bytes` in a window of `window_ns`.
pub fn bits_per_second(bytes: u64, window_ns: u64) -> f64 {
    if window_ns == 0 {
        0.0
    } else {
        bytes as f64 * 8.0 * NS_PER_SEC as f64 / window_ns as f64
    }
}

/// Computes TEST-P05 goodput. Records in `excluded` (by id, with a reason)
/// are not counted, e.g. a "miss" the origin did not serve.
pub fn compute_goodput(
    records: &[ResponseRecord],
    window: Window,
    excluded: &BTreeMap<u64, String>,
) -> GoodputResult {
    let mut seen = BTreeSet::new();
    let mut counted = 0u64;
    let mut counted_responses = 0usize;
    let mut exclusions = Vec::new();
    let mut latencies = Vec::new();
    for record in records {
        if !seen.insert(record.id) {
            continue;
        }
        if let Some(reason) = excluded.get(&record.id) {
            exclusions.push(Exclusion {
                id: record.id,
                reason: reason.clone(),
            });
            continue;
        }
        if !record.is_verified() {
            exclusions.push(Exclusion {
                id: record.id,
                reason: format!("not verified: {:?}", record.outcome),
            });
            continue;
        }
        let bytes = counted_bytes(record, &window);
        if bytes > 0 {
            counted += bytes;
            counted_responses += 1;
            if let Some(l) = record.latency_ns() {
                latencies.push(l);
            }
        }
    }
    GoodputResult {
        window,
        counted_bytes: counted,
        counted_responses,
        total_responses: seen.len(),
        exclusions,
        goodput_bits_per_second: bits_per_second(counted, window.duration_ns()),
        meets_target: meets_target(counted, window.duration_ns()),
        latency: summarize_latency(latencies),
    }
}

/// Per-trial verdict: `Pass` only for a conformant window that meets the
/// target; a non-conformant window is `Blocked`, a shortfall is `Fail`.
pub fn judge_trial(result: &GoodputResult, extra_issues: &[String]) -> Judgement {
    let mut blocked = result.window.conformance_issues();
    blocked.extend(extra_issues.iter().cloned());
    if !blocked.is_empty() {
        if !result.meets_target {
            // Recorded so a blocked trial never hides a shortfall.
            blocked.push(format!(
                "measured goodput {:.0} bit/s is also below {TARGET_BITS_PER_SECOND} bit/s",
                result.goodput_bits_per_second
            ));
        }
        return Judgement {
            verdict: Verdict::Blocked,
            reasons: blocked,
        };
    }
    if result.meets_target {
        Judgement::pass()
    } else {
        Judgement::with(
            Verdict::Fail,
            format!(
                "goodput {:.0} bit/s is below {TARGET_BITS_PER_SECOND} bit/s",
                result.goodput_bits_per_second
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const S: u64 = NS_PER_SEC;

    fn rec(id: u64, timeline: &[(u64, u64)], completed: Option<u64>) -> ResponseRecord {
        let total: u64 = timeline.iter().map(|(_, b)| b).sum();
        ResponseRecord {
            id,
            flow: 0,
            url: format!("http://o/obj/{total}/s{id}"),
            object: format!("{total}/s{id}"),
            request_ns: timeline.first().map_or(0, |(t, _)| t.saturating_sub(1)),
            first_byte_ns: timeline.first().map(|(t, _)| *t),
            completed_ns: completed,
            status: Some(200),
            expected_len: total,
            expected_sha256: Some("aa".into()),
            received_len: total,
            received_sha256: Some("aa".into()),
            outcome: ResponseOutcome::Verified,
            cache_headers: BTreeMap::new(),
            peer_cert_sha256: None,
            timeline: timeline
                .iter()
                .map(|&(t_ns, bytes)| Sample { t_ns, bytes })
                .collect(),
        }
    }

    #[test]
    fn protocol_window_is_conformant() {
        let w = Window::protocol();
        assert_eq!(w.start_ns, 30 * S);
        assert_eq!(w.end_ns, 330 * S);
        assert!(w.conformance_issues().is_empty());
        let short = Window::from_secs(1, 2);
        assert_eq!(short.conformance_issues().len(), 2);
        assert!(w.contains(30 * S));
        assert!(!w.contains(330 * S));
        assert!(!w.contains(30 * S - 1));
    }

    #[test]
    fn classify_outcomes() {
        assert_eq!(
            classify(200, 3, 3, Some("AB"), "ab"),
            ResponseOutcome::Verified
        );
        assert_eq!(
            classify(206, 3, 3, Some("ab"), "ab"),
            ResponseOutcome::BadStatus(206)
        );
        assert_eq!(
            classify(200, 3, 2, Some("ab"), "ab"),
            ResponseOutcome::LengthMismatch
        );
        assert_eq!(
            classify(200, 3, 3, Some("ab"), "cd"),
            ResponseOutcome::HashMismatch
        );
        assert!(matches!(
            classify(200, 3, 3, None, "cd"),
            ResponseOutcome::Error(_)
        ));
    }

    #[test]
    fn warmup_bytes_are_excluded_and_window_end_is_exclusive() {
        let w = Window::protocol();
        // Starts in warm-up, finishes inside the window.
        let r = rec(
            1,
            &[(29 * S, 100), (30 * S, 50), (31 * S, 25)],
            Some(31 * S),
        );
        assert_eq!(counted_bytes(&r, &w), 75);
        // Spans the end: only in-window bytes, counted after completion.
        let r = rec(
            2,
            &[(329 * S, 10), (330 * S, 20), (331 * S, 30)],
            Some(331 * S),
        );
        assert_eq!(counted_bytes(&r, &w), 10);
    }

    #[test]
    fn spanning_response_not_completed_counts_zero() {
        let w = Window::protocol();
        let mut r = rec(3, &[(329 * S, 10), (330 * S, 20)], None);
        assert_eq!(counted_bytes(&r, &w), 0);
        r.completed_ns = Some(331 * S);
        r.outcome = ResponseOutcome::Incomplete("reset".into());
        assert_eq!(counted_bytes(&r, &w), 0);
    }

    #[test]
    fn failed_responses_count_zero() {
        let w = Window::protocol();
        for outcome in [
            ResponseOutcome::HashMismatch,
            ResponseOutcome::LengthMismatch,
            ResponseOutcome::BadStatus(500),
            ResponseOutcome::Error("x".into()),
        ] {
            let mut r = rec(4, &[(40 * S, 10)], Some(41 * S));
            r.outcome = outcome;
            assert_eq!(counted_bytes(&r, &w), 0);
        }
    }

    #[test]
    fn duplicate_bytes_are_capped_and_ids_deduplicated() {
        let w = Window::protocol();
        let mut r = rec(5, &[(40 * S, 10), (41 * S, 10)], Some(42 * S));
        r.expected_len = 15;
        assert_eq!(counted_bytes(&r, &w), 15);
        let a = rec(6, &[(40 * S, 10)], Some(41 * S));
        let res = compute_goodput(&[a.clone(), a], w, &BTreeMap::new());
        assert_eq!(res.counted_bytes, 10);
        assert_eq!(res.total_responses, 1);
        assert_eq!(res.counted_responses, 1);
    }

    #[test]
    fn exact_threshold_at_300_seconds() {
        let w = Window::protocol();
        // 1 Gbit/s for 300 s = 37.5e9 bytes exactly.
        let exact = 37_500_000_000u64;
        assert!(meets_target(exact, w.duration_ns()));
        assert!(!meets_target(exact - 1, w.duration_ns()));
        assert!(!meets_target(exact, 0));
        assert_eq!(bits_per_second(exact, w.duration_ns()), 1e9);
        assert_eq!(bits_per_second(1, 0), 0.0);
    }

    #[test]
    fn compute_and_judge() {
        let w = Window::protocol();
        let mut records = Vec::new();
        // 1125 objects of 32 MiB delivered entirely inside the window ->
        // 37,748,736,000 bytes = 1.00663 Gbit/s.
        for id in 0..1125u64 {
            let t = 31 * S + id * 200_000_000;
            records.push(rec(id, &[(t, OBJECT_SIZE)], Some(t)));
        }
        let mut failed = rec(9999, &[(40 * S, 5)], Some(41 * S));
        failed.outcome = ResponseOutcome::HashMismatch;
        records.push(failed);
        records.push(rec(10_000, &[(50 * S, 7)], Some(51 * S)));
        let mut excluded = BTreeMap::new();
        excluded.insert(10_000u64, "not a miss".to_string());
        let res = compute_goodput(&records, w, &excluded);
        assert_eq!(res.counted_bytes, 1125 * OBJECT_SIZE);
        assert!(res.meets_target);
        assert_eq!(res.exclusions.len(), 2);
        assert_eq!(res.latency.count, 1125);
        assert_eq!(judge_trial(&res, &[]), Judgement::pass());
        let blocked = judge_trial(&res, &["origin evidence missing".into()]);
        assert_eq!(blocked.verdict, Verdict::Blocked);

        let res = compute_goodput(&records[..10], w, &BTreeMap::new());
        let j = judge_trial(&res, &[]);
        assert_eq!(j.verdict, Verdict::Fail);
        assert!(j.reasons[0].contains("below"));
        let j = judge_trial(&res, &["x".into()]);
        assert_eq!(j.verdict, Verdict::Blocked);
        assert!(j.reasons.last().unwrap().contains("also below"), "{j:?}");

        let short = compute_goodput(&records, Window::from_secs(30, 299), &BTreeMap::new());
        let j = judge_trial(&short, &[]);
        assert_eq!(j.verdict, Verdict::Blocked);
        assert_eq!(j.reasons.len(), 1, "{j:?}");
    }

    #[test]
    fn percentiles_nearest_rank() {
        assert_eq!(percentile(&[], 50), None);
        let v = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        assert_eq!(percentile(&v, 50), Some(50));
        assert_eq!(percentile(&v, 90), Some(90));
        assert_eq!(percentile(&v, 99), Some(100));
        assert_eq!(percentile(&v, 0), Some(10));
        assert_eq!(percentile(&v, 200), Some(100));
        let s = summarize_latency(vec![3_000_000, 1_000_000, 2_000_000]);
        assert_eq!(s.count, 3);
        assert_eq!(s.min_ms, Some(1.0));
        assert_eq!(s.p50_ms, Some(2.0));
        assert_eq!(s.max_ms, Some(3.0));
        assert_eq!(summarize_latency(Vec::new()), LatencySummary::default());
    }

    #[test]
    fn record_helpers() {
        let r = rec(1, &[(10, 1)], Some(20));
        assert_eq!(r.latency_ns(), Some(11));
        assert!(r.is_verified());
        assert_eq!(
            Judgement::with(Verdict::Fail, "x").reasons,
            vec!["x".to_string()]
        );
    }

    proptest! {
        #[test]
        fn counted_bytes_never_exceed_in_window_or_length(
            chunks in proptest::collection::vec((0u64..400, 1u64..1_000_000), 1..50),
        ) {
            let w = Window::protocol();
            let mut tl: Vec<(u64, u64)> = chunks.iter().map(|&(t, b)| (t * S, b)).collect();
            tl.sort_unstable();
            let done = tl.last().map(|(t, _)| *t).unwrap_or(0);
            let r = rec(1, &tl, Some(done));
            let in_window: u64 = tl.iter().filter(|(t, _)| w.contains(*t)).map(|(_, b)| b).sum();
            let c = counted_bytes(&r, &w);
            prop_assert_eq!(c, in_window.min(r.expected_len));
            prop_assert!(c <= r.expected_len);
        }

        #[test]
        fn target_comparison_matches_rational_arithmetic(bytes in 0u64..100_000_000_000, secs in 1u64..1000) {
            let ns = secs * S;
            let expected = u128::from(bytes) * 8 >= u128::from(TARGET_BITS_PER_SECOND) * u128::from(secs);
            prop_assert_eq!(meets_target(bytes, ns), expected);
        }
    }
}
