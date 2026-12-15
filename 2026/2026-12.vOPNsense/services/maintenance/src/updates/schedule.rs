//! Requirements: UPD-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cafa88-4c03-4f12-9af2-de64b8d90e58
//! Update-check schedule: a check at startup, then periodically with a
//! jittered interval from an injected RNG (deterministic in tests), plus
//! on-demand checks. A failed check is retried sooner but is never treated
//! as a reason to stop a functioning installation.
//!
//! The design asks for "every 24 h, jittered ±30 min"; the specification
//! (UPD-001) requires a check "at least every 24 hours". To satisfy both,
//! the jitter is applied around a 23 h 30 min centre, so every interval
//! lies in [23 h, 24 h].

use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;

/// Upper bound of the interval between successful checks (UPD-001).
pub const MAX_INTERVAL_MS: i64 = 24 * HOUR_MS;
/// Jitter half-width (design 22).
pub const JITTER_MS: i64 = 30 * MINUTE_MS;
/// Centre of the jittered interval.
pub const CENTRE_INTERVAL_MS: i64 = MAX_INTERVAL_MS - JITTER_MS;
/// Retry delay after a failed check.
pub const RETRY_AFTER_FAILURE_MS: i64 = HOUR_MS;
/// Jitter half-width of the retry delay.
pub const RETRY_JITTER_MS: i64 = 5 * MINUTE_MS;

/// Returns a jittered check interval in milliseconds, in
/// `[CENTRE - JITTER, CENTRE + JITTER]` = [23 h, 24 h].
pub fn jittered_interval_ms<R: Rng + ?Sized>(rng: &mut R) -> i64 {
    CENTRE_INTERVAL_MS + rng.random_range(-JITTER_MS..=JITTER_MS)
}

/// Why a check is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckReason {
    /// First check after controller start.
    Startup,
    /// Periodic check.
    Periodic,
    /// Retry after a failed check.
    Retry,
    /// Operator request.
    OnDemand,
}

/// Schedule state of the update/advisory discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSchedule {
    /// Next due time.
    pub next_due: UtcTimestamp,
    /// Reason of the next check.
    pub reason: CheckReason,
    /// Last successful check.
    pub last_success: Option<UtcTimestamp>,
    /// Last attempt (successful or not).
    pub last_attempt: Option<UtcTimestamp>,
    /// Consecutive failures.
    pub consecutive_failures: u32,
}

impl CheckSchedule {
    /// Schedule at controller start: a check is due immediately.
    /// `last_success` is restored from the persisted inventory.
    pub fn at_startup(now: UtcTimestamp, last_success: Option<UtcTimestamp>) -> Self {
        Self {
            next_due: now,
            reason: CheckReason::Startup,
            last_success,
            last_attempt: None,
            consecutive_failures: 0,
        }
    }

    /// True if a check should start now.
    pub fn is_due(&self, now: UtcTimestamp) -> bool {
        now >= self.next_due
    }

    /// Milliseconds until the next check (0 if due).
    pub fn wait_ms(&self, now: UtcTimestamp) -> i64 {
        (self.next_due.as_millis() - now.as_millis()).max(0)
    }

    /// Operator-requested check: due now.
    pub fn request_now(&mut self, now: UtcTimestamp) {
        self.next_due = now;
        self.reason = CheckReason::OnDemand;
    }

    /// Records a successful check finished at `now` and schedules the
    /// next periodic check.
    pub fn record_success<R: Rng + ?Sized>(&mut self, now: UtcTimestamp, rng: &mut R) {
        self.last_success = Some(now);
        self.last_attempt = Some(now);
        self.consecutive_failures = 0;
        self.next_due = UtcTimestamp(now.as_millis().saturating_add(jittered_interval_ms(rng)));
        self.reason = CheckReason::Periodic;
    }

    /// Records a failed check finished at `now`: retry after about an
    /// hour. The failure is reported (UPD-001) and does not affect
    /// operation.
    pub fn record_failure<R: Rng + ?Sized>(&mut self, now: UtcTimestamp, rng: &mut R) {
        self.last_attempt = Some(now);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        let delay = RETRY_AFTER_FAILURE_MS + rng.random_range(-RETRY_JITTER_MS..=RETRY_JITTER_MS);
        self.next_due = UtcTimestamp(now.as_millis().saturating_add(delay));
        self.reason = CheckReason::Retry;
    }

    /// True when the last successful check is older than 24 h (shown as a
    /// warning: "update information is stale").
    pub fn is_stale(&self, now: UtcTimestamp) -> bool {
        match self.last_success {
            Some(t) => now.as_millis() - t.as_millis() > MAX_INTERVAL_MS,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn interval_bounds_and_determinism() {
        let mut a = StdRng::seed_from_u64(42);
        let mut b = StdRng::seed_from_u64(42);
        let xs: Vec<i64> = (0..1000).map(|_| jittered_interval_ms(&mut a)).collect();
        let ys: Vec<i64> = (0..1000).map(|_| jittered_interval_ms(&mut b)).collect();
        assert_eq!(xs, ys, "same seed, same schedule");
        assert!(xs.iter().all(|x| (23 * HOUR_MS..=24 * HOUR_MS).contains(x)));
        assert!(
            xs.iter().any(|x| *x < CENTRE_INTERVAL_MS)
                && xs.iter().any(|x| *x > CENTRE_INTERVAL_MS)
        );
    }

    #[test]
    fn startup_success_failure_cycle() {
        let t0 = UtcTimestamp::from_secs(1_800_000_000);
        let mut s = CheckSchedule::at_startup(t0, None);
        assert!(s.is_due(t0));
        assert_eq!(s.reason, CheckReason::Startup);
        assert!(s.is_stale(t0));
        let mut rng = StdRng::seed_from_u64(7);
        s.record_success(t0, &mut rng);
        assert!(!s.is_due(t0));
        assert!(!s.is_stale(t0));
        assert_eq!(s.reason, CheckReason::Periodic);
        let wait = s.wait_ms(t0);
        assert!((23 * HOUR_MS..=24 * HOUR_MS).contains(&wait));
        let t1 = UtcTimestamp(s.next_due.as_millis());
        assert!(s.is_due(t1));
        assert_eq!(s.wait_ms(UtcTimestamp(t1.as_millis() + 5)), 0);
        s.record_failure(t1, &mut rng);
        assert_eq!(s.consecutive_failures, 1);
        assert_eq!(s.reason, CheckReason::Retry);
        let retry = s.wait_ms(t1);
        assert!((55 * MINUTE_MS..=65 * MINUTE_MS).contains(&retry));
        assert_eq!(s.last_success, Some(t0));
        s.request_now(t1);
        assert!(s.is_due(t1));
        assert_eq!(s.reason, CheckReason::OnDemand);
        assert!(s.is_stale(UtcTimestamp(t0.as_millis() + MAX_INTERVAL_MS + 1)));
        s.record_success(t1, &mut rng);
        assert_eq!(s.consecutive_failures, 0);
    }
}
