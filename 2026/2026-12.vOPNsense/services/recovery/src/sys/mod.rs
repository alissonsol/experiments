//! Requirements: FAIL-005, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a76000-b978-4a0b-8ba5-d00908bb000c
//!
//! Side-effect adapters of the recovery crate: the tokio-based [`Clock`]
//! and in-memory port implementations ([`fake`]) for tests and for the
//! integration harness. The real ports (privileged helper, guestd, libvirt,
//! restart limiter, event bus) are implemented by the controller.

pub mod fake;

use crate::clock::{Clock, Stamp};
use vop_domain::UtcTimestamp;

/// Clock backed by `tokio::time::Instant` (works with
/// `tokio::time::pause`). UTC is anchored at construction and advanced with
/// the monotonic clock, so recorded durations never jump with wall-clock
/// steps; use [`TokioClock::new`] in production (anchored at the current
/// system time).
#[derive(Debug, Clone)]
pub struct TokioClock {
    base: tokio::time::Instant,
    base_utc: UtcTimestamp,
}

impl TokioClock {
    /// Anchored at the current system time.
    pub fn new() -> Self {
        TokioClock::anchored(UtcTimestamp::now())
    }

    /// Anchored at `utc` (tests).
    pub fn anchored(utc: UtcTimestamp) -> Self {
        TokioClock {
            base: tokio::time::Instant::now(),
            base_utc: utc,
        }
    }
}

impl Default for TokioClock {
    fn default() -> Self {
        TokioClock::new()
    }
}

impl Clock for TokioClock {
    fn now(&self) -> Stamp {
        let elapsed = tokio::time::Instant::now().duration_since(self.base);
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        Stamp::new(0, self.base_utc).plus_ms(ms)
    }
}
