//! Requirements: LOG-001, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e5b823-a600-42f0-9efb-9d0f8136e58c
//!
//! Time source abstraction. Retention, rollup and freshness tracking read
//! the clock through [`Clock`] so tests can drive them with controlled
//! timestamps (AT-24). The system clock lives in [`crate::sys::SystemClock`].

use std::sync::atomic::{AtomicI64, Ordering};
use vop_domain::UtcTimestamp;

/// A source of UTC wall-clock time in milliseconds.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Current time.
    fn now(&self) -> UtcTimestamp;
}

/// Manually driven clock for tests and replay.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    /// A clock frozen at `t`.
    pub fn new(t: UtcTimestamp) -> Self {
        ManualClock(AtomicI64::new(t.as_millis()))
    }

    /// Sets the time.
    pub fn set(&self, t: UtcTimestamp) {
        self.0.store(t.as_millis(), Ordering::SeqCst);
    }

    /// Advances the time by `ms` milliseconds.
    pub fn advance_ms(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp(self.0.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_moves() {
        let c = ManualClock::new(UtcTimestamp(10));
        assert_eq!(c.now(), UtcTimestamp(10));
        c.advance_ms(5);
        assert_eq!(c.now(), UtcTimestamp(15));
        c.set(UtcTimestamp(1));
        assert_eq!(c.now(), UtcTimestamp(1));
    }
}
