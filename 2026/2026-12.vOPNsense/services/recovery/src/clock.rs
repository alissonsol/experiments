//! Requirements: FAIL-005, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42362647-0b79-4534-9fbc-90f073ddf548
//!
//! Time source abstraction for the recovery engine. Every engine input is
//! stamped with a [`Stamp`] carrying both a monotonic millisecond counter
//! (used for every duration and deadline) and a UTC timestamp (used for
//! records and correlation with externally injected events, design 13.4).
//!
//! The engine itself never reads a clock: the runtime (or a test) asks a
//! [`Clock`] for the current stamp and passes it in. [`ManualClock`] is the
//! deterministic implementation used by tests; the tokio-based clock lives in
//! [`crate::sys::TokioClock`].

use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use vop_domain::UtcTimestamp;

/// A point in time: monotonic milliseconds plus the UTC wall-clock time
/// observed at the same instant.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct Stamp {
    /// Monotonic milliseconds since an arbitrary, process-local origin.
    pub mono_ms: u64,
    /// UTC wall-clock time.
    pub utc: UtcTimestamp,
}

impl Stamp {
    /// Builds a stamp.
    pub const fn new(mono_ms: u64, utc: UtcTimestamp) -> Self {
        Stamp { mono_ms, utc }
    }

    /// Milliseconds elapsed since `earlier` on the monotonic clock
    /// (saturating at zero).
    pub const fn since(self, earlier: Stamp) -> u64 {
        self.mono_ms.saturating_sub(earlier.mono_ms)
    }

    /// The stamp `ms` milliseconds later (both clocks advance together).
    pub const fn plus_ms(self, ms: u64) -> Stamp {
        let delta = if ms > i64::MAX as u64 {
            i64::MAX
        } else {
            ms as i64
        };
        Stamp {
            mono_ms: self.mono_ms.saturating_add(ms),
            utc: UtcTimestamp(self.utc.0.saturating_add(delta)),
        }
    }
}

/// A source of [`Stamp`]s.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> Stamp;
}

/// A clock that only moves when told to (tests, replay).
#[derive(Debug, Default)]
pub struct ManualClock {
    now: Mutex<Stamp>,
}

impl ManualClock {
    /// A clock starting at `start`.
    pub fn new(start: Stamp) -> Self {
        ManualClock {
            now: Mutex::new(start),
        }
    }

    /// Advances both clocks by `ms` and returns the new time.
    pub fn advance(&self, ms: u64) -> Stamp {
        let mut guard = self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = guard.plus_ms(ms);
        *guard
    }

    /// Sets the time.
    pub fn set(&self, stamp: Stamp) {
        let mut guard = self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = stamp;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Stamp {
        *self
            .now
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_arithmetic() {
        let a = Stamp::new(1_000, UtcTimestamp(5_000));
        let b = a.plus_ms(250);
        assert_eq!(b.mono_ms, 1_250);
        assert_eq!(b.utc, UtcTimestamp(5_250));
        assert_eq!(b.since(a), 250);
        assert_eq!(a.since(b), 0);
        let far = a.plus_ms(u64::MAX);
        assert_eq!(far.mono_ms, u64::MAX);
        assert_eq!(far.utc, UtcTimestamp(i64::MAX));
    }

    #[test]
    fn manual_clock() {
        let c = ManualClock::new(Stamp::new(0, UtcTimestamp(100)));
        assert_eq!(c.now().mono_ms, 0);
        assert_eq!(c.advance(1_000).utc, UtcTimestamp(1_100));
        c.set(Stamp::new(7, UtcTimestamp(8)));
        assert_eq!(c.now(), Stamp::new(7, UtcTimestamp(8)));
        let d = ManualClock::default();
        assert_eq!(d.now(), Stamp::default());
    }
}
