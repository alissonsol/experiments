//! Requirements: GUI-002, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4258a054-1716-49f3-969f-5e3df6bda507
//!
//! Time source of the controller. Every timestamp the core records comes
//! from a [`Clock`] so tests can move time explicitly ([`ManualClock`]):
//! session idle/absolute expiry, one-time token TTL, approval expiry and
//! the 5 s attention threshold are all tested without sleeping.

use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};
use time::OffsetDateTime;
use vop_domain::UtcTimestamp;

/// Wall-clock source.
pub trait Clock: Send + Sync + fmt::Debug {
    /// Current UTC time.
    fn now(&self) -> UtcTimestamp;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
}

/// A clock that only moves when told to (tests and the fake builder).
#[derive(Debug)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    /// A clock at `start`.
    pub fn new(start: UtcTimestamp) -> Self {
        ManualClock(AtomicI64::new(start.as_millis()))
    }

    /// Sets the time.
    pub fn set(&self, t: UtcTimestamp) {
        self.0.store(t.as_millis(), Ordering::SeqCst);
    }

    /// Moves the time forward by `ms` milliseconds.
    pub fn advance_ms(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::from_millis(self.0.load(Ordering::SeqCst))
    }
}

/// Converts a domain timestamp into an `OffsetDateTime` (storage API),
/// saturating at the epoch for values outside the representable range.
pub fn to_odt(t: UtcTimestamp) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(t.as_millis()) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// Converts an `OffsetDateTime` into a domain timestamp (milliseconds).
pub fn from_odt(t: OffsetDateTime) -> UtcTimestamp {
    let ms = t.unix_timestamp_nanos() / 1_000_000;
    UtcTimestamp::from_millis(i64::try_from(ms).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_moves_only_when_told() {
        let c = ManualClock::new(UtcTimestamp::from_millis(1_000));
        assert_eq!(c.now().as_millis(), 1_000);
        c.advance_ms(500);
        assert_eq!(c.now().as_millis(), 1_500);
        c.set(UtcTimestamp::from_millis(7));
        assert_eq!(c.now().as_millis(), 7);
    }

    #[test]
    fn system_clock_is_recent() {
        assert!(SystemClock.now().as_millis() > 1_700_000_000_000);
    }

    #[test]
    fn odt_round_trip() {
        let t = UtcTimestamp::from_millis(1_765_000_000_123);
        assert_eq!(from_odt(to_odt(t)), t);
        assert_eq!(
            to_odt(UtcTimestamp::from_millis(i64::MAX)),
            OffsetDateTime::UNIX_EPOCH
        );
    }
}
