//! Requirements: LOG-001, LOG-003
//!
//! System wall clock (UTC milliseconds).

use vop_domain::UtcTimestamp;

use crate::clock::Clock;

/// The real system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
}
