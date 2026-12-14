//! Requirements: LOG-001
//!
//! System clock implementation of [`Clock`](crate::engine::Clock).

use vop_domain::units::UtcTimestamp;

use crate::engine::Clock;

/// Wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
}
