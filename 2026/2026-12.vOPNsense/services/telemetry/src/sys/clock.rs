//! Requirements: LOG-001, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42be66d9-2f7f-4c7c-bafd-fcf412854bb7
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
