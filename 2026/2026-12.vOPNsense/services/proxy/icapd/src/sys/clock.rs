//! Requirements: LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422b9a33-93ab-4632-b79d-57ce881b38fb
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
