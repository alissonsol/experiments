//! Requirements: SEC-003, AV-005, AV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42edd80e-7f91-4f5d-b351-1b22fa7ddb6b
//!
//! Operating-system and daemon adapters (not exercised hermetically by the
//! coverage gate): the FreeBSD `tap(4)` frame writer, the Squid `PURGE`
//! client, the clamd Unix-socket connector and the system clock. Each
//! implements a trait defined in the portable part of the crate, which the
//! tests drive with in-memory fakes.

pub mod clamd;
pub mod clock;
pub mod purge;
pub mod tap;

pub use clamd::UnixClamd;
pub use clock::SystemClock;
pub use purge::SquidPurger;
pub use tap::TapSink;
