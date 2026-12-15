//! Requirements: MON-001, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f7ec72-ec18-4651-99a0-c7239ec60f60
//!
//! Side-effecting adapters: the system clock and host metric sources
//! (`/proc`, `/sys/class/net`, `statvfs`). Pure logic using them lives in
//! [`crate::metrics`] and [`crate::clock`] behind traits with fakes.

pub mod clock;
pub mod host;

pub use clock::SystemClock;
pub use host::LinuxHostSource;
