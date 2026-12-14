//! Requirements: MON-001, LOG-001
//!
//! Side-effecting adapters: the system clock and host metric sources
//! (`/proc`, `/sys/class/net`, `statvfs`). Pure logic using them lives in
//! [`crate::metrics`] and [`crate::clock`] behind traits with fakes.

pub mod clock;
pub mod host;

pub use clock::SystemClock;
pub use host::LinuxHostSource;
