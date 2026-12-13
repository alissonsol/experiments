//! Requirements: DAT-001
//! Operating-system adapters that cannot be exercised hermetically. Each one
//! implements a trait defined elsewhere in the crate and has an in-memory fake.

pub mod statfs;

pub use statfs::LinuxFsProbe;
