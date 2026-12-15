//! Requirements: DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b6088d-8c82-4853-a271-c5e16e54488e
//! Operating-system adapters that cannot be exercised hermetically. Each one
//! implements a trait defined elsewhere in the crate and has an in-memory fake.

pub mod statfs;

pub use statfs::LinuxFsProbe;
