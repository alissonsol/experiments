//! Requirements: VM-001, VM-005, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429c9abd-76dc-48f0-b004-755e5626d3c0
//! Side-effecting adapters: real process execution and the `virsh`-backed
//! [`crate::hypervisor::Hypervisor`]. Everything here has an in-memory
//! counterpart in [`crate::fake`].

pub mod console;
pub mod process;
pub mod virsh;

pub use process::TokioCommandRunner;
pub use virsh::VirshHypervisor;
