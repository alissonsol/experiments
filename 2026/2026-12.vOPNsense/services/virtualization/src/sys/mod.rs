//! Requirements: VM-001, VM-005, APP-002
//! Side-effecting adapters: real process execution and the `virsh`-backed
//! [`crate::hypervisor::Hypervisor`]. Everything here has an in-memory
//! counterpart in [`crate::fake`].

pub mod console;
pub mod process;
pub mod virsh;

pub use process::TokioCommandRunner;
pub use virsh::VirshHypervisor;
