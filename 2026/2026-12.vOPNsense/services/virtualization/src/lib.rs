//! Requirements: VM-001, VM-002, VM-003, VM-004, VM-005, FAIL-006, APP-004, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f23434-3069-4a11-ae21-eb7f87fc63d8
//! `vop-virt`: the managed vOPNsense VM on Ubuntu KVM through libvirt
//! (`virsh -c qemu:///system`, design D06 and section 10).
//!
//! * [`domain_xml`]: domain and isolated management-network XML (render and
//!   parse back);
//! * [`hypervisor`]: the [`Hypervisor`] trait; [`sys::VirshHypervisor`] is
//!   the production implementation, [`fake::FakeHypervisor`] the in-memory
//!   one;
//! * [`identity`]: adoption by UUID and identity metadata (VM-001);
//! * [`lifecycle`]: the lifecycle state machine (links down until healthy,
//!   confirmations, unexpected termination handling);
//! * [`restart_limiter`]: 3 attempts per rolling 10 minutes (VM-005);
//! * [`exclusivity`]: activation exclusivity and runtime foreign-VM alarms
//!   (VM-002/003);
//! * [`resources`]: recommendation and validation (VM-004);
//! * [`disks`]: system/cache disk command plans;
//! * [`events`], [`stats`], [`virsh_cli`], [`console`]: parsers and helpers.

pub mod command;
pub mod console;
pub mod disks;
pub mod domain_xml;
pub mod error;
pub mod events;
pub mod exclusivity;
pub mod fake;
pub mod hypervisor;
pub mod identity;
pub mod lifecycle;
pub mod resources;
pub mod restart_limiter;
pub mod stats;
pub mod sys;
pub mod virsh_cli;

pub use error::{VirtError, VirtResult};
pub use hypervisor::{
    ConfirmableAction, DomainState, DomainSummary, Hypervisor, OperatorConfirmation,
    ShutdownOutcome, StopAuthorization,
};
