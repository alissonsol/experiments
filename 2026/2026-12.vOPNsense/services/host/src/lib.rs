//! Requirements: PRE-001, PRE-002, DEV-001, VM-002, QUAL-001, MON-001, NET-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b22051-9a93-4a6a-970d-420898c2f13b
//!
//! `vop-host`: host discovery and prerequisites (design 9).
//!
//! * [`os`]: OS gate (Ubuntu 26.04, x86_64, VT-x/AMD-V, `/dev/kvm`,
//!   KVM module) — DEV-001;
//! * [`cpu`], [`memory`], [`storage`], [`nics`]: hardware inventory;
//! * [`packages`], [`services`], [`prereq`]: prerequisite evaluation and the
//!   install plan (PRE-002);
//! * [`hypervisors`]: foreign VM detection and the exclusivity report
//!   (VM-002);
//! * [`inventory`]: the serializable [`inventory::HostInventory`] used by
//!   monitoring and qualification evidence (MON-001, QUAL-001);
//! * [`discovery`]: [`discovery::HostDiscovery`], the entry point;
//! * [`source`]: the [`source::FileSource`] / [`source::CommandRunner`]
//!   side-effect boundaries with in-memory fakes;
//! * [`sys`]: the real adapters ([`sys::real_deps`]).
//!
//! Discovery only reads: it never modifies the host.

pub mod cpu;
pub mod discovery;
pub mod error;
pub mod hypervisors;
pub mod inventory;
pub mod memory;
pub mod nics;
pub mod os;
pub mod packages;
pub mod prereq;
pub mod services;
pub mod source;
pub mod storage;
pub mod sys;

pub use discovery::{HostDeps, HostDiscovery, InventoryRequest};
pub use error::HostError;
pub use hypervisors::{ExclusivityReport, OwnVm};
pub use inventory::HostInventory;
pub use os::HostGate;
pub use prereq::PrerequisiteReport;
