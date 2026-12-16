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
//! * [`advisories`]: non-blocking host findings ([`advisories::HostChecks`])
//!   for the prerequisites view and `vopnsensectl host check`, from the
//!   detectors [`firewall`] (ufw, firewalld, nftables), [`forwarding`]
//!   (libvirt NAT networks, IP forwarding, br_netfilter), [`netmgmt`]
//!   (networkd and NetworkManager on the same link), [`access`] (the host
//!   administration path) and [`platform`] (power, memory pressure, boot,
//!   desktop services; also inventory facts);
//! * [`procnet`]: the kernel socket tables (sessions and listeners);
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

pub mod access;
pub mod advisories;
pub mod cpu;
pub mod discovery;
pub mod error;
pub mod firewall;
pub mod forwarding;
pub mod hypervisors;
pub mod inventory;
pub mod memory;
pub mod netmgmt;
pub mod nics;
pub mod os;
pub mod packages;
pub mod platform;
pub mod prereq;
pub mod procnet;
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
