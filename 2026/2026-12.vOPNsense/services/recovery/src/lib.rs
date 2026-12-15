//! Requirements: FAIL-001, FAIL-002, FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424cc460-c42f-45c6-8a76-0dbe5c3b234a
//!
//! `vop-recovery`: failure detection, classification and the selected
//! failure policy (design 13, boot sequencing of design 4.4).
//!
//! * [`health`]: probe trackers (libvirt events, guestd heartbeat, ARP/ND
//!   probe, per-capability service health) combined into a
//!   [`health::HealthAssessment`];
//! * [`classify`]: the FAIL-002 table (per-object denials, malware blocks
//!   and IPS drops are never failures);
//! * [`policy`]: the pure, deterministic [`policy::RecoveryEngine`]
//!   (events in, actions out) with [`failclosed`], [`failopen`] and
//!   [`tables`] helpers;
//! * [`timing`]: failure records with monotonic and UTC timestamps and the
//!   60 s / 120 s / 180 s deadline evaluation (AT-25..28);
//! * [`ports`]: the traits the controller implements (privileged helper,
//!   guestd, VM, restart limiter, event sink);
//! * [`runtime`]: the tokio driver wiring engine and ports;
//! * [`sys`]: the tokio clock and in-memory fake ports.

pub mod classify;
pub mod clock;
pub mod events;
pub mod failclosed;
pub mod failopen;
pub mod health;
pub mod policy;
pub mod ports;
pub mod runtime;
pub mod sys;
pub mod tables;
pub mod timing;

pub use clock::{Clock, ManualClock, Stamp};
pub use events::{Action, ActionResult, EnrolledSet, Event, NftTable, RecoveryEvent};
pub use policy::{RecoveryConfig, RecoveryEngine, RecoveryStatus};
pub use runtime::{Ports, RecoveryHandle, RecoveryRuntime, RuntimeOptions};
