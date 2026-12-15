//! Requirements: UPD-001, UPD-002, UPD-003, UPD-004, PRE-002, PRE-004, DAT-004, CFG-002, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42131df1-25ad-47d8-982b-c5e0823265e1
//!
//! `vop-maintenance`: updates, advisories, version inventory, backup and
//! restore, diagnostics and guest firmware snapshots (design 5.4, 11.3, 22).
//!
//! * [`updates`]: discovery parsers (apt, OPNsense firmware, `pkg audit`),
//!   disruption classification, approval requirements, apply-plan
//!   validation, the release-upgrade guard and the check schedule;
//! * [`advisories`]: OSV.dev client, Ubuntu/OPNsense/FreeBSD/VuXML parsers,
//!   severity rules and the qualification gate;
//! * [`versions`]: version comparison and inventory records;
//! * [`backup`] and [`restore`]: `.vopbak` creation, retention and
//!   validated restore;
//! * [`diagnostics`]: redacted diagnostics bundle with a blocking secret
//!   scanner;
//! * [`snapshot`]: snapshot/commit/rollback plan for guest firmware updates;
//! * [`xml_secrets`] and [`pem`]: secret stripping of configuration XML
//!   and CA fingerprint computation used by backup/restore;
//! * [`sys`]: command execution adapters (real and fake).

pub mod advisories;
pub mod backup;
pub mod diagnostics;
pub mod error;
pub mod pem;
pub mod restore;
pub mod snapshot;
pub mod sys;
pub mod updates;
pub mod versions;
pub mod xml_secrets;

pub use error::{MaintenanceError, MaintenanceResult};
