//! Requirements: DAT-001, DAT-002, DAT-003, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4274eb68-0837-4750-8705-14754b7a3347
//! Persistent storage for vOPNsense: the operator-selected runtime root and its
//! marker, atomic file writes, the SQLite state database with embedded
//! migrations, the encrypted secret store and the bootstrap pointer files.
//!
//! This crate deliberately has no dependency on `vop-domain` or
//! `vop-contracts`; it defines the small value types it needs itself.

pub mod atomic;
pub mod bootstrap;
pub mod db;
pub mod error;
pub mod fsprobe;
pub mod runtime_root;
pub mod secrets;
pub mod sys;

pub use error::{StorageError, StorageResult};
pub use fsprobe::{FakeFsProbe, FsInfo, FsKind, FsProbe};
pub use runtime_root::{HealthStatus, RootMarker, RootPolicy, RuntimeRoot, Subdir};
