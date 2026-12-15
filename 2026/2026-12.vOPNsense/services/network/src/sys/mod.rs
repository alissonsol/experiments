//! Requirements: FAIL-004, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421e0b94-7302-4148-9fa2-bdc93c4d667d
//!
//! Side-effecting adapters. The only one in this crate stores rendered
//! fallback profiles under the runtime root (`<root>/fallback/`); system
//! paths (`/etc`, `/run`) are written by the privileged helper, never here.

pub mod profile_store;

pub use profile_store::{FsProfileStore, MemProfileStore, ProfileStore};
