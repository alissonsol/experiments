//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004, REL-001, REL-002, REL-003, PERF-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4262cdb4-99f8-45a1-96c8-b854d4ae2ef6
//!
//! `vop-qual`: the qualification harness (design 24.2, 25). It holds the
//! registry of AT-01..AT-39 and FG-01..FG-08, validates the controlled
//! environment file, executes procedures against the controller API, the
//! `vop-origin` fixture server and declared lab actions, and writes
//! write-once evidence with explicit Pass/Fail/Blocked/Skipped counts.
//! Without an explicitly authorized environment, or without the endpoints a
//! procedure needs, every test reports `Blocked`, never `Pass` (QUAL-003).

pub mod api_checks;
pub mod catalog;
pub mod cli;
pub mod env;
pub mod evidence;
#[cfg(test)]
mod harness_tests;
pub mod inventory;
pub mod loadgen;
pub mod model;
pub mod origin;
pub mod remote;
pub mod resources;
pub mod results;
pub mod runner;
pub mod soak;
pub mod summary;
pub mod sys;
#[cfg(test)]
pub(crate) mod testkit;
pub mod uds;
