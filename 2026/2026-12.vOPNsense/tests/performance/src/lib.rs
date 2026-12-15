//! Requirements: TEST-P01, TEST-P02, TEST-P03, TEST-P04, TEST-P05, PERF-001, PERF-002, PERF-003,
//! QUAL-003, QUAL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4232a6d6-d21a-456e-a5c3-c96c0409a4a8
//!
//! `vop-loadgen`: performance tooling for spec Section 18. It implements the
//! TEST-P05 goodput arithmetic, the TEST-P01 iperf3 result evaluation, the
//! TEST-P02..P04 HTTP(S) download driver with per-body SHA-256 verification
//! and origin cross-checks, the trial matrix and evidence files. Running it
//! against the actual appliance requires the controlled qualification
//! network; without it, trials are reported as `blocked`, never `pass`.

pub mod cli;
pub mod driver;
pub mod evidence;
pub mod goodput;
pub mod inspection;
pub mod iperf;
pub mod matrix;
pub mod origin_log;
pub mod sys;

#[cfg(test)]
pub(crate) mod test_origin;
