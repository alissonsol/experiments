//! Requirements: CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42dd2a46-6d31-4d1c-9145-63fed4cddd33
//!
//! Side-effecting adapters of the proxy crate. Everything else in the crate
//! is pure; the only system resource it needs is the OS CSPRNG for probe
//! arm nonces.

pub mod random;
