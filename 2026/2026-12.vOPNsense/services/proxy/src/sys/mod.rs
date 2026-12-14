//! Requirements: CERT-004
//!
//! Side-effecting adapters of the proxy crate. Everything else in the crate
//! is pure; the only system resource it needs is the OS CSPRNG for probe
//! arm nonces.

pub mod random;
