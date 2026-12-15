//! Requirements: CERT-001, CERT-002, CERT-005, APP-003, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42845506-e88a-4e14-9255-2d3253568e4f
//!
//! `vop-certs`: certificate authority lifecycle of the vOPNsense appliance
//! (design 16, 20.1, 11.5).
//!
//! * [`ca`]: inspection CA generation (D15 default RSA 3072), `validate_pair`,
//!   generation records behind the [`ca::CaStore`] trait, and the
//!   never-regenerate rule ([`ca::startup_check`], [`ca::provision_initial`],
//!   [`ca::regenerate`]).
//! * [`fingerprint`]: SHA-256 fingerprints, grouped hex and the 4-word
//!   checksum phrase.
//! * [`leaf_policy`]: leaf validity bound `notAfter <= min(origin, CA)`.
//! * [`content_check`] and [`export`]: the public-only enrollment package.
//! * [`rotation`]: rotation state machine and compromise handling.
//! * [`admin_tls`] and [`mtls`]: the separate admin, mgmt and probe-origin
//!   CAs with their rustls configurations ([`tls`]).
//! * [`keys`]: key generation (ECDSA in-process, RSA through
//!   [`keys::RsaKeySource`]) and PEM helpers; [`sys`] holds the OpenSSL
//!   adapter.
//!
//! Private keys are always [`vop_domain::Secret`] values.

pub mod admin_tls;
pub mod ca;
pub mod certinfo;
pub mod content_check;
pub mod error;
pub mod export;
pub mod fingerprint;
pub mod issue;
pub mod keys;
pub mod leaf_policy;
pub mod mtls;
pub mod rotation;
pub mod sys;
pub mod tls;

pub use error::CertError;
pub use fingerprint::Fingerprint;
