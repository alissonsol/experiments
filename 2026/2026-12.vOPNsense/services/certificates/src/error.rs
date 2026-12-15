//! Requirements: CERT-001, CERT-002, CERT-005, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a661cf-3bd5-41d2-a0fc-7246d2aaf7eb
//!
//! Error type of the certificate library. Messages never contain key
//! material: variants carry only public facts (generation numbers,
//! fingerprints, file names, reasons).

use thiserror::Error;

/// Errors returned by `vop-certs`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CertError {
    /// A parameter is out of range or malformed.
    #[error("invalid parameter {field}: {reason}")]
    InvalidParameter {
        /// Parameter name.
        field: &'static str,
        /// Why it was rejected.
        reason: String,
    },
    /// Key generation failed or produced an unacceptable key.
    #[error("key generation failed: {0}")]
    KeyGeneration(String),
    /// A private key could not be parsed or is of an unsupported kind.
    #[error("invalid private key: {0}")]
    InvalidKey(String),
    /// A certificate could not be parsed.
    #[error("invalid certificate: {0}")]
    InvalidCertificate(String),
    /// Certificate construction or signing failed.
    #[error("certificate signing failed: {0}")]
    Signing(String),
    /// A CA pair failed validation (see [`crate::ca::PairError`]).
    #[error("CA validation failed: {0}")]
    Validation(#[from] crate::ca::PairError),
    /// The never-regenerate rule refused an operation (CERT-001).
    #[error("CA regeneration refused: {0}")]
    RegenerationRefused(String),
    /// The generation store failed.
    #[error("CA generation store: {0}")]
    Store(String),
    /// A rotation operation is not allowed in the current phase.
    #[error("rotation: {0}")]
    Rotation(String),
    /// The enrollment package would contain private key material (AT-34).
    #[error(
        "refusing to build the enrollment package: {file} contains private key material ({detail})"
    )]
    PrivateKeyMaterial {
        /// File name inside the package.
        file: String,
        /// Which detector matched.
        detail: String,
    },
    /// Building the enrollment package failed.
    #[error("enrollment package: {0}")]
    Package(String),
    /// Reading an input file failed.
    #[error("cannot read {path}: {reason}")]
    Io {
        /// Path that failed.
        path: String,
        /// OS error text.
        reason: String,
    },
    /// Building a rustls configuration failed.
    #[error("TLS configuration: {0}")]
    Tls(String),
}

impl CertError {
    pub(crate) fn param(field: &'static str, reason: impl Into<String>) -> Self {
        CertError::InvalidParameter {
            field,
            reason: reason.into(),
        }
    }
}

impl From<rcgen::Error> for CertError {
    fn from(e: rcgen::Error) -> Self {
        CertError::Signing(e.to_string())
    }
}

impl From<rustls::Error> for CertError {
    fn from(e: rustls::Error) -> Self {
        CertError::Tls(e.to_string())
    }
}
