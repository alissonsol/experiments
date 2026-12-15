//! Requirements: NET-002, NET-003, NET-007, NET-010, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4231a2b9-4844-4cce-9b3f-80a6e3256261
//!
//! Error type of the network renderers and planners.

use std::path::PathBuf;

/// Errors returned by `vop-network` renderers, planners and the profile
/// store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkError {
    /// A Linux interface name failed validation.
    #[error("invalid interface name {0:?}")]
    InvalidInterface(String),
    /// A required interface role (WAN/LAN) is not assigned or not present.
    #[error("interface role {0} is not assigned or not present")]
    MissingRole(&'static str),
    /// A value cannot be rendered safely (control characters, out of range).
    #[error("invalid value for {field}: {reason}")]
    InvalidValue {
        /// Field or directive.
        field: String,
        /// Why it was rejected.
        reason: String,
    },
    /// A rendered nftables ruleset was rejected by the privileged grammar.
    #[error("nftables table {table} rejected: {reason}")]
    RulesetRejected {
        /// Table name.
        table: String,
        /// Validator message.
        reason: String,
    },
    /// The produced pf rule set failed contract validation.
    #[error("pf rule set invalid: {0}")]
    RuleSet(String),
    /// The configuration cannot be represented by the renderer.
    #[error("unsupported configuration: {0}")]
    Unsupported(String),
    /// The OPNsense interface map is incomplete or invalid.
    #[error("interface map: {0}")]
    InterfaceMap(String),
    /// A sysctl setting is outside the privileged allowlist.
    #[error("sysctl {key}: {reason}")]
    Sysctl {
        /// Key.
        key: String,
        /// Validator message.
        reason: String,
    },
    /// A rendered file failed its checksum.
    #[error("checksum mismatch for {0}")]
    Checksum(String),
    /// File-system error of the profile store.
    #[error("I/O error on {path}: {reason}")]
    Io {
        /// Path.
        path: PathBuf,
        /// OS error text.
        reason: String,
    },
}

impl NetworkError {
    /// Shorthand for [`NetworkError::InvalidValue`].
    pub fn invalid(field: impl Into<String>, reason: impl Into<String>) -> Self {
        NetworkError::InvalidValue {
            field: field.into(),
            reason: reason.into(),
        }
    }
}

/// Result alias.
pub type Result<T> = std::result::Result<T, NetworkError>;
