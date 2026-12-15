//! Requirements: VM-001, VM-005, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4297ec09-ad81-4077-a942-ce173f9ae013
//! Error type of the virtualization crate.

use std::path::PathBuf;

/// Errors returned by `vop-virt`.
#[derive(Debug, thiserror::Error)]
pub enum VirtError {
    /// A value failed validation before anything was executed or rendered.
    #[error("invalid {field}: {reason}")]
    Invalid {
        /// Field or argument name.
        field: &'static str,
        /// Why it was rejected.
        reason: String,
    },
    /// XML could not be written or parsed.
    #[error("XML error: {0}")]
    Xml(String),
    /// Command output could not be parsed.
    #[error("cannot parse {what}: {detail}")]
    Parse {
        /// What was being parsed (e.g. `virsh domstats`).
        what: &'static str,
        /// Details.
        detail: String,
    },
    /// The domain does not exist.
    #[error("domain not found: {0}")]
    DomainNotFound(String),
    /// The libvirt network does not exist.
    #[error("network not found: {0}")]
    NetworkNotFound(String),
    /// An external command could not be started or timed out.
    #[error("command {program} failed to run: {reason}")]
    CommandSpawn {
        /// Program path.
        program: String,
        /// Reason.
        reason: String,
    },
    /// An external command exited unsuccessfully.
    #[error("command {program} exited with {status:?}: {stderr}")]
    CommandFailed {
        /// Program path.
        program: String,
        /// Exit status (`None` if killed by a signal).
        status: Option<i32>,
        /// Trimmed standard error.
        stderr: String,
    },
    /// An operation would modify a domain vOPNsense does not own (VM-001).
    #[error("refusing to modify a domain that is not the managed vOPNsense VM: {0}")]
    NotManaged(String),
    /// Our management network exists with other settings than the approved
    /// ones (NET-009); it is left untouched until a confirmed update.
    #[error("management network {name} differs from the approved configuration: {}", .differences.join("; "))]
    MgmtNetworkMismatch {
        /// Network name.
        name: String,
        /// Human-readable differences.
        differences: Vec<String>,
    },
    /// A required confirmation was missing or wrong (VM-005).
    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),
    /// Injected failure (fakes only).
    #[error("injected failure: {0}")]
    Injected(String),
    /// Persistence error (restart attempts).
    #[error("restart attempt store: {0}")]
    Store(String),
    /// A path is not usable.
    #[error("unusable path {path}: {reason}")]
    Path {
        /// The path.
        path: PathBuf,
        /// Reason.
        reason: String,
    },
}

impl VirtError {
    /// Shorthand for [`VirtError::Invalid`].
    pub fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        VirtError::Invalid {
            field,
            reason: reason.into(),
        }
    }

    /// Shorthand for [`VirtError::Parse`].
    pub fn parse(what: &'static str, detail: impl Into<String>) -> Self {
        VirtError::Parse {
            what,
            detail: detail.into(),
        }
    }
}

/// Result alias.
pub type VirtResult<T> = Result<T, VirtError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_messages() {
        assert_eq!(
            VirtError::invalid("vcpus", "zero").to_string(),
            "invalid vcpus: zero"
        );
        assert_eq!(
            VirtError::parse("domstats", "bad").to_string(),
            "cannot parse domstats: bad"
        );
        let e = VirtError::CommandFailed {
            program: "/usr/bin/virsh".into(),
            status: Some(1),
            stderr: "boom".into(),
        };
        assert!(e.to_string().contains("boom"));
    }
}
