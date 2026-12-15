//! Requirements: PRX-002, PRX-003, PRX-005, PRX-007, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42987477-9145-41d5-9e66-b71fa04f0107
//!
//! Error type of the proxy crate. Every fallible public function returns
//! [`ProxyError`]; messages never contain secret material (probe keys or
//! verification codes are never echoed).

use vop_contracts::guest::GuestContractError;
use vop_contracts::pfrules::RuleError;
use vop_contracts::probe::ProbeError;

/// Errors of `vop-proxy`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProxyError {
    /// A parameter that is written into a configuration file is unsafe
    /// (control characters, quotes, spaces where not allowed, ...).
    #[error("invalid value for {field}: {reason}")]
    InvalidValue {
        /// Field name.
        field: &'static str,
        /// Why it was rejected.
        reason: String,
    },
    /// The firewall topology is inconsistent.
    #[error("invalid topology: {0}")]
    Topology(String),
    /// A referenced network is not a protected network.
    #[error("unknown protected network {0:?}")]
    UnknownNetwork(String),
    /// The produced rule set failed the shared model validation.
    #[error("rule model: {0}")]
    Rule(#[from] RuleError),
    /// A guest contract object failed validation.
    #[error("guest contract: {0}")]
    Guest(#[from] GuestContractError),
    /// Probe protocol error.
    #[error("probe: {0}")]
    Probe(#[from] ProbeError),
    /// Template rendering failed.
    #[error("template rendering failed: {0}")]
    Template(String),
    /// The exclusion catalogue could not be parsed or is invalid.
    #[error("exclusion catalogue: {0}")]
    Catalogue(String),
    /// Broad interception requires an operator-approved exclusion policy
    /// (PRX-005).
    #[error("the exclusion policy has not been approved by the operator")]
    ExclusionsNotApproved,
    /// An enrollment transition is not allowed from the current status.
    #[error("enrollment transition {event} not allowed from {from}")]
    InvalidTransition {
        /// Current status.
        from: String,
        /// Requested event.
        event: String,
    },
    /// Probe verification failed.
    #[error("probe verification failed: {0}")]
    ProbeRejected(ProbeRejection),
}

/// Why a probe verification was rejected (CERT-004, design 15.5). The
/// variants deliberately carry no secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ProbeRejection {
    /// The arming expired before the probe completed or the code was typed.
    #[error("the probe arming expired")]
    Expired,
    /// The completed record belongs to another arming.
    #[error("the completed probe belongs to another arming")]
    WrongArming,
    /// The probe came from an address that is not the client's.
    #[error("the probe came from an address that does not belong to this client")]
    ForeignAddress,
    /// The probe used another CA than the active inspection CA.
    #[error("the probe used another CA fingerprint")]
    CaMismatch,
    /// The completed record predates the arming.
    #[error("the completed probe predates the arming")]
    Stale,
    /// The typed code does not match.
    #[error("the verification code does not match")]
    CodeMismatch,
}
