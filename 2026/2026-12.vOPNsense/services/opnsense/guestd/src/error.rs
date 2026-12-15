//! Requirements: REQ-005, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420f1a5c-21ba-481d-aa4a-ae0d64591162
//!
//! Crate error type and its mapping onto the API error model of
//! `vop_contracts::errors` (code + HTTP status + JSON body).

use crate::sys::SysError;
use std::path::Path;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::GuestContractError;

/// Errors of guestd operations.
#[derive(Debug, thiserror::Error)]
pub enum GuestdError {
    /// Malformed or semantically invalid request.
    #[error("invalid request: {0}")]
    BadRequest(String),
    /// Contract validation failed.
    #[error(transparent)]
    Contract(#[from] GuestContractError),
    /// A `configctl` action is absent from `actions.d` (REQ-005
    /// compatibility conflict).
    #[error(
        "configctl action {0:?} is not provided by this OPNsense release (compatibility conflict)"
    )]
    ActionRefused(String),
    /// Unknown resource.
    #[error("not found: {0}")]
    NotFound(String),
    /// `config.xml` merge failed.
    #[error("config.xml merge failed: {0}")]
    Merge(#[from] crate::xml_dom::XmlError),
    /// An external command failed.
    #[error("{program} failed: {detail}")]
    Command {
        /// Command line.
        program: String,
        /// Error detail.
        detail: String,
    },
    /// Adapter failure.
    #[error(transparent)]
    Sys(#[from] SysError),
    /// File I/O failure.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path.
        path: String,
        /// Cause.
        source: std::io::Error,
    },
    /// A dependency (icapd, squid) is unavailable.
    #[error("service unavailable: {0}")]
    Unavailable(String),
    /// Output of a dependency could not be parsed.
    #[error("cannot parse {what}: {detail}")]
    Parse {
        /// What was parsed.
        what: String,
        /// Detail.
        detail: String,
    },
    /// The request conflicts with current state.
    #[error("conflict: {0}")]
    Conflict(String),
    /// A CA key withdrawal removed the key from `config.xml` but could not
    /// remove every other copy (backups, derived files); retry.
    #[error("CA key withdrawal incomplete ({done}); failed: {failed}")]
    KeyWithdrawalIncomplete {
        /// What was done.
        done: String,
        /// What failed.
        failed: String,
    },
}

impl GuestdError {
    /// I/O error helper.
    pub fn io(path: &Path, source: std::io::Error) -> GuestdError {
        GuestdError::Io {
            path: path.display().to_string(),
            source,
        }
    }

    /// Parse error helper.
    pub fn parse(what: &str, detail: impl std::fmt::Display) -> GuestdError {
        GuestdError::Parse {
            what: what.to_owned(),
            detail: detail.to_string(),
        }
    }

    /// API error code.
    pub fn code(&self) -> ApiErrorCode {
        match self {
            GuestdError::BadRequest(_) | GuestdError::Merge(_) => ApiErrorCode::BadRequest,
            GuestdError::Contract(_) => ApiErrorCode::ValidationFailed,
            GuestdError::ActionRefused(_) => ApiErrorCode::Unsupported,
            GuestdError::NotFound(_) => ApiErrorCode::NotFound,
            GuestdError::Sys(SysError::Timeout { .. }) => ApiErrorCode::Timeout,
            GuestdError::Sys(SysError::LockTimeout(_)) => ApiErrorCode::OperationInProgress,
            GuestdError::Unavailable(_)
            | GuestdError::Sys(SysError::Peer(_) | SysError::NotRunning(_)) => {
                ApiErrorCode::ServiceUnavailable
            }
            GuestdError::Conflict(_) => ApiErrorCode::Conflict,
            GuestdError::Command { .. }
            | GuestdError::Sys(_)
            | GuestdError::Io { .. }
            | GuestdError::Parse { .. }
            | GuestdError::KeyWithdrawalIncomplete { .. } => ApiErrorCode::Internal,
        }
    }

    /// As an API error.
    pub fn api_error(&self) -> ApiError {
        ApiError::new(self.code(), self.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_map_to_statuses() {
        let cases: Vec<(GuestdError, u16)> = vec![
            (GuestdError::BadRequest("x".into()), 400),
            (
                GuestdError::Contract(GuestContractError::InvalidAlias("x".into())),
                422,
            ),
            (
                GuestdError::ActionRefused("a b".into()),
                ApiErrorCode::Unsupported.http_status(),
            ),
            (GuestdError::NotFound("x".into()), 404),
            (
                GuestdError::Sys(SysError::Timeout {
                    program: "p".into(),
                    secs: 1,
                }),
                ApiErrorCode::Timeout.http_status(),
            ),
            (
                GuestdError::Sys(SysError::LockTimeout("x".into())),
                ApiErrorCode::OperationInProgress.http_status(),
            ),
            (GuestdError::Sys(SysError::Peer("x".into())), 503),
            (GuestdError::Sys(SysError::NotRunning("x".into())), 503),
            (GuestdError::Unavailable("x".into()), 503),
            (GuestdError::Conflict("x".into()), 409),
            (
                GuestdError::Command {
                    program: "p".into(),
                    detail: "d".into(),
                },
                500,
            ),
            (
                GuestdError::io(
                    Path::new("/x"),
                    std::io::Error::from(std::io::ErrorKind::NotFound),
                ),
                500,
            ),
            (GuestdError::parse("x", "y"), 500),
            (
                GuestdError::KeyWithdrawalIncomplete {
                    done: "d".into(),
                    failed: "f".into(),
                },
                500,
            ),
            (GuestdError::Sys(SysError::InvalidArgument("x".into())), 500),
        ];
        for (e, status) in cases {
            assert_eq!(e.api_error().http_status(), status, "{e}");
            assert!(!e.to_string().is_empty());
        }
    }
}
