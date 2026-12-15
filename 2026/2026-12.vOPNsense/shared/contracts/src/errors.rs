//! Requirements: APP-002, APP-003, CFG-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42698026-7b55-4f67-8bd8-28c2788d9763
//!
//! API error model: a closed set of machine-readable [`ApiErrorCode`]s, each
//! mapped to exactly one HTTP status, and the JSON [`ErrorBody`] returned
//! for every non-2xx response. Unauthenticated requests receive `401` with
//! no state (APP-003); concurrent edits receive `409` with the conflict
//! details (CFG-001); denied privileged actions receive
//! `AuthorizationDenied` (APP-002).

use serde::{Deserialize, Serialize};
use std::fmt;
use ts_rs::TS;
use vop_domain::validation::ValidationIssue;
use vop_domain::{OperationId, RevisionId};

/// Machine-readable error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ApiErrorCode {
    /// Malformed request.
    BadRequest,
    /// Configuration or argument validation failed (see `issues`).
    ValidationFailed,
    /// No valid session or peer credentials.
    Unauthenticated,
    /// Authenticated but not in `vopnsense-admin`.
    Forbidden,
    /// Missing or wrong `X-Vop-CSRF`.
    CsrfFailed,
    /// `Host` or `Origin` header rejected (DNS-rebinding defense).
    InvalidHost,
    /// Unknown resource.
    NotFound,
    /// Method not allowed for the path.
    MethodNotAllowed,
    /// Concurrent modification (`base_revision` is not current).
    Conflict,
    /// The action needs an approval token.
    ApprovalRequired,
    /// The approval token is invalid, expired or bound to another action.
    ApprovalInvalid,
    /// Authorization for a privileged action was denied (APP-002).
    AuthorizationDenied,
    /// Another operation holds the resource domain.
    OperationInProgress,
    /// The appliance state does not allow the action now.
    InvalidState,
    /// Request body too large.
    PayloadTooLarge,
    /// Unsupported (e.g. incompatible component, REQ-005).
    Unsupported,
    /// Dependency (guest, privileged helper, libvirt) unavailable.
    ServiceUnavailable,
    /// Dependency timed out.
    Timeout,
    /// Internal error.
    Internal,
}

impl ApiErrorCode {
    /// Every code.
    pub const ALL: [ApiErrorCode; 19] = [
        ApiErrorCode::BadRequest,
        ApiErrorCode::ValidationFailed,
        ApiErrorCode::Unauthenticated,
        ApiErrorCode::Forbidden,
        ApiErrorCode::CsrfFailed,
        ApiErrorCode::InvalidHost,
        ApiErrorCode::NotFound,
        ApiErrorCode::MethodNotAllowed,
        ApiErrorCode::Conflict,
        ApiErrorCode::ApprovalRequired,
        ApiErrorCode::ApprovalInvalid,
        ApiErrorCode::AuthorizationDenied,
        ApiErrorCode::OperationInProgress,
        ApiErrorCode::InvalidState,
        ApiErrorCode::PayloadTooLarge,
        ApiErrorCode::Unsupported,
        ApiErrorCode::ServiceUnavailable,
        ApiErrorCode::Timeout,
        ApiErrorCode::Internal,
    ];

    /// HTTP status code for this error.
    pub fn http_status(self) -> u16 {
        use ApiErrorCode::*;
        match self {
            BadRequest => 400,
            ValidationFailed => 422,
            Unauthenticated => 401,
            Forbidden | CsrfFailed | AuthorizationDenied => 403,
            InvalidHost => 421,
            NotFound => 404,
            MethodNotAllowed => 405,
            Conflict | OperationInProgress | InvalidState => 409,
            ApprovalRequired => 428,
            ApprovalInvalid => 403,
            PayloadTooLarge => 413,
            Unsupported => 501,
            ServiceUnavailable => 503,
            Timeout => 504,
            Internal => 500,
        }
    }

    /// Stable snake_case name.
    pub fn as_str(self) -> &'static str {
        use ApiErrorCode::*;
        match self {
            BadRequest => "bad_request",
            ValidationFailed => "validation_failed",
            Unauthenticated => "unauthenticated",
            Forbidden => "forbidden",
            CsrfFailed => "csrf_failed",
            InvalidHost => "invalid_host",
            NotFound => "not_found",
            MethodNotAllowed => "method_not_allowed",
            Conflict => "conflict",
            ApprovalRequired => "approval_required",
            ApprovalInvalid => "approval_invalid",
            AuthorizationDenied => "authorization_denied",
            OperationInProgress => "operation_in_progress",
            InvalidState => "invalid_state",
            PayloadTooLarge => "payload_too_large",
            Unsupported => "unsupported",
            ServiceUnavailable => "service_unavailable",
            Timeout => "timeout",
            Internal => "internal",
        }
    }

    /// True if the request may succeed when retried unchanged.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            ApiErrorCode::OperationInProgress
                | ApiErrorCode::ServiceUnavailable
                | ApiErrorCode::Timeout
        )
    }
}

impl fmt::Display for ApiErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One differing field in a three-way configuration diff (values are JSON
/// text; `null` when absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DiffEntry {
    /// Field path.
    pub path: String,
    /// Value in the common base revision.
    pub base: Option<String>,
    /// Value in the caller's draft.
    pub ours: Option<String>,
    /// Value in the currently applied revision.
    pub theirs: Option<String>,
}

/// Conflict details for `409 Conflict` (CFG-001: nothing is silently
/// overwritten).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ConflictBody {
    /// Revision the draft was based on.
    #[schema(value_type = u64)]
    pub base_revision: RevisionId,
    /// Currently applied revision.
    #[schema(value_type = u64)]
    pub current_revision: RevisionId,
    /// Three-way diff.
    pub diff: Vec<DiffEntry>,
}

/// Structured detail of a `409 Conflict` refusing a change whose plan
/// interrupts forwarding until the operator confirms it (CFG-001: the
/// expected operational impact is shown before applying). The client lists
/// [`Self::steps`] and resends the request with the typed [`Self::phrase`]
/// and [`Self::plan_hash`]; the server approves only a plan with that hash
/// and otherwise refuses again with the new plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ConfirmationRequired {
    /// Typed confirmation phrase (e.g. [`crate::confirm::APPLY`]).
    pub phrase: String,
    /// Hash of the refused plan (base revision, diff and steps; it does not
    /// depend on a draft id) to send back with the confirmation.
    pub plan_hash: String,
    /// Every step of the refused plan with its impact and expected
    /// interruption.
    pub steps: Vec<crate::api::PlanStep>,
}

/// JSON body of every error response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ErrorBody {
    /// Code.
    pub code: ApiErrorCode,
    /// Human-readable message (never contains secrets).
    pub message: String,
    /// Request identifier for correlation with the audit log.
    pub request_id: Option<String>,
    /// Validation issues (`validation_failed`).
    #[schema(value_type = Vec<Object>)]
    pub issues: Vec<ValidationIssue>,
    /// Conflict details (`conflict`).
    pub conflict: Option<ConflictBody>,
    /// Operation holding the resource (`operation_in_progress`).
    #[schema(value_type = Option<String>)]
    pub operation_id: Option<OperationId>,
    /// The refused change needs a typed confirmation of the plan shown
    /// (`conflict`); absent on every other error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub confirmation_required: Option<ConfirmationRequired>,
}

/// An API error as a Rust error value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct ApiError {
    /// Code.
    pub code: ApiErrorCode,
    /// Message.
    pub message: String,
    /// Validation issues.
    pub issues: Vec<ValidationIssue>,
    /// Conflict details.
    pub conflict: Option<ConflictBody>,
    /// Blocking operation.
    pub operation_id: Option<OperationId>,
    /// Typed confirmation the refused change needs (boxed: rare and
    /// large, it keeps `Result<_, ApiError>` small).
    pub confirmation_required: Option<Box<ConfirmationRequired>>,
}

impl ApiError {
    /// Creates an error with a message.
    pub fn new(code: ApiErrorCode, message: impl Into<String>) -> Self {
        ApiError {
            code,
            message: message.into(),
            issues: Vec::new(),
            conflict: None,
            operation_id: None,
            confirmation_required: None,
        }
    }

    /// A `validation_failed` error carrying issues.
    pub fn validation(issues: Vec<ValidationIssue>) -> Self {
        let n = issues.len();
        ApiError {
            issues,
            ..ApiError::new(
                ApiErrorCode::ValidationFailed,
                format!("{n} validation issue(s)"),
            )
        }
    }

    /// A `conflict` error carrying the diff.
    pub fn conflict(body: ConflictBody) -> Self {
        let msg = format!(
            "draft is based on {} but {} is applied",
            body.base_revision, body.current_revision
        );
        ApiError {
            conflict: Some(body),
            ..ApiError::new(ApiErrorCode::Conflict, msg)
        }
    }

    /// A `conflict` refusing a change until its plan is confirmed with the
    /// typed phrase (see [`ConfirmationRequired`]).
    pub fn needs_confirmation(message: impl Into<String>, detail: ConfirmationRequired) -> Self {
        ApiError {
            confirmation_required: Some(Box::new(detail)),
            ..ApiError::new(ApiErrorCode::Conflict, message)
        }
    }

    /// An `operation_in_progress` error.
    pub fn busy(op: OperationId) -> Self {
        ApiError {
            operation_id: Some(op),
            ..ApiError::new(
                ApiErrorCode::OperationInProgress,
                "another operation holds this resource",
            )
        }
    }

    /// HTTP status.
    pub fn http_status(&self) -> u16 {
        self.code.http_status()
    }

    /// The response body.
    pub fn body(&self, request_id: Option<String>) -> ErrorBody {
        ErrorBody {
            code: self.code,
            message: self.message.clone(),
            request_id,
            issues: self.issues.clone(),
            conflict: self.conflict.clone(),
            operation_id: self.operation_id,
            confirmation_required: self.confirmation_required.as_deref().cloned(),
        }
    }
}

impl From<ErrorBody> for ApiError {
    fn from(b: ErrorBody) -> Self {
        ApiError {
            code: b.code,
            message: b.message,
            issues: b.issues,
            conflict: b.conflict,
            operation_id: b.operation_id,
            confirmation_required: b.confirmation_required.map(Box::new),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;
    use std::collections::HashSet;
    use vop_domain::validation::IssueSeverity;

    #[test]
    fn every_code_maps_to_an_error_status() {
        let names: HashSet<&str> = ApiErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(names.len(), ApiErrorCode::ALL.len());
        for c in ApiErrorCode::ALL {
            let s = c.http_status();
            assert!((400..600).contains(&s), "{c}");
            assert_eq!(serde_json::to_value(c).expect("ser"), c.as_str());
            json_round_trip(&c);
        }
        assert_eq!(ApiErrorCode::Unauthenticated.http_status(), 401);
        assert_eq!(ApiErrorCode::Conflict.http_status(), 409);
        assert_eq!(ApiErrorCode::AuthorizationDenied.http_status(), 403);
        assert_eq!(ApiErrorCode::ValidationFailed.http_status(), 422);
        assert_eq!(ApiErrorCode::ApprovalRequired.http_status(), 428);
        assert!(ApiErrorCode::Timeout.is_retryable());
        assert!(!ApiErrorCode::BadRequest.is_retryable());
    }

    #[test]
    fn error_constructors_and_body() {
        let issue = ValidationIssue {
            path: "cache.max_object".into(),
            severity: IssueSeverity::Error,
            message: "x".into(),
            req: "CACHE-002".into(),
        };
        let e = ApiError::validation(vec![issue]);
        assert_eq!(e.http_status(), 422);
        assert_eq!(e.to_string(), "validation_failed: 1 validation issue(s)");
        let b = e.body(Some("req-1".into()));
        json_round_trip(&b);
        assert_eq!(ApiError::from(b), e);

        let c = ApiError::conflict(ConflictBody {
            base_revision: RevisionId(3),
            current_revision: RevisionId(4),
            diff: vec![DiffEntry {
                path: "dns.mode".into(),
                base: Some("\"recursive\"".into()),
                ours: Some("\"forward\"".into()),
                theirs: None,
            }],
        });
        assert_eq!(c.http_status(), 409);
        assert!(c.message.contains("r3") && c.message.contains("r4"));
        json_round_trip(&c.body(None));
        let op = OperationId::new();
        let busy = ApiError::busy(op);
        assert_eq!(busy.body(None).operation_id, Some(op));
        let plain = serde_json::to_value(busy.body(None)).expect("ser");
        assert!(plain.get("confirmation_required").is_none(), "{plain}");

        let n = ApiError::needs_confirmation(
            "confirm",
            ConfirmationRequired {
                phrase: crate::confirm::APPLY.into(),
                plan_hash: "h".into(),
                steps: vec![crate::api::PlanStep {
                    name: "wan".into(),
                    description: "reconfigure WAN".into(),
                    impact: crate::api::ImpactKind::ForwardingInterruption,
                    expected_interruption_ms: Some(2_000),
                    privileged: false,
                }],
            },
        );
        assert_eq!(n.http_status(), 409);
        let b = n.body(None);
        json_round_trip(&b);
        assert_eq!(ApiError::from(b), n);
    }
}
