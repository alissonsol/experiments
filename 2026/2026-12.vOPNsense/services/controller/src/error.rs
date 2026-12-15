//! Requirements: APP-002, APP-003, CFG-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42efd90e-9a09-49fe-8bb0-a83fd38540cf
//!
//! HTTP error mapping of the controller: every non-2xx API answer carries
//! the contract [`ErrorBody`](vop_contracts::errors::ErrorBody) with the
//! status that its [`ApiErrorCode`] mandates. Internal failures are logged
//! and answered with a generic message (no detail, no secret, no state leak).

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::fmt;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_storage::StorageError;

/// An API error turned into an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiFailure(pub ApiError);

/// Result type of handlers.
pub type ApiResult<T> = Result<T, ApiFailure>;

impl ApiFailure {
    /// A failure with `code` and `message`.
    pub fn new(code: ApiErrorCode, message: impl Into<String>) -> Self {
        ApiFailure(ApiError::new(code, message))
    }

    /// The error code.
    pub fn code(&self) -> ApiErrorCode {
        self.0.code
    }
}

impl fmt::Display for ApiFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for ApiFailure {}

impl From<ApiError> for ApiFailure {
    fn from(e: ApiError) -> Self {
        ApiFailure(e)
    }
}

impl From<StorageError> for ApiFailure {
    fn from(e: StorageError) -> Self {
        ApiFailure(storage_error(&e))
    }
}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        error_response(&self.0)
    }
}

/// The HTTP response for `e`.
pub fn error_response(e: &ApiError) -> Response {
    let status = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(e.body(None))).into_response()
}

/// Logs `detail` and returns a generic internal error (the detail never
/// reaches the client).
pub fn internal(detail: impl fmt::Display) -> ApiError {
    tracing::error!(%detail, "internal controller error");
    ApiError::new(
        ApiErrorCode::Internal,
        "internal error; see the controller journal",
    )
}

/// Maps a storage error to an API error.
pub fn storage_error(e: &StorageError) -> ApiError {
    match e {
        StorageError::NotFound(m) => ApiError::new(ApiErrorCode::NotFound, m.clone()),
        StorageError::Conflict(m) => ApiError::new(ApiErrorCode::Conflict, m.clone()),
        StorageError::InvalidTransition(m) => ApiError::new(ApiErrorCode::InvalidState, m.clone()),
        StorageError::InvalidInput(m) => ApiError::new(ApiErrorCode::BadRequest, m.clone()),
        other => internal(other),
    }
}

/// `501 Not Implemented` with the contract body (area skeletons).
pub fn not_implemented(what: &str) -> ApiFailure {
    ApiFailure::new(
        ApiErrorCode::Unsupported,
        format!("{what} is not implemented in this build"),
    )
}

/// `404 Not Found`.
pub fn not_found(what: impl fmt::Display) -> ApiFailure {
    ApiFailure::new(ApiErrorCode::NotFound, format!("{what} not found"))
}

/// `400 Bad Request`.
pub fn bad_request(message: impl Into<String>) -> ApiFailure {
    ApiFailure::new(ApiErrorCode::BadRequest, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use vop_contracts::errors::ErrorBody;

    async fn body_of(r: Response) -> (StatusCode, ErrorBody) {
        let status = r.status();
        let bytes = r
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default();
        (status, serde_json::from_slice(&bytes).expect("error body"))
    }

    #[tokio::test]
    async fn failures_carry_contract_status_and_body() {
        let (s, b) = body_of(not_implemented("x").into_response()).await;
        assert_eq!(s, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(b.code, ApiErrorCode::Unsupported);
        let (s, _) = body_of(not_found("op").into_response()).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = body_of(bad_request("no").into_response()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        let f = ApiFailure::new(ApiErrorCode::Conflict, "c");
        assert_eq!(f.code(), ApiErrorCode::Conflict);
        assert!(f.to_string().contains("conflict"));
    }

    #[tokio::test]
    async fn storage_errors_map_without_leaking_internals() {
        let cases = [
            (StorageError::NotFound("a".into()), ApiErrorCode::NotFound),
            (StorageError::Conflict("a".into()), ApiErrorCode::Conflict),
            (
                StorageError::InvalidTransition("a".into()),
                ApiErrorCode::InvalidState,
            ),
            (
                StorageError::InvalidInput("a".into()),
                ApiErrorCode::BadRequest,
            ),
            (StorageError::Decrypt, ApiErrorCode::Internal),
        ];
        for (e, code) in cases {
            let f: ApiFailure = e.into();
            assert_eq!(f.code(), code);
        }
        let (_, b) =
            body_of(ApiFailure::from(StorageError::Key("secret material".into())).into_response())
                .await;
        assert!(!b.message.contains("secret material"));
    }
}
