//! Requirements: GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d2f043-60e8-4a2f-b849-a05248af781f
//!
//! Request extractors that answer malformed input with the contract
//! error body instead of axum's plain-text rejections, plus the
//! authenticated-operator extractor.

use crate::auth::{Principal, Via};
use crate::error::ApiFailure;
use crate::ops::Origin;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts};
use axum::http::request::Parts;
use vop_contracts::errors::ApiErrorCode;
use vop_domain::ids::Actor;

/// Header with which `vopnsensectl` identifies itself (operation origin).
pub const CLIENT_HEADER: &str = "x-vop-client";

/// JSON body.
#[derive(Debug, Clone, FromRequest)]
#[from_request(via(axum::Json), rejection(ApiFailure))]
pub struct Json<T>(pub T);

/// Path parameters.
#[derive(Debug, Clone, FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(ApiFailure))]
pub struct Path<T>(pub T);

/// Query string.
#[derive(Debug, Clone, FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(ApiFailure))]
pub struct Query<T>(pub T);

impl From<JsonRejection> for ApiFailure {
    fn from(r: JsonRejection) -> Self {
        let code = match &r {
            JsonRejection::JsonDataError(_) => ApiErrorCode::ValidationFailed,
            JsonRejection::BytesRejection(_) if r.status().as_u16() == 413 => {
                ApiErrorCode::PayloadTooLarge
            }
            _ => ApiErrorCode::BadRequest,
        };
        ApiFailure::new(code, r.body_text())
    }
}

impl From<PathRejection> for ApiFailure {
    fn from(r: PathRejection) -> Self {
        ApiFailure::new(ApiErrorCode::BadRequest, r.body_text())
    }
}

impl From<QueryRejection> for ApiFailure {
    fn from(r: QueryRejection) -> Self {
        ApiFailure::new(ApiErrorCode::BadRequest, r.body_text())
    }
}

/// The authenticated operator of a request (inserted by the
/// authentication middleware) and where the request came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operator {
    /// The operator.
    pub actor: Actor,
    /// How the request was authenticated.
    pub via: Via,
    /// Operation origin.
    pub origin: Origin,
}

impl<S: Send + Sync> FromRequestParts<S> for Operator {
    type Rejection = ApiFailure;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let p = parts
            .extensions
            .get::<Principal>()
            .cloned()
            .ok_or_else(|| {
                ApiFailure::new(ApiErrorCode::Unauthenticated, "authentication required")
            })?;
        let ctl = parts
            .headers
            .get(CLIENT_HEADER)
            .is_some_and(|v| v.as_bytes() == b"vopnsensectl");
        let origin = if ctl && p.via == Via::Socket {
            Origin::Ctl
        } else {
            Origin::Gui
        };
        Ok(Operator {
            actor: p.actor,
            via: p.via,
            origin,
        })
    }
}
