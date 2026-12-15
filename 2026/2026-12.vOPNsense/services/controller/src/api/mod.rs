//! Requirements: GUI-001, GUI-002, APP-003, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427f637e-a2b6-423e-9729-10db5a10d649
//!
//! The administrative HTTP API under `/api/v1` (design 20) and the web UI
//! (design 7.2). One router serves both transports; [`crate::server`]
//! attaches a [`ConnInfo`] to every request:
//!
//! 1. `security_headers`: CSP `default-src 'self'`, `nosniff`,
//!    `no-referrer`, `DENY` framing and `no-store` on every response;
//! 2. `loopback_guard` (HTTPS only): exact loopback `Host`, matching
//!    `Origin` (design 7.2: anti DNS rebinding / cross-site);
//! 3. `authenticate` (API): peer credentials on the socket, session cookie
//!    and CSRF double submit on HTTPS; `401`/`403` bodies never reveal
//!    state;
//! 4. `setup_gate`: in setup mode only the setup subset is served (`503`);
//! 5. `audit`: every mutation is recorded with uid, method, path, status.
//!
//! Core endpoints live in [`core`] and [`config`]; the four areas register
//! theirs via [`crate::areas::routes`].

pub mod config;
pub mod core;
pub mod extract;
pub mod ui;

use crate::app::AppState;
use crate::auth::{ConnInfo, Principal, Via, cookie_value};
use crate::error::{ApiFailure, error_response};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use vop_contracts::api::{API_PREFIX, CSRF_HEADER, SESSION_COOKIE, paths};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_storage::db::records::NewAudit;

/// Content-Security-Policy of every response.
pub const CSP: &str = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'";

/// Extra (non-contract) endpoint: one-time login URL, socket peers only.
pub const SESSION_LOGIN_TOKEN: &str = "/session/login-token";
/// Extra (non-contract) endpoint: the admin CA certificate (PEM).
pub const SESSION_ADMIN_CA: &str = "/session/admin-ca";

/// Path prefixes served in setup mode (design 5.1).
pub const SETUP_ALLOWED: [&str; 14] = [
    "/session",
    paths::STATE,
    paths::CAPABILITIES,
    paths::ALARMS,
    "/events",
    paths::OPERATIONS,
    paths::ATTENTION,
    paths::APPROVALS,
    "/setup",
    "/host",
    paths::NETWORK_INTERFACES,
    paths::NETWORK_MGMT_PROPOSAL,
    paths::CONFIG,
    paths::OPENAPI,
];

/// The complete application router.
pub fn router(ctx: AppState) -> Router {
    let api = Router::new()
        .merge(core::routes())
        .merge(config::routes())
        .merge(crate::areas::routes())
        .fallback(api_not_found)
        .method_not_allowed_fallback(api_method_not_allowed)
        .layer(from_fn_with_state(ctx.clone(), audit))
        .layer(from_fn_with_state(ctx.clone(), setup_gate))
        .layer(from_fn_with_state(ctx.clone(), authenticate));
    Router::new()
        .nest(API_PREFIX, api)
        .merge(ui::routes(&ctx))
        .layer(from_fn_with_state(ctx.clone(), loopback_guard))
        .layer(from_fn(security_headers))
        .with_state(ctx)
}

/// Path relative to [`API_PREFIX`] (middleware may see either form).
fn api_path(req: &Request) -> String {
    let p = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| req.uri().path().to_owned(), |o| o.path().to_owned());
    p.strip_prefix(API_PREFIX).map_or(p.clone(), str::to_owned)
}

async fn api_not_found() -> ApiFailure {
    ApiFailure::new(ApiErrorCode::NotFound, "no such endpoint")
}

async fn api_method_not_allowed() -> ApiFailure {
    ApiFailure::new(
        ApiErrorCode::MethodNotAllowed,
        "method not allowed for this endpoint",
    )
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    h.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

fn header_str<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

async fn loopback_guard(State(ctx): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(ConnInfo::Tcp { .. }) = req.extensions().get::<ConnInfo>() {
        let host = header_str(&req, header::HOST.as_str())
            .map(str::to_owned)
            .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()));
        let origin = header_str(&req, header::ORIGIN.as_str());
        if let Err(e) = ctx.auth.check_origin(host.as_deref(), origin) {
            return error_response(&e);
        }
    }
    next.run(req).await
}

fn is_mutation(m: &Method) -> bool {
    !matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

async fn authenticate(State(ctx): State<AppState>, mut req: Request, next: Next) -> Response {
    let principal = match req.extensions().get::<ConnInfo>().copied() {
        Some(ConnInfo::Uds { uid, .. }) => match ctx.auth.authorize_peer(uid) {
            Ok(actor) => Principal {
                actor,
                via: Via::Socket,
            },
            Err(e) => return error_response(&e),
        },
        Some(ConnInfo::Tcp { .. }) => {
            let path = api_path(&req);
            if path == paths::SESSION_LOGIN && req.method() == Method::POST {
                return next.run(req).await;
            }
            let cookie = header_str(&req, header::COOKIE.as_str())
                .and_then(|c| cookie_value(c, SESSION_COOKIE));
            let Some(cookie) = cookie else {
                return error_response(&ApiError::new(
                    ApiErrorCode::Unauthenticated,
                    "authentication required",
                ));
            };
            let (actor, info) = match ctx.auth.session(cookie) {
                Ok(s) => s,
                Err(e) => return error_response(&e),
            };
            if is_mutation(req.method())
                && let Err(e) = ctx.auth.check_csrf(&info, header_str(&req, CSRF_HEADER))
            {
                return error_response(&e);
            }
            Principal {
                actor,
                via: Via::Session,
            }
        }
        None => {
            return error_response(&ApiError::new(
                ApiErrorCode::Unauthenticated,
                "authentication required",
            ));
        }
    };
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// True when `path` (relative to the API prefix) is served in setup mode.
pub fn setup_allowed(path: &str) -> bool {
    SETUP_ALLOWED.iter().any(|p| {
        path == *p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

async fn setup_gate(State(ctx): State<AppState>, req: Request, next: Next) -> Response {
    if ctx.is_setup() && !setup_allowed(&api_path(&req)) {
        return error_response(&ApiError::new(
            ApiErrorCode::ServiceUnavailable,
            "not available in setup mode; finish setup first",
        ));
    }
    next.run(req).await
}

async fn audit(State(ctx): State<AppState>, req: Request, next: Next) -> Response {
    if !is_mutation(req.method()) {
        return next.run(req).await;
    }
    let principal = req.extensions().get::<Principal>().cloned();
    let action = format!("{} {}", req.method(), api_path(&req));
    let resp = next.run(req).await;
    let (uid, user) =
        principal.map_or((0, "anonymous".to_owned()), |p| (p.actor.uid, p.actor.user));
    let status = resp.status();
    let entry = NewAudit {
        uid,
        user,
        action,
        target: String::new(),
        before_hash: None,
        after_hash: None,
        outcome: if status.is_success() {
            "ok".to_owned()
        } else {
            format!("http {}", status.as_u16())
        },
    };
    let now = crate::convert::ts(ctx.clock.now());
    if let Err(e) = ctx.db.with(|d| d.append_audit(&entry, now)) {
        tracing::warn!(error = %e, "audit entry not recorded");
    }
    resp
}

/// `202 Accepted` with the operation id.
pub fn accepted(id: vop_domain::ids::OperationId) -> Response {
    (
        StatusCode::ACCEPTED,
        axum::Json(vop_contracts::api::OperationAccepted { operation_id: id }),
    )
        .into_response()
}

/// `200 {"ok": true}`.
pub fn ack() -> Response {
    axum::Json(vop_contracts::api::Ack { ok: true }).into_response()
}

#[cfg(test)]
mod tests;
