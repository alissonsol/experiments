//! Requirements: GUI-001, GUI-002, APP-003, APP-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42eabc73-188c-4732-b676-586e16b2f4bf
//!
//! Core endpoints (design 20.2): session, state, capabilities, alarms,
//! events (query and SSE stream), operations, attention, approvals, setup
//! status, autostart and the OpenAPI document, plus the two non-contract
//! session helpers used by `vopnsensectl` (login URL, admin CA).

use super::extract::{Json, Operator, Path, Query};
use super::{SESSION_ADMIN_CA, SESSION_LOGIN_TOKEN, accepted, ack};
use crate::app::AppState;
use crate::approvals::ApprovalSubject;
use crate::auth::{ConnInfo, Via, clear_cookies, cookie_value, session_cookies};
use crate::error::{ApiFailure, ApiResult};
use crate::events::sse_stream;
use crate::ops::{FnStep, OpSpec, StepError};
use axum::Router;
use axum::extract::State;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::sse::{KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use futures::StreamExt;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use vop_contracts::api::{
    AckAllResult, AlarmList, ApprovalDecisionRequest, ApprovalList, AttentionList, CapabilityList,
    EventsPage, EventsQuery, LoginRequest, OperationList, SESSION_COOKIE, SessionInfo,
    SetAttentionPreferences, SetupStatus, StartupRequest, paths,
};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::privileged::{PrivOp, PrivRequest, ServiceAction};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::Alarm;
use vop_domain::approval::{ApprovalDecision, ApprovalKind};
use vop_domain::attention::UserAttentionPrefs;
use vop_domain::ids::{AlarmId, ApprovalId, AttentionId, OperationId};
use vop_domain::operation::{Operation, ResourceDomain};
use vop_domain::state::StateSnapshot;

/// Unit enabled or disabled by `PUT /startup`.
pub const CONTROLLER_UNIT: &str = "vopnsensed.service";
/// Operations listed by `GET /operations`.
pub const OPERATION_LIST_LIMIT: u32 = 200;

/// Core routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(paths::SESSION_LOGIN, post(login))
        .route(paths::SESSION_LOGOUT, post(logout))
        .route(paths::SESSION, get(session))
        .route(SESSION_LOGIN_TOKEN, post(login_token))
        .route(SESSION_ADMIN_CA, get(admin_ca))
        .route(paths::STATE, get(state))
        .route(paths::CAPABILITIES, get(capabilities))
        .route(paths::ALARMS, get(alarms))
        .route(paths::ALARM_ACK, post(alarm_ack))
        .route(paths::EVENTS_STREAM, get(events_stream))
        .route(paths::EVENTS, get(events))
        .route(paths::OPERATIONS, get(operations))
        .route(paths::OPERATION, get(operation))
        .route(paths::OPERATION_CANCEL, post(operation_cancel))
        .route(paths::ATTENTION, get(attention))
        .route(paths::ATTENTION_ACK, post(attention_ack))
        .route(paths::ATTENTION_ACK_ALL, post(attention_ack_all))
        .route(paths::ATTENTION_PREFERENCES, get(prefs).put(set_prefs))
        .route(paths::APPROVALS, get(approvals))
        .route(paths::APPROVAL_APPROVE, post(approve))
        .route(paths::APPROVAL_DENY, post(deny))
        .route(paths::SETUP_STATUS, get(setup_status))
        .route(paths::STARTUP, put(startup))
        .route(paths::OPENAPI, get(openapi))
}

// ---------------------------------------------------------------- session

async fn login(
    State(ctx): State<AppState>,
    conn: Option<axum::Extension<ConnInfo>>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let Some(ConnInfo::Tcp { local, peer }) = conn.map(|c| c.0) else {
        return Err(ApiFailure::new(
            ApiErrorCode::BadRequest,
            "log in over the loopback HTTPS endpoint",
        ));
    };
    let token = req.ott.into_secret();
    let s = ctx.auth.login(token.expose(), (local, peer))?;
    let mut resp = axum::Json(s.info.clone()).into_response();
    for c in session_cookies(&s) {
        if let Ok(v) = HeaderValue::from_str(&c) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(resp)
}

async fn logout(State(ctx): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(c) = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| cookie_value(c, SESSION_COOKIE))
    {
        ctx.auth.logout(c);
    }
    let mut resp = ack();
    for c in clear_cookies() {
        if let Ok(v) = HeaderValue::from_str(&c) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

async fn session(
    State(ctx): State<AppState>,
    op: Operator,
    headers: HeaderMap,
) -> ApiResult<axum::Json<SessionInfo>> {
    if op.via == Via::Session {
        let cookie = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|c| cookie_value(c, SESSION_COOKIE))
            .ok_or_else(|| {
                ApiFailure::new(ApiErrorCode::Unauthenticated, "authentication required")
            })?;
        let (_, info) = ctx.auth.session(cookie)?;
        return Ok(axum::Json(info));
    }
    // Socket peers have no session: describe the peer itself (no CSRF
    // token is needed on the socket).
    Ok(axum::Json(SessionInfo {
        user: op.actor.user,
        uid: op.actor.uid,
        csrf_token: String::new(),
        expires_at: ctx.clock.now(),
        admin_cert_fp_sha256: ctx.auth.admin_cert_fp(),
    }))
}

/// Answer of the non-contract `POST /session/login-token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginUrl {
    /// `https://127.0.0.1:<port>/login#ott=<token>`.
    pub url: String,
    /// Token expiry.
    pub expires_at: UtcTimestamp,
    /// Expected admin server certificate fingerprint.
    pub admin_cert_fp_sha256: String,
}

async fn login_token(State(ctx): State<AppState>, op: Operator) -> ApiResult<axum::Json<LoginUrl>> {
    if op.via != Via::Socket {
        return Err(ApiFailure::new(
            ApiErrorCode::Forbidden,
            "login tokens are issued on the local socket only",
        ));
    }
    let t = ctx.auth.issue_login_token(&op.actor);
    Ok(axum::Json(LoginUrl {
        url: format!(
            "https://127.0.0.1:{}/login#ott={}",
            ctx.settings.https_port, t.token
        ),
        expires_at: t.expires_at,
        admin_cert_fp_sha256: ctx.auth.admin_cert_fp(),
    }))
}

/// Answer of the non-contract `GET /session/admin-ca`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminCa {
    /// PEM certificate of the local admin CA.
    pub pem: String,
    /// SHA-256 fingerprint (grouped hex).
    pub fingerprint_sha256: String,
}

async fn admin_ca(State(ctx): State<AppState>, _op: Operator) -> axum::Json<AdminCa> {
    let tls = ctx.admin_tls();
    axum::Json(AdminCa {
        pem: tls.ca.cert_pem(),
        fingerprint_sha256: tls.ca_fingerprint().grouped(),
    })
}

// ---------------------------------------------------------------- state

async fn state(State(ctx): State<AppState>) -> axum::Json<StateSnapshot> {
    axum::Json(ctx.state.snapshot())
}

async fn capabilities(State(ctx): State<AppState>) -> axum::Json<CapabilityList> {
    axum::Json(CapabilityList {
        capabilities: ctx.state.capabilities(),
    })
}

async fn alarms(State(ctx): State<AppState>) -> axum::Json<AlarmList> {
    axum::Json(AlarmList {
        alarms: ctx.state.alarms(),
    })
}

async fn alarm_ack(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<AlarmId>,
) -> ApiResult<axum::Json<Alarm>> {
    Ok(axum::Json(ctx.state.acknowledge_alarm(id, &op.actor)?))
}

// ---------------------------------------------------------------- events

async fn events(
    State(ctx): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> axum::Json<EventsPage> {
    axum::Json(ctx.bus.query(&q))
}

/// Resolves when the browser session behind a stream ends: at once on
/// logout (revocation token), otherwise at the next periodic check after
/// expiry or loss of group membership.
async fn session_ended(ctx: AppState, cookie: String, revoked: CancellationToken) {
    loop {
        tokio::select! {
            () = revoked.cancelled() => return,
            () = tokio::time::sleep(ctx.auth.stream_check_interval()) => {
                if !ctx.auth.revalidate(&cookie) {
                    return;
                }
            }
        }
    }
}

async fn events_stream(
    State(ctx): State<AppState>,
    op: Operator,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Response> {
    // Browser streams end with their session (logout, expiry, membership
    // loss); socket peers are checked per connection.
    let session_end: BoxFuture<'static, ()> = if op.via == Via::Session {
        let cookie = headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|c| cookie_value(c, SESSION_COOKIE))
            .map(str::to_owned)
            .unwrap_or_default();
        let revoked = ctx
            .auth
            .session_revoked(&cookie)
            .ok_or_else(|| ApiError::new(ApiErrorCode::Unauthenticated, "session ended"))?;
        Box::pin(session_ended(ctx.clone(), cookie, revoked))
    } else {
        Box::pin(std::future::pending())
    };
    let shutdown = ctx.shutdown.clone().cancelled_owned();
    let end = async move {
        tokio::select! {
            () = shutdown => {}
            () = session_end => {}
        }
    };
    let last_id = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let since = q.since.or(last_id).unwrap_or_else(|| ctx.bus.last_seq());
    let kinds: BTreeSet<_> = q.kinds().into_iter().collect();
    let (replay, rx) = ctx.bus.subscribe_from(since);
    let stream = sse_stream(replay, rx, kinds).take_until(end);
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    Ok(resp)
}

// ---------------------------------------------------------------- operations

async fn operations(State(ctx): State<AppState>) -> ApiResult<axum::Json<OperationList>> {
    Ok(axum::Json(OperationList {
        operations: ctx.ops.list(OPERATION_LIST_LIMIT)?,
    }))
}

async fn operation(
    State(ctx): State<AppState>,
    Path(id): Path<OperationId>,
) -> ApiResult<axum::Json<Operation>> {
    ctx.ops
        .get(id)?
        .map(axum::Json)
        .ok_or_else(|| ApiFailure::new(ApiErrorCode::NotFound, format!("operation {id} not found")))
}

async fn operation_cancel(
    State(ctx): State<AppState>,
    Path(id): Path<OperationId>,
) -> ApiResult<Response> {
    ctx.ops.cancel(id)?;
    Ok(ack())
}

// ---------------------------------------------------------------- attention

async fn attention(State(ctx): State<AppState>) -> ApiResult<axum::Json<AttentionList>> {
    Ok(axum::Json(AttentionList {
        items: ctx.attention.unacknowledged()?,
    }))
}

async fn attention_ack(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<AttentionId>,
) -> ApiResult<Response> {
    ctx.attention.acknowledge(id, &op.actor)?;
    Ok(ack())
}

async fn attention_ack_all(
    State(ctx): State<AppState>,
    op: Operator,
) -> ApiResult<axum::Json<AckAllResult>> {
    Ok(axum::Json(AckAllResult {
        acknowledged: ctx.attention.acknowledge_all(&op.actor)?,
    }))
}

async fn prefs(State(ctx): State<AppState>, op: Operator) -> axum::Json<UserAttentionPrefs> {
    axum::Json(ctx.attention.preferences(op.actor.uid))
}

async fn set_prefs(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<SetAttentionPreferences>,
) -> ApiResult<axum::Json<UserAttentionPrefs>> {
    Ok(axum::Json(
        ctx.attention.set_preferences(op.actor.uid, req)?,
    ))
}

// ---------------------------------------------------------------- approvals

async fn approvals(State(ctx): State<AppState>) -> axum::Json<ApprovalList> {
    axum::Json(ApprovalList {
        approvals: ctx.approvals.pending(),
    })
}

async fn decide(
    ctx: AppState,
    op: Operator,
    id: ApprovalId,
    decision: ApprovalDecision,
    req: ApprovalDecisionRequest,
) -> ApiResult<Response> {
    let resp = ctx.approvals.decide(id, decision, &op.actor, &req).await?;
    Ok(axum::Json(resp).into_response())
}

async fn approve(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<ApprovalId>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> ApiResult<Response> {
    decide(ctx, op, id, ApprovalDecision::Approved, req).await
}

async fn deny(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<ApprovalId>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> ApiResult<Response> {
    decide(ctx, op, id, ApprovalDecision::Denied, req).await
}

// ---------------------------------------------------------------- setup, startup

async fn setup_status(State(ctx): State<AppState>) -> ApiResult<axum::Json<SetupStatus>> {
    Ok(axum::Json(ctx.setup_status()?))
}

async fn startup(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<StartupRequest>,
) -> ApiResult<Response> {
    if ctx.is_setup() {
        return Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            "autostart is configured after setup",
        ));
    }
    let action = if req.autostart {
        ServiceAction::Enable
    } else {
        ServiceAction::Disable
    };
    let priv_op = PrivOp::ServiceControl {
        unit: CONTROLLER_UNIT.to_owned(),
        action,
    };
    let summary = format!(
        "{} autostart of {CONTROLLER_UNIT}",
        if req.autostart { "enable" } else { "disable" }
    );
    let token = if priv_op.approval_required() {
        Some(ctx.approvals.authorize_action(
            &op.actor,
            ApprovalKind::VmControl,
            &ApprovalSubject::PrivOp {
                op: priv_op.clone(),
            },
            &summary,
        )?)
    } else {
        None
    };
    let port = ctx.ports.privileged.clone();
    let request = Arc::new(parking_lot::Mutex::new(Some(PrivRequest::new(
        priv_op, token,
    ))));
    let step = FnStep::new(
        summary,
        Arc::new(move |_cx| {
            let port = port.clone();
            let request = request.clone();
            Box::pin(async move {
                let req = request
                    .lock()
                    .take()
                    .ok_or_else(|| StepError::new("the approval token was already used"))?;
                port.call(req)
                    .await
                    .map(|_| ())
                    .map_err(|e| StepError::new(e.to_string()))
            })
        }),
    );
    let id = ctx.ops.submit(
        OpSpec::new("startup.set", ResourceDomain::Independent)
            .step(step)
            .by(Some(op.actor), op.origin)
            .not_cancellable(),
    )?;
    Ok(accepted(id))
}

// ---------------------------------------------------------------- openapi

async fn openapi() -> Response {
    let mut resp = vop_contracts::openapi::COMMITTED_OPENAPI_JSON.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

impl From<ApiFailure> for ApiError {
    fn from(f: ApiFailure) -> Self {
        f.0
    }
}
