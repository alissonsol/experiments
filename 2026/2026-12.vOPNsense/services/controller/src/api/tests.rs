//! Requirements: GUI-001, GUI-002, APP-003, CFG-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a4add3-195d-4a26-82bd-c56104774c04
//! Router tests through `tower::ServiceExt::oneshot`: every contract
//! endpoint is routed, access control on both transports, CSRF, Host /
//! Origin, setup mode, audit, the configuration flow and the UI.

use super::*;
use crate::app::{AppContext, FakeApp, Mode};
use crate::auth::ConnInfo;
use axum::body::Body;
use axum::http::Request as HttpRequest;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;
use tower::ServiceExt;
use vop_contracts::api::{ENDPOINTS, HttpMethod};

const ADMIN_UID: u32 = 1000;
const ADMIN: ConnInfo = ConnInfo::Uds {
    uid: ADMIN_UID,
    gid: 1000,
    pid: Some(1),
};

fn tcp() -> ConnInfo {
    let local: SocketAddr = "127.0.0.1:47443".parse().expect("addr");
    let peer: SocketAddr = "127.0.0.1:50000".parse().expect("addr");
    ConnInfo::Tcp { local, peer }
}

struct Fx {
    _dir: tempfile::TempDir,
    app: FakeApp,
    router: Router,
}

fn fx_mode(mode: Mode) -> Fx {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake_with(dir.path(), mode).expect("fake");
    // In-memory requests carry made-up loopback addresses: the peer socket
    // belongs to the admin (uid 1000) unless a test says otherwise.
    app.accounts.pin_tcp_peer_uid(Some(ADMIN_UID));
    let router = router(app.ctx.clone());
    Fx {
        _dir: dir,
        app,
        router,
    }
}

fn fx() -> Fx {
    fx_mode(Mode::Normal)
}

struct Resp {
    status: u16,
    headers: axum::http::HeaderMap,
    body: Value,
    text: String,
}

async fn send(router: &Router, req: HttpRequest<Body>) -> Resp {
    let resp = router.clone().oneshot(req).await.expect("infallible");
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Resp {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        text,
    }
}

fn req(method: &str, path: &str, conn: Option<ConnInfo>, body: Option<Value>) -> HttpRequest<Body> {
    let mut b = HttpRequest::builder().method(method).uri(path);
    if matches!(conn, Some(ConnInfo::Tcp { .. })) {
        b = b.header("host", "127.0.0.1:47443");
    }
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    let mut r = b
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .expect("request");
    if let Some(c) = conn {
        r.extensions_mut().insert(c);
    }
    r
}

async fn call(f: &Fx, method: &str, path: &str, body: Option<Value>) -> Resp {
    send(
        &f.router,
        req(method, &format!("/api/v1{path}"), Some(ADMIN), body),
    )
    .await
}

fn concrete(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.starts_with('{') {
                if path.starts_with("/config") {
                    "1".to_owned()
                } else {
                    uuid::Uuid::new_v4().to_string()
                }
            } else {
                seg.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test]
async fn every_contract_endpoint_is_routed() {
    let f = fx();
    for ep in ENDPOINTS {
        if ep.path == paths::EVENTS_STREAM {
            continue;
        }
        let body = (ep.method != HttpMethod::Get).then(|| json!({}));
        let r = call(&f, ep.method.as_str(), &concrete(ep.path), body).await;
        assert_ne!(r.status, 405, "{} {}", ep.method.as_str(), ep.path);
        assert!(
            !(r.status == 404 && r.body["message"] == "no such endpoint"),
            "{} {} is not routed",
            ep.method.as_str(),
            ep.path
        );
    }
    let r = call(&f, "GET", "/nope", None).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (404, Some("not_found"))
    );
    let r = call(&f, "DELETE", paths::STATE, None).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (405, Some("method_not_allowed"))
    );
    // Area endpoints are served by their areas (GET /vm by lifecycle).
    let r = call(&f, "GET", paths::VM, None).await;
    assert!(!matches!(r.status, 404 | 405), "{}", r.status);
}

#[tokio::test]
async fn socket_access_requires_the_admin_group() {
    let f = fx();
    let r = call(&f, "GET", paths::STATE, None).await;
    assert_eq!(r.status, 200);
    assert!(r.body["lifecycle"].is_string() || r.body.is_object());
    let guest = ConnInfo::Uds {
        uid: 1001,
        gid: 1001,
        pid: None,
    };
    let r = send(&f.router, req("GET", "/api/v1/state", Some(guest), None)).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (403, Some("forbidden"))
    );
    let r = send(&f.router, req("GET", "/api/v1/state", None, None)).await;
    assert_eq!(r.status, 401);
    // Removing the user from the group takes effect on the next request.
    f.app.accounts.set_groups(1000, &[]);
    assert_eq!(call(&f, "GET", paths::STATE, None).await.status, 403);
}

#[tokio::test]
async fn security_headers_on_every_response() {
    let f = fx();
    for path in ["/api/v1/state", "/api/v1/nope", "/index.html"] {
        let r = send(&f.router, req("GET", path, Some(ADMIN), None)).await;
        assert_eq!(r.headers["content-security-policy"], CSP);
        assert_eq!(r.headers["x-content-type-options"], "nosniff");
        assert_eq!(r.headers["referrer-policy"], "no-referrer");
        assert_eq!(r.headers["cache-control"], "no-store");
    }
}

async fn browser_login(f: &Fx) -> (String, String) {
    let t = call(f, "POST", SESSION_LOGIN_TOKEN, None).await;
    assert_eq!(t.status, 200, "{}", t.text);
    let url = t.body["url"].as_str().expect("url").to_owned();
    assert!(url.starts_with("https://127.0.0.1:47443/login#ott="));
    let ott = url.rsplit('=').next().expect("ott").to_owned();
    let r = send(
        &f.router,
        req(
            "POST",
            "/api/v1/session/login",
            Some(tcp()),
            Some(json!({"ott": ott})),
        ),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.text);
    let cookies: Vec<String> = r
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().expect("ascii").to_owned())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("vop_session=") && c.contains("HttpOnly"))
    );
    let session = cookies[0].split(';').next().expect("cookie").to_owned();
    let csrf = r.body["csrf_token"].as_str().expect("csrf").to_owned();
    // Single use.
    let again = send(
        &f.router,
        req(
            "POST",
            "/api/v1/session/login",
            Some(tcp()),
            Some(json!({"ott": ott})),
        ),
    )
    .await;
    assert_eq!(again.status, 401);
    (session, csrf)
}

#[tokio::test]
async fn a_login_token_is_refused_from_another_users_connection() {
    let f = fx();
    let t = call(&f, "POST", SESSION_LOGIN_TOKEN, None).await;
    let ott = t.body["url"]
        .as_str()
        .expect("url")
        .rsplit('=')
        .next()
        .expect("ott")
        .to_owned();
    let login = || {
        req(
            "POST",
            "/api/v1/session/login",
            Some(tcp()),
            Some(json!({"ott": ott})),
        )
    };
    f.app.accounts.pin_tcp_peer_uid(Some(1001));
    assert_eq!(send(&f.router, login()).await.status, 401);
    f.app.accounts.pin_tcp_peer_uid(Some(ADMIN_UID));
    assert_eq!(send(&f.router, login()).await.status, 200);
}

fn with_cookie(mut r: HttpRequest<Body>, cookie: &str, csrf: Option<&str>) -> HttpRequest<Body> {
    r.headers_mut()
        .insert("cookie", cookie.parse().expect("hdr"));
    if let Some(c) = csrf {
        r.headers_mut()
            .insert("x-vop-csrf", c.parse().expect("hdr"));
    }
    r
}

#[tokio::test]
async fn browser_sessions_csrf_host_and_origin() {
    let f = fx();
    // No cookie: 401 without any state detail.
    let r = send(&f.router, req("GET", "/api/v1/state", Some(tcp()), None)).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.body["message"], "authentication required");
    assert!(!r.text.contains("lifecycle"));
    let (cookie, csrf) = browser_login(&f).await;
    let r = send(
        &f.router,
        with_cookie(
            req("GET", "/api/v1/state", Some(tcp()), None),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    let r = send(
        &f.router,
        with_cookie(
            req("GET", "/api/v1/session", Some(tcp()), None),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(r.body["user"], "operator");
    assert_eq!(r.body["csrf_token"], csrf.as_str());
    // Mutations need the CSRF header.
    let r = send(
        &f.router,
        with_cookie(
            req("POST", "/api/v1/attention/ack-all", Some(tcp()), None),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (403, Some("csrf_failed"))
    );
    let r = send(
        &f.router,
        with_cookie(
            req("POST", "/api/v1/attention/ack-all", Some(tcp()), None),
            &cookie,
            Some("wrong"),
        ),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = send(
        &f.router,
        with_cookie(
            req("POST", "/api/v1/attention/ack-all", Some(tcp()), None),
            &cookie,
            Some(&csrf),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    // Host and Origin.
    let mut bad_host = with_cookie(
        req("GET", "/api/v1/state", Some(tcp()), None),
        &cookie,
        None,
    );
    bad_host
        .headers_mut()
        .insert("host", "evil.example:47443".parse().expect("hdr"));
    let r = send(&f.router, bad_host).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (421, Some("invalid_host"))
    );
    let mut bad_origin = with_cookie(
        req("GET", "/api/v1/state", Some(tcp()), None),
        &cookie,
        None,
    );
    bad_origin
        .headers_mut()
        .insert("origin", "https://evil.example".parse().expect("hdr"));
    assert_eq!(send(&f.router, bad_origin).await.status, 403);
    // Login tokens are not issued over HTTPS; login is not done over the socket.
    let r = send(
        &f.router,
        with_cookie(
            req("POST", "/api/v1/session/login-token", Some(tcp()), None),
            &cookie,
            Some(&csrf),
        ),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = call(&f, "POST", paths::SESSION_LOGIN, Some(json!({"ott": "00"}))).await;
    assert_eq!(r.status, 400);
    // Logout ends the session.
    let r = send(
        &f.router,
        with_cookie(
            req("POST", "/api/v1/session/logout", Some(tcp()), None),
            &cookie,
            Some(&csrf),
        ),
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        r.headers
            .get_all("set-cookie")
            .iter()
            .any(|v| v.to_str().is_ok_and(|s| s.contains("Max-Age=0")))
    );
    let r = send(
        &f.router,
        with_cookie(
            req("GET", "/api/v1/state", Some(tcp()), None),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = send(
        &f.router,
        with_cookie(
            req("GET", "/api/v1/state", Some(tcp()), None),
            "vop_session=bogus",
            None,
        ),
    )
    .await;
    assert_eq!(r.status, 401);
}

#[tokio::test]
async fn socket_session_info_admin_ca_and_openapi() {
    let f = fx();
    let r = call(&f, "GET", paths::SESSION, None).await;
    assert_eq!(r.body["uid"], 1000);
    let r = call(&f, "GET", SESSION_ADMIN_CA, None).await;
    assert!(
        r.body["pem"]
            .as_str()
            .is_some_and(|p| p.contains("BEGIN CERTIFICATE"))
    );
    let r = call(&f, "GET", paths::OPENAPI, None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.headers["content-type"], "application/json");
    assert!(r.body["openapi"].is_string());
}

#[tokio::test]
async fn setup_mode_serves_only_the_setup_subset() {
    let f = fx_mode(Mode::Setup);
    assert_eq!(call(&f, "GET", paths::STATE, None).await.status, 200);
    assert_eq!(
        call(&f, "GET", paths::SETUP_STATUS, None).await.body["step"],
        "runtime_root"
    );
    assert_eq!(call(&f, "GET", paths::CONFIG, None).await.status, 200);
    let r = call(&f, "GET", paths::VM, None).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (503, Some("service_unavailable"))
    );
    assert_eq!(call(&f, "GET", paths::CA, None).await.status, 503);
    let r = call(&f, "PUT", paths::STARTUP, Some(json!({"autostart": true}))).await;
    assert_eq!(r.status, 503);
    assert!(
        setup_allowed("/host/inventory") && setup_allowed("/session") && !setup_allowed("/hostile")
    );
}

#[tokio::test]
async fn mutations_are_audited() {
    let f = fx();
    call(&f, "POST", paths::ATTENTION_ACK_ALL, None).await;
    call(&f, "GET", paths::STATE, None).await;
    let audit = f.app.ctx.db.with(|d| d.list_audit(10)).expect("audit");
    assert!(
        audit
            .iter()
            .any(|a| a.entry.action == "POST /attention/ack-all"
                && a.entry.uid == 1000
                && a.entry.outcome == "ok")
    );
    assert!(!audit.iter().any(|a| a.entry.action.starts_with("GET")));
}

#[tokio::test]
async fn malformed_input_gets_contract_errors() {
    let f = fx();
    let mut r = req("POST", "/api/v1/config/drafts", Some(ADMIN), None);
    r.headers_mut()
        .insert("content-type", "application/json".parse().expect("hdr"));
    *r.body_mut() = Body::from("{not json");
    let resp = send(&f.router, r).await;
    assert_eq!(
        (resp.status, resp.body["code"].as_str()),
        (400, Some("bad_request"))
    );
    let resp = call(&f, "POST", paths::CONFIG_DRAFTS, Some(json!({"config": 5}))).await;
    assert_eq!(resp.status, 422);
    let resp = call(&f, "GET", "/operations/not-a-uuid", None).await;
    assert_eq!(resp.status, 400);
    let resp = call(&f, "GET", "/events?since=abc", None).await;
    assert_eq!(resp.status, 400);
}

#[tokio::test]
async fn configuration_flow_over_the_api() {
    let f = fx();
    let cfg = serde_json::to_value(crate::testkit::valid_config()).expect("json");
    let d = call(
        &f,
        "POST",
        paths::CONFIG_DRAFTS,
        Some(json!({"config": cfg})),
    )
    .await;
    assert_eq!(d.status, 200, "{}", d.text);
    let id = d.body["id"].as_u64().expect("id");
    assert_eq!(
        call(&f, "GET", &format!("/config/drafts/{id}"), None)
            .await
            .status,
        200
    );
    let v = call(&f, "POST", &format!("/config/drafts/{id}/validate"), None).await;
    assert_eq!(v.body["valid"], true, "{}", v.text);
    let p = call(&f, "POST", &format!("/config/drafts/{id}/plan"), None).await;
    assert_eq!(p.status, 200, "{}", p.text);
    let hash = p.body["plan_hash"].as_str().expect("hash").to_owned();
    let confirmation = if p.body["requires_approval"] == true {
        Some(crate::confirm::APPLY)
    } else {
        None
    };
    let a = call(
        &f,
        "POST",
        &format!("/config/drafts/{id}/approve"),
        Some(json!({"plan_hash": hash, "confirmation": confirmation})),
    )
    .await;
    assert_eq!(a.status, 200, "{}", a.text);
    let ap = call(
        &f,
        "POST",
        &format!("/config/drafts/{id}/apply"),
        Some(json!({"plan_hash": hash})),
    )
    .await;
    assert_eq!(ap.status, 202, "{}", ap.text);
    let opid: vop_domain::ids::OperationId =
        serde_json::from_value(ap.body["operation_id"].clone()).expect("id");
    let op = f.app.ctx.ops.wait(opid).await.expect("op");
    assert!(op.state.is_terminal());
    let view = call(&f, "GET", paths::CONFIG, None).await;
    assert_eq!(view.body["revision"].as_u64(), Some(id));
    assert_eq!(
        call(&f, "GET", paths::CONFIG_REVISIONS, None).await.status,
        200
    );
    let e = call(&f, "GET", "/config/export?format=json", None).await;
    assert_eq!(e.headers["content-type"], "application/json");
    let e = call(&f, "GET", paths::CONFIG_EXPORT, None).await;
    assert_eq!(e.headers["content-type"], "application/toml");
    let imp = call(
        &f,
        "POST",
        paths::CONFIG_IMPORT,
        Some(json!({"content": e.text, "format": "toml"})),
    )
    .await;
    assert_eq!(imp.status, 200, "{}", imp.text);
    let id2 = imp.body["id"].as_u64().expect("id");
    let patched = call(
        &f,
        "PATCH",
        &format!("/config/drafts/{id2}"),
        Some(json!({"expected": id2, "patch": {"failure": null}})),
    )
    .await;
    assert!(
        patched.status == 200 || patched.status == 422,
        "{}",
        patched.text
    );
    let disc = call(&f, "POST", &format!("/config/drafts/{id2}/discard"), None).await;
    assert!(disc.status == 200 || disc.status == 409, "{}", disc.text);
}

#[tokio::test]
async fn operations_attention_approvals_alarms_and_startup() {
    let f = fx();
    let r = call(&f, "PUT", paths::STARTUP, Some(json!({"autostart": true}))).await;
    assert_eq!(r.status, 202, "{}", r.text);
    let opid: vop_domain::ids::OperationId =
        serde_json::from_value(r.body["operation_id"].clone()).expect("id");
    let op = f.app.ctx.ops.wait(opid).await.expect("op");
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{op:?}"
    );
    assert!(
        f.app
            .privileged
            .requests()
            .iter()
            .any(|q| q.op.name() == "service_control")
    );
    let list = call(&f, "GET", paths::OPERATIONS, None).await;
    assert!(
        list.body["operations"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert_eq!(
        call(&f, "GET", &format!("/operations/{opid}"), None)
            .await
            .status,
        200
    );
    assert_eq!(
        call(&f, "POST", &format!("/operations/{opid}/cancel"), None)
            .await
            .status,
        409
    );
    let missing = uuid::Uuid::new_v4();
    assert_eq!(
        call(&f, "GET", &format!("/operations/{missing}"), None)
            .await
            .status,
        404
    );
    // Helper refusal: the operation fails, nothing else changes.
    f.app.privileged.set_deny_all(true);
    let r = call(&f, "PUT", paths::STARTUP, Some(json!({"autostart": false}))).await;
    let opid: vop_domain::ids::OperationId =
        serde_json::from_value(r.body["operation_id"].clone()).expect("id");
    let op = f.app.ctx.ops.wait(opid).await.expect("op");
    assert_eq!(op.state, vop_domain::operation::OperationState::Failed);
    // Attention.
    let att = call(&f, "GET", paths::ATTENTION, None).await;
    assert!(att.body["items"].is_array());
    assert_eq!(
        call(&f, "POST", &format!("/attention/{missing}/ack"), None)
            .await
            .status,
        404
    );
    if let Some(item) = att.body["items"].as_array().and_then(|a| a.first()) {
        let id = item["id"].as_str().expect("id");
        assert_eq!(
            call(&f, "POST", &format!("/attention/{id}/ack"), None)
                .await
                .status,
            200
        );
    }
    let prefs = call(&f, "GET", paths::ATTENTION_PREFERENCES, None).await;
    assert_eq!(prefs.status, 200);
    let put = call(
        &f,
        "PUT",
        paths::ATTENTION_PREFERENCES,
        Some(prefs.body.clone()),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text);
    // Approvals and alarms.
    assert!(call(&f, "GET", paths::APPROVALS, None).await.body["approvals"].is_array());
    let r = call(
        &f,
        "POST",
        &format!("/approvals/{missing}/approve"),
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, 404);
    let r = call(
        &f,
        "POST",
        &format!("/approvals/{missing}/deny"),
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, 404);
    let alarm = f.app.ctx.state.raise_alarm(
        "test_alarm",
        vop_domain::alarm::AlarmSeverity::Warning,
        vop_domain::security::Component::Controller,
        "test",
    );
    assert!(
        call(&f, "GET", paths::ALARMS, None).await.body["alarms"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
    assert_eq!(
        call(&f, "POST", &format!("/alarms/{}/ack", alarm.id), None)
            .await
            .status,
        200
    );
    assert!(call(&f, "GET", paths::CAPABILITIES, None).await.body["capabilities"].is_array());
}

#[tokio::test]
async fn events_query_and_stream() {
    let f = fx();
    f.app.ctx.state.raise_alarm(
        "ev_alarm",
        vop_domain::alarm::AlarmSeverity::Warning,
        vop_domain::security::Component::Controller,
        "ev",
    );
    let page = call(&f, "GET", "/events?since=0", None).await;
    assert!(
        page.body["events"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "{}",
        page.text
    );
    let mut r = req("GET", "/api/v1/events/stream?since=0", Some(ADMIN), None);
    r.headers_mut()
        .insert("last-event-id", "0".parse().expect("hdr"));
    let resp = f.router.clone().oneshot(r).await.expect("resp");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let mut body = resp.into_body();
    let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("frame in time")
        .expect("some")
        .expect("ok");
    let text = String::from_utf8_lossy(frame.data_ref().expect("data")).into_owned();
    assert!(text.contains("event:") && text.contains("id:"), "{text}");
    f.app.ctx.shutdown.cancel();
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(_)) = body.frame().await {}
    })
    .await;
    assert!(end.is_ok(), "the stream ends on shutdown");
}

async fn open_browser_stream(f: &Fx, cookie: &str) -> Body {
    let r = with_cookie(
        req("GET", "/api/v1/events/stream", Some(tcp()), None),
        cookie,
        None,
    );
    let resp = f.router.clone().oneshot(r).await.expect("resp");
    assert_eq!(resp.status().as_u16(), 200);
    resp.into_body()
}

async fn stream_ends(body: &mut Body, limit: Duration) -> bool {
    tokio::time::timeout(limit, async {
        while let Some(Ok(_)) = body.frame().await {}
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn browser_streams_end_with_their_session() {
    let f = fx();
    // Logout ends the stream at once.
    let (cookie, csrf) = browser_login(&f).await;
    let mut body = open_browser_stream(&f, &cookie).await;
    let r = send(
        &f.router,
        with_cookie(
            req("POST", "/api/v1/session/logout", Some(tcp()), None),
            &cookie,
            Some(&csrf),
        ),
    )
    .await;
    assert!(r.status < 300, "{}", r.text);
    assert!(stream_ends(&mut body, Duration::from_secs(5)).await);
    // An ended session cannot open a stream.
    let r = send(
        &f.router,
        with_cookie(
            req("GET", "/api/v1/events/stream", Some(tcp()), None),
            &cookie,
            None,
        ),
    )
    .await;
    assert_eq!(r.status, 401);
}

#[tokio::test]
async fn browser_streams_end_when_the_session_expires() {
    let f = fx();
    assert_eq!(
        f.app.ctx.auth.stream_check_interval(),
        Duration::from_secs(60)
    );
    f.app
        .ctx
        .auth
        .set_stream_check_interval(Duration::from_millis(20));
    let (cookie, _) = browser_login(&f).await;
    let mut body = open_browser_stream(&f, &cookie).await;
    f.app
        .clock
        .advance_ms(vop_contracts::api::SESSION_IDLE_MS + 1);
    assert!(stream_ends(&mut body, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn web_ui_is_served_with_spa_fallback() {
    let dir = tempfile::tempdir().expect("tmp");
    let ui = dir.path().join("ui");
    std::fs::create_dir_all(ui.join("assets")).expect("mkdir");
    std::fs::write(ui.join("index.html"), "<html>vOPNsense</html>").expect("write");
    std::fs::write(ui.join("assets/app.js"), "console.log(1)").expect("write");
    let mut settings = crate::app::Settings::in_dir(Mode::Normal, &dir.path().join("state"));
    settings.ui_dir = Some(ui);
    let app = AppContext::fake(&dir.path().join("state0")).expect("fake");
    let ctx = AppContext::build(
        settings,
        app.ctx.ports.clone(),
        app.clock.clone(),
        app.ctx.approvals.key().clone(),
        (*app.ctx.admin_tls()).clone(),
        None,
    )
    .expect("build");
    let router = router(ctx);
    for (path, want) in [
        ("/", "vOPNsense"),
        ("/login", "vOPNsense"),
        ("/assets/app.js", "console"),
    ] {
        let r = send(&router, req("GET", path, Some(tcp()), None)).await;
        assert_eq!(r.status, 200, "{path}");
        assert!(r.text.contains(want), "{path}: {}", r.text);
    }
    let r = send(&router, req("GET", "/", Some(tcp()), None)).await;
    assert_eq!(r.headers["content-security-policy"], CSP);
    let f = fx();
    let r = send(&f.router, req("GET", "/", Some(tcp()), None)).await;
    assert_eq!(r.status, 404);
}
