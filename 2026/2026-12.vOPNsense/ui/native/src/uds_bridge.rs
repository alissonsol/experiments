//! Requirements: APP-003, APP-004, GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428fcadb-4853-4243-a60a-de599fa0583c
//!
//! HTTP/1.1 client of the controller's Unix socket (design 20.1, 21.1): the
//! native GUI reaches the controller only through `/run/vopnsense/api.sock`
//! (installed service) or the abstract socket `@vopnsense-controller` (setup
//! mode), where the controller authenticates the desktop user by
//! `SO_PEERCRED`. `VOPNSENSE_API_SOCK` overrides the endpoint (a path, or
//! `@name` for an abstract socket). No network socket is ever opened.
//!
//! The GUI authenticates the controller in turn ([`PeerTrust`]): after
//! connecting it reads the listener's `SO_PEERCRED` and accepts only root or
//! the `vopnsense` system user, plus the GUI's own uid for the abstract
//! socket and for explicit overrides (a setup-mode controller runs as the
//! desktop user). Abstract names carry no file permissions, so without this
//! check any local user could impersonate the controller. When the service
//! is installed (`/etc/vopnsense/install.toml` exists) or its socket exists
//! but refuses, the bridge reports `controller unresponsive` and never falls
//! back to a setup-mode controller (design 3.4, APP-004).
//!
//! [`UdsBridge::call`] forwards one validated webview request and returns
//! its status and JSON body (or the raw bytes of a download);
//! [`UdsBridge::open_stream`] opens the SSE stream relayed by
//! [`crate::relay`].

use crate::request::{ApiRequest, RequestError, ValidatedRequest, stream_request};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixStream;
use vop_contracts::api::API_PREFIX;
use vop_contracts::errors::{ApiError, ApiErrorCode};

/// Environment variable overriding the controller socket.
pub const SOCKET_ENV: &str = "VOPNSENSE_API_SOCK";
/// Socket of the installed service.
pub const DEFAULT_SOCKET: &str = "/run/vopnsense/api.sock";
/// Abstract socket of the setup-mode controller (without the leading `@`).
pub const SETUP_ABSTRACT_SOCKET: &str = "vopnsense-controller";
/// Present once the service is installed (design 3.4).
pub const INSTALL_MARKER: &str = "/etc/vopnsense/install.toml";
/// System user the installed controller runs as.
pub const SERVICE_USER: &str = "vopnsense";
/// Largest JSON response accepted (bytes).
pub const MAX_JSON_RESPONSE: usize = 32 * 1024 * 1024;
/// Largest download accepted (bytes).
pub const MAX_DOWNLOAD: usize = 512 * 1024 * 1024;

/// A controller endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Filesystem socket.
    Path(PathBuf),
    /// Linux abstract socket (name without the leading NUL/`@`).
    Abstract(String),
}

impl Endpoint {
    /// Path form understood by tokio (abstract names start with NUL).
    fn socket_path(&self) -> PathBuf {
        match self {
            Endpoint::Path(p) => p.clone(),
            Endpoint::Abstract(name) => PathBuf::from(format!("\0{name}")),
        }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Path(p) => write!(f, "{}", p.display()),
            Endpoint::Abstract(name) => write!(f, "@{name}"),
        }
    }
}

/// Endpoints to try, in order: the override, else the service socket then
/// the setup-mode abstract socket.
pub fn endpoints_from(value: Option<OsString>) -> Vec<Endpoint> {
    match value {
        Some(v) if !v.is_empty() => {
            let s = v.to_string_lossy();
            match s.strip_prefix('@') {
                Some(name) if !name.is_empty() => vec![Endpoint::Abstract(name.to_owned())],
                _ => vec![Endpoint::Path(PathBuf::from(v))],
            }
        }
        _ => vec![
            Endpoint::Path(PathBuf::from(DEFAULT_SOCKET)),
            Endpoint::Abstract(SETUP_ABSTRACT_SOCKET.to_owned()),
        ],
    }
}

/// Uid of `user` in an `/etc/passwd`-format text.
pub fn uid_from_passwd(passwd: &str, user: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == user)
            .then(|| fields.nth(1)?.parse().ok())
            .flatten()
    })
}

/// This process's uid (owner of `/proc/self`; no libc call needed).
pub fn own_uid() -> Option<u32> {
    std::fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// Which listener uids the GUI accepts as the controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTrust {
    /// Uids of the installed service (root and the `vopnsense` user).
    service: Vec<u32>,
    /// The GUI's own uid: accepted for the abstract socket and overrides.
    own: Option<u32>,
}

impl PeerTrust {
    /// Trust `service` uids everywhere and `own` where a setup-mode or
    /// explicitly chosen controller may run as the desktop user.
    pub fn new(service: Vec<u32>, own: Option<u32>) -> Self {
        PeerTrust { service, own }
    }

    /// Root, the `vopnsense` user from `/etc/passwd` and this process's uid.
    pub fn system() -> Self {
        let mut service = vec![0];
        if let Some(uid) = std::fs::read_to_string("/etc/passwd")
            .ok()
            .and_then(|p| uid_from_passwd(&p, SERVICE_USER))
        {
            service.push(uid);
        }
        Self::new(service, own_uid())
    }

    /// True when a listener running as `uid` may serve `ep`. The service
    /// socket must be served by the service; other endpoints (the abstract
    /// setup-mode socket, explicit overrides) may also be the GUI's own uid.
    pub fn allows(&self, ep: &Endpoint, uid: u32) -> bool {
        if self.service.contains(&uid) {
            return true;
        }
        let own_allowed = match ep {
            Endpoint::Abstract(_) => true,
            Endpoint::Path(p) => p != Path::new(DEFAULT_SOCKET),
        };
        own_allowed && self.own == Some(uid)
    }
}

/// Why a request did not produce an answer from the controller.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// Refused before sending.
    #[error(transparent)]
    Invalid(#[from] RequestError),
    /// No endpoint accepted the connection.
    #[error("controller unreachable: {0}")]
    Unreachable(String),
    /// No answer in time.
    #[error("controller did not answer within {} s", .0.as_secs())]
    Timeout(Duration),
    /// HTTP-level failure.
    #[error("controller connection failed: {0}")]
    Protocol(String),
    /// Response larger than the limit.
    #[error("response larger than {0} bytes")]
    TooLarge(usize),
    /// Non-success status where a success was required (downloads, stream).
    #[error("HTTP {status}")]
    Status {
        /// Status code.
        status: u16,
        /// JSON body (or `null`).
        body: serde_json::Value,
    },
}

/// Rejection value of the `api` command, as the webview sees it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BridgeFailure {
    /// HTTP status; `0` when the controller gave no answer.
    pub status: u16,
    /// API error body (`ErrorBody`) or `null`.
    pub body: serde_json::Value,
    /// Human-readable message (never contains secrets).
    pub message: String,
}

impl BridgeError {
    /// The value returned to the webview.
    pub fn to_failure(&self) -> BridgeFailure {
        let message = self.to_string();
        let local = |code: ApiErrorCode| {
            serde_json::to_value(ApiError::new(code, message.clone()).body(None))
                .unwrap_or_default()
        };
        match self {
            BridgeError::Invalid(_) => BridgeFailure {
                status: 400,
                body: local(ApiErrorCode::BadRequest),
                message,
            },
            BridgeError::Unreachable(_) | BridgeError::Protocol(_) => BridgeFailure {
                status: 0,
                body: local(ApiErrorCode::ServiceUnavailable),
                message,
            },
            BridgeError::Timeout(_) => BridgeFailure {
                status: 0,
                body: local(ApiErrorCode::Timeout),
                message,
            },
            BridgeError::TooLarge(_) => BridgeFailure {
                status: 0,
                body: local(ApiErrorCode::PayloadTooLarge),
                message,
            },
            BridgeError::Status { status, body } => BridgeFailure {
                status: *status,
                body: body.clone(),
                message,
            },
        }
    }
}

impl From<hyper::Error> for BridgeError {
    fn from(e: hyper::Error) -> Self {
        BridgeError::Protocol(e.to_string())
    }
}

/// Answer to a JSON request.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApiReply {
    /// HTTP status.
    pub status: u16,
    /// JSON body; a non-JSON body becomes a string; empty is `null`.
    pub body: serde_json::Value,
}

/// Answer of [`UdsBridge::call`].
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeReply {
    /// JSON request answered (any status).
    Json(ApiReply),
    /// Download (2xx) bytes.
    Bytes(Vec<u8>),
}

/// Timeouts and size limits of the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeConfig {
    /// Connecting to one endpoint.
    pub connect: Duration,
    /// Whole JSON request (long operations answer `202` at once).
    pub request: Duration,
    /// Whole download.
    pub download: Duration,
    /// Largest JSON response (bytes).
    pub max_json: usize,
    /// Largest download (bytes).
    pub max_download: usize,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        BridgeConfig {
            connect: Duration::from_secs(3),
            request: Duration::from_secs(30),
            download: Duration::from_secs(300),
            max_json: MAX_JSON_RESPONSE,
            max_download: MAX_DOWNLOAD,
        }
    }
}

/// Unix-socket client of the controller API.
#[derive(Debug, Clone)]
pub struct UdsBridge {
    endpoints: Vec<Endpoint>,
    cfg: BridgeConfig,
    trust: PeerTrust,
    install_marker: Option<PathBuf>,
}

fn content_type(resp: &Response<Incoming>, expected: &str) -> bool {
    resp.headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case(expected))
}

/// Parses a response body as JSON (string when not JSON, `null` when empty).
pub fn json_body(bytes: &[u8]) -> serde_json::Value {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return serde_json::Value::Null;
    }
    serde_json::from_slice(bytes)
        .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(bytes).into_owned()))
}

impl UdsBridge {
    /// A bridge for the given endpoints, trusting [`PeerTrust::system`].
    pub fn new(endpoints: Vec<Endpoint>, cfg: BridgeConfig) -> Self {
        UdsBridge {
            endpoints,
            cfg,
            trust: PeerTrust::system(),
            install_marker: None,
        }
    }

    /// Replaces the accepted listener uids.
    pub fn with_trust(mut self, trust: PeerTrust) -> Self {
        self.trust = trust;
        self
    }

    /// Once `marker` exists the service counts as installed: a failing
    /// socket is then reported as unresponsive, with no fallback.
    pub fn with_install_marker(mut self, marker: impl Into<PathBuf>) -> Self {
        self.install_marker = Some(marker.into());
        self
    }

    /// The bridge configured from `VOPNSENSE_API_SOCK` (or the defaults,
    /// which honour the install marker).
    pub fn from_env() -> Self {
        let value = std::env::var_os(SOCKET_ENV);
        let defaults = value.as_ref().is_none_or(|v| v.is_empty());
        let bridge = Self::new(endpoints_from(value), BridgeConfig::default());
        if defaults {
            bridge.with_install_marker(INSTALL_MARKER)
        } else {
            bridge
        }
    }

    /// True when a failure of `ep` must not fall back to later endpoints:
    /// the socket file exists (service present but refusing) or the service
    /// is installed.
    fn service_present(&self, ep: &Endpoint) -> bool {
        let Endpoint::Path(p) = ep else {
            return false;
        };
        p.exists() || self.install_marker.as_deref().is_some_and(Path::exists)
    }

    fn verify_peer(&self, ep: &Endpoint, stream: &UnixStream) -> Result<(), BridgeError> {
        let uid = stream
            .peer_cred()
            .map_err(|e| BridgeError::Unreachable(format!("{ep}: peer credentials: {e}")))?
            .uid();
        if self.trust.allows(ep, uid) {
            Ok(())
        } else {
            Err(BridgeError::Unreachable(format!(
                "{ep}: untrusted peer (uid {uid})"
            )))
        }
    }

    /// Endpoints tried in order.
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    async fn connect(&self) -> Result<UnixStream, BridgeError> {
        let mut errors = Vec::new();
        for ep in &self.endpoints {
            match tokio::time::timeout(self.cfg.connect, UnixStream::connect(ep.socket_path()))
                .await
            {
                Ok(Ok(stream)) => {
                    self.verify_peer(ep, &stream)?;
                    return Ok(stream);
                }
                Ok(Err(e)) => errors.push(format!("{ep}: {e}")),
                Err(_) => errors.push(format!("{ep}: connect timed out")),
            }
            if self.service_present(ep) {
                return Err(BridgeError::Unreachable(format!(
                    "controller unresponsive: {}",
                    errors.join("; ")
                )));
            }
        }
        if errors.is_empty() {
            errors.push("no endpoint configured".to_owned());
        }
        Err(BridgeError::Unreachable(errors.join("; ")))
    }

    async fn send(&self, req: Request<Full<Bytes>>) -> Result<Response<Incoming>, BridgeError> {
        let stream = self.connect().await?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            // The connection ends with the response body; errors surface there.
            let _ = conn.await;
        });
        Ok(sender.send_request(req).await?)
    }

    async fn collect(
        resp: Response<Incoming>,
        limit: usize,
    ) -> Result<(StatusCode, Bytes), BridgeError> {
        let status = resp.status();
        let body = Limited::new(resp.into_body(), limit)
            .collect()
            .await
            .map_err(|e| {
                if e.downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    BridgeError::TooLarge(limit)
                } else {
                    BridgeError::Protocol(e.to_string())
                }
            })?;
        Ok((status, body.to_bytes()))
    }

    async fn execute(&self, v: &ValidatedRequest) -> Result<BridgeReply, BridgeError> {
        let req = v
            .to_http()
            .map_err(|e| BridgeError::Protocol(e.to_string()))?;
        let resp = self.send(req).await?;
        // This bridge requests whole documents and downloads only.
        if resp.status() == StatusCode::PARTIAL_CONTENT {
            return Err(BridgeError::Protocol(
                "unexpected partial response from the controller".into(),
            ));
        }
        if v.binary {
            let (status, bytes) = Self::collect(resp, self.cfg.max_download).await?;
            if !status.is_success() {
                return Err(BridgeError::Status {
                    status: status.as_u16(),
                    body: json_body(&bytes),
                });
            }
            return Ok(BridgeReply::Bytes(bytes.to_vec()));
        }
        let expect_json = resp.status().is_success()
            && resp.status() != StatusCode::NO_CONTENT
            && content_type(&resp, "application/json");
        let (status, bytes) = Self::collect(resp, self.cfg.max_json).await?;
        // A truncated JSON document may still have valid HTTP framing.
        // Never forward its contents as a successful plain-text reply.
        let body = if expect_json {
            serde_json::from_slice(&bytes)
                .map_err(|_| BridgeError::Protocol("invalid JSON from the controller".to_owned()))?
        } else {
            json_body(&bytes)
        };
        Ok(BridgeReply::Json(ApiReply {
            status: status.as_u16(),
            body,
        }))
    }

    /// Validates and forwards one webview request.
    pub async fn call(&self, req: &ApiRequest) -> Result<BridgeReply, BridgeError> {
        let v = req.validate()?;
        let limit = if v.binary {
            self.cfg.download
        } else {
            self.cfg.request
        };
        tokio::time::timeout(limit, self.execute(&v))
            .await
            .map_err(|_| BridgeError::Timeout(limit))?
    }

    /// `GET` of an API route (relative to `/api/v1`) that must succeed.
    pub async fn get_json(&self, route: &str) -> Result<serde_json::Value, BridgeError> {
        let req = ApiRequest {
            method: "GET".to_owned(),
            path: format!("{API_PREFIX}{route}"),
            body: None,
            binary: false,
        };
        match self.call(&req).await? {
            BridgeReply::Json(r) if (200..300).contains(&r.status) => Ok(r.body),
            BridgeReply::Json(r) => Err(BridgeError::Status {
                status: r.status,
                body: r.body,
            }),
            BridgeReply::Bytes(_) => {
                Err(BridgeError::Protocol("unexpected binary reply".to_owned()))
            }
        }
    }

    /// Opens the event stream; the response body is the SSE byte stream.
    pub async fn open_stream(&self, last_event_id: Option<&str>) -> Result<Incoming, BridgeError> {
        let req =
            stream_request(last_event_id).map_err(|e| BridgeError::Protocol(e.to_string()))?;
        // A stalled error body must not prevent the relay from reconnecting.
        // After a valid handshake the relay owns the stream idle timeout.
        tokio::time::timeout(self.cfg.request, async {
            let resp = self.send(req).await?;
            if !resp.status().is_success() {
                let status = resp.status().as_u16();
                let body = Self::collect(resp, self.cfg.max_json)
                    .await
                    .map(|(_, b)| json_body(&b))
                    .unwrap_or_default();
                return Err(BridgeError::Status { status, body });
            }
            if resp.status() != StatusCode::OK || !content_type(&resp, "text/event-stream") {
                return Err(BridgeError::Protocol("expected an event stream".into()));
            }
            Ok(resp.into_body())
        })
        .await
        .map_err(|_| BridgeError::Timeout(self.cfg.request))?
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testutil::{StreamScript, TestDir, TestServer};
    use serde_json::json;

    fn api(method: &str, path: &str, body: Option<serde_json::Value>, binary: bool) -> ApiRequest {
        ApiRequest {
            method: method.into(),
            path: path.into(),
            body,
            binary,
        }
    }

    #[test]
    fn endpoint_resolution() {
        assert_eq!(
            endpoints_from(None),
            vec![
                Endpoint::Path(PathBuf::from(DEFAULT_SOCKET)),
                Endpoint::Abstract("vopnsense-controller".into())
            ]
        );
        assert_eq!(endpoints_from(Some(OsString::new())), endpoints_from(None));
        assert_eq!(
            endpoints_from(Some("/tmp/x.sock".into())),
            vec![Endpoint::Path("/tmp/x.sock".into())]
        );
        assert_eq!(
            endpoints_from(Some("@vop-test".into())),
            vec![Endpoint::Abstract("vop-test".into())]
        );
        assert_eq!(
            endpoints_from(Some("@".into())),
            vec![Endpoint::Path("@".into())]
        );
        assert_eq!(Endpoint::Abstract("a".into()).to_string(), "@a");
        assert_eq!(Endpoint::Path("/p".into()).to_string(), "/p");
        assert_eq!(
            Endpoint::Abstract("a".into()).socket_path(),
            PathBuf::from("\0a")
        );
    }

    #[test]
    fn from_env_uses_the_override_or_defaults() {
        let b = UdsBridge::from_env();
        match std::env::var_os(SOCKET_ENV) {
            Some(v) => assert_eq!(b.endpoints(), endpoints_from(Some(v)).as_slice()),
            None => {
                assert_eq!(b.endpoints().len(), 2);
                assert_eq!(b.install_marker.as_deref(), Some(Path::new(INSTALL_MARKER)));
            }
        }
    }

    #[test]
    fn json_bodies() {
        assert_eq!(json_body(b""), serde_json::Value::Null);
        assert_eq!(json_body(b" \n"), serde_json::Value::Null);
        assert_eq!(json_body(b"{\"a\":1}"), json!({"a": 1}));
        assert_eq!(json_body(b"plain text"), json!("plain text"));
    }

    #[test]
    fn failures_carry_api_error_bodies() {
        let f = BridgeError::Unreachable("x: refused".into()).to_failure();
        assert_eq!(f.status, 0);
        assert_eq!(f.body["code"], "service_unavailable");
        assert!(f.message.contains("controller unreachable"));
        let f = BridgeError::Invalid(RequestError::Stream).to_failure();
        assert_eq!(
            (f.status, f.body["code"].as_str()),
            (400, Some("bad_request"))
        );
        let f = BridgeError::Timeout(Duration::from_secs(30)).to_failure();
        assert_eq!((f.status, f.body["code"].as_str()), (0, Some("timeout")));
        assert!(f.message.contains("30 s"));
        let f = BridgeError::TooLarge(10).to_failure();
        assert_eq!(f.body["code"], "payload_too_large");
        let f = BridgeError::Protocol("eof".into()).to_failure();
        assert_eq!(f.body["code"], "service_unavailable");
        let f = BridgeError::Status {
            status: 404,
            body: json!({"code": "not_found"}),
        }
        .to_failure();
        assert_eq!((f.status, f.message.as_str()), (404, "HTTP 404"));
    }

    #[tokio::test]
    async fn forwards_requests_and_returns_status_and_json() {
        let dir = TestDir::new("bridge-fwd");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let bridge = UdsBridge::new(vec![srv.endpoint()], BridgeConfig::default());

        let BridgeReply::Json(r) = bridge
            .call(&api("GET", "/api/v1/state", None, false))
            .await
            .unwrap()
        else {
            panic!("json expected")
        };
        assert_eq!(r.status, 200);
        assert_eq!(r.body["state"], "operational");

        let BridgeReply::Json(r) = bridge
            .call(&api(
                "POST",
                "/api/v1/echo?x=1",
                Some(json!({"k": "v"})),
                false,
            ))
            .await
            .unwrap()
        else {
            panic!("json expected")
        };
        assert_eq!(r.status, 200);
        assert_eq!(r.body["method"], "POST");
        assert_eq!(r.body["uri"], "/api/v1/echo?x=1");
        assert_eq!(r.body["content_type"], "application/json");
        assert_eq!(r.body["body"], json!({"k": "v"}));
        assert_eq!(r.body["host"], "localhost");

        let BridgeReply::Json(r) = bridge
            .call(&api("POST", "/api/v1/missing", None, false))
            .await
            .unwrap()
        else {
            panic!("json expected")
        };
        assert_eq!(r.status, 404);
        assert_eq!(r.body["code"], "not_found");

        let BridgeReply::Json(r) = bridge
            .call(&api("DELETE", "/api/v1/empty", None, false))
            .await
            .unwrap()
        else {
            panic!("json expected")
        };
        assert_eq!((r.status, r.body.clone()), (204, serde_json::Value::Null));

        assert_eq!(
            bridge.get_json("/state").await.unwrap()["state"],
            "operational"
        );
        let err = bridge.get_json("/missing").await.unwrap_err();
        assert!(matches!(err, BridgeError::Status { status: 404, .. }));
    }

    #[tokio::test]
    async fn downloads_return_bytes_or_fail_with_the_status() {
        let dir = TestDir::new("bridge-dl");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let bridge = UdsBridge::new(vec![srv.endpoint()], BridgeConfig::default());
        for binary in [true, false] {
            let err = bridge
                .call(&api("GET", "/api/v1/unexpected-range", None, binary))
                .await
                .unwrap_err();
            assert!(matches!(err, BridgeError::Protocol(reason) if reason.contains("partial")));
        }
        let BridgeReply::Bytes(b) = bridge
            .call(&api("GET", "/api/v1/ca/package", None, true))
            .await
            .unwrap()
        else {
            panic!("bytes expected")
        };
        assert_eq!(b, b"PK\x03\x04zip");
        let err = bridge
            .call(&api("GET", "/api/v1/missing", None, true))
            .await
            .unwrap_err();
        let f = err.to_failure();
        assert_eq!(
            (f.status, f.body["code"].as_str()),
            (404, Some("not_found"))
        );
        // A JSON request for a binary route still works (body as string).
        let BridgeReply::Json(r) = bridge
            .call(&api("GET", "/api/v1/ca/package", None, false))
            .await
            .unwrap()
        else {
            panic!("json expected")
        };
        assert!(r.body.as_str().unwrap().starts_with("PK"));
        assert!(matches!(
            bridge.get_json("/ca/package").await,
            Ok(serde_json::Value::String(_))
        ));
    }

    #[tokio::test]
    async fn refuses_invalid_requests_without_connecting() {
        let bridge = UdsBridge::new(
            vec![Endpoint::Path("/nonexistent/vop.sock".into())],
            BridgeConfig::default(),
        );
        let err = bridge
            .call(&api("GET", "/etc/passwd", None, false))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::Invalid(RequestError::Path(_))));
        let err = bridge
            .call(&api("GET", "/api/v1/events/stream", None, false))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::Invalid(RequestError::Stream)));
    }

    #[tokio::test]
    async fn reports_unreachable_endpoints_and_falls_back() {
        let dir = TestDir::new("bridge-fallback");
        let missing = Endpoint::Path(dir.path().join("none.sock"));
        let bridge = UdsBridge::new(vec![missing.clone()], BridgeConfig::default());
        let err = bridge
            .call(&api("GET", "/api/v1/state", None, false))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, BridgeError::Unreachable(m) if m.contains("none.sock")),
            "{err}"
        );
        let none = UdsBridge::new(Vec::new(), BridgeConfig::default());
        assert!(
            none.get_json("/state")
                .await
                .unwrap_err()
                .to_string()
                .contains("no endpoint")
        );

        // Setup mode: the service socket is absent, the abstract socket answers.
        let name = format!("vopnsense-native-test-{}", std::process::id());
        let srv = TestServer::start_abstract(&name).await;
        let bridge = UdsBridge::new(vec![missing, srv.endpoint()], BridgeConfig::default());
        assert_eq!(
            bridge.get_json("/state").await.unwrap()["state"],
            "operational"
        );
    }

    #[test]
    fn passwd_lookup_and_trust_rules() {
        let passwd = "root:x:0:0::/root:/bin/sh\nbad\nvopnsense:x:987:987::/:/usr/sbin/nologin\nodd:x:nan:1::/:/bin/sh\n";
        assert_eq!(uid_from_passwd(passwd, "vopnsense"), Some(987));
        assert_eq!(uid_from_passwd(passwd, "root"), Some(0));
        assert_eq!(uid_from_passwd(passwd, "odd"), None);
        assert_eq!(uid_from_passwd(passwd, "missing"), None);
        assert_eq!(uid_from_passwd(passwd, "bad"), None);

        let t = PeerTrust::new(vec![0, 987], Some(1000));
        let service = Endpoint::Path(DEFAULT_SOCKET.into());
        let abs = Endpoint::Abstract(SETUP_ABSTRACT_SOCKET.into());
        let custom = Endpoint::Path("/tmp/dev.sock".into());
        assert!(t.allows(&service, 0) && t.allows(&service, 987));
        assert!(
            !t.allows(&service, 1000),
            "the service socket is never the user"
        );
        assert!(t.allows(&abs, 1000) && t.allows(&custom, 1000));
        assert!(!t.allows(&abs, 1001) && !t.allows(&custom, 1001));
        assert!(!PeerTrust::new(vec![0], None).allows(&abs, 1000));

        let sys = PeerTrust::system();
        assert!(sys.service.contains(&0));
        assert!(sys.own.is_some());
    }

    #[tokio::test]
    async fn rejects_untrusted_listeners() {
        let name = format!("vopnsense-native-trust-{}", std::process::id());
        let srv = TestServer::start_abstract(&name).await;
        // The test server runs as our uid: accepted only while it is trusted.
        let bridge = UdsBridge::new(vec![srv.endpoint()], BridgeConfig::default());
        assert_eq!(
            bridge.get_json("/state").await.unwrap()["state"],
            "operational"
        );
        let untrusted = bridge.with_trust(PeerTrust::new(vec![u32::MAX - 1], Some(u32::MAX - 2)));
        let err = untrusted.get_json("/state").await.unwrap_err();
        assert!(
            matches!(&err, BridgeError::Unreachable(m) if m.contains("untrusted peer")),
            "{err}"
        );
        // An impostor does not receive the request even after a dead endpoint.
        let dir = TestDir::new("bridge-impostor");
        let bridge = UdsBridge::new(
            vec![Endpoint::Path(dir.path().join("none.sock")), srv.endpoint()],
            BridgeConfig::default(),
        )
        .with_trust(PeerTrust::new(vec![0], None));
        assert!(
            bridge
                .get_json("/state")
                .await
                .unwrap_err()
                .to_string()
                .contains("untrusted")
        );
    }

    #[tokio::test]
    async fn installed_but_unresponsive_service_never_falls_back() {
        let name = format!("vopnsense-native-setup-{}", std::process::id());
        let setup = TestServer::start_abstract(&name).await;
        let dir = TestDir::new("bridge-unresponsive");

        // The socket file exists but nobody listens (stopped or crashed).
        let stale = dir.path().join("api.sock");
        drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
        let bridge = UdsBridge::new(
            vec![Endpoint::Path(stale), setup.endpoint()],
            BridgeConfig::default(),
        );
        let err = bridge.get_json("/state").await.unwrap_err();
        assert!(err.to_string().contains("controller unresponsive"), "{err}");

        // The service is installed but its socket is missing.
        let marker = dir.path().join("install.toml");
        std::fs::write(&marker, "").unwrap();
        let missing = Endpoint::Path(dir.path().join("none.sock"));
        let bridge = UdsBridge::new(
            vec![missing.clone(), setup.endpoint()],
            BridgeConfig::default(),
        )
        .with_install_marker(&marker);
        let err = bridge.get_json("/state").await.unwrap_err();
        assert!(err.to_string().contains("controller unresponsive"), "{err}");

        // Not installed: setup mode is used.
        let bridge = UdsBridge::new(vec![missing, setup.endpoint()], BridgeConfig::default())
            .with_install_marker(dir.path().join("absent.toml"));
        assert_eq!(
            bridge.get_json("/state").await.unwrap()["state"],
            "operational"
        );
    }

    #[tokio::test]
    async fn enforces_timeouts_and_size_limits() {
        let dir = TestDir::new("bridge-limits");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let t = BridgeConfig {
            request: Duration::from_millis(200),
            max_json: 512,
            ..BridgeConfig::default()
        };
        let bridge = UdsBridge::new(vec![srv.endpoint()], t);
        let err = bridge
            .call(&api("GET", "/api/v1/slow", None, false))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::Timeout(_)), "{err}");
        let err = bridge
            .call(&api("GET", "/api/v1/huge", None, false))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::TooLarge(512)), "{err}");
        let err = bridge
            .call(&api("GET", "/api/v1/broken", None, false))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::Protocol(_)), "{err}");
    }

    #[tokio::test]
    async fn rejects_truncated_json_even_when_http_framing_is_complete() {
        let dir = TestDir::new("bridge-partial");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let bridge = UdsBridge::new(vec![srv.endpoint()], BridgeConfig::default());
        let err = bridge
            .call(&api("POST", "/api/v1/partial", None, false))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::Protocol(_)));
        assert!(!err.to_string().contains("operation_id"));
    }

    #[tokio::test]
    async fn rejects_non_stream_responses_and_times_out_a_stalled_error_body() {
        let dir = TestDir::new("bridge-stream-error");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let bridge = UdsBridge::new(
            vec![srv.endpoint()],
            BridgeConfig {
                request: Duration::from_millis(200),
                ..BridgeConfig::default()
            },
        );
        srv.push_stream(StreamScript::stalled_error());
        let err = tokio::time::timeout(Duration::from_secs(3), bridge.open_stream(None))
            .await
            .expect("error body timed out")
            .unwrap_err();
        assert!(matches!(err, BridgeError::Timeout(_)));
        srv.set_stream_status(200);
        assert!(matches!(
            bridge.open_stream(None).await,
            Err(BridgeError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn opens_the_stream_with_last_event_id() {
        let dir = TestDir::new("bridge-stream");
        let srv = TestServer::start(&dir.path().join("api.sock")).await;
        let bridge = UdsBridge::new(vec![srv.endpoint()], BridgeConfig::default());
        let body = bridge.open_stream(Some("12")).await.unwrap();
        let bytes = body.collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("event: state"), "{text}");
        assert_eq!(srv.last_event_ids(), vec![Some("12".to_owned())]);
        srv.set_stream_status(403);
        let err = bridge.open_stream(None).await.unwrap_err();
        assert!(
            matches!(err, BridgeError::Status { status: 403, .. }),
            "{err}"
        );
    }
}
