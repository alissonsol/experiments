//! Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423420e4-a8b2-4df3-9d39-9b337377e662
//!
//! Test support: a unique temporary directory and a small hyper HTTP/1.1
//! server on a Unix socket (path or abstract) that imitates the controller
//! routes the shell uses, including a scriptable `/api/v1/events/stream`.
//! Hermetic: only sockets inside the temporary directory (or a
//! process-unique abstract name) are created.

use crate::uds_bridge::Endpoint;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::mpsc;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary directory removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    /// Creates a unique directory.
    pub fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("vopn-{label}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create test dir");
        TestDir(p)
    }

    /// Its path.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One scripted answer of the event stream.
#[derive(Debug, Clone)]
pub struct StreamScript {
    status: u16,
    chunks: Vec<Bytes>,
    hold_open: bool,
}

impl StreamScript {
    /// `(event, id, data)` messages; `hold_open` keeps the stream open after them.
    pub fn events(events: &[(&str, &str, &str)], hold_open: bool) -> Self {
        let chunks = events
            .iter()
            .map(|(e, id, d)| Bytes::from(format!("event: {e}\nid: {id}\ndata: {d}\n\n")))
            .collect();
        StreamScript {
            status: 200,
            chunks,
            hold_open,
        }
    }

    /// Raw bytes.
    pub fn raw(bytes: &[u8], hold_open: bool) -> Self {
        StreamScript {
            status: 200,
            chunks: vec![Bytes::copy_from_slice(bytes)],
            hold_open,
        }
    }

    /// An error status.
    pub fn status(status: u16) -> Self {
        StreamScript {
            status,
            chunks: Vec::new(),
            hold_open: false,
        }
    }

    /// Failing response whose body never completes.
    pub fn stalled_error() -> Self {
        StreamScript {
            status: 503,
            chunks: vec![Bytes::from_static(b"{")],
            hold_open: true,
        }
    }
}

#[derive(Default)]
struct State {
    last_ids: Vec<Option<String>>,
    streams: VecDeque<StreamScript>,
    stream_status: Option<u16>,
    stream_hang: bool,
    stream_requests: usize,
}

type TestBody = BoxBody<Bytes, std::io::Error>;

/// Body fed by a channel (streams and broken bodies).
struct ChannelBody(mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        self.0.poll_recv(cx).map(|o| o.map(|r| r.map(Frame::data)))
    }
}

fn full(status: u16, content_type: &str, bytes: impl Into<Bytes>) -> Response<TestBody> {
    let mut r = Response::new(
        Full::new(bytes.into())
            .map_err(|never: Infallible| match never {})
            .boxed(),
    );
    *r.status_mut() = hyper::StatusCode::from_u16(status).expect("status");
    if !content_type.is_empty() {
        r.headers_mut().insert(
            hyper::header::CONTENT_TYPE,
            content_type.parse().expect("content type"),
        );
    }
    r
}

fn json_response(status: u16, v: Value) -> Response<TestBody> {
    full(status, "application/json", v.to_string())
}

fn channel_response(
    status: u16,
    chunks: Vec<Result<Bytes, std::io::Error>>,
    hold_open: bool,
) -> Response<TestBody> {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        for c in chunks {
            if tx.send(c).await.is_err() {
                return;
            }
        }
        if hold_open {
            tx.closed().await;
        }
    });
    let mut r = Response::new(BodyExt::boxed(ChannelBody(rx)));
    *r.status_mut() = hyper::StatusCode::from_u16(status).expect("status");
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        "text/event-stream".parse().expect("content type"),
    );
    r
}

/// Attention item fixture served by `GET /api/v1/attention`.
pub fn attention_fixture() -> Value {
    json!({"id": "att-1", "kind": {"kind": "approval_required", "approval_id": "ap-1"}, "severity": "warning",
           "created_at": 1, "acknowledged_by": null, "acknowledged_at": null})
}

async fn handle(
    state: Arc<Mutex<State>>,
    req: Request<Incoming>,
) -> Result<Response<TestBody>, Infallible> {
    let method = req.method().to_string();
    let uri = req.uri().to_string();
    let path = req.uri().path().to_owned();
    let header = |name: &str| {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let content_type = header("content-type");
    let host = header("host");
    let last_id = header("last-event-id");
    let resp = match path.as_str() {
        "/api/v1/state" => json_response(200, json!({"state": "operational", "alarms": []})),
        "/api/v1/attention" => json_response(200, json!({"items": [attention_fixture()]})),
        "/api/v1/echo" => {
            let bytes = req
                .into_body()
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            json_response(
                200,
                json!({"method": method, "uri": uri, "content_type": content_type, "host": host, "body": body}),
            )
        }
        "/api/v1/empty" => full(204, "", Bytes::new()),
        "/api/v1/partial" => full(
            202,
            "application/json; charset=utf-8",
            b"{\"operation_id\":".as_slice(),
        ),
        "/api/v1/unexpected-range" => json_response(206, json!({"partial":true})),
        "/api/v1/ca/package" => full(200, "application/zip", Bytes::from_static(b"PK\x03\x04zip")),
        "/api/v1/slow" => {
            tokio::time::sleep(Duration::from_secs(10)).await;
            json_response(200, json!({}))
        }
        "/api/v1/huge" => full(200, "application/json", vec![b' '; 4096]),
        "/api/v1/broken" => channel_response(
            200,
            vec![
                Ok(Bytes::from_static(b"{\"partial\":")),
                Err(std::io::Error::other("cut")),
            ],
            false,
        ),
        "/api/v1/events/stream" => {
            let (hang, fixed, script) = {
                let mut s = state.lock().expect("state");
                s.stream_requests += 1;
                s.last_ids.push(last_id);
                (s.stream_hang, s.stream_status, s.streams.pop_front())
            };
            if hang {
                std::future::pending::<()>().await;
            }
            match (fixed, script) {
                (Some(code), _) => json_response(code, json!({"code": "forbidden", "message": "not a vopnsense-admin member"})),
                (None, Some(s)) if s.status != 200 && !s.hold_open => json_response(s.status, json!({"code": "service_unavailable", "message": "busy"})),
                (None, Some(s)) => channel_response(s.status, s.chunks.into_iter().map(Ok).collect(), s.hold_open),
                (None, None) => channel_response(
                    200,
                    vec![Ok(Bytes::from_static(
                        b"event: state\nid: 1\ndata: {\"type\":\"state\",\"data\":{\"state\":\"operational\"}}\n\n",
                    ))],
                    false,
                ),
            }
        }
        _ => json_response(404, json!({"code": "not_found", "message": "no route"})),
    };
    Ok(resp)
}

/// Imitation controller on a Unix socket.
pub struct TestServer {
    state: Arc<Mutex<State>>,
    endpoint: Endpoint,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn serve(listener: UnixListener, endpoint: Endpoint) -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let st = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = st.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| handle(st.clone(), req));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        TestServer {
            state,
            endpoint,
            task,
        }
    }

    /// Serves on a filesystem socket.
    pub async fn start(path: &Path) -> Self {
        let listener = UnixListener::bind(path).expect("bind test socket");
        Self::serve(listener, Endpoint::Path(path.to_path_buf())).await
    }

    /// Serves on an abstract socket `@name`.
    pub async fn start_abstract(name: &str) -> Self {
        let listener = UnixListener::bind(format!("\0{name}")).expect("bind abstract socket");
        Self::serve(listener, Endpoint::Abstract(name.to_owned())).await
    }

    /// Endpoint to connect to.
    pub fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }

    /// Queues one event-stream answer.
    pub fn push_stream(&self, script: StreamScript) {
        self.state.lock().expect("state").streams.push_back(script);
    }

    /// Answers every stream request with `status`.
    pub fn set_stream_status(&self, status: u16) {
        self.state.lock().expect("state").stream_status = Some(status);
    }

    /// Never answers stream requests.
    pub fn set_stream_hang(&self, hang: bool) {
        self.state.lock().expect("state").stream_hang = hang;
    }

    /// `Last-Event-ID` of each stream request.
    pub fn last_event_ids(&self) -> Vec<Option<String>> {
        self.state.lock().expect("state").last_ids.clone()
    }

    /// Number of stream requests.
    pub fn stream_requests(&self) -> usize {
        self.state.lock().expect("state").stream_requests
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
