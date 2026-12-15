//! Requirements: APP-003, GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421db821-fe7c-43b3-9564-7e6d6e7111c6
//!
//! Validation of the requests the webview may send through the `api`
//! command, and their translation into HTTP/1.1 requests for the
//! controller's Unix socket (design 21.1). Only `/api/v1/` paths with a
//! closed method set are forwarded; path traversal (literal or
//! percent-encoded), control characters, fragments and the event stream
//! (relayed separately) are refused, so the webview cannot reach anything
//! but the administrative API.

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{ACCEPT, CACHE_CONTROL, CONTENT_TYPE, HOST, USER_AGENT};
use hyper::{Method, Request};
use serde::Deserialize;
use vop_contracts::api::{API_PREFIX, paths};

/// Longest accepted path including the query (bytes).
pub const MAX_PATH_LEN: usize = 2048;
/// Largest accepted JSON request body (bytes).
pub const MAX_REQUEST_BODY: usize = 8 * 1024 * 1024;
/// `Host` header sent over the Unix socket.
pub const UDS_HOST: &str = "localhost";
/// `User-Agent` of the shell.
pub const SHELL_USER_AGENT: &str = concat!("vopnsense-native/", env!("CARGO_PKG_VERSION"));

/// A request from the webview (`invoke('api', { request })`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiRequest {
    /// HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`).
    pub method: String,
    /// Absolute API path starting with `/api/v1/`, optionally with a query.
    pub path: String,
    /// JSON body (`null` for none).
    #[serde(default)]
    pub body: Option<serde_json::Value>,
    /// Return the raw response bytes (downloads); `GET` only.
    #[serde(default)]
    pub binary: bool,
}

/// Why a request was refused before it reached the controller.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// Method outside the closed set.
    #[error("method {0:?} is not allowed")]
    Method(String),
    /// Path outside `/api/v1/` or malformed.
    #[error("path is not an /api/v1/ API path: {0}")]
    Path(&'static str),
    /// The event stream is relayed by the shell, not requested.
    #[error("the event stream is relayed by the shell; subscribe to vop-event instead")]
    Stream,
    /// Body not allowed or too large.
    #[error("invalid body: {0}")]
    Body(&'static str),
}

/// A validated request, ready to be sent.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedRequest {
    /// Method.
    pub method: Method,
    /// Path and query (origin form).
    pub path_and_query: String,
    /// Serialized JSON body, if any.
    pub body: Option<Vec<u8>>,
    /// Raw-bytes response requested.
    pub binary: bool,
}

/// Parses the method of the closed set.
pub fn parse_method(m: &str) -> Result<Method, RequestError> {
    match m {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        other => Err(RequestError::Method(other.chars().take(16).collect())),
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Checks the percent-encodings of `s`; `strict` refuses encoded
/// separators, dots and control characters (path segments).
fn check_pct(s: &[u8], strict: bool) -> Result<(), RequestError> {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            let (Some(hi), Some(lo)) = (
                s.get(i + 1).copied().and_then(hex),
                s.get(i + 2).copied().and_then(hex),
            ) else {
                return Err(RequestError::Path("invalid percent-encoding"));
            };
            let decoded = hi * 16 + lo;
            if decoded < 0x20 || decoded == 0x7f {
                return Err(RequestError::Path("encoded control character"));
            }
            if strict && matches!(decoded, b'/' | b'\\' | b'.') {
                return Err(RequestError::Path(
                    "encoded separator or dot in a path segment",
                ));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Validates an API path (with optional query) as sent by the webview.
pub fn validate_path(path: &str) -> Result<String, RequestError> {
    if path.len() > MAX_PATH_LEN {
        return Err(RequestError::Path("too long"));
    }
    let prefix = format!("{API_PREFIX}/");
    let Some(rest) = path.strip_prefix(&prefix) else {
        return Err(RequestError::Path("must start with /api/v1/"));
    };
    let (route, query) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };
    if route.is_empty() {
        return Err(RequestError::Path("empty route"));
    }
    for segment in route.split('/') {
        if segment.is_empty() {
            return Err(RequestError::Path("empty path segment"));
        }
        if segment == "." || segment == ".." {
            return Err(RequestError::Path("dot segment"));
        }
        let bytes = segment.as_bytes();
        if !bytes
            .iter()
            .all(|&b| is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'@' | b'%'))
        {
            return Err(RequestError::Path(
                "character not allowed in a path segment",
            ));
        }
        check_pct(bytes, true)?;
    }
    if format!("/{route}") == paths::EVENTS_STREAM {
        return Err(RequestError::Stream);
    }
    if let Some(q) = query {
        let bytes = q.as_bytes();
        if !bytes.iter().all(|&b| {
            is_unreserved(b) || is_sub_delim(b) || matches!(b, b':' | b'@' | b'%' | b'/' | b'?')
        }) {
            return Err(RequestError::Path("character not allowed in the query"));
        }
        check_pct(bytes, false)?;
    }
    Ok(path.to_owned())
}

impl ApiRequest {
    /// Validates the request.
    pub fn validate(&self) -> Result<ValidatedRequest, RequestError> {
        let method = parse_method(&self.method)?;
        let path_and_query = validate_path(&self.path)?;
        if self.binary && method != Method::GET {
            return Err(RequestError::Body("downloads use GET"));
        }
        let body = match &self.body {
            None | Some(serde_json::Value::Null) => None,
            Some(_) if method == Method::GET => return Err(RequestError::Body("GET has no body")),
            Some(v) => {
                let bytes =
                    serde_json::to_vec(v).map_err(|_| RequestError::Body("not serializable"))?;
                if bytes.len() > MAX_REQUEST_BODY {
                    return Err(RequestError::Body("larger than 8 MiB"));
                }
                Some(bytes)
            }
        };
        Ok(ValidatedRequest {
            method,
            path_and_query,
            body,
            binary: self.binary,
        })
    }
}

impl ValidatedRequest {
    /// Builds the HTTP/1.1 request for the Unix socket.
    pub fn to_http(&self) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
        let accept = if self.binary {
            "*/*"
        } else {
            "application/json"
        };
        let mut b = Request::builder()
            .method(self.method.clone())
            .uri(self.path_and_query.as_str())
            .header(HOST, UDS_HOST)
            .header(USER_AGENT, SHELL_USER_AGENT)
            .header(ACCEPT, accept);
        let body = match &self.body {
            Some(bytes) => {
                b = b.header(CONTENT_TYPE, "application/json");
                Full::new(Bytes::from(bytes.clone()))
            }
            None => Full::new(Bytes::new()),
        };
        b.body(body)
    }
}

/// Builds the event stream request (`GET /api/v1/events/stream`).
pub fn stream_request(
    last_event_id: Option<&str>,
) -> Result<Request<Full<Bytes>>, hyper::http::Error> {
    let mut b = Request::builder()
        .method(Method::GET)
        .uri(format!("{API_PREFIX}{}", paths::EVENTS_STREAM))
        .header(HOST, UDS_HOST)
        .header(USER_AGENT, SHELL_USER_AGENT)
        .header(ACCEPT, "text/event-stream")
        .header(CACHE_CONTROL, "no-cache");
    if let Some(id) =
        last_event_id.filter(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_graphic()))
    {
        b = b.header("Last-Event-ID", id);
    }
    b.body(Full::new(Bytes::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(method: &str, path: &str, body: Option<serde_json::Value>, binary: bool) -> ApiRequest {
        ApiRequest {
            method: method.into(),
            path: path.into(),
            body,
            binary,
        }
    }

    #[test]
    fn accepts_api_paths_with_queries() {
        for p in [
            "/api/v1/state",
            "/api/v1/alarms/a1b2/ack",
            "/api/v1/config/drafts/7/validate",
            "/api/v1/cache/inventory?q=example.com&sort=size&state=fresh",
            "/api/v1/filtering/events?since=1700000000000&q=%20spaced",
            "/api/v1/cache/objects/abc%3Adef",
            "/api/v1/config/export?secrets=false",
        ] {
            assert_eq!(validate_path(p).as_deref(), Ok(p), "{p}");
        }
    }

    #[test]
    fn refuses_paths_outside_the_api() {
        let cases = [
            ("/", "must start"),
            ("/api/v1", "must start"),
            ("/api/v1/", "empty route"),
            ("/api/v2/state", "must start"),
            ("https://evil.example/api/v1/state", "must start"),
            ("//evil/api/v1/state", "must start"),
            ("/api/v1/../admin", "dot segment"),
            ("/api/v1/./state", "dot segment"),
            ("/api/v1//state", "empty path segment"),
            ("/api/v1/state/", "empty path segment"),
            ("/api/v1/%2e%2e/x", "encoded separator"),
            ("/api/v1/a%2Fb", "encoded separator"),
            ("/api/v1/a%5cb", "encoded separator"),
            ("/api/v1/a%00b", "encoded control"),
            ("/api/v1/a%zz", "invalid percent"),
            ("/api/v1/a%2", "invalid percent"),
            ("/api/v1/a b", "character not allowed"),
            ("/api/v1/a\\b", "character not allowed"),
            ("/api/v1/a#frag", "character not allowed"),
            ("/api/v1/a\nb", "character not allowed"),
            ("/api/v1/x?a=b#c", "character not allowed in the query"),
            ("/api/v1/x?a=%0a", "encoded control"),
            ("/api/v1/x?a=%7F", "encoded control"),
        ];
        for (p, want) in cases {
            let err = validate_path(p).expect_err(p).to_string();
            assert!(err.contains(want), "{p}: {err}");
        }
        assert_eq!(
            validate_path("/api/v1/events/stream"),
            Err(RequestError::Stream)
        );
        let long = format!("/api/v1/{}", "a".repeat(MAX_PATH_LEN));
        assert_eq!(validate_path(&long), Err(RequestError::Path("too long")));
    }

    #[test]
    fn query_may_contain_encoded_separators() {
        assert!(validate_path("/api/v1/cache/inventory?q=a%2Fb.c/d?e").is_ok());
    }

    #[test]
    fn methods_are_a_closed_set() {
        for m in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            assert_eq!(parse_method(m).map(|m| m.to_string()).as_deref(), Ok(m));
        }
        for m in ["get", "HEAD", "OPTIONS", "CONNECT", "TRACE", ""] {
            assert!(
                matches!(parse_method(m), Err(RequestError::Method(_))),
                "{m}"
            );
        }
        let long = "X".repeat(100);
        assert_eq!(
            parse_method(&long),
            Err(RequestError::Method("X".repeat(16)))
        );
    }

    #[test]
    fn bodies_are_checked() {
        let v = req("POST", "/api/v1/clients", Some(json!({"mac": "aa"})), false)
            .validate()
            .unwrap();
        assert_eq!(v.body.as_deref(), Some(br#"{"mac":"aa"}"#.as_slice()));
        let n = req(
            "POST",
            "/api/v1/vm/start",
            Some(serde_json::Value::Null),
            false,
        )
        .validate()
        .unwrap();
        assert_eq!(n.body, None);
        assert_eq!(
            req("GET", "/api/v1/state", Some(json!({})), false).validate(),
            Err(RequestError::Body("GET has no body"))
        );
        assert_eq!(
            req("POST", "/api/v1/ca/package", None, true).validate(),
            Err(RequestError::Body("downloads use GET"))
        );
        let big = json!("x".repeat(MAX_REQUEST_BODY));
        assert_eq!(
            req("PUT", "/api/v1/x", Some(big), false).validate(),
            Err(RequestError::Body("larger than 8 MiB"))
        );
        assert!(
            req("GET", "/api/v1/ca/package", None, true)
                .validate()
                .unwrap()
                .binary
        );
    }

    #[test]
    fn deserializes_the_webview_shape() {
        let r: ApiRequest =
            serde_json::from_value(json!({"method": "GET", "path": "/api/v1/state"})).unwrap();
        assert_eq!(r, req("GET", "/api/v1/state", None, false));
        let r: ApiRequest = serde_json::from_value(
            json!({"method": "GET", "path": "/api/v1/x", "body": null, "binary": true}),
        )
        .unwrap();
        assert!(r.binary);
        assert!(
            serde_json::from_value::<ApiRequest>(
                json!({"method": "GET", "path": "/x", "url": "y"})
            )
            .is_err()
        );
    }

    #[test]
    fn builds_http_requests() {
        let v = req(
            "PATCH",
            "/api/v1/config/drafts/3?x=1",
            Some(json!({"a": 1})),
            false,
        )
        .validate()
        .unwrap();
        let h = v.to_http().unwrap();
        assert_eq!(h.method(), Method::PATCH);
        assert_eq!(h.uri().to_string(), "/api/v1/config/drafts/3?x=1");
        assert_eq!(h.headers()[HOST], UDS_HOST);
        assert_eq!(h.headers()[ACCEPT], "application/json");
        assert_eq!(h.headers()[CONTENT_TYPE], "application/json");
        assert!(
            h.headers()[USER_AGENT]
                .to_str()
                .unwrap()
                .starts_with("vopnsense-native/")
        );
        let g = req("GET", "/api/v1/ca/package", None, true)
            .validate()
            .unwrap()
            .to_http()
            .unwrap();
        assert_eq!(g.headers()[ACCEPT], "*/*");
        assert!(!g.headers().contains_key(CONTENT_TYPE));
    }

    #[test]
    fn builds_stream_requests() {
        let s = stream_request(Some("42")).unwrap();
        assert_eq!(s.uri().to_string(), "/api/v1/events/stream");
        assert_eq!(s.headers()[ACCEPT], "text/event-stream");
        assert_eq!(s.headers()["Last-Event-ID"], "42");
        for bad in [None, Some(""), Some("4 2"), Some("x\ny")] {
            assert!(
                !stream_request(bad)
                    .unwrap()
                    .headers()
                    .contains_key("Last-Event-ID"),
                "{bad:?}"
            );
        }
    }
}
