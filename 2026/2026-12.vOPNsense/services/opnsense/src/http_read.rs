//! Requirements: PRE-003, IMG-002, UPD-001, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ec78cf-8f08-483f-8f6a-329a28065096
//! Bounded management and mirror responses. Only a bodyless GET may be
//! repeated. The deadline includes the body, backoff and all attempts.

use reqwest::{Method, RequestBuilder, Response, header::RETRY_AFTER};
use std::error::Error as _;
use std::time::Duration;
use tokio::time::Instant;

const ATTEMPTS: usize = 3;
const ERROR_BYTES: usize = 512;

#[derive(Debug)]
pub(crate) enum ReadError {
    Transport(reqwest::Error),
    Http(u16, String),
    TooLarge(usize),
    Timeout,
}

pub(crate) fn temporary_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 502 | 503 | 504)
}

fn retry_delay(headers: &reqwest::header::HeaderMap, attempt: usize) -> Option<Duration> {
    let delay = Duration::from_millis(100 << attempt);
    let Some(value) = headers.get(RETRY_AFTER) else {
        return Some(delay);
    };
    // Don't retry early if we cannot interpret a date or the delay is
    // longer than this short recovery window.
    let seconds = value.to_str().ok()?.parse::<u64>().ok()?;
    (seconds <= 3).then(|| delay.max(Duration::from_secs(seconds)))
}

pub(crate) fn temporary_transport(err: &reqwest::Error) -> bool {
    // Never retry a rejected certificate or invalid TLS session.
    let mut source = err.source();
    while let Some(cause) = source {
        if cause.is::<rustls::Error>() {
            return false;
        }
        // io::Error::source skips its inner error. hyper-rustls can wrap
        // the TLS error in more than one io::Error.
        source = match cause.downcast_ref::<std::io::Error>() {
            Some(io) => io.get_ref().map(|e| e as &dyn std::error::Error),
            None => cause.source(),
        };
    }
    !err.is_redirect()
        && (err.is_timeout()
            || err.is_connect()
            || err.is_request()
            || err.is_body()
            || err.is_decode())
}

/// Preserve the HTTP failure even when the error page is large, broken
/// or never completes. In particular a stalled 401 is still a 401.
pub(crate) async fn excerpt(mut resp: Response) -> String {
    let mut bytes = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(Some(chunk)) = resp.chunk().await {
            let n = (ERROR_BYTES - bytes.len()).min(chunk.len());
            bytes.extend_from_slice(&chunk[..n]);
            if bytes.len() == ERROR_BYTES {
                break;
            }
        }
    })
    .await;
    String::from_utf8_lossy(&bytes).into_owned()
}

pub(crate) async fn bounded(mut resp: Response, cap: usize) -> Result<Vec<u8>, ReadError> {
    if resp.content_length().is_some_and(|n| n > cap as u64) {
        return Err(ReadError::TooLarge(cap));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(ReadError::Transport)? {
        if chunk.len() > cap - bytes.len() {
            return Err(ReadError::TooLarge(cap));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(crate) async fn fetch(
    builder: RequestBuilder,
    cap: usize,
    budget: Duration,
) -> Result<Vec<u8>, ReadError> {
    let (client, req) = builder.build_split();
    let mut req = req.map_err(ReadError::Transport)?;
    let deadline = Instant::now() + budget;
    let mut attempt = 0;
    loop {
        let retry = if req.method() == Method::GET && req.body().is_none() && attempt + 1 < ATTEMPTS
        {
            req.try_clone()
        } else {
            None
        };
        let mut delay = Some(Duration::from_millis(100 << attempt));
        let result = tokio::time::timeout_at(deadline, async {
            let resp = client.execute(req).await.map_err(ReadError::Transport)?;
            let status = resp.status();
            if status.is_success() && status != reqwest::StatusCode::PARTIAL_CONTENT {
                return bounded(resp, cap).await;
            }
            delay = retry_delay(resp.headers(), attempt);
            Err(ReadError::Http(status.as_u16(), excerpt(resp).await))
        })
        .await
        .map_err(|_| ReadError::Timeout)?;
        let temporary = match &result {
            Err(ReadError::Transport(e)) => temporary_transport(e),
            Err(ReadError::Http(status, _)) => temporary_status(*status),
            _ => false,
        };
        let (Some(next), Some(delay)) = (retry, delay) else {
            return result;
        };
        if !temporary || Instant::now() + delay >= deadline {
            return result;
        }
        tokio::time::sleep(delay).await;
        req = next;
        attempt += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const BUDGET: Duration = Duration::from_secs(5);

    #[test]
    fn retries_only_short_known_delays_and_transient_statuses() {
        use reqwest::header::{HeaderMap, HeaderValue};
        let mut headers = HeaderMap::new();
        assert_eq!(retry_delay(&headers, 1), Some(Duration::from_millis(200)));
        for (header, seconds) in [("2", Some(2)), ("600", None), ("invalid", None)] {
            headers.insert(RETRY_AFTER, HeaderValue::from_static(header));
            assert_eq!(retry_delay(&headers, 0), seconds.map(Duration::from_secs));
        }
        for status in [408, 429, 502, 503, 504] {
            assert!(temporary_status(status));
        }
        for status in [200, 400, 401, 403, 404, 409, 422, 500] {
            assert!(!temporary_status(status));
        }
    }

    #[tokio::test]
    async fn retries_only_reads_and_caps_error_pages() {
        let server = MockServer::start().await;
        let client = reqwest::Client::new();
        let url = |path: &str| format!("{}{path}", server.uri());
        for (verb, route, status, count) in [
            ("GET", "/slow", 503, 3),
            ("GET", "/denied", 403, 1),
            ("POST", "/apply", 502, 1),
            ("PUT", "/change", 503, 1),
            ("GET", "/exhausted", 429, 1),
            ("GET", "/deadline", 504, 1),
        ] {
            let mut reply = ResponseTemplate::new(status).set_body_string("x".repeat(5000));
            if status == 429 {
                reply = reply.insert_header("Retry-After", "60");
            }
            if status == 504 {
                reply = reply.insert_header("Retry-After", "3");
            }
            Mock::given(method(verb))
                .and(path(route))
                .respond_with(reply)
                .expect(count as u64)
                .mount(&server)
                .await;
            let req = client.request(verb.parse().expect("method"), url(route));
            let budget = if status == 504 {
                Duration::from_secs(2)
            } else {
                BUDGET
            };
            let result = fetch(req, 32, budget).await;
            assert!(
                matches!(result, Err(ReadError::Http(s, ref body)) if s == status && body.len() == ERROR_BYTES),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_truncated_read_discards_the_first_response_before_retry() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/items", listener.local_addr().expect("addr"));
        let task = tokio::spawn(async move {
            for data in ["prefix", "complete"] {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    req.push(stream.read_u8().await.expect("head"));
                }
                assert!(req.starts_with(b"GET "));
                stream.write_all(format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 8\r\n\r\n{data}").as_bytes()).await.expect("write");
            }
        });
        let client = reqwest::Client::new();
        assert_eq!(
            fetch(client.get(url), 8, BUDGET).await.expect("recovered"),
            b"complete"
        );
        task.await.expect("server");
    }

    #[tokio::test]
    async fn the_budget_covers_a_peer_that_accepts_but_never_replies() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/stall", listener.local_addr().expect("addr"));
        let result = fetch(
            reqwest::Client::new().get(url),
            8,
            Duration::from_millis(50),
        )
        .await;
        assert!(matches!(result, Err(ReadError::Timeout)), "{result:?}");
    }
}
