//! Requirements: IMG-001, IMG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a36a11-6aee-4ad0-8626-6f16674e88d7
//!
//! `reqwest`-based [`HttpFetch`] implementation used for the official
//! mirror (system trust roots through rustls; plain HTTP is allowed only
//! for loopback test servers).
//!
//! Redirects are checked hop by hop ([`redirect_allowed`]): a chain that
//! starts on a public HTTPS mirror may only continue to HTTPS on a
//! non-local host, so a mirror or any hop cannot downgrade the download to
//! plain HTTP or point it at loopback, private or link-local addresses
//! (no insecure fallback, no SSRF into the host's own listeners).

use super::{FetchError, FetchResponse, HttpFetch};
use crate::http_read::{self, ReadError};
use async_trait::async_trait;
use futures::StreamExt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use url::{Host, Url};

/// Most redirects followed per request.
pub const MAX_REDIRECTS: usize = 10;

fn local_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        // 100.64.0.0/10 (carrier-grade NAT, also used for internal links).
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
}

fn local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => local_v4(v4),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // unique local
                || (seg0 & 0xffc0) == 0xfe80 // link local
                || v6.to_ipv4_mapped().is_some_and(local_v4)
        }
    }
}

/// The URL's host is loopback (`localhost`, `127.0.0.0/8`, `::1`).
fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// The URL names a local host: loopback, or a private, link-local,
/// unspecified or multicast address literal.
fn is_local(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => local_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => local_ip(IpAddr::V6(ip)),
        _ => is_loopback(url),
    }
}

/// Whether a redirect from a chain that started at `origin` may continue
/// to `target`. Allowed: HTTPS to a non-local host; and, only for chains
/// that started on a loopback test server, any hop that stays on
/// loopback (plain HTTP included).
pub fn redirect_allowed(origin: &Url, target: &Url) -> bool {
    if is_loopback(origin) {
        return is_loopback(target) && matches!(target.scheme(), "http" | "https");
    }
    target.scheme() == "https" && !is_local(target)
}

/// Real HTTP(S) fetcher.
#[derive(Debug, Clone)]
pub struct ReqwestFetcher {
    client: reqwest::Client,
}

impl ReqwestFetcher {
    /// Builds a fetcher with connect/read timeouts and no automatic
    /// decompression (checksums are over the transferred bytes).
    pub fn new() -> Result<Self, FetchError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .retry(reqwest::retry::never())
            .read_timeout(Duration::from_secs(120))
            .user_agent(concat!("vopnsense/", env!("CARGO_PKG_VERSION")))
            .https_only(false)
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                let Some(origin) = attempt.previous().first().cloned() else {
                    return attempt.stop();
                };
                if attempt.previous().len() > MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if redirect_allowed(&origin, attempt.url()) {
                    attempt.follow()
                } else {
                    let msg = format!("refusing redirect from {origin} to {}", attempt.url());
                    attempt.error(msg)
                }
            }))
            .build()
            .map_err(|e| FetchError::Transport(e.to_string()))?;
        Ok(ReqwestFetcher { client })
    }

    fn check_scheme(url: &Url) -> Result<(), FetchError> {
        if url.scheme() == "https" || (url.scheme() == "http" && is_loopback(url)) {
            Ok(())
        } else {
            Err(FetchError::Transport(format!(
                "refusing non-HTTPS URL {url}"
            )))
        }
    }
}

/// The error with its source chain ("error sending request" alone hides
/// whether the connection was reset, timed out or refused).
fn transport(e: reqwest::Error) -> FetchError {
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    if http_read::temporary_transport(&e) {
        FetchError::Interrupted(msg)
    } else {
        FetchError::Transport(msg)
    }
}

/// An open-ended range request must return the tail starting exactly at
/// the saved offset. A 206 status alone cannot establish this.
fn range_length(range: &str, offset: u64, length: Option<u64>) -> Option<u64> {
    let (unit, value) = range.trim().split_once(' ')?;
    let (bounds, total) = value.split_once('/')?;
    let (start, end) = bounds.split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = end.parse::<u64>().ok()?;
    let total = total.parse::<u64>().ok()?;
    let bytes = total.checked_sub(start)?;
    (unit.eq_ignore_ascii_case("bytes")
        && offset > 0
        && start == offset
        && end.checked_add(1) == Some(total)
        && bytes > 0
        && length.is_none_or(|n| n == bytes))
    .then_some(bytes)
}

#[async_trait]
impl HttpFetch for ReqwestFetcher {
    async fn get_bytes(&self, url: &Url, max_bytes: usize) -> Result<Vec<u8>, FetchError> {
        Self::check_scheme(url)?;
        http_read::fetch(
            self.client.get(url.clone()),
            max_bytes,
            Duration::from_secs(120),
        )
        .await
        .map_err(|e| match e {
            ReadError::TooLarge(n) => FetchError::TooLarge(n),
            ReadError::Http(status, _) => FetchError::Status(status),
            ReadError::Transport(e) => transport(e),
            ReadError::Timeout => FetchError::Transport("mirror metadata deadline exceeded".into()),
        })
    }

    async fn get_stream(&self, url: &Url, offset: u64) -> Result<FetchResponse, FetchError> {
        Self::check_scheme(url)?;
        let mut req = self.client.get(url.clone());
        if offset > 0 {
            req = req.header("Range", format!("bytes={offset}-"));
        }
        let resp = req.send().await.map_err(transport)?;
        let status = resp.status().as_u16();
        if http_read::temporary_status(status)
            && !resp.headers().contains_key(reqwest::header::RETRY_AFTER)
        {
            return Err(FetchError::Interrupted(format!("HTTP {status}")));
        }
        let content_length = match status {
            200 => resp.content_length(),
            206 => {
                let value = resp
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| range_length(s, offset, resp.content_length()))
                    .ok_or(FetchError::InvalidRange(offset))?;
                Some(value)
            }
            _ => return Err(FetchError::Status(status)),
        };
        let body = resp.bytes_stream().map(|r| r.map_err(transport)).boxed();
        Ok(FetchResponse {
            status,
            content_length,
            body,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).expect("url")
    }

    #[test]
    fn ranges_must_match_the_request_and_body_size() {
        assert_eq!(range_length("bytes 10-19/20", 10, None), Some(10));
        for value in [
            "bytes 0-19/20",
            "bytes 10-19/*",
            "bytes 10-17/20",
            "bytes 10-9/10",
            "bytes 10-18446744073709551615/20",
            "bytes */20",
            "bad 10-19/20",
            "bytes 10-19/20, 4-5/20",
            "bytes 10-20/9",
        ] {
            assert_eq!(range_length(value, 10, None), None, "{value}");
        }
        assert_eq!(range_length("bytes 10-19/20", 10, Some(8)), None);
        assert_eq!(range_length("bytes 0-19/20", 0, None), None);
    }

    #[test]
    fn redirect_rules() {
        let mirror = u("https://pkg.opnsense.org/releases/");
        for ok in [
            "https://mirror.example.net/releases/26.7/x.img.bz2",
            "https://8.8.8.8/x",
            "https://[2001:4860::1]/x",
        ] {
            assert!(redirect_allowed(&mirror, &u(ok)), "{ok}");
        }
        for bad in [
            "http://mirror.example.net/x",
            "http://127.0.0.1:8443/x",
            "https://127.0.0.1/x",
            "https://localhost/x",
            "https://10.1.2.3/x",
            "https://192.168.1.1/x",
            "https://172.16.0.1/x",
            "https://169.254.169.254/latest",
            "https://100.64.0.1/x",
            "https://0.0.0.0/x",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "https://[fe80::1]/x",
            "https://[::ffff:10.0.0.1]/x",
            "https://[ff02::1]/x",
            "ftp://mirror.example.net/x",
            "file:///etc/passwd",
        ] {
            assert!(!redirect_allowed(&mirror, &u(bad)), "{bad}");
        }
        // Loopback test servers may redirect within loopback only.
        let test = u("http://127.0.0.1:9000/a");
        assert!(redirect_allowed(&test, &u("http://localhost:9001/b")));
        assert!(redirect_allowed(&test, &u("https://[::1]:9001/b")));
        assert!(!redirect_allowed(&test, &u("http://192.0.2.1/b")));
        assert!(!redirect_allowed(&test, &u("https://mirror.example.net/b")));
        assert!(ReqwestFetcher::check_scheme(&u("http://LOCALHOST:1/x")).is_ok());
        assert!(ReqwestFetcher::check_scheme(&u("http://10.0.0.1/x")).is_err());
    }
}
