//! Requirements: AV-004, AV-005, SEC-005, CACHE-001, CACHE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4292a8ea-4f76-4ea0-890c-8e5a96d404b7
//!
//! Oversize decisions of design 17.3 and the block pages icapd returns:
//!
//! * **known oversize** (`Content-Length` above the effective limit): a 403
//!   with `X-Vop-Reason: oversize-quarantine` and no body; the origin body
//!   is read into quarantine when the response is cache-eligible;
//! * **known oversize representation** (a range response whose
//!   `Content-Range: bytes a-b/N` or `bytes */N` declares a complete length
//!   `N` above the limit): the same zero-body 403, never quarantined (the
//!   body is partial), so an oversized object cannot be fetched piecewise
//!   in individually small, partially scanned ranges (AV-005);
//! * **late discovery** (unknown length, streamed bytes exceed the limit):
//!   abort, record `bytes_before_action`, quarantine if eligible and
//!   complete;
//! * requests for a quarantined object (any range) get a zero-body 403.
//!
//! Cache eligibility mirrors design 18.2 (`GET` 200, no credentials, no
//! cookies (D16), no `no-store`/`private`, no `Vary: *`).

pub use crate::block_page::BlockDetails;
use crate::icap::{HttpRequestHead, HttpResponseHead};

/// `X-Vop-Reason` header name.
pub const REASON_HEADER: &str = "X-Vop-Reason";

/// Why icapd answered with a block page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    /// Known oversize; quarantined when eligible.
    OversizeQuarantine,
    /// Request for an object held in quarantine.
    Quarantined,
    /// Approved payload IPS drop.
    IpsBlocked,
    /// Content that cannot be inspected under mandatory scope.
    Uninspectable,
    /// Inspection error under mandatory scope.
    ScanError,
    /// Request body above the inspected maximum.
    RequestTooLarge,
}

impl BlockReason {
    /// Value of `X-Vop-Reason`.
    pub fn as_str(self) -> &'static str {
        match self {
            BlockReason::OversizeQuarantine => "oversize-quarantine",
            BlockReason::Quarantined => "quarantined",
            BlockReason::IpsBlocked => "ips-blocked",
            BlockReason::Uninspectable => "uninspectable",
            BlockReason::ScanError => "scan-error",
            BlockReason::RequestTooLarge => "request-too-large",
        }
    }

    /// The reason as shown on the block page.
    pub fn text(self) -> &'static str {
        match self {
            BlockReason::OversizeQuarantine => {
                "The object exceeds the antivirus scan limit (oversize-quarantine)"
            }
            BlockReason::Quarantined => "The object is held in quarantine (quarantined)",
            BlockReason::IpsBlocked => {
                "Intrusion prevention: an approved blocking rule matched (ips-blocked)"
            }
            BlockReason::Uninspectable => {
                "The content cannot be inspected and inspection is mandatory (uninspectable)"
            }
            BlockReason::ScanError => "The inspection could not be completed (scan-error)",
            BlockReason::RequestTooLarge => {
                "The request body exceeds the inspected maximum (request-too-large)"
            }
        }
    }

    /// True if the page must carry no body (AV-005: quarantined and known
    /// oversized objects release no body bytes at all).
    pub fn zero_body(self) -> bool {
        matches!(
            self,
            BlockReason::OversizeQuarantine | BlockReason::Quarantined
        )
    }
}

/// The 403 block page without details: head and optional HTML body.
pub fn block_page(reason: BlockReason) -> (HttpResponseHead, Option<Vec<u8>>) {
    block_page_with(reason, &BlockDetails::default())
}

/// The 403 block page: head and, unless the reason forbids any body
/// ([`BlockReason::zero_body`]), the vOPNsense HTML block page
/// ([`crate::block_page`]) with the reason, signature and transaction
/// reference.
pub fn block_page_with(
    reason: BlockReason,
    details: &BlockDetails<'_>,
) -> (HttpResponseHead, Option<Vec<u8>>) {
    let mut h = HttpResponseHead::new(403, "Forbidden");
    h.headers.push(REASON_HEADER, reason.as_str());
    h.headers.push("Cache-Control", "no-store");
    h.headers.push("Connection", "close");
    if reason.zero_body() {
        h.headers.push("Content-Length", "0");
        (h, None)
    } else {
        let body = crate::block_page::render(reason.text(), details).into_bytes();
        h.headers.push("Content-Type", "text/html; charset=utf-8");
        h.headers.push("Content-Length", body.len().to_string());
        (h, Some(body))
    }
}

/// Known-oversize check.
pub fn is_known_oversize(content_length: Option<u64>, limit: u64) -> bool {
    content_length.is_some_and(|n| n > limit)
}

/// Complete representation length declared by `Content-Range`
/// (`bytes a-b/N` or `bytes */N`); `None` when absent, unknown (`/*`) or
/// malformed.
pub fn complete_length(res: &HttpResponseHead) -> Option<u64> {
    let v = res.headers.get("Content-Range")?.trim();
    let (unit, rest) = v.split_once(|c: char| c.is_ascii_whitespace())?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (range, total) = rest.trim().split_once('/')?;
    let range = range.trim();
    let range_ok = range == "*"
        || range.split_once('-').is_some_and(|(a, b)| {
            let (a, b) = (a.trim(), b.trim());
            let num = |x: &str| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit());
            num(a) && num(b)
        });
    let total = total.trim();
    if !range_ok || total.is_empty() || !total.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    total.parse().ok()
}

/// True if a range response describes a representation above `limit`.
pub fn is_known_oversize_range(res: &HttpResponseHead, limit: u64) -> bool {
    complete_length(res).is_some_and(|n| n > limit)
}

/// Late discovery check.
pub fn exceeds_late(streamed: u64, limit: u64) -> bool {
    streamed > limit
}

fn cache_control_has(h: &crate::icap::Headers, directive: &str) -> bool {
    h.get_all("Cache-Control")
        .flat_map(|v| v.split(','))
        .any(|d| {
            d.trim()
                .split('=')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(directive)
        })
}

/// True if the exchange is cache-eligible and so may be quarantined.
pub fn cache_eligible(req: &HttpRequestHead, res: &HttpResponseHead) -> bool {
    req.method == "GET"
        && res.status == 200
        && !req.headers.contains("Authorization")
        && !req.headers.contains("Cookie")
        && !req.headers.contains("Range")
        && !res.headers.contains("Set-Cookie")
        && !cache_control_has(&req.headers, "no-store")
        && !cache_control_has(&res.headers, "no-store")
        && !cache_control_has(&res.headers, "private")
        && !res
            .headers
            .get_all("Vary")
            .any(|v| v.split(',').any(|x| x.trim() == "*"))
}

/// Reason a response cannot be inspected (SEC-005), if any.
pub fn uninspectable_response(res: &HttpResponseHead) -> Option<String> {
    if res.status == 101 {
        return Some("protocol upgrade (e.g. WebSocket) cannot be inspected".into());
    }
    const SUPPORTED: [&str; 5] = ["gzip", "x-gzip", "deflate", "br", "identity"];
    crate::icap::http::content_codings(&res.headers)
        .into_iter()
        .find(|c| !SUPPORTED.contains(&c.as_str()))
        .map(|c| format!("unsupported content coding {c}"))
}

/// Reason a request cannot be inspected (SEC-005), if any. A CONNECT
/// reaching this check was not marked by Squid as a connection setup
/// ([`crate::txn::connect_setup`]): a tunnel inside an inspected (bumped)
/// connection.
pub fn uninspectable_request(req: &HttpRequestHead) -> Option<String> {
    if req.method.eq_ignore_ascii_case("CONNECT") {
        return Some("CONNECT inside an inspected connection".into());
    }
    if req.headers.has_token("Connection", "upgrade") || req.headers.contains("Upgrade") {
        return Some("protocol upgrade request".into());
    }
    if req.headers.get("Content-Type").is_some_and(|ct| {
        ct.trim()
            .to_ascii_lowercase()
            .starts_with("application/grpc")
    }) {
        return Some("gRPC streaming".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(extra: &str) -> HttpRequestHead {
        HttpRequestHead::parse(
            format!("GET http://h/x HTTP/1.1\r\nHost: h\r\n{extra}\r\n").as_bytes(),
        )
        .unwrap()
    }
    fn res(extra: &str) -> HttpResponseHead {
        HttpResponseHead::parse(format!("HTTP/1.1 200 OK\r\n{extra}\r\n").as_bytes()).unwrap()
    }

    #[test]
    fn block_pages() {
        let (h, b) = block_page(BlockReason::OversizeQuarantine);
        assert_eq!(h.status, 403);
        assert_eq!(h.headers.get(REASON_HEADER), Some("oversize-quarantine"));
        assert_eq!(h.headers.get("Content-Length"), Some("0"));
        assert!(b.is_none());
        let (h, b) = block_page(BlockReason::IpsBlocked);
        assert_eq!(
            h.headers.get("Content-Length").map(str::to_owned),
            b.as_ref().map(|b| b.len().to_string())
        );
        for r in [
            BlockReason::OversizeQuarantine,
            BlockReason::Quarantined,
            BlockReason::IpsBlocked,
            BlockReason::Uninspectable,
            BlockReason::ScanError,
            BlockReason::RequestTooLarge,
        ] {
            assert!(!r.as_str().is_empty());
            assert!(r.text().ends_with(&format!("({})", r.as_str())));
            assert_eq!(block_page(r).1.is_none(), r.zero_body());
        }
        // The HTML page names the reason, the rule and the transaction.
        let (h, b) = block_page_with(
            BlockReason::IpsBlocked,
            &BlockDetails {
                signature: Some("et-open:2034567:1"),
                txn_ref: Some("192.168.1.50-51234-77"),
            },
        );
        assert_eq!(
            h.headers.get("Content-Type"),
            Some("text/html; charset=utf-8")
        );
        let page = String::from_utf8(b.unwrap()).unwrap();
        assert!(page.contains("vop-block-page"));
        assert!(page.contains(BlockReason::IpsBlocked.text()));
        assert!(page.contains("et-open:2034567:1"));
        assert!(page.contains("192.168.1.50-51234-77"));
        // Zero-body reasons stay empty whatever the details.
        let (_, none) = block_page_with(
            BlockReason::Quarantined,
            &BlockDetails {
                signature: Some("x"),
                txn_ref: Some("y"),
            },
        );
        assert!(none.is_none());
    }

    #[test]
    fn size_checks() {
        assert!(is_known_oversize(Some(11), 10));
        assert!(!is_known_oversize(Some(10), 10));
        assert!(!is_known_oversize(None, 10));
        assert!(exceeds_late(11, 10));
        assert!(!exceeds_late(10, 10));
    }

    #[test]
    fn content_range_complete_length() {
        let r = |cr: &str| res(&format!("Content-Range: {cr}\r\n"));
        assert_eq!(
            complete_length(&r("bytes 0-1048575/5000000000")),
            Some(5_000_000_000)
        );
        assert_eq!(complete_length(&r("bytes */5000")), Some(5000));
        assert_eq!(
            complete_length(&r("BYTES 1 - 2 / 30")),
            Some(30),
            "case and whitespace tolerated"
        );
        assert_eq!(complete_length(&r("bytes 1-2/30")), Some(30));
        assert_eq!(complete_length(&r("bytes 0-99/*")), None);
        assert_eq!(complete_length(&r("bytes 0-99")), None);
        assert_eq!(complete_length(&r("items 0-99/100")), None);
        assert_eq!(complete_length(&r("bytes a-b/100")), None);
        assert_eq!(complete_length(&r("bytes 0-/100")), None);
        assert_eq!(complete_length(&r("bytes 0-1/-5")), None);
        assert_eq!(
            complete_length(&r("bytes 0-1/99999999999999999999999")),
            None
        );
        assert_eq!(complete_length(&r("bytes")), None);
        assert_eq!(complete_length(&res("")), None);
        assert!(is_known_oversize_range(&r("bytes 0-9/11"), 10));
        assert!(!is_known_oversize_range(&r("bytes 0-9/10"), 10));
        assert!(!is_known_oversize_range(&res(""), 10));
    }

    #[test]
    fn eligibility() {
        assert!(cache_eligible(
            &req(""),
            &res("Cache-Control: max-age=60\r\n")
        ));
        assert!(!cache_eligible(&req("Cookie: a=b\r\n"), &res("")));
        assert!(!cache_eligible(&req("Authorization: x\r\n"), &res("")));
        assert!(!cache_eligible(&req("Range: bytes=0-1\r\n"), &res("")));
        assert!(!cache_eligible(
            &req("Cache-Control: no-store\r\n"),
            &res("")
        ));
        assert!(!cache_eligible(&req(""), &res("Set-Cookie: a=b\r\n")));
        assert!(!cache_eligible(
            &req(""),
            &res("Cache-Control: private, max-age=5\r\n")
        ));
        assert!(!cache_eligible(
            &req(""),
            &res("Cache-Control: no-store\r\n")
        ));
        assert!(!cache_eligible(&req(""), &res("Vary: Accept, *\r\n")));
        let mut post = req("");
        post.method = "POST".into();
        assert!(!cache_eligible(&post, &res("")));
        let mut r404 = res("");
        r404.status = 404;
        assert!(!cache_eligible(&req(""), &r404));
    }

    #[test]
    fn uninspectable() {
        assert!(uninspectable_response(&res("Content-Encoding: gzip, br\r\n")).is_none());
        assert!(
            uninspectable_response(&res("Content-Encoding: zstd\r\n"))
                .unwrap()
                .contains("zstd")
        );
        let mut up = res("");
        up.status = 101;
        assert!(uninspectable_response(&up).is_some());
        assert!(uninspectable_request(&req("")).is_none());
        assert!(
            uninspectable_request(&req("Connection: Upgrade\r\nUpgrade: websocket\r\n")).is_some()
        );
        assert!(uninspectable_request(&req("Content-Type: application/grpc+proto\r\n")).is_some());
        let mut c = req("");
        c.method = "CONNECT".into();
        assert!(uninspectable_request(&c).is_some());
    }
}
