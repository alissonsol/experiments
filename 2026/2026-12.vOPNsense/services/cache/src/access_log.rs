//! Requirements: PXY-003, CACHE-004, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bcae66-ebc7-43c0-b260-28362363abd2
//!
//! Parser for the Squid access log written with `logformat vop`
//! (design 18.5), field order exactly:
//!
//! ```text
//! %ts.%03tu %>a %>p %<a %<p %Ss/%03>Hs %<st %>st %rm "%ru" %mt <txid> %<bs %<sh %err_code %ssl::bump_mode %Sh
//! ```
//!
//! (The transaction-id field is one opaque token here; `vop-proxy` renders
//! `%>a-%>p-%master_xaction` in its default variant and `%{X-Vop-Txid}>h`
//! in the request-header variant, see [`logformat_vop`].)
//!
//! Field 14 is `%<sh`, the reply header bytes sent to the client. Design
//! 18.5 listed `%>bs`, but Squid has no such logformat code: its byte codes
//! are `%>st`/`%<st` (request/reply totals), `%>sh`/`%<sh` (request/reply
//! header sizes) and `%<bs` (body bytes received from the next hop), and
//! Squid refuses an unknown `%` code when it parses the configuration. The
//! body bytes sent to the client are therefore derived as `%<st - %<sh`
//! ([`AccessRecord::body_to_client`]); they include any chunked
//! transfer-coding framing Squid adds towards the client.
//!
//! plus [`AccessRecord::class`], the cache classification of a record
//! (hit, revalidation, miss, denial, incomplete, tunnel, ...). Squid 6/7
//! status tags are accepted with their `_ABORTED`/`_TIMEDOUT`/`_IGNORED`
//! suffixes.

use crate::error::ParseError;
use crate::text::{numbered_lines, opt, parse_epoch};
use serde::{Deserialize, Serialize};
use std::io::BufRead;
use std::net::IpAddr;
use vop_domain::events::ProxyResult;
use vop_domain::units::UtcTimestamp;

const KIND: &str = "access.log";

/// Transaction-id code of the default (`MasterXaction`) variant of the
/// proxy include: one token, equal to the ICAP `X-Vop-Txid` value.
pub const TXID_CODE_MASTER_XACTION: &str = "%>a-%>p-%master_xaction";

/// Transaction-id code of the `RequestHeader` variant of the proxy include.
pub const TXID_CODE_REQUEST_HEADER: &str = "%{X-Vop-Txid}>h";

/// The `logformat vop` line the proxy include installs for a transaction-id
/// code ([`TXID_CODE_MASTER_XACTION`] by default). The parser treats the
/// transaction-id field as one opaque token, so it accepts both variants.
pub fn logformat_vop(txid_code: &str) -> String {
    format!(
        "logformat vop %ts.%03tu %>a %>p %<a %<p %Ss/%03>Hs %<st %>st %rm \"%ru\" %mt {txid_code} %<bs %<sh %err_code %ssl::bump_mode %Sh"
    )
}

/// A parsed `%Ss` Squid result tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SquidTag {
    /// Base tag without suffixes, e.g. `TCP_REFRESH_UNMODIFIED`.
    pub base: String,
    /// `_ABORTED` suffix present.
    pub aborted: bool,
    /// `_TIMEDOUT` suffix present.
    pub timed_out: bool,
    /// `_IGNORED` suffix present.
    pub ignored: bool,
}

impl SquidTag {
    /// Parses a tag such as `TCP_MISS_ABORTED`.
    pub fn parse(raw: &str) -> Self {
        let mut base = raw.to_owned();
        let (mut aborted, mut timed_out, mut ignored) = (false, false, false);
        loop {
            if let Some(b) = base.strip_suffix("_ABORTED") {
                aborted = true;
                base = b.to_owned();
            } else if let Some(b) = base.strip_suffix("_TIMEDOUT") {
                timed_out = true;
                base = b.to_owned();
            } else if let Some(b) = base
                .strip_suffix("_IGNORED")
                .filter(|b| *b != "TCP_REFRESH")
            {
                ignored = true;
                base = b.to_owned();
            } else {
                break;
            }
        }
        SquidTag {
            base,
            aborted,
            timed_out,
            ignored,
        }
    }
}

/// One access log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRecord {
    /// Completion time.
    pub ts: UtcTimestamp,
    /// Client address.
    pub client_ip: IpAddr,
    /// Client port.
    pub client_port: Option<u16>,
    /// Server address (`None` when no connection was made).
    pub server_ip: Option<IpAddr>,
    /// Server port.
    pub server_port: Option<u16>,
    /// Squid result tag.
    pub tag: SquidTag,
    /// HTTP status sent to the client (0 = none).
    pub status: u16,
    /// Reply size to the client, headers included (`%<st`).
    pub reply_size: u64,
    /// Request size from the client (`%>st`).
    pub request_size: u64,
    /// Method.
    pub method: String,
    /// URL as logged (may have its query stripped by Squid).
    pub url: String,
    /// Content type.
    pub mime: Option<String>,
    /// Transaction id (`X-Vop-Txid`).
    pub txid: Option<String>,
    /// Body bytes received from the next hop (`%<bs`).
    pub body_from_origin: Option<u64>,
    /// Reply header bytes sent to the client (`%<sh`).
    pub reply_header_size: Option<u64>,
    /// Body bytes sent to the client, `%<st - %<sh`; `None` when either
    /// was not logged (`-`).
    pub body_to_client: Option<u64>,
    /// Squid error page code.
    pub err_code: Option<String>,
    /// SslBump mode.
    pub bump_mode: Option<String>,
    /// Hierarchy code (`HIER_DIRECT`, `HIER_NONE`, ...).
    pub hierarchy: Option<String>,
}

/// Cache classification of a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessClass {
    /// Served from cache without contacting the origin.
    Hit,
    /// Revalidated, served from cache (`TCP_REFRESH_UNMODIFIED`, stale
    /// served on failure).
    RevalidatedHit,
    /// Revalidated, new content from the origin.
    RevalidatedMiss,
    /// Fetched from the origin.
    Miss,
    /// Denied by policy.
    Denied,
    /// Aborted or timed out.
    Incomplete,
    /// Error with no content delivered.
    Error,
    /// Spliced or tunneled `CONNECT` (no decryption).
    Tunnel,
    /// `CONNECT` of a bumped connection (setup record, not content).
    ConnectSetup,
    /// Anything else.
    Other,
}

impl AccessClass {
    /// Domain proxy result (`None` for connection-setup records).
    pub fn proxy_result(self) -> Option<ProxyResult> {
        Some(match self {
            AccessClass::Hit => ProxyResult::Hit,
            AccessClass::RevalidatedHit => ProxyResult::RevalidatedHit,
            AccessClass::RevalidatedMiss => ProxyResult::RevalidatedMiss,
            AccessClass::Miss | AccessClass::Other => ProxyResult::Miss,
            AccessClass::Denied | AccessClass::Error => ProxyResult::Rejected,
            AccessClass::Incomplete => ProxyResult::Incomplete,
            AccessClass::Tunnel => ProxyResult::Tunnel,
            AccessClass::ConnectSetup => return None,
        })
    }

    /// Served (fully or after revalidation) from the cache.
    pub fn served_from_cache(self) -> bool {
        matches!(self, AccessClass::Hit | AccessClass::RevalidatedHit)
    }

    /// Origin validation traffic (`TCP_REFRESH_*`).
    pub fn is_revalidation(self) -> bool {
        matches!(
            self,
            AccessClass::RevalidatedHit | AccessClass::RevalidatedMiss
        )
    }
}

impl AccessRecord {
    /// Classifies the record.
    pub fn class(&self) -> AccessClass {
        let b = self.tag.base.as_str();
        let connect = self.method.eq_ignore_ascii_case("CONNECT");
        if b == "TCP_TUNNEL" || (connect && self.bump_mode.as_deref() == Some("splice")) {
            return AccessClass::Tunnel;
        }
        if b.starts_with("TCP_DENIED") {
            return AccessClass::Denied;
        }
        if connect {
            return AccessClass::ConnectSetup;
        }
        if self.tag.aborted || self.tag.timed_out {
            return AccessClass::Incomplete;
        }
        match b {
            "TCP_HIT" | "TCP_MEM_HIT" | "TCP_IMS_HIT" | "TCP_INM_HIT" | "TCP_NEGATIVE_HIT"
            | "TCP_OFFLINE_HIT" | "TCP_STALE_HIT" | "TCP_CF_HIT" | "UDP_HIT" => AccessClass::Hit,
            "TCP_REFRESH_UNMODIFIED" | "TCP_REFRESH_FAIL_OLD" | "TCP_REFRESH_IGNORED" => {
                AccessClass::RevalidatedHit
            }
            "TCP_REFRESH_MODIFIED" | "TCP_REFRESH_FAIL_ERR" | "TCP_REFRESH" => {
                AccessClass::RevalidatedMiss
            }
            "TCP_MISS"
            | "TCP_CLIENT_REFRESH_MISS"
            | "TCP_SWAPFAIL_MISS"
            | "TCP_CF_MISS"
            | "TCP_REDIRECT" => AccessClass::Miss,
            "NONE" | "NONE_NONE" | "TAG_NONE" | "TAG_NONE_NONE" => {
                if self.status == 0 || self.status >= 400 || self.err_code.is_some() {
                    AccessClass::Error
                } else {
                    AccessClass::Other
                }
            }
            _ => AccessClass::Other,
        }
    }

    /// Completed: not aborted/timed out and a status was sent.
    pub fn completed(&self) -> bool {
        !(self.tag.aborted || self.tag.timed_out) && self.status != 0
    }
}

fn num<T: std::str::FromStr>(tok: &str, what: &str) -> Result<T, ParseError> {
    tok.parse()
        .map_err(|_| ParseError::new(KIND, format!("bad {what} {tok:?}")))
}

fn opt_num<T: std::str::FromStr>(tok: &str) -> Option<T> {
    opt(tok).and_then(|t| t.parse().ok())
}

/// Parses one line.
pub fn parse_line(line: &str) -> Result<AccessRecord, ParseError> {
    let q1 = line
        .find('"')
        .ok_or_else(|| ParseError::new(KIND, "missing quoted URL"))?;
    let q2 = line
        .rfind('"')
        .filter(|q| *q > q1)
        .ok_or_else(|| ParseError::new(KIND, "unterminated URL"))?;
    let head: Vec<&str> = line[..q1].split_whitespace().collect();
    let tail: Vec<&str> = line[q2 + 1..].split_whitespace().collect();
    if head.len() != 9 {
        return Err(ParseError::new(
            KIND,
            format!("expected 9 fields before the URL, got {}", head.len()),
        ));
    }
    if tail.len() != 7 {
        return Err(ParseError::new(
            KIND,
            format!("expected 7 fields after the URL, got {}", tail.len()),
        ));
    }
    let ts = parse_epoch(head[0], KIND)?;
    let client_ip: IpAddr = num(head[1], "client address")?;
    let (tag, status) = head[5]
        .split_once('/')
        .ok_or_else(|| ParseError::new(KIND, format!("bad result {:?}", head[5])))?;
    let reply_total: Option<u64> = opt_num(head[6]);
    let reply_header_size: Option<u64> = opt_num(tail[3]);
    Ok(AccessRecord {
        ts,
        client_ip,
        client_port: opt_num(head[2]),
        server_ip: opt_num(head[3]),
        server_port: opt_num::<u16>(head[4]).filter(|p| *p != 0),
        tag: SquidTag::parse(tag),
        status: num(status, "status")?,
        reply_size: reply_total.unwrap_or(0),
        request_size: opt_num(head[7]).unwrap_or(0),
        method: head[8].to_owned(),
        url: line[q1 + 1..q2].to_owned(),
        mime: opt(tail[0]).map(str::to_owned),
        txid: opt(tail[1]).map(str::to_owned),
        body_from_origin: opt_num(tail[2]),
        reply_header_size,
        body_to_client: reply_total
            .zip(reply_header_size)
            .map(|(t, h)| t.saturating_sub(h)),
        err_code: opt(tail[4]).map(str::to_owned),
        bump_mode: opt(tail[5]).map(str::to_owned),
        hierarchy: opt(tail[6]).map(str::to_owned),
    })
}

/// Streams an access log, yielding `(line_no, result)`; a read error is a
/// fatal item that ends the stream.
pub fn parse_stream<R: BufRead>(
    reader: R,
) -> impl Iterator<Item = (usize, Result<AccessRecord, ParseError>)> {
    numbered_lines(reader).map(|(n, l)| {
        (
            n,
            l.map_err(|e| ParseError::fatal(KIND, e.to_string()))
                .and_then(|l| parse_line(&l)),
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Realistic Squid 6/7 lines in `logformat vop`.
    pub(crate) const SAMPLE: &str = include_str!("../tests/samples/access_vop.log");

    pub(crate) fn sample_records() -> Vec<AccessRecord> {
        parse_stream(SAMPLE.as_bytes())
            .map(|(n, r)| r.unwrap_or_else(|e| panic!("line {n}: {e}")))
            .collect()
    }

    #[test]
    fn parses_every_sample_line() {
        let v = sample_records();
        assert!(v.len() >= 12);
        let first = &v[0];
        assert_eq!(first.ts, UtcTimestamp::from_millis(1_765_584_000_123));
        assert_eq!(first.client_ip.to_string(), "192.168.1.20");
        assert_eq!(first.client_port, Some(51514));
        assert_eq!(
            first.server_ip.map(|i| i.to_string()).as_deref(),
            Some("93.184.215.14")
        );
        assert_eq!(first.server_port, Some(443));
        assert_eq!(first.tag.base, "TCP_MISS");
        assert_eq!(first.status, 200);
        assert_eq!((first.reply_size, first.request_size), (1_048_976, 412));
        assert_eq!(first.method, "GET");
        assert_eq!(
            first.url,
            "https://download.example.com/pkg/tool-1.2.3.tar.gz"
        );
        assert_eq!(first.mime.as_deref(), Some("application/gzip"));
        assert_eq!(first.txid.as_deref(), Some("1765584000.123456-3130-51514"));
        assert_eq!(
            (first.body_from_origin, first.body_to_client),
            (Some(1_048_576), Some(1_048_576))
        );
        assert_eq!(first.reply_header_size, Some(400));
        assert_eq!(first.err_code, None);
        assert_eq!(first.bump_mode.as_deref(), Some("bump"));
        assert_eq!(first.hierarchy.as_deref(), Some("HIER_DIRECT"));
        assert!(first.completed());
    }

    #[test]
    fn classification_of_samples() {
        let classes: Vec<AccessClass> = sample_records().iter().map(AccessRecord::class).collect();
        use AccessClass::*;
        assert_eq!(
            classes,
            vec![
                Miss,
                Hit,
                Hit,
                RevalidatedHit,
                RevalidatedMiss,
                Miss,
                Incomplete,
                Denied,
                Tunnel,
                ConnectSetup,
                Hit,
                Error,
                Miss,
                Hit,
                Miss
            ]
        );
    }

    #[test]
    fn tags_and_results() {
        let t = SquidTag::parse("TCP_REFRESH_UNMODIFIED_TIMEDOUT_ABORTED");
        assert_eq!(t.base, "TCP_REFRESH_UNMODIFIED");
        assert!(t.aborted && t.timed_out && !t.ignored);
        let t = SquidTag::parse("TCP_REFRESH_IGNORED");
        assert_eq!(t.base, "TCP_REFRESH_IGNORED");
        let t = SquidTag::parse("TCP_MISS_IGNORED");
        assert!(t.ignored);
        assert_eq!(t.base, "TCP_MISS");
        for (c, r) in [
            (AccessClass::Hit, Some(ProxyResult::Hit)),
            (
                AccessClass::RevalidatedHit,
                Some(ProxyResult::RevalidatedHit),
            ),
            (
                AccessClass::RevalidatedMiss,
                Some(ProxyResult::RevalidatedMiss),
            ),
            (AccessClass::Miss, Some(ProxyResult::Miss)),
            (AccessClass::Other, Some(ProxyResult::Miss)),
            (AccessClass::Denied, Some(ProxyResult::Rejected)),
            (AccessClass::Error, Some(ProxyResult::Rejected)),
            (AccessClass::Incomplete, Some(ProxyResult::Incomplete)),
            (AccessClass::Tunnel, Some(ProxyResult::Tunnel)),
            (AccessClass::ConnectSetup, None),
        ] {
            assert_eq!(c.proxy_result(), r);
        }
        assert!(
            AccessClass::RevalidatedHit.served_from_cache()
                && AccessClass::RevalidatedHit.is_revalidation()
        );
        assert!(!AccessClass::Miss.served_from_cache() && !AccessClass::Hit.is_revalidation());
    }

    fn base_line() -> String {
        "1765584000.123 192.168.1.20 51514 93.184.215.14 443 TCP_MISS/200 1100 300 GET \"http://ex.com/a\" text/plain - 1000 100 - - HIER_DIRECT".to_owned()
    }

    #[test]
    fn edge_lines() {
        let r = parse_line(&base_line()).expect("p");
        assert_eq!(r.txid, None);
        assert_eq!(r.bump_mode, None);
        let r = parse_line(&base_line().replace("93.184.215.14 443", "- -")).expect("p");
        assert_eq!((r.server_ip, r.server_port), (None, None));
        let r = parse_line(&base_line().replace("TCP_MISS/200", "NONE_NONE/000")).expect("p");
        assert_eq!(r.class(), AccessClass::Error);
        assert!(!r.completed());
        let r = parse_line(&base_line().replace("TCP_MISS/200", "NONE_NONE/200")).expect("p");
        assert_eq!(r.class(), AccessClass::Other);
        let r =
            parse_line(&base_line().replace("TCP_MISS/200", "TCP_SOMETHING_NEW/200")).expect("p");
        assert_eq!(r.class(), AccessClass::Other);
        let r = parse_line(&base_line().replace("\"http://ex.com/a\"", "\"http://ex.com/a b\"c\""))
            .expect("p");
        assert_eq!(r.url, "http://ex.com/a b\"c");
        let r = parse_line(&base_line().replace("1100 300", "- -")).expect("p");
        assert_eq!((r.reply_size, r.request_size), (0, 0));
        assert_eq!(
            r.body_to_client, None,
            "no reply total logged: body unknown"
        );
        // body = %<st - %<sh
        let r = parse_line(&base_line()).expect("p");
        assert_eq!(
            (r.reply_header_size, r.body_to_client),
            (Some(100), Some(1000))
        );
        let r = parse_line(&base_line().replace(" 1000 100 ", " 1000 - ")).expect("p");
        assert_eq!((r.reply_header_size, r.body_to_client), (None, None));
        let r = parse_line(&base_line().replace(" 1000 100 ", " 1000 5000 ")).expect("p");
        assert_eq!(
            r.body_to_client,
            Some(0),
            "inconsistent sizes never underflow"
        );
    }

    #[test]
    fn bad_lines() {
        assert!(parse_line("no quotes here").is_err());
        assert!(parse_line("1 2 \"x").is_err());
        assert!(parse_line(&base_line().replace("51514 ", "")).is_err());
        assert!(parse_line(&base_line().replace(" HIER_DIRECT", "")).is_err());
        assert!(parse_line(&base_line().replace("192.168.1.20", "nothost")).is_err());
        assert!(parse_line(&base_line().replace("TCP_MISS/200", "TCP_MISS")).is_err());
        assert!(parse_line(&base_line().replace("TCP_MISS/200", "TCP_MISS/abc")).is_err());
        assert!(parse_line(&base_line().replace("1765584000.123", "now")).is_err());
        let v: Vec<_> = parse_stream(format!("{}\nbroken\n", base_line()).as_bytes()).collect();
        assert!(v[0].1.is_ok() && v[1].1.is_err());
        for code in [TXID_CODE_MASTER_XACTION, TXID_CODE_REQUEST_HEADER] {
            let lf = logformat_vop(code);
            assert!(lf.ends_with("%<bs %<sh %err_code %ssl::bump_mode %Sh"));
            assert!(!lf.contains("%>bs"), "not a Squid logformat code");
        }
    }

    /// Fills a `logformat vop` line with sample values (what Squid writes).
    fn sample_line(logformat: &str) -> String {
        let fields = logformat
            .strip_prefix("logformat vop ")
            .expect("logformat vop");
        let values = [
            ("%ssl::bump_mode", "bump"),
            ("%master_xaction", "4711"),
            ("%{X-Vop-Txid}>h", "1765584000.120-3130-51514"),
            ("%err_code", "-"),
            ("%03>Hs", "200"),
            ("%03tu", "123"),
            ("%Ss", "TCP_MISS"),
            ("%Sh", "HIER_DIRECT"),
            ("%<bs", "1000"),
            ("%<sh", "100"),
            ("%<st", "1100"),
            ("%>st", "300"),
            ("%<a", "93.184.215.14"),
            ("%<p", "443"),
            ("%>a", "192.168.1.20"),
            ("%>p", "51514"),
            ("%ts", "1765584000"),
            ("%rm", "GET"),
            ("%ru", "http://ex.com/a"),
            ("%mt", "text/plain"),
        ];
        let mut line = fields.to_owned();
        for (code, value) in values {
            line = line.replace(code, value);
        }
        assert!(!line.contains('%'), "unfilled code in {line}");
        line
    }

    #[test]
    fn both_txid_variants_fit_the_parser_layout() {
        for (code, txid) in [
            (TXID_CODE_MASTER_XACTION, "192.168.1.20-51514-4711"),
            (TXID_CODE_REQUEST_HEADER, "1765584000.120-3130-51514"),
        ] {
            let lf = logformat_vop(code);
            // 17 fields (the quoted URL is one), field 14 is %<sh.
            let fields: Vec<&str> = lf.split_whitespace().skip(2).collect();
            assert_eq!(fields.len(), 17, "{lf}");
            assert_eq!(fields[11], code);
            assert_eq!(fields[13], "%<sh");
            let r = parse_line(&sample_line(&lf)).expect("parse");
            assert_eq!(r.txid.as_deref(), Some(txid));
            assert_eq!(r.reply_header_size, Some(100));
            assert_eq!(r.body_from_origin, Some(1000));
            assert_eq!(r.body_to_client, Some(1000));
            assert_eq!(r.bump_mode.as_deref(), Some("bump"));
        }
    }
}
