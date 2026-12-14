//! Requirements: SEC-003, PRX-008, LOG-003
//!
//! Transaction correlation (design 14.3 step 2, 15.1): REQMOD and RESPMOD
//! of one HTTP exchange share `X-Vop-Txid` (Squid `adaptation_meta`).
//!
//! Trust follows `vop-proxy`'s `Txid::is_trusted_for`:
//!
//! * `%>a-%>p-%master_xaction` (the default variant, generated entirely by
//!   Squid) is used as the key only when Squid also sent `X-Client-IP`
//!   (`icap_send_client_ip`) equal to the embedded `%>a`, and, when Squid
//!   sends the independent `X-Vop-Client-Port` (`%>p`), that port equals
//!   the embedded one. A missing `X-Client-IP` means the id cannot be
//!   checked, so it is not trusted;
//! * `%ts.%tu-%lp-%>p` (the `request_header_add` variant) may be
//!   client-supplied (FG-04), so it is never trusted: neither the id nor
//!   its embedded ports are used. The key is derived from the
//!   Squid-provided client address, the request line, `X-Squid-Txn` and the
//!   untrusted value, so one client cannot collide with another client's
//!   transaction;
//! * an `X-Vop-Txid` header inside the encapsulated HTTP request is
//!   client-supplied and ignored;
//! * without a usable id, one is derived from `X-Client-IP`, the request
//!   line and `X-Squid-Txn`.
//!
//! The client port of the replay is the trusted id's `%>p`, else Squid's
//! `X-Vop-Client-Port`, else a stable value derived from the txid. The flow
//! treatment uses only Squid-generated metadata: `X-Vop-Local-Port` (`%lp`)
//! equal to the explicit port means explicit interception; a present
//! `X-Vop-Orig-Dst` (sent for transparent ports only) or any other local
//! port means transparent interception; without either, transparent is
//! assumed.
//!
//! The client address comes from `X-Client-IP`. The origin address comes
//! from `X-Vop-Server-IP` (`%<a`), which Squid only knows after connecting
//! upstream, so at `reqmod_precache` it is normally empty or `-`. Then
//! `X-Vop-Orig-Dst` is used: `%>la`, the original destination of an
//! intercepted connection, which Squid must send only for transparent
//! ports (an `adaptation_meta` ACL), since on the explicit port it is
//! Squid's own address. Without either (explicit proxy at REQMOD, Host not
//! an IP literal) the replay uses a placeholder from `198.18.0.0/15` /
//! `2001:db8:7670::/48` (deviation from design 14.3 step 2, FG-04); the
//! security events of a RESPMOD still carry the real `%<a` because they are
//! attributed with the RESPMOD context. [`TxnTable`] keeps the replay state
//! between REQMOD and RESPMOD.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use vop_domain::enrollment::FlowTreatment;
use vop_domain::security::VerdictVersions;

use crate::icap::{Headers, HttpRequestHead};
use crate::replay::tcp_synth::{flow_key, placeholder_addr};
use crate::replay::{FlowKey, FlowLease, TcpSynth};

/// ICAP header carrying the transaction ID.
pub const H_TXID: &str = "X-Vop-Txid";
/// ICAP header carrying the client address (`icap_send_client_ip`).
pub const H_CLIENT_IP: &str = "X-Client-IP";
/// ICAP header carrying the origin address (`%<a`).
pub const H_SERVER_IP: &str = "X-Vop-Server-IP";
/// ICAP header carrying the original destination of an intercepted
/// connection (`%>la`, transparent ports only).
pub const H_ORIG_DST: &str = "X-Vop-Orig-Dst";
/// ICAP header with Squid's client source port (`%>p`).
pub const H_CLIENT_PORT: &str = "X-Vop-Client-Port";
/// ICAP header with Squid's listening port of the connection (`%lp`).
pub const H_LOCAL_PORT: &str = "X-Vop-Local-Port";
/// ICAP header with Squid's own transaction note (fallback variant).
pub const H_SQUID_TXN: &str = "X-Squid-Txn";

/// Where the txid came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxidSource {
    /// Trusted `%>a-%>p-%master_xaction` from `adaptation_meta`.
    MasterXaction,
    /// Derived from an untrusted `%ts.%tu-%lp-%>p` value.
    RequestHeader,
    /// Derived (no usable id).
    Derived,
}

/// A parsed Squid transaction id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SquidTxid {
    /// `%ts.%tu-%lp-%>p`.
    RequestHeader {
        /// Squid listening port.
        local_port: u16,
        /// Client source port.
        client_port: u16,
    },
    /// `%>a-%>p-%master_xaction`.
    MasterXaction {
        /// Client address.
        client: IpAddr,
        /// Client source port.
        client_port: u16,
        /// Squid master transaction number.
        xaction: u64,
    },
}

/// True for a syntactically acceptable txid.
pub fn valid_txid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".:_-".contains(&b))
}

/// Parses either Squid txid variant.
pub fn parse_squid_txid(s: &str) -> Option<SquidTxid> {
    let mut it = s.rsplitn(3, '-');
    let last = it.next()?;
    let mid: u16 = it.next()?.parse().ok()?;
    let first = it.next()?;
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit());
    if let Ok(client) = first.parse::<IpAddr>() {
        // IPv6 addresses contain ':' but never '-'.
        let xaction: u64 = last.parse().ok()?;
        return (mid != 0 && digits(last)).then_some(SquidTxid::MasterXaction { client, client_port: mid, xaction });
    }
    let client_port: u16 = last.parse().ok()?;
    let (secs, ms) = first.split_once('.')?;
    if !digits(secs) || !digits(ms) || !digits(last) || client_port == 0 {
        return None;
    }
    Some(SquidTxid::RequestHeader { local_port: mid, client_port })
}

/// Fallback txid: `d-` + 32 hex of SHA-256 over the client address, the
/// request line and Squid's transaction note.
pub fn derive_txid(client: Option<IpAddr>, method: &str, url: &str, squid_txn: Option<&str>) -> String {
    let mut h = Sha256::new();
    for part in [client.map(|c| c.to_string()).unwrap_or_default().as_str(), method, url, squid_txn.unwrap_or("")] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("d-{}", &hex::encode(h.finalize())[..32])
}

/// Correlation context of one HTTP exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnContext {
    /// Transaction ID.
    pub txid: String,
    /// Origin of the txid.
    pub txid_source: TxidSource,
    /// Real client address, if Squid sent it.
    pub client_ip: Option<IpAddr>,
    /// Client source port (trusted txid, else `X-Vop-Client-Port`, else
    /// derived).
    pub client_port: u16,
    /// Real origin address, if Squid sent it.
    pub server_ip: Option<IpAddr>,
    /// Origin port.
    pub server_port: u16,
    /// Squid listening port (`X-Vop-Local-Port`), if sent.
    pub local_port: Option<u16>,
    /// HTTP method.
    pub method: String,
    /// Absolute URL.
    pub url: String,
    /// Host.
    pub host: Option<String>,
    /// Flow treatment.
    pub treatment: FlowTreatment,
}

fn header_ip(h: &Headers, name: &str) -> Option<IpAddr> {
    let v = h.get(name)?.trim();
    let v = v.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(v);
    v.parse().ok()
}

fn header_port(h: &Headers, name: &str) -> Option<u16> {
    h.get(name)?.trim().parse().ok().filter(|p| *p != 0)
}

impl TxnContext {
    /// Builds the context from the ICAP headers and the HTTP request.
    pub fn from_icap(icap: &Headers, req: &HttpRequestHead, explicit_port: u16) -> Self {
        let client_ip = header_ip(icap, H_CLIENT_IP);
        let meta_client_port = header_port(icap, H_CLIENT_PORT);
        let local_port = header_port(icap, H_LOCAL_PORT);
        let orig_dst = header_ip(icap, H_ORIG_DST).filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
        let server_ip = header_ip(icap, H_SERVER_IP)
            .or(orig_dst)
            .or_else(|| req.host().and_then(|h| h.parse().ok()));
        let url = req.absolute_url();
        let meta = icap.get(H_TXID).map(str::trim).filter(|t| valid_txid(t));
        let squid_txn = icap.get(H_SQUID_TXN).map(str::trim);
        let (txid, txid_source, id_port) = match meta.and_then(|t| parse_squid_txid(t).map(|p| (t, p))) {
            Some((t, SquidTxid::MasterXaction { client, client_port, .. }))
                if client_ip == Some(client) && meta_client_port.is_none_or(|p| p == client_port) =>
            {
                (t.to_owned(), TxidSource::MasterXaction, Some(client_port))
            }
            Some((t, SquidTxid::RequestHeader { .. })) => {
                let note = format!("{}|{t}", squid_txn.unwrap_or(""));
                (derive_txid(client_ip, &req.method, &url, Some(&note)), TxidSource::RequestHeader, None)
            }
            Some((t, SquidTxid::MasterXaction { .. })) => {
                // Unverifiable or inconsistent: keep it out of the key space
                // of trusted ids, but still correlate REQMOD and RESPMOD.
                let note = format!("{}|{t}", squid_txn.unwrap_or(""));
                (derive_txid(client_ip, &req.method, &url, Some(&note)), TxidSource::Derived, None)
            }
            None => (derive_txid(client_ip, &req.method, &url, squid_txn), TxidSource::Derived, None),
        };
        let client_port = id_port.or(meta_client_port).unwrap_or_else(|| {
            let d = Sha256::digest(txid.as_bytes());
            49_152 + (u16::from_be_bytes([d[0], d[1]]) % 16_384)
        });
        let treatment = match (local_port, orig_dst) {
            (Some(p), None) if p == explicit_port => FlowTreatment::ExplicitInterception,
            _ => FlowTreatment::TransparentInterception,
        };
        TxnContext {
            txid,
            txid_source,
            client_ip,
            client_port,
            server_ip,
            server_port: req.server_port(),
            local_port,
            method: req.method.clone(),
            url,
            host: req.host(),
            treatment,
        }
    }

    /// Client socket address used for the replay.
    pub fn client_addr(&self) -> SocketAddr {
        let ip = self.client_ip.unwrap_or_else(|| placeholder_addr(false, &format!("client:{}", self.txid)));
        SocketAddr::new(ip, self.client_port)
    }

    /// Server socket address used for the replay.
    pub fn server_addr(&self) -> SocketAddr {
        let v6 = self.client_addr().is_ipv6();
        let ip = self.server_ip.unwrap_or_else(|| placeholder_addr(v6, &format!("server:{}", self.host.as_deref().unwrap_or(""))));
        SocketAddr::new(ip, self.server_port)
    }

    /// Replay 5-tuple (family unified).
    pub fn flow_key(&self) -> FlowKey {
        flow_key(self.client_addr(), self.server_addr())
    }
}

/// Replay state kept between REQMOD and RESPMOD.
#[derive(Debug)]
pub struct PendingTxn {
    /// Context.
    pub ctx: TxnContext,
    /// Synthetic connection (request already replayed).
    pub synth: TcpSynth,
    /// Tuple lease (idle while pending).
    pub lease: FlowLease,
    /// Verdict versions of a current recorded verdict (likely cache hit).
    pub reuse: Option<VerdictVersions>,
    /// Insertion time.
    pub created: Instant,
}

/// Pending transactions by txid.
#[derive(Debug, Default)]
pub struct TxnTable {
    map: Mutex<HashMap<String, PendingTxn>>,
}

impl TxnTable {
    /// Empty table.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, PendingTxn>> {
        self.map.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stores a pending transaction; returns a replaced one (same txid).
    pub fn insert(&self, p: PendingTxn) -> Option<PendingTxn> {
        self.lock().insert(p.ctx.txid.clone(), p)
    }

    /// Takes the pending transaction of `txid`.
    pub fn take(&self, txid: &str) -> Option<PendingTxn> {
        self.lock().remove(txid)
    }

    /// Removes and returns transactions older than `max_age` at `now`.
    pub fn take_expired(&self, now: Instant, max_age: Duration) -> Vec<PendingTxn> {
        let mut map = self.lock();
        let old: Vec<String> =
            map.iter().filter(|(_, p)| now.saturating_duration_since(p.created) >= max_age).map(|(k, _)| k.clone()).collect();
        old.iter().filter_map(|k| map.remove(k)).collect()
    }

    /// Number of pending transactions.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// True if none pending.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::FlowTable;

    fn req(extra: &str) -> HttpRequestHead {
        HttpRequestHead::parse(format!("GET https://example.com/a?b HTTP/1.1\r\nHost: example.com\r\n{extra}\r\n").as_bytes()).unwrap()
    }

    fn icap(lines: &[&str]) -> Headers {
        Headers::parse_lines(lines.iter().copied()).unwrap()
    }

    #[test]
    fn squid_txid_parsing() {
        assert_eq!(parse_squid_txid("1765623456.123-3130-51234"), Some(SquidTxid::RequestHeader { local_port: 3130, client_port: 51234 }));
        assert_eq!(
            parse_squid_txid("2001:db8::7-51234-99"),
            Some(SquidTxid::MasterXaction { client: "2001:db8::7".parse().unwrap(), client_port: 51234, xaction: 99 })
        );
        assert_eq!(parse_squid_txid("10.0.0.1-0-99"), None);
        assert_eq!(parse_squid_txid("10.0.0.1-5-x"), None);
        assert_eq!(parse_squid_txid("1765623456.123-3130-0"), None);
        assert_eq!(parse_squid_txid("x.1-3130-5"), None);
        assert_eq!(parse_squid_txid("1.x-3130-5"), None);
        assert_eq!(parse_squid_txid("1-3130-5"), None);
        assert_eq!(parse_squid_txid("3130-5"), None);
        assert_eq!(parse_squid_txid("abc"), None);
        assert!(valid_txid("1.2-3-4"));
        assert!(!valid_txid(""));
        assert!(!valid_txid("a b"));
        assert!(!valid_txid(&"a".repeat(129)));
    }

    #[test]
    fn meta_variant() {
        let m = TxnContext::from_icap(
            &icap(&["X-Vop-Txid: 192.168.1.10-51234-77", "X-Client-IP: 192.168.1.10", "X-Vop-Server-IP: 93.184.216.34"]),
            &req(""),
            3128,
        );
        assert_eq!((m.txid.as_str(), m.txid_source, m.client_port, m.local_port), ("192.168.1.10-51234-77", TxidSource::MasterXaction, 51234, None));
        assert_eq!(m.flow_key().to_string(), "tcp 192.168.1.10:51234 -> 93.184.216.34:443");
        // Embedded client differs from X-Client-IP: not trusted.
        let spoof = TxnContext::from_icap(&icap(&["X-Vop-Txid: 192.168.1.99-51234-77", "X-Client-IP: 192.168.1.10"]), &req(""), 3128);
        assert_eq!(spoof.txid_source, TxidSource::Derived);
        assert_ne!(spoof.txid, m.txid);
        assert_eq!(spoof.client_ip, Some("192.168.1.10".parse().unwrap()), "the embedded address is never adopted");
        assert_ne!(spoof.client_port, 51234);
        // Without X-Client-IP the id cannot be checked: not trusted.
        let bare = TxnContext::from_icap(&icap(&["X-Vop-Txid: 10.9.8.7-4000-1"]), &req(""), 3128);
        assert_eq!(bare.txid_source, TxidSource::Derived);
        assert_eq!(bare.client_ip, None);
        assert!(bare.txid.starts_with("d-"));
    }

    #[test]
    fn master_xaction_port_must_match_squid_client_port() {
        let base = ["X-Vop-Txid: 192.168.1.10-51234-77", "X-Client-IP: 192.168.1.10"];
        let ok = TxnContext::from_icap(&icap(&[base[0], base[1], "X-Vop-Client-Port: 51234"]), &req(""), 3128);
        assert_eq!(ok.txid_source, TxidSource::MasterXaction);
        assert_eq!(ok.txid, "192.168.1.10-51234-77");
        let bad = TxnContext::from_icap(&icap(&[base[0], base[1], "X-Vop-Client-Port: 40000"]), &req(""), 3128);
        assert_eq!(bad.txid_source, TxidSource::Derived);
        assert_ne!(bad.txid, ok.txid);
        assert_eq!(bad.client_port, 40000, "Squid's own %>p is used for the replay");
        // An unparsable or zero port header is ignored.
        let junk = TxnContext::from_icap(&icap(&[base[0], base[1], "X-Vop-Client-Port: 0"]), &req(""), 3128);
        assert_eq!(junk.txid_source, TxidSource::MasterXaction);
    }

    #[test]
    fn request_header_variant_is_never_trusted() {
        let c = TxnContext::from_icap(
            &icap(&["X-Vop-Txid: 1765623456.123-3130-51234", "X-Client-IP: 192.168.1.10", "X-Vop-Server-IP: 93.184.216.34"]),
            &req(""),
            3128,
        );
        assert_eq!(c.txid_source, TxidSource::RequestHeader);
        assert!(c.txid.starts_with("d-"), "untrusted ids are never used as keys");
        let other = TxnContext::from_icap(&icap(&["X-Vop-Txid: 1765623456.123-3130-51234", "X-Client-IP: 192.168.1.11"]), &req(""), 3128);
        assert_ne!(other.txid, c.txid, "another client cannot collide");
        assert_ne!(c.client_port, 51234, "embedded client port is not used");
        assert_eq!(c.local_port, None, "embedded local port is not used");
        assert_eq!(c.server_port, 443);
        assert_eq!(c.host.as_deref(), Some("example.com"));
        // A client-chosen local port cannot select the explicit treatment.
        let e = TxnContext::from_icap(&icap(&["X-Vop-Txid: 1.1-3128-4000", "X-Client-IP: 192.168.1.10"]), &req(""), 3128);
        assert_eq!(e.treatment, FlowTreatment::TransparentInterception);
        let sq = TxnContext::from_icap(
            &icap(&["X-Vop-Txid: 1.1-3128-4000", "X-Client-IP: 192.168.1.10", "X-Vop-Client-Port: 4001"]),
            &req(""),
            3128,
        );
        assert_eq!(sq.client_port, 4001);
    }

    #[test]
    fn treatment_from_squid_metadata() {
        let t = |lines: &[&str]| TxnContext::from_icap(&icap(lines), &req(""), 3128).treatment;
        let ip = "X-Client-IP: 192.168.1.10";
        assert_eq!(t(&[ip, "X-Vop-Local-Port: 3128"]), FlowTreatment::ExplicitInterception);
        assert_eq!(t(&[ip, "X-Vop-Local-Port: 3129"]), FlowTreatment::TransparentInterception);
        assert_eq!(t(&[ip, "X-Vop-Local-Port: 3128", "X-Vop-Orig-Dst: 93.184.216.34"]), FlowTreatment::TransparentInterception);
        assert_eq!(t(&[ip, "X-Vop-Orig-Dst: 93.184.216.34"]), FlowTreatment::TransparentInterception);
        assert_eq!(t(&[ip]), FlowTreatment::TransparentInterception);
        let c = TxnContext::from_icap(&icap(&[ip, "X-Vop-Local-Port: 3128"]), &req(""), 3128);
        assert_eq!(c.local_port, Some(3128));
    }

    #[test]
    fn origin_address_sources() {
        let ctx = |lines: &[&str]| TxnContext::from_icap(&icap(lines), &req(""), 3128).server_ip.map(|i| i.to_string());
        let base = ["X-Vop-Txid: 192.168.1.10-51234-77", "X-Client-IP: 192.168.1.10"];
        // REQMOD: %<a unknown ("-"), original destination of the intercepted connection.
        assert_eq!(ctx(&[base[0], base[1], "X-Vop-Server-IP: -", "X-Vop-Orig-Dst: 93.184.216.34"]).as_deref(), Some("93.184.216.34"));
        // RESPMOD: %<a wins.
        assert_eq!(ctx(&[base[0], base[1], "X-Vop-Server-IP: 1.2.3.4", "X-Vop-Orig-Dst: 93.184.216.34"]).as_deref(), Some("1.2.3.4"));
        // Unusable original destinations fall back to the placeholder.
        assert_eq!(ctx(&[base[0], base[1], "X-Vop-Orig-Dst: 127.0.0.1"]), None);
        assert_eq!(ctx(&[base[0], base[1], "X-Vop-Orig-Dst: 0.0.0.0"]), None);
        assert_eq!(ctx(&[base[0], base[1], "X-Vop-Server-IP: "]), None);
    }

    #[test]
    fn http_header_and_derived_variants() {
        let h = TxnContext::from_icap(&icap(&["X-Vop-Txid: bad txid!", "X-Client-IP: [2001:db8::10]"]), &req("X-Vop-Txid: 5.5-3130-6000\r\n"), 3128);
        assert_eq!(h.txid_source, TxidSource::Derived, "the HTTP header is client-supplied");
        assert!(h.txid.starts_with("d-"));
        assert!(h.client_addr().is_ipv6());
        assert!(h.server_addr().is_ipv6(), "placeholder follows the client family");
        let a = TxnContext::from_icap(&icap(&["X-Client-IP: 192.168.1.10", "X-Squid-Txn: 77"]), &req(""), 3128);
        let b = TxnContext::from_icap(&icap(&["X-Client-IP: 192.168.1.10", "X-Squid-Txn: 77"]), &req(""), 3128);
        assert_eq!(a.txid_source, TxidSource::Derived);
        assert_eq!(a.txid, b.txid, "REQMOD and RESPMOD derive the same id");
        assert!(a.txid.starts_with("d-") && a.txid.len() == 34);
        assert!((49_152..=65_535).contains(&a.client_port));
        assert_eq!(a.local_port, None);
        let c = TxnContext::from_icap(&icap(&["X-Client-IP: 192.168.1.10", "X-Squid-Txn: 78"]), &req(""), 3128);
        assert_ne!(a.txid, c.txid);
        let anon = TxnContext::from_icap(&icap(&[]), &HttpRequestHead::parse(b"GET http://10.1.2.3:8080/ HTTP/1.1\r\n\r\n").unwrap(), 3128);
        assert_eq!(anon.server_ip, Some("10.1.2.3".parse().unwrap()));
        assert!(anon.client_addr().ip().to_string().starts_with("198.1"));
        assert_eq!(derive_txid(None, "GET", "u", None), derive_txid(None, "GET", "u", None));
    }

    #[tokio::test]
    async fn table_insert_take_expire() {
        let t = TxnTable::new();
        let flows = FlowTable::new();
        let ctx = TxnContext::from_icap(&icap(&["X-Vop-Txid: 192.168.1.10-4000-1", "X-Client-IP: 192.168.1.10", "X-Vop-Server-IP: 1.2.3.4"]), &req(""), 3128);
        let (lease, _) = flows.acquire(ctx.flow_key(), &ctx.txid, Duration::from_millis(10)).await.unwrap();
        let synth = TcpSynth::new(ctx.flow_key(), &ctx.txid).unwrap();
        let now = Instant::now();
        assert!(t.insert(PendingTxn { ctx: ctx.clone(), synth, lease, reuse: None, created: now }).is_none());
        assert_eq!(t.len(), 1);
        assert!(t.take_expired(now, Duration::from_secs(1)).is_empty());
        assert_eq!(t.take_expired(now + Duration::from_secs(2), Duration::from_secs(1)).len(), 1);
        assert!(t.is_empty());
        assert!(t.take(&ctx.txid).is_none());
    }
}
