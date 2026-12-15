//! Requirements: TEST-P02, TEST-P03, TEST-P04, TEST-P05, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423a3ea5-66df-4ef2-b434-d7b58c8c08d0
//!
//! Source/cache evidence from the `vop-origin` request log.
//!
//! * Miss profiles (TEST-P02/P03): a counted response must correspond to a
//!   complete `200` body served by the origin for that object during the
//!   trial *to the appliance* (the request carried `Via`, or came from a
//!   declared appliance source address); each origin delivery backs at most
//!   one counted response. Deliveries straight to a client (a bypass) back
//!   nothing.
//! * Hit profile (TEST-P04): a counted response's object must not have had
//!   any origin body bytes during the trial; validation requests without a
//!   body (e.g. `304`) are recorded separately and are permitted.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::goodput::ResponseRecord;

/// Subset of a `vop-origin` log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginLogEntry {
    /// Entry id.
    pub id: u64,
    /// Method.
    #[serde(default)]
    pub method: String,
    /// Path.
    pub path: String,
    /// Status.
    pub status: u16,
    /// Body bytes sent.
    pub bytes_sent: u64,
    /// `completed`, `aborted` or `in_progress`.
    pub outcome: String,
    /// `Range` header if any.
    #[serde(default)]
    pub range: Option<String>,
    /// Peer address (`ip:port`) of the request at the origin.
    #[serde(default)]
    pub remote: Option<String>,
    /// `Via` request header (added by proxies).
    #[serde(default)]
    pub via: Option<String>,
    /// `X-Forwarded-For` request header.
    #[serde(default)]
    pub x_forwarded_for: Option<String>,
}

impl OriginLogEntry {
    /// Peer IP address, if recorded.
    pub fn remote_ip(&self) -> Option<IpAddr> {
        let r = self.remote.as_deref()?;
        r.parse::<SocketAddr>()
            .map(|a| a.ip())
            .or_else(|_| r.parse::<IpAddr>())
            .ok()
    }

    /// Whether the request reached the origin through the appliance.
    pub fn via_appliance(&self, appliance: &[IpAddr]) -> bool {
        self.via.as_deref().is_some_and(|v| !v.trim().is_empty())
            || self.remote_ip().is_some_and(|ip| appliance.contains(&ip))
    }
}

/// `vop-origin` `/admin/stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginStats {
    /// Newest entry id.
    pub last_id: u64,
}

/// Expected cache behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expectation {
    /// Every counted response must be an origin miss.
    Miss,
    /// Every counted response must be a cache hit.
    Hit,
}

/// Object key `<size>/<seed>` of an `/obj/<size>/<seed>` path.
pub fn object_key(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/obj/")?;
    let (size, seed) = rest.split_once('/')?;
    (!size.is_empty() && !seed.is_empty() && !seed.contains('/')).then(|| format!("{size}/{seed}"))
}

/// Result of the origin cross-check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginCheck {
    /// Verified responses confirmed by origin evidence.
    pub confirmed: usize,
    /// Responses to exclude from the count, with reasons.
    pub exclusions: BTreeMap<u64, String>,
    /// Origin requests without a body (validation/control traffic).
    pub validation_requests: usize,
    /// Origin body bytes served for `/obj` during the trial.
    pub origin_body_bytes: u64,
    /// Complete deliveries that did not come through the appliance.
    pub direct_deliveries: usize,
    /// Origin log entries examined.
    pub entries_examined: usize,
}

/// Cross-checks verified responses against origin log entries recorded
/// during the trial. `appliance` lists the appliance's source addresses as
/// seen by the origin (a request with `Via` also counts as proxied).
pub fn cross_check(
    records: &[ResponseRecord],
    log: &[OriginLogEntry],
    expectation: Expectation,
    appliance: &[IpAddr],
) -> OriginCheck {
    let mut check = OriginCheck {
        entries_examined: log.len(),
        ..OriginCheck::default()
    };
    // Full-body deliveries per object, and objects with any body bytes.
    let mut full: BTreeMap<String, usize> = BTreeMap::new();
    let mut any_body: BTreeMap<String, u64> = BTreeMap::new();
    let mut direct: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in log {
        let Some(key) = object_key(&e.path) else {
            continue;
        };
        check.origin_body_bytes += e.bytes_sent;
        if e.bytes_sent == 0 {
            check.validation_requests += 1;
            continue;
        }
        *any_body.entry(key.clone()).or_default() += e.bytes_sent;
        let size_ok = key
            .split_once('/')
            .and_then(|(s, _)| s.parse::<u64>().ok())
            .is_some_and(|s| s == e.bytes_sent);
        if e.status == 200 && e.outcome == "completed" && size_ok && e.range.is_none() {
            if e.via_appliance(appliance) {
                *full.entry(key).or_default() += 1;
            } else {
                check.direct_deliveries += 1;
                direct
                    .entry(key)
                    .or_default()
                    .push(e.remote.clone().unwrap_or_else(|| "unknown".into()));
            }
        }
    }
    for r in records.iter().filter(|r| r.is_verified()) {
        match expectation {
            Expectation::Miss => match full.get_mut(&r.object) {
                Some(n) if *n > 0 => {
                    *n -= 1;
                    check.confirmed += 1;
                }
                _ => {
                    let reason = match direct.get(&r.object) {
                        Some(peers) => format!(
                            "origin delivered {} only directly to {} (no Via, not an appliance \
                             source): not through the appliance",
                            r.object,
                            peers.join(", ")
                        ),
                        None => format!(
                            "no complete origin delivery of {} backs this miss",
                            r.object
                        ),
                    };
                    check.exclusions.insert(r.id, reason);
                }
            },
            Expectation::Hit => match any_body.get(&r.object) {
                Some(bytes) => {
                    check.exclusions.insert(
                        r.id,
                        format!(
                            "origin served {bytes} body bytes of {} during the trial; not a cache hit",
                            r.object
                        ),
                    );
                }
                None => check.confirmed += 1,
            },
        }
    }
    check
}

/// Header carrying the origin's optional administrative token.
pub const ADMIN_TOKEN_HEADER: &str = "x-vop-admin-token";

async fn admin_get<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
) -> Result<T, String> {
    let mut req = client.get(url);
    if let Some(t) = token {
        req = req.header(ADMIN_TOKEN_HEADER, t);
    }
    let resp = req.send().await.map_err(|e| format!("{url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("{url}: HTTP {}", resp.status()));
    }
    resp.json().await.map_err(|e| format!("{url}: {e}"))
}

/// Fetches `/admin/stats` from the origin.
pub async fn fetch_stats(
    client: &reqwest::Client,
    admin_base: &str,
    token: Option<&str>,
) -> Result<OriginStats, String> {
    let url = format!("{}/admin/stats", admin_base.trim_end_matches('/'));
    admin_get(client, &url, token).await
}

/// Fetches `/obj` log entries newer than `since`.
pub async fn fetch_log(
    client: &reqwest::Client,
    admin_base: &str,
    since: u64,
    token: Option<&str>,
) -> Result<Vec<OriginLogEntry>, String> {
    let url = format!(
        "{}/admin/log?since={since}&path_prefix=/obj/",
        admin_base.trim_end_matches('/')
    );
    admin_get(client, &url, token).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goodput::ResponseOutcome;
    use crate::test_origin::TestOrigin;

    #[tokio::test]
    async fn fetches_stats_and_log() {
        let origin = TestOrigin::start().await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let base = origin.base_url();
        assert_eq!(
            fetch_stats(&client, &base, Some("t"))
                .await
                .unwrap()
                .last_id,
            0
        );
        client
            .get(format!("{base}/obj/10/a"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        client
            .get(format!("{base}/obj/10/b"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let log = fetch_log(&client, &base, 1, None).await.unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].path, "/obj/10/b");
        let err = fetch_stats(&client, &format!("{base}/nothing"), None)
            .await
            .unwrap_err();
        assert!(err.contains("404"));
        let err = fetch_stats(&client, "http://127.0.0.1:1", None)
            .await
            .unwrap_err();
        assert!(err.contains("127.0.0.1:1"));
        let err = fetch_log(&client, &format!("{base}/hash/1/x?"), 0, None)
            .await
            .unwrap_err();
        assert!(!err.is_empty());
    }

    fn entry(id: u64, path: &str, status: u16, bytes: u64, outcome: &str) -> OriginLogEntry {
        OriginLogEntry {
            id,
            method: "GET".into(),
            path: path.into(),
            status,
            bytes_sent: bytes,
            outcome: outcome.into(),
            range: None,
            remote: Some("192.0.2.1:40000".into()),
            via: Some("1.1 appliance (squid)".into()),
            x_forwarded_for: None,
        }
    }

    fn rec(id: u64, object: &str) -> ResponseRecord {
        ResponseRecord {
            id,
            flow: 0,
            url: format!("http://o/obj/{object}"),
            object: object.into(),
            request_ns: 0,
            first_byte_ns: Some(1),
            completed_ns: Some(2),
            status: Some(200),
            expected_len: 10,
            expected_sha256: Some("a".into()),
            received_len: 10,
            received_sha256: Some("a".into()),
            outcome: ResponseOutcome::Verified,
            cache_headers: BTreeMap::new(),
            timeline: vec![],
            peer_cert_sha256: None,
        }
    }

    #[test]
    fn object_keys() {
        assert_eq!(object_key("/obj/10/a"), Some("10/a".into()));
        assert_eq!(object_key("/obj/10/"), None);
        assert_eq!(object_key("/obj/10/a/b"), None);
        assert_eq!(object_key("/hash/10/a"), None);
        assert_eq!(object_key("/obj/10"), None);
    }

    #[test]
    fn misses_need_one_full_delivery_each() {
        let log = vec![
            entry(1, "/obj/10/a", 200, 10, "completed"),
            entry(2, "/obj/10/b", 200, 5, "aborted"),
            entry(3, "/obj/10/c", 304, 0, "completed"),
            entry(4, "/hash/10/a", 200, 64, "completed"),
        ];
        let mut failed = rec(9, "10/z");
        failed.outcome = ResponseOutcome::HashMismatch;
        let records = vec![
            rec(1, "10/a"),
            rec(2, "10/a"),
            rec(3, "10/b"),
            rec(4, "10/c"),
            failed,
        ];
        let c = cross_check(&records, &log, Expectation::Miss, &[]);
        assert_eq!(c.confirmed, 1);
        assert_eq!(c.exclusions.len(), 3);
        assert!(c.exclusions.contains_key(&2));
        assert_eq!(c.validation_requests, 1);
        assert_eq!(c.origin_body_bytes, 15);
        assert_eq!(c.entries_examined, 4);
    }

    #[test]
    fn hits_must_have_no_origin_body() {
        let log = vec![
            entry(1, "/obj/10/a", 200, 10, "completed"),
            entry(2, "/obj/10/b", 304, 0, "completed"),
        ];
        let c = cross_check(
            &[rec(1, "10/a"), rec(2, "10/b")],
            &log,
            Expectation::Hit,
            &[],
        );
        assert_eq!(c.confirmed, 1);
        assert!(c.exclusions[&1].contains("not a cache hit"));
        assert_eq!(c.validation_requests, 1);
    }

    #[test]
    fn range_deliveries_do_not_back_misses() {
        let mut e = entry(1, "/obj/10/a", 200, 10, "completed");
        e.range = Some("bytes=0-".into());
        let c = cross_check(&[rec(1, "10/a")], &[e], Expectation::Miss, &[]);
        assert_eq!(c.confirmed, 0);
    }

    #[test]
    fn direct_deliveries_do_not_back_misses() {
        let mut e = entry(1, "/obj/10/a", 200, 10, "completed");
        e.via = None;
        e.remote = Some("198.51.100.20:5000".into());
        let c = cross_check(&[rec(1, "10/a")], &[e.clone()], Expectation::Miss, &[]);
        assert_eq!(c.confirmed, 0);
        assert_eq!(c.direct_deliveries, 1);
        assert!(c.exclusions[&1].contains("198.51.100.20:5000"), "{:?}", c);
        // A declared appliance source address counts as proxied.
        let src: IpAddr = "198.51.100.20".parse().unwrap();
        let c = cross_check(&[rec(1, "10/a")], &[e.clone()], Expectation::Miss, &[src]);
        assert_eq!(c.confirmed, 1);
        // Remote recorded as a bare IP, or not at all.
        e.remote = Some("2001:db8::1".into());
        assert_eq!(e.remote_ip(), Some("2001:db8::1".parse().unwrap()));
        e.remote = Some("garbage".into());
        assert_eq!(e.remote_ip(), None);
        e.remote = None;
        e.via = Some("  ".into());
        assert!(!e.via_appliance(&[src]));
        let c = cross_check(&[rec(1, "10/a")], &[e], Expectation::Miss, &[src]);
        assert!(c.exclusions[&1].contains("unknown"));
    }
}
