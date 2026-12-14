//! Requirements: PRE-003, LOG-003, NET-004, NET-005, PXY-001, PXY-002, AV-002, PRX-003, CERT-002, CERT-004, PRE-004
//!
//! mTLS client of `vop-guestd` (design 11.5, contract
//! `vop_contracts::guest`). Every request body is validated with the
//! contract's own validation before it is sent.
//!
//! The telemetry stream (`GET /v1/stream?resume=...`) is consumed with
//! [`RecordStream`]: an NDJSON reader that tolerates records split across
//! chunks, bounds line length, skips records already covered by the
//! checkpoint and advances its own [`Checkpoint`] so a reconnect resumes
//! exactly where it stopped (LOG-003).

use bytes::Bytes;
use futures::stream::BoxStream;
use futures::StreamExt;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Duration;
use url::Url;
use vop_contracts::guest::{
    paths, AliasUpdate, CacheInventoryPage, CachePurgeAll, CacheRemove, Checkpoint, ConfigApply, ConfigApplyResult, EffectiveLimits,
    EnrollPageUpdate, GuestContractError, GuestHealth, Leases, PkgAuditReport, ProbeArm, QuarantineList, StreamKind, StreamRecord,
};
use vop_domain::QuarantineId;

/// Maximum NDJSON line length (1 MiB).
pub const MAX_LINE: usize = 1 << 20;

/// Guest client errors.
#[derive(Debug, thiserror::Error)]
pub enum GuestClientError {
    /// Request rejected by contract validation before sending.
    #[error("invalid request: {0}")]
    Invalid(#[from] GuestContractError),
    /// Non-success HTTP status.
    #[error("HTTP {status} from {path}: {body}")]
    Http {
        /// Status.
        status: u16,
        /// Path.
        path: String,
        /// Body excerpt.
        body: String,
    },
    /// Transport failure.
    #[error("transport: {0}")]
    Transport(String),
    /// Response decoding failed.
    #[error("decode: {0}")]
    Decode(String),
    /// TLS configuration failed.
    #[error("tls: {0}")]
    Tls(#[from] crate::tls::TlsError),
    /// An NDJSON line exceeded [`MAX_LINE`].
    #[error("stream line longer than {MAX_LINE} bytes")]
    LineTooLong,
}

/// Client of `vop-guestd`.
#[derive(Debug, Clone)]
pub struct GuestClient {
    base: Url,
    http: reqwest::Client,
}

impl GuestClient {
    /// mTLS client for `https://<guest>:<port>/`: server verified against
    /// the mgmt CA, controller client certificate presented.
    pub fn connect(guest: std::net::IpAddr, port: u16, ca_pem: &str, client_cert_pem: &str, client_key_pem: &str) -> Result<Self, GuestClientError> {
        let tls = crate::tls::mtls_client_config(ca_pem, client_cert_pem, client_key_pem)?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| GuestClientError::Transport(e.to_string()))?;
        let host = match guest {
            std::net::IpAddr::V4(a) => a.to_string(),
            std::net::IpAddr::V6(a) => format!("[{a}]"),
        };
        let base = Url::parse(&format!("https://{host}:{port}/")).map_err(|e| GuestClientError::Transport(e.to_string()))?;
        Ok(Self::with_client(base, http))
    }

    /// Client over a caller-provided `reqwest::Client` (tests).
    pub fn with_client(base: Url, http: reqwest::Client) -> Self {
        GuestClient { base, http }
    }

    fn url(&self, path: &str) -> Result<Url, GuestClientError> {
        self.base.join(path).map_err(|e| GuestClientError::Transport(e.to_string()))
    }

    async fn send(&self, req: reqwest::RequestBuilder, path: &str) -> Result<reqwest::Response, GuestClientError> {
        let resp = req.send().await.map_err(|e| GuestClientError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(resp);
        }
        let body: String = resp.text().await.unwrap_or_default().chars().take(512).collect();
        Err(GuestClientError::Http { status, path: path.to_owned(), body })
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, GuestClientError> {
        let resp = self.send(self.http.get(self.url(path)?).timeout(Duration::from_secs(60)), path).await?;
        resp.json().await.map_err(|e| GuestClientError::Decode(e.to_string()))
    }

    async fn with_body<B: Serialize + ?Sized, T: DeserializeOwned>(&self, method: reqwest::Method, path: &str, body: &B) -> Result<T, GuestClientError> {
        let resp = self
            .send(self.http.request(method, self.url(path)?).timeout(Duration::from_secs(600)).json(body), path)
            .await?;
        let bytes = resp.bytes().await.map_err(|e| GuestClientError::Transport(e.to_string()))?;
        let slice: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) { b"null" } else { &bytes };
        serde_json::from_slice(slice).map_err(|e| GuestClientError::Decode(e.to_string()))
    }

    async fn no_body(&self, method: reqwest::Method, path: &str) -> Result<(), GuestClientError> {
        self.send(self.http.request(method, self.url(path)?).timeout(Duration::from_secs(600)), path)
            .await
            .map(|_| ())
    }

    /// `GET /v1/health`.
    pub async fn health(&self) -> Result<GuestHealth, GuestClientError> {
        self.get(paths::HEALTH).await
    }

    /// `POST /v1/config/apply` (validated).
    pub async fn apply_config(&self, apply: &ConfigApply) -> Result<ConfigApplyResult, GuestClientError> {
        apply.validate()?;
        self.with_body(reqwest::Method::POST, paths::CONFIG_APPLY, apply).await
    }

    /// `PUT /v1/aliases/{name}` (validated).
    pub async fn put_alias(&self, update: &AliasUpdate) -> Result<(), GuestClientError> {
        update.validate()?;
        let path = paths::ALIAS.replace("{name}", &update.name);
        self.with_body::<_, serde_json::Value>(reqwest::Method::PUT, &path, update).await.map(|_| ())
    }

    /// `GET /v1/cache/inventory?cursor=`.
    pub async fn cache_inventory(&self, cursor: Option<&str>) -> Result<CacheInventoryPage, GuestClientError> {
        let mut url = self.url(paths::CACHE_INVENTORY)?;
        if let Some(c) = cursor {
            url.query_pairs_mut().append_pair("cursor", c);
        }
        let resp = self.send(self.http.get(url).timeout(Duration::from_secs(120)), paths::CACHE_INVENTORY).await?;
        resp.json().await.map_err(|e| GuestClientError::Decode(e.to_string()))
    }

    /// `POST /v1/cache/purge` (whole cache; `confirm` must be true).
    pub async fn cache_purge(&self, body: &CachePurgeAll) -> Result<(), GuestClientError> {
        if !body.confirm {
            return Err(GuestClientError::Decode("whole-cache purge requires confirm=true".into()));
        }
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::CACHE_PURGE, body).await.map(|_| ())
    }

    /// `POST /v1/cache/remove`.
    pub async fn cache_remove(&self, body: &CacheRemove) -> Result<(), GuestClientError> {
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::CACHE_REMOVE, body).await.map(|_| ())
    }

    /// `GET /v1/quarantine`.
    pub async fn quarantine(&self) -> Result<QuarantineList, GuestClientError> {
        self.get(paths::QUARANTINE).await
    }

    /// `POST /v1/quarantine/{id}/reinspect`.
    pub async fn quarantine_reinspect(&self, id: &QuarantineId) -> Result<(), GuestClientError> {
        self.no_body(reqwest::Method::POST, &paths::QUARANTINE_REINSPECT.replace("{id}", &id.to_string())).await
    }

    /// `DELETE /v1/quarantine/{id}`.
    pub async fn quarantine_delete(&self, id: &QuarantineId) -> Result<(), GuestClientError> {
        self.no_body(reqwest::Method::DELETE, &paths::QUARANTINE_ITEM.replace("{id}", &id.to_string())).await
    }

    /// `GET /v1/limits`.
    pub async fn limits(&self) -> Result<EffectiveLimits, GuestClientError> {
        self.get(paths::LIMITS).await
    }

    /// `POST /v1/pkg/audit`.
    pub async fn pkg_audit(&self) -> Result<PkgAuditReport, GuestClientError> {
        self.with_body(reqwest::Method::POST, paths::PKG_AUDIT, &serde_json::json!({})).await
    }

    /// `GET /v1/leases`.
    pub async fn leases(&self) -> Result<Leases, GuestClientError> {
        self.get(paths::LEASES).await
    }

    /// `POST /v1/leases/import` (fallback exit).
    pub async fn import_leases(&self, leases: &Leases) -> Result<(), GuestClientError> {
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::LEASES_IMPORT, leases).await.map(|_| ())
    }

    /// `POST /v1/probe/arm` (validated).
    pub async fn probe_arm(&self, arm: &ProbeArm) -> Result<(), GuestClientError> {
        arm.validate()?;
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::PROBE_ARM, arm).await.map(|_| ())
    }

    /// `PUT /v1/enroll-page` (validated).
    pub async fn enroll_page(&self, update: &EnrollPageUpdate) -> Result<(), GuestClientError> {
        update.validate()?;
        self.with_body::<_, serde_json::Value>(reqwest::Method::PUT, paths::ENROLL_PAGE, update).await.map(|_| ())
    }

    /// Opens `GET /v1/stream?resume=<checkpoint>`.
    pub async fn stream(&self, checkpoint: Checkpoint) -> Result<RecordStream, GuestClientError> {
        let mut url = self.url(paths::STREAM)?;
        let q = checkpoint.to_query();
        if !q.is_empty() {
            url.query_pairs_mut().append_pair("resume", &q);
        }
        let resp = self.send(self.http.get(url), paths::STREAM).await?;
        let body = resp
            .bytes_stream()
            .map(|r| r.map_err(|e| GuestClientError::Transport(e.to_string())))
            .boxed();
        Ok(RecordStream::new(body, checkpoint))
    }
}

/// Incremental NDJSON line splitter with a line-length bound.
#[derive(Debug, Default)]
pub struct NdjsonDecoder {
    buf: Vec<u8>,
}

impl NdjsonDecoder {
    /// Feeds bytes; returns complete non-empty lines.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, GuestClientError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = self.buf.drain(..=i).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.len() > MAX_LINE {
                return Err(GuestClientError::LineTooLong);
            }
            if !line.iter().all(u8::is_ascii_whitespace) {
                out.push(line);
            }
        }
        if self.buf.len() > MAX_LINE {
            return Err(GuestClientError::LineTooLong);
        }
        Ok(out)
    }

    /// Bytes of an incomplete trailing line.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

/// Resumable record stream.
pub struct RecordStream {
    body: BoxStream<'static, Result<Bytes, GuestClientError>>,
    decoder: NdjsonDecoder,
    queue: std::collections::VecDeque<Vec<u8>>,
    checkpoint: Checkpoint,
    skipped_duplicates: u64,
}

impl std::fmt::Debug for RecordStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordStream")
            .field("checkpoint", &self.checkpoint)
            .field("skipped_duplicates", &self.skipped_duplicates)
            .finish_non_exhaustive()
    }
}

impl RecordStream {
    /// Wraps a byte stream.
    pub fn new(body: BoxStream<'static, Result<Bytes, GuestClientError>>, checkpoint: Checkpoint) -> Self {
        RecordStream { body, decoder: NdjsonDecoder::default(), queue: Default::default(), checkpoint, skipped_duplicates: 0 }
    }

    /// Next new record (heartbeats included, duplicates skipped). `None`
    /// at end of stream; the checkpoint covers every returned record.
    pub async fn next_record(&mut self) -> Option<Result<StreamRecord, GuestClientError>> {
        loop {
            while let Some(line) = self.queue.pop_front() {
                let rec: StreamRecord = match serde_json::from_slice(&line) {
                    Ok(r) => r,
                    Err(e) => return Some(Err(GuestClientError::Decode(e.to_string()))),
                };
                if rec.kind == StreamKind::Heartbeat {
                    return Some(Ok(rec));
                }
                if self.checkpoint.advance(&rec) {
                    return Some(Ok(rec));
                }
                self.skipped_duplicates += 1;
            }
            match self.body.next().await? {
                Ok(chunk) => match self.decoder.push(&chunk) {
                    Ok(lines) => self.queue.extend(lines),
                    Err(e) => return Some(Err(e)),
                },
                Err(e) => return Some(Err(e)),
            }
        }
    }

    /// Current checkpoint (persist it to resume).
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// Records skipped as already processed.
    pub fn skipped_duplicates(&self) -> u64 {
        self.skipped_duplicates
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vop_contracts::guest::{StreamSource, XmlSection};
    use vop_domain::{Bytes as DBytes, UtcTimestamp};
    use wiremock::matchers::{body_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn rec(source: StreamSource, inode: u64, offset: u64, kind: StreamKind) -> StreamRecord {
        StreamRecord { source, inode, offset, kind, payload: format!("{{\"o\":{offset}}}") }
    }

    fn ndjson(recs: &[StreamRecord]) -> String {
        recs.iter().map(|r| serde_json::to_string(r).expect("s") + "\n").collect()
    }

    #[test]
    fn decoder_handles_split_lines_and_limits() {
        let mut d = NdjsonDecoder::default();
        assert!(d.push(b"{\"a\":").expect("p").is_empty());
        assert_eq!(d.pending(), 5);
        let lines = d.push(b"1}\r\n\n  \n{\"b\":2}\n{\"c\"").expect("p");
        assert_eq!(lines, vec![b"{\"a\":1}".to_vec(), b"{\"b\":2}".to_vec()]);
        let mut d = NdjsonDecoder::default();
        assert!(matches!(d.push(&vec![b'x'; MAX_LINE + 1]), Err(GuestClientError::LineTooLong)));
        let mut d = NdjsonDecoder::default();
        let mut long = vec![b'x'; MAX_LINE + 1];
        long.push(b'\n');
        assert!(matches!(d.push(&long), Err(GuestClientError::LineTooLong)));
    }

    #[tokio::test]
    async fn record_stream_dedupes_and_resumes() {
        let mut cp = Checkpoint::default();
        cp.advance(&rec(StreamSource::EveNetwork, 1, 100, StreamKind::Data));
        let text = ndjson(&[
            rec(StreamSource::EveNetwork, 1, 50, StreamKind::Data),
            rec(StreamSource::EveNetwork, 1, 100, StreamKind::Data),
            rec(StreamSource::EveNetwork, 1, 150, StreamKind::Data),
            rec(StreamSource::Filterlog, 1, 1, StreamKind::Heartbeat),
            rec(StreamSource::EveNetwork, 2, 10, StreamKind::Rotated),
        ]);
        // Deliver in awkward 7-byte chunks.
        let chunks: Vec<Result<Bytes, GuestClientError>> = text.as_bytes().chunks(7).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
        let mut s = RecordStream::new(futures::stream::iter(chunks).boxed(), cp);
        let mut got = Vec::new();
        while let Some(r) = s.next_record().await {
            got.push(r.expect("record"));
        }
        assert_eq!(got.iter().map(|r| (r.inode, r.offset)).collect::<Vec<_>>(), vec![(1, 150), (1, 1), (2, 10)]);
        assert_eq!(s.skipped_duplicates(), 2);
        assert_eq!(s.checkpoint().to_query(), "eve_network:2:10");
        assert!(format!("{s:?}").contains("skipped_duplicates"));

        let bad = futures::stream::iter(vec![Ok(Bytes::from_static(b"not json\n"))]).boxed();
        let mut s = RecordStream::new(bad, Checkpoint::default());
        assert!(matches!(s.next_record().await, Some(Err(GuestClientError::Decode(_)))));
        let err = futures::stream::iter(vec![Err(GuestClientError::Transport("reset".into()))]).boxed();
        let mut s = RecordStream::new(err, Checkpoint::default());
        assert!(matches!(s.next_record().await, Some(Err(GuestClientError::Transport(_)))));
        let long = futures::stream::iter(vec![Ok(Bytes::from(vec![b'x'; MAX_LINE + 2]))]).boxed();
        let mut s = RecordStream::new(long, Checkpoint::default());
        assert!(matches!(s.next_record().await, Some(Err(GuestClientError::LineTooLong))));
    }

    fn health() -> GuestHealth {
        GuestHealth {
            collected_at: UtcTimestamp(1),
            services: vec![],
            pf_enabled: true,
            pf_states: 3,
            interfaces: vec![],
            disks: vec![],
            bundle_version: "0.1.0".into(),
            freebsd_version: "15.0".into(),
            opnsense_version: "26.7".into(),
        }
    }

    #[tokio::test]
    async fn typed_endpoints_against_fake_guestd() {
        let server = MockServer::start().await;
        let ok = || ResponseTemplate::new(200).set_body_json(json!({}));
        Mock::given(method("GET")).and(path("/v1/health")).respond_with(ResponseTemplate::new(200).set_body_json(health())).mount(&server).await;
        let apply_res = ConfigApplyResult { applied: true, backup: "/conf/backup/config-1.xml".into(), reloads: vec![], rolled_back: false };
        Mock::given(method("POST")).and(path("/v1/config/apply")).respond_with(ResponseTemplate::new(200).set_body_json(&apply_res)).mount(&server).await;
        Mock::given(method("PUT")).and(path("/v1/aliases/vop_enrolled4")).respond_with(ok()).mount(&server).await;
        let page = CacheInventoryPage { objects: vec![], next_cursor: None, generated_at: UtcTimestamp(1), complete: true };
        Mock::given(method("GET")).and(path("/v1/cache/inventory")).and(query_param("cursor", "c1")).respond_with(ResponseTemplate::new(200).set_body_json(&page)).mount(&server).await;
        Mock::given(method("POST")).and(path("/v1/cache/purge")).and(body_json(json!({"confirm": true}))).respond_with(ResponseTemplate::new(200)).mount(&server).await;
        Mock::given(method("POST")).and(path("/v1/cache/remove")).respond_with(ok()).mount(&server).await;
        let ql = QuarantineList { items: vec![], used: DBytes(0), quota: DBytes(10) };
        Mock::given(method("GET")).and(path("/v1/quarantine")).respond_with(ResponseTemplate::new(200).set_body_json(&ql)).mount(&server).await;
        let qid = QuarantineId::new();
        Mock::given(method("POST")).and(path(format!("/v1/quarantine/{qid}/reinspect"))).respond_with(ok()).mount(&server).await;
        Mock::given(method("DELETE")).and(path(format!("/v1/quarantine/{qid}"))).respond_with(ResponseTemplate::new(204)).mount(&server).await;
        let audit = PkgAuditReport { ran_at: UtcTimestamp(2), vulnerable: vec![] };
        Mock::given(method("POST")).and(path("/v1/pkg/audit")).respond_with(ResponseTemplate::new(200).set_body_json(&audit)).mount(&server).await;
        let leases = Leases::default();
        Mock::given(method("GET")).and(path("/v1/leases")).respond_with(ResponseTemplate::new(200).set_body_json(&leases)).mount(&server).await;
        Mock::given(method("POST")).and(path("/v1/leases/import")).respond_with(ok()).mount(&server).await;
        Mock::given(method("POST")).and(path("/v1/probe/arm")).respond_with(ok()).mount(&server).await;
        Mock::given(method("PUT")).and(path("/v1/enroll-page")).respond_with(ok()).mount(&server).await;
        let limits = vop_domain::config::AvLimits::proposal(DBytes::from_mib(100));
        let eff = EffectiveLimits { configured: limits.clone(), observed: limits, verified_at: UtcTimestamp(1), clamav_version: "1.5".into(), signature_version: "1".into(), mismatches: vec![], provenance: Default::default(), supported_formats: vec![] };
        Mock::given(method("GET")).and(path("/v1/limits")).respond_with(ResponseTemplate::new(200).set_body_json(&eff)).mount(&server).await;
        let stream_body = ndjson(&[rec(StreamSource::Ndp, 4, 9, StreamKind::Data)]);
        Mock::given(method("GET")).and(path("/v1/stream")).and(query_param("resume", "ndp:4:1")).respond_with(ResponseTemplate::new(200).set_body_string(stream_body)).mount(&server).await;

        let c = GuestClient::with_client(Url::parse(&server.uri()).expect("u"), reqwest::Client::new());
        assert_eq!(c.health().await.expect("h"), health());
        let apply = ConfigApply { sections: vec![XmlSection { xpath: "vlans".into(), xml: "<vlans/>".into() }], reloads: vec![] };
        assert_eq!(c.apply_config(&apply).await.expect("apply"), apply_res);
        let bad_apply = ConfigApply { sections: vec![XmlSection { xpath: "system/user".into(), xml: "<x/>".into() }], reloads: vec![] };
        assert!(matches!(c.apply_config(&bad_apply).await, Err(GuestClientError::Invalid(_))));
        c.put_alias(&AliasUpdate { name: "vop_enrolled4".into(), entries: vec![], persist: true, kill_removed_states: false }).await.expect("alias");
        assert!(c.put_alias(&AliasUpdate { name: "bad".into(), entries: vec![], persist: true, kill_removed_states: false }).await.is_err());
        assert_eq!(c.cache_inventory(Some("c1")).await.expect("inv"), page);
        c.cache_purge(&CachePurgeAll { confirm: true }).await.expect("purge");
        assert!(c.cache_purge(&CachePurgeAll { confirm: false }).await.is_err());
        c.cache_remove(&CacheRemove { keys: vec!["k".into()] }).await.expect("rm");
        assert_eq!(c.quarantine().await.expect("q"), ql);
        c.quarantine_reinspect(&qid).await.expect("re");
        c.quarantine_delete(&qid).await.expect("del");
        assert_eq!(c.limits().await.expect("l"), eff);
        assert_eq!(c.pkg_audit().await.expect("a"), audit);
        assert_eq!(c.leases().await.expect("l"), leases);
        c.import_leases(&leases).await.expect("imp");
        let arm = ProbeArm { client_addrs: vec!["192.168.1.10".parse().expect("a")], nonce: "0123456789abcdef0123456789abcdef".into(), ttl_secs: 60, ca_generation: None };
        c.probe_arm(&arm).await.expect("arm");
        assert!(c.probe_arm(&ProbeArm { ttl_secs: 0, ..arm }).await.is_err());
        let page_upd = EnrollPageUpdate { enabled: false, networks: vec![], port: 8089, files: vec![], disable_at: None };
        c.enroll_page(&page_upd).await.expect("page");
        assert!(c.enroll_page(&EnrollPageUpdate { port: 0, ..page_upd }).await.is_err());

        let mut cp = Checkpoint::default();
        cp.advance(&rec(StreamSource::Ndp, 4, 1, StreamKind::Data));
        let mut s = c.stream(cp).await.expect("stream");
        assert_eq!(s.next_record().await.expect("r").expect("ok").offset, 9);
        assert!(s.next_record().await.is_none());

        // Errors: 404 with body, decode failure, transport failure.
        match c.get::<GuestHealth>("/v1/nothing").await {
            Err(GuestClientError::Http { status: 404, .. }) => {}
            other => panic!("{other:?}"),
        }
        assert!(matches!(c.get::<GuestHealth>("/v1/leases").await, Err(GuestClientError::Decode(_))));
        assert!(c.stream(Checkpoint::default()).await.is_err());
        let dead = GuestClient::with_client(Url::parse("http://127.0.0.1:1").expect("u"), reqwest::Client::new());
        assert!(matches!(dead.health().await, Err(GuestClientError::Transport(_))));
    }

    #[test]
    fn mtls_connect_validates_pem() {
        assert!(matches!(GuestClient::connect("10.255.253.2".parse().expect("ip"), 8443, "", "", ""), Err(GuestClientError::Tls(_))));
        let id = crate::x509::SelfSigned::generate_for_test("10.255.253.2".parse().expect("ip"));
        // A self-signed leaf is not a CA certificate, but the root store
        // accepts it as a trust anchor; the client identity reuses it.
        let c = GuestClient::connect("fd00::2".parse().expect("ip"), 8443, &id.cert_pem(), &id.cert_pem(), id.key_pem().expose()).expect("client");
        assert_eq!(c.base.as_str(), "https://[fd00::2]:8443/");
    }
}
