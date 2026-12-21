//! Requirements: PRE-003, LOG-003, NET-004, NET-005, PXY-001, PXY-002, AV-002, PRX-003, CERT-002, CERT-004, PRE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426737ce-70ea-4067-a69c-3ec0c48a82a0
//!
//! mTLS client of `vop-guestd` (design 11.5, contract
//! `vop_contracts::guest`). Every request body is validated with the
//! contract's own validation before it is sent.
//!
//! Besides the core endpoints the client covers the allowlisted file
//! writes, pf state kills, cache admission and targeted purges, the
//! inspection CA trust store ([`GuestClient::inspection_trust`],
//! [`GuestClient::set_inspection_trust`]), the IDS rule files
//! ([`GuestClient::ids_rules`]), the content versions
//! ([`GuestClient::content_versions`]) and the `config.xml` export
//! ([`GuestClient::export_config`]). Responses that carry their own digest
//! are verified before they are returned.
//!
//! The telemetry stream (`GET /v1/stream?resume=...`) is consumed with
//! [`RecordStream`]: an NDJSON reader that tolerates records split across
//! chunks, bounds line length, skips records already covered by the
//! checkpoint and advances its own [`Checkpoint`] so a reconnect resumes
//! exactly where it stopped (LOG-003).

use crate::http_read::{self, ReadError};
use bytes::Bytes;
use futures::StreamExt;
use futures::stream::BoxStream;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::time::Duration;
use url::Url;
use vop_contracts::guest::content::{CONFIG_EXPORT_MAX_LEN, IDS_RULES_TOTAL_MAX_LEN};
use vop_contracts::guest::{
    AliasUpdate, CacheAdmission, CacheAdmissionStatus, CacheInventoryPage, CachePurgeAll,
    CachePurgeRequest, CachePurgeResult, CacheRemove, Checkpoint, ConfigApply, ConfigApplyResult,
    ConfigExport, ConfigExportQuery, EffectiveLimits, EnrollPageUpdate, GuestContentVersions,
    GuestContractError, GuestEnrollPageStatus, GuestFileWriteRequest, GuestFileWriteResult,
    GuestHealth, IdsRuleFiles, InspectionTrustResult, InspectionTrustStatus, InspectionTrustUpdate,
    Leases, PfKillStates, PfKillStatesResult, PkgAuditReport, ProbeArm, QuarantineList, StreamKind,
    StreamRecord, paths,
};
use vop_domain::QuarantineId;

/// Maximum NDJSON line length (1 MiB).
pub const MAX_LINE: usize = 1 << 20;

/// Response body cap of the ordinary JSON endpoints (32 MiB).
pub const MAX_BODY: usize = 32 << 20;
/// Response body cap of `GET /v1/ids/rules`: the contract's rule text
/// limit doubled for JSON escaping (`\n`, `\"`, `\\`) plus 1 MiB of
/// envelope. A body beyond it is refused before it is decoded.
pub const MAX_IDS_RULES_BODY: usize = 2 * IDS_RULES_TOTAL_MAX_LEN + (1 << 20);
/// Response body cap of `GET /v1/config/export` (same sizing from
/// [`CONFIG_EXPORT_MAX_LEN`]).
pub const MAX_CONFIG_EXPORT_BODY: usize = 2 * CONFIG_EXPORT_MAX_LEN + (1 << 20);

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
    pub fn connect(
        guest: std::net::IpAddr,
        port: u16,
        ca_pem: &str,
        client_cert_pem: &str,
        client_key_pem: &str,
    ) -> Result<Self, GuestClientError> {
        let tls = crate::tls::mtls_client_config(ca_pem, client_cert_pem, client_key_pem)?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tcp_keepalive(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| GuestClientError::Transport(e.to_string()))?;
        let host = match guest {
            std::net::IpAddr::V4(a) => a.to_string(),
            std::net::IpAddr::V6(a) => format!("[{a}]"),
        };
        let base = Url::parse(&format!("https://{host}:{port}/"))
            .map_err(|e| GuestClientError::Transport(e.to_string()))?;
        Ok(Self::with_client(base, http))
    }

    /// Client over a caller-provided `reqwest::Client` (tests).
    pub fn with_client(base: Url, http: reqwest::Client) -> Self {
        GuestClient { base, http }
    }

    fn url(&self, path: &str) -> Result<Url, GuestClientError> {
        self.base
            .join(path)
            .map_err(|e| GuestClientError::Transport(e.to_string()))
    }

    async fn send(
        &self,
        req: reqwest::RequestBuilder,
        path: &str,
    ) -> Result<reqwest::Response, GuestClientError> {
        let resp = req
            .send()
            .await
            .map_err(|e| GuestClientError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) && status != 206 {
            return Ok(resp);
        }
        let body = http_read::excerpt(resp).await;
        Err(GuestClientError::Http {
            status,
            path: path.to_owned(),
            body,
        })
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, GuestClientError> {
        self.get_json(path, self.url(path)?, MAX_BODY, 60).await
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        url: Url,
        cap: usize,
        seconds: u64,
    ) -> Result<T, GuestClientError> {
        let bytes =
            fetch_guest(self.http.get(url), path, cap, Duration::from_secs(seconds)).await?;
        serde_json::from_slice(&bytes).map_err(|e| GuestClientError::Decode(e.to_string()))
    }

    async fn with_body<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &B,
    ) -> Result<T, GuestClientError> {
        let resp = self
            .send(
                self.http
                    .request(method, self.url(path)?)
                    .timeout(Duration::from_secs(600))
                    .json(body),
                path,
            )
            .await?;
        let bytes = read_bounded(resp, MAX_BODY).await?;
        let slice: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
            b"null"
        } else {
            &bytes
        };
        serde_json::from_slice(slice).map_err(|e| GuestClientError::Decode(e.to_string()))
    }

    async fn no_body(&self, method: reqwest::Method, path: &str) -> Result<(), GuestClientError> {
        self.send(
            self.http
                .request(method, self.url(path)?)
                .timeout(Duration::from_secs(600)),
            path,
        )
        .await
        .map(|_| ())
    }

    /// `GET /v1/health`.
    pub async fn health(&self) -> Result<GuestHealth, GuestClientError> {
        self.get(paths::HEALTH).await
    }

    /// `POST /v1/config/apply` (validated).
    pub async fn apply_config(
        &self,
        apply: &ConfigApply,
    ) -> Result<ConfigApplyResult, GuestClientError> {
        apply.validate()?;
        self.with_body(reqwest::Method::POST, paths::CONFIG_APPLY, apply)
            .await
    }

    /// `PUT /v1/aliases/{name}` (validated).
    pub async fn put_alias(&self, update: &AliasUpdate) -> Result<(), GuestClientError> {
        update.validate()?;
        let path = paths::ALIAS.replace("{name}", &update.name);
        self.with_body::<_, serde_json::Value>(reqwest::Method::PUT, &path, update)
            .await
            .map(|_| ())
    }

    /// `GET /v1/cache/inventory?cursor=`.
    pub async fn cache_inventory(
        &self,
        cursor: Option<&str>,
    ) -> Result<CacheInventoryPage, GuestClientError> {
        let mut url = self.url(paths::CACHE_INVENTORY)?;
        if let Some(c) = cursor {
            url.query_pairs_mut().append_pair("cursor", c);
        }
        self.get_json(paths::CACHE_INVENTORY, url, MAX_BODY, 120)
            .await
    }

    /// `POST /v1/cache/purge` (whole cache; `confirm` must be true).
    pub async fn cache_purge(&self, body: &CachePurgeAll) -> Result<(), GuestClientError> {
        if !body.confirm {
            return Err(GuestClientError::Decode(
                "whole-cache purge requires confirm=true".into(),
            ));
        }
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::CACHE_PURGE, body)
            .await
            .map(|_| ())
    }

    /// `POST /v1/cache/remove`.
    pub async fn cache_remove(&self, body: &CacheRemove) -> Result<(), GuestClientError> {
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::CACHE_REMOVE, body)
            .await
            .map(|_| ())
    }

    /// `GET /v1/quarantine`.
    pub async fn quarantine(&self) -> Result<QuarantineList, GuestClientError> {
        self.get(paths::QUARANTINE).await
    }

    /// `POST /v1/quarantine/{id}/reinspect`.
    pub async fn quarantine_reinspect(&self, id: &QuarantineId) -> Result<(), GuestClientError> {
        self.no_body(
            reqwest::Method::POST,
            &paths::QUARANTINE_REINSPECT.replace("{id}", &id.to_string()),
        )
        .await
    }

    /// `DELETE /v1/quarantine/{id}`.
    pub async fn quarantine_delete(&self, id: &QuarantineId) -> Result<(), GuestClientError> {
        self.no_body(
            reqwest::Method::DELETE,
            &paths::QUARANTINE_ITEM.replace("{id}", &id.to_string()),
        )
        .await
    }

    /// `GET /v1/limits`.
    pub async fn limits(&self) -> Result<EffectiveLimits, GuestClientError> {
        self.get(paths::LIMITS).await
    }

    /// `POST /v1/pkg/audit`.
    pub async fn pkg_audit(&self) -> Result<PkgAuditReport, GuestClientError> {
        self.with_body(
            reqwest::Method::POST,
            paths::PKG_AUDIT,
            &serde_json::json!({}),
        )
        .await
    }

    /// `GET /v1/leases`.
    pub async fn leases(&self) -> Result<Leases, GuestClientError> {
        self.get(paths::LEASES).await
    }

    /// `POST /v1/leases/import` (fallback exit).
    pub async fn import_leases(&self, leases: &Leases) -> Result<(), GuestClientError> {
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::LEASES_IMPORT, leases)
            .await
            .map(|_| ())
    }

    /// `POST /v1/probe/arm` (validated).
    pub async fn probe_arm(&self, arm: &ProbeArm) -> Result<(), GuestClientError> {
        arm.validate()?;
        self.with_body::<_, serde_json::Value>(reqwest::Method::POST, paths::PROBE_ARM, arm)
            .await
            .map(|_| ())
    }

    /// `PUT /v1/enroll-page` (validated).
    pub async fn enroll_page(
        &self,
        update: &EnrollPageUpdate,
    ) -> Result<GuestEnrollPageStatus, GuestClientError> {
        update.validate()?;
        self.with_body(reqwest::Method::PUT, paths::ENROLL_PAGE, update)
            .await
    }

    /// Confirms the active listeners without rewriting files or restarting them.
    pub async fn enroll_page_status(&self) -> Result<GuestEnrollPageStatus, GuestClientError> {
        self.get(paths::ENROLL_PAGE).await
    }

    /// `POST /v1/cache/purge` with a [`CachePurgeRequest`] (validated):
    /// selected objects or, confirmed, the whole cache; per-target
    /// outcomes.
    pub async fn cache_purge_request(
        &self,
        req: &CachePurgeRequest,
    ) -> Result<CachePurgeResult, GuestClientError> {
        req.validate()?;
        self.with_body(reqwest::Method::POST, paths::CACHE_PURGE, req)
            .await
    }

    /// `POST /v1/files` (validated): allowlisted guest file writes with
    /// their reloads.
    pub async fn write_files(
        &self,
        req: &GuestFileWriteRequest,
    ) -> Result<GuestFileWriteResult, GuestClientError> {
        req.validate()?;
        self.with_body(reqwest::Method::POST, paths::FILES, req)
            .await
    }

    /// `POST /v1/pf/kill-states` (validated).
    pub async fn kill_states(
        &self,
        req: &PfKillStates,
    ) -> Result<PfKillStatesResult, GuestClientError> {
        req.validate()?;
        self.with_body(reqwest::Method::POST, paths::PF_KILL_STATES, req)
            .await
    }

    /// `POST /v1/cache/admission`.
    pub async fn cache_admission(
        &self,
        req: &CacheAdmission,
    ) -> Result<CacheAdmissionStatus, GuestClientError> {
        self.with_body(reqwest::Method::POST, paths::CACHE_ADMISSION, req)
            .await
    }

    /// `GET /v1/trust/inspection-ca`: the vOPNsense CA entries in the guest
    /// trust store.
    pub async fn inspection_trust(&self) -> Result<InspectionTrustStatus, GuestClientError> {
        self.get(paths::INSPECTION_CA).await
    }

    /// `PUT /v1/trust/inspection-ca` (validated): replaces the vOPNsense CA
    /// entries; `signing: None` withdraws the key (compromise).
    pub async fn set_inspection_trust(
        &self,
        update: &InspectionTrustUpdate,
    ) -> Result<InspectionTrustResult, GuestClientError> {
        update.validate()?;
        self.with_body(reqwest::Method::PUT, paths::INSPECTION_CA, update)
            .await
    }

    /// `GET /v1/ids/rules`: the network IDS rule files, validated (names,
    /// per-file digests, version digest).
    pub async fn ids_rules(&self) -> Result<IdsRuleFiles, GuestClientError> {
        let files: IdsRuleFiles = self
            .get_json(
                paths::IDS_RULES,
                self.url(paths::IDS_RULES)?,
                MAX_IDS_RULES_BODY,
                300,
            )
            .await?;
        files
            .validate()
            .map_err(|e| GuestClientError::Decode(e.to_string()))?;
        Ok(files)
    }

    /// `GET /v1/versions`: IDS ruleset and ClamAV signature versions.
    pub async fn content_versions(&self) -> Result<GuestContentVersions, GuestClientError> {
        self.get(paths::VERSIONS).await
    }

    /// `GET /v1/config/export?include_ca_keys=`: OPNsense's `config.xml`,
    /// digest and root verified.
    pub async fn export_config(
        &self,
        query: ConfigExportQuery,
    ) -> Result<ConfigExport, GuestClientError> {
        let mut url = self.url(paths::CONFIG_EXPORT)?;
        url.set_query(Some(&query.to_query()));
        let export: ConfigExport = self
            .get_json(paths::CONFIG_EXPORT, url, MAX_CONFIG_EXPORT_BODY, 120)
            .await?;
        export
            .verify()
            .map_err(|e| GuestClientError::Decode(e.to_string()))?;
        if export.ca_keys_included != query.include_ca_keys {
            return Err(GuestClientError::Decode(
                "config export ignored the CA key option".into(),
            ));
        }
        Ok(export)
    }

    /// Opens `GET /v1/stream?resume=<checkpoint>`.
    pub async fn stream(&self, checkpoint: Checkpoint) -> Result<RecordStream, GuestClientError> {
        let mut url = self.url(paths::STREAM)?;
        let q = checkpoint.to_query();
        if !q.is_empty() {
            url.query_pairs_mut().append_pair("resume", &q);
        }
        // Limit opening the stream without imposing a total runtime on it.
        let resp = tokio::time::timeout(
            Duration::from_secs(30),
            self.send(self.http.get(url), paths::STREAM),
        )
        .await
        .map_err(|_| {
            GuestClientError::Transport("guest stream did not open within 30s".into())
        })??;
        let body = resp
            .bytes_stream()
            .map(|r| r.map_err(|e| GuestClientError::Transport(e.to_string())))
            .boxed();
        Ok(RecordStream::new(body, checkpoint))
    }
}

/// Read a guest response under a single deadline. Only bodyless GETs
/// can be retried, before parsing or handing any response to the caller.
pub async fn fetch_guest(
    req: reqwest::RequestBuilder,
    path: &str,
    cap: usize,
    budget: Duration,
) -> Result<Vec<u8>, GuestClientError> {
    http_read::fetch(req, cap, budget)
        .await
        .map_err(|e| read_error(path, e))
}

fn read_error(path: &str, e: ReadError) -> GuestClientError {
    match e {
        ReadError::Http(status, body) => GuestClientError::Http {
            status,
            path: path.to_owned(),
            body,
        },
        ReadError::TooLarge(cap) => {
            GuestClientError::Decode(format!("response body exceeds {cap} bytes"))
        }
        ReadError::Timeout => GuestClientError::Transport(format!("timed out reading {path}")),
        ReadError::Transport(e) => GuestClientError::Transport(e.to_string()),
    }
}

async fn read_bounded(resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, GuestClientError> {
    http_read::bounded(resp, cap)
        .await
        .map_err(|e| read_error("guest", e))
}

/// Incremental NDJSON line splitter with a line-length bound.
#[derive(Debug, Default)]
pub struct NdjsonDecoder {
    buf: Vec<u8>,
}

impl NdjsonDecoder {
    /// Feeds bytes; returns complete non-empty lines.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, GuestClientError> {
        let mut out = Vec::new();
        for part in data.split_inclusive(|b| *b == b'\n') {
            let line = part.strip_suffix(b"\n");
            let bytes = line.unwrap_or(part);
            // Permit a CR on the exact boundary even when the LF is
            // delivered by the next socket read. Never copy an oversized chunk.
            if self.buf.len() + bytes.len() > MAX_LINE + 1 {
                self.buf.clear();
                return Err(GuestClientError::LineTooLong);
            }
            self.buf.extend_from_slice(bytes);
            if self.buf.strip_suffix(b"\r").unwrap_or(&self.buf).len() > MAX_LINE {
                self.buf.clear();
                return Err(GuestClientError::LineTooLong);
            }
            if line.is_some() {
                let mut record = std::mem::take(&mut self.buf);
                if record.last() == Some(&b'\r') {
                    record.pop();
                }
                if !record.iter().all(u8::is_ascii_whitespace) {
                    out.push(record);
                }
            }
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
    ended: bool,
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
    pub fn new(
        body: BoxStream<'static, Result<Bytes, GuestClientError>>,
        checkpoint: Checkpoint,
    ) -> Self {
        RecordStream {
            body,
            decoder: NdjsonDecoder::default(),
            queue: Default::default(),
            checkpoint,
            skipped_duplicates: 0,
            ended: false,
        }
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
            if self.ended {
                return None;
            }
            let Some(chunk) = self.body.next().await else {
                self.ended = true;
                return (self.decoder.pending() != 0).then(|| {
                    Err(GuestClientError::Transport(
                        "guest stream ended during a record".into(),
                    ))
                });
            };
            match chunk.and_then(|bytes| self.decoder.push(&bytes)) {
                Ok(lines) => self.queue.extend(lines),
                Err(e) => {
                    self.ended = true;
                    return Some(Err(e));
                }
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
        StreamRecord {
            source,
            inode,
            offset,
            kind,
            payload: format!("{{\"o\":{offset}}}"),
        }
    }

    fn ndjson(recs: &[StreamRecord]) -> String {
        recs.iter()
            .map(|r| serde_json::to_string(r).expect("s") + "\n")
            .collect()
    }

    #[test]
    fn decoder_handles_split_lines_and_limits() {
        let mut d = NdjsonDecoder::default();
        assert!(d.push(b"{\"a\":").expect("p").is_empty());
        assert_eq!(d.pending(), 5);
        let lines = d.push(b"1}\r\n\n  \n{\"b\":2}\n{\"c\"").expect("p");
        assert_eq!(lines, vec![b"{\"a\":1}".to_vec(), b"{\"b\":2}".to_vec()]);
        let mut d = NdjsonDecoder::default();
        assert!(matches!(
            d.push(&vec![b'x'; MAX_LINE + 1]),
            Err(GuestClientError::LineTooLong)
        ));
        let mut d = NdjsonDecoder::default();
        let mut long = vec![b'x'; MAX_LINE + 1];
        long.push(b'\n');
        assert!(matches!(d.push(&long), Err(GuestClientError::LineTooLong)));
    }

    #[tokio::test]
    async fn stream_distinguishes_truncation_from_eof_and_preserves_the_last_checkpoint() {
        let record = rec(StreamSource::EveNetwork, 1, 150, StreamKind::Data);
        let text = ndjson(std::slice::from_ref(&record)) + "{";
        let body = futures::stream::iter([Ok(Bytes::from(text))]).boxed();
        let mut stream = RecordStream::new(body, Checkpoint::default());
        assert_eq!(
            stream.next_record().await.expect("some").expect("data"),
            record
        );
        assert!(matches!(
            stream.next_record().await,
            Some(Err(GuestClientError::Transport(_)))
        ));
        assert_eq!(stream.checkpoint().to_query(), "eve_network:1:150");
        assert!(stream.next_record().await.is_none());
        let mut decoder = NdjsonDecoder::default();
        decoder.push(&vec![b'x'; MAX_LINE]).expect("allowed");
        decoder.push(b"\r").expect("cr");
        assert_eq!(decoder.push(b"\n").expect("lf")[0].len(), MAX_LINE);
        assert!(decoder.push(&vec![0; MAX_LINE * 4]).is_err());
        assert_eq!(decoder.pending(), 0);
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
        let chunks: Vec<Result<Bytes, GuestClientError>> = text
            .as_bytes()
            .chunks(7)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let mut s = RecordStream::new(futures::stream::iter(chunks).boxed(), cp);
        let mut got = Vec::new();
        while let Some(r) = s.next_record().await {
            got.push(r.expect("record"));
        }
        assert_eq!(
            got.iter().map(|r| (r.inode, r.offset)).collect::<Vec<_>>(),
            vec![(1, 150), (1, 1), (2, 10)]
        );
        assert_eq!(s.skipped_duplicates(), 2);
        assert_eq!(s.checkpoint().to_query(), "eve_network:2:10");
        assert!(format!("{s:?}").contains("skipped_duplicates"));

        let bad = futures::stream::iter(vec![Ok(Bytes::from_static(b"not json\n"))]).boxed();
        let mut s = RecordStream::new(bad, Checkpoint::default());
        assert!(matches!(
            s.next_record().await,
            Some(Err(GuestClientError::Decode(_)))
        ));
        let err =
            futures::stream::iter(vec![Err(GuestClientError::Transport("reset".into()))]).boxed();
        let mut s = RecordStream::new(err, Checkpoint::default());
        assert!(matches!(
            s.next_record().await,
            Some(Err(GuestClientError::Transport(_)))
        ));
        let long = futures::stream::iter(vec![Ok(Bytes::from(vec![b'x'; MAX_LINE + 2]))]).boxed();
        let mut s = RecordStream::new(long, Checkpoint::default());
        assert!(matches!(
            s.next_record().await,
            Some(Err(GuestClientError::LineTooLong))
        ));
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
    async fn a_partial_stream_is_rejected_and_read_deadlines_are_reported() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(paths::STREAM))
            .respond_with(ResponseTemplate::new(206))
            .expect(1)
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).expect("url");
        let client = GuestClient::with_client(base.clone(), reqwest::Client::new());
        assert!(matches!(
            client.stream(Checkpoint::default()).await,
            Err(GuestClientError::Http { status: 206, .. })
        ));
        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&server)
            .await;
        let req = client.http.get(base.join("/health").expect("url"));
        assert!(
            matches!(fetch_guest(req, "/health", 100, Duration::from_millis(40)).await,
            Err(GuestClientError::Transport(msg)) if msg.contains("timed out reading /health"))
        );
    }

    #[tokio::test]
    async fn typed_endpoints_against_fake_guestd() {
        let server = MockServer::start().await;
        let ok = || ResponseTemplate::new(200).set_body_json(json!({}));
        Mock::given(method("GET"))
            .and(path("/v1/health"))
            .respond_with(ResponseTemplate::new(200).set_body_json(health()))
            .mount(&server)
            .await;
        let apply_res = ConfigApplyResult {
            applied: true,
            backup: "/conf/backup/config-1.xml".into(),
            reloads: vec![],
            rolled_back: false,
        };
        Mock::given(method("POST"))
            .and(path("/v1/config/apply"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&apply_res))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v1/aliases/vop_enrolled4"))
            .respond_with(ok())
            .mount(&server)
            .await;
        let page = CacheInventoryPage {
            objects: vec![],
            next_cursor: None,
            generated_at: UtcTimestamp(1),
            complete: true,
        };
        Mock::given(method("GET"))
            .and(path("/v1/cache/inventory"))
            .and(query_param("cursor", "c1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&page))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/cache/purge"))
            .and(body_json(json!({"confirm": true})))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/cache/remove"))
            .respond_with(ok())
            .mount(&server)
            .await;
        let ql = QuarantineList {
            items: vec![],
            used: DBytes(0),
            quota: DBytes(10),
        };
        Mock::given(method("GET"))
            .and(path("/v1/quarantine"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&ql))
            .mount(&server)
            .await;
        let qid = QuarantineId::new();
        Mock::given(method("POST"))
            .and(path(format!("/v1/quarantine/{qid}/reinspect")))
            .respond_with(ok())
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(format!("/v1/quarantine/{qid}")))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let audit = PkgAuditReport {
            ran_at: UtcTimestamp(2),
            vulnerable: vec![],
        };
        Mock::given(method("POST"))
            .and(path("/v1/pkg/audit"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&audit))
            .mount(&server)
            .await;
        let leases = Leases::default();
        Mock::given(method("GET"))
            .and(path("/v1/leases"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&leases))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/leases/import"))
            .respond_with(ok())
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/probe/arm"))
            .respond_with(ok())
            .mount(&server)
            .await;
        for verb in ["PUT", "GET"] {
            Mock::given(method(verb))
                .and(path("/v1/enroll-page"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(GuestEnrollPageStatus::default()),
                )
                .mount(&server)
                .await;
        }
        let limits = vop_domain::config::AvLimits::proposal(DBytes::from_mib(100));
        let eff = EffectiveLimits {
            configured: limits.clone(),
            observed: limits,
            verified_at: UtcTimestamp(1),
            clamav_version: "1.5".into(),
            signature_version: "1".into(),
            mismatches: vec![],
            provenance: Default::default(),
            supported_formats: vec![],
        };
        Mock::given(method("GET"))
            .and(path("/v1/limits"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&eff))
            .mount(&server)
            .await;
        let stream_body = ndjson(&[rec(StreamSource::Ndp, 4, 9, StreamKind::Data)]);
        Mock::given(method("GET"))
            .and(path("/v1/stream"))
            .and(query_param("resume", "ndp:4:1"))
            .respond_with(ResponseTemplate::new(200).set_body_string(stream_body))
            .mount(&server)
            .await;

        let c = GuestClient::with_client(
            Url::parse(&server.uri()).expect("u"),
            reqwest::Client::new(),
        );
        assert_eq!(c.health().await.expect("h"), health());
        let apply = ConfigApply {
            sections: vec![XmlSection {
                xpath: "vlans".into(),
                xml: "<vlans/>".into(),
            }],
            reloads: vec![],
        };
        assert_eq!(c.apply_config(&apply).await.expect("apply"), apply_res);
        let bad_apply = ConfigApply {
            sections: vec![XmlSection {
                xpath: "system/user".into(),
                xml: "<x/>".into(),
            }],
            reloads: vec![],
        };
        assert!(matches!(
            c.apply_config(&bad_apply).await,
            Err(GuestClientError::Invalid(_))
        ));
        c.put_alias(&AliasUpdate {
            name: "vop_enrolled4".into(),
            entries: vec![],
            persist: true,
            kill_removed_states: false,
        })
        .await
        .expect("alias");
        assert!(
            c.put_alias(&AliasUpdate {
                name: "bad".into(),
                entries: vec![],
                persist: true,
                kill_removed_states: false
            })
            .await
            .is_err()
        );
        assert_eq!(c.cache_inventory(Some("c1")).await.expect("inv"), page);
        c.cache_purge(&CachePurgeAll { confirm: true })
            .await
            .expect("purge");
        assert!(
            c.cache_purge(&CachePurgeAll { confirm: false })
                .await
                .is_err()
        );
        c.cache_remove(&CacheRemove {
            keys: vec!["k".into()],
        })
        .await
        .expect("rm");
        assert_eq!(c.quarantine().await.expect("q"), ql);
        c.quarantine_reinspect(&qid).await.expect("re");
        c.quarantine_delete(&qid).await.expect("del");
        assert_eq!(c.limits().await.expect("l"), eff);
        assert_eq!(c.pkg_audit().await.expect("a"), audit);
        assert_eq!(c.leases().await.expect("l"), leases);
        c.import_leases(&leases).await.expect("imp");
        let arm = ProbeArm {
            client_addrs: vec!["192.168.1.10".parse().expect("a")],
            nonce: "0123456789abcdef0123456789abcdef".into(),
            ttl_secs: 60,
            ca_generation: None,
        };
        c.probe_arm(&arm).await.expect("arm");
        assert!(c.probe_arm(&ProbeArm { ttl_secs: 0, ..arm }).await.is_err());
        let page_upd = EnrollPageUpdate {
            enabled: false,
            setup: None,
            networks: vec![],
            port: 8089,
            files: vec![],
            disable_at: None,
        };
        c.enroll_page(&page_upd).await.expect("page");
        assert!(!c.enroll_page_status().await.expect("page status").enabled);
        assert!(
            c.enroll_page(&EnrollPageUpdate {
                port: 0,
                ..page_upd
            })
            .await
            .is_err()
        );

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
        assert!(matches!(
            c.get::<GuestHealth>("/v1/leases").await,
            Err(GuestClientError::Decode(_))
        ));
        assert!(c.stream(Checkpoint::default()).await.is_err());
        let dead = GuestClient::with_client(
            Url::parse("http://127.0.0.1:1").expect("u"),
            reqwest::Client::new(),
        );
        assert!(matches!(
            dead.health().await,
            Err(GuestClientError::Transport(_))
        ));
    }

    fn pem(label: &str, content: &str) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            vop_contracts::guest::trust::encode_stored_pem(content)
        )
    }

    #[tokio::test]
    async fn trust_content_and_side_channel_endpoints() {
        use vop_contracts::guest::{
            CacheAdmissionState, GuestFileTarget, GuestFileWrite, IdsRuleFile, InspectionCaCert,
            InspectionCaEntry, InspectionCaKey, PurgeTarget,
        };
        let server = MockServer::start().await;
        let applied = ConfigApplyResult {
            applied: true,
            backup: "/conf/backup/config-2.xml".into(),
            reloads: vec![],
            rolled_back: false,
        };
        let update = InspectionTrustUpdate {
            trusted: vec![InspectionCaCert::new(4, pem("CERTIFICATE", "ca4")).expect("cert")],
            signing: Some(InspectionCaKey {
                generation: 4,
                key_pem: pem("PRIVATE KEY", "k4"),
            }),
            reloads: crate::compat::proxy_apply().to_vec(),
        };
        let status = InspectionTrustStatus {
            entries: vec![InspectionCaEntry {
                generation: 4,
                refid: "vopica4".into(),
                sha256: update.trusted[0].fingerprint().expect("fp"),
                has_key: true,
            }],
        };
        let trust_res = InspectionTrustResult {
            status: status.clone(),
            apply: applied.clone(),
            backups_scrubbed: 0,
            key_files_removed: vec![],
        };
        Mock::given(method("GET"))
            .and(path("/v1/trust/inspection-ca"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&status))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v1/trust/inspection-ca"))
            .and(body_json(&update))
            .respond_with(ResponseTemplate::new(200).set_body_json(&trust_res))
            .mount(&server)
            .await;
        let rules = IdsRuleFiles::new(
            UtcTimestamp(3),
            Some("10915".into()),
            None,
            vec![IdsRuleFile::new(
                "emerging-scan.rules",
                "alert ip any any -> any any (sid:1;)\n",
            )],
        );
        Mock::given(method("GET"))
            .and(path("/v1/ids/rules"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&rules))
            .mount(&server)
            .await;
        let versions = GuestContentVersions {
            collected_at: UtcTimestamp(4),
            ids_rules: Some(rules.version.clone()),
            av_signatures: None,
            errors: vec!["av".into()],
        };
        Mock::given(method("GET"))
            .and(path("/v1/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&versions))
            .mount(&server)
            .await;
        let doc = "<?xml version=\"1.0\"?>\n<opnsense>\n</opnsense>\n".to_owned();
        let safe = ConfigExport::new(UtcTimestamp(5), false, 1, doc.clone());
        Mock::given(method("GET"))
            .and(path("/v1/config/export"))
            .and(query_param("include_ca_keys", "false"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&safe))
            .mount(&server)
            .await;
        // A guest that ignores the option is refused.
        Mock::given(method("GET"))
            .and(path("/v1/config/export"))
            .and(query_param("include_ca_keys", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&safe))
            .mount(&server)
            .await;
        let purge_res = CachePurgeResult {
            all: false,
            targets: vec![],
        };
        Mock::given(method("POST"))
            .and(path("/v1/cache/purge"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&purge_res))
            .mount(&server)
            .await;
        let files_res = GuestFileWriteResult {
            applied: true,
            files: vec![],
            reloads: vec![],
            rolled_back: false,
        };
        Mock::given(method("POST"))
            .and(path("/v1/files"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&files_res))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/pf/kill-states"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(PfKillStatesResult { killed: 3 }),
            )
            .mount(&server)
            .await;
        let adm = CacheAdmissionStatus {
            state: CacheAdmissionState::Stop,
            since: UtcTimestamp(6),
            changed: true,
        };
        Mock::given(method("POST"))
            .and(path("/v1/cache/admission"))
            .respond_with(ResponseTemplate::new(200).set_body_json(adm))
            .mount(&server)
            .await;

        let c = GuestClient::with_client(
            Url::parse(&server.uri()).expect("u"),
            reqwest::Client::new(),
        );
        assert_eq!(c.inspection_trust().await.expect("status"), status);
        assert_eq!(
            c.set_inspection_trust(&update).await.expect("put"),
            trust_res
        );
        let bad = InspectionTrustUpdate {
            signing: Some(InspectionCaKey {
                generation: 9,
                key_pem: pem("PRIVATE KEY", "k"),
            }),
            ..update.clone()
        };
        assert!(matches!(
            c.set_inspection_trust(&bad).await,
            Err(GuestClientError::Invalid(_))
        ));
        assert_eq!(c.ids_rules().await.expect("rules"), rules);
        assert_eq!(c.content_versions().await.expect("versions"), versions);
        assert_eq!(
            c.export_config(ConfigExportQuery::default())
                .await
                .expect("export")
                .xml,
            doc
        );
        assert!(matches!(
            c.export_config(ConfigExportQuery {
                include_ca_keys: true
            })
            .await,
            Err(GuestClientError::Decode(_))
        ));
        let targets = CachePurgeRequest::Targets {
            targets: vec![PurgeTarget {
                method: "GET".into(),
                url: "http://h.example/a".into(),
            }],
        };
        assert_eq!(
            c.cache_purge_request(&targets).await.expect("purge"),
            purge_res
        );
        assert!(matches!(
            c.cache_purge_request(&CachePurgeRequest::All { confirm: false })
                .await,
            Err(GuestClientError::Invalid(_))
        ));
        let files = GuestFileWriteRequest {
            files: vec![GuestFileWrite::new(
                GuestFileTarget::UnboundOverrides,
                "server:\n",
            )],
            reloads: vec![],
        };
        assert_eq!(c.write_files(&files).await.expect("files"), files_res);
        assert!(
            c.write_files(&GuestFileWriteRequest {
                files: vec![],
                reloads: vec![]
            })
            .await
            .is_err()
        );
        let kill = PfKillStates {
            addrs: vec!["192.168.1.10/32".parse().expect("net")],
        };
        assert_eq!(c.kill_states(&kill).await.expect("kill").killed, 3);
        assert!(
            c.kill_states(&PfKillStates {
                addrs: vec!["0.0.0.0/0".parse().expect("net")]
            })
            .await
            .is_err()
        );
        assert_eq!(
            c.cache_admission(&CacheAdmission {
                state: CacheAdmissionState::Stop,
                since: UtcTimestamp(6)
            })
            .await
            .expect("adm"),
            adm
        );
    }

    #[tokio::test]
    async fn tampered_content_is_refused() {
        let server = MockServer::start().await;
        let mut rules = IdsRuleFiles::new(
            UtcTimestamp(3),
            None,
            None,
            vec![vop_contracts::guest::IdsRuleFile::new("a.rules", "x")],
        );
        rules.files[0].text.push('y');
        Mock::given(method("GET"))
            .and(path("/v1/ids/rules"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&rules))
            .mount(&server)
            .await;
        let mut export = ConfigExport::new(
            UtcTimestamp(5),
            false,
            0,
            "<opnsense/>\n<opnsense></opnsense>".into(),
        );
        export.sha256 = "0".repeat(64);
        Mock::given(method("GET"))
            .and(path("/v1/config/export"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&export))
            .mount(&server)
            .await;
        let c = GuestClient::with_client(
            Url::parse(&server.uri()).expect("u"),
            reqwest::Client::new(),
        );
        assert!(matches!(
            c.ids_rules().await,
            Err(GuestClientError::Decode(_))
        ));
        assert!(matches!(
            c.export_config(ConfigExportQuery::default()).await,
            Err(GuestClientError::Decode(_))
        ));
        let empty = MockServer::start().await;
        let c =
            GuestClient::with_client(Url::parse(&empty.uri()).expect("u"), reqwest::Client::new());
        assert!(matches!(
            c.ids_rules().await,
            Err(GuestClientError::Http { status: 404, .. })
        ));
        assert!(matches!(
            c.export_config(ConfigExportQuery::default()).await,
            Err(GuestClientError::Http { status: 404, .. })
        ));
        Mock::given(method("GET"))
            .and(path("/v1/ids/rules"))
            .respond_with(ResponseTemplate::new(200).set_body_string("nope"))
            .mount(&empty)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/config/export"))
            .respond_with(ResponseTemplate::new(200).set_body_string("nope"))
            .mount(&empty)
            .await;
        assert!(matches!(
            c.ids_rules().await,
            Err(GuestClientError::Decode(_))
        ));
        assert!(matches!(
            c.export_config(ConfigExportQuery::default()).await,
            Err(GuestClientError::Decode(_))
        ));
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused() {
        // Declared length over the cap.
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(64)))
            .mount(&server)
            .await;
        let resp = reqwest::get(format!("{}/big", server.uri()))
            .await
            .expect("get");
        assert!(
            matches!(read_bounded(resp, 16).await, Err(GuestClientError::Decode(m)) if m.contains("exceeds 16"))
        );
        let resp = reqwest::get(format!("{}/big", server.uri()))
            .await
            .expect("get");
        assert_eq!(read_bounded(resp, 64).await.expect("fits").len(), 64);
        let client = GuestClient::with_client(
            Url::parse(&server.uri()).expect("url"),
            reqwest::Client::new(),
        );
        assert!(matches!(
            client.get::<serde_json::Value>("/big").await,
            Err(GuestClientError::Decode(_))
        ));

        // Chunked body without a length: the running total is enforced.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let mut out =
                    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
                        .to_vec();
                for _ in 0..8 {
                    out.extend_from_slice(b"4\r\nxxxx\r\n");
                }
                out.extend_from_slice(b"0\r\n\r\n");
                let _ = sock.write_all(&out).await;
            }
        });
        let resp = reqwest::get(format!("http://{addr}/")).await.expect("get");
        assert_eq!(resp.content_length(), None);
        assert!(matches!(
            read_bounded(resp, 16).await,
            Err(GuestClientError::Decode(_))
        ));
        let resp = reqwest::get(format!("http://{addr}/")).await.expect("get");
        assert_eq!(read_bounded(resp, 32).await.expect("fits").len(), 32);
        const {
            assert!(
                MAX_IDS_RULES_BODY > IDS_RULES_TOTAL_MAX_LEN
                    && MAX_CONFIG_EXPORT_BODY > CONFIG_EXPORT_MAX_LEN
            )
        };
    }

    #[test]
    fn mtls_connect_validates_pem() {
        assert!(matches!(
            GuestClient::connect("10.255.253.2".parse().expect("ip"), 8443, "", "", ""),
            Err(GuestClientError::Tls(_))
        ));
        let id = crate::x509::SelfSigned::generate_for_test("10.255.253.2".parse().expect("ip"));
        // A self-signed leaf is not a CA certificate, but the root store
        // accepts it as a trust anchor; the client identity reuses it.
        let c = GuestClient::connect(
            "fd00::2".parse().expect("ip"),
            8443,
            &id.cert_pem(),
            &id.cert_pem(),
            id.key_pem().expose(),
        )
        .expect("client");
        assert_eq!(c.base.as_str(), "https://[fd00::2]:8443/");
    }
}
