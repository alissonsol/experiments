//! Requirements: AV-002, AV-005, AV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42579107-2fab-46ff-994b-c9555645169f
//!
//! Local control endpoint for `vop-guestd`: HTTP/1.1 over a Unix socket
//! (`/var/run/vopnsense/icapd-control.sock`, mode 0660), JSON bodies. The
//! routes are the ones `vop_guestd::limits::IcapdFacade` calls:
//!
//! | Method and path | Result |
//! |---|---|
//! | `POST /v1/limits/probe` | [`EffectiveLimits`]: the design 17.2 probe (random-incompressible fixtures at `limit-1`, `limit`, `limit+1` and gzip nesting at `MaxRecursion` and `MaxRecursion+1`, streamed to clamd through icapd's internal `INSTREAM` client) |
//! | `GET /v1/quarantine` | [`QuarantineList`] |
//! | `POST /v1/quarantine/{id}/reinspect` | [`QuarantineItem`] after the reinspection |
//! | `DELETE /v1/quarantine/{id}` | `204` |
//! | `GET /v1/status` | status document (mode, limits, versions, counters) |
//! | `POST /v1/scan-fixture` | [`ScanResult`] for one [`Fixture`] (diagnostics) |
//! | `POST /v1/reload` | [`ReloadReport`]: re-reads and validates the state files guestd delivers (drop policy, verdict versions, probe arms, probe key, CA fingerprint); the same as SIGHUP |
//!
//! Errors are `{"error": "..."}` with 400, 404, 405, 409, 413 or 503.

use std::io::Write as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::UnixListener;
use vop_contracts::guest::{EffectiveLimits, LimitMismatch, QuarantineList};
use vop_domain::cache::QuarantineItem;
use vop_domain::config::AvLimits;
use vop_domain::ids::QuarantineId;
use vop_domain::units::{Bytes, UtcTimestamp};

use crate::clamd::{AvScanner, ClamdVerdict, parse_version};
use crate::icap::HttpRequestHead;

/// Largest random fixture accepted (clamd hard maximum + 1 MiB).
pub const MAX_FIXTURE: u64 = 4 * 1024 * 1024 * 1024 + 1024 * 1024;
/// Deepest nested archive fixture.
pub const MAX_DEPTH: u32 = 1024;
/// Largest request head.
pub const MAX_HEAD: usize = 16 * 1024;
/// Largest request body.
pub const MAX_BODY: u64 = 64 * 1024;

/// A limits-probe fixture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fixture {
    /// Incompressible pseudo-random bytes of `size`.
    Random {
        /// Size in bytes.
        size: u64,
    },
    /// A small payload wrapped in `depth` gzip layers (0 = the bare
    /// payload). Its innermost member sits at clamd recursion level
    /// `depth + 1` (see [`probe_limits`]). The payload is unique per scan,
    /// so clamd's scan cache never answers for an inner layer.
    NestedGzip {
        /// Number of gzip layers.
        depth: u32,
    },
}

/// Result of a fixture scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    /// `clean`, `found`, `limit_exceeded` or `error`.
    pub verdict: String,
    /// Signature or error text.
    pub detail: Option<String>,
    /// Bytes streamed.
    pub bytes: u64,
}

impl ScanResult {
    /// From a clamd verdict.
    pub fn from_verdict(v: &ClamdVerdict, bytes: u64) -> Self {
        let (verdict, detail) = match v {
            ClamdVerdict::Clean => ("clean", None),
            ClamdVerdict::Found(n) => ("found", Some(n.clone())),
            ClamdVerdict::LimitExceeded(n) => ("limit_exceeded", Some(n.clone())),
            ClamdVerdict::Error(e) => ("error", Some(e.clone())),
        };
        ScanResult {
            verdict: verdict.into(),
            detail,
            bytes,
        }
    }
}

/// Control operation errors (mapped to HTTP statuses).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    /// Invalid request (400).
    #[error("bad request: {0}")]
    BadRequest(String),
    /// Unknown item (404).
    #[error("not found: {0}")]
    NotFound(String),
    /// Item state does not allow the operation (409).
    #[error("conflict: {0}")]
    Conflict(String),
    /// Dependency unavailable or failed (503).
    #[error("unavailable: {0}")]
    Unavailable(String),
}

impl ControlError {
    /// HTTP status.
    pub fn status(&self) -> u16 {
        match self {
            ControlError::BadRequest(_) => 400,
            ControlError::NotFound(_) => 404,
            ControlError::Conflict(_) => 409,
            ControlError::Unavailable(_) => 503,
        }
    }
}

/// Result of re-reading the state files (`POST /v1/reload`, SIGHUP).
/// Missing files are not errors (they are reported as health flags in
/// `/v1/status`); present but invalid ones are.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReloadReport {
    /// Every present file is valid.
    pub ok: bool,
    /// Problems (never key material).
    pub errors: Vec<String>,
    /// Version of the drop policy in force (`None`: no policy file).
    pub policy_version: Option<String>,
    /// Current verdict versions (`None`: no versions file).
    pub versions: Option<vop_domain::security::VerdictVersions>,
    /// A valid probe key is present.
    pub probe_key: bool,
    /// A valid CA fingerprint is present.
    pub ca_fingerprint: bool,
}

/// What the control endpoint drives.
#[async_trait]
pub trait ControlBackend: Send + Sync {
    /// Re-reads and validates the state files.
    fn reload(&self) -> ReloadReport;
    /// Status document.
    async fn status(&self) -> serde_json::Value;
    /// Scans one fixture through clamd.
    async fn scan_fixture(&self, fixture: &Fixture) -> Result<ScanResult, ControlError>;
    /// Runs the effective-limits probe.
    async fn limits_probe(&self) -> Result<EffectiveLimits, ControlError>;
    /// Quarantine listing.
    fn quarantine_list(&self) -> QuarantineList;
    /// Reinspection.
    async fn quarantine_reinspect(&self, id: QuarantineId) -> Result<QuarantineItem, ControlError>;
    /// Deletion.
    fn quarantine_delete(&self, id: QuarantineId) -> Result<(), ControlError>;
}

/// One HTTP reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Status code.
    pub status: u16,
    /// JSON body (empty for 204).
    pub body: Vec<u8>,
}

impl Reply {
    fn json<T: Serialize>(status: u16, v: &T) -> Reply {
        match serde_json::to_vec(v) {
            Ok(body) => Reply { status, body },
            Err(e) => Reply::error(500, &e.to_string()),
        }
    }

    fn error(status: u16, msg: &str) -> Reply {
        Reply {
            status,
            body: serde_json::json!({ "error": msg }).to_string().into_bytes(),
        }
    }

    fn from_err(e: &ControlError) -> Reply {
        Reply::error(e.status(), &e.to_string())
    }

    fn result<T: Serialize>(r: Result<T, ControlError>) -> Reply {
        match r {
            Ok(v) => Reply::json(200, &v),
            Err(e) => Reply::from_err(&e),
        }
    }

    /// Serialized HTTP/1.1 response.
    pub fn to_bytes(&self, close: bool) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status)).into_bytes();
        if self.status != 204 {
            out.extend_from_slice(
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    self.body.len()
                )
                .as_bytes(),
            );
        }
        if close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        if self.status != 204 {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

/// Routes one request.
pub async fn route(backend: &dyn ControlBackend, method: &str, path: &str, body: &[u8]) -> Reply {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let id = |s: &str| {
        s.parse::<QuarantineId>()
            .map_err(|_| ControlError::BadRequest("invalid quarantine id".into()))
    };
    match (method, segs.as_slice()) {
        ("GET", ["v1", "status"]) => Reply::json(200, &backend.status().await),
        ("POST", ["v1", "reload"]) => Reply::json(200, &backend.reload()),
        ("POST", ["v1", "limits", "probe"]) => Reply::result(backend.limits_probe().await),
        ("POST", ["v1", "scan-fixture"]) => match serde_json::from_slice::<Fixture>(body) {
            Err(e) => Reply::from_err(&ControlError::BadRequest(e.to_string())),
            Ok(f) => match validate_fixture(&f) {
                Err(e) => Reply::from_err(&e),
                Ok(()) => Reply::result(backend.scan_fixture(&f).await),
            },
        },
        ("GET", ["v1", "quarantine"]) => Reply::json(200, &backend.quarantine_list()),
        ("POST", ["v1", "quarantine", item, "reinspect"]) => match id(item) {
            Ok(id) => Reply::result(backend.quarantine_reinspect(id).await),
            Err(e) => Reply::from_err(&e),
        },
        ("DELETE", ["v1", "quarantine", item]) => {
            match id(item).and_then(|id| backend.quarantine_delete(id)) {
                Ok(()) => Reply {
                    status: 204,
                    body: Vec::new(),
                },
                Err(e) => Reply::from_err(&e),
            }
        }
        (
            _,
            ["v1", "status"]
            | ["v1", "reload"]
            | ["v1", "limits", "probe"]
            | ["v1", "scan-fixture"]
            | ["v1", "quarantine"],
        )
        | (_, ["v1", "quarantine", _] | ["v1", "quarantine", _, "reinspect"]) => {
            Reply::error(405, "method not allowed")
        }
        _ => Reply::error(404, "no such endpoint"),
    }
}

/// Scans one fixture with `scanner`.
pub async fn scan_fixture(
    scanner: &dyn AvScanner,
    fixture: &Fixture,
) -> Result<ScanResult, ControlError> {
    validate_fixture(fixture)?;
    let unavailable = |e: &dyn std::fmt::Display| ControlError::Unavailable(format!("clamd: {e}"));
    match fixture {
        Fixture::Random { size } => {
            let mut r = RandomFixture::new(*size);
            let v = scanner.scan(&mut r).await.map_err(|e| unavailable(&e))?;
            Ok(ScanResult::from_verdict(&v, *size))
        }
        Fixture::NestedGzip { depth } => {
            let data = nested_gzip(*depth, &probe_nonce()).map_err(|e| unavailable(&e))?;
            let len = data.len() as u64;
            let mut r = data.as_slice();
            let v = scanner.scan(&mut r).await.map_err(|e| unavailable(&e))?;
            Ok(ScanResult::from_verdict(&v, len))
        }
    }
}

/// Outcome class of one probe scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Clean,
    Exceeded,
}

async fn probe_one(scanner: &dyn AvScanner, f: Fixture) -> Result<Probe, ControlError> {
    let r = scan_fixture(scanner, &f).await?;
    match r.verdict.as_str() {
        "clean" => Ok(Probe::Clean),
        "limit_exceeded" => Ok(Probe::Exceeded),
        other => Err(ControlError::Unavailable(format!(
            "unexpected clamd verdict {other} for fixture {f:?}: {}",
            r.detail.unwrap_or_default()
        ))),
    }
}

/// The design 17.2 limits probe: streams the fixtures through `scanner`
/// and compares the observed behaviour with `configured`.
///
/// Size limits: `effective-1` and `effective` must scan clean and
/// `effective+1` must exceed a limit.
///
/// Recursion (`vop_malware::limits::recursion_allows`): the scanned object
/// is level 1, so a payload inside `n` gzip layers sits at level `n + 1`.
/// A member at level `MaxRecursion` already exceeds the limit:
/// `MaxRecursion − 1` levels (`MaxRecursion − 2` gzip layers) must scan
/// clean and `MaxRecursion` levels (`MaxRecursion − 1` layers) must exceed
/// (live OPNsense 26.7, ClamAV 1.5.5: `MaxRecursion 16` scanned 14 gzip
/// layers and refused 15). Each fixture carries a unique payload: clamd
/// caches clean results by content, and a cached inner layer would end
/// the descent early (the deeper fixture wraps the shallower one's bytes
/// otherwise). `MaxRecursion` must be at least 2.
///
/// A deviation is reported in `mismatches`, and `observed` holds the bound
/// learned (the largest clean size, or `effective+1` when no limit was
/// hit; likewise for the recursion levels). `max_files`, `max_embedded_pe`
/// and `max_scan_time_ms` are not probed and are copied from `configured`.
pub async fn probe_limits(
    scanner: &dyn AvScanner,
    configured: &AvLimits,
    now: UtcTimestamp,
) -> Result<EffectiveLimits, ControlError> {
    let limit = configured.effective().0;
    let depth = configured.max_recursion;
    if limit < 2 || limit + 1 > MAX_FIXTURE || !(2..=MAX_DEPTH).contains(&depth) {
        return Err(ControlError::BadRequest(
            "configured limits outside the probe range".into(),
        ));
    }
    let raw_version = scanner
        .version()
        .await
        .map_err(|e| ControlError::Unavailable(format!("clamd version: {e}")))?;
    let (clamav_version, signature_version) = parse_version(&raw_version);
    let below = probe_one(scanner, Fixture::Random { size: limit - 1 }).await?;
    let at = probe_one(scanner, Fixture::Random { size: limit }).await?;
    let above = probe_one(scanner, Fixture::Random { size: limit + 1 }).await?;
    // `depth - 1` levels = `depth - 2` layers (allowed); `depth` levels exceed.
    let rec_at = probe_one(scanner, Fixture::NestedGzip { depth: depth - 2 }).await?;
    let rec_above = probe_one(scanner, Fixture::NestedGzip { depth: depth - 1 }).await?;

    let mut observed = configured.clone();
    let mut mismatches = Vec::new();
    let size_seen = match (below, at, above) {
        (Probe::Clean, Probe::Clean, Probe::Exceeded) => None,
        (Probe::Clean, Probe::Clean, Probe::Clean) => Some((
            limit + 1,
            format!("{} bytes scanned without a limit", limit + 1),
        )),
        (Probe::Clean, Probe::Exceeded, _) => {
            Some((limit - 1, format!("limit exceeded at {limit} bytes")))
        }
        (Probe::Exceeded, _, _) => Some((0, format!("limit exceeded at {} bytes", limit - 1))),
    };
    if let Some((value, text)) = size_seen {
        for (name, field) in [
            ("stream_max_length", &mut observed.stream_max_length),
            ("max_scan_size", &mut observed.max_scan_size),
            ("max_file_size", &mut observed.max_file_size),
        ] {
            if field.0 == limit {
                *field = Bytes(value);
                mismatches.push(LimitMismatch {
                    field: name.into(),
                    configured: limit.to_string(),
                    observed: text.clone(),
                });
            }
        }
    }
    let rec_seen = match (rec_at, rec_above) {
        (Probe::Clean, Probe::Exceeded) => None,
        (Probe::Clean, Probe::Clean) => Some((
            depth + 1,
            format!(
                "{depth} recursion levels ({} gzip layers) scanned without a limit",
                depth - 1
            ),
        )),
        (Probe::Exceeded, _) => Some((
            depth - 1,
            format!(
                "limit exceeded at {} recursion levels ({} gzip layers)",
                depth - 1,
                depth - 2
            ),
        )),
    };
    if let Some((value, text)) = rec_seen {
        observed.max_recursion = value;
        mismatches.push(LimitMismatch {
            field: "max_recursion".into(),
            configured: depth.to_string(),
            observed: text,
        });
    }
    Ok(EffectiveLimits {
        configured: configured.clone(),
        observed,
        verified_at: now,
        clamav_version,
        signature_version,
        mismatches,
        provenance: Default::default(),
        supported_formats: Vec::new(),
    })
}

/// Validates fixture parameters.
pub fn validate_fixture(f: &Fixture) -> Result<(), ControlError> {
    match f {
        Fixture::Random { size } if *size == 0 || *size > MAX_FIXTURE => {
            Err(ControlError::BadRequest("fixture size out of range".into()))
        }
        Fixture::NestedGzip { depth } if *depth > MAX_DEPTH => Err(ControlError::BadRequest(
            "fixture depth out of range".into(),
        )),
        _ => Ok(()),
    }
}

/// Deterministic incompressible byte stream (SHA-256 in counter mode).
pub struct RandomFixture {
    remaining: u64,
    counter: u64,
    block: [u8; 32],
    pos: usize,
}

impl RandomFixture {
    /// Stream of `size` bytes.
    pub fn new(size: u64) -> Self {
        RandomFixture {
            remaining: size,
            counter: 0,
            block: [0; 32],
            pos: 32,
        }
    }
}

impl AsyncRead for RandomFixture {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        while buf.remaining() > 0 && self.remaining > 0 {
            if self.pos == 32 {
                let mut h = Sha256::new();
                h.update(b"vop-limits-fixture");
                h.update(self.counter.to_be_bytes());
                self.block.copy_from_slice(&h.finalize());
                self.counter += 1;
                self.pos = 0;
            }
            let n = (32 - self.pos)
                .min(buf.remaining())
                .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
            let start = self.pos;
            buf.put_slice(&self.block[start..start + n]);
            self.pos += n;
            self.remaining -= n as u64;
        }
        Poll::Ready(Ok(()))
    }
}

/// A payload wrapped in `depth` gzip layers.
pub fn nested_gzip(depth: u32, nonce: &str) -> std::io::Result<Vec<u8>> {
    let mut data = format!("vOPNsense limits probe payload {nonce}\n").into_bytes();
    for _ in 0..depth {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&data)?;
        data = enc.finish()?;
    }
    Ok(data)
}

/// A payload nonce unique within this process and across restarts (wall
/// clock plus a counter), so clamd's scan cache never knows a fixture.
pub fn probe_nonce() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("{nanos}-{seq}")
}

/// Binds the control socket (replacing a stale file) with mode 0660.
pub fn bind_control_socket(path: &Path) -> std::io::Result<UnixListener> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let l = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    }
    Ok(l)
}

/// Serves one control connection (HTTP/1.1 with keep-alive).
pub async fn serve_control_conn<S>(stream: S, backend: &dyn ControlBackend) -> std::io::Result<()>
where
    S: AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r);
    loop {
        let mut head = Vec::new();
        loop {
            let mut line = Vec::new();
            let n = (&mut r)
                .take((MAX_HEAD + 1 - head.len().min(MAX_HEAD)) as u64)
                .read_until(b'\n', &mut line)
                .await?;
            if n == 0 {
                return Ok(());
            }
            head.extend_from_slice(&line);
            if head.len() > MAX_HEAD {
                w.write_all(&Reply::error(431, "request head too large").to_bytes(true))
                    .await?;
                return Ok(());
            }
            if line == b"\r\n" || line == b"\n" {
                if head.len() == line.len() {
                    // Tolerate empty lines between requests.
                    head.clear();
                    continue;
                }
                break;
            }
        }
        let req = match HttpRequestHead::parse(&head) {
            Ok(r) => r,
            Err(e) => {
                w.write_all(&Reply::error(400, &e.to_string()).to_bytes(true))
                    .await?;
                return Ok(());
            }
        };
        if req.headers.contains("Transfer-Encoding") {
            w.write_all(&Reply::error(411, "use Content-Length").to_bytes(true))
                .await?;
            return Ok(());
        }
        let len = match req.content_length() {
            Ok(l) => l.unwrap_or(0),
            Err(e) => {
                w.write_all(&Reply::error(400, &e.to_string()).to_bytes(true))
                    .await?;
                return Ok(());
            }
        };
        if len > MAX_BODY {
            w.write_all(&Reply::error(413, "request body too large").to_bytes(true))
                .await?;
            return Ok(());
        }
        let mut body = vec![0u8; len as usize];
        r.read_exact(&mut body).await?;
        let close = req.headers.has_token("Connection", "close") || req.version == "HTTP/1.0";
        let reply = route(backend, &req.method, req.path(), &body).await;
        w.write_all(&reply.to_bytes(close)).await?;
        w.flush().await?;
        if close {
            return Ok(());
        }
    }
}

/// Accepts control connections forever.
pub async fn serve_control(listener: UnixListener, backend: Arc<dyn ControlBackend>) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let b = backend.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_control_conn(s, b.as_ref()).await {
                        tracing::debug!(error = %e, "control connection ended");
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "control accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clamd::ClamdError;
    use std::io::Read;
    use std::sync::Mutex;

    /// Scanner emulating clamd limits: `limit` bytes and `MaxRecursion
    /// depth` (the scanned object is level 1, so at most `depth - 1` gzip
    /// layers); optional failure modes.
    struct LimitScanner {
        limit: u64,
        depth: u32,
        fail: Option<ClamdVerdict>,
        scans: Mutex<u32>,
    }

    fn gzip_layers(mut d: Vec<u8>) -> u32 {
        let mut n = 0;
        while d.starts_with(&[0x1f, 0x8b]) {
            let mut out = Vec::new();
            if flate2::read::GzDecoder::new(d.as_slice())
                .read_to_end(&mut out)
                .is_err()
            {
                break;
            }
            d = out;
            n += 1;
        }
        n
    }

    #[async_trait]
    impl AvScanner for LimitScanner {
        async fn scan(
            &self,
            data: &mut (dyn AsyncRead + Send + Unpin),
        ) -> Result<ClamdVerdict, ClamdError> {
            *self.scans.lock().unwrap() += 1;
            let mut v = Vec::new();
            data.read_to_end(&mut v).await?;
            if let Some(f) = &self.fail {
                return Ok(f.clone());
            }
            if v.len() as u64 > self.limit {
                return Ok(ClamdVerdict::LimitExceeded(
                    "INSTREAM size limit exceeded".into(),
                ));
            }
            // Live ClamAV 1.5.5: a member at level `MaxRecursion` exceeds.
            if gzip_layers(v) + 1 >= self.depth {
                return Ok(ClamdVerdict::LimitExceeded(
                    "Heuristics.Limits.Exceeded.MaxRecursion".into(),
                ));
            }
            Ok(ClamdVerdict::Clean)
        }
        async fn version(&self) -> Result<String, ClamdError> {
            Ok("ClamAV 1.4.1/27500/Mon Dec  1 09:00:00 2026".into())
        }
    }

    fn scanner(limit: u64, depth: u32) -> LimitScanner {
        LimitScanner {
            limit,
            depth,
            fail: None,
            scans: Mutex::new(0),
        }
    }

    fn limits(size: u64, depth: u32) -> AvLimits {
        let mut l = AvLimits::proposal(Bytes::from_mib(64));
        l.stream_max_length = Bytes(size);
        l.max_scan_size = Bytes(size);
        l.max_file_size = Bytes(size * 2);
        l.max_recursion = depth;
        l
    }

    #[tokio::test]
    async fn limits_probe_verifies_and_reports_mismatches() {
        let now = UtcTimestamp(5);
        let ok = probe_limits(&scanner(5000, 16), &limits(5000, 16), now)
            .await
            .unwrap();
        assert!(ok.verified(), "{:?}", ok.mismatches);
        assert_eq!(
            (ok.clamav_version.as_str(), ok.signature_version.as_str()),
            ("1.4.1", "27500")
        );
        assert_eq!(ok.verified_at, now);
        // clamd enforces less than configured.
        let low = probe_limits(&scanner(4999, 16), &limits(5000, 16), now)
            .await
            .unwrap();
        assert!(!low.verified());
        assert_eq!(low.observed.stream_max_length, Bytes(4999));
        assert_eq!(
            low.observed.max_file_size,
            Bytes(10_000),
            "non-binding field untouched"
        );
        assert_eq!(low.mismatches.len(), 2);
        let lower = probe_limits(&scanner(100, 16), &limits(5000, 16), now)
            .await
            .unwrap();
        assert_eq!(lower.observed.max_scan_size, Bytes(0));
        // clamd does not enforce the configured limit; recursion deviates.
        let high = probe_limits(&scanner(1 << 20, 20), &limits(5000, 16), now)
            .await
            .unwrap();
        assert_eq!(high.observed.stream_max_length, Bytes(5001));
        assert_eq!(high.observed.max_recursion, 17);
        assert!(high.mismatches.iter().any(|m| m.field == "max_recursion"));
        let shallow = probe_limits(&scanner(5000, 10), &limits(5000, 16), now)
            .await
            .unwrap();
        assert_eq!(shallow.observed.max_recursion, 15);
        // Errors.
        let mut bad = scanner(5000, 16);
        bad.fail = Some(ClamdVerdict::Error("Can't allocate memory".into()));
        assert!(matches!(
            probe_limits(&bad, &limits(5000, 16), now).await,
            Err(ControlError::Unavailable(_))
        ));
        bad.fail = Some(ClamdVerdict::Found("Eicar".into()));
        assert!(matches!(
            probe_limits(&bad, &limits(5000, 16), now).await,
            Err(ControlError::Unavailable(_))
        ));
        assert!(matches!(
            probe_limits(&scanner(5000, 16), &limits(1, 16), now).await,
            Err(ControlError::BadRequest(_))
        ));
        assert!(matches!(
            probe_limits(&scanner(5000, 16), &limits(5000, 0), now).await,
            Err(ControlError::BadRequest(_))
        ));
    }

    /// The recursion boundary (measured on live ClamAV 1.5.5):
    /// `N - 1` levels (`N - 2` gzip layers) scan clean, `N` levels exceed.
    #[tokio::test]
    async fn recursion_boundary_is_n_minus_one_levels_allowed_n_exceeded() {
        let now = UtcTimestamp(1);
        for n in [2u32, 3, 16, 17] {
            let s = scanner(5000, n);
            let at = scan_fixture(&s, &Fixture::NestedGzip { depth: n - 2 })
                .await
                .unwrap();
            assert_eq!(at.verdict, "clean", "{} levels", n - 1);
            let above = scan_fixture(&s, &Fixture::NestedGzip { depth: n - 1 })
                .await
                .unwrap();
            assert_eq!(above.verdict, "limit_exceeded", "{n} levels");
            let r = probe_limits(&s, &limits(5000, n), now).await.unwrap();
            assert!(r.verified(), "{n}: {:?}", r.mismatches);
        }
        // The live 26.7 case: configured 16, clamd scans 15 levels.
        let live = probe_limits(&scanner(5000, 16), &limits(5000, 16), now)
            .await
            .unwrap();
        assert!(live.mismatches.iter().all(|m| m.field != "max_recursion"));
        // clamd allowing one level less is reported with the levels seen.
        let less = probe_limits(&scanner(5000, 15), &limits(5000, 16), now)
            .await
            .unwrap();
        assert_eq!(less.observed.max_recursion, 15);
        let m = less
            .mismatches
            .iter()
            .find(|m| m.field == "max_recursion")
            .unwrap();
        assert_eq!(
            m.observed,
            "limit exceeded at 15 recursion levels (14 gzip layers)"
        );
        let more = probe_limits(&scanner(5000, 17), &limits(5000, 16), now)
            .await
            .unwrap();
        assert_eq!(more.observed.max_recursion, 17);
        assert!(
            more.mismatches
                .iter()
                .any(|m| m.observed
                    == "16 recursion levels (15 gzip layers) scanned without a limit")
        );
        assert!(matches!(
            probe_limits(&scanner(5000, 16), &limits(5000, MAX_DEPTH + 1), now).await,
            Err(ControlError::BadRequest(_))
        ));
        // MaxRecursion 1 has no completely scanned level to probe.
        assert!(matches!(
            probe_limits(&scanner(5000, 16), &limits(5000, 1), now).await,
            Err(ControlError::BadRequest(_))
        ));
    }

    struct Fake(LimitScanner);

    #[async_trait]
    impl ControlBackend for Fake {
        fn reload(&self) -> ReloadReport {
            ReloadReport {
                ok: false,
                errors: vec!["bad policy".into()],
                ..ReloadReport::default()
            }
        }
        async fn status(&self) -> serde_json::Value {
            serde_json::json!({"mode":"ids"})
        }
        async fn scan_fixture(&self, f: &Fixture) -> Result<ScanResult, ControlError> {
            scan_fixture(&self.0, f).await
        }
        async fn limits_probe(&self) -> Result<EffectiveLimits, ControlError> {
            probe_limits(&self.0, &limits(5000, 16), UtcTimestamp(1)).await
        }
        fn quarantine_list(&self) -> QuarantineList {
            QuarantineList {
                items: vec![],
                used: Bytes(0),
                quota: Bytes(1),
            }
        }
        async fn quarantine_reinspect(
            &self,
            _id: QuarantineId,
        ) -> Result<QuarantineItem, ControlError> {
            Err(ControlError::NotFound("x".into()))
        }
        fn quarantine_delete(&self, _id: QuarantineId) -> Result<(), ControlError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn routes() {
        let f = Fake(scanner(5000, 16));
        let id = QuarantineId::new();
        let r = route(&f, "GET", "/v1/status", b"").await;
        assert_eq!(r.status, 200);
        let r = route(&f, "POST", "/v1/limits/probe", b"").await;
        let e: EffectiveLimits = serde_json::from_slice(&r.body).unwrap();
        assert!(e.verified());
        let r = route(
            &f,
            "POST",
            "/v1/scan-fixture",
            br#"{"kind":"random","size":100}"#,
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<ScanResult>(&r.body).unwrap().bytes,
            100
        );
        assert_eq!(
            route(
                &f,
                "POST",
                "/v1/scan-fixture",
                br#"{"kind":"random","size":0}"#
            )
            .await
            .status,
            400
        );
        assert_eq!(
            route(&f, "POST", "/v1/scan-fixture", b"{").await.status,
            400
        );
        assert_eq!(route(&f, "GET", "/v1/quarantine", b"").await.status, 200);
        assert_eq!(
            route(&f, "POST", &format!("/v1/quarantine/{id}/reinspect"), b"")
                .await
                .status,
            404
        );
        assert_eq!(
            route(&f, "POST", "/v1/quarantine/../reinspect", b"")
                .await
                .status,
            400
        );
        let d = route(&f, "DELETE", &format!("/v1/quarantine/{id}"), b"").await;
        assert_eq!((d.status, d.body.len()), (204, 0));
        assert_eq!(route(&f, "PUT", "/v1/quarantine", b"").await.status, 405);
        assert_eq!(
            route(&f, "GET", &format!("/v1/quarantine/{id}"), b"")
                .await
                .status,
            405
        );
        assert_eq!(route(&f, "GET", "/v2/x", b"").await.status, 404);
        let r = route(&f, "POST", "/v1/reload", b"").await;
        assert_eq!(r.status, 200);
        let rep: ReloadReport = serde_json::from_slice(&r.body).unwrap();
        assert_eq!((rep.ok, rep.errors.len()), (false, 1));
        assert_eq!(route(&f, "GET", "/v1/reload", b"").await.status, 405);
        assert_eq!(ControlError::Conflict("x".into()).status(), 409);
        assert_eq!(ControlError::Unavailable("x".into()).status(), 503);
        assert!(
            String::from_utf8(Reply::error(503, "x").to_bytes(true))
                .unwrap()
                .contains("Connection: close")
        );
        assert!(
            String::from_utf8(Reply::error(599, "x").to_bytes(false))
                .unwrap()
                .starts_with("HTTP/1.1 599 Internal")
        );
    }

    #[test]
    fn fixtures() {
        assert!(
            validate_fixture(&Fixture::Random {
                size: MAX_FIXTURE + 1
            })
            .is_err()
        );
        assert!(
            validate_fixture(&Fixture::NestedGzip {
                depth: MAX_DEPTH + 1
            })
            .is_err()
        );
        assert!(validate_fixture(&Fixture::NestedGzip { depth: 2 }).is_ok());
        assert!(validate_fixture(&Fixture::NestedGzip { depth: 0 }).is_ok());
        assert_eq!(gzip_layers(nested_gzip(0, "n").unwrap()), 0);
        assert_eq!(gzip_layers(nested_gzip(3, "n").unwrap()), 3);
        // Unique payloads: clamd's scan cache must never answer a fixture.
        let (a, b) = (probe_nonce(), probe_nonce());
        assert_ne!(a, b);
        assert_ne!(nested_gzip(0, &a).unwrap(), nested_gzip(0, &b).unwrap());
        for v in [
            ClamdVerdict::Found("x".into()),
            ClamdVerdict::LimitExceeded("y".into()),
            ClamdVerdict::Error("z".into()),
        ] {
            assert!(ScanResult::from_verdict(&v, 1).detail.is_some());
        }
    }

    #[tokio::test]
    async fn random_fixture_is_incompressible_and_sized() {
        let mut r = RandomFixture::new(10_000);
        let mut v = Vec::new();
        r.read_to_end(&mut v).await.unwrap();
        assert_eq!(v.len(), 10_000);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(&v).unwrap();
        assert!(enc.finish().unwrap().len() > 9_900);
    }

    async fn exchange(raw: &[u8]) -> String {
        let (srv, mut cli) = tokio::io::duplex(1 << 20);
        let f = Fake(scanner(5000, 16));
        let task = tokio::spawn(async move { serve_control_conn(srv, &f).await });
        cli.write_all(raw).await.unwrap();
        cli.shutdown().await.unwrap();
        let mut out = String::new();
        cli.read_to_string(&mut out).await.unwrap();
        task.await.unwrap().unwrap();
        out
    }

    #[tokio::test]
    async fn http_connection_handling() {
        // Keep-alive: two requests, then EOF.
        let out = exchange(b"GET /v1/status HTTP/1.1\r\nHost: icapd\r\n\r\n\r\nGET /v1/quarantine HTTP/1.1\r\nHost: icapd\r\n\r\n").await;
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 2);
        let out = exchange(b"POST /v1/scan-fixture HTTP/1.1\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"kind\":\"random\",\"size\":10}GET /v1/status HTTP/1.1\r\n\r\n").await;
        assert_eq!(
            out.matches("HTTP/1.1 200 OK").count(),
            1,
            "closed after Connection: close"
        );
        assert!(out.contains("\"bytes\":10"));
        assert!(
            exchange(b"GARBAGE\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 400")
        );
        assert!(
            exchange(b"POST /v1/x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 411")
        );
        assert!(
            exchange(b"POST /v1/x HTTP/1.1\r\nContent-Length: x\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 400")
        );
        assert!(
            exchange(b"POST /v1/x HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n")
                .await
                .starts_with("HTTP/1.1 413")
        );
        let mut big = b"GET /v1/status HTTP/1.1\r\nX: ".to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_HEAD + 10));
        big.extend_from_slice(b"\r\n\r\n");
        assert!(exchange(&big).await.starts_with("HTTP/1.1 431"));
        assert_eq!(exchange(b"").await, "");
    }

    #[tokio::test]
    async fn socket_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("run/icapd-control.sock");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"stale").unwrap();
        let l = bind_control_socket(&p).unwrap();
        tokio::spawn(serve_control(l, Arc::new(Fake(scanner(5000, 16)))));
        let mut s = tokio::net::UnixStream::connect(&p).await.unwrap();
        s.write_all(b"GET /v1/status HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.ends_with("{\"mode\":\"ids\"}"));
    }
}
