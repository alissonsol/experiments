//! Requirements: TEST-P02, TEST-P03, TEST-P04, TEST-P05, QUAL-002, QUAL-003, CACHE-001,
//! CACHE-002, CACHE-003, CACHE-004, AV-001
//!
//! HTTP application of the controlled origin: deterministic objects with
//! strong validators and range support, hashes for client verification,
//! chunked and slow-drip bodies, Cache-Control/cookie/signed-URL/Vary
//! variants, changeable validators, the antivirus test file, and the
//! administrative request-log endpoints.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures::{Stream, StreamExt, stream};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::macros::{datetime, format_description};

use crate::content::{self, DEFAULT_CHUNK, object_chunks};
use crate::eicar;
use crate::log::{EntryHandle, LogQuery, RequestHead, RequestLog};
use crate::range::{self, RangeOutcome};

/// Default `Cache-Control` of `/obj` responses: publicly cacheable.
pub const DEFAULT_OBJECT_CACHE_CONTROL: &str = "public, max-age=86400";
/// Fixed `Last-Modified` of deterministic objects.
pub const OBJECT_LAST_MODIFIED: OffsetDateTime = datetime!(2026-01-01 00:00:00 UTC);
/// Header carrying the optional administrative token.
pub const ADMIN_TOKEN_HEADER: &str = "x-vop-admin-token";
/// Largest body served by the small-variant endpoints (`/cookie`, `/signed`).
pub const MAX_VARIANT_SIZE: u64 = 1 << 30;
/// Default drip rate in bytes per second.
pub const DEFAULT_DRIP_RATE: u64 = 1024;
const HASH_CACHE_LIMIT: usize = 65_536;

/// Application configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    /// Token required in `x-vop-admin-token` for `/admin/*`, if set.
    pub admin_token: Option<String>,
    /// `Cache-Control` used for `/obj` and `/chunked`.
    pub object_cache_control: String,
    /// Maximum retained log entries.
    pub log_capacity: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            admin_token: None,
            object_cache_control: DEFAULT_OBJECT_CACHE_CONTROL.to_owned(),
            log_capacity: crate::log::DEFAULT_CAPACITY,
        }
    }
}

/// Per-connection facts inserted as a request extension by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnInfo {
    /// Peer address.
    pub remote: Option<SocketAddr>,
    /// `"http"` or `"https"`.
    pub scheme: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatorState {
    version: u64,
    last_modified: OffsetDateTime,
}

/// Current validator of a `/validators` resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfo {
    /// Resource name.
    pub name: String,
    /// Version (starts at 1, incremented by `/admin/bump`).
    pub version: u64,
    /// Strong entity tag.
    pub etag: String,
    /// HTTP-date of the last modification.
    pub last_modified: String,
}

/// Single-flight slot for one object digest.
type HashCell = Arc<tokio::sync::OnceCell<String>>;

/// Shared application state.
#[derive(Debug)]
pub struct AppState {
    config: AppConfig,
    log: Arc<RequestLog>,
    hashes: Mutex<HashMap<(u64, String), HashCell>>,
    validators: Mutex<HashMap<String, ValidatorState>>,
    boot: OffsetDateTime,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn truncate_to_seconds(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0).unwrap_or(t)
}

impl AppState {
    /// Creates the state.
    pub fn new(config: AppConfig) -> Self {
        let log = Arc::new(RequestLog::new(config.log_capacity));
        Self {
            config,
            log,
            hashes: Mutex::new(HashMap::new()),
            validators: Mutex::new(HashMap::new()),
            boot: truncate_to_seconds(OffsetDateTime::now_utc()),
        }
    }

    /// The request log.
    pub fn log(&self) -> &Arc<RequestLog> {
        &self.log
    }

    /// SHA-256 hex of object `(size, seed)`, computed off the async runtime
    /// and cached. Concurrent requests for the same object (for example the
    /// `/obj` download and the client's parallel `/hash` lookup) share one
    /// computation.
    ///
    /// `/obj` needs the digest for its strong `ETag` before the first body
    /// byte, so the first request for a very large object waits for one full
    /// pass over its bytes (roughly 1 s per GiB); `/hash` or an earlier
    /// request precomputes it.
    pub async fn object_hash(&self, size: u64, seed: &str) -> Result<String, AppError> {
        let cell = {
            let mut map = lock(&self.hashes);
            let key = (size, seed.to_owned());
            if !map.contains_key(&key) && map.len() >= HASH_CACHE_LIMIT {
                // In-flight computations keep their cells alive through the
                // waiters' handles; only the cache is dropped.
                map.clear();
            }
            Arc::clone(map.entry(key).or_default())
        };
        let owned = seed.to_owned();
        cell.get_or_try_init(|| async move {
            tokio::task::spawn_blocking(move || content::object_sha256_hex(size, &owned))
                .await
                .map_err(|e| AppError::Internal(format!("hash task failed: {e}")))
        })
        .await
        .cloned()
    }

    fn validator(&self, name: &str) -> ValidatorInfo {
        let mut map = lock(&self.validators);
        let state = map.entry(name.to_owned()).or_insert(ValidatorState {
            version: 1,
            last_modified: self.boot,
        });
        info(name, state)
    }

    /// Changes the validators of `/validators/<name>`.
    pub fn bump(&self, name: &str) -> ValidatorInfo {
        let mut map = lock(&self.validators);
        let state = map.entry(name.to_owned()).or_insert(ValidatorState {
            version: 1,
            last_modified: self.boot,
        });
        state.version += 1;
        let now = truncate_to_seconds(OffsetDateTime::now_utc());
        state.last_modified = now.max(state.last_modified + time::Duration::seconds(1));
        info(name, state)
    }

    /// Clears the log and validator state.
    pub fn reset(&self) {
        self.log.reset();
        lock(&self.validators).clear();
    }
}

fn info(name: &str, state: &ValidatorState) -> ValidatorInfo {
    ValidatorInfo {
        name: name.to_owned(),
        version: state.version,
        etag: format!("\"{name}-v{}\"", state.version),
        last_modified: http_date(state.last_modified),
    }
}

/// Handler errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppError {
    /// Malformed request.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// Missing or wrong admin token.
    #[error("unauthorized")]
    Unauthorized,
    /// Signed URL without signature.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// Internal failure.
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<content::ContentError> for AppError {
    fn from(e: content::ContentError) -> Self {
        Self::BadRequest(e.to_string())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let mut resp = (status, format!("{self}\n")).into_response();
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }
}

/// Formats an IMF-fixdate HTTP-date.
pub fn http_date(t: OffsetDateTime) -> String {
    let fmt = format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    t.to_offset(time::UtcOffset::UTC)
        .format(&fmt)
        .unwrap_or_default()
}

/// Parses an IMF-fixdate HTTP-date; other formats yield `None`.
pub fn parse_http_date(s: &str) -> Option<OffsetDateTime> {
    let fmt = format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    time::PrimitiveDateTime::parse(s.trim(), &fmt)
        .ok()
        .map(|p| p.assume_utc())
}

fn opaque(tag: &str) -> &str {
    let t = tag.trim();
    t.strip_prefix("W/").unwrap_or(t)
}

/// Weak comparison of an `If-None-Match` list against `etag`.
pub fn if_none_match_matches(list: &str, etag: &str) -> bool {
    list.trim() == "*" || list.split(',').any(|t| opaque(t) == opaque(etag))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Whether a request with these headers receives 304 for the given validators.
fn not_modified(headers: &HeaderMap, etag: &str, last_modified: OffsetDateTime) -> bool {
    if let Some(inm) = header_str(headers, &header::IF_NONE_MATCH) {
        return if_none_match_matches(inm, etag);
    }
    header_str(headers, &header::IF_MODIFIED_SINCE)
        .and_then(parse_http_date)
        .is_some_and(|ims| last_modified <= ims)
}

/// Whether `If-Range` (if any) allows honoring `Range`.
fn if_range_allows(headers: &HeaderMap, etag: &str, last_modified: OffsetDateTime) -> bool {
    match header_str(headers, &header::IF_RANGE) {
        None => true,
        Some(v) => {
            let v = v.trim();
            if v.starts_with('"') {
                v == etag
            } else if v.starts_with("W/") {
                false
            } else {
                parse_http_date(v) == Some(last_modified)
            }
        }
    }
}

type ChunkStream = Pin<Box<dyn Stream<Item = Result<Bytes, Infallible>> + Send>>;

fn object_stream(seed: &str, start: u64, end_exclusive: u64) -> ChunkStream {
    Box::pin(stream::iter(
        object_chunks(seed, start, end_exclusive, DEFAULT_CHUNK).map(Ok),
    ))
}

fn hv(s: &str) -> Result<HeaderValue, AppError> {
    HeaderValue::from_str(s)
        .map_err(|_| AppError::BadRequest(format!("invalid header value {s:?}")))
}

/// Describes a deterministic body served with validators.
struct ObjectSpec<'a> {
    size: u64,
    seed: &'a str,
    cache_control: &'a str,
    last_modified: OffsetDateTime,
}

async fn object_response(
    state: &AppState,
    spec: ObjectSpec<'_>,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let hash = state.object_hash(spec.size, spec.seed).await?;
    let etag = format!("\"{hash}\"");
    let mut base = HeaderMap::new();
    base.insert(header::ETAG, hv(&etag)?);
    base.insert(header::LAST_MODIFIED, hv(&http_date(spec.last_modified))?);
    base.insert(header::CACHE_CONTROL, hv(spec.cache_control)?);
    base.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));

    if not_modified(headers, &etag, spec.last_modified) {
        return Ok((StatusCode::NOT_MODIFIED, base, Body::empty()).into_response());
    }

    let range_header = header_str(headers, &header::RANGE)
        .filter(|_| if_range_allows(headers, &etag, spec.last_modified));
    let octet = "application/octet-stream";
    match range::evaluate(range_header, spec.size) {
        RangeOutcome::Full => {
            base.insert(header::CONTENT_TYPE, HeaderValue::from_static(octet));
            base.insert(header::CONTENT_LENGTH, HeaderValue::from(spec.size));
            let body = Body::from_stream(object_stream(spec.seed, 0, spec.size));
            Ok((StatusCode::OK, base, body).into_response())
        }
        RangeOutcome::Unsatisfiable => {
            base.insert(
                header::CONTENT_RANGE,
                hv(&format!("bytes */{}", spec.size))?,
            );
            Ok((StatusCode::RANGE_NOT_SATISFIABLE, base, Body::empty()).into_response())
        }
        RangeOutcome::Partial(ranges) if ranges.len() == 1 => {
            let r = ranges[0];
            base.insert(header::CONTENT_TYPE, HeaderValue::from_static(octet));
            base.insert(header::CONTENT_RANGE, hv(&r.content_range(spec.size))?);
            base.insert(header::CONTENT_LENGTH, HeaderValue::from(r.len()));
            let body = Body::from_stream(object_stream(spec.seed, r.start, r.end + 1));
            Ok((StatusCode::PARTIAL_CONTENT, base, body).into_response())
        }
        RangeOutcome::Partial(ranges) => {
            let boundary = format!("vop-origin-{}", uuid::Uuid::new_v4().simple());
            let layout = range::multipart_layout(&ranges, spec.size, &boundary, octet);
            base.insert(
                header::CONTENT_TYPE,
                hv(&format!("multipart/byteranges; boundary={boundary}"))?,
            );
            base.insert(header::CONTENT_LENGTH, HeaderValue::from(layout.total_len));
            let seed = spec.seed.to_owned();
            let parts: Vec<ChunkStream> = layout
                .parts
                .into_iter()
                .flat_map(|part| {
                    let head: ChunkStream =
                        Box::pin(stream::once(async move { Ok(Bytes::from(part.header)) }));
                    [
                        head,
                        object_stream(&seed, part.range.start, part.range.end + 1),
                    ]
                })
                .chain(std::iter::once::<ChunkStream>(Box::pin(stream::once(
                    async move { Ok(Bytes::from(layout.trailer)) },
                ))))
                .collect();
            let body = Body::from_stream(stream::iter(parts).flatten());
            Ok((StatusCode::PARTIAL_CONTENT, base, body).into_response())
        }
    }
}

fn parse_obj(size: &str, seed: &str) -> Result<u64, AppError> {
    let size = content::parse_size(size)?;
    content::validate_seed(seed)?;
    Ok(size)
}

async fn obj(
    State(state): State<Arc<AppState>>,
    Path((size, seed)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let size = parse_obj(&size, &seed)?;
    let spec = ObjectSpec {
        size,
        seed: &seed,
        cache_control: &state.config.object_cache_control,
        last_modified: OBJECT_LAST_MODIFIED,
    };
    object_response(&state, spec, &headers).await
}

#[derive(Debug, Deserialize)]
struct FormatQuery {
    format: Option<String>,
}

/// JSON form of `/hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashInfo {
    /// Object size in bytes.
    pub size: u64,
    /// Object seed.
    pub seed: String,
    /// Lower-case hex SHA-256 of the complete object.
    pub sha256: String,
}

async fn hash(
    State(state): State<Arc<AppState>>,
    Path((size, seed)): Path<(String, String)>,
    Query(q): Query<FormatQuery>,
) -> Result<Response, AppError> {
    let size = parse_obj(&size, &seed)?;
    let sha256 = state.object_hash(size, &seed).await?;
    let mut resp = if q.format.as_deref() == Some("json") {
        Json(HashInfo { size, seed, sha256 }).into_response()
    } else {
        sha256.into_response()
    };
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn chunked(
    State(state): State<Arc<AppState>>,
    Path((size, seed)): Path<(String, String)>,
) -> Result<Response, AppError> {
    let size = parse_obj(&size, &seed)?;
    let etag = format!("\"{}\"", state.object_hash(size, &seed).await?);
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        ),
        (header::ETAG, hv(&etag)?),
        (
            header::CACHE_CONTROL,
            hv(&state.config.object_cache_control)?,
        ),
    ];
    Ok((headers, Body::from_stream(object_stream(&seed, 0, size))).into_response())
}

#[derive(Debug, Deserialize)]
struct DripQuery {
    rate: Option<u64>,
}

/// Chunk size and inter-chunk delay for a drip rate in bytes per second.
pub fn drip_plan(rate: u64) -> (usize, Duration) {
    let rate = rate.max(1);
    let chunk = (rate / 10).clamp(1, 65_536);
    (
        usize::try_from(chunk).unwrap_or(65_536),
        Duration::from_secs_f64(chunk as f64 / rate as f64),
    )
}

async fn drip(
    Path((size, seed)): Path<(String, String)>,
    Query(q): Query<DripQuery>,
) -> Result<Response, AppError> {
    let size = parse_obj(&size, &seed)?;
    let rate = q.rate.unwrap_or(DEFAULT_DRIP_RATE);
    if rate == 0 || rate > 1_000_000_000 {
        return Err(AppError::BadRequest(
            "rate must be 1..=1000000000 bytes/s".into(),
        ));
    }
    let (chunk, delay) = drip_plan(rate);
    let key = content::ObjectKey::new(&seed);
    let body = stream::unfold((0u64, true), move |(pos, first)| async move {
        if pos >= size {
            return None;
        }
        if !first {
            tokio::time::sleep(delay).await;
        }
        let len = usize::try_from((size - pos).min(chunk as u64)).unwrap_or(chunk);
        Some((
            Ok::<_, Infallible>(key.bytes(pos, len)),
            (pos + len as u64, false),
        ))
    });
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        ),
        (header::CONTENT_LENGTH, HeaderValue::from(size)),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
    ];
    Ok((headers, Body::from_stream(body)).into_response())
}

#[derive(Debug, Deserialize)]
struct SeedQuery {
    seed: Option<String>,
}

/// Validates a Cache-Control directive supplied in a URL.
pub fn validate_directive(d: &str) -> Result<(), AppError> {
    static DIRECTIVES: Lazy<Option<Regex>> =
        Lazy::new(|| Regex::new(r#"^[A-Za-z0-9=, \-_"]{1,256}$"#).ok());
    let ok = !d.trim().is_empty() && DIRECTIVES.as_ref().is_some_and(|re| re.is_match(d));
    if ok {
        Ok(())
    } else {
        Err(AppError::BadRequest(format!(
            "invalid Cache-Control directive {d:?}"
        )))
    }
}

async fn cc(
    State(state): State<Arc<AppState>>,
    Path((directive, size)): Path<(String, String)>,
    Query(q): Query<SeedQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    validate_directive(&directive)?;
    let seed = q.seed.unwrap_or_else(|| "cc".to_owned());
    let size = parse_obj(&size, &seed)?;
    let spec = ObjectSpec {
        size,
        seed: &seed,
        cache_control: &directive,
        last_modified: OBJECT_LAST_MODIFIED,
    };
    object_response(&state, spec, &headers).await
}

fn variant_size(q: &HashMap<String, String>) -> Result<u64, AppError> {
    let size = match q.get("size") {
        Some(s) => content::parse_size(s)?,
        None => 1024,
    };
    if size > MAX_VARIANT_SIZE {
        return Err(AppError::BadRequest(format!("size {size} too large")));
    }
    Ok(size)
}

async fn cookie(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let size = variant_size(&q)?;
    let spec = ObjectSpec {
        size,
        seed: "cookie",
        cache_control: "public, max-age=3600",
        last_modified: OBJECT_LAST_MODIFIED,
    };
    let mut resp = object_response(&state, spec, &headers).await?;
    let value = format!(
        "vop_session={}; Path=/; HttpOnly",
        uuid::Uuid::new_v4().simple()
    );
    resp.headers_mut().insert(header::SET_COOKIE, hv(&value)?);
    Ok(resp)
}

async fn signed(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let present = q.get("X-Amz-Signature").is_some_and(|s| !s.is_empty());
    if !present {
        return Err(AppError::Forbidden("missing X-Amz-Signature".into()));
    }
    let size = variant_size(&q)?;
    let spec = ObjectSpec {
        size,
        seed: "signed",
        cache_control: "public, max-age=3600",
        last_modified: OBJECT_LAST_MODIFIED,
    };
    object_response(&state, spec, &headers).await
}

async fn vary(Path(name): Path<String>, headers: HeaderMap) -> Result<Response, AppError> {
    let name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| AppError::BadRequest(format!("invalid header name {name:?}")))?;
    let value = headers
        .get(&name)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    let body = format!("vary {name}: {value}\n");
    let etag = format!("\"{}\"", hex::encode(Sha256::digest(body.as_bytes())));
    let mut out = HeaderMap::new();
    out.insert(header::VARY, hv(name.as_str())?);
    out.insert(header::ETAG, hv(&etag)?);
    out.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    out.insert(header::LAST_MODIFIED, hv(&http_date(OBJECT_LAST_MODIFIED))?);
    if not_modified(&headers, &etag, OBJECT_LAST_MODIFIED) {
        return Ok((StatusCode::NOT_MODIFIED, out).into_response());
    }
    out.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    Ok((out, body).into_response())
}

async fn validators_named(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    content::validate_seed(&name)?;
    let info = state.validator(&name);
    let lm = parse_http_date(&info.last_modified)
        .ok_or_else(|| AppError::Internal("bad stored date".into()))?;
    let mut out = HeaderMap::new();
    out.insert(header::ETAG, hv(&info.etag)?);
    out.insert(header::LAST_MODIFIED, hv(&info.last_modified)?);
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if not_modified(&headers, &info.etag, lm) {
        return Ok((StatusCode::NOT_MODIFIED, out).into_response());
    }
    out.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let body = format!("validators {} version {}\n", info.name, info.version);
    Ok((out, body).into_response())
}

async fn validators_default(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    validators_named(state, Path("default".to_owned()), headers).await
}

/// Largest marker number accepted by `/marker/<n>` (single digit, so no
/// marker is a prefix of another; one rule per marker in `vop-test.rules`).
pub const MAX_MARKER: u32 = 9;
/// Largest request body accepted by `/upload`.
pub const MAX_UPLOAD: u64 = 1 << 30;

/// Response-body test marker matched by `tests/fixtures/suricata/vop-test.rules`.
pub fn response_marker(n: u32) -> String {
    format!("VOPNSENSE-TEST-RESP-{n}")
}

async fn marker(
    Path(n): Path<u32>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if n == 0 || n > MAX_MARKER {
        return Err(AppError::BadRequest(format!(
            "marker must be 1..={MAX_MARKER}"
        )));
    }
    let size = variant_size(&q)?;
    let mut body = format!("{}\n", response_marker(n)).into_bytes();
    let seed = format!("marker-{n}");
    let pad = usize::try_from(size.saturating_sub(body.len() as u64)).unwrap_or(0);
    body.extend_from_slice(&content::ObjectKey::new(&seed).bytes(0, pad));
    let etag = format!("\"{}\"", hex::encode(Sha256::digest(&body)));
    let mut out = HeaderMap::new();
    out.insert(header::ETAG, hv(&etag)?);
    out.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    out.insert(header::LAST_MODIFIED, hv(&http_date(OBJECT_LAST_MODIFIED))?);
    if not_modified(&headers, &etag, OBJECT_LAST_MODIFIED) {
        return Ok((StatusCode::NOT_MODIFIED, out).into_response());
    }
    out.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok((out, body).into_response())
}

/// Response of `/upload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadInfo {
    /// Request body bytes received.
    pub bytes: u64,
    /// SHA-256 hex of the request body.
    pub sha256: String,
}

async fn upload(body: Body) -> Result<Response, AppError> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut data = body.into_data_stream();
    while let Some(chunk) = data.next().await {
        let chunk = chunk.map_err(|e| AppError::BadRequest(format!("request body: {e}")))?;
        total += chunk.len() as u64;
        if total > MAX_UPLOAD {
            return Err(AppError::BadRequest(format!(
                "upload exceeds {MAX_UPLOAD} bytes"
            )));
        }
        hasher.update(&chunk);
    }
    let info = UploadInfo {
        bytes: total,
        sha256: hex::encode(hasher.finalize()),
    };
    let mut resp = Json(info).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn eicar_handler() -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"eicar.com.txt\"",
        ),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (headers, eicar::eicar_bytes()).into_response()
}

/// Compares two secrets in time independent of where they differ: both are
/// hashed to fixed-length digests, which are compared without early exit.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let (da, db) = (Sha256::digest(a), Sha256::digest(b));
    let diff = da
        .iter()
        .zip(db.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

fn check_admin(state: &AppState, headers: &HeaderMap) -> Result<(), AppError> {
    match &state.config.admin_token {
        None => Ok(()),
        Some(token) => {
            let given = headers
                .get(ADMIN_TOKEN_HEADER)
                .map(|v| v.as_bytes())
                .unwrap_or_default();
            if constant_time_eq(given, token.as_bytes()) {
                Ok(())
            } else {
                Err(AppError::Unauthorized)
            }
        }
    }
}

async fn admin_log(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LogQuery>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    check_admin(&state, &headers)?;
    let mut resp = Json(state.log.query(&q)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

/// Response of `/admin/stats`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogStats {
    /// Id of the newest log entry (0 if none since start or reset); pass it as
    /// `since` to `/admin/log` to see only later requests.
    pub last_id: u64,
    /// Number of retained entries.
    pub entries: usize,
}

async fn admin_stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    check_admin(&state, &headers)?;
    let stats = LogStats {
        last_id: state.log.last_id(),
        entries: state.log.len(),
    };
    let mut resp = Json(stats).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn admin_reset(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<StatusCode, AppError> {
    check_admin(&state, &headers)?;
    state.reset();
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_bump_named(
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ValidatorInfo>, AppError> {
    check_admin(&state, &headers)?;
    content::validate_seed(&name)?;
    Ok(Json(state.bump(&name)))
}

async fn admin_bump_default(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<ValidatorInfo>, AppError> {
    admin_bump_named(state, Path("default".to_owned()), headers).await
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found\n").into_response()
}

fn opt_header(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
}

fn request_head(req: &Request) -> RequestHead {
    let conn = req.extensions().get::<ConnInfo>().copied();
    let h = req.headers();
    RequestHead {
        remote: conn.and_then(|c| c.remote).map(|a| a.to_string()),
        scheme: conn.map_or("http", |c| c.scheme).to_owned(),
        http_version: format!("{:?}", req.version()),
        method: req.method().to_string(),
        path: req.uri().path().to_owned(),
        query: req.uri().query().map(str::to_owned),
        range: opt_header(h, header::RANGE),
        if_range: opt_header(h, header::IF_RANGE),
        if_none_match: opt_header(h, header::IF_NONE_MATCH),
        if_modified_since: opt_header(h, header::IF_MODIFIED_SINCE),
        has_cookie: h.contains_key(header::COOKIE),
        user_agent: opt_header(h, header::USER_AGENT),
        via: opt_header(h, header::VIA),
        x_forwarded_for: opt_header(h, HeaderName::from_static("x-forwarded-for")),
    }
}

/// Response body wrapper that counts bytes handed to the connection. A body
/// with a declared length is complete once that many bytes were handed over
/// (hyper stops polling at that point); others complete at end of stream.
struct CountingBody {
    inner: Body,
    entry: Arc<EntryHandle>,
    declared: Option<u64>,
    sent: u64,
}

impl HttpBody for CountingBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let n = data.len() as u64;
                    self.entry.add_bytes(n);
                    self.sent += n;
                }
                if self.inner.is_end_stream() || self.declared.is_some_and(|d| self.sent >= d) {
                    self.entry.complete();
                }
            }
            Poll::Ready(Some(Err(_))) => self.entry.abort(),
            Poll::Ready(None) => self.entry.complete(),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for CountingBody {
    fn drop(&mut self) {
        self.entry.abort();
    }
}

async fn log_layer(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if req.uri().path().starts_with("/admin/") {
        return next.run(req).await;
    }
    let head = request_head(&req);
    let is_head = req.method() == Method::HEAD;
    let mut resp = next.run(req).await;
    let hint = resp.body().size_hint().exact();
    let declared = resp
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let declared = match (declared, hint) {
        (Some(d), _) => Some(d),
        (None, Some(h)) if !is_head => {
            resp.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from(h));
            Some(h)
        }
        _ => None,
    };
    let entry = state.log.record(head, resp.status().as_u16(), declared);
    if is_head || resp.body().is_end_stream() {
        entry.complete();
        return resp;
    }
    let (parts, body) = resp.into_parts();
    Response::from_parts(
        parts,
        Body::new(CountingBody {
            inner: body,
            entry,
            declared,
            sent: 0,
        }),
    )
}

/// Which route groups a listener serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Routes {
    /// Fixtures and `/admin/*` (single-listener setups).
    All,
    /// Fixtures only (an admin listener is configured separately).
    Public,
    /// `/admin/*` and `/healthz` only.
    Admin,
}

/// Builds the origin router with every route group.
pub fn router(state: Arc<AppState>) -> Router {
    router_for(state, Routes::All)
}

fn admin_routes(r: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    r.route("/admin/log", get(admin_log))
        .route("/admin/stats", get(admin_stats))
        .route("/admin/reset", post(admin_reset))
        .route("/admin/bump", post(admin_bump_default))
        .route("/admin/bump/{name}", post(admin_bump_named))
}

/// Builds the router for one listener.
pub fn router_for(state: Arc<AppState>, routes: Routes) -> Router {
    let mut r = Router::new().route("/healthz", get(|| async { "ok\n" }));
    if routes != Routes::Admin {
        r = public_routes(r);
    }
    if routes != Routes::Public {
        r = admin_routes(r);
    }
    let r = r.fallback(not_found);
    // Requests on the administrative listener are never evidence.
    let r = if routes == Routes::Admin {
        r
    } else {
        r.layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            log_layer,
        ))
    };
    r.with_state(state)
}

fn public_routes(r: Router<Arc<AppState>>) -> Router<Arc<AppState>> {
    r.route("/obj/{size}/{seed}", get(obj))
        .route("/hash/{size}/{seed}", get(hash))
        .route("/chunked/{size}/{seed}", get(chunked))
        .route("/drip/{size}/{seed}", get(drip))
        .route("/cc/{directive}/{size}", get(cc))
        .route("/cookie", get(cookie))
        .route("/signed", get(signed))
        .route("/vary/{header}", get(vary))
        .route("/validators", get(validators_default))
        .route("/validators/{name}", get(validators_named))
        .route("/eicar", get(eicar_handler))
        .route("/marker/{n}", get(marker))
        .route("/upload", post(upload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates_round_trip() {
        let s = http_date(OBJECT_LAST_MODIFIED);
        assert_eq!(s, "Thu, 01 Jan 2026 00:00:00 GMT");
        assert_eq!(parse_http_date(&s), Some(OBJECT_LAST_MODIFIED));
        assert_eq!(parse_http_date("Thursday, 01-Jan-26 00:00:00 GMT"), None);
    }

    #[test]
    fn etag_comparisons() {
        assert!(if_none_match_matches("*", "\"a\""));
        assert!(if_none_match_matches("\"x\", W/\"a\"", "\"a\""));
        assert!(!if_none_match_matches("\"x\"", "\"a\""));
        let mut h = HeaderMap::new();
        assert!(if_range_allows(&h, "\"a\"", OBJECT_LAST_MODIFIED));
        h.insert(header::IF_RANGE, HeaderValue::from_static("\"a\""));
        assert!(if_range_allows(&h, "\"a\"", OBJECT_LAST_MODIFIED));
        h.insert(header::IF_RANGE, HeaderValue::from_static("W/\"a\""));
        assert!(!if_range_allows(&h, "\"a\"", OBJECT_LAST_MODIFIED));
        h.insert(
            header::IF_RANGE,
            hv(&http_date(OBJECT_LAST_MODIFIED)).unwrap(),
        );
        assert!(if_range_allows(&h, "\"a\"", OBJECT_LAST_MODIFIED));
        h.insert(header::IF_RANGE, HeaderValue::from_static("garbage"));
        assert!(!if_range_allows(&h, "\"a\"", OBJECT_LAST_MODIFIED));
    }

    #[test]
    fn conditional_logic() {
        let mut h = HeaderMap::new();
        assert!(!not_modified(&h, "\"a\"", OBJECT_LAST_MODIFIED));
        h.insert(
            header::IF_MODIFIED_SINCE,
            hv(&http_date(OBJECT_LAST_MODIFIED)).unwrap(),
        );
        assert!(not_modified(&h, "\"a\"", OBJECT_LAST_MODIFIED));
        // If-None-Match takes precedence over If-Modified-Since.
        h.insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"b\""));
        assert!(!not_modified(&h, "\"a\"", OBJECT_LAST_MODIFIED));
    }

    #[test]
    fn drip_plan_bounds() {
        assert_eq!(drip_plan(0).0, 1);
        assert_eq!(drip_plan(1000), (100, Duration::from_millis(100)));
        assert_eq!(drip_plan(10_000_000).0, 65_536);
    }

    #[test]
    fn directives_and_errors() {
        assert!(validate_directive("public, max-age=60").is_ok());
        assert!(validate_directive("s-maxage=30").is_ok());
        assert!(validate_directive("").is_err());
        assert!(validate_directive("a\r\nb").is_err());
        assert!(hv("bad\nvalue").is_err());
        let resp = AppError::Internal("x".into()).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let resp = AppError::Unauthorized.into_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn validator_bump_changes_tags() {
        let state = AppState::new(AppConfig::default());
        let a = state.validator("x");
        assert_eq!(a.version, 1);
        let b = state.bump("x");
        assert_eq!(b.version, 2);
        assert_ne!(a.etag, b.etag);
        assert!(
            parse_http_date(&b.last_modified).unwrap() > parse_http_date(&a.last_modified).unwrap()
        );
        let c = state.bump("fresh");
        assert_eq!(c.version, 2);
        state.reset();
        assert_eq!(state.validator("x").version, 1);
    }

    #[tokio::test]
    async fn hash_cache_is_bounded() {
        let state = AppState::new(AppConfig::default());
        {
            let mut map = lock(&state.hashes);
            for i in 0..HASH_CACHE_LIMIT as u64 {
                map.insert(
                    (i, "s".into()),
                    Arc::new(tokio::sync::OnceCell::new_with(Some(String::new()))),
                );
            }
        }
        let h = state.object_hash(0, "s").await.unwrap();
        assert_eq!(h, "");
        let h = state.object_hash(1, "fresh").await.unwrap();
        assert_eq!(h, content::object_sha256_hex(1, "fresh"));
        assert_eq!(lock(&state.hashes).len(), 1);
    }

    #[tokio::test]
    async fn concurrent_hashes_share_one_computation() {
        let state = Arc::new(AppState::new(AppConfig::default()));
        let (a, b) = tokio::join!(
            state.object_hash(1 << 20, "same"),
            state.object_hash(1 << 20, "same")
        );
        assert_eq!(a.unwrap(), b.unwrap());
        assert_eq!(lock(&state.hashes).len(), 1);
    }

    #[test]
    fn token_comparison() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"", b"secret"));
        assert!(constant_time_eq(b"", b""));
    }
}
