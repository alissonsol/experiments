//! Requirements: TEST-P02, TEST-P03, TEST-P04, TEST-P05, PERF-001, PERF-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425265e6-47f2-43ad-a0aa-3cb53d8a5dc0
//!
//! HTTP(S) download driver for TEST-P02..P04: `flows` concurrent workers
//! download `/obj/<size>/<seed>` objects (unique seeds for misses, a fixed
//! prepopulated set for hits) through the appliance, record a per-response
//! byte timeline, and verify every body against the origin's `/hash`
//! (fetched directly from the origin, in parallel with the download).
//! Downloads started before the window end are allowed to finish (bounded by
//! a grace period) so responses spanning the end can be verified.
//!
//! The `/hash` client is separate from the download client: it goes
//! directly to the origin (no proxy) and trusts only the origin's own test
//! CA, while the download client trusts only the inspection CA. For HTTPS
//! every response records the SHA-256 of the TLS leaf certificate the client
//! saw, so a response served with the origin's own certificate (an
//! encrypted tunnel, splice or bypass) can be excluded from inspected
//! profiles.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::goodput::{ResponseOutcome, ResponseRecord, Sample, Window, classify};

static SHA256_HEX: Lazy<Option<Regex>> = Lazy::new(|| Regex::new("^[0-9a-f]{64}$").ok());

/// Samples closer than this on the same side of a window boundary are merged.
pub const COALESCE_NS: u64 = 1_000_000;

/// Response headers kept as cache evidence.
pub const CACHE_HEADERS: &[&str] = &["x-cache", "x-cache-lookup", "x-cache-status", "age", "via"];

/// Driver errors (setup only; per-response failures become records).
#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    /// Invalid configuration.
    #[error("invalid driver configuration: {0}")]
    Config(String),
    /// HTTP client construction failed.
    #[error("cannot build HTTP client: {0}")]
    Client(#[from] reqwest::Error),
    /// A worker task failed.
    #[error("download worker failed: {0}")]
    Worker(String),
}

/// Which objects the flows request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectPlan {
    /// Never-before-requested seeds `<prefix>-f<flow>-<n>` (cache misses).
    Unique {
        /// Seed prefix; include run and trial ids to stay unique.
        prefix: String,
    },
    /// Cycle through prepopulated seeds (cache hits).
    Fixed {
        /// Seeds.
        seeds: Vec<String>,
    },
}

impl ObjectPlan {
    /// Seed for the `k`-th request of `flow` among `flows`.
    pub fn seed(&self, flow: usize, flows: usize, k: u64) -> String {
        match self {
            Self::Unique { prefix } => format!("{prefix}-f{flow}-{k}"),
            Self::Fixed { seeds } => {
                let n = seeds.len().max(1) as u64;
                let idx = (flow as u64).wrapping_add(k.wrapping_mul(flows as u64)) % n;
                seeds
                    .get(usize::try_from(idx).unwrap_or(0))
                    .cloned()
                    .unwrap_or_default()
            }
        }
    }
}

/// Driver configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverConfig {
    /// Origin base URL as seen by the client, e.g. `https://origin.test:8443`.
    pub base_url: String,
    /// Base URL for `/hash` (direct to the origin); defaults to `base_url`.
    pub hash_base_url: Option<String>,
    /// Concurrent flows.
    pub flows: usize,
    /// Object size in bytes.
    pub object_size: u64,
    /// Warm-up duration.
    pub warmup: Duration,
    /// Measured window duration.
    pub measured: Duration,
    /// Extra time allowed for in-flight responses after the window.
    pub completion_grace: Duration,
    /// Objects requested.
    pub objects: ObjectPlan,
    /// Explicit proxy URL (explicit access type).
    pub proxy: Option<String>,
    /// PEM bundle of CAs the download client trusts (replaces the platform
    /// roots), e.g. the inspection CA.
    pub ca_pem: Option<String>,
    /// PEM bundle of CAs the direct `/hash` client trusts (the origin's own
    /// test CA); platform roots when absent.
    #[serde(default)]
    pub hash_ca_pem: Option<String>,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
}

impl DriverConfig {
    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), DriverError> {
        let bad = |m: &str| Err(DriverError::Config(m.to_owned()));
        if self.flows == 0 {
            return bad("flows must be at least 1");
        }
        if !(self.base_url.starts_with("http://") || self.base_url.starts_with("https://")) {
            return bad("base URL must start with http:// or https://");
        }
        if self.measured.is_zero() {
            return bad("measured window must be positive");
        }
        let seed_ok = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        match &self.objects {
            ObjectPlan::Unique { prefix } if !seed_ok(prefix) => bad("invalid seed prefix"),
            ObjectPlan::Fixed { seeds }
                if seeds.is_empty() || !seeds.iter().all(|s| seed_ok(s)) =>
            {
                bad("fixed object plan needs valid seeds")
            }
            _ => Ok(()),
        }
    }

    /// Measured window relative to trial start.
    pub fn window(&self) -> Window {
        let start_ns = u64::try_from(self.warmup.as_nanos()).unwrap_or(u64::MAX);
        let len = u64::try_from(self.measured.as_nanos()).unwrap_or(u64::MAX);
        Window {
            start_ns,
            end_ns: start_ns.saturating_add(len),
        }
    }
}

/// Result of one trial run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrialRun {
    /// Measured window.
    pub window: Window,
    /// All responses, ordered by id.
    pub records: Vec<ResponseRecord>,
    /// RFC 3339 start.
    pub started_at: String,
    /// RFC 3339 end.
    pub finished_at: String,
    /// `/hash` requests made.
    pub hash_requests: u64,
    /// SHA-256 of the leaf certificates the origin itself presented to the
    /// direct `/hash` client (HTTPS hash base only).
    #[serde(default)]
    pub origin_leaf_sha256: Vec<String>,
}

/// Builds an HTTP client.
pub fn build_client(
    proxy: Option<&str>,
    ca_pem: Option<&str>,
    connect_timeout: Duration,
    pool: usize,
) -> Result<reqwest::Client, DriverError> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .pool_max_idle_per_host(pool)
        .tcp_nodelay(true)
        .tls_info(true);
    b = match proxy {
        Some(p) => b.proxy(reqwest::Proxy::all(p)?),
        None => b.no_proxy(),
    };
    if let Some(pem) = ca_pem {
        let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())?;
        if certs.is_empty() {
            return Err(DriverError::Config(
                "CA bundle contains no certificate".into(),
            ));
        }
        b = b.tls_certs_only(certs);
    }
    Ok(b.build()?)
}

/// SHA-256 hex fingerprints of every certificate in a PEM bundle.
pub fn pem_fingerprints(pem: &str) -> Result<Vec<String>, DriverError> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| DriverError::Config(format!("cannot parse certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(DriverError::Config(
            "PEM bundle contains no certificate".into(),
        ));
    }
    Ok(certs
        .iter()
        .map(|c| hex::encode(Sha256::digest(c.as_ref())))
        .collect())
}

fn peer_leaf_sha256(resp: &reqwest::Response) -> Option<String> {
    resp.extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|i| i.peer_certificate())
        .map(|der| hex::encode(Sha256::digest(der)))
}

/// Exclusions proving TEST-P03/P04 responses were intercepted: a verified
/// response counts only if the client saw a TLS leaf certificate and that
/// certificate is not one of the origin's own (`origin_leaves`).
pub fn interception_exclusions(
    records: &[ResponseRecord],
    origin_leaves: &BTreeSet<String>,
) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    for r in records.iter().filter(|r| r.is_verified()) {
        match &r.peer_cert_sha256 {
            None => {
                out.insert(
                    r.id,
                    "no TLS peer certificate recorded: not an inspected HTTPS response".to_owned(),
                );
            }
            Some(leaf) if origin_leaves.contains(leaf) => {
                out.insert(
                    r.id,
                    format!(
                        "served with the origin's own certificate {leaf}: encrypted tunnel or \
                         bypass, not an inspected response"
                    ),
                );
            }
            Some(_) => {}
        }
    }
    out
}

/// Appends a body chunk to a timeline, merging it into the previous sample
/// when both are within [`COALESCE_NS`] and on the same side of both window
/// boundaries (so in-window attribution is unchanged).
pub fn push_sample(timeline: &mut Vec<Sample>, t_ns: u64, bytes: u64, window: &Window) {
    let side = |t: u64| (t >= window.start_ns, t >= window.end_ns);
    if let Some(last) = timeline.last_mut()
        && t_ns.saturating_sub(last.t_ns) <= COALESCE_NS
        && side(last.t_ns) == side(t_ns)
    {
        last.bytes += bytes;
        last.t_ns = t_ns;
        return;
    }
    timeline.push(Sample { t_ns, bytes });
}

struct Ctx {
    client: reqwest::Client,
    hash_client: reqwest::Client,
    base: String,
    hash_base: String,
    size: u64,
    window: Window,
    t0: Instant,
    hashes: Mutex<HashMap<String, String>>,
    hash_requests: AtomicU64,
    origin_leaves: Mutex<BTreeSet<String>>,
}

impl Ctx {
    fn elapsed_ns(&self) -> u64 {
        u64::try_from(self.t0.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    async fn expected_hash(&self, seed: &str) -> Result<String, String> {
        let key = format!("{}/{seed}", self.size);
        if let Some(h) = self
            .hashes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(h.clone());
        }
        self.hash_requests.fetch_add(1, Ordering::Relaxed);
        let url = format!("{}/hash/{key}", self.hash_base);
        let resp = self
            .hash_client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("hash request failed: {e}"))?;
        if let Some(leaf) = peer_leaf_sha256(&resp) {
            self.origin_leaves
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(leaf);
        }
        if !resp.status().is_success() {
            return Err(format!("hash request returned {}", resp.status()));
        }
        let text = resp
            .text()
            .await
            .map_err(|e| format!("hash body failed: {e}"))?;
        let hex = text.trim().to_ascii_lowercase();
        if !SHA256_HEX.as_ref().is_some_and(|re| re.is_match(&hex)) {
            return Err(format!("hash endpoint returned {hex:?}"));
        }
        self.hashes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, hex.clone());
        Ok(hex)
    }
}

struct Body {
    status: Option<u16>,
    first_byte_ns: Option<u64>,
    completed_ns: Option<u64>,
    received_len: u64,
    received_sha256: Option<String>,
    cache_headers: BTreeMap<String, String>,
    timeline: Vec<Sample>,
    failure: Option<ResponseOutcome>,
    peer_cert_sha256: Option<String>,
}

async fn fetch_body(ctx: &Ctx, url: &str, deadline: Instant) -> Body {
    let mut body = Body {
        status: None,
        first_byte_ns: None,
        completed_ns: None,
        received_len: 0,
        received_sha256: None,
        cache_headers: BTreeMap::new(),
        timeline: Vec::new(),
        failure: None,
        peer_cert_sha256: None,
    };
    let fetch = async {
        let mut resp = match ctx.client.get(url).send().await {
            Ok(r) => r,
            Err(e) => {
                body.failure = Some(ResponseOutcome::Error(format!("request failed: {e}")));
                return;
            }
        };
        body.status = Some(resp.status().as_u16());
        body.peer_cert_sha256 = peer_leaf_sha256(&resp);
        for name in CACHE_HEADERS {
            if let Some(v) = resp.headers().get(*name) {
                body.cache_headers.insert(
                    (*name).to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                );
            }
        }
        let mut hasher = Sha256::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    let t = ctx.elapsed_ns();
                    body.first_byte_ns.get_or_insert(t);
                    hasher.update(&chunk);
                    body.received_len += chunk.len() as u64;
                    push_sample(&mut body.timeline, t, chunk.len() as u64, &ctx.window);
                }
                Ok(None) => break,
                Err(e) => {
                    body.failure = Some(ResponseOutcome::Incomplete(format!("body error: {e}")));
                    return;
                }
            }
        }
        body.completed_ns = Some(ctx.elapsed_ns());
        body.received_sha256 = Some(hex::encode(hasher.finalize()));
    };
    if tokio::time::timeout_at(deadline, fetch).await.is_err() {
        body.failure = Some(ResponseOutcome::Incomplete(
            "not completed before the trial deadline".into(),
        ));
        body.completed_ns = None;
    }
    body
}

async fn download(
    ctx: &Ctx,
    flow: usize,
    id: u64,
    seed: &str,
    deadline: Instant,
) -> ResponseRecord {
    let object = format!("{}/{seed}", ctx.size);
    let url = format!("{}/obj/{object}", ctx.base);
    let request_ns = ctx.elapsed_ns();
    let (expected, body) = tokio::join!(ctx.expected_hash(seed), fetch_body(ctx, &url, deadline));
    let outcome = match (&body.failure, &expected, &body.received_sha256, body.status) {
        (Some(f), _, _, _) => f.clone(),
        (None, Err(e), _, _) => ResponseOutcome::Error(e.clone()),
        (None, Ok(exp), Some(got), Some(status)) => {
            classify(status, ctx.size, body.received_len, Some(exp), got)
        }
        _ => ResponseOutcome::Error("response incomplete".into()),
    };
    ResponseRecord {
        id,
        flow,
        url,
        object,
        request_ns,
        first_byte_ns: body.first_byte_ns,
        completed_ns: body.completed_ns,
        status: body.status,
        expected_len: ctx.size,
        expected_sha256: expected.ok(),
        received_len: body.received_len,
        received_sha256: body.received_sha256,
        outcome,
        cache_headers: body.cache_headers,
        timeline: body.timeline,
        peer_cert_sha256: body.peer_cert_sha256,
    }
}

fn context(cfg: &DriverConfig) -> Result<Ctx, DriverError> {
    cfg.validate()?;
    let client = build_client(
        cfg.proxy.as_deref(),
        cfg.ca_pem.as_deref(),
        cfg.connect_timeout,
        cfg.flows,
    )?;
    let hash_client = build_client(None, cfg.hash_ca_pem.as_deref(), cfg.connect_timeout, 2)?;
    let base = cfg.base_url.trim_end_matches('/').to_owned();
    let hash_base = cfg
        .hash_base_url
        .as_deref()
        .map(|s| s.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| base.clone());
    Ok(Ctx {
        client,
        hash_client,
        base,
        hash_base,
        size: cfg.object_size,
        window: cfg.window(),
        t0: Instant::now(),
        hashes: Mutex::new(HashMap::new()),
        hash_requests: AtomicU64::new(0),
        origin_leaves: Mutex::new(BTreeSet::new()),
    })
}

/// Runs one trial: warm-up, measured window, then completion of in-flight
/// responses (bounded by the grace period).
pub async fn run_trial(cfg: &DriverConfig) -> Result<TrialRun, DriverError> {
    let started_at = crate::evidence::now_rfc3339();
    let ctx = Arc::new(context(cfg)?);
    let window = ctx.window;
    let end = ctx.t0 + Duration::from_nanos(window.end_ns);
    let deadline = end + cfg.completion_grace;
    let next_id = Arc::new(AtomicU64::new(1));
    let mut tasks = Vec::with_capacity(cfg.flows);
    for flow in 0..cfg.flows {
        let ctx = Arc::clone(&ctx);
        let next_id = Arc::clone(&next_id);
        let plan = cfg.objects.clone();
        let flows = cfg.flows;
        tasks.push(tokio::spawn(async move {
            let mut out = Vec::new();
            let mut k = 0u64;
            while Instant::now() < end {
                let id = next_id.fetch_add(1, Ordering::Relaxed);
                let seed = plan.seed(flow, flows, k);
                k += 1;
                out.push(download(&ctx, flow, id, &seed, deadline).await);
            }
            out
        }));
    }
    let mut records = Vec::new();
    for joined in futures::future::join_all(tasks).await {
        records.extend(joined.map_err(|e| DriverError::Worker(e.to_string()))?);
    }
    records.sort_by_key(|r| r.id);
    Ok(TrialRun {
        window,
        records,
        started_at,
        finished_at: crate::evidence::now_rfc3339(),
        hash_requests: ctx.hash_requests.load(Ordering::Relaxed),
        origin_leaf_sha256: ctx
            .origin_leaves
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect(),
    })
}

/// Downloads each seed once (with `flows` concurrency) and verifies it, e.g.
/// to prepopulate the cache for TEST-P04. Returns one record per seed.
pub async fn prepopulate(
    cfg: &DriverConfig,
    seeds: &[String],
    timeout: Duration,
) -> Result<Vec<ResponseRecord>, DriverError> {
    let ctx = Arc::new(context(cfg)?);
    let deadline = Instant::now() + timeout;
    let queue = Arc::new(Mutex::new(
        seeds.iter().cloned().enumerate().collect::<Vec<_>>(),
    ));
    let mut tasks = Vec::new();
    for flow in 0..cfg.flows.min(seeds.len().max(1)) {
        let ctx = Arc::clone(&ctx);
        let queue = Arc::clone(&queue);
        tasks.push(tokio::spawn(async move {
            let mut out = Vec::new();
            loop {
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).pop();
                let Some((idx, seed)) = next else { break };
                out.push(download(&ctx, flow, idx as u64 + 1, &seed, deadline).await);
            }
            out
        }));
    }
    let mut records = Vec::new();
    for task in tasks {
        records.extend(task.await.map_err(|e| DriverError::Worker(e.to_string()))?);
    }
    records.sort_by_key(|r| r.id);
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goodput::{compute_goodput, counted_bytes};
    use crate::test_origin::{Fault, TestOrigin};

    fn cfg(base: &str, objects: ObjectPlan) -> DriverConfig {
        DriverConfig {
            base_url: base.to_owned(),
            hash_base_url: None,
            flows: 2,
            object_size: 256 * 1024,
            warmup: Duration::from_millis(100),
            measured: Duration::from_millis(400),
            completion_grace: Duration::from_secs(10),
            objects,
            proxy: None,
            ca_pem: None,
            hash_ca_pem: None,
            connect_timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn object_plans() {
        let u = ObjectPlan::Unique {
            prefix: "r1-t1".into(),
        };
        assert_eq!(u.seed(3, 8, 7), "r1-t1-f3-7");
        let f = ObjectPlan::Fixed {
            seeds: vec!["a".into(), "b".into(), "c".into()],
        };
        assert_eq!(f.seed(0, 2, 0), "a");
        assert_eq!(f.seed(1, 2, 0), "b");
        assert_eq!(f.seed(0, 2, 1), "c");
        assert_eq!(f.seed(1, 2, 1), "a");
        assert_eq!(ObjectPlan::Fixed { seeds: vec![] }.seed(0, 1, 0), "");
    }

    #[test]
    fn config_validation() {
        let good = cfg("http://h", ObjectPlan::Unique { prefix: "p".into() });
        assert!(good.validate().is_ok());
        assert_eq!(
            good.window(),
            Window {
                start_ns: 100_000_000,
                end_ns: 500_000_000
            }
        );
        let mut c = good.clone();
        c.flows = 0;
        assert!(c.validate().is_err());
        let mut c = good.clone();
        c.base_url = "ftp://h".into();
        assert!(c.validate().is_err());
        let mut c = good.clone();
        c.measured = Duration::ZERO;
        assert!(c.validate().is_err());
        let mut c = good.clone();
        c.objects = ObjectPlan::Unique {
            prefix: "a/b".into(),
        };
        assert!(c.validate().is_err());
        let mut c = good;
        c.objects = ObjectPlan::Fixed { seeds: vec![] };
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("fixed object plan"));
    }

    #[test]
    fn client_construction() {
        assert!(
            build_client(
                Some("http://127.0.0.1:3128"),
                None,
                Duration::from_secs(1),
                1
            )
            .is_ok()
        );
        assert!(build_client(Some("::bad::"), None, Duration::from_secs(1), 1).is_err());
        assert!(build_client(None, Some("not a pem"), Duration::from_secs(1), 1).is_err());
    }

    #[test]
    fn fingerprints_and_interception_exclusions() {
        assert!(pem_fingerprints("").is_err());
        assert!(
            pem_fingerprints("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n")
                .is_err()
        );
        let mk = |id: u64, leaf: Option<&str>, outcome: ResponseOutcome| ResponseRecord {
            id,
            flow: 0,
            url: String::new(),
            object: "1/a".into(),
            request_ns: 0,
            first_byte_ns: Some(1),
            completed_ns: Some(2),
            status: Some(200),
            expected_len: 1,
            expected_sha256: None,
            received_len: 1,
            received_sha256: None,
            outcome,
            cache_headers: BTreeMap::new(),
            timeline: vec![],
            peer_cert_sha256: leaf.map(str::to_owned),
        };
        let origin: BTreeSet<String> = ["origin-leaf".to_owned()].into();
        let ex = interception_exclusions(
            &[
                mk(1, Some("inspection-leaf"), ResponseOutcome::Verified),
                mk(2, Some("origin-leaf"), ResponseOutcome::Verified),
                mk(3, None, ResponseOutcome::Verified),
                mk(4, None, ResponseOutcome::HashMismatch),
            ],
            &origin,
        );
        assert_eq!(ex.len(), 2);
        assert!(ex[&2].contains("tunnel"));
        assert!(ex[&3].contains("no TLS peer certificate"));
    }

    #[test]
    fn coalescing_respects_window_boundaries() {
        let w = Window {
            start_ns: 1_000_000_000,
            end_ns: 2_000_000_000,
        };
        let mut tl = Vec::new();
        push_sample(&mut tl, 999_500_000, 10, &w);
        push_sample(&mut tl, 999_900_000, 10, &w); // merged (both before start)
        push_sample(&mut tl, 1_000_000_000, 5, &w); // new (crosses start)
        push_sample(&mut tl, 1_000_400_000, 5, &w); // merged
        push_sample(&mut tl, 1_500_000_000, 1, &w); // new (gap)
        push_sample(&mut tl, 2_000_000_000, 7, &w); // new (crosses end)
        assert_eq!(
            tl,
            vec![
                Sample {
                    t_ns: 999_900_000,
                    bytes: 20
                },
                Sample {
                    t_ns: 1_000_400_000,
                    bytes: 10
                },
                Sample {
                    t_ns: 1_500_000_000,
                    bytes: 1
                },
                Sample {
                    t_ns: 2_000_000_000,
                    bytes: 7
                },
            ]
        );
    }

    #[tokio::test]
    async fn unique_trial_verifies_every_body() {
        let origin = TestOrigin::start().await;
        let c = cfg(
            &origin.base_url(),
            ObjectPlan::Unique { prefix: "u".into() },
        );
        let run = run_trial(&c).await.unwrap();
        assert!(!run.records.is_empty());
        assert!(
            run.records.iter().all(|r| r.is_verified()),
            "{:?}",
            run.records[0].outcome
        );
        // Each unique object needs one hash lookup.
        assert_eq!(run.hash_requests, run.records.len() as u64);
        let res = compute_goodput(&run.records, run.window, &BTreeMap::new());
        assert!(res.counted_bytes > 0);
        let last_req = run.records.iter().map(|r| r.request_ns).max().unwrap();
        assert!(last_req < run.window.end_ns);
        // Responses that ended before the window count nothing.
        for r in &run.records {
            if r.completed_ns.unwrap() < run.window.start_ns {
                assert_eq!(counted_bytes(r, &run.window), 0);
            }
        }
    }

    #[tokio::test]
    async fn faults_are_classified() {
        let origin = TestOrigin::start().await;
        let base = origin.base_url();
        let mut c = cfg(
            &base,
            ObjectPlan::Fixed {
                seeds: vec![
                    "ok".into(),
                    Fault::Corrupt.seed("x"),
                    Fault::Truncate.seed("x"),
                    Fault::Status500.seed("x"),
                    Fault::Short.seed("x"),
                ],
            },
        );
        c.flows = 1;
        let seeds = match &c.objects {
            ObjectPlan::Fixed { seeds } => seeds.clone(),
            ObjectPlan::Unique { .. } => unreachable!(),
        };
        let recs = prepopulate(&c, &seeds, Duration::from_secs(10))
            .await
            .unwrap();
        let by_seed: BTreeMap<String, ResponseOutcome> = recs
            .iter()
            .map(|r| {
                (
                    r.object.split_once('/').unwrap().1.to_owned(),
                    r.outcome.clone(),
                )
            })
            .collect();
        assert_eq!(by_seed["ok"], ResponseOutcome::Verified);
        assert_eq!(
            by_seed[&Fault::Corrupt.seed("x")],
            ResponseOutcome::HashMismatch
        );
        assert!(matches!(
            by_seed[&Fault::Truncate.seed("x")],
            ResponseOutcome::Incomplete(_)
        ));
        assert_eq!(
            by_seed[&Fault::Status500.seed("x")],
            ResponseOutcome::BadStatus(500)
        );
        assert_eq!(
            by_seed[&Fault::Short.seed("x")],
            ResponseOutcome::LengthMismatch
        );
    }

    #[tokio::test]
    async fn explicit_proxy_and_hash_failures() {
        let origin = TestOrigin::start().await;
        // The test origin also answers absolute-form (proxy) requests.
        let mut c = cfg(
            "http://origin.invalid",
            ObjectPlan::Fixed {
                seeds: vec!["p".into()],
            },
        );
        c.proxy = Some(origin.base_url());
        c.hash_base_url = Some(origin.base_url());
        c.flows = 1;
        let recs = prepopulate(&c, &["p".into()], Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(recs[0].outcome, ResponseOutcome::Verified);
        assert_eq!(
            recs[0].cache_headers.get("x-cache").map(String::as_str),
            Some("MISS from test")
        );
        let log = origin.log();
        assert!(
            log.iter()
                .any(|e| e.path == format!("/obj/{}/p", 256 * 1024))
        );

        // Hash endpoint unreachable -> error outcome, nothing counted.
        let mut c = cfg(
            &origin.base_url(),
            ObjectPlan::Fixed {
                seeds: vec!["q".into()],
            },
        );
        c.hash_base_url = Some("http://127.0.0.1:1".into());
        let recs = prepopulate(&c, &["q".into()], Duration::from_secs(10))
            .await
            .unwrap();
        assert!(matches!(&recs[0].outcome, ResponseOutcome::Error(e) if e.contains("hash")));

        // Hash endpoint returning garbage or an error status.
        let mut c = cfg(
            &origin.base_url(),
            ObjectPlan::Fixed {
                seeds: vec![Fault::BadHash.seed("h")],
            },
        );
        c.flows = 1;
        let recs = prepopulate(&c, &[Fault::BadHash.seed("h")], Duration::from_secs(10))
            .await
            .unwrap();
        assert!(matches!(&recs[0].outcome, ResponseOutcome::Error(e) if e.contains("returned")));
        let recs = prepopulate(&c, &[Fault::HashMissing.seed("h")], Duration::from_secs(10))
            .await
            .unwrap();
        assert!(matches!(&recs[0].outcome, ResponseOutcome::Error(e) if e.contains("404")));
    }

    #[tokio::test]
    async fn unreachable_origin_and_deadline() {
        let c = cfg(
            "http://127.0.0.1:1",
            ObjectPlan::Fixed {
                seeds: vec!["a".into()],
            },
        );
        let recs = prepopulate(&c, &["a".into()], Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            matches!(&recs[0].outcome, ResponseOutcome::Error(e) if e.contains("request failed"))
        );

        let origin = TestOrigin::start().await;
        let c = cfg(
            &origin.base_url(),
            ObjectPlan::Fixed {
                seeds: vec![Fault::Slow.seed("s")],
            },
        );
        let recs = prepopulate(&c, &[Fault::Slow.seed("s")], Duration::from_millis(200))
            .await
            .unwrap();
        assert!(
            matches!(&recs[0].outcome, ResponseOutcome::Incomplete(e) if e.contains("deadline"))
        );
        assert!(recs[0].completed_ns.is_none());
        assert!(
            run_trial(&cfg("bad", ObjectPlan::Unique { prefix: "p".into() }))
                .await
                .is_err()
        );
    }
}
