//! Requirements: SEC-003, SEC-005, AV-003, AV-004, AV-005, AV-006, CERT-004, PRX-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4262eafd-8cae-4894-8f55-bd2ee86c9986
//!
//! The icapd ICAP service (design 14.3, 15.5, 17.3, 17.4):
//!
//! **REQMOD** (`/req`, `reqmod_precache`): probe responder → quarantine
//! lookup (zero-body 403, any range) → verdict reuse (purge stale or
//! malicious entries) → uninspectable requests → synthetic flow handshake
//! and request replay → in IPS mode a short wait for request-side drop
//! alerts (403 before anything reaches the origin) → 204 / echo.
//!
//! **RESPMOD** (`/resp`, `respmod_precache`): uninspectable responses →
//! known oversize (403 zero body, quarantine when eligible) → streamed
//! replay of the body with IPS checks between chunks, the tail-hold window,
//! late-oversize discovery (abort, `bytes_before_action`, quarantine) → FIN
//! and wait for the payload Suricata flow end (eve `flow` record, or the
//! eve `http` record plus `http_end_grace_ms`; the deadline ⇒ `ScanError`)
//! → release the tail and the final chunk, or stop. The ICAP/HTTP response
//! head is deferred until the first body byte leaves the tail hold, so a
//! block, scan error or late oversize before that is answered with a
//! complete `403` block page; after it the response is aborted without
//! the final chunk (AV-003/AV-004: terminate, never complete). Only complete
//! inspections (`Release`) of cache-eligible objects get an
//! [`ObjectVerdict`](vop_contracts::probe::ObjectVerdict); a `ScanError`
//! outside mandatory scope is delivered but reported as `ScanError`,
//! never as clean, and never recorded for reuse (SEC-005, AV-006).
//!
//! Every path that closes a synthetic flow reports the payload alerts
//! already attributed to it (SEC-003), including REQMOD-only flows (cache
//! hits), which the sweeper closes with a FIN and a bounded wait for late
//! alerts.
//!
//! Health transitions (IPS drop policy missing, verdict versions missing,
//! verdict store failing) are logged and emitted once per change as
//! `FailurePolicy` security events and shown in `/v1/status`.

use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use vop_contracts::guest::QuarantineList;
use vop_contracts::probe::{IcapdEvent, ObjectVerdict};
use vop_domain::cache::{QuarantineItem, QuarantineReason, QuarantineState};
use vop_domain::config::IdsMode;
use vop_domain::events::{ProxyResult, ProxyTransaction};
use vop_domain::ids::QuarantineId;
use vop_domain::security::{
    Action, Component, EventCategory, InspectionOutcome, RuleRef, SecurityEvent, Severity,
    VerdictVersions,
};
use vop_domain::units::{Bytes, UtcTimestamp};

use crate::clamd::AvScanner;
use crate::config::IcapdConfig;
use crate::control::{
    ControlBackend, ControlError, Fixture, ReloadReport, ScanResult, probe_limits,
};
use crate::files::{FileError, JsonFile, load_ca_fp, load_probe_key};
use crate::icap::chunked::encode_chunk;
use crate::icap::http::{is_chunked, sanitize_url};
use crate::icap::{
    HttpRequestHead, HttpResponseHead, IcapError, IcapHandler, Method, ServiceOptions, Transaction,
};
use crate::oversize::{
    BlockDetails, BlockReason, block_page_with, cache_eligible, complete_length, exceeds_late,
    is_known_oversize, is_known_oversize_range, uninspectable_request, uninspectable_response,
};
use crate::probe::{ArmState, ProbeAnswer, ProbeInputs};
use crate::quarantine::{
    NewObject, PayloadReplayer, QuarantineError, QuarantineMeta, QuarantineStore, QuarantineWriter,
};
use crate::replay::{FlowLease, FlowObservation, FlowTable, FrameSink, TcpSynth};
use crate::telemetry::{EventSink, SecurityParams, security_event};
use crate::txn::{H_TXID, PendingTxn, TxnContext, TxnTable};
use crate::verdict::{DropPolicy, DropPolicyFile, FinalVerdict, TailHold};
use crate::verdicts::{CachePurger, ReuseOutcome, VerdictStore, apply_reuse, cache_key_hash};
use vop_contracts::guest::EffectiveLimits;

/// Maximum ISTag length (RFC 3507 4.7).
pub const MAX_ISTAG_LEN: usize = 32;

/// `X-Vop-Reason`/transaction reason of a scan error outside mandatory scope.
pub const REASON_SCAN_ERROR_DELIVERED: &str = "scan-error-outside-mandatory-scope";

/// REQMOD service name.
pub const SERVICE_REQ: &str = "req";
/// RESPMOD service name.
pub const SERVICE_RESP: &str = "resp";

/// Time source.
pub trait Clock: Send + Sync {
    /// Current UTC time.
    fn now(&self) -> UtcTimestamp;
}

/// Manually driven clock (tests and replays).
#[derive(Debug, Default)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    /// Clock at `ms`.
    pub fn new(ms: i64) -> Self {
        ManualClock(AtomicI64::new(ms))
    }
    /// Sets the time.
    pub fn set(&self, ms: i64) {
        self.0.store(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp(self.0.load(Ordering::SeqCst))
    }
}

/// Everything the engine needs (side effects injected).
pub struct EngineDeps {
    /// Configuration.
    pub config: IcapdConfig,
    /// Replay output.
    pub sink: Arc<dyn FrameSink>,
    /// Flow table (shared with the eve reader).
    pub flows: Arc<FlowTable>,
    /// Verdict store.
    pub verdicts: Arc<VerdictStore>,
    /// Quarantine.
    pub quarantine: Arc<QuarantineStore>,
    /// Cache purger.
    pub purger: Arc<dyn CachePurger>,
    /// Antivirus scanner (reinspection, limits probe).
    pub scanner: Arc<dyn AvScanner>,
    /// Event stream.
    pub events: Arc<dyn EventSink>,
    /// Clock.
    pub clock: Arc<dyn Clock>,
}

/// A synthetic flow in use by one transaction.
struct ActiveFlow {
    lease: FlowLease,
    synth: TcpSynth,
    replay_ok: bool,
}

/// Summary of a finished transaction for the event stream.
struct TxnSummary {
    status: u16,
    result: ProxyResult,
    to_client: u64,
    from_origin: u64,
    reason: Option<String>,
    outcome: InspectionOutcome,
}

/// Health conditions reported once per transition.
#[derive(Debug, Default)]
struct Health {
    ips_policy_missing: AtomicBool,
    versions_missing: AtomicBool,
    verdict_store_failing: AtomicBool,
}

/// The icapd engine.
pub struct Engine {
    cfg: IcapdConfig,
    sink: Arc<dyn FrameSink>,
    flows: Arc<FlowTable>,
    txns: TxnTable,
    verdicts: Arc<VerdictStore>,
    quarantine: Arc<QuarantineStore>,
    purger: Arc<dyn CachePurger>,
    scanner: Arc<dyn AvScanner>,
    events: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
    policy: JsonFile<DropPolicyFile>,
    versions: JsonFile<VerdictVersions>,
    arms: JsonFile<ArmState>,
    health: Health,
    verified_limits: Mutex<Option<EffectiveLimits>>,
}

fn default_request() -> HttpRequestHead {
    HttpRequestHead {
        method: "GET".into(),
        target: "/".into(),
        version: "HTTP/1.1".into(),
        headers: crate::icap::Headers::new(),
    }
}

/// Request bytes replayed to Suricata (vOPNsense correlation headers removed).
fn replay_request_bytes(req: &HttpRequestHead, body: &[u8]) -> Vec<u8> {
    let mut r = req.clone();
    r.headers.remove(H_TXID);
    let mut out = r.to_bytes();
    if !body.is_empty() && is_chunked(&req.headers) {
        out.extend_from_slice(&crate::icap::chunked::encode_body(body, 64 * 1024));
    } else {
        out.extend_from_slice(body);
    }
    out
}

fn filename_of(url: &str, res: &HttpResponseHead) -> String {
    if let Some(cd) = res.headers.get("Content-Disposition")
        && let Some(i) = cd.find("filename=")
    {
        let f = cd[i + 9..]
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if !f.is_empty() {
            return f.to_owned();
        }
    }
    sanitize_url(url)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_owned()
}

impl Engine {
    /// Builds the engine.
    pub fn new(d: EngineDeps) -> Self {
        let p = d.config.paths.clone();
        Engine {
            cfg: d.config,
            sink: d.sink,
            flows: d.flows,
            txns: TxnTable::new(),
            verdicts: d.verdicts,
            quarantine: d.quarantine,
            purger: d.purger,
            scanner: d.scanner,
            events: d.events,
            clock: d.clock,
            policy: JsonFile::new(p.drop_policy),
            versions: JsonFile::new(p.versions),
            arms: JsonFile::new(p.probe_arm),
            health: Health::default(),
            verified_limits: Mutex::new(None),
        }
    }

    /// The effective AV limit in force: the configured value, lowered to
    /// the observed limit of the last **verified** limits probe (design
    /// 17.2/17.3). Config validation keeps the configured value at or below
    /// the configured clamd limits.
    pub fn effective_limit(&self) -> u64 {
        let cfg = self.cfg.limits.effective_av_limit;
        match self
            .verified_limits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            Some(l) => cfg.min(l.observed.effective().0),
            None => cfg,
        }
    }

    /// Records a health transition; emits an event only when it changes.
    fn set_health(&self, flag: &AtomicBool, bad: bool, problem: &str) {
        if flag.swap(bad, Ordering::SeqCst) == bad {
            return;
        }
        let (severity, description) = if bad {
            tracing::warn!(problem, "icapd health degraded");
            (Severity::High, problem.to_owned())
        } else {
            tracing::info!(problem, "icapd health restored");
            (Severity::Info, format!("resolved: {problem}"))
        };
        self.emit(IcapdEvent::Security(security_event(SecurityParams {
            ctx: None,
            component: Component::Icapd,
            category: EventCategory::FailurePolicy,
            severity,
            rule: None,
            description,
            action: Action::Allowed,
            outcome: InspectionOutcome::NotApplicable,
            bytes_before_action: None,
            now: self.clock.now(),
        })));
    }

    /// Configuration.
    pub fn config(&self) -> &IcapdConfig {
        &self.cfg
    }

    /// Pending REQMOD-only transactions.
    pub fn pending(&self) -> usize {
        self.txns.len()
    }

    /// The approved drop policy. A missing file is the empty policy (no
    /// approved drops yet; in IPS mode this is reported as a health event
    /// once per transition and in `/v1/status`); an unreadable file is an
    /// error (fail closed).
    pub fn policy(&self) -> Result<DropPolicy, FileError> {
        const MISSING: &str = "IPS drop policy file missing: no approved drops are enforced";
        match self.policy.get() {
            Ok(f) => {
                self.set_health(&self.health.ips_policy_missing, false, MISSING);
                Ok(DropPolicy::from((*f).clone()))
            }
            Err(FileError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                self.set_health(
                    &self.health.ips_policy_missing,
                    self.mode() == IdsMode::Ips,
                    MISSING,
                );
                Ok(DropPolicy::from(DropPolicyFile {
                    version: "none".into(),
                    ..DropPolicyFile::default()
                }))
            }
            Err(e) => Err(e),
        }
    }

    /// Re-reads and validates every state file delivered by guestd
    /// (`POST /v1/reload` on the control socket, SIGHUP). Missing files are
    /// not errors; present but invalid ones are listed (key material is
    /// never included).
    pub fn reload_files(&self) -> ReloadReport {
        self.policy.invalidate();
        self.versions.invalidate();
        self.arms.invalidate();
        let mut errors = Vec::new();
        let missing = |e: &FileError| matches!(e, FileError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound);
        let policy_version = match self.policy() {
            Ok(p) if self.policy.path().exists() => Some(p.version.clone()),
            Ok(_) => None,
            Err(e) => {
                errors.push(e.to_string());
                None
            }
        };
        let versions = match self.versions.get() {
            Ok(v) => Some((*v).clone()),
            Err(e) if missing(&e) => None,
            Err(e) => {
                errors.push(e.to_string());
                None
            }
        };
        if let Err(e) = self.arms.get()
            && !missing(&e)
        {
            errors.push(e.to_string());
        }
        let probe_key = match load_probe_key(&self.cfg.paths.probe_key) {
            Ok(_) => true,
            Err(e) if missing(&e) => false,
            Err(e) => {
                errors.push(e.to_string());
                false
            }
        };
        let ca_fingerprint = match load_ca_fp(&self.cfg.paths.ca_fingerprint) {
            Ok(_) => true,
            Err(e) if missing(&e) => false,
            Err(e) => {
                errors.push(e.to_string());
                false
            }
        };
        let report = ReloadReport {
            ok: errors.is_empty(),
            errors,
            policy_version,
            versions,
            probe_key,
            ca_fingerprint,
        };
        if report.ok {
            tracing::info!(policy = ?report.policy_version, versions = report.versions.is_some(), probe_key, ca_fingerprint, "state files reloaded");
        } else {
            tracing::warn!(errors = ?report.errors, "state files reloaded with errors");
        }
        report
    }

    /// True while IPS mode runs without a drop policy file.
    pub fn ips_policy_missing(&self) -> bool {
        self.health.ips_policy_missing.load(Ordering::SeqCst)
    }

    /// Current verdict versions, if known.
    pub fn current_versions(&self) -> Option<VerdictVersions> {
        self.versions.get().ok().map(|v| (*v).clone())
    }

    fn mode(&self) -> IdsMode {
        self.cfg.mode
    }

    fn emit(&self, ev: IcapdEvent) {
        self.events.emit(&ev);
    }

    fn send_frames(
        &self,
        flow: &mut ActiveFlow,
        frames: Result<Vec<Vec<u8>>, crate::replay::tcp_synth::SynthError>,
    ) {
        let ok = match frames {
            Ok(f) => self.sink.send_all(&f).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = ok {
            if flow.replay_ok {
                tracing::error!(error = %e, flow = %flow.lease.key, "payload replay failed");
            }
            flow.replay_ok = false;
        }
    }

    /// Leases the tuple, closes a preempted idle flow and replays the
    /// handshake.
    async fn open_flow(&self, ctx: &TxnContext) -> Result<ActiveFlow, String> {
        let key = ctx.flow_key();
        let timeout = Duration::from_millis(self.cfg.limits.flow_acquire_timeout_ms);
        let (lease, preempted) = self
            .flows
            .acquire(key, &ctx.txid, timeout)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(pre) = preempted
            && let Some(p) = self.txns.take(&pre)
        {
            self.finish_pending(p);
        }
        let synth = TcpSynth::new(key, &ctx.txid).map_err(|e| e.to_string())?;
        let mut flow = ActiveFlow {
            lease,
            synth,
            replay_ok: true,
        };
        let hs = flow.synth.handshake();
        self.send_frames(&mut flow, hs);
        Ok(flow)
    }

    fn close_flow(&self, mut flow: ActiveFlow) {
        let fin = flow.synth.close();
        self.send_frames(&mut flow, fin);
        self.flows.release(&flow.lease);
    }

    /// Closes a REQMOD-only transaction immediately (preempted or
    /// replaced): FIN, alerts seen so far, transaction record. Later alerts
    /// of the retired flow are reported unattributed.
    fn finish_pending(&self, p: PendingTxn) {
        let PendingTxn {
            ctx,
            synth,
            lease,
            reuse,
            ..
        } = p;
        let obs = lease.observation();
        self.close_flow(ActiveFlow {
            lease,
            synth,
            replay_ok: true,
        });
        let policy = self.policy().unwrap_or_default();
        self.report_pending(&ctx, reuse, &policy, &obs);
    }

    fn report_pending(
        &self,
        ctx: &TxnContext,
        reuse: Option<VerdictVersions>,
        policy: &DropPolicy,
        obs: &FlowObservation,
    ) {
        self.emit_alerts(ctx, policy, obs, None);
        let (result, outcome, reason) = match reuse {
            Some(v) => (
                ProxyResult::Hit,
                InspectionOutcome::CachedVerdict { versions: v },
                Some("served under a recorded verdict".into()),
            ),
            None => (
                ProxyResult::Incomplete,
                obs.alerts
                    .first()
                    .map_or(InspectionOutcome::NotApplicable, |a| {
                        InspectionOutcome::Alerted {
                            sid: a.sid,
                            rev: a.rev,
                        }
                    }),
                Some("no RESPMOD observed".into()),
            ),
        };
        self.emit_txn(
            ctx,
            TxnSummary {
                status: 0,
                result,
                to_client: 0,
                from_origin: 0,
                reason,
                outcome,
            },
        );
    }

    /// Expires REQMOD-only transactions older than the idle timeout: sends
    /// the FINs, waits (bounded by `flow_close_deadline_ms` overall) for
    /// the flow ends so late request-side alerts are still attributed, then
    /// reports and releases them.
    pub async fn sweep(&self, now: Instant) -> usize {
        let expired = self.txns.take_expired(
            now,
            Duration::from_millis(self.cfg.limits.txn_idle_timeout_ms),
        );
        let n = expired.len();
        if n == 0 {
            return 0;
        }
        let policy = self.policy().unwrap_or_default();
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(self.cfg.hold.flow_close_deadline_ms);
        let mut closing = Vec::with_capacity(n);
        for p in expired {
            let PendingTxn {
                ctx,
                synth,
                lease,
                reuse,
                ..
            } = p;
            // Active while closing: a new transaction on the tuple waits.
            let owned = self.flows.activate(&lease);
            let mut flow = ActiveFlow {
                lease,
                synth,
                replay_ok: true,
            };
            let fin = flow.synth.close();
            self.send_frames(&mut flow, fin);
            closing.push((ctx, flow, reuse, owned));
        }
        for (ctx, flow, reuse, owned) in closing {
            let obs = if owned {
                self.wait_inspection(&flow.lease, &policy, deadline, false)
                    .await
                    .0
            } else {
                flow.lease.observation()
            };
            self.flows.release(&flow.lease);
            self.report_pending(&ctx, reuse, &policy, &obs);
        }
        n
    }

    fn emit_txn(&self, ctx: &TxnContext, s: TxnSummary) {
        self.emit(IcapdEvent::Transaction(ProxyTransaction {
            txid: ctx.txid.clone(),
            ts: self.clock.now(),
            client_addr: ctx.client_ip,
            client_id: None,
            method: ctx.method.clone(),
            sanitized_url: sanitize_url(&ctx.url),
            origin_host: ctx.host.clone().unwrap_or_default(),
            status: s.status,
            result: s.result,
            bytes_to_client: Bytes(s.to_client),
            bytes_from_origin: Bytes(s.from_origin),
            treatment: ctx.treatment,
            reason: s.reason,
            outcome: s.outcome,
        }));
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_security(
        &self,
        ctx: &TxnContext,
        component: Component,
        category: EventCategory,
        severity: Severity,
        rule: Option<RuleRef>,
        description: String,
        action: Action,
        outcome: InspectionOutcome,
        bytes_before_action: Option<u64>,
    ) {
        self.emit(IcapdEvent::Security(security_event(SecurityParams {
            ctx: Some(ctx),
            component,
            category,
            severity,
            rule,
            description,
            action,
            outcome,
            bytes_before_action,
            now: self.clock.now(),
        })));
    }

    /// Error event for an alert whose rule metadata is untrusted (it was
    /// reported as an alert and did not drop).
    fn untrusted_metadata_event(
        &self,
        ctx: Option<&TxnContext>,
        policy: &DropPolicy,
        a: &crate::eve::EveAlert,
        why: &str,
    ) -> SecurityEvent {
        tracing::error!(
            sid = a.sid,
            rev = a.rev,
            problem = why,
            "payload alert with untrusted rule metadata: not enforced"
        );
        let mut ev = security_event(SecurityParams {
            ctx,
            component: Component::PayloadSuricata,
            category: EventCategory::PayloadIds,
            severity: Severity::High,
            rule: Some(policy.rule_ref(a)),
            description: format!(
                "untrusted rule metadata on payload signature {} ({why}); not enforced",
                a.sid
            ),
            action: Action::Allowed,
            outcome: InspectionOutcome::ScanError {
                detail: format!("untrusted rule metadata: {why}"),
            },
            bytes_before_action: None,
            now: self.clock.now(),
        });
        ev.src = Some(a.src);
        ev.dst = Some(a.dst);
        ev
    }

    /// Reports alerts that did not block.
    fn emit_alerts(
        &self,
        ctx: &TxnContext,
        policy: &DropPolicy,
        obs: &FlowObservation,
        skip_sid: Option<u32>,
    ) {
        for a in &obs.alerts {
            if Some(a.sid) == skip_sid {
                continue;
            }
            if let Some(why) = &a.metadata_error {
                let ev = self.untrusted_metadata_event(Some(ctx), policy, a, why);
                self.emit(IcapdEvent::Security(ev));
            }
            let rule = policy.rule_ref(a);
            self.emit_security(
                ctx,
                Component::PayloadSuricata,
                EventCategory::PayloadIds,
                Severity::from_suricata_priority(a.severity),
                Some(rule),
                a.msg
                    .clone()
                    .unwrap_or_else(|| format!("payload signature {}", a.sid)),
                Action::Alerted,
                InspectionOutcome::Alerted {
                    sid: a.sid,
                    rev: a.rev,
                },
                None,
            );
        }
    }

    fn first_alert_outcome(obs: &FlowObservation) -> InspectionOutcome {
        obs.alerts
            .first()
            .map_or(InspectionOutcome::Clean, |a| InspectionOutcome::Alerted {
                sid: a.sid,
                rev: a.rev,
            })
    }

    async fn send_block_page(
        &self,
        tx: &mut Transaction<'_>,
        reason: BlockReason,
    ) -> Result<(), IcapError> {
        self.send_block_page_for(tx, reason, None).await
    }

    /// The block page naming `rule` (an approved IPS drop) and the
    /// transaction reference Squid sent (`X-Vop-Txid`).
    async fn send_block_page_for(
        &self,
        tx: &mut Transaction<'_>,
        reason: BlockReason,
        rule: Option<&RuleRef>,
    ) -> Result<(), IcapError> {
        let signature = rule.map(|r| match &r.msg {
            Some(msg) => format!("{r} ({msg})"),
            None => r.to_string(),
        });
        let txid = tx.head.headers.get(crate::txn::H_TXID).map(str::to_owned);
        let details = BlockDetails {
            signature: signature.as_deref(),
            txn_ref: crate::block_page::txn_ref(txid.as_deref()),
        };
        let (head, body) = block_page_with(reason, &details);
        tx.respond_http(&head, body.as_deref()).await
    }

    /// Stops a RESPMOD answer after a block, scan error or late oversize:
    /// a complete block page when nothing of the response went to Squid
    /// yet (the deferred head is replaced), otherwise an abort without the
    /// final chunk. True if the block page was sent.
    async fn stop_response(&self, tx: &mut Transaction<'_>, reason: BlockReason) -> bool {
        self.stop_response_for(tx, reason, None).await
    }

    /// [`Self::stop_response`] whose block page names `rule`.
    async fn stop_response_for(
        &self,
        tx: &mut Transaction<'_>,
        reason: BlockReason,
        rule: Option<&RuleRef>,
    ) -> bool {
        if !tx.response_committed() {
            match self.send_block_page_for(tx, reason, rule).await {
                Ok(()) => return true,
                Err(e) => tracing::debug!(error = %e, "block page not sent; aborting"),
            }
        }
        tx.abort().await;
        false
    }

    async fn pass_request(
        &self,
        tx: &mut Transaction<'_>,
        req: &HttpRequestHead,
        body: Option<&[u8]>,
    ) -> Result<(), IcapError> {
        if tx.can_204() {
            tx.respond_204().await
        } else {
            tx.respond_request(req, body).await
        }
    }

    // ------------------------------------------------------------ REQMOD

    async fn reqmod(&self, tx: &mut Transaction<'_>) -> Result<(), IcapError> {
        let req = tx
            .req_hdr
            .clone()
            .ok_or(IcapError::Protocol("REQMOD without req-hdr"))?;
        // 0. A CONNECT Squid marked as a connection setup (explicit tunnel
        //    request, intercepted TLS before its bump, excluded splice)
        //    carries no content: unmodified. Every other CONNECT, e.g. one
        //    inside a bumped connection, is refused in step 4 (SEC-005).
        if let Some(kind) = crate::txn::connect_setup(&tx.head.headers, &req) {
            tracing::debug!(?kind, "connection-setup CONNECT passed unmodified");
            return self.pass_request(tx, &req, None).await;
        }
        let ctx = TxnContext::from_icap(&tx.head.headers, &req, self.cfg.squid.explicit_port);
        let now = self.clock.now();

        // 1. Enrollment probe.
        if crate::probe::is_probe_host(&req, &self.cfg.probe.host) {
            return self.answer_probe(tx, &req, &ctx, now).await;
        }

        // 2. Quarantined object: zero-body 403 for any request or range.
        let key = cache_key_hash(&req.method, &ctx.url);
        if let Some(item) = self.quarantine.lookup_key(&key, now) {
            match item.state {
                QuarantineState::Quarantined | QuarantineState::Reinspecting => {
                    self.emit_security(
                        &ctx,
                        Component::Icapd,
                        EventCategory::Malware,
                        Severity::Medium,
                        None,
                        "request for a quarantined object refused".into(),
                        Action::Blocked,
                        InspectionOutcome::Quarantined,
                        Some(0),
                    );
                    self.emit_txn(
                        &ctx,
                        TxnSummary {
                            status: 403,
                            result: ProxyResult::Quarantined,
                            to_client: 0,
                            from_origin: 0,
                            reason: Some(BlockReason::Quarantined.as_str().into()),
                            outcome: InspectionOutcome::Quarantined,
                        },
                    );
                    return self.send_block_page(tx, BlockReason::Quarantined).await;
                }
                QuarantineState::CleanVerified => {
                    if let Err(e) = self.quarantine.release_clean(item.id) {
                        tracing::warn!(error = %e, "quarantine release failed");
                    }
                }
                QuarantineState::MalwareDeleted => {}
            }
        }

        // 3. Verdict reuse (D12).
        let reuse = self.reuse(&key, &ctx).await;
        let reuse = match reuse {
            Ok(r) => r,
            Err(detail) => {
                return self
                    .reject_request(
                        tx,
                        &ctx,
                        BlockReason::ScanError,
                        InspectionOutcome::ScanError { detail },
                    )
                    .await;
            }
        };

        // 4. Uninspectable requests.
        if let Some(reason) = uninspectable_request(&req)
            && self.cfg.mandatory_scope
        {
            return self
                .reject_request(
                    tx,
                    &ctx,
                    BlockReason::Uninspectable,
                    InspectionOutcome::Uninspectable { reason },
                )
                .await;
        }

        // 5. Request body (bounded) and replay.
        let body = if tx.has_body() {
            tx.ensure_continued().await?;
            match tx.read_body_to_vec(self.cfg.limits.max_request_body).await {
                Ok(b) => Some(b),
                Err(IcapError::TooLarge) => {
                    return self
                        .reject_request(
                            tx,
                            &ctx,
                            BlockReason::RequestTooLarge,
                            InspectionOutcome::LimitExceededKnown,
                        )
                        .await;
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let policy = match self.policy() {
            Ok(p) => p,
            Err(e) => {
                return self
                    .reject_request(
                        tx,
                        &ctx,
                        BlockReason::ScanError,
                        InspectionOutcome::ScanError {
                            detail: e.to_string(),
                        },
                    )
                    .await;
            }
        };
        let mut flow = match self.open_flow(&ctx).await {
            Ok(f) => f,
            Err(detail) => {
                return self
                    .reject_request(
                        tx,
                        &ctx,
                        BlockReason::ScanError,
                        InspectionOutcome::ScanError { detail },
                    )
                    .await;
            }
        };
        let data = flow.synth.client_data(&replay_request_bytes(
            &req,
            body.as_deref().unwrap_or_default(),
        ));
        self.send_frames(&mut flow, data);
        if !flow.replay_ok && self.cfg.mandatory_scope {
            self.close_flow(flow);
            let detail = "payload replay failed".to_owned();
            return self
                .reject_request(
                    tx,
                    &ctx,
                    BlockReason::ScanError,
                    InspectionOutcome::ScanError { detail },
                )
                .await;
        }

        // 6. IPS: request-side drop before anything reaches the origin.
        if self.mode() == IdsMode::Ips && self.cfg.hold.request_verdict_wait_ms > 0 {
            let mut rx = flow.lease.watch();
            let wait = Duration::from_millis(self.cfg.hold.request_verdict_wait_ms);
            let _ = tokio::time::timeout(
                wait,
                rx.wait_for(|o| policy.first_block(IdsMode::Ips, o).is_some()),
            )
            .await;
        }
        let obs = flow.lease.observation();
        if let Some(b) = policy.first_block(self.mode(), &obs) {
            let rule = policy.rule_ref(b);
            self.emit_alerts(&ctx, &policy, &obs, Some(b.sid));
            self.close_flow(flow);
            self.emit_security(
                &ctx,
                Component::PayloadSuricata,
                EventCategory::PayloadIds,
                Severity::from_suricata_priority(b.severity),
                Some(rule.clone()),
                format!("request blocked by approved drop rule {rule}"),
                Action::Blocked,
                InspectionOutcome::IpsBlocked {
                    sid: rule.sid,
                    rev: rule.rev,
                },
                Some(0),
            );
            self.emit_txn(
                &ctx,
                TxnSummary {
                    status: 403,
                    result: ProxyResult::Rejected,
                    to_client: 0,
                    from_origin: 0,
                    reason: Some(BlockReason::IpsBlocked.as_str().into()),
                    outcome: InspectionOutcome::IpsBlocked {
                        sid: rule.sid,
                        rev: rule.rev,
                    },
                },
            );
            return self
                .send_block_page_for(tx, BlockReason::IpsBlocked, Some(&rule))
                .await;
        }

        // 7. Pending until RESPMOD (or expiry for cache hits).
        if !self.flows.set_idle(&flow.lease) {
            tracing::debug!(txid = %ctx.txid, "flow lease lost during REQMOD");
        }
        let covered = match reuse {
            ReuseOutcome::Covered(v) => Some(v),
            _ => None,
        };
        let ActiveFlow { lease, synth, .. } = flow;
        if let Some(old) = self.txns.insert(PendingTxn {
            ctx,
            synth,
            lease,
            reuse: covered,
            created: Instant::now(),
        }) {
            self.finish_pending(old);
        }
        self.pass_request(tx, &req, body.as_deref()).await
    }

    async fn reuse(&self, key: &str, ctx: &TxnContext) -> Result<ReuseOutcome, String> {
        if ctx.method != "GET" && ctx.method != "HEAD" {
            return Ok(ReuseOutcome::Miss);
        }
        let current = self.current_versions().unwrap_or(VerdictVersions {
            payload_rules_version: "unknown".into(),
            av_sig_version: "unknown".into(),
            policy_version: "unknown".into(),
        });
        let out = apply_reuse(
            &self.verdicts,
            self.purger.as_ref(),
            key,
            &ctx.url,
            &current,
            self.cfg.mandatory_scope,
        )
        .await
        .map_err(|e| e.to_string())?;
        if let ReuseOutcome::Purged(reason) = &out {
            tracing::debug!(txid = %ctx.txid, %reason, "cache entry purged for re-inspection");
        }
        Ok(out)
    }

    async fn reject_request(
        &self,
        tx: &mut Transaction<'_>,
        ctx: &TxnContext,
        reason: BlockReason,
        outcome: InspectionOutcome,
    ) -> Result<(), IcapError> {
        let category = if matches!(outcome, InspectionOutcome::Uninspectable { .. }) {
            EventCategory::TlsLimitation
        } else {
            EventCategory::PayloadIds
        };
        self.emit_security(
            ctx,
            Component::Icapd,
            category,
            Severity::Medium,
            None,
            format!("request refused: {}", reason.as_str()),
            Action::Blocked,
            outcome.clone(),
            Some(0),
        );
        self.emit_txn(
            ctx,
            TxnSummary {
                status: 403,
                result: ProxyResult::Rejected,
                to_client: 0,
                from_origin: 0,
                reason: Some(reason.as_str().into()),
                outcome,
            },
        );
        self.send_block_page(tx, reason).await
    }

    async fn answer_probe(
        &self,
        tx: &mut Transaction<'_>,
        req: &HttpRequestHead,
        ctx: &TxnContext,
        now: UtcTimestamp,
    ) -> Result<(), IcapError> {
        if tx.has_body() {
            tx.ensure_continued().await?;
            tx.drain_body().await?;
        }
        let arms = self.arms.get().ok();
        let key = load_probe_key(&self.cfg.paths.probe_key).ok();
        let fp = load_ca_fp(&self.cfg.paths.ca_fingerprint).ok();
        let inputs = ProbeInputs {
            arms: arms.as_deref(),
            key: key.as_ref().map(|k| k.expose().as_slice()),
            ca_fp: fp.as_deref(),
        };
        match crate::probe::answer(&self.cfg.probe.host, req, ctx.client_ip, now, &inputs) {
            ProbeAnswer::Browser { head, body } => tx.respond_http(&head, Some(&body)).await,
            ProbeAnswer::Answer {
                head,
                body,
                completed,
            } => {
                tracing::info!(client = %completed.client_ip, "enrollment probe answered");
                self.emit(IcapdEvent::ProbeCompleted(completed));
                tx.respond_http(&head, Some(&body)).await
            }
            ProbeAnswer::Reject { head, body, reason } => {
                tracing::info!(?reason, "enrollment probe refused");
                tx.respond_http(&head, Some(&body)).await
            }
            ProbeAnswer::NotProbe => self.pass_request(tx, req, None).await,
        }
    }

    // ----------------------------------------------------------- RESPMOD

    async fn flow_for_response(
        &self,
        ctx: &TxnContext,
        req: &HttpRequestHead,
    ) -> Result<(ActiveFlow, Option<VerdictVersions>), String> {
        // A preempted pending flow was closed by its preemptor: replay afresh.
        if let Some(p) = self.txns.take(&ctx.txid)
            && self.flows.activate(&p.lease)
        {
            return Ok((
                ActiveFlow {
                    lease: p.lease,
                    synth: p.synth,
                    replay_ok: true,
                },
                p.reuse,
            ));
        }
        let mut flow = self.open_flow(ctx).await?;
        let data = flow.synth.client_data(&replay_request_bytes(req, &[]));
        self.send_frames(&mut flow, data);
        Ok((flow, None))
    }

    async fn respmod(&self, tx: &mut Transaction<'_>) -> Result<(), IcapError> {
        let res = tx
            .res_hdr
            .clone()
            .ok_or(IcapError::Protocol("RESPMOD without res-hdr"))?;
        let req = tx.req_hdr.clone().unwrap_or_else(default_request);
        let ctx = TxnContext::from_icap(&tx.head.headers, &req, self.cfg.squid.explicit_port);
        let limit = self.effective_limit();
        let declared = res.content_length().ok().flatten();
        let eligible = cache_eligible(&req, &res);

        // Uninspectable content under mandatory scope.
        if let Some(reason) = uninspectable_response(&res)
            && self.cfg.mandatory_scope
        {
            if let Some(p) = self.txns.take(&ctx.txid) {
                self.finish_pending_silent(p);
            }
            return self
                .reject_response(
                    tx,
                    &ctx,
                    BlockReason::Uninspectable,
                    InspectionOutcome::Uninspectable { reason },
                    0,
                )
                .await;
        }

        // Known oversize (17.3).
        if is_known_oversize(declared, limit) {
            if let Some(p) = self.txns.take(&ctx.txid) {
                self.finish_pending_silent(p);
            }
            return self
                .known_oversize(tx, &ctx, &req, &res, declared, eligible)
                .await;
        }
        // Range response of a representation known to exceed the limit:
        // zero-body 403, never quarantined (partial body).
        if is_known_oversize_range(&res, limit) {
            if let Some(p) = self.txns.take(&ctx.txid) {
                self.finish_pending_silent(p);
            }
            return self
                .known_oversize(tx, &ctx, &req, &res, complete_length(&res), false)
                .await;
        }

        let policy = match self.policy() {
            Ok(p) => p,
            Err(e) => {
                if let Some(p) = self.txns.take(&ctx.txid) {
                    self.finish_pending_silent(p);
                }
                return self
                    .reject_response(
                        tx,
                        &ctx,
                        BlockReason::ScanError,
                        InspectionOutcome::ScanError {
                            detail: e.to_string(),
                        },
                        0,
                    )
                    .await;
            }
        };
        let (mut flow, _reuse) = match self.flow_for_response(&ctx, &req).await {
            Ok(f) => f,
            Err(detail) => {
                return self
                    .reject_response(
                        tx,
                        &ctx,
                        BlockReason::ScanError,
                        InspectionOutcome::ScanError { detail },
                        0,
                    )
                    .await;
            }
        };
        let head = flow.synth.server_data(&res.to_bytes());
        self.send_frames(&mut flow, head);
        let rechunk = is_chunked(&res.headers);

        if !tx.has_body() {
            return self.finish_null_body(tx, &ctx, &res, flow, &policy).await;
        }

        tx.ensure_continued().await?;
        // Spool for late-oversize quarantine (eligible, unknown length).
        let mut spool: Option<QuarantineWriter> = if eligible && declared.is_none() {
            self.quarantine
                .begin(
                    self.new_object(&ctx, &req, &res, None, QuarantineReason::LateOversize),
                    self.cfg.limits.cache_max_object,
                )
                .await
                .ok()
        } else {
            None
        };
        // The ICAP/HTTP head is sent with the first released body byte
        // (after the tail-hold window) or at the end: until then a block,
        // scan error or late oversize is answered with a block page
        // instead of a truncated `200` (design 14.3 step 4, AV-004).
        tx.defer_response_stream(&res)?;
        let window = usize::try_from(self.cfg.hold.window).unwrap_or(usize::MAX);
        let mut hold = TailHold::new(window);
        let mut from_origin: u64 = 0;
        let mut hasher = Sha256::new();
        loop {
            let chunk = match tx.next_body_chunk().await {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => {
                    // Origin/Squid side failed mid-body: incomplete, never clean.
                    tx.abort().await;
                    let obs = flow.lease.observation();
                    self.close_flow(flow);
                    self.emit_alerts(&ctx, &policy, &obs, None);
                    if let Some(s) = spool.take() {
                        s.discard().await;
                    }
                    self.emit_txn(
                        &ctx,
                        TxnSummary {
                            status: res.status,
                            result: ProxyResult::Incomplete,
                            to_client: hold.released(),
                            from_origin,
                            reason: Some("ICAP body stream failed".into()),
                            outcome: InspectionOutcome::ScanError {
                                detail: e.to_string(),
                            },
                        },
                    );
                    return Err(e);
                }
            };
            from_origin += chunk.len() as u64;
            hasher.update(&chunk);
            if let Some(s) = spool.as_mut()
                && s.write(&chunk).await.is_err()
                && let Some(s) = spool.take()
            {
                s.discard().await;
            }
            if exceeds_late(from_origin, limit) {
                return self
                    .late_oversize(
                        tx,
                        &ctx,
                        &res,
                        flow,
                        &policy,
                        spool,
                        hold.released(),
                        from_origin,
                    )
                    .await;
            }
            let replay = if rechunk {
                let mut c = Vec::with_capacity(chunk.len() + 16);
                encode_chunk(&chunk, &mut c);
                flow.synth.server_data(&c)
            } else {
                flow.synth.server_data(&chunk)
            };
            self.send_frames(&mut flow, replay);
            let obs = flow.lease.observation();
            if let Some(b) = policy.first_block(self.mode(), &obs) {
                let rule = policy.rule_ref(b);
                if let Some(s) = spool.take() {
                    s.discard().await;
                }
                return self
                    .terminate_blocked(
                        tx,
                        &ctx,
                        &req,
                        flow,
                        &policy,
                        rule,
                        hold.released(),
                        from_origin,
                    )
                    .await;
            }
            let out = hold.push(&chunk);
            tx.send_body(&out).await?;
        }
        if let Some(s) = spool.take() {
            s.discard().await;
        }
        if rechunk {
            let last = flow.synth.server_data(crate::icap::chunked::LAST_CHUNK);
            self.send_frames(&mut flow, last);
        }
        // Origin EOF: FIN, then wait for the payload verdict.
        let (obs, ended) = self.close_and_wait(&mut flow, &policy).await;
        let verdict = if flow.replay_ok {
            policy.finalize(self.mode(), &obs, ended)
        } else {
            FinalVerdict::ScanError("payload replay failed".into())
        };
        let released_before = hold.released();
        match verdict {
            FinalVerdict::Block(rule) => {
                self.flows.release(&flow.lease);
                self.terminate_after_close(
                    tx,
                    &ctx,
                    &req,
                    &policy,
                    &obs,
                    rule,
                    released_before,
                    from_origin,
                )
                .await
            }
            FinalVerdict::ScanError(detail) if self.cfg.mandatory_scope => {
                self.flows.release(&flow.lease);
                let paged = self.stop_response(tx, BlockReason::ScanError).await;
                self.emit_alerts(&ctx, &policy, &obs, None);
                let outcome = InspectionOutcome::ScanError {
                    detail: detail.clone(),
                };
                self.emit_security(
                    &ctx,
                    Component::Icapd,
                    EventCategory::PayloadIds,
                    Severity::High,
                    None,
                    detail,
                    if paged {
                        Action::Blocked
                    } else {
                        Action::Terminated
                    },
                    outcome.clone(),
                    Some(released_before),
                );
                self.emit_txn(
                    &ctx,
                    TxnSummary {
                        status: if paged { 403 } else { res.status },
                        result: if paged {
                            ProxyResult::Rejected
                        } else {
                            ProxyResult::Incomplete
                        },
                        to_client: released_before,
                        from_origin,
                        reason: Some(BlockReason::ScanError.as_str().into()),
                        outcome,
                    },
                );
                Ok(())
            }
            FinalVerdict::ScanError(detail) => {
                // Outside mandatory scope: delivered, but never reported or
                // recorded as a complete inspection.
                self.flows.release(&flow.lease);
                let tail = hold.drain();
                tx.send_body(&tail).await?;
                tx.finish().await?;
                self.emit_alerts(&ctx, &policy, &obs, None);
                let outcome = self.scan_error_delivered(&ctx, detail, hold.released());
                self.emit_txn(
                    &ctx,
                    TxnSummary {
                        status: res.status,
                        result: ProxyResult::Miss,
                        to_client: hold.released(),
                        from_origin,
                        reason: Some(REASON_SCAN_ERROR_DELIVERED.into()),
                        outcome,
                    },
                );
                Ok(())
            }
            FinalVerdict::Release => {
                self.flows.release(&flow.lease);
                let tail = hold.drain();
                tx.send_body(&tail).await?;
                tx.finish().await?;
                self.emit_alerts(&ctx, &policy, &obs, None);
                let outcome = Self::first_alert_outcome(&obs);
                if eligible {
                    self.record_verdict(
                        &ctx,
                        &req,
                        &res,
                        from_origin,
                        hex::encode(hasher.finalize()),
                        outcome.clone(),
                    );
                }
                self.emit_txn(
                    &ctx,
                    TxnSummary {
                        status: res.status,
                        result: ProxyResult::Miss,
                        to_client: hold.released(),
                        from_origin,
                        reason: None,
                        outcome,
                    },
                );
                Ok(())
            }
        }
    }

    /// Reports a payload scan error outside mandatory scope (delivered).
    fn scan_error_delivered(
        &self,
        ctx: &TxnContext,
        detail: String,
        released: u64,
    ) -> InspectionOutcome {
        let outcome = InspectionOutcome::ScanError {
            detail: detail.clone(),
        };
        self.emit_security(
            ctx,
            Component::Icapd,
            EventCategory::PayloadIds,
            Severity::Medium,
            None,
            format!("payload inspection incomplete, delivered outside mandatory scope: {detail}"),
            Action::Allowed,
            outcome.clone(),
            Some(released),
        );
        outcome
    }

    /// FIN and wait for the end of inspection (or deadline / blocking alert).
    async fn close_and_wait(
        &self,
        flow: &mut ActiveFlow,
        policy: &DropPolicy,
    ) -> (FlowObservation, bool) {
        let fin = flow.synth.close();
        self.send_frames(flow, fin);
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(self.cfg.hold.flow_close_deadline_ms);
        self.wait_inspection(&flow.lease, policy, deadline, true)
            .await
    }

    /// Waits until inspection of the flow is complete: the eve `flow`
    /// record, or (if `http_marker` and `http_end_grace_ms > 0`) the eve
    /// `http` record of the replayed transaction followed by the grace for
    /// late alerts; a blocking alert ends the wait early. Returns the
    /// observation and whether inspection completed before `deadline`.
    async fn wait_inspection(
        &self,
        lease: &FlowLease,
        policy: &DropPolicy,
        deadline: tokio::time::Instant,
        http_marker: bool,
    ) -> (FlowObservation, bool) {
        let mode = self.mode();
        let grace = Duration::from_millis(self.cfg.hold.http_end_grace_ms);
        let use_http = http_marker && !grace.is_zero();
        let mut rx = lease.watch();
        let done = |o: &FlowObservation| o.ended.is_some() || policy.first_block(mode, o).is_some();
        let _ = tokio::time::timeout_at(
            deadline,
            rx.wait_for(|o| done(o) || (use_http && o.http_logged > 0)),
        )
        .await;
        let obs = lease.observation();
        if done(&obs) {
            let ended = obs.ended.is_some();
            return (obs, ended);
        }
        if use_http && obs.http_logged > 0 {
            // The transaction is logged: give stream-level alerts a short grace.
            let _ = tokio::time::timeout(grace, rx.wait_for(done)).await;
            return (lease.observation(), true);
        }
        (obs, false)
    }

    /// Closes a pending REQMOD flow whose RESPMOD is answered without a
    /// replay, reporting the alerts it already collected.
    fn finish_pending_silent(&self, p: PendingTxn) {
        let obs = p.lease.observation();
        self.close_flow(ActiveFlow {
            lease: p.lease,
            synth: p.synth,
            replay_ok: true,
        });
        let policy = self.policy().unwrap_or_default();
        self.emit_alerts(&p.ctx, &policy, &obs, None);
    }

    async fn finish_null_body(
        &self,
        tx: &mut Transaction<'_>,
        ctx: &TxnContext,
        res: &HttpResponseHead,
        mut flow: ActiveFlow,
        policy: &DropPolicy,
    ) -> Result<(), IcapError> {
        let (obs, ended) = self.close_and_wait(&mut flow, policy).await;
        self.flows.release(&flow.lease);
        let verdict = if flow.replay_ok {
            policy.finalize(self.mode(), &obs, ended)
        } else {
            FinalVerdict::ScanError("payload replay failed".into())
        };
        match verdict {
            FinalVerdict::Block(rule) => {
                self.emit_alerts(ctx, policy, &obs, Some(rule.sid));
                let outcome = InspectionOutcome::IpsBlocked {
                    sid: rule.sid,
                    rev: rule.rev,
                };
                self.emit_security(
                    ctx,
                    Component::PayloadSuricata,
                    EventCategory::PayloadIds,
                    Severity::High,
                    Some(rule.clone()),
                    format!("response blocked by approved drop rule {rule}"),
                    Action::Blocked,
                    outcome.clone(),
                    Some(0),
                );
                self.emit_txn(
                    ctx,
                    TxnSummary {
                        status: 403,
                        result: ProxyResult::Rejected,
                        to_client: 0,
                        from_origin: 0,
                        reason: Some(BlockReason::IpsBlocked.as_str().into()),
                        outcome,
                    },
                );
                self.send_block_page_for(tx, BlockReason::IpsBlocked, Some(&rule))
                    .await
            }
            FinalVerdict::ScanError(detail) if self.cfg.mandatory_scope => {
                self.emit_alerts(ctx, policy, &obs, None);
                self.reject_response(
                    tx,
                    ctx,
                    BlockReason::ScanError,
                    InspectionOutcome::ScanError { detail },
                    0,
                )
                .await
            }
            FinalVerdict::ScanError(detail) => {
                self.emit_alerts(ctx, policy, &obs, None);
                let outcome = self.scan_error_delivered(ctx, detail, 0);
                self.emit_txn(
                    ctx,
                    TxnSummary {
                        status: res.status,
                        result: ProxyResult::Miss,
                        to_client: 0,
                        from_origin: 0,
                        reason: Some(REASON_SCAN_ERROR_DELIVERED.into()),
                        outcome,
                    },
                );
                if tx.can_204() {
                    tx.respond_204().await
                } else {
                    tx.respond_http(res, None).await
                }
            }
            FinalVerdict::Release => {
                self.emit_alerts(ctx, policy, &obs, None);
                let outcome = Self::first_alert_outcome(&obs);
                self.emit_txn(
                    ctx,
                    TxnSummary {
                        status: res.status,
                        result: ProxyResult::Miss,
                        to_client: 0,
                        from_origin: 0,
                        reason: None,
                        outcome,
                    },
                );
                if tx.can_204() {
                    tx.respond_204().await
                } else {
                    tx.respond_http(res, None).await
                }
            }
        }
    }

    async fn reject_response(
        &self,
        tx: &mut Transaction<'_>,
        ctx: &TxnContext,
        reason: BlockReason,
        outcome: InspectionOutcome,
        from_origin: u64,
    ) -> Result<(), IcapError> {
        let category = if matches!(outcome, InspectionOutcome::Uninspectable { .. }) {
            EventCategory::TlsLimitation
        } else {
            EventCategory::PayloadIds
        };
        self.emit_security(
            ctx,
            Component::Icapd,
            category,
            Severity::Medium,
            None,
            format!("response refused: {}", reason.as_str()),
            Action::Blocked,
            outcome.clone(),
            Some(0),
        );
        self.emit_txn(
            ctx,
            TxnSummary {
                status: 403,
                result: ProxyResult::Rejected,
                to_client: 0,
                from_origin,
                reason: Some(reason.as_str().into()),
                outcome,
            },
        );
        self.send_block_page(tx, reason).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn terminate_blocked(
        &self,
        tx: &mut Transaction<'_>,
        ctx: &TxnContext,
        req: &HttpRequestHead,
        flow: ActiveFlow,
        policy: &DropPolicy,
        rule: RuleRef,
        released: u64,
        from_origin: u64,
    ) -> Result<(), IcapError> {
        let obs = flow.lease.observation();
        self.close_flow(flow);
        self.terminate_after_close(tx, ctx, req, policy, &obs, rule, released, from_origin)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn terminate_after_close(
        &self,
        tx: &mut Transaction<'_>,
        ctx: &TxnContext,
        req: &HttpRequestHead,
        policy: &DropPolicy,
        obs: &FlowObservation,
        rule: RuleRef,
        released: u64,
        from_origin: u64,
    ) -> Result<(), IcapError> {
        let paged = self
            .stop_response_for(tx, BlockReason::IpsBlocked, Some(&rule))
            .await;
        self.emit_alerts(ctx, policy, obs, Some(rule.sid));
        let outcome = InspectionOutcome::IpsBlocked {
            sid: rule.sid,
            rev: rule.rev,
        };
        self.emit_security(
            ctx,
            Component::PayloadSuricata,
            EventCategory::PayloadIds,
            Severity::High,
            Some(rule.clone()),
            if paged {
                format!("response blocked by approved drop rule {rule}")
            } else {
                format!("transfer terminated by approved drop rule {rule}")
            },
            if paged {
                Action::Blocked
            } else {
                Action::Terminated
            },
            outcome.clone(),
            Some(released),
        );
        // Never a malicious hit: purge any cached copy and remember the verdict.
        let key = cache_key_hash(&req.method, &ctx.url);
        if let Err(e) = self.purger.purge(&ctx.url).await {
            tracing::warn!(error = %e, "purge after IPS block failed");
        }
        if let Some(v) = self.current_versions() {
            let _ = self.verdicts.put(&self.object_verdict(
                ctx,
                &key,
                "",
                0,
                "",
                None,
                outcome.clone(),
                &v,
            ));
        }
        self.emit_txn(
            ctx,
            TxnSummary {
                status: if paged { 403 } else { 0 },
                result: if paged {
                    ProxyResult::Rejected
                } else {
                    ProxyResult::Incomplete
                },
                to_client: released,
                from_origin,
                reason: Some(BlockReason::IpsBlocked.as_str().into()),
                outcome,
            },
        );
        Ok(())
    }

    fn new_object(
        &self,
        ctx: &TxnContext,
        req: &HttpRequestHead,
        res: &HttpResponseHead,
        declared: Option<u64>,
        reason: QuarantineReason,
    ) -> NewObject {
        NewObject {
            key_hash: cache_key_hash(&req.method, &ctx.url),
            url: ctx.url.clone(),
            sanitized_url: sanitize_url(&ctx.url),
            origin_host: ctx.host.clone().unwrap_or_default(),
            declared_length: declared,
            reason,
            request_head: String::from_utf8_lossy(&req.to_bytes()).into_owned(),
            response_head: String::from_utf8_lossy(&res.to_bytes()).into_owned(),
            etag: res.headers.get("ETag").map(str::to_owned),
            last_modified: res.headers.get("Last-Modified").map(str::to_owned),
            client: ctx.client_ip.map(|_| ctx.client_addr()),
            server: ctx.server_ip.map(|_| ctx.server_addr()),
        }
    }

    async fn known_oversize(
        &self,
        tx: &mut Transaction<'_>,
        ctx: &TxnContext,
        req: &HttpRequestHead,
        res: &HttpResponseHead,
        declared: Option<u64>,
        eligible: bool,
    ) -> Result<(), IcapError> {
        let mut writer = None;
        if eligible && tx.has_body() {
            match self
                .quarantine
                .begin(
                    self.new_object(ctx, req, res, declared, QuarantineReason::KnownOversize),
                    self.cfg.limits.cache_max_object,
                )
                .await
            {
                Ok(w) => {
                    // Ask for the rest of the body before answering.
                    tx.ensure_continued().await?;
                    writer = Some(w);
                }
                Err(e) => tracing::info!(error = %e, "known oversize object not quarantined"),
            }
        }
        let outcome = InspectionOutcome::LimitExceededKnown;
        self.emit_security(
            ctx,
            Component::Icapd,
            EventCategory::Malware,
            Severity::Medium,
            None,
            format!(
                "object larger than the verified scan limit ({} bytes declared)",
                declared.unwrap_or(0)
            ),
            Action::Blocked,
            outcome.clone(),
            Some(0),
        );
        self.send_block_page(tx, BlockReason::OversizeQuarantine)
            .await?;
        let mut from_origin = 0;
        let quarantined = match writer {
            Some(w) => self.fill_quarantine(tx, w, &mut from_origin).await,
            None => None,
        };
        let result = if quarantined.is_some() {
            ProxyResult::Quarantined
        } else {
            ProxyResult::Rejected
        };
        self.emit_txn(
            ctx,
            TxnSummary {
                status: 403,
                result,
                to_client: 0,
                from_origin,
                reason: Some(BlockReason::OversizeQuarantine.as_str().into()),
                outcome: if quarantined.is_some() {
                    InspectionOutcome::Quarantined
                } else {
                    outcome
                },
            },
        );
        Ok(())
    }

    /// Reads the rest of the body into a quarantine writer; commits only a
    /// complete object.
    async fn fill_quarantine(
        &self,
        tx: &mut Transaction<'_>,
        mut w: QuarantineWriter,
        from_origin: &mut u64,
    ) -> Option<QuarantineItem> {
        loop {
            match tx.next_body_chunk().await {
                Ok(Some(c)) => {
                    *from_origin += c.len() as u64;
                    if let Err(e) = w.write(&c).await {
                        tracing::info!(error = %e, "quarantine write stopped");
                        w.discard().await;
                        return None;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::info!(error = %e, "origin body incomplete; not quarantined");
                    w.discard().await;
                    return None;
                }
            }
        }
        match self.quarantine.commit(w, self.clock.now()).await {
            Ok(item) => {
                self.emit(IcapdEvent::Quarantine(item.clone()));
                Some(item)
            }
            Err(e) => {
                tracing::warn!(error = %e, "quarantine commit failed");
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn late_oversize(
        &self,
        tx: &mut Transaction<'_>,
        ctx: &TxnContext,
        res: &HttpResponseHead,
        flow: ActiveFlow,
        policy: &DropPolicy,
        spool: Option<QuarantineWriter>,
        released: u64,
        mut from_origin: u64,
    ) -> Result<(), IcapError> {
        // Nothing released yet (a hold window at or above the limit):
        // the zero-body oversize page instead of an aborted `200`.
        let paged = self
            .stop_response(tx, BlockReason::OversizeQuarantine)
            .await;
        let obs = flow.lease.observation();
        self.close_flow(flow);
        self.emit_alerts(ctx, policy, &obs, None);
        let outcome = InspectionOutcome::LimitExceededLate {
            released: Some(Bytes(released)),
        };
        self.emit_security(
            ctx,
            Component::Icapd,
            EventCategory::Malware,
            Severity::Medium,
            None,
            "object exceeded the verified scan limit while streaming".into(),
            if paged {
                Action::Blocked
            } else {
                Action::Terminated
            },
            outcome.clone(),
            Some(released),
        );
        let quarantined = match spool {
            Some(w) => self.fill_quarantine(tx, w, &mut from_origin).await,
            None => None,
        };
        self.emit_txn(
            ctx,
            TxnSummary {
                status: if paged { 403 } else { res.status },
                result: if quarantined.is_some() {
                    ProxyResult::Quarantined
                } else {
                    ProxyResult::Incomplete
                },
                to_client: released,
                from_origin,
                reason: Some("late oversize".into()),
                outcome,
            },
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn object_verdict(
        &self,
        ctx: &TxnContext,
        key: &str,
        filename: &str,
        size: u64,
        sha: &str,
        etag: Option<String>,
        outcome: InspectionOutcome,
        v: &VerdictVersions,
    ) -> ObjectVerdict {
        ObjectVerdict {
            key_hash: key.to_owned(),
            sanitized_url: sanitize_url(&ctx.url),
            origin_host: ctx.host.clone().unwrap_or_default(),
            filename: filename.to_owned(),
            size: Bytes(size),
            body_sha256: sha.to_owned(),
            etag,
            av_sig_version: v.av_sig_version.clone(),
            payload_rules_version: v.payload_rules_version.clone(),
            policy_version: v.policy_version.clone(),
            outcome,
            ts: self.clock.now(),
        }
    }

    fn record_verdict(
        &self,
        ctx: &TxnContext,
        req: &HttpRequestHead,
        res: &HttpResponseHead,
        size: u64,
        sha: String,
        outcome: InspectionOutcome,
    ) {
        const NO_VERSIONS: &str = "verdict versions file unavailable: verdicts are not recorded, cached objects are re-inspected";
        const STORE: &str = "verdict store write failing: verdicts are not recorded, cached objects are re-inspected";
        let Some(v) = self.current_versions() else {
            self.set_health(&self.health.versions_missing, true, NO_VERSIONS);
            return;
        };
        self.set_health(&self.health.versions_missing, false, NO_VERSIONS);
        let key = cache_key_hash(&req.method, &ctx.url);
        let ov = self.object_verdict(
            ctx,
            &key,
            &filename_of(&ctx.url, res),
            size,
            &sha,
            res.headers.get("ETag").map(str::to_owned),
            outcome,
            &v,
        );
        match self.verdicts.put(&ov) {
            Ok(()) => {
                self.set_health(&self.health.verdict_store_failing, false, STORE);
                self.emit(IcapdEvent::Verdict(ov));
            }
            Err(e) => {
                tracing::warn!(error = %e, "verdict not recorded");
                self.set_health(&self.health.verdict_store_failing, true, STORE);
            }
        }
    }

    /// Replays an object (headers + file body) on a fresh synthetic flow and
    /// returns the payload outcome.
    async fn replay_stored(
        &self,
        meta: &QuarantineMeta,
        body: &Path,
    ) -> Result<InspectionOutcome, String> {
        let req = HttpRequestHead::parse(meta.request_head.as_bytes())
            .unwrap_or_else(|_| default_request());
        let res =
            HttpResponseHead::parse(meta.response_head.as_bytes()).map_err(|e| e.to_string())?;
        let mut h = crate::icap::Headers::new();
        h.push(
            H_TXID,
            format!(
                "reinspect-{}-{}",
                meta.item.id.as_uuid().simple(),
                self.clock.now().as_millis()
            ),
        );
        if let Some(c) = meta.client {
            h.push(crate::txn::H_CLIENT_IP, c.ip().to_string());
        }
        if let Some(s) = meta.server {
            h.push(crate::txn::H_SERVER_IP, s.ip().to_string());
        }
        let ctx = TxnContext::from_icap(&h, &req, self.cfg.squid.explicit_port);
        let policy = self.policy().map_err(|e| e.to_string())?;
        let mut flow = self.open_flow(&ctx).await?;
        let r = flow.synth.client_data(&replay_request_bytes(&req, &[]));
        self.send_frames(&mut flow, r);
        let hd = flow.synth.server_data(&res.to_bytes());
        self.send_frames(&mut flow, hd);
        let rechunk = is_chunked(&res.headers);
        let mut f = match tokio::fs::File::open(body).await {
            Ok(f) => f,
            Err(e) => {
                self.close_flow(flow);
                return Err(e.to_string());
            }
        };
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = match f.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    self.close_flow(flow);
                    return Err(e.to_string());
                }
            };
            if n == 0 {
                break;
            }
            let data = if rechunk {
                let mut c = Vec::with_capacity(n + 16);
                encode_chunk(&buf[..n], &mut c);
                flow.synth.server_data(&c)
            } else {
                flow.synth.server_data(&buf[..n])
            };
            self.send_frames(&mut flow, data);
        }
        if rechunk {
            let last = flow.synth.server_data(crate::icap::chunked::LAST_CHUNK);
            self.send_frames(&mut flow, last);
        }
        let (obs, ended) = self.close_and_wait(&mut flow, &policy).await;
        self.flows.release(&flow.lease);
        if !flow.replay_ok {
            return Ok(InspectionOutcome::ScanError {
                detail: "payload replay failed".into(),
            });
        }
        self.emit_alerts(&ctx, &policy, &obs, None);
        Ok(match policy.finalize(self.mode(), &obs, ended) {
            FinalVerdict::Block(rule) => InspectionOutcome::IpsBlocked {
                sid: rule.sid,
                rev: rule.rev,
            },
            FinalVerdict::ScanError(detail) => InspectionOutcome::ScanError { detail },
            FinalVerdict::Release => Self::first_alert_outcome(&obs),
        })
    }

    /// Reports an alert that matched no live transaction.
    pub fn report_unmatched_alert(&self, a: &crate::eve::EveAlert) {
        let policy = self.policy().unwrap_or_default();
        let mut ev = security_event(SecurityParams {
            ctx: None,
            component: Component::PayloadSuricata,
            category: EventCategory::PayloadIds,
            severity: Severity::from_suricata_priority(a.severity),
            rule: Some(policy.rule_ref(a)),
            description: a
                .msg
                .clone()
                .unwrap_or_else(|| format!("payload signature {}", a.sid)),
            action: Action::Alerted,
            outcome: InspectionOutcome::Alerted {
                sid: a.sid,
                rev: a.rev,
            },
            bytes_before_action: None,
            now: self.clock.now(),
        });
        ev.src = Some(a.src);
        ev.dst = Some(a.dst);
        self.emit(IcapdEvent::Security(ev));
        if let Some(why) = &a.metadata_error {
            let err = self.untrusted_metadata_event(None, &policy, a, why);
            self.emit(IcapdEvent::Security(err));
        }
    }

    /// Service ISTag: prefix plus the policy version, at most
    /// [`MAX_ISTAG_LEN`] bytes (RFC 3507 4.7).
    pub fn istag_value(&self) -> String {
        let v = self
            .policy()
            .map(|p| p.version)
            .unwrap_or_else(|_| "error".into());
        istag_of(&self.cfg.istag_prefix, &v)
    }
}

#[async_trait]
impl IcapHandler for Engine {
    fn options(&self, service: &str) -> Option<ServiceOptions> {
        let method = match service {
            SERVICE_REQ => Method::Reqmod,
            SERVICE_RESP => Method::Respmod,
            _ => return None,
        };
        Some(ServiceOptions {
            method,
            service: format!("vOPNsense icapd {}", env!("CARGO_PKG_VERSION")),
            preview: Some(0),
            transfer_preview_all: true,
            allow_204: true,
            ttl_secs: 300,
        })
    }

    fn istag(&self) -> String {
        self.istag_value()
    }

    async fn handle(&self, tx: &mut Transaction<'_>) -> Result<(), IcapError> {
        match tx.head.method {
            Method::Reqmod => self.reqmod(tx).await,
            Method::Respmod => self.respmod(tx).await,
            Method::Options => Err(IcapError::Protocol("OPTIONS reached the handler")),
        }
    }
}

#[async_trait]
impl PayloadReplayer for Engine {
    async fn replay_object(
        &self,
        meta: &QuarantineMeta,
        body: &Path,
    ) -> Result<InspectionOutcome, String> {
        self.replay_stored(meta, body).await
    }
}

#[async_trait]
impl ControlBackend for Engine {
    fn reload(&self) -> ReloadReport {
        self.reload_files()
    }

    async fn status(&self) -> serde_json::Value {
        let policy = self.policy();
        let versions = self.current_versions();
        serde_json::json!({
            "mode": self.cfg.mode,
            "mandatory_scope": self.cfg.mandatory_scope,
            "effective_av_limit": self.effective_limit(),
            "configured_av_limit": self.cfg.limits.effective_av_limit,
            "limits_verified": self.verified_limits.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            "ips_policy_missing": self.ips_policy_missing(),
            "verdict_versions_missing": versions.is_none(),
            "verdict_store_failing": self.health.verdict_store_failing.load(Ordering::SeqCst),
            "hold_window": self.cfg.hold.window,
            "policy_version": policy.as_ref().ok().map(|p| p.version.clone()),
            "policy_error": policy.as_ref().err().map(|e| e.to_string()),
            "drop_rules": policy.as_ref().map(DropPolicy::drop_count).unwrap_or(0),
            "versions": versions,
            "verdicts": self.verdicts.count().unwrap_or(0),
            "verdicts_current": versions.as_ref().and_then(|v| self.verdicts.count_current(v).ok()).unwrap_or(0),
            "quarantine_used": self.quarantine.used(),
            "quarantine_quota": self.quarantine.quota(),
            "pending_transactions": self.txns.len(),
            "leased_flows": self.flows.len(),
        })
    }

    async fn scan_fixture(&self, fixture: &Fixture) -> Result<ScanResult, ControlError> {
        crate::control::scan_fixture(self.scanner.as_ref(), fixture).await
    }

    async fn limits_probe(&self) -> Result<EffectiveLimits, ControlError> {
        let l = probe_limits(self.scanner.as_ref(), &self.cfg.clamav, self.clock.now()).await?;
        if l.verified() {
            *self
                .verified_limits
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(l.clone());
        }
        Ok(l)
    }

    fn quarantine_list(&self) -> QuarantineList {
        self.quarantine.list()
    }

    async fn quarantine_reinspect(&self, id: QuarantineId) -> Result<QuarantineItem, ControlError> {
        let item = self
            .quarantine
            .reinspect(
                id,
                self.effective_limit(),
                self.scanner.as_ref(),
                self,
                self.clock.now(),
            )
            .await
            .map_err(control_error)?;
        if item.state == QuarantineState::MalwareDeleted
            && let Some(m) = self.quarantine.meta(id)
            && let Err(e) = self.purger.purge(&m.url).await
        {
            tracing::warn!(error = %e, "purge after malware reinspection failed");
        }
        self.emit(IcapdEvent::Quarantine(item.clone()));
        Ok(item)
    }

    fn quarantine_delete(&self, id: QuarantineId) -> Result<(), ControlError> {
        self.quarantine.delete(id).map_err(control_error)
    }
}

/// ISTag from a prefix and a policy version: version characters limited
/// to `[A-Za-z0-9.-]`, at most 24 of them, total at most [`MAX_ISTAG_LEN`].
pub fn istag_of(prefix: &str, version: &str) -> String {
    let v: String = version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .take(24)
        .collect();
    let mut tag = format!("{prefix}-{}", if v.is_empty() { "0" } else { v.as_str() });
    // Only ASCII remains (the prefix is validated ASCII; guard anyway).
    while tag.len() > MAX_ISTAG_LEN {
        tag.pop();
    }
    tag
}

fn control_error(e: QuarantineError) -> ControlError {
    match e {
        QuarantineError::NotFound => ControlError::NotFound("quarantine item".into()),
        QuarantineError::State => ControlError::Conflict(e.to_string()),
        QuarantineError::TooLarge => ControlError::Conflict(e.to_string()),
        QuarantineError::Io(_) | QuarantineError::Json(_) => {
            ControlError::Unavailable(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn istag_is_bounded_and_sanitized() {
        assert_eq!(istag_of("vop", "p1"), "vop-p1");
        assert_eq!(istag_of("vop", "!!"), "vop-0");
        assert_eq!(istag_of("vop", "a b/c"), "vop-abc");
        let long = istag_of("vop-abc", &"9".repeat(40));
        assert_eq!(long.len(), MAX_ISTAG_LEN);
        assert!(long.starts_with("vop-abc-9"));
        // A longer (unvalidated) prefix is still cut to 32 bytes.
        assert_eq!(istag_of(&"x".repeat(40), "v").len(), MAX_ISTAG_LEN);
    }
}
