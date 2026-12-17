//! Requirements: LOG-001, LOG-003, FLT-001, PXY-003, AV-001, AV-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a8a919-8f7b-4314-a5bd-c094b7862453
//!
//! Guest stream ingestion (design 19): records of `GET /v1/stream` are
//! read from the committed checkpoint, normalized and submitted to the
//! telemetry writer together with their stream position, so the
//! checkpoint only advances once the rows are durable.
//!
//! * `eve-network`, `eve-payload`, `filterlog`: `vop_filtering`
//!   normalization; security events are also published on the bus (SSE);
//! * `squid-access`: tunnels, denials and errors become proxy
//!   transactions (inspected transactions are reported by `vop-icapd`
//!   with their inspection outcome; both share the `txid` dedupe key);
//! * `icapd`: security events and transactions to telemetry; every event
//!   is forwarded to the proxy & CA area ([`Forward`]);
//! * `clamd`: clamd's verdict lines ([`clamd`]) become antivirus security
//!   events (c-icap scans and on-demand scans); vop-icapd's own `INSTREAM`
//!   scans are skipped (reported through `icapd`); possible c-icap
//!   self-checks (EICAR on a c-icap spool file) are published and stored
//!   like every other verdict, with severity `info`;
//! * `ndp` and `enroll-page` are forwarded; the remaining sources reach
//!   other consumers through [`super::ConfigSecurity::subscribe_stream`].
//!
//! Duplicates (replays after a reconnect) are skipped by the checkpoint
//! and absorbed by the store's dedupe index. After a telemetry
//! `stream_gap` the reader reconnects from the committed checkpoint and
//! signals the resync ([`run_stream`]).

use super::ports::PortError;
use crate::clock::Clock;
use crate::events::EventBus;
use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use vop_cache::access_log::{AccessClass, AccessRecord};
use vop_contracts::guest::{Checkpoint, NdpObservation, StreamKind, StreamRecord, StreamSource};
use vop_contracts::probe::IcapdEvent;
use vop_domain::enrollment::FlowTreatment;
use vop_domain::events::{DomainEvent, ProxyTransaction};
use vop_domain::ids::ClientId;
use vop_domain::security::InspectionOutcome;
use vop_domain::units::Bytes;
use vop_filtering::events::{
    Attribution, EventContext, Normalized, StaticContext, normalize_stream_record,
};
use vop_filtering::inventory::Inventory;
use vop_filtering::net::Cidr;
use vop_telemetry::{IngestHandle, StreamCursor, TelemetryError, TelemetryRecord};

pub mod clamd;

/// Delay before reconnecting a broken guest stream.
pub const RECONNECT_DELAY: Duration = Duration::from_secs(2);

/// A source of stream records (one connection).
#[async_trait]
pub trait RecordSource: Send {
    /// Next record; `None` when the connection ended.
    async fn next_record(&mut self) -> Option<Result<StreamRecord, String>>;
}

/// Opens guest stream connections.
#[async_trait]
pub trait StreamPort: Send + Sync {
    /// `GET /v1/stream?resume=<checkpoint>`.
    async fn open(&self, checkpoint: Checkpoint) -> Result<Box<dyn RecordSource>, PortError>;
}

/// Consumers of records owned by other areas.
pub trait Forward: Send + Sync {
    /// A `vop-icapd` event (probes, transactions, quarantine).
    fn icapd(&self, event: &IcapdEvent);
    /// NDP observations.
    fn ndp(&self, entries: &[NdpObservation]);
    /// One enrollment page download.
    fn enroll_download(&self);
    /// A raw Squid line that may report a client TLS trust failure
    /// (PRX-007): every `cache.log` line, and the access-log lines that
    /// produced no proxy transaction (CONNECT setup and the like; the
    /// others reach the proxy area as transactions on the bus).
    fn squid_line(&self, _source: StreamSource, _line: &str, _at: vop_domain::UtcTimestamp) {}
}

/// Ingestion counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestCounters {
    /// Records read (all kinds).
    pub records: u64,
    /// Heartbeats.
    pub heartbeats: u64,
    /// Records skipped as already processed (checkpoint).
    pub duplicates: u64,
    /// Security events (alerts, blocks, anomalies, firewall).
    pub security_events: u64,
    /// Informational records stored as evidence.
    pub observations: u64,
    /// Proxy transactions.
    pub proxy_transactions: u64,
    /// Records forwarded to other areas.
    pub forwarded: u64,
    /// Lines that could not be parsed.
    pub parse_errors: u64,
    /// clamd verdicts of vop-icapd's own `INSTREAM` scans (reported
    /// through the `icapd` source, not counted again).
    pub clamd_icapd_skipped: u64,
    /// clamd EICAR verdicts on c-icap spool files: guestd's c-icap
    /// self-check or a client's EICAR test (also counted in
    /// `security_events`; clamd's log cannot tell them apart).
    pub clamd_possible_selfchecks: u64,
    /// Connections opened.
    pub connections: u64,
    /// Reconnects after a telemetry stream gap.
    pub resyncs: u64,
    /// Last connection or decode error.
    pub last_error: Option<String>,
}

/// Normalizes stream records and submits them.
pub struct Ingestor {
    ingest: IngestHandle,
    bus: Arc<EventBus>,
    clock: Arc<dyn Clock>,
    forward: Option<Arc<dyn Forward>>,
    fanout: Option<broadcast::Sender<Arc<StreamRecord>>>,
    context: RwLock<StaticContext>,
    counters: Arc<Mutex<IngestCounters>>,
    checkpoint: Mutex<Checkpoint>,
}

impl std::fmt::Debug for Ingestor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ingestor")
            .field("counters", &*self.counters.lock())
            .finish_non_exhaustive()
    }
}

/// Attribution context: SID sources from the inventory, client addresses.
pub fn event_context(
    inv: Option<&Inventory>,
    clients: &BTreeMap<ClientId, Vec<IpAddr>>,
) -> StaticContext {
    let mut c = inv.map(StaticContext::from_inventory).unwrap_or_default();
    for (id, addrs) in clients {
        for a in addrs {
            c = c.with_client(
                Cidr::host(*a),
                Attribution {
                    client_id: Some(*id),
                    treatment: Some(FlowTreatment::TransparentInterception),
                    vlan: None,
                    iface: None,
                },
            );
        }
    }
    c
}

/// Adds the pf rule labels of the applied render (filterlog `tracker` →
/// `vop:` description) to `c`, so firewall events carry the rule's
/// description and fail-closed blocks are counted (FLT-002).
pub fn with_pf_labels(mut c: StaticContext, labels: &BTreeMap<String, String>) -> StaticContext {
    for (tracker, descr) in labels {
        c = c.with_pf_rule(tracker.clone(), descr.clone());
    }
    c
}

/// Host of a Squid URL (`scheme://host[:port]/...` or `host:port`).
pub fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("").to_owned();
    }
    authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// The proxy transaction of an access log record that `vop-icapd` does not
/// report: approved tunnels, denials and errors. `None` for everything
/// else (inspected transactions come from icapd).
pub fn access_transaction(a: &AccessRecord, rec: &StreamRecord) -> Option<ProxyTransaction> {
    let class = a.class();
    let (treatment, reason) = match class {
        AccessClass::Tunnel => (
            FlowTreatment::ApprovedTunnel,
            Some("approved tunnel".to_owned()),
        ),
        AccessClass::Denied | AccessClass::Error => (
            FlowTreatment::TransparentInterception,
            Some(a.err_code.clone().unwrap_or_else(|| format!("{:?}", a.tag))),
        ),
        _ => return None,
    };
    let result = class.proxy_result()?;
    Some(ProxyTransaction {
        txid: a
            .txid
            .clone()
            .filter(|t| !t.is_empty() && t != "-")
            .unwrap_or_else(|| format!("squid-{}-{}", rec.inode, rec.offset)),
        ts: a.ts,
        client_addr: Some(a.client_ip),
        client_id: None,
        method: a.method.clone(),
        sanitized_url: vop_telemetry::redact::sanitize_url(&a.url),
        origin_host: url_host(&a.url),
        status: a.status,
        result,
        bytes_to_client: Bytes(a.body_to_client.unwrap_or(a.reply_size)),
        bytes_from_origin: Bytes(a.body_from_origin.unwrap_or(0)),
        treatment,
        reason,
        outcome: InspectionOutcome::NotApplicable,
    })
}

impl Ingestor {
    /// Ingestor submitting to `ingest`, publishing on `bus`.
    pub fn new(ingest: IngestHandle, bus: Arc<EventBus>, clock: Arc<dyn Clock>) -> Self {
        let checkpoint = ingest.checkpoint();
        Ingestor {
            ingest,
            bus,
            clock,
            forward: None,
            fanout: None,
            context: RwLock::new(StaticContext::default()),
            counters: Arc::new(Mutex::new(IngestCounters::default())),
            checkpoint: Mutex::new(checkpoint),
        }
    }

    /// Forwards icapd, NDP and enrollment page records to `f`.
    #[must_use]
    pub fn with_forward(mut self, f: Option<Arc<dyn Forward>>) -> Self {
        self.forward = f;
        self
    }

    /// Publishes every data record on `tx`.
    #[must_use]
    pub fn with_fanout(mut self, tx: broadcast::Sender<Arc<StreamRecord>>) -> Self {
        self.fanout = Some(tx);
        self
    }

    /// Shares the counters with `c`.
    #[must_use]
    pub fn with_counters(mut self, c: Arc<Mutex<IngestCounters>>) -> Self {
        self.counters = c;
        self
    }

    /// Replaces the attribution context.
    pub fn set_context(&self, c: StaticContext) {
        *self.context.write() = c;
    }

    /// Current counters.
    pub fn counters(&self) -> IngestCounters {
        self.counters.lock().clone()
    }

    /// Resume position: the committed telemetry checkpoint.
    pub fn resume_checkpoint(&self) -> Checkpoint {
        let cp = self.ingest.checkpoint();
        *self.checkpoint.lock() = cp.clone();
        cp
    }

    fn bump(&self, f: impl FnOnce(&mut IngestCounters)) {
        f(&mut self.counters.lock());
    }

    /// Processes one record. Errors only when the telemetry writer is
    /// gone.
    pub async fn process(&self, rec: &StreamRecord) -> Result<(), TelemetryError> {
        self.bump(|c| c.records += 1);
        if rec.kind == StreamKind::Heartbeat {
            self.bump(|c| c.heartbeats += 1);
            return Ok(());
        }
        {
            let mut cp = self.checkpoint.lock();
            if rec.kind == StreamKind::Data && cp.is_duplicate(rec) {
                drop(cp);
                self.bump(|c| c.duplicates += 1);
                return Ok(());
            }
            vop_telemetry::checkpoint::advance(&mut cp, StreamCursor::of(rec));
        }
        if rec.kind != StreamKind::Data {
            return self
                .ingest
                .submit_stream(Vec::new(), StreamCursor::of(rec))
                .await;
        }
        if let Some(tx) = &self.fanout {
            // No subscriber is not an error.
            let _ = tx.send(Arc::new(rec.clone()));
        }
        let out = self.normalize(rec);
        self.ingest.submit_stream(out, StreamCursor::of(rec)).await
    }

    fn parse_error(&self, rec: &StreamRecord, e: &dyn std::fmt::Display) {
        tracing::debug!(source = ?rec.source, offset = rec.offset, error = %e, "stream line not ingested");
        self.bump(|c| c.parse_errors += 1);
    }

    fn normalize(&self, rec: &StreamRecord) -> Vec<TelemetryRecord> {
        let mut out = Vec::new();
        match rec.source {
            StreamSource::EveNetwork | StreamSource::EvePayload | StreamSource::Filterlog => {
                let res = {
                    let ctx = self.context.read();
                    normalize_stream_record(rec, self.clock.now(), &*ctx as &dyn EventContext)
                };
                match res {
                    Ok(list) => {
                        for n in list {
                            match n {
                                Normalized::Security(e) => {
                                    self.bump(|c| c.security_events += 1);
                                    self.bus.publish(DomainEvent::SecurityEvent((*e).clone()));
                                    out.push(TelemetryRecord::Security(*e));
                                }
                                Normalized::Observation(e) | Normalized::DropDetail(e) => {
                                    self.bump(|c| c.observations += 1);
                                    out.push(TelemetryRecord::Security(*e));
                                }
                                Normalized::Flow(_) | Normalized::Ignored(_) => {}
                            }
                        }
                    }
                    Err(e) => self.parse_error(rec, &e),
                }
            }
            StreamSource::SquidAccess => match vop_cache::access_log::parse_line(&rec.payload) {
                Ok(a) => {
                    if let Some(tx) = access_transaction(&a, rec) {
                        self.bump(|c| c.proxy_transactions += 1);
                        self.bus.publish(DomainEvent::ProxyTx(tx.clone()));
                        out.push(TelemetryRecord::Proxy(tx));
                    } else if let Some(f) = &self.forward {
                        self.bump(|c| c.forwarded += 1);
                        f.squid_line(rec.source, &rec.payload, self.clock.now());
                    }
                }
                Err(e) => self.parse_error(rec, &e),
            },
            StreamSource::SquidCache => {
                if let Some(f) = &self.forward {
                    self.bump(|c| c.forwarded += 1);
                    f.squid_line(rec.source, &rec.payload, self.clock.now());
                }
            }
            StreamSource::Icapd => match IcapdEvent::parse_line(&rec.payload) {
                Ok(ev) => {
                    match &ev {
                        IcapdEvent::Security(e) => {
                            self.bump(|c| c.security_events += 1);
                            self.bus.publish(DomainEvent::SecurityEvent(e.clone()));
                            out.push(TelemetryRecord::Security(e.clone()));
                        }
                        IcapdEvent::Transaction(t) => {
                            self.bump(|c| c.proxy_transactions += 1);
                            self.bus.publish(DomainEvent::ProxyTx(t.clone()));
                            out.push(TelemetryRecord::Proxy(t.clone()));
                        }
                        _ => {}
                    }
                    if let Some(f) = &self.forward {
                        self.bump(|c| c.forwarded += 1);
                        f.icapd(&ev);
                    }
                }
                Err(e) => self.parse_error(rec, &e),
            },
            StreamSource::Ndp => match serde_json::from_str::<NdpObservation>(&rec.payload) {
                Ok(o) => {
                    if let Some(f) = &self.forward {
                        self.bump(|c| c.forwarded += 1);
                        f.ndp(std::slice::from_ref(&o));
                    }
                }
                Err(e) => self.parse_error(rec, &e),
            },
            StreamSource::EnrollPage => {
                if let Some(f) = &self.forward {
                    self.bump(|c| c.forwarded += 1);
                    f.enroll_download();
                }
            }
            StreamSource::Clamd => match clamd::classify(rec, self.clock.now()) {
                // A possible self-check is published and stored like any
                // verdict (severity `info`), so the live view, the live
                // metrics and the telemetry statistics count the same
                // records.
                clamd::Disposition::Report(e) => {
                    self.bump(|c| c.security_events += 1);
                    self.bus.publish(DomainEvent::SecurityEvent((*e).clone()));
                    out.push(TelemetryRecord::Security(*e));
                }
                clamd::Disposition::PossibleSelfCheck(e) => {
                    self.bump(|c| {
                        c.security_events += 1;
                        c.clamd_possible_selfchecks += 1;
                    });
                    self.bus.publish(DomainEvent::SecurityEvent((*e).clone()));
                    out.push(TelemetryRecord::Security(*e));
                }
                clamd::Disposition::ReportedByIcapd => {
                    self.bump(|c| c.clamd_icapd_skipped += 1);
                }
                clamd::Disposition::Ignored => {}
            },
            StreamSource::SquidStore | StreamSource::DhcpLeases => {}
        }
        out
    }

    // A closed telemetry writer cannot recover by reopening the network
    // connection. Report why ingestion stopped and leave its checkpoint intact.
    fn writer_stopped(&self, error: TelemetryError) {
        tracing::error!(%error, "guest stream ingestion stopped");
        self.bump(|c| c.last_error = Some(format!("telemetry writer stopped: {error}")));
    }

    /// Reads one connection to its end. Returns `Ok(true)` when the
    /// telemetry writer reported a stream gap (reconnect from the
    /// checkpoint), `Ok(false)` when the connection ended.
    pub async fn read_connection(
        &self,
        src: &mut dyn RecordSource,
        cancel: &CancellationToken,
    ) -> Result<bool, TelemetryError> {
        // A quiet guest still sends heartbeats. Respect the full supported
        // interval (1..=3600s), allowing a missed heartbeat before reconnect.
        self.read_with_idle_limit(src, cancel, Duration::from_secs(2 * 3600))
            .await
    }

    async fn read_with_idle_limit(
        &self,
        src: &mut dyn RecordSource,
        cancel: &CancellationToken,
        idle: Duration,
    ) -> Result<bool, TelemetryError> {
        loop {
            let next = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(false),
                n = src.next_record() => n,
                () = tokio::time::sleep(idle) => Some(Err("guest stream timed out waiting for a record or heartbeat".into())),
            };
            match next {
                None => return Ok(false),
                Some(Err(e)) => {
                    self.bump(|c| c.last_error = Some(e));
                    return Ok(false);
                }
                Some(Ok(rec)) => {
                    self.process(&rec).await?;
                    if self.ingest.stats().stream_gap {
                        return Ok(true);
                    }
                }
            }
        }
    }
}

/// Reads the guest stream until `cancel`: opens a connection from the
/// committed checkpoint, ingests it, reconnects after [`RECONNECT_DELAY`]
/// when it ends or fails, and after a stream gap resyncs at once.
/// `refresh` is called before each connection (attribution context).
pub async fn run_stream(
    ing: Arc<Ingestor>,
    port: Arc<dyn StreamPort>,
    cancel: CancellationToken,
    delay: Duration,
    refresh: impl Fn(&Ingestor) + Send,
) {
    let mut gap = false;
    while !cancel.is_cancelled() {
        refresh(&ing);
        let cp = ing.resume_checkpoint();
        let opened = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            result = port.open(cp) => result,
        };
        match opened {
            Ok(mut src) => {
                ing.bump(|c| c.connections += 1);
                if gap {
                    let acknowledged = tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        result = ing.ingest.stream_resynced() => result,
                    };
                    if let Err(e) = acknowledged {
                        ing.writer_stopped(e);
                        return;
                    }
                    ing.bump(|c| c.resyncs += 1);
                }
                match ing.read_connection(src.as_mut(), &cancel).await {
                    Ok(true) => {
                        gap = true;
                        continue;
                    }
                    Ok(false) => gap = false,
                    Err(e) => {
                        ing.writer_stopped(e);
                        return;
                    }
                }
            }
            Err(e) => ing.bump(|c| c.last_error = Some(e.to_string())),
        }
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Period of the attribution context rebuild while a stream stays
/// connected (FLT-001: clients enrolled or rebound later are attributed).
pub const CONTEXT_REFRESH: Duration = Duration::from_secs(30);

/// Calls `refresh` every `every` and whenever `changed` is notified
/// (client events, rule updates), until `cancel`.
pub async fn refresh_loop(
    cancel: CancellationToken,
    every: Duration,
    changed: Arc<tokio::sync::Notify>,
    refresh: impl Fn() + Send,
) {
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(every) => {}
            () = changed.notified() => {}
        }
        refresh();
    }
}

/// Notifies `changed` for every client event on the bus, until `cancel`
/// or the bus closes. A lagged receiver notifies too (events were missed).
pub async fn watch_clients(
    mut rx: broadcast::Receiver<vop_contracts::api::SequencedEvent>,
    changed: Arc<tokio::sync::Notify>,
    cancel: CancellationToken,
) {
    loop {
        let r = tokio::select! {
            () = cancel.cancelled() => return,
            r = rx.recv() => r,
        };
        match r {
            Ok(e) if matches!(e.event, DomainEvent::Client(_)) => changed.notify_one(),
            Ok(_) => {}
            Err(broadcast::error::RecvError::Lagged(_)) => changed.notify_one(),
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

#[cfg(test)]
mod tests;
