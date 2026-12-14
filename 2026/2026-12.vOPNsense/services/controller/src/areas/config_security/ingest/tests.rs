//! Requirements: LOG-001, LOG-003, FLT-001, PXY-003
//!
//! Unit tests of the stream normalization: access log classes, URL hosts,
//! attribution context, every source and kind, and the connection loop.

use super::*;
use crate::clock::ManualClock;
use vop_domain::UtcTimestamp;
use vop_domain::events::ProxyResult;

struct TelemetryFx {
    _dir: tempfile::TempDir,
    handle: IngestHandle,
    bus: Arc<EventBus>,
    clock: Arc<dyn Clock>,
}

#[derive(Debug)]
struct TClock(i64);

impl vop_telemetry::Clock for TClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::from_millis(self.0)
    }
}

impl TelemetryFx {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tmp");
        let store = Arc::new(vop_telemetry::Store::open(dir.path().join("t")).expect("store"));
        let now = UtcTimestamp::from_millis(1_797_300_000_000);
        let (handle, _join) = vop_telemetry::ingest::spawn(
            store,
            Arc::new(TClock(now.as_millis())),
            None,
            vop_telemetry::IngestConfig::default(),
        )
        .expect("spawn");
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(now));
        TelemetryFx {
            _dir: dir,
            handle,
            bus: Arc::new(EventBus::new(clock.clone())),
            clock,
        }
    }
}

fn proxy_tx(txid: &str, ts: UtcTimestamp) -> ProxyTransaction {
    ProxyTransaction {
        txid: txid.to_owned(),
        ts,
        client_addr: Some("192.168.1.20".parse().expect("ip")),
        client_id: None,
        method: "GET".into(),
        sanitized_url: "https://example.com/a".into(),
        origin_host: "example.com".into(),
        status: 200,
        result: ProxyResult::Miss,
        bytes_to_client: Bytes(1000),
        bytes_from_origin: Bytes(1000),
        treatment: FlowTreatment::TransparentInterception,
        reason: None,
        outcome: InspectionOutcome::Clean,
    }
}

fn access(line: &str) -> AccessRecord {
    vop_cache::access_log::parse_line(line).expect("line")
}

fn srec(source: StreamSource, offset: u64, kind: StreamKind, payload: &str) -> StreamRecord {
    StreamRecord {
        source,
        inode: 3,
        offset,
        kind,
        payload: payload.to_owned(),
    }
}

#[test]
fn url_hosts() {
    assert_eq!(
        url_host("https://Download.Example.com:8443/a?b#c"),
        "download.example.com"
    );
    assert_eq!(url_host("bank.example.com:443"), "bank.example.com");
    assert_eq!(url_host("http://user:pw@host.example/x"), "host.example");
    assert_eq!(url_host("https://[2001:db8::1]:443/"), "2001:db8::1");
    assert_eq!(url_host("error:invalid-request"), "error");
}

#[test]
fn only_uninspected_access_records_become_transactions() {
    let r = srec(StreamSource::SquidAccess, 9, StreamKind::Data, "");
    let tunnel = access(
        "1765584067.000 192.168.1.20 40500 198.51.100.7 443 TCP_TUNNEL/200 88000 1200 CONNECT \"bank.example.com:443\" - - 85000 - - splice ORIGINAL_DST",
    );
    let t = access_transaction(&tunnel, &r).expect("tunnel");
    assert_eq!(t.treatment, FlowTreatment::ApprovedTunnel);
    assert_eq!(t.origin_host, "bank.example.com");
    assert_eq!(t.txid, "squid-3-9");
    assert_eq!(t.outcome, InspectionOutcome::NotApplicable);
    let denied = access(
        "1765584066.000 192.168.1.40 40400 - - TCP_DENIED/403 3900 300 GET \"http://blocked.example.com/?q=secret\" text/html - 0 300 ERR_ACCESS_DENIED - HIER_NONE",
    );
    let d = access_transaction(&denied, &r).expect("denied");
    assert_eq!(d.reason.as_deref(), Some("ERR_ACCESS_DENIED"));
    assert!(!d.sanitized_url.contains("secret"), "{}", d.sanitized_url);
    let invalid = access(
        "1765584070.000 192.168.1.24 40602 - - NONE_NONE/400 3500 90 NONE \"error:invalid-request\" text/html - 0 200 ERR_INVALID_REQ - HIER_NONE",
    );
    assert!(access_transaction(&invalid, &r).is_some());
    let miss = access(
        "1765584000.123 192.168.1.20 51514 93.184.215.14 443 TCP_MISS/200 1048976 412 GET \"https://download.example.com/pkg/tool-1.2.3.tar.gz\" application/gzip 1765584000.123456-3130-51514 1048576 400 - bump HIER_DIRECT",
    );
    assert!(
        access_transaction(&miss, &r).is_none(),
        "inspected transactions come from icapd"
    );
    let setup = access(
        "1765584068.000 192.168.1.20 40502 93.184.215.14 443 NONE_NONE/200 0 520 CONNECT \"download.example.com:443\" - - 0 0 - bump ORIGINAL_DST",
    );
    assert!(access_transaction(&setup, &r).is_none());
}

#[test]
fn attribution_context_from_clients() {
    let id = ClientId::new();
    let mut clients = BTreeMap::new();
    clients.insert(id, vec!["192.168.20.50".parse::<IpAddr>().expect("ip")]);
    let c = event_context(None, &clients);
    let a = c
        .attribute(
            "192.168.20.50".parse().expect("ip"),
            None,
            UtcTimestamp::from_millis(0),
        )
        .expect("attributed");
    assert_eq!(a.client_id, Some(id));
    assert!(
        c.attribute(
            "192.168.20.51".parse().expect("ip"),
            None,
            UtcTimestamp::from_millis(0)
        )
        .is_none()
    );
}

#[test]
fn pf_labels_name_firewall_rules() {
    let mut labels = BTreeMap::new();
    labels.insert(
        "abc123".to_owned(),
        "vop:prx:inspect-down:lan:inet".to_owned(),
    );
    let c = with_pf_labels(event_context(None, &BTreeMap::new()), &labels);
    assert_eq!(
        c.pf_rule_descr("abc123").as_deref(),
        Some("vop:prx:inspect-down:lan:inet")
    );
    assert!(c.pf_rule_descr("other").is_none());
}

#[tokio::test]
async fn every_source_and_kind_is_handled() {
    let fx = TelemetryFx::new();
    let forward = Arc::new(crate::areas::config_security::testing::RecordingForward::default());
    let (tx, mut rx) = broadcast::channel(16);
    let ing = Ingestor::new(fx.handle.clone(), fx.bus.clone(), fx.clock.clone())
        .with_forward(Some(forward.clone()))
        .with_fanout(tx);
    assert!(format!("{ing:?}").contains("Ingestor"));
    let now = fx.clock.now();
    let http = serde_json::json!({
        "timestamp": "2026-12-13T10:15:42.123456+0000", "flow_id": 9, "in_iface": "vtnet1", "event_type": "http",
        "src_ip": "192.168.20.15", "src_port": 5000, "dest_ip": "203.0.113.10", "dest_port": 80, "proto": "TCP",
        "http": {"hostname": "example.com", "url": "/", "http_method": "GET", "status": 200}
    })
    .to_string();
    let stats =
        serde_json::json!({"timestamp": "2026-12-13T10:15:42.123456+0000", "event_type": "stats"})
            .to_string();
    let tx_line = IcapdEvent::Transaction(proxy_tx(
        "tx-1",
        UtcTimestamp::from_millis(now.as_millis() - 1000),
    ))
    .to_line()
    .expect("line");
    let recs = [
        srec(StreamSource::EvePayload, 10, StreamKind::Data, &http),
        srec(StreamSource::EveNetwork, 11, StreamKind::Data, &stats),
        srec(StreamSource::Icapd, 12, StreamKind::Data, &tx_line),
        srec(StreamSource::Icapd, 13, StreamKind::Data, "{oops"),
        srec(StreamSource::Ndp, 14, StreamKind::Data, "{oops"),
        srec(StreamSource::SquidAccess, 15, StreamKind::Data, "garbage"),
        srec(StreamSource::Clamd, 16, StreamKind::Data, "stream: OK"),
        srec(StreamSource::DhcpLeases, 17, StreamKind::Data, "{}"),
        srec(
            StreamSource::SquidCache,
            18,
            StreamKind::Data,
            "cache.log line",
        ),
        srec(StreamSource::Filterlog, 19, StreamKind::Truncated, ""),
        srec(
            StreamSource::Filterlog,
            20,
            StreamKind::Data,
            "not a filterlog line",
        ),
        srec(
            StreamSource::SquidAccess,
            21,
            StreamKind::Data,
            "1765584068.000 192.168.1.20 40502 93.184.215.14 443 NONE_NONE/200 0 520 CONNECT \"download.example.com:443\" - - 0 0 - bump ORIGINAL_DST",
        ),
    ];
    for r in &recs {
        ing.process(r).await.expect("process");
    }
    // A replay of an already processed position is skipped.
    ing.process(&recs[0]).await.expect("process");
    let c = ing.counters();
    assert_eq!(c.records, 13);
    assert_eq!(c.duplicates, 1);
    assert_eq!(c.observations, 1, "{c:?}");
    assert_eq!(c.proxy_transactions, 1);
    assert_eq!(c.parse_errors, 4, "{c:?}");
    assert_eq!(forward.icapd.lock().len(), 1);
    let squid = forward.squid.lock().clone();
    assert_eq!(
        squid.len(),
        2,
        "cache.log and the CONNECT setup line: {squid:?}"
    );
    assert_eq!(squid[0].0, StreamSource::SquidCache);
    assert_eq!(squid[1].0, StreamSource::SquidAccess);
    let first = rx.recv().await.expect("fanout");
    assert_eq!(first.offset, 10);
    fx.handle.flush().await.expect("flush");
    assert!(fx.handle.stats().inserted >= 2);
}

#[tokio::test]
async fn the_connection_loop_reconnects_and_stops_on_cancel() {
    use crate::areas::config_security::testing::{ScriptedConnection, ScriptedStream};
    let fx = TelemetryFx::new();
    let ing = Arc::new(Ingestor::new(
        fx.handle.clone(),
        fx.bus.clone(),
        fx.clock.clone(),
    ));
    let hb = srec(StreamSource::EveNetwork, 0, StreamKind::Heartbeat, "");
    let port = Arc::new(ScriptedStream::new(vec![
        ScriptedConnection {
            records: vec![hb.clone()],
            error: None,
        },
        ScriptedConnection {
            records: vec![hb],
            error: Some("reset".into()),
        },
    ]));
    let cancel = CancellationToken::new();
    let refreshed = Arc::new(Mutex::new(0u32));
    let r2 = refreshed.clone();
    let task = tokio::spawn(run_stream(
        ing.clone(),
        port.clone(),
        cancel.clone(),
        Duration::from_millis(5),
        move |_| {
            *r2.lock() += 1;
        },
    ));
    let start = std::time::Instant::now();
    while ing.counters().last_error.as_deref()
        != Some("the guest stream is not available: script exhausted")
    {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            ing.counters()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    cancel.cancel();
    task.await.expect("join");
    assert!(*refreshed.lock() >= 3);
    assert_eq!(ing.counters().connections, 2);
    assert_eq!(ing.counters().heartbeats, 2);

    // A cancelled token ends a connection read at once.
    let mut src = crate::areas::config_security::testing::ScriptedStream::new(vec![
        ScriptedConnection::default(),
    ])
    .open(Checkpoint::default())
    .await
    .expect("open");
    let done = CancellationToken::new();
    done.cancel();
    assert!(
        !ing.read_connection(src.as_mut(), &done)
            .await
            .expect("read")
    );
}

#[tokio::test]
async fn the_attribution_context_is_refreshed_on_signal_and_timer() {
    let cancel = CancellationToken::new();
    let changed = Arc::new(tokio::sync::Notify::new());
    let count = Arc::new(Mutex::new(0u32));
    let c = count.clone();
    let task = tokio::spawn(refresh_loop(
        cancel.clone(),
        Duration::from_millis(20),
        changed.clone(),
        move || {
            *c.lock() += 1;
        },
    ));
    changed.notify_one();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while *count.lock() < 3 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(*count.lock() >= 3, "signal and timer refreshes");
    cancel.cancel();
    task.await.expect("loop ends");
}

#[tokio::test]
async fn client_watch_signals_on_lag_and_ends_with_the_bus() {
    use vop_domain::events::{ConfigChange, ConfigEvent};
    let (tx, rx) = broadcast::channel::<vop_contracts::api::SequencedEvent>(1);
    let changed = Arc::new(tokio::sync::Notify::new());
    let cancel = CancellationToken::new();
    let ev = |seq| vop_contracts::api::SequencedEvent {
        seq,
        at: UtcTimestamp::from_millis(0),
        event: DomainEvent::Config(ConfigEvent {
            revision: vop_domain::ids::RevisionId(1),
            change: ConfigChange::Approved,
            ts: UtcTimestamp::from_millis(0),
        }),
    };
    // Three sends into a one-slot channel: the watcher lags and signals.
    for i in 0..3 {
        tx.send(ev(i)).expect("send");
    }
    let task = tokio::spawn(watch_clients(rx, changed.clone(), cancel.clone()));
    tokio::time::timeout(Duration::from_secs(5), changed.notified())
        .await
        .expect("lag signalled");
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("ends")
        .expect("join");
    let (_tx, rx) = broadcast::channel::<vop_contracts::api::SequencedEvent>(1);
    let task = tokio::spawn(watch_clients(rx, changed, cancel.clone()));
    cancel.cancel();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("cancelled")
        .expect("join");
}
