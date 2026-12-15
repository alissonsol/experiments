//! Requirements: LOG-001, LOG-003, FLT-001, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42259bd4-2715-4876-ad81-6991d31c12e0
//!
//! Guest stream ingestion of the configuration & security area through
//! its background start: records reach telemetry and the bus, replays
//! after a reconnect are deduplicated, the committed checkpoint is the
//! resume position (also after a controller restart), and icapd, NDP and
//! enrollment page records are forwarded.

use std::sync::Arc;
use std::time::{Duration, Instant};
use vop_contracts::guest::{NdpObservation, StreamKind, StreamRecord, StreamSource};
use vop_contracts::probe::IcapdEvent;
use vop_domain::UtcTimestamp;
use vop_domain::events::DomainEvent;
use vopnsensed::areas::config_security::testing::{
    Harness, RecordingForward, ScriptedConnection, ScriptedStream,
};

fn rfc3339(t: UtcTimestamp) -> String {
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(t.as_millis()) * 1_000_000)
        .expect("ts");
    dt.format(&time::format_description::well_known::Rfc3339)
        .expect("fmt")
}

fn rec(
    source: StreamSource,
    inode: u64,
    offset: u64,
    kind: StreamKind,
    payload: String,
) -> StreamRecord {
    StreamRecord {
        source,
        inode,
        offset,
        kind,
        payload,
    }
}

fn eve(t: UtcTimestamp, sid: u32) -> String {
    serde_json::json!({
        "timestamp": rfc3339(t), "flow_id": 77 + u64::from(sid), "in_iface": "vtnet1", "event_type": "alert",
        "src_ip": "192.168.20.15", "src_port": 5000, "dest_ip": "203.0.113.10", "dest_port": 80, "proto": "TCP",
        "alert": {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": "ET TEST", "category": "Test", "severity": 2}
    })
    .to_string()
}

fn icapd_security(h: &Harness, t: UtcTimestamp) -> String {
    // A security event as produced by the network normalizer, re-wrapped
    // as an icapd event (same contract type).
    let line = eve(t, 3_000_001);
    let ev = vop_filtering::events::eve::normalize_eve_line(
        &line,
        vop_filtering::events::EveInstance::Payload,
        h.ctx().clock.now(),
        &vop_filtering::events::NoContext,
    )
    .expect("normalize");
    let e = ev.event().expect("event").clone();
    IcapdEvent::Security(e).to_line().expect("line")
}

async fn until(what: &str, f: impl Fn() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn checkpoint_file(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join("telemetry")
        .join(vop_telemetry::checkpoint::CHECKPOINT_FILE)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_ingestion_resumes_from_the_checkpoint_and_deduplicates() {
    let dir = tempfile::tempdir().expect("tmp");
    let h = Harness::new(dir.path());
    let t = UtcTimestamp::from_millis(h.ctx().clock.now().as_millis() - 30_000);
    let r1 = rec(
        StreamSource::EveNetwork,
        5,
        100,
        StreamKind::Data,
        eve(t, 2_000_001),
    );
    let r2 = rec(
        StreamSource::EveNetwork,
        5,
        200,
        StreamKind::Data,
        eve(t, 2_000_002),
    );
    let hb = rec(
        StreamSource::EveNetwork,
        0,
        0,
        StreamKind::Heartbeat,
        String::new(),
    );
    let bad = rec(
        StreamSource::EveNetwork,
        5,
        250,
        StreamKind::Data,
        "{not json".into(),
    );
    let icap = rec(
        StreamSource::Icapd,
        9,
        10,
        StreamKind::Data,
        icapd_security(&h, t),
    );
    let tunnel = rec(
        StreamSource::SquidAccess,
        11,
        10,
        StreamKind::Data,
        format!(
            "{}.000 192.168.1.20 40500 198.51.100.7 443 TCP_TUNNEL/200 88000 1200 CONNECT \"bank.example.com:443\" - - 85000 - - splice ORIGINAL_DST",
            t.as_millis() / 1000
        ),
    );
    let ndp = rec(
        StreamSource::Ndp,
        12,
        10,
        StreamKind::Data,
        serde_json::to_string(&NdpObservation {
            network: "LAN".into(),
            address: "2001:db8::5".parse().expect("ip"),
            mac: "02:00:00:00:00:05".parse().expect("mac"),
            seen_at: t,
        })
        .expect("json"),
    );
    let page = rec(
        StreamSource::EnrollPage,
        13,
        10,
        StreamKind::Data,
        "GET /ca.pem".into(),
    );
    let store_log = rec(
        StreamSource::SquidStore,
        14,
        10,
        StreamKind::Data,
        "RELEASE ...".into(),
    );
    let rotated = rec(
        StreamSource::EveNetwork,
        6,
        0,
        StreamKind::Rotated,
        String::new(),
    );
    let stream = Arc::new(ScriptedStream::new(vec![
        ScriptedConnection {
            records: vec![r1.clone(), hb, r2.clone(), bad],
            error: Some("connection reset".into()),
        },
        ScriptedConnection {
            records: vec![
                r1.clone(),
                r2.clone(),
                icap,
                tunnel,
                ndp,
                page,
                store_log,
                rotated,
            ],
            error: None,
        },
    ]));
    let forward = Arc::new(RecordingForward::default());
    let area = &h.ctx().areas.config_security;
    area.set_stream_port(stream.clone());
    area.set_forward(forward.clone());
    let mut raw = area.subscribe_stream();
    let mut bus = h.ctx().bus.subscribe();
    vopnsensed::areas::config_security::start(h.ctx().clone()).await;
    assert!(area.telemetry().is_some());

    until("both connections", || stream.opened.lock().len() >= 2).await;
    until("all records", || area.ingest_counters().records >= 12).await;
    let c = area.ingest_counters();
    assert_eq!(c.duplicates, 2, "{c:?}");
    assert_eq!(c.heartbeats, 1);
    assert_eq!(c.parse_errors, 1);
    assert_eq!(c.security_events, 3, "{c:?}");
    assert_eq!(c.proxy_transactions, 1);
    assert_eq!(c.last_error.as_deref(), Some("connection reset"));
    assert!(c.connections >= 2);

    // The second connection resumed after what the first delivered.
    let opened = stream.opened.lock().clone();
    assert!(opened[0].positions.is_empty());
    let telemetry = area.telemetry().expect("telemetry");
    telemetry.ingest.flush().await.expect("flush");
    until("checkpoint", || {
        telemetry
            .ingest
            .checkpoint()
            .positions
            .get(&StreamSource::EveNetwork)
            .is_some_and(|p| p.inode == 6)
    })
    .await;

    assert_eq!(forward.icapd.lock().len(), 1);
    assert_eq!(forward.ndp.lock().len(), 1);
    assert_eq!(*forward.downloads.lock(), 1);
    let first = raw.recv().await.expect("raw");
    assert_eq!(first.offset, 100);
    let mut security = 0;
    while let Ok(e) = bus.try_recv() {
        if matches!(e.event, DomainEvent::SecurityEvent(_)) {
            security += 1;
        }
    }
    assert_eq!(security, 3, "published once each");

    let events = h.call("GET", "/filtering/events", None).await;
    assert_eq!(
        events.body["events"].as_array().map(Vec::len),
        Some(3),
        "{}",
        events.text
    );

    h.ctx().shutdown.cancel();
    until("checkpoint file", || checkpoint_file(dir.path()).exists()).await;
    drop(h);

    // A restarted controller resumes from the committed checkpoint.
    let h2 = Harness::new(dir.path());
    let stream2 = Arc::new(ScriptedStream::new(vec![ScriptedConnection {
        records: vec![r1, r2],
        error: None,
    }]));
    let area2 = &h2.ctx().areas.config_security;
    area2.set_stream_port(stream2.clone());
    area2.set_forward(Arc::new(RecordingForward::default()));
    vopnsensed::areas::config_security::start(h2.ctx().clone()).await;
    until("reconnect", || !stream2.opened.lock().is_empty()).await;
    let cp = stream2.opened.lock()[0].clone();
    assert_eq!(
        cp.positions.get(&StreamSource::EveNetwork).map(|p| p.inode),
        Some(6),
        "{cp:?}"
    );
    assert_eq!(
        cp.positions.get(&StreamSource::Icapd).map(|p| p.offset),
        Some(10),
        "{cp:?}"
    );
    until("replay", || area2.ingest_counters().records >= 2).await;
    let t2 = area2.telemetry().expect("telemetry");
    t2.ingest.flush().await.expect("flush");
    let events = h2.call("GET", "/filtering/events", None).await;
    assert_eq!(
        events.body["events"].as_array().map(Vec::len),
        Some(3),
        "no duplicates: {}",
        events.text
    );
    h2.ctx().shutdown.cancel();
}
