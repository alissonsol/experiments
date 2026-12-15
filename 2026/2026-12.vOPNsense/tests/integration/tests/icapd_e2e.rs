//! Requirements: PROXY-003, IDS-004, IDS-005, AV-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424d9e92-076b-4cbc-9bb9-892d44decb20
//!
//! `vop-icapd` end to end (design 10.2-10.4) with a scripted Squid-like
//! ICAP client, the replay written to a pcap sink (the `tap0`
//! replacement) and a fake payload Suricata that reads the replay and
//! writes eve records to icapd's eve socket:
//!
//! * `OPTIONS` advertises both services;
//! * a clean exchange: `REQMOD` 204, `RESPMOD` streamed back unchanged; the
//!   final part is released only after the flow end record; the pcap
//!   re-parses with continuous TCP sequence numbers; the event log carries
//!   the transaction;
//! * IPS mode: a response carrying the trusted signature is terminated
//!   without the final chunk, the URL is purged from the cache and a
//!   `Terminated` security event with the drop-policy SID is logged;
//! * IDS mode: the same signature only alerts and the body is delivered;
//! * the control socket answers `/v1/status`;
//! * clamd scans run only when a local clamd socket is reachable;
//!   otherwise the test is skipped with the reason printed.

use std::time::Duration;
use vop_domain::config::IdsMode;
use vop_itest::icap::{
    Exchange, IcapHarness, SID_EVIL, SIG_EVIL, check_sequence_continuity, chunks, installed_clamd,
};

fn body(n: usize, with: Option<&[u8]>) -> Vec<u8> {
    let mut v: Vec<u8> = (0..n)
        .map(|i| b"abcdefghijklmnopqrstuvwxyz0123456789"[i % 36])
        .collect();
    if let Some(sig) = with {
        let at = n / 3;
        v[at..at + sig.len()].copy_from_slice(sig);
    }
    v
}

fn res_head(len: usize) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\n\r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn options_clean_exchange_pcap_and_events() {
    let h = IcapHarness::start(IdsMode::Ids, None).await.expect("icapd");
    let mut c = h.client().await.expect("client");
    c.send(b"OPTIONS icap://127.0.0.1:1345/resp ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .expect("send");
    let r = c.read_resp().await.expect("options");
    assert_eq!(r.status, 200);
    assert!(r.head.contains("Methods: RESPMOD"), "{}", r.head);
    c.send(b"OPTIONS icap://127.0.0.1:1345/req ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .expect("send");
    assert!(
        c.read_resp()
            .await
            .expect("options")
            .head
            .contains("Methods: REQMOD")
    );

    let x = Exchange::get(1, "http://downloads.example/file.bin");
    c.send(&x.reqmod()).await.expect("reqmod");
    assert_eq!(c.read_resp().await.expect("reqmod").status, 204);
    let data = body(50_000, None);
    c.send(&x.respmod(&res_head(data.len())))
        .await
        .expect("respmod");
    c.send(&chunks(&data, 3000)).await.expect("chunks");
    c.send(b"0\r\n\r\n").await.expect("final");
    let r = c.read_resp().await.expect("respmod");
    assert_eq!(r.status, 200, "{}", r.head);
    assert!(r.complete, "final chunk after the flow end");
    assert!(r.http.starts_with("HTTP/1.1 200 OK"), "{}", r.http);
    assert_eq!(r.body, data);

    // The replay pcap: both directions with continuous sequence numbers.
    let frames = h.replay().expect("pcap");
    assert!(frames.iter().any(|f| f.syn), "handshake in the replay");
    let flows = check_sequence_continuity(&frames).expect("continuous");
    assert!(flows >= 2, "client and server directions: {flows}");
    let to_client: usize = frames
        .iter()
        .filter(|f| f.src.port() == 80)
        .map(|f| f.payload.len())
        .sum();
    assert!(to_client >= data.len(), "{to_client}");
    // Event log (the file guestd streams to the controller).
    let t = h
        .wait_event(10, |e| {
            e["event"] == "transaction" && e.to_string().contains("downloads.example")
        })
        .await;
    assert!(t.is_some(), "{:?}", h.event_lines());
    // Control socket.
    let (s, status) = h.control("GET", "/v1/status", "").await.expect("control");
    assert_eq!(s, 200, "{status}");
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ips_terminates_and_purges_ids_only_alerts() {
    let ips = IcapHarness::start(IdsMode::Ips, None)
        .await
        .expect("icapd ips");
    let mut c = ips.client().await.expect("client");
    let x = Exchange::get(2, "http://plain.example/evil");
    c.send(&x.reqmod()).await.expect("reqmod");
    assert_eq!(c.read_resp().await.expect("reqmod").status, 204);
    let data = body(40_000, Some(SIG_EVIL));
    c.send(&x.respmod(&res_head(data.len())))
        .await
        .expect("respmod");
    c.send(&chunks(&data, 2000)).await.expect("chunks");
    c.send(b"0\r\n\r\n").await.expect("final");
    let r = c.read_resp().await.expect("respmod");
    assert_eq!(r.status, 200);
    assert!(!r.complete, "terminated: no final chunk");
    assert!(r.body.len() < data.len());
    let ev = ips
        .wait_event(10, |e| {
            e["event"] == "security" && e["action"] == "terminated"
        })
        .await
        .unwrap_or_else(|| panic!("{:?}", ips.event_lines()));
    assert!(ev.to_string().contains(&SID_EVIL.to_string()), "{ev}");
    assert!(
        ips.purger
            .urls()
            .contains(&"http://plain.example/evil".to_owned())
    );
    ips.running.shutdown().await;

    let ids = IcapHarness::start(IdsMode::Ids, None)
        .await
        .expect("icapd ids");
    let mut c = ids.client().await.expect("client");
    let x = Exchange::get(3, "http://plain.example/evil");
    c.send(&x.respmod(&res_head(data.len())))
        .await
        .expect("respmod");
    c.send(&chunks(&data, 2000)).await.expect("chunks");
    c.send(b"0\r\n\r\n").await.expect("final");
    let r = c.read_resp().await.expect("respmod");
    assert!(r.complete, "IDS mode delivers");
    assert_eq!(r.body, data);
    let ev = ids
        .wait_event(10, |e| e["event"] == "security" && e["action"] == "alerted")
        .await
        .unwrap_or_else(|| panic!("{:?}", ids.event_lines()));
    assert!(ev.to_string().contains(&SID_EVIL.to_string()), "{ev}");
    assert!(
        ids.event_lines()
            .iter()
            .all(|e| e["action"] != "terminated")
    );
    ids.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clamd_scan_when_available() {
    let Some(sock) = installed_clamd() else {
        eprintln!(
            "SKIPPED clamd_scan_when_available: no clamd socket at {:?}",
            vop_itest::icap::CLAMD_SOCKETS
        );
        return;
    };
    if let Err(e) = std::os::unix::net::UnixStream::connect(&sock) {
        eprintln!(
            "SKIPPED clamd_scan_when_available: clamd socket {} not usable: {e}",
            sock.display()
        );
        return;
    }
    let h = IcapHarness::start(IdsMode::Ids, Some(sock))
        .await
        .expect("icapd");
    let (s, r) = h
        .control(
            "POST",
            "/v1/scan-fixture",
            r#"{"kind":"random","size":4096}"#,
        )
        .await
        .expect("scan");
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["verdict"], "clean", "{r}");
    assert_eq!(r["bytes"], 4096);
    tokio::time::timeout(Duration::from_secs(10), h.running.shutdown())
        .await
        .expect("shutdown");
}
