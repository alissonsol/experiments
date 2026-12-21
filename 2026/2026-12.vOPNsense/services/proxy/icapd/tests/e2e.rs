//! Requirements: SEC-003, SEC-005, AV-003, AV-004, AV-005, AV-006, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4200ab71-cca6-4323-8975-859371ed3ea9
//!
//! End-to-end ICAP sessions against the running service on 127.0.0.1 with a
//! scripted client: OPTIONS, REQMOD/RESPMOD with preview, 204 and
//! streaming; replay into pcap with a fake eve feed (alert in IDS, block in
//! IPS); tail-hold (no final chunk before the verdict; deadline ⇒
//! terminate); oversize known/late paths with quarantine; probe responder;
//! verdict reuse purge; control socket.

mod support;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use support::*;
use vop_contracts::probe::{
    IcapdEvent, ObjectVerdict, PROBE_HEADER, ProbeResponse, probe_mac, verification_code,
};
use vop_domain::cache::QuarantineState;
use vop_domain::config::IdsMode;
use vop_domain::events::ProxyResult;
use vop_domain::security::{Action, EventCategory, InspectionOutcome, Severity};
use vop_domain::units::{Bytes, UtcTimestamp};
use vop_icapd::replay::read_pcap;
use vop_icapd::verdicts::{VerdictStore, cache_key_hash};

const LONG: Duration = Duration::from_secs(10);

fn body(n: usize, marker: Option<&[u8]>) -> Vec<u8> {
    let mut b: Vec<u8> = (0..n).map(|i| b'a' + (i % 26) as u8).collect();
    if let Some(m) = marker {
        let at = n / 2;
        b[at..at + m.len()].copy_from_slice(m);
    }
    b
}

fn res_head(len: Option<usize>, extra: &str) -> String {
    match len {
        Some(n) => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {n}\r\n{extra}\r\n"
        ),
        None => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n{extra}\r\n"
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn options_advertise_capabilities() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    let mut c = h.client().await;
    c.send(b"OPTIONS icap://127.0.0.1:1345/resp ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .await;
    let r = c.read_resp().await;
    assert_eq!(r.status, 200);
    for needle in [
        "Methods: RESPMOD",
        "Preview: 0",
        "Transfer-Preview: *",
        "Allow: 204",
        "Max-Connections: 128",
        "ISTag: \"vop-p1\"",
    ] {
        assert!(r.head.contains(needle), "{needle} in {}", r.head);
    }
    c.send(b"OPTIONS icap://127.0.0.1:1345/req ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        .await;
    assert!(c.read_resp().await.head.contains("Methods: REQMOD"));
    c.send(b"OPTIONS icap://127.0.0.1:1345/nope ICAP/1.0\r\n\r\n")
        .await;
    assert_eq!(c.read_resp().await.status, 404);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clean_exchange_streams_with_preview_records_verdict_and_pcap() {
    let h = harness(IdsMode::Ids, |c| c.limits.effective_av_limit = 200_000).await;
    let mut c = h.client().await;
    let x = Exchange::get(1, "https://downloads.example/file.bin");
    c.send(&x.reqmod("")).await;
    let r = c.read_resp().await;
    assert_eq!(r.status, 204);
    assert_eq!(h.running.engine.pending(), 1);
    // RESPMOD with Preview: 0 — wait for 100 Continue, then stream.
    let data = body(100_000, None);
    c.send(&x.respmod(
        &res_head(Some(data.len()), "ETag: \"v1\"\r\n"),
        "Preview: 0\r\n",
        false,
    ))
    .await;
    c.send(b"0\r\n\r\n").await;
    let cont = c.read_head().await;
    assert_eq!(cont.status, 100);
    c.send(&chunks(&data, 7000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert_eq!(r.status, 200);
    assert!(r.complete);
    assert!(r.http.starts_with("HTTP/1.1 200 OK"), "{}", r.http);
    assert_eq!(r.body, data);
    assert_eq!(h.running.engine.pending(), 0);
    let t = h.first_transaction().await;
    assert_eq!(t.result, ProxyResult::Miss);
    assert_eq!(t.outcome, InspectionOutcome::Clean);
    assert_eq!(t.bytes_to_client, Bytes(100_000));
    // Verdict bound to the versions.
    let v = h.wait_event(|e| matches!(e, IcapdEvent::Verdict(_))).await;
    let IcapdEvent::Verdict(ObjectVerdict {
        payload_rules_version,
        size,
        filename,
        etag,
        ..
    }) = v
    else {
        unreachable!()
    };
    assert_eq!(
        (
            payload_rules_version.as_str(),
            size,
            filename.as_str(),
            etag.as_deref()
        ),
        ("r1", Bytes(100_000), "file.bin", Some("\"v1\""))
    );

    // The pcap re-parses: checksums valid, sequence numbers continuous.
    let frames = read_pcap(&std::fs::read(&h.pcap).unwrap()).unwrap();
    assert!(frames.len() > 140);
    let mut next: HashMap<(std::net::SocketAddr, std::net::SocketAddr), u32> = HashMap::new();
    let mut payload_to_client = 0usize;
    for f in &frames {
        let p = SlicedPacket::from_ethernet(f).unwrap();
        let (Some(NetSlice::Ipv4(ip)), Some(TransportSlice::Tcp(tcp))) = (&p.net, &p.transport)
        else {
            panic!("ipv4 tcp")
        };
        assert_eq!(
            ip.header().to_header().calc_header_checksum(),
            ip.header().header_checksum()
        );
        assert_eq!(
            tcp.calc_checksum_ipv4(ip.header().source(), ip.header().destination())
                .unwrap(),
            tcp.checksum()
        );
        let key = (
            std::net::SocketAddr::new(ip.header().source_addr().into(), tcp.source_port()),
            std::net::SocketAddr::new(
                ip.header().destination_addr().into(),
                tcp.destination_port(),
            ),
        );
        assert!(tcp.payload().len() <= 1460);
        if let Some(n) = next.get(&key) {
            assert_eq!(tcp.sequence_number(), *n, "continuous sequence for {key:?}");
        }
        let adv = tcp.payload().len() as u32 + u32::from(tcp.syn()) + u32::from(tcp.fin());
        next.insert(key, tcp.sequence_number().wrapping_add(adv));
        if key.0.port() == 443 {
            payload_to_client += tcp.payload().len();
        }
    }
    assert!(payload_to_client >= 100_000);
    let first = SlicedPacket::from_ethernet(&frames[0]).unwrap();
    let Some(TransportSlice::Tcp(syn)) = first.transport else {
        panic!()
    };
    assert!(syn.syn());
    assert_eq!((syn.source_port(), syn.destination_port()), (40001, 443));
    assert_eq!(
        syn.sequence_number(),
        vop_icapd::replay::synthetic_isn(&x.txid, b'c')
    );
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ids_mode_alerts_and_delivers() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    let mut c = h.client().await;
    let x = Exchange::get(2, "http://plain.example/evil");
    let data = body(20_000, Some(SIG_BODY));
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 4000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.complete);
    assert_eq!(r.body, data);
    let t = h.first_transaction().await;
    let s = h.security();
    let a = s
        .iter()
        .find(|e| e.action == Action::Alerted)
        .expect("alert event");
    assert_eq!(a.rule.as_ref().unwrap().sid, SID_BODY);
    assert_eq!(a.request_id.as_deref(), Some(x.txid.as_str()));
    assert_eq!(a.src.unwrap().to_string(), "192.168.1.20:40002");
    assert_eq!(
        t.outcome,
        InspectionOutcome::Alerted {
            sid: SID_BODY,
            rev: 1
        }
    );
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ips_mode_terminates_response_without_final_chunk() {
    let h = harness(IdsMode::Ips, |_| {}).await;
    let mut c = h.client().await;
    let x = Exchange::get(3, "http://plain.example/evil");
    c.send(&x.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    let data = body(60_000, Some(SIG_BODY));
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 2000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert_eq!(r.status, 200);
    assert!(!r.complete, "aborted: no final chunk");
    assert!(r.body.len() < data.len());
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Security(s) if s.action == Action::Terminated))
        .await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(
        s.outcome,
        InspectionOutcome::IpsBlocked {
            sid: SID_BODY,
            rev: 1
        }
    );
    assert_eq!(s.bytes_before_action, Some(Bytes(r.body.len() as u64)));
    assert!(
        h.purger
            .urls()
            .contains(&"http://plain.example/evil".to_owned())
    );
    // The blocking verdict is remembered: a later request purges again.
    let store = VerdictStore::open(&h.cfg.paths.verdicts_db).unwrap();
    assert!(
        store
            .get(&cache_key_hash("GET", "http://plain.example/evil"))
            .unwrap()
            .is_some()
    );
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ips_mode_never_drops_on_untrusted_rule_metadata() {
    let h = harness(IdsMode::Ips, |_| {}).await;
    h.suricata.ambiguous_metadata.store(true, Ordering::SeqCst);
    let mut c = h.client().await;
    let x = Exchange::get(4, "http://plain.example/ambiguous");
    c.send(&x.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    let data = body(20_000, Some(SIG_BODY));
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 2000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.complete, "untrusted metadata must not drop");
    assert_eq!(r.body, data);
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Security(s) if matches!(&s.outcome, InspectionOutcome::ScanError { detail } if detail.contains("untrusted rule metadata"))))
        .await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.action, Action::Allowed);
    assert_eq!(s.request_id.as_deref(), Some(x.txid.as_str()));
    assert!(h.security().iter().all(|e| e.action != Action::Terminated));
    assert!(
        h.security()
            .iter()
            .all(|e| !matches!(e.outcome, InspectionOutcome::IpsBlocked { .. }))
    );
    // Unmatched alerts with untrusted metadata are recorded too.
    h.suricata.stray_alerts.store(1, Ordering::SeqCst);
    h.wait_event(|e| matches!(e, IcapdEvent::Security(s) if s.request_id.is_none() && matches!(s.outcome, InspectionOutcome::ScanError { .. })))
        .await;
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ips_request_block_returns_403_before_origin() {
    let h = harness(IdsMode::Ips, |_| {}).await;
    let mut c = h.client().await;
    let x = Exchange::get(4, "http://plain.example/VOP-EVIL-URL");
    c.send(&x.reqmod("")).await;
    let r = c.read_resp().await;
    assert_eq!(r.status, 200);
    assert!(r.http.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(r.http.contains("X-Vop-Reason: ips-blocked"));
    assert!(r.complete);
    let s = h.security();
    assert!(s.iter().any(|e| e.action == Action::Blocked
        && e.outcome
            == InspectionOutcome::IpsBlocked {
                sid: SID_URL,
                rev: 1
            }));
    // A request-side alert that is not an approved drop only alerts.
    let y = Exchange::get(5, "http://plain.example/VOP-SOFT-ALERT");
    c.send(&y.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tail_hold_releases_final_part_only_after_flow_end() {
    let h = harness(IdsMode::Ips, |c| {
        c.hold.window = 8192;
        c.hold.flow_close_deadline_ms = 3000;
    })
    .await;
    h.suricata.flow_end_delay_ms.store(400, Ordering::SeqCst);
    let mut c = h.client().await;
    let x = Exchange::get(6, "http://plain.example/big");
    let data = body(40_000, None);
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 1000)).await;
    let mut r = c.read_head().await;
    assert_eq!(r.status, 200);
    c.read_chunks(&mut r, Duration::from_millis(300)).await;
    assert!(!r.complete);
    assert_eq!(
        r.body.len(),
        data.len() - 8192,
        "last hold-window bytes are held"
    );
    let t0 = Instant::now();
    c.send(b"0\r\n\r\n").await;
    c.read_chunks(&mut r, LONG).await;
    assert!(r.complete);
    assert!(
        t0.elapsed() >= Duration::from_millis(350),
        "final chunk waited for the flow end"
    );
    assert_eq!(r.body, data);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadline_without_flow_end_terminates_as_scan_error() {
    let h = harness(IdsMode::Ids, |c| c.hold.flow_close_deadline_ms = 200).await;
    h.suricata.flow_end.store(false, Ordering::SeqCst);
    let mut c = h.client().await;
    let x = Exchange::get(7, "http://plain.example/slow");
    let data = body(10_000, None);
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(!r.complete);
    assert_eq!(r.body.len(), data.len() - 4096);
    let ev = h.wait_event(|e| matches!(e, IcapdEvent::Security(s) if matches!(s.outcome, InspectionOutcome::ScanError { .. }))).await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.action, Action::Terminated);
    assert_eq!(s.bytes_before_action, Some(Bytes(5904)));
    // Null-body response under the same conditions is refused with a 403.
    let y = Exchange::get(8, "http://plain.example/empty");
    c = h.client().await;
    c.send(&y.respmod("HTTP/1.1 304 Not Modified\r\n\r\n", "", true))
        .await;
    let r = c.read_resp().await;
    assert!(r.http.contains("X-Vop-Reason: scan-error"));
    h.running.shutdown().await;
}

/// A response no larger than the tail-hold window releases nothing before
/// the verdict, so its head is still unsent: a scan error under mandatory
/// scope gets the complete `403` block page, not a truncated `200` (live
/// OPNsense 26.7 finding: curl saw `200` and a missing 68-byte body).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scan_error_before_any_release_answers_with_the_block_page() {
    let h = harness(IdsMode::Ids, |c| c.hold.flow_close_deadline_ms = 200).await;
    h.suricata.flow_end.store(false, Ordering::SeqCst);
    let mut c = h.client().await;
    let x = Exchange::get(70, "http://plain.example/eicar.com");
    let data = body(68, None);
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 68)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert_eq!(r.status, 200);
    assert!(r.http.starts_with("HTTP/1.1 403 Forbidden"), "{}", r.http);
    assert!(r.http.contains("X-Vop-Reason: scan-error"), "{}", r.http);
    assert!(!r.http.contains("Content-Length: 68"), "{}", r.http);
    assert!(r.complete, "a complete replacement response");
    assert_ne!(r.body, data);
    let ev = h.wait_event(|e| matches!(e, IcapdEvent::Security(s) if matches!(s.outcome, InspectionOutcome::ScanError { .. }))).await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.action, Action::Blocked);
    assert_eq!(s.bytes_before_action, Some(Bytes(0)));
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Transaction(t) if t.txid == x.txid))
        .await;
    let IcapdEvent::Transaction(t) = ev else {
        unreachable!()
    };
    assert_eq!(t.status, 403);
    assert_eq!(t.result, ProxyResult::Rejected);
    assert_eq!(t.bytes_to_client, Bytes(0));
    h.running.shutdown().await;
}

/// An approved IPS drop inside a body that never left the tail hold is
/// answered with the `ips-blocked` page (and the cached copy is purged).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ips_block_before_any_release_answers_with_the_block_page() {
    let h = harness(IdsMode::Ips, |_| {}).await;
    let mut c = h.client().await;
    let x = Exchange::get(71, "http://plain.example/small-evil");
    c.send(&x.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    let data = body(3000, Some(SIG_BODY));
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.http.starts_with("HTTP/1.1 403 Forbidden"), "{}", r.http);
    assert!(r.http.contains("X-Vop-Reason: ips-blocked"), "{}", r.http);
    assert!(r.complete);
    // The vOPNsense block page names the approved rule and the transaction.
    let page = String::from_utf8_lossy(&r.body);
    assert!(page.contains("vop-block-page"), "{page}");
    assert!(page.contains("(ips-blocked)"), "{page}");
    assert!(page.contains(&x.txid), "{page}");
    assert!(!page.contains("small-evil"), "no URL on the page: {page}");
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Security(s) if matches!(s.outcome, InspectionOutcome::IpsBlocked { .. })))
        .await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.action, Action::Blocked);
    assert_eq!(s.bytes_before_action, Some(Bytes(0)));
    assert!(
        h.purger
            .urls()
            .contains(&"http://plain.example/small-evil".to_owned())
    );
    h.running.shutdown().await;
}

/// Late oversize with a hold window at the limit: nothing was released,
/// so the zero-body oversize page answers, and the body still goes to
/// quarantine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_oversize_before_any_release_answers_with_the_oversize_page() {
    let h = harness(IdsMode::Ids, |c| {
        c.limits.effective_av_limit = 10_000;
        c.hold.window = 10_000;
    })
    .await;
    let mut c = h.client().await;
    let x = Exchange::get(72, "http://cdn.example/held.bin");
    let data = body(25_000, None);
    c.send(&x.respmod(&res_head(None, ""), "", false)).await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.http.starts_with("HTTP/1.1 403 Forbidden"), "{}", r.http);
    assert!(
        r.http.contains("X-Vop-Reason: oversize-quarantine"),
        "{}",
        r.http
    );
    assert!(r.body.is_empty());
    let ev = h.wait_event(|e| matches!(e, IcapdEvent::Security(s) if matches!(s.outcome, InspectionOutcome::LimitExceededLate { .. }))).await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.action, Action::Blocked);
    assert_eq!(s.bytes_before_action, Some(Bytes(0)));
    let q = h
        .wait_event(|e| matches!(e, IcapdEvent::Quarantine(_)))
        .await;
    let IcapdEvent::Quarantine(item) = q else {
        unreachable!()
    };
    assert_eq!(item.size, Bytes(25_000));
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn null_body_responses_get_204_or_echo() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    let mut c = h.client().await;
    let x = Exchange::get(9, "http://plain.example/nm");
    c.send(&x.respmod("HTTP/1.1 304 Not Modified\r\n\r\n", "", true))
        .await;
    assert_eq!(c.read_resp().await.status, 204);
    let y = Exchange::get(10, "http://plain.example/nm2");
    let msg = String::from_utf8(y.respmod("HTTP/1.1 304 Not Modified\r\n\r\n", "", true))
        .unwrap()
        .replace("Allow: 204\r\n", "");
    c.send(msg.as_bytes()).await;
    let r = c.read_resp().await;
    assert_eq!(r.status, 200);
    assert!(r.http.starts_with("HTTP/1.1 304"));
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_oversize_is_refused_and_quarantined_then_range_refused() {
    let h = harness(IdsMode::Ids, |c| c.limits.effective_av_limit = 10_000).await;
    let mut c = h.client().await;
    let x = Exchange::get(11, "http://cdn.example/huge.iso");
    let data = body(30_000, None);
    c.send(&x.respmod(
        &res_head(Some(data.len()), "ETag: \"z\"\r\n"),
        "Preview: 0\r\n",
        false,
    ))
    .await;
    c.send(b"0\r\n\r\n").await;
    // icapd asks for the body (to quarantine it) and answers 403 with no body.
    assert_eq!(c.read_head().await.status, 100);
    let r = c.read_resp().await;
    assert!(r.http.starts_with("HTTP/1.1 403"));
    assert!(r.http.contains("X-Vop-Reason: oversize-quarantine"));
    assert!(r.http.contains("Content-Length: 0"));
    c.send(&chunks(&data, 5000)).await;
    c.send(b"0\r\n\r\n").await;
    let q = h
        .wait_event(|e| matches!(e, IcapdEvent::Quarantine(_)))
        .await;
    let IcapdEvent::Quarantine(item) = q else {
        unreachable!()
    };
    assert_eq!(item.size, Bytes(30_000));
    assert_eq!(item.state, QuarantineState::Quarantined);
    let t = h
        .wait_event(
            |e| matches!(e, IcapdEvent::Transaction(t) if t.result == ProxyResult::Quarantined),
        )
        .await;
    let IcapdEvent::Transaction(t) = t else {
        unreachable!()
    };
    assert_eq!(
        (t.bytes_to_client, t.bytes_from_origin),
        (Bytes(0), Bytes(30_000))
    );
    // Range request for the quarantined object: zero-body 403.
    let mut c2 = h.client().await;
    let mut y = Exchange::get(12, "http://cdn.example/huge.iso");
    y.request = "GET http://cdn.example/huge.iso HTTP/1.1\r\nHost: cdn.example\r\nRange: bytes=0-99\r\n\r\n".into();
    c2.send(&y.reqmod("")).await;
    let r = c2.read_resp().await;
    assert!(r.http.contains("X-Vop-Reason: quarantined"));
    assert!(r.http.contains("Content-Length: 0"));
    // Not eligible (Set-Cookie): refused without quarantine.
    let z = Exchange::get(13, "http://cdn.example/private.iso");
    c2.send(&z.respmod(
        &res_head(Some(data.len()), "Set-Cookie: a=b\r\n"),
        "",
        false,
    ))
    .await;
    let r = c2.read_resp().await;
    assert!(r.http.contains("oversize-quarantine"));
    use vop_icapd::control::ControlBackend;
    assert_eq!(h.running.engine.quarantine_list().items.len(), 1);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_oversize_aborts_records_prefix_and_quarantines() {
    let h = harness(IdsMode::Ids, |c| {
        c.limits.effective_av_limit = 10_000;
        c.hold.window = 2000;
    })
    .await;
    let mut c = h.client().await;
    let x = Exchange::get(14, "http://cdn.example/stream.bin");
    let data = body(25_000, None);
    c.send(&x.respmod(&res_head(None, ""), "", false)).await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(!r.complete);
    assert_eq!(
        r.body.len(),
        8000,
        "prefix released before discovery (limit minus window)"
    );
    let ev = h.wait_event(|e| matches!(e, IcapdEvent::Security(s) if matches!(s.outcome, InspectionOutcome::LimitExceededLate { .. }))).await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.bytes_before_action, Some(Bytes(8000)));
    assert_eq!(s.action, Action::Terminated);
    let q = h
        .wait_event(|e| matches!(e, IcapdEvent::Quarantine(_)))
        .await;
    let IcapdEvent::Quarantine(item) = q else {
        unreachable!()
    };
    assert_eq!(item.size, Bytes(25_000));
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quarantine_quota_evicts_lru_and_reinspection_via_control() {
    let h = harness(IdsMode::Ids, |c| {
        c.limits.effective_av_limit = 10_000;
        c.limits.quarantine_quota = 50_000;
    })
    .await;
    for (n, name) in [(20, "a"), (21, "b"), (22, "c")] {
        let mut c = h.client().await;
        let x = Exchange::get(n, &format!("http://cdn.example/{name}.iso"));
        let data = body(20_000, None);
        c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
            .await;
        let r = c.read_resp().await;
        assert!(r.http.contains("oversize-quarantine"));
        c.send(&chunks(&data, 5000)).await;
        c.send(b"0\r\n\r\n").await;
        h.wait_event(|e| matches!(e, IcapdEvent::Quarantine(i) if i.sanitized_url.ends_with(&format!("{name}.iso")))).await;
        h.clock.set(1_765_600_000_000 + i64::from(n));
    }
    // Control socket (guestd's HTTP API): two items within the quota (a evicted).
    let (st, list) = h.control("GET", "/v1/quarantine", "").await;
    assert_eq!(st, 200);
    let items = list["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|i| !i["sanitized_url"].as_str().unwrap().ends_with("a.iso"))
    );
    assert_eq!(list["used"], 40_000);
    // Still above the running limit: reinspection keeps it quarantined.
    let id = items[0]["id"].as_str().unwrap().to_owned();
    let (st, r) = h
        .control("POST", &format!("/v1/quarantine/{id}/reinspect"), "")
        .await;
    assert_eq!(st, 200);
    assert_eq!(r["state"], "quarantined");
    assert_eq!(r["last_outcome"]["kind"], "limit_exceeded_known");
    // Status, the limits probe and single fixtures through the fake clamd.
    let (_, status) = h.control("GET", "/v1/status", "").await;
    assert_eq!(status["quarantine_used"], 40_000);
    assert_eq!(status["drop_rules"], 2);
    let (st, lim) = h.control("POST", "/v1/limits/probe", "").await;
    assert_eq!(st, 200, "{lim}");
    let lim: vop_contracts::guest::EffectiveLimits = serde_json::from_value(lim).unwrap();
    assert!(lim.verified(), "{:?}", lim.mismatches);
    assert_eq!(
        (lim.clamav_version.as_str(), lim.signature_version.as_str()),
        ("1.4.1", "27500")
    );
    let (_, a) = h
        .control(
            "POST",
            "/v1/scan-fixture",
            r#"{"kind":"random","size":1000}"#,
        )
        .await;
    assert_eq!(a["verdict"], "clean");
    let (_, b) = h
        .control(
            "POST",
            "/v1/scan-fixture",
            &format!(r#"{{"kind":"random","size":{}}}"#, CLAMD_MAX + 1),
        )
        .await;
    assert_eq!(b["verdict"], "limit_exceeded");
    let (_, g) = h
        .control(
            "POST",
            "/v1/scan-fixture",
            r#"{"kind":"nested_gzip","depth":15}"#,
        )
        .await;
    assert_eq!(g["verdict"], "limit_exceeded");
    let (_, g) = h
        .control(
            "POST",
            "/v1/scan-fixture",
            r#"{"kind":"nested_gzip","depth":14}"#,
        )
        .await;
    assert_eq!(g["verdict"], "clean");
    let (st, _) = h
        .control("DELETE", &format!("/v1/quarantine/{id}"), "")
        .await;
    assert_eq!(st, 204);
    let (st, _) = h
        .control("DELETE", &format!("/v1/quarantine/{id}"), "")
        .await;
    assert_eq!(st, 404);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reinspection_clean_releases_and_malware_deletes() {
    let h = harness(IdsMode::Ids, |c| c.limits.effective_av_limit = 10_000).await;
    let mut ids = Vec::new();
    for (n, name, marker) in [
        (30u32, "ok.iso", None),
        (31, "bad.iso", Some(&b"EICAR-TEST"[..])),
    ] {
        let mut c = h.client().await;
        let x = Exchange::get(n, &format!("http://cdn.example/{name}"));
        let data = body(20_000, marker);
        c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
            .await;
        let _ = c.read_resp().await;
        c.send(&chunks(&data, 5000)).await;
        c.send(b"0\r\n\r\n").await;
        let q = h
            .wait_event(
                |e| matches!(e, IcapdEvent::Quarantine(i) if i.sanitized_url.ends_with(name)),
            )
            .await;
        let IcapdEvent::Quarantine(i) = q else {
            unreachable!()
        };
        ids.push(i.id);
    }
    use vop_icapd::control::ControlBackend;
    let r = h.running.engine.quarantine_reinspect(ids[0]).await.unwrap();
    assert_eq!(
        r.state,
        QuarantineState::Quarantined,
        "20 000 bytes still exceed the 10 000 limit"
    );
    h.running.shutdown().await;

    // Restart with a raised verified limit over the same store:
    // clean ⇒ clean_verified, malware ⇒ deleted.
    let h2 = harness(IdsMode::Ids, |c| {
        c.limits.effective_av_limit = 100_000;
        c.paths.quarantine_dir = h.cfg.paths.quarantine_dir.clone();
    })
    .await;
    let e2 = &h2.running.engine;
    let ok = e2.quarantine_reinspect(ids[0]).await.unwrap();
    assert_eq!(ok.state, QuarantineState::CleanVerified);
    let bad = e2.quarantine_reinspect(ids[1]).await.unwrap();
    assert_eq!(bad.state, QuarantineState::MalwareDeleted);
    assert!(
        h2.purger
            .urls()
            .contains(&"http://cdn.example/bad.iso".to_owned())
    );
    // The next request for the clean object is a normal (inspected) miss.
    let mut c = h2.client().await;
    let x = Exchange::get(32, "http://cdn.example/ok.iso");
    c.send(&x.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert!(e2.quarantine_list().items.iter().all(|i| i.id != ids[0]));
    assert!(e2.quarantine_delete(ids[0]).is_err());
    h2.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_responder_cases() {
    const ARM: &str = "0123456789abcdef0123456789abcdef";
    const CLI: &str = "fedcba9876543210fedcba9876543210";
    let h = harness(IdsMode::Ids, |_| {}).await;
    let now = 1_765_600_000_000_i64;
    write_arm(&h.cfg.paths.probe_arm, "192.168.1.20", ARM, now + 60_000);
    let host = "enroll-probe.vopnsense.internal";
    let probe = |n: u32, client: &str, host: &str| {
        Exchange::get(n, &format!("https://{host}/probe?nonce={CLI}")).with_client(client)
    };
    let mut c = h.client().await;
    // Opening the HTTPS page is safe even if a browser preloads the link.
    // Only the browser's subsequent JSON request completes the probe.
    let page = Exchange::get(39, &format!("https://{host}/verify")).with_client("192.168.1.20");
    c.send(&page.reqmod("X-Vop-Local-Port: 3130\r\n")).await;
    let page = c.read_resp().await;
    assert!(page.http.starts_with("HTTP/1.1 200 OK"));
    assert!(page.http.contains("Content-Type: text/html; charset=utf-8"));
    assert!(!page.http.contains(PROBE_HEADER));
    assert!(String::from_utf8_lossy(&page.body).contains("Check this browser"));
    assert!(
        !h.events()
            .iter()
            .any(|e| matches!(e, IcapdEvent::ProbeCompleted(_)))
    );
    // Happy path.
    c.send(&probe(40, "192.168.1.20", host).reqmod("")).await;
    let r = c.read_resp().await;
    assert!(r.http.starts_with("HTTP/1.1 200 OK"), "{}", r.http);
    let key = hex::decode(KEY_HEX).unwrap();
    let mac = probe_mac(
        &key,
        ARM,
        "192.168.1.20".parse().unwrap(),
        &"ab".repeat(32),
        CLI,
    )
    .unwrap();
    assert!(
        r.http
            .contains(&format!("{PROBE_HEADER}: {}", hex::encode(mac)))
    );
    let pr: ProbeResponse = serde_json::from_slice(&r.body).unwrap();
    assert!(pr.inspected && pr.nonce == CLI);
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::ProbeCompleted(_)))
        .await;
    let IcapdEvent::ProbeCompleted(pc) = ev else {
        unreachable!()
    };
    assert_eq!(pc.code, verification_code(&mac));
    // Unarmed client.
    c.send(&probe(41, "192.168.1.99", host).reqmod("")).await;
    let r = c.read_resp().await;
    assert!(r.http.starts_with("HTTP/1.1 403"));
    assert!(String::from_utf8_lossy(&r.body).contains("not_armed"));
    // Wrong host: not a probe, passes through.
    c.send(&probe(42, "192.168.1.20", "example.com").reqmod(""))
        .await;
    assert_eq!(c.read_resp().await.status, 204);
    // Expired arming.
    h.clock.set(now + 120_000);
    c.send(&probe(43, "192.168.1.20", host).reqmod("")).await;
    let r = c.read_resp().await;
    assert!(String::from_utf8_lossy(&r.body).contains("expired"));
    assert_eq!(
        h.events()
            .iter()
            .filter(|e| matches!(e, IcapdEvent::ProbeCompleted(_)))
            .count(),
        1
    );
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdict_reuse_purges_stale_and_reports_cached_hits() {
    let h = harness(IdsMode::Ids, |c| c.limits.txn_idle_timeout_ms = 200).await;
    let url = "https://cdn.example/lib.js";
    let store = VerdictStore::open(&h.cfg.paths.verdicts_db).unwrap();
    let mk = |rules: &str| ObjectVerdict {
        key_hash: cache_key_hash("GET", url),
        sanitized_url: url.into(),
        origin_host: "cdn.example".into(),
        filename: "lib.js".into(),
        size: Bytes(10),
        body_sha256: "00".into(),
        etag: None,
        av_sig_version: "a1".into(),
        payload_rules_version: rules.into(),
        policy_version: "p1".into(),
        outcome: InspectionOutcome::Clean,
        ts: UtcTimestamp(1),
    };
    // Current verdict: hit served under it (no RESPMOD follows).
    store.put(&mk("r1")).unwrap();
    let mut c = h.client().await;
    c.send(&Exchange::get(50, url).reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert!(h.purger.urls().is_empty(), "{:?}", h.purger.urls());
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Transaction(t) if t.result == ProxyResult::Hit))
        .await;
    let IcapdEvent::Transaction(t) = ev else {
        unreachable!()
    };
    assert!(matches!(t.outcome, InspectionOutcome::CachedVerdict { .. }));
    // Rules updated: the stale verdict causes a PURGE and is forgotten.
    // Same length as "r1": change detection must not rely on the size.
    write_versions(&h.cfg.paths.versions, "r2");
    c.send(&Exchange::get(51, url).reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert_eq!(h.purger.urls(), vec![url.to_owned()]);
    assert!(store.get(&cache_key_hash("GET", url)).unwrap().is_none());
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninspectable_and_request_bodies() {
    let h = harness(IdsMode::Ids, |c| c.limits.max_request_body = 1000).await;
    let mut c = h.client().await;
    let x = Exchange::get(60, "http://plain.example/z");
    c.send(&x.respmod(&res_head(Some(10), "Content-Encoding: zstd\r\n"), "", false))
        .await;
    let r = c.read_resp().await;
    assert!(r.http.contains("X-Vop-Reason: uninspectable"));
    // WebSocket upgrade request.
    let mut c = h.client().await;
    let mut ws = Exchange::get(61, "http://plain.example/ws");
    ws.request = "GET http://plain.example/ws HTTP/1.1\r\nHost: plain.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".into();
    c.send(&ws.reqmod("")).await;
    assert!(c.read_resp().await.http.contains("uninspectable"));
    // POST with a body: replayed, echoed when 204 is not allowed.
    let mut post = Exchange::get(62, "http://plain.example/up");
    post.request = "POST http://plain.example/up HTTP/1.1\r\nHost: plain.example\r\nContent-Length: 11\r\n\r\n".into();
    let msg = String::from_utf8(post.reqmod(""))
        .unwrap()
        .replace("Allow: 204\r\n", "")
        .replace("null-body", "req-body");
    c.send(msg.as_bytes()).await;
    c.send(&chunks(b"hello world", 4)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.http.starts_with("POST http://plain.example/up"));
    assert_eq!(r.body, b"hello world");
    // Upload above the inspected maximum: refused.
    let mut big = post.clone();
    big.txid = "192.168.1.20-40063-63".into();
    let msg = String::from_utf8(big.reqmod(""))
        .unwrap()
        .replace("null-body", "req-body");
    c.send(msg.as_bytes()).await;
    c.send(&chunks(&[b'x'; 2000], 500)).await;
    c.send(b"0\r\n\r\n").await;
    assert!(c.read_resp().await.http.contains("request-too-large"));
    h.running.shutdown().await;
}

/// Design 14.3 item 6: every CONNECT reaches REQMOD. The three
/// connection-setup CONNECTs Squid marks (explicit tunnel request,
/// intercepted TLS before its bump, excluded splice) get `204` without any
/// event; a CONNECT inside a bumped connection (no mark; a mark inside the
/// encapsulated HTTP request is client-controlled and ignored) is refused
/// as uninspectable (live 26.7 review: no silent tunnel).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_setup_passes_and_connect_inside_a_bump_is_refused() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    let mut c = h.client().await;
    let connect = |n: u32, extra_http: &str| {
        let mut x = Exchange::get(n, "http://tunnel.example/");
        x.request = format!(
            "CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n{extra_http}\r\n"
        );
        x
    };
    for (n, mark) in [
        (70, "X-Vop-Connect-Plain: 1\r\n"),
        (71, "X-Vop-Connect-Step1: 1\r\n"),
        (72, "X-Vop-Connect-Splice: 1\r\n"),
    ] {
        c.send(&connect(n, "").reqmod(mark)).await;
        let r = c.read_resp().await;
        assert_eq!(r.status, 204, "{mark}: {}", r.http);
    }
    assert!(h.security().is_empty(), "{:#?}", h.events());

    // Inside a bumped connection: no mark.
    c.send(&connect(73, "").reqmod("")).await;
    let r = c.read_resp().await;
    assert!(r.http.starts_with("HTTP/1.1 403"), "{}", r.http);
    assert!(r.http.contains("X-Vop-Reason: uninspectable"), "{}", r.http);
    // The client cannot mark its own CONNECT.
    c.send(&connect(74, "X-Vop-Connect-Plain: 1\r\n").reqmod(""))
        .await;
    assert!(
        c.read_resp()
            .await
            .http
            .contains("X-Vop-Reason: uninspectable")
    );
    let ev = h
        .wait_event(|e| {
            matches!(e, IcapdEvent::Security(s) if matches!(
                &s.outcome,
                vop_domain::security::InspectionOutcome::Uninspectable { reason } if reason.contains("CONNECT")
            ))
        })
        .await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.action, vop_domain::security::Action::Blocked);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unmatched_alerts_and_tuple_reuse() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    h.suricata.stray_alerts.store(1, Ordering::SeqCst);
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Security(s) if s.request_id.is_none()))
        .await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.src.unwrap().to_string(), "10.66.0.1:1");
    // Two REQMODs on the same client connection tuple: the idle first one
    // (e.g. a cache hit) is preempted and closed.
    let mut c = h.client().await;
    let mut a = Exchange::get(70, "http://plain.example/one");
    a.txid = "192.168.1.20-45000-700".into();
    let mut b = Exchange::get(71, "http://plain.example/two");
    b.txid = "192.168.1.20-45000-701".into();
    c.send(&a.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    c.send(&b.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert_eq!(h.running.engine.pending(), 1);
    h.wait_event(|e| matches!(e, IcapdEvent::Transaction(t) if t.txid == a.txid && t.result == ProxyResult::Incomplete)).await;
    // RESPMOD for the preempted one still gets a complete, fresh replay.
    let data = body(3000, None);
    c.send(&a.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    // b holds the tuple idle: a preempts it.
    let r = c.read_resp().await;
    assert!(r.complete);
    assert_eq!(r.body, data);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn untrusted_txid_variant_still_correlates_without_being_the_key() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    let mut c = h.client().await;
    let mut x = Exchange::get(80, "http://plain.example/rh");
    // `request_header_add` variant: possibly client-supplied (FG-04).
    x.txid = "1765600000.080-3130-40080".into();
    c.send(&x.reqmod("X-Squid-Txn: 991\r\n")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert_eq!(h.running.engine.pending(), 1);
    let data = body(3000, None);
    c.send(&x.respmod(
        &res_head(Some(data.len()), ""),
        "X-Squid-Txn: 991\r\n",
        false,
    ))
    .await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.complete);
    assert_eq!(
        h.running.engine.pending(),
        0,
        "RESPMOD found the REQMOD state"
    );
    let t = h.first_transaction().await;
    assert!(
        t.txid.starts_with("d-") && t.txid != x.txid,
        "scoped, derived key"
    );
    assert_eq!(t.client_addr.unwrap().to_string(), "192.168.1.20");
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_include_header_set_replays_the_real_client_port() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    let mut c = h.client().await;
    let mut x = Exchange::get(81, "http://plain.example/inc");
    x.include_meta = true;
    c.send(&x.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert_eq!(h.running.engine.pending(), 1);
    let data = body(2000, None);
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.complete);
    assert_eq!(
        h.running.engine.pending(),
        0,
        "RESPMOD found the REQMOD state"
    );
    let t = h.first_transaction().await;
    // Without Squid's own %>p the id is not trusted as the key ...
    assert!(t.txid.starts_with("d-") && t.txid != x.txid, "{}", t.txid);
    assert_eq!(t.client_addr.unwrap().to_string(), "192.168.1.20");
    assert_eq!(
        t.treatment,
        vop_domain::enrollment::FlowTreatment::ExplicitInterception
    );
    // ... but the replay carries the real client port 40081, not a hash.
    let frames = read_pcap(&std::fs::read(&h.pcap).unwrap()).unwrap();
    let ports: Vec<(u16, u16)> = frames
        .iter()
        .filter_map(
            |f| match SlicedPacket::from_ethernet(f).unwrap().transport {
                Some(TransportSlice::Tcp(tcp)) if tcp.syn() && !tcp.ack() => {
                    Some((tcp.source_port(), tcp.destination_port()))
                }
                _ => None,
            },
        )
        .collect();
    assert!(ports.contains(&(40081, 80)), "{ports:?}");
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scan_error_outside_mandatory_scope_is_delivered_but_never_clean() {
    let h = harness(IdsMode::Ids, |c| {
        c.mandatory_scope = false;
        c.hold.flow_close_deadline_ms = 200;
        c.hold.http_end_grace_ms = 100;
    })
    .await;
    h.suricata.flow_end.store(false, Ordering::SeqCst);
    let mut c = h.client().await;
    let x = Exchange::get(90, "http://plain.example/partial.bin");
    let data = body(10_000, None);
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 1000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.complete, "delivered outside mandatory scope");
    assert_eq!(r.body, data);
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Transaction(t) if t.txid == x.txid))
        .await;
    let IcapdEvent::Transaction(t) = ev else {
        unreachable!()
    };
    assert!(
        matches!(t.outcome, InspectionOutcome::ScanError { .. }),
        "{:?}",
        t.outcome
    );
    assert_ne!(t.outcome, InspectionOutcome::Clean);
    assert_eq!(
        t.reason.as_deref(),
        Some("scan-error-outside-mandatory-scope")
    );
    let s = h.security();
    let se = s
        .iter()
        .find(|e| e.request_id.as_deref() == Some(x.txid.as_str()))
        .expect("security event");
    assert_eq!(se.action, Action::Allowed);
    assert!(matches!(se.outcome, InspectionOutcome::ScanError { .. }));
    assert!(se.description.contains("outside mandatory scope"));
    // No verdict recorded: a later hit is not covered.
    assert!(
        !h.events()
            .iter()
            .any(|e| matches!(e, IcapdEvent::Verdict(_)))
    );
    let store = VerdictStore::open(&h.cfg.paths.verdicts_db).unwrap();
    assert!(
        store
            .get(&cache_key_hash("GET", "http://plain.example/partial.bin"))
            .unwrap()
            .is_none()
    );
    // Null-body response: 204, also reported as a scan error.
    let y = Exchange::get(91, "http://plain.example/nm");
    c.send(&y.respmod("HTTP/1.1 304 Not Modified\r\n\r\n", "", true))
        .await;
    assert_eq!(c.read_resp().await.status, 204);
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Transaction(t) if t.txid == y.txid))
        .await;
    let IcapdEvent::Transaction(t) = ev else {
        unreachable!()
    };
    assert!(matches!(t.outcome, InspectionOutcome::ScanError { .. }));
    // Without mandatory scope a key without a verdict is not purged.
    c.send(&Exchange::get(92, "http://plain.example/other").reqmod(""))
        .await;
    assert_eq!(c.read_resp().await.status, 204);
    assert!(h.purger.urls().is_empty(), "{:?}", h.purger.urls());
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eve_http_record_ends_the_hold_without_flow_record() {
    let h = harness(IdsMode::Ips, |c| {
        c.hold.flow_close_deadline_ms = 3000;
        c.hold.http_end_grace_ms = 100;
    })
    .await;
    h.suricata.flow_end.store(false, Ordering::SeqCst);
    h.suricata.http_record.store(true, Ordering::SeqCst);
    let mut c = h.client().await;
    let x = Exchange::get(93, "http://plain.example/fast.bin");
    let data = body(20_000, None);
    let t0 = Instant::now();
    c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 2000)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.complete);
    assert_eq!(r.body, data);
    assert!(
        t0.elapsed() < Duration::from_millis(2500),
        "did not wait for the deadline"
    );
    let t = h.first_transaction().await;
    assert_eq!(t.txid, x.txid);
    assert_eq!(t.outcome, InspectionOutcome::Clean);
    h.wait_event(|e| matches!(e, IcapdEvent::Verdict(_))).await;
    // A blocking alert still terminates (the http marker never releases it).
    let y = Exchange::get(94, "http://plain.example/evil2");
    let data = body(30_000, Some(SIG_BODY));
    c.send(&y.respmod(&res_head(Some(data.len()), ""), "", false))
        .await;
    c.send(&chunks(&data, 2000)).await;
    c.send(b"0\r\n\r\n").await;
    assert!(!c.read_resp().await.complete);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_side_alert_without_respmod_is_reported() {
    let h = harness(IdsMode::Ids, |c| c.limits.txn_idle_timeout_ms = 200).await;
    let mut c = h.client().await;
    let x = Exchange::get(95, "http://plain.example/VOP-SOFT-ALERT");
    c.send(&x.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    // No RESPMOD (e.g. a cache hit): the sweeper closes the flow and
    // reports the alert with attribution.
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Security(s) if s.action == Action::Alerted && s.request_id.as_deref() == Some(x.txid.as_str())))
        .await;
    let IcapdEvent::Security(s) = ev else {
        unreachable!()
    };
    assert_eq!(s.category, EventCategory::PayloadIds);
    assert_eq!(
        s.outcome,
        InspectionOutcome::Alerted {
            sid: SID_SOFT,
            rev: 1
        }
    );
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Transaction(t) if t.txid == x.txid))
        .await;
    let IcapdEvent::Transaction(t) = ev else {
        unreachable!()
    };
    assert_eq!(t.result, ProxyResult::Incomplete);
    assert_eq!(
        t.outcome,
        InspectionOutcome::Alerted {
            sid: SID_SOFT,
            rev: 1
        }
    );
    assert_eq!(h.running.flows.len(), 0, "lease released");
    // Pending flow answered without replay (uninspectable RESPMOD): its
    // request-side alert is still reported.
    let y = Exchange::get(96, "http://plain.example/VOP-SOFT-ALERT/z");
    c.send(&y.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    tokio::time::sleep(Duration::from_millis(100)).await;
    c.send(&y.respmod(&res_head(Some(10), "Content-Encoding: zstd\r\n"), "", false))
        .await;
    assert!(c.read_resp().await.http.contains("uninspectable"));
    h.wait_event(|e| matches!(e, IcapdEvent::Security(s) if s.action == Action::Alerted && s.request_id.as_deref() == Some(y.txid.as_str()))).await;
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrecorded_key_is_purged_before_a_possible_hit() {
    let h = harness(IdsMode::Ids, |_| {}).await;
    let url = "https://cdn.example/never-inspected.js";
    let mut c = h.client().await;
    c.send(&Exchange::get(97, url).reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert_eq!(
        h.purger.urls(),
        vec![url.to_owned()],
        "no verdict row ⇒ PURGE (Squid answers 404 on a real miss)"
    );
    // POST is never cached: no purge.
    let mut post = Exchange::get(98, "http://plain.example/form");
    post.request = "POST http://plain.example/form HTTP/1.1\r\nHost: plain.example\r\n\r\n".into();
    c.send(&post.reqmod("")).await;
    assert_eq!(c.read_resp().await.status, 204);
    assert_eq!(h.purger.urls().len(), 1);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn range_of_known_oversized_representation_is_refused() {
    let h = harness(IdsMode::Ids, |c| c.limits.effective_av_limit = 10_000).await;
    let mut c = h.client().await;
    let x = Exchange::get(99, "http://cdn.example/huge.iso");
    let head = "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000\r\nContent-Range: bytes 0-999/5000000000\r\n\r\n";
    c.send(&x.respmod(head, "", false)).await;
    let r = c.read_resp().await;
    assert!(r.http.starts_with("HTTP/1.1 403"), "{}", r.http);
    assert!(r.http.contains("X-Vop-Reason: oversize-quarantine"));
    assert!(r.http.contains("Content-Length: 0"));
    assert!(r.body.is_empty());
    let ev = h
        .wait_event(|e| matches!(e, IcapdEvent::Transaction(t) if t.txid == x.txid))
        .await;
    let IcapdEvent::Transaction(t) = ev else {
        unreachable!()
    };
    assert_eq!(
        (t.result, t.outcome),
        (ProxyResult::Rejected, InspectionOutcome::LimitExceededKnown)
    );
    assert!(
        !h.events()
            .iter()
            .any(|e| matches!(e, IcapdEvent::Quarantine(_))),
        "partial bodies are never quarantined"
    );
    // A small range of a small object streams normally.
    let mut c = h.client().await;
    let y = Exchange::get(100, "http://cdn.example/small.bin");
    let data = body(1000, None);
    let head = "HTTP/1.1 206 Partial Content\r\nContent-Length: 1000\r\nContent-Range: bytes 0-999/9000\r\n\r\n";
    c.send(&y.respmod(head, "", false)).await;
    c.send(&chunks(&data, 500)).await;
    c.send(b"0\r\n\r\n").await;
    let r = c.read_resp().await;
    assert!(r.complete);
    assert_eq!(r.body, data);
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_ips_policy_is_reported_once_per_transition() {
    let h = harness(IdsMode::Ips, |_| {}).await;
    let policy = std::fs::read(&h.cfg.paths.drop_policy).unwrap();
    std::fs::remove_file(&h.cfg.paths.drop_policy).unwrap();
    let mut c = h.client().await;
    for _ in 0..2 {
        c.send(b"OPTIONS icap://127.0.0.1:1345/req ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            .await;
        assert!(c.read_resp().await.head.contains("ISTag: \"vop-none\""));
    }
    let (_, status) = h.control("GET", "/v1/status", "").await;
    assert_eq!(status["ips_policy_missing"], true);
    let missing = |e: &vop_domain::security::SecurityEvent| {
        e.category == EventCategory::FailurePolicy && e.description.contains("IPS drop policy")
    };
    assert_eq!(
        h.security()
            .iter()
            .filter(|e| missing(e) && e.severity == Severity::High)
            .count(),
        1
    );
    std::fs::write(&h.cfg.paths.drop_policy, policy).unwrap();
    let (_, status) = h.control("GET", "/v1/status", "").await;
    assert_eq!(status["ips_policy_missing"], false);
    assert_eq!(
        h.security()
            .iter()
            .filter(|e| missing(e) && e.severity == Severity::Info)
            .count(),
        1
    );
    // Verdict versions missing: verdicts are not recorded, reported once.
    std::fs::remove_file(&h.cfg.paths.versions).unwrap();
    for n in [101, 102] {
        let x = Exchange::get(n, &format!("http://plain.example/v{n}"));
        let data = body(2000, None);
        c.send(&x.respmod(&res_head(Some(data.len()), ""), "", false))
            .await;
        c.send(&chunks(&data, 1000)).await;
        c.send(b"0\r\n\r\n").await;
        assert!(c.read_resp().await.complete);
    }
    let (_, status) = h.control("GET", "/v1/status", "").await;
    assert_eq!(status["verdict_versions_missing"], true);
    assert_eq!(
        h.security()
            .iter()
            .filter(|e| e.category == EventCategory::FailurePolicy
                && e.description.contains("versions"))
            .count(),
        1
    );
    assert!(
        !h.events()
            .iter()
            .any(|e| matches!(e, IcapdEvent::Verdict(_)))
    );
    h.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_revalidates_the_state_files() {
    let h = harness(IdsMode::Ips, |_| {}).await;
    let (st, r) = h.control("POST", "/v1/reload", "").await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["policy_version"], "p1");
    assert_eq!(r["versions"]["payload_rules_version"], "r1");
    assert_eq!(
        (r["probe_key"].as_bool(), r["ca_fingerprint"].as_bool()),
        (Some(true), Some(true))
    );
    // Invalid files are reported (key material never is); a valid policy
    // written by guestd takes effect at once.
    std::fs::write(&h.cfg.paths.drop_policy, r#"{"version":"p2","drop":[]}"#).unwrap();
    std::fs::write(&h.cfg.paths.versions, "garbage").unwrap();
    std::fs::write(&h.cfg.paths.probe_key, "deadbeef").unwrap();
    std::fs::write(&h.cfg.paths.ca_fingerprint, "nope").unwrap();
    std::fs::write(&h.cfg.paths.probe_arm, "nope").unwrap();
    let (_, r) = h.control("POST", "/v1/reload", "").await;
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(r["policy_version"], "p2");
    assert_eq!(r["errors"].as_array().unwrap().len(), 4, "{r}");
    assert!(
        !r.to_string().contains("deadbeef"),
        "no key material in the report"
    );
    // Missing files are not errors.
    for p in [
        &h.cfg.paths.drop_policy,
        &h.cfg.paths.versions,
        &h.cfg.paths.probe_key,
        &h.cfg.paths.ca_fingerprint,
        &h.cfg.paths.probe_arm,
    ] {
        std::fs::remove_file(p).unwrap();
    }
    let report = h.running.engine.reload_files();
    assert!(report.ok, "{report:?}");
    assert_eq!(
        (
            report.policy_version,
            report.versions,
            report.probe_key,
            report.ca_fingerprint
        ),
        (None, None, false, false)
    );
    std::fs::write(&h.cfg.paths.drop_policy, "{").unwrap();
    assert!(!h.running.engine.reload_files().ok);
    h.running.shutdown().await;
}
