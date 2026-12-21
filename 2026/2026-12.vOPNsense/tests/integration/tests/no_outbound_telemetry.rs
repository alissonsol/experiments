//! Requirements: REQ-006, LOG-002, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423adca2-548f-427c-b1b8-24a95c0a8401
//!
//! No outbound telemetry (REQ-006, design 24.1): while the controller
//! activates the appliance (real helper, mTLS fake guest agent), serves
//! its API and SSE, and exports telemetry, the test process opens no
//! internet socket with a peer outside this machine. The fake guest agent,
//! wiremock endpoint and UDP control all use 127.0.0.1.
//!
//! The check samples `/proc/self/net/{tcp,tcp6,udp,udp6}` for this
//! process's socket inodes (a network namespace would need root). A
//! connected UDP control verifies peer sampling on loopback. Substituting
//! TEST-NET-1 in the observed record exercises outbound detection even on
//! a host with no default route.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;
use vop_domain::operation::OperationState;
use vop_itest::Itest;
use vop_itest::http::Sse;
use vop_itest::netwatch::Watcher;
use vopnsensed::testkit::valid_config;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_opens_no_outbound_connection() {
    let watcher = Watcher::start(Duration::from_millis(2));

    // UDP connect sends no traffic, but the kernel still needs a route.
    let control = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp");
    control
        .connect((Ipv4Addr::LOCALHOST, 9))
        .expect("udp connect");
    let control_local = control.local_addr().expect("local");
    let control_peer = control.peer_addr().expect("peer");

    // A configured fake endpoint on loopback.
    let fake_endpoint = vop_itest::netwatch::loopback_endpoint().await;
    let r = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
        .get(format!("{}/configured", fake_endpoint.uri()))
        .send()
        .await
        .expect("fake endpoint");
    assert_eq!(r.status().as_u16(), 204);

    // Controller work: activation, API, SSE, telemetry export.
    let h = Itest::new().await.expect("harness");
    let mut sse = Sse::open(&h.api_socket, "/api/v1/events/stream")
        .await
        .expect("sse");
    let op = h.activate(valid_config()).await.expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.until(10, |h| h.links_up()).await);
    assert!(sse.next(Duration::from_secs(5)).await.is_some());
    for path in [
        "/state",
        "/failure",
        "/config",
        "/telemetry/status",
        "/events",
    ] {
        let _ = h.call("GET", path, None).await.expect("get");
    }
    let (s, body) = h
        .json(
            "POST",
            "/telemetry/export",
            Some(serde_json::json!({"dataset": "security_events", "format": "jsonl", "from": null, "to": null})),
        )
        .await;
    assert!(s == 202 || s == 200, "{s} {body}");
    if s == 202 {
        let _ = h.wait_accepted(&body).await;
    }
    // Let background work (recovery, supervision, health polls) run.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(h.guest.handshakes() > 0, "the fake guest agent was used");
    h.stop();

    let (samples, seen) = watcher.finish();
    assert!(samples > 10, "{samples} samples");
    let mut positive = seen
        .iter()
        .find(|s| s.proto == "udp" && s.local == control_local && s.remote == control_peer)
        .unwrap_or_else(|| panic!("UDP control not observed: {seen:?}"))
        .clone();
    positive.remote.set_ip([192, 0, 2, 1].into());
    assert!(positive.is_outbound(), "missed outbound peer: {positive:?}");

    let outbound: Vec<_> = seen.iter().filter(|s| s.is_outbound()).collect();
    assert!(outbound.is_empty(), "outbound sockets: {outbound:?}");
    assert!(
        seen.iter()
            .any(|s| s.remote.port() == h.guest.addr().port()
                || s.local.port() == h.guest.addr().port()),
        "loopback fake guest traffic observed: {seen:?}"
    );
    drop(control);
}
