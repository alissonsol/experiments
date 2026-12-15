//! Requirements: APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c7f52e-a8e7-4ae4-92a9-097647052ae2
//!
//! Real `SOCK_SEQPACKET` socket in a tempdir: the current UID as the
//! controller is served; a helper configured for another UID rejects the
//! same client; large frames are split into packets; malformed frames get
//! a protocol error; shutdown drains the server.

mod common;

use common::*;
use std::sync::Arc;
use vop_contracts::privileged::{
    ApprovalToken, PrivErrorCode, PrivOp, PrivOutcome, PrivOutput, PrivRequest, encode_frame,
};
use vopnsense_privileged::server::{PacketConn, call, serve};
use vopnsense_privileged::sys::socket::{SeqPacketConn, SeqPacketListener};

struct Server {
    path: std::path::PathBuf,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

fn start(h: &Harness) -> Server {
    let path = h.root().join("run/vopnsense/privileged.sock");
    std::fs::create_dir_all(path.parent().expect("dir")).expect("mkdir");
    let listener = SeqPacketListener::bind(&path, 0o660, None).expect("bind");
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    let helper = h.helper.clone();
    let task = tokio::spawn(serve(listener, helper, async move {
        let _ = rx.await;
    }));
    Server { path, stop, task }
}

async fn stop(s: Server) {
    let _ = s.stop.send(());
    s.task.await.expect("join").expect("serve");
}

#[tokio::test]
async fn controller_uid_is_served_over_seqpacket() {
    let h = Harness::new();
    let s = start(&h);
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&s.path).expect("sock").permissions(),
    );
    assert_eq!(mode & 0o777, 0o660);
    let conn = SeqPacketConn::connect(&s.path).expect("connect");
    assert_eq!(conn.peer_uid().expect("peer"), my_uid());
    // two requests on one connection
    let r = call(
        &conn,
        &PrivRequest::new(
            PrivOp::SetLinkState {
                iface: "br-lan".into(),
                up: true,
            },
            None,
        ),
    )
    .await
    .expect("call");
    assert_eq!(ok_message(&r), "br-lan set up");
    // a large approved ruleset (> one packet)
    let mut ruleset = String::from("table inet vopnsense_big {\n chain c {\n");
    while ruleset.len() < 100 * 1024 {
        ruleset.push_str("  ip saddr 10.0.0.1 counter accept\n");
    }
    ruleset.push_str(" }\n}\n");
    let op = PrivOp::NftApply {
        table: "vopnsense_big".into(),
        ruleset: ruleset.clone(),
    };
    let tok = ApprovalToken::issue_op(&key(), &op, now()).expect("tok");
    let req = PrivRequest::new(op, Some(tok));
    let r = call(&conn, &req).await.expect("call");
    assert_eq!(r.request_id, req.request_id);
    assert_eq!(ok_message(&r), "nftables table vopnsense_big applied");
    // a large response (journal) also crosses packet boundaries
    for _ in 0..200 {
        let _ = call(
            &conn,
            &PrivRequest::new(
                PrivOp::SetLinkState {
                    iface: "br-wan".into(),
                    up: true,
                },
                None,
            ),
        )
        .await
        .expect("call");
    }
    let r = call(
        &conn,
        &PrivRequest::new(PrivOp::ReadJournal { since: None }, None),
    )
    .await
    .expect("call");
    match r.outcome {
        PrivOutcome::Ok {
            output: PrivOutput::Journal { entries },
        } => assert_eq!(entries.len(), 202),
        o => panic!("unexpected {o:?}"),
    }
    // replaying the same token over the socket is refused
    let r = call(&conn, &req).await.expect("call");
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    drop(conn);
    stop(s).await;
}

#[tokio::test]
async fn wrong_uid_configuration_rejects_and_closes() {
    let h = Harness::with_uid(my_uid().wrapping_add(4242));
    let s = start(&h);
    // the denial arrives right after accept, before the client sends anything
    let conn = SeqPacketConn::connect(&s.path).expect("connect");
    let mut dec = vop_contracts::privileged::FrameDecoder::new();
    let r: vop_contracts::privileged::PrivResponse =
        vopnsense_privileged::server::recv_message(&conn, &mut dec)
            .await
            .expect("recv")
            .expect("denial");
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(err_message(&r).contains("is not the controller"));
    // the server closed the connection without reading a request
    let mut buf = [0u8; 16];
    assert_eq!(conn.recv(&mut buf).await.expect("recv"), 0);
    assert!(h.argvs().is_empty());
    let entries = h
        .helper
        .context()
        .journal
        .read_since(None, 10)
        .expect("journal");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].op, "connect");
    assert_eq!(entries[0].peer_uid, my_uid());
    assert_eq!(
        entries[0].outcome,
        vop_contracts::privileged::JournalOutcome::Denied
    );
    // serve_connection on its own refuses the same way
    let (a, b) = pair().await;
    let helper = h.helper.clone();
    let task = tokio::spawn(async move { vopnsense_privileged::serve_connection(helper, a).await });
    let mut dec = vop_contracts::privileged::FrameDecoder::new();
    let r: vop_contracts::privileged::PrivResponse =
        vopnsense_privileged::server::recv_message(&b, &mut dec)
            .await
            .expect("recv")
            .expect("denial");
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    task.await.expect("join").expect("served");
    stop(s).await;
}

/// A connected pair through a real listener (accepted side, client side).
async fn pair() -> (SeqPacketConn, SeqPacketConn) {
    use vopnsense_privileged::server::PacketListener;
    let d = tempfile::tempdir().expect("tmp");
    let path = d.path().join("p.sock");
    let listener = SeqPacketListener::bind(&path, 0o600, None).expect("bind");
    let client = SeqPacketConn::connect(&path).expect("connect");
    let accepted = listener.accept().await.expect("accept");
    (accepted, client)
}

#[tokio::test]
async fn connections_are_capped() {
    let h = Harness::new();
    let s = start(&h);
    let mut held = Vec::new();
    for _ in 0..vopnsense_privileged::server::MAX_CONNECTIONS {
        let c = SeqPacketConn::connect(&s.path).expect("connect");
        // each one is served (a request round-trip proves it was accepted)
        let r = call(
            &c,
            &PrivRequest::new(PrivOp::ReadJournal { since: None }, None),
        )
        .await
        .expect("call");
        assert!(matches!(r.outcome, PrivOutcome::Ok { .. }));
        held.push(c);
    }
    let extra = SeqPacketConn::connect(&s.path).expect("connect");
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), extra.recv(&mut buf))
        .await
        .expect("closed promptly")
        .unwrap_or(0);
    assert_eq!(n, 0);
    // a slot frees up when a connection closes
    held.pop();
    let mut ok = false;
    for _ in 0..50 {
        let c = SeqPacketConn::connect(&s.path).expect("connect");
        if let Ok(r) = call(
            &c,
            &PrivRequest::new(PrivOp::ReadJournal { since: None }, None),
        )
        .await
        {
            ok = matches!(r.outcome, PrivOutcome::Ok { .. });
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(ok);
    drop(held);
    stop(s).await;
}

#[tokio::test]
async fn malformed_frame_gets_protocol_error() {
    let h = Harness::new();
    let s = start(&h);
    let conn = SeqPacketConn::connect(&s.path).expect("connect");
    let mut frame = 9u32.to_be_bytes().to_vec();
    frame.extend_from_slice(b"not json!");
    conn.send(&frame).await.expect("send");
    let mut dec = vop_contracts::privileged::FrameDecoder::new();
    let r: vop_contracts::privileged::PrivResponse =
        vopnsense_privileged::server::recv_message(&conn, &mut dec)
            .await
            .expect("recv")
            .expect("response");
    assert_eq!(err_code(&r), PrivErrorCode::Protocol);
    // a client closing mid-frame does not disturb the server
    let conn2 = SeqPacketConn::connect(&s.path).expect("connect");
    let full = encode_frame(&PrivRequest::new(PrivOp::CaptureHostNetwork, None)).expect("frame");
    conn2.send(&full[..6]).await.expect("send");
    drop(conn2);
    let conn3 = SeqPacketConn::connect(&s.path).expect("connect");
    let r = call(
        &conn3,
        &PrivRequest::new(
            PrivOp::SetLinkState {
                iface: "br-lan".into(),
                up: false,
            },
            None,
        ),
    )
    .await
    .expect("call");
    assert_eq!(ok_message(&r), "br-lan set down");
    stop(s).await;
}

#[tokio::test]
async fn rebinding_replaces_stale_socket_but_not_files() {
    let h = Harness::new();
    let s = start(&h);
    let path = s.path.clone();
    stop(s).await;
    // stale socket file left behind: bind replaces it
    let l = SeqPacketListener::bind(&path, 0o600, Some(nix::unistd::getgid().as_raw()))
        .expect("rebind");
    drop(l);
    let file = h.root().join("regular");
    std::fs::write(&file, "x").expect("w");
    assert!(SeqPacketListener::bind(&file, 0o600, None).is_err());
    assert!(SeqPacketConn::connect(&h.root().join("absent.sock")).is_err());
    // without LISTEN_FDS there is no activated socket
    assert!(
        SeqPacketListener::from_systemd()
            .expect("listen fds")
            .is_none()
    );
    let _ = Arc::strong_count(&h.helper);
}
