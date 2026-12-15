//! Requirements: APP-003, CERT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421236d1-6c5a-4db7-b69c-b929e95ea406
//!
//! Integration test through the public API: guestd-style mTLS server and
//! controller-style client over a real 127.0.0.1 TCP socket (accept and
//! reject), and the admin loopback HTTPS server with a browser-style client.

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use time::OffsetDateTime;
use vop_certs::admin_tls::AdminTls;
use vop_certs::ca::ApplianceIdentity;
use vop_certs::mtls::{
    controller_client_config, generate_mgmt_ca, guestd_server_config, issue_controller_client,
    issue_guestd_server,
};
use vop_certs::tls::{TLS12_AND_13, TLS13_ONLY, client_config};

fn identity() -> ApplianceIdentity {
    ApplianceIdentity {
        short_id: "itest".into(),
        root_uuid_prefix: "0000".into(),
    }
}

/// Serves one connection: reads 4 bytes and echoes them. Returns whether
/// the server side completed.
fn serve_once(listener: TcpListener, cfg: Arc<rustls::ServerConfig>) -> thread::JoinHandle<bool> {
    thread::spawn(move || {
        let Ok((sock, _)) = listener.accept() else {
            return false;
        };
        let Ok(conn) = ServerConnection::new(cfg) else {
            return false;
        };
        let mut tls = StreamOwned::new(conn, sock);
        let mut buf = [0u8; 4];
        if tls.read_exact(&mut buf).is_err() {
            return false;
        }
        tls.write_all(&buf).is_ok() && tls.flush().is_ok()
    })
}

fn client_round_trip(
    addr: std::net::SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    name: &str,
) -> bool {
    let Ok(sn) = ServerName::try_from(name.to_owned()) else {
        return false;
    };
    let Ok(conn) = ClientConnection::new(cfg, sn) else {
        return false;
    };
    let Ok(sock) = TcpStream::connect(addr) else {
        return false;
    };
    let mut tls = StreamOwned::new(conn, sock);
    let mut buf = [0u8; 4];
    tls.write_all(b"ping").is_ok() && tls.read_exact(&mut buf).is_ok() && &buf == b"ping"
}

#[test]
fn mtls_over_loopback_tcp() {
    let now = OffsetDateTime::now_utc();
    let ip: IpAddr = "127.0.0.1".parse().expect("ip");
    let ca = generate_mgmt_ca(&identity(), now).expect("ca");
    let server = issue_guestd_server(&ca, ip, now).expect("server");
    let client = issue_controller_client(&ca, now).expect("client");
    let server_cfg = guestd_server_config(&ca.cert_der, &server).expect("server cfg");

    // accept
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let h = serve_once(l, server_cfg.clone());
    assert!(client_round_trip(
        addr,
        controller_client_config(&ca.cert_der, &client).expect("cfg"),
        "127.0.0.1"
    ));
    assert!(h.join().expect("join"));

    // reject: no client certificate
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let h = serve_once(l, server_cfg.clone());
    let anon = client_config(&ca.cert_der, None, TLS13_ONLY).expect("anon");
    assert!(!client_round_trip(addr, anon, "127.0.0.1"));
    assert!(!h.join().expect("join"));

    // reject: client certificate from a different mgmt CA
    let other_ca = generate_mgmt_ca(&identity(), now).expect("other");
    let other_client = issue_controller_client(&other_ca, now).expect("other client");
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let h = serve_once(l, server_cfg);
    let foreign = client_config(
        &ca.cert_der,
        Some((&other_client, &other_ca.cert_der)),
        TLS13_ONLY,
    )
    .expect("foreign");
    assert!(!client_round_trip(addr, foreign, "127.0.0.1"));
    assert!(!h.join().expect("join"));
}

#[test]
fn admin_https_over_loopback_tcp() {
    let now = OffsetDateTime::now_utc();
    let admin = AdminTls::generate(&identity(), now).expect("admin");
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let h = serve_once(l, admin.server_config().expect("cfg"));
    let browser = client_config(&admin.ca.cert_der, None, TLS12_AND_13).expect("browser");
    assert!(client_round_trip(addr, browser, "127.0.0.1"));
    assert!(h.join().expect("join"));
}
