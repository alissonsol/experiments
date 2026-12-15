//! Requirements: PRE-003, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4291e64a-c1e7-497b-bbc4-2de691fa61de
//!
//! mTLS integration test: the guest API accepts only clients presenting a
//! certificate issued by the mgmt CA (fixtures in `tests/fixtures/certs`).

use axum::Router;
use axum::routing::get;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use vop_guestd::server;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/certs")
        .join(name)
}

fn certs(name: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    let pem = std::fs::read(fixture(name)).expect("read cert");
    rustls_pemfile::certs(&mut pem.as_slice())
        .collect::<Result<_, _>>()
        .expect("pem")
}

fn connector(client: Option<(&str, &str)>) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs("ca.pem") {
        roots.add(c).expect("root");
    }
    let b = rustls::ClientConfig::builder_with_provider(server::provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots);
    let cfg = match client {
        Some((cert, key)) => {
            let pem = std::fs::read(fixture(key)).expect("key");
            let key = rustls_pemfile::private_key(&mut pem.as_slice())
                .expect("pem")
                .expect("key present");
            b.with_client_auth_cert(certs(cert), key)
                .expect("client auth")
        }
        None => b.with_no_client_auth(),
    };
    TlsConnector::from(Arc::new(cfg))
}

async fn start() -> (
    std::net::SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let tls = server::tls_config(
        &fixture("ca.pem"),
        &fixture("server.pem"),
        &fixture("server.key"),
    )
    .expect("tls");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let router = Router::new().route("/v1/health", get(|| async { "ok" }));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let h = tokio::spawn(server::serve_tls(listener, tls, router, rx));
    (addr, tx, h)
}

async fn request(
    addr: std::net::SocketAddr,
    client: Option<(&str, &str)>,
) -> std::io::Result<String> {
    let tcp = TcpStream::connect(addr).await?;
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("name");
    let mut tls = connector(client).connect(name, tcp).await?;
    tls.write_all(b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await?;
    let mut out = Vec::new();
    tls.read_to_end(&mut out).await?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[tokio::test]
async fn valid_client_certificate_is_accepted() {
    let (addr, tx, h) = start().await;
    let resp = request(addr, Some(("client.pem", "client.key")))
        .await
        .expect("request");
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("ok"));
    tx.send(true).expect("shutdown");
    tokio::time::timeout(std::time::Duration::from_secs(10), h)
        .await
        .expect("stops")
        .expect("join");
}

#[tokio::test]
async fn missing_client_certificate_is_rejected() {
    let (addr, _tx, _h) = start().await;
    let r = request(addr, None).await;
    assert!(
        r.is_err() || r.as_ref().is_ok_and(|s| s.is_empty()),
        "{r:?}"
    );
}

#[tokio::test]
async fn foreign_client_certificate_is_rejected() {
    let (addr, _tx, _h) = start().await;
    let r = request(addr, Some(("rogue-client.pem", "rogue-client.key"))).await;
    assert!(
        r.is_err() || r.as_ref().is_ok_and(|s| s.is_empty()),
        "{r:?}"
    );
    // The server keeps serving valid clients afterwards.
    let ok = request(addr, Some(("client.pem", "client.key")))
        .await
        .expect("request");
    assert!(ok.starts_with("HTTP/1.1 200"));
}
