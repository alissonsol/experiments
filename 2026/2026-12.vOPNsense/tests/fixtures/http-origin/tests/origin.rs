//! Requirements: QUAL-002, QUAL-003, TEST-P02, TEST-P03, TEST-P04, CACHE-001, CACHE-002, AV-001
//!
//! End-to-end tests of `vop-origin`: the server is started on 127.0.0.1:0 and
//! exercised with a hyper client over HTTP/1.1, HTTPS/1.1 and HTTPS/2.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util_shim::collect;
use hyper::header::{self, HeaderValue};
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use vop_origin::content::{self, ObjectKey};
use vop_origin::log::{LogEntry, Outcome};
use vop_origin::server::ServerError;
use vop_origin::{AppConfig, OriginConfig, RunningOrigin, TlsSettings};

/// Minimal body collection without depending on http-body-util.
mod http_body_util_shim {
    use bytes::{Bytes, BytesMut};
    use hyper::body::{Body, Incoming};
    use std::pin::Pin;

    pub async fn collect(mut body: Incoming) -> Result<Bytes, hyper::Error> {
        let mut out = BytesMut::new();
        while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
        {
            if let Ok(data) = frame?.into_data() {
                out.extend_from_slice(&data);
            }
        }
        Ok(out.freeze())
    }
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

async fn start(config: AppConfig) -> RunningOrigin {
    RunningOrigin::start(OriginConfig {
        http: Some("127.0.0.1:0".parse().unwrap()),
        app: config,
        ..OriginConfig::default()
    })
    .await
    .unwrap()
}

fn request(method: Method, path: &str, headers: &[(&str, &str)]) -> Request<String> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "origin.test");
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(String::new()).unwrap()
}

async fn send(addr: SocketAddr, req: Request<String>) -> Resp {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let resp = sender.send_request(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    Resp {
        status: parts.status,
        headers: parts.headers,
        body: collect(body).await.unwrap(),
    }
}

async fn get(addr: SocketAddr, path: &str, headers: &[(&str, &str)]) -> Resp {
    send(addr, request(Method::GET, path, headers)).await
}

fn h<'a>(r: &'a Resp, name: &str) -> &'a str {
    r.headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

async fn wait_log(origin: &RunningOrigin, path: &str) -> LogEntry {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(e) = origin
            .log()
            .entries()
            .into_iter()
            .rev()
            .find(|e| e.request.path == path && e.outcome != Outcome::InProgress)
        {
            return e;
        }
        assert!(
            Instant::now() < deadline,
            "no finished log entry for {path}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn object_full_body_validators_and_hash() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let r = get(addr, "/obj/100000/abc", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body.len(), 100_000);
    assert_eq!(r.body, ObjectKey::new("abc").bytes(0, 100_000));
    let digest = sha_hex(&r.body);
    assert_eq!(h(&r, "etag"), format!("\"{digest}\""));
    assert_eq!(h(&r, "content-length"), "100000");
    assert_eq!(h(&r, "last-modified"), "Thu, 01 Jan 2026 00:00:00 GMT");
    assert_eq!(h(&r, "cache-control"), "public, max-age=86400");
    assert_eq!(h(&r, "accept-ranges"), "bytes");

    let hr = get(addr, "/hash/100000/abc", &[]).await;
    assert_eq!(std::str::from_utf8(&hr.body).unwrap(), digest);
    assert_eq!(h(&hr, "cache-control"), "no-store");
    let hj = get(addr, "/hash/100000/abc?format=json", &[]).await;
    let info: serde_json::Value = serde_json::from_slice(&hj.body).unwrap();
    assert_eq!(info["sha256"], digest.as_str());
    assert_eq!(info["size"], 100_000);

    let e = wait_log(&origin, "/obj/100000/abc").await;
    assert_eq!(e.status, 200);
    assert_eq!(e.bytes_sent, 100_000);
    assert_eq!(e.content_length, Some(100_000));
    assert_eq!(e.outcome, Outcome::Completed);
    assert_eq!(e.request.scheme, "http");
    assert!(
        e.request
            .remote
            .as_deref()
            .unwrap()
            .starts_with("127.0.0.1:")
    );

    // Suffix sizes and empty objects.
    let r = get(addr, "/obj/1K/abc", &[]).await;
    assert_eq!(r.body.len(), 1024);
    let r = get(addr, "/obj/0/abc", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.is_empty());
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn conditional_requests() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let etag = format!("\"{}\"", content::object_sha256_hex(500, "c"));
    let r = get(addr, "/obj/500/c", &[("if-none-match", &etag)]).await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    assert!(r.body.is_empty());
    assert_eq!(h(&r, "etag"), etag);
    let r = get(addr, "/obj/500/c", &[("if-none-match", "\"other\"")]).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = get(
        addr,
        "/obj/500/c",
        &[("if-modified-since", "Fri, 02 Jan 2026 00:00:00 GMT")],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    let r = get(
        addr,
        "/obj/500/c",
        &[("if-modified-since", "Wed, 31 Dec 2025 00:00:00 GMT")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let e = wait_log(&origin, "/obj/500/c").await;
    assert_eq!(e.outcome, Outcome::Completed);
    let all = origin.log().entries();
    assert_eq!(all[0].status, 304);
    assert_eq!(all[0].bytes_sent, 0);
    assert_eq!(all[0].outcome, Outcome::Completed);
    assert!(all[0].request.if_none_match.is_some());
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn range_requests() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let full = ObjectKey::new("r").bytes(0, 1000);

    let r = get(addr, "/obj/1000/r", &[("range", "bytes=10-19")]).await;
    assert_eq!(r.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(h(&r, "content-range"), "bytes 10-19/1000");
    assert_eq!(r.body, full.slice(10..20));

    let r = get(addr, "/obj/1000/r", &[("range", "bytes=-5")]).await;
    assert_eq!(r.body, full.slice(995..1000));

    let r = get(addr, "/obj/1000/r", &[("range", "bytes=0-1,998-")]).await;
    assert_eq!(r.status, StatusCode::PARTIAL_CONTENT);
    let ct = h(&r, "content-type").to_owned();
    let boundary = ct.split("boundary=").nth(1).unwrap();
    assert_eq!(h(&r, "content-length"), r.body.len().to_string());
    let body = String::from_utf8_lossy(&r.body).into_owned();
    assert!(body.contains(&format!("--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 0-1/1000\r\n\r\n")));
    assert!(body.contains("Content-Range: bytes 998-999/1000"));
    assert!(body.ends_with(&format!("\r\n--{boundary}--\r\n")));
    let first_hdr = "Content-Range: bytes 0-1/1000\r\n\r\n";
    let pos = r
        .body
        .windows(first_hdr.len())
        .position(|w| w == first_hdr.as_bytes())
        .unwrap();
    assert_eq!(
        &r.body[pos + first_hdr.len()..pos + first_hdr.len() + 2],
        &full[0..2]
    );

    let r = get(addr, "/obj/1000/r", &[("range", "bytes=1000-")]).await;
    assert_eq!(r.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(h(&r, "content-range"), "bytes */1000");

    // If-Range: matching strong tag honors the range, others serve 200.
    let etag = format!("\"{}\"", sha_hex(&full));
    let r = get(
        addr,
        "/obj/1000/r",
        &[("range", "bytes=0-0"), ("if-range", &etag)],
    )
    .await;
    assert_eq!(r.status, StatusCode::PARTIAL_CONTENT);
    let r = get(
        addr,
        "/obj/1000/r",
        &[("range", "bytes=0-0"), ("if-range", "\"old\"")],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body.len(), 1000);

    // Invalid range syntax is ignored.
    let r = get(addr, "/obj/1000/r", &[("range", "bytes=9-1")]).await;
    assert_eq!(r.status, StatusCode::OK);

    let logged = origin.log().entries();
    assert!(
        logged
            .iter()
            .any(|e| e.request.range.as_deref() == Some("bytes=10-19") && e.bytes_sent == 10)
    );
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn chunked_drip_and_head() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let r = get(addr, "/chunked/70000/ch", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(h(&r, "transfer-encoding"), "chunked");
    assert!(r.headers.get("content-length").is_none());
    assert_eq!(sha_hex(&r.body), content::object_sha256_hex(70_000, "ch"));
    let e = wait_log(&origin, "/chunked/70000/ch").await;
    assert_eq!(e.content_length, None);
    assert_eq!(e.bytes_sent, 70_000);

    let started = Instant::now();
    let r = get(addr, "/drip/300/d?rate=1000", &[]).await;
    assert!(started.elapsed() >= Duration::from_millis(180));
    assert_eq!(r.body, ObjectKey::new("d").bytes(0, 300));
    assert_eq!(h(&r, "cache-control"), "no-store");
    let r = get(addr, "/drip/3/d", &[]).await;
    assert_eq!(r.body.len(), 3);
    let r = get(addr, "/drip/3/d?rate=0", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = send(addr, request(Method::HEAD, "/obj/5000/hd", &[])).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(h(&r, "content-length"), "5000");
    assert!(r.body.is_empty());
    let e = wait_log(&origin, "/obj/5000/hd").await;
    assert_eq!(e.request.method, "HEAD");
    assert_eq!(e.bytes_sent, 0);
    assert_eq!(e.outcome, Outcome::Completed);
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn cache_policy_variants() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    for directive in [
        "no-store",
        "no-cache",
        "private",
        "max-age=60",
        "s-maxage=30",
    ] {
        let r = get(addr, &format!("/cc/{directive}/100"), &[]).await;
        assert_eq!(r.status, StatusCode::OK, "{directive}");
        assert_eq!(h(&r, "cache-control"), directive);
        assert_eq!(r.body, ObjectKey::new("cc").bytes(0, 100));
    }
    let r = get(addr, "/cc/public,%20max-age=5/10?seed=other", &[]).await;
    assert_eq!(h(&r, "cache-control"), "public, max-age=5");
    assert_eq!(r.body, ObjectKey::new("other").bytes(0, 10));
    let r = get(addr, "/cc/bad%0Avalue/10", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = get(addr, "/cookie?size=64", &[("cookie", "a=b")]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(h(&r, "set-cookie").starts_with("vop_session="));
    assert_eq!(r.body.len(), 64);
    let e = wait_log(&origin, "/cookie").await;
    assert!(e.request.has_cookie);
    let r = get(addr, "/cookie?size=2G", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = get(addr, "/cookie", &[]).await;
    assert_eq!(r.body.len(), 1024);

    let r = get(addr, "/signed", &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = get(addr, "/signed?X-Amz-Signature=", &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = get(
        addr,
        "/signed?X-Amz-Expires=60&X-Amz-Signature=abcdef&size=10",
        &[],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body.len(), 10);
    let r = get(addr, "/signed?X-Amz-Signature=ab&size=zz", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = get(addr, "/vary/accept-language", &[("accept-language", "fr")]).await;
    assert_eq!(h(&r, "vary"), "accept-language");
    assert_eq!(
        std::str::from_utf8(&r.body).unwrap(),
        "vary accept-language: fr\n"
    );
    let etag = h(&r, "etag").to_owned();
    let r = get(
        addr,
        "/vary/accept-language",
        &[("accept-language", "fr"), ("if-none-match", &etag)],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    let r = get(addr, "/vary/accept-language", &[("if-none-match", &etag)]).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = get(addr, "/vary/bad%20name", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn validators_bump_and_reset() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let r = get(addr, "/validators", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    let etag = h(&r, "etag").to_owned();
    let lm = h(&r, "last-modified").to_owned();
    assert_eq!(etag, "\"default-v1\"");
    assert_eq!(h(&r, "cache-control"), "no-cache");
    let r = get(addr, "/validators", &[("if-none-match", &etag)]).await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    let r = get(addr, "/validators", &[("if-modified-since", &lm)]).await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);

    let r = send(addr, request(Method::POST, "/admin/bump", &[])).await;
    let info: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(info["version"], 2);
    let r = get(addr, "/validators", &[("if-none-match", &etag)]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(h(&r, "etag"), "\"default-v2\"");
    let r = get(addr, "/validators", &[("if-modified-since", &lm)]).await;
    assert_eq!(r.status, StatusCode::OK);

    let r = send(addr, request(Method::POST, "/admin/bump/named", &[])).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = get(addr, "/validators/named", &[]).await;
    assert_eq!(h(&r, "etag"), "\"named-v2\"");
    let r = send(addr, request(Method::POST, "/admin/bump/bad%20name", &[])).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = get(addr, "/validators/bad%20name", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    let r = send(addr, request(Method::POST, "/admin/reset", &[])).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(origin.log().entries().is_empty());
    let r = get(addr, "/validators", &[]).await;
    assert_eq!(h(&r, "etag"), "\"default-v1\"");
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn eicar_misc_and_errors() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let r = get(addr, "/eicar", &[]).await;
    assert_eq!(sha_hex(&r.body), vop_origin::eicar::EICAR_SHA256);
    assert_eq!(h(&r, "cache-control"), "no-store");
    assert_eq!(h(&r, "content-length"), "68");
    let r = get(addr, "/healthz", &[]).await;
    assert_eq!(&r.body[..], b"ok\n");
    let r = get(addr, "/nope", &[]).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = get(addr, "/obj/abc/seed", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(h(&r, "cache-control"), "no-store");
    let r = get(addr, "/obj/1/bad%2Fseed", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = get(addr, "/hash/1/bad%2Fseed", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = get(addr, "/chunked/x/s", &[]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn suricata_markers_and_upload() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let r = get(addr, "/marker/7?size=100", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body.len(), 100);
    assert!(r.body.starts_with(b"VOPNSENSE-TEST-RESP-7\n"));
    assert_eq!(h(&r, "cache-control"), "public, max-age=3600");
    let etag = h(&r, "etag").to_owned();
    let r = get(addr, "/marker/7?size=100", &[("if-none-match", &etag)]).await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    let r = get(addr, "/marker/1?size=1", &[]).await;
    assert_eq!(&r.body[..], b"VOPNSENSE-TEST-RESP-1\n");
    for bad in ["/marker/0", "/marker/10", "/marker/x", "/marker/1?size=2G"] {
        let r = get(addr, bad, &[]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }

    let payload = "prefix VOPNSENSE-TEST-REQ-3 suffix".to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("host", "origin.test")
        .body(payload.clone())
        .unwrap();
    let r = send(addr, req).await;
    assert_eq!(r.status, StatusCode::OK);
    let info: vop_origin::app::UploadInfo = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(info.bytes, payload.len() as u64);
    assert_eq!(info.sha256, sha_hex(payload.as_bytes()));
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn admin_log_queries_and_token() {
    let origin = start(AppConfig {
        admin_token: Some("secret".into()),
        ..AppConfig::default()
    })
    .await;
    let addr = origin.http_addr().unwrap();
    get(
        addr,
        "/obj/10/a",
        &[("user-agent", "t"), ("via", "1.1 proxy")],
    )
    .await;
    get(addr, "/obj/20/b", &[]).await;
    get(addr, "/healthz", &[]).await;
    wait_log(&origin, "/healthz").await;

    let r = get(addr, "/admin/log", &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(
        addr,
        request(
            Method::POST,
            "/admin/reset",
            &[("x-vop-admin-token", "wrong")],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = send(addr, request(Method::POST, "/admin/bump", &[])).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let auth = [("x-vop-admin-token", "secret")];
    let r = get(addr, "/admin/log", &auth).await;
    let all: Vec<LogEntry> = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(all.len(), 3, "admin requests are not logged");
    assert_eq!(all[0].request.user_agent.as_deref(), Some("t"));
    assert_eq!(all[0].request.via.as_deref(), Some("1.1 proxy"));
    let r = get(addr, "/admin/stats", &auth).await;
    let stats: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(stats["last_id"], 3);
    assert_eq!(stats["entries"], 3);
    let r = get(addr, "/admin/stats", &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = get(addr, "/admin/log?since=1&path_prefix=/obj/&limit=5", &auth).await;
    let some: Vec<LogEntry> = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(some.len(), 1);
    assert_eq!(some[0].request.path, "/obj/20/b");
    assert_eq!(some[0].bytes_sent, 20);
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn aborted_downloads_are_logged() {
    let origin = start(AppConfig::default()).await;
    let addr = origin.http_addr().unwrap();
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /obj/64M/abort HTTP/1.1\r\nhost: o\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 65536];
    let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
        .await
        .unwrap();
    assert!(n > 0);
    drop(stream);
    let e = wait_log(&origin, "/obj/64M/abort").await;
    assert_eq!(e.outcome, Outcome::Aborted);
    assert!(e.bytes_sent < 64 << 20);
    origin.shutdown().await.unwrap();
}

fn tls_client(ca_pem: &str, alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

#[tokio::test]
async fn https_http1_and_http2() {
    let dir = tempfile::tempdir().unwrap();
    let export = dir.path().join("log.json");
    let origin = RunningOrigin::start(OriginConfig {
        https: Some("127.0.0.1:0".parse().unwrap()),
        tls: Some(TlsSettings {
            cert_dir: dir.path().join("tls"),
            sans: vec!["origin.test".into()],
            regenerate: false,
        }),
        log_export: Some(export.clone()),
        ..OriginConfig::default()
    })
    .await
    .unwrap();
    assert!(origin.http_addr().is_none());
    let addr = origin.https_addr().unwrap();
    let ca = origin.tls_files().unwrap().ca_pem().unwrap();
    let name = ServerName::try_from("origin.test").unwrap();

    // HTTP/1.1 over TLS.
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tls_client(&ca, &[b"http/1.1"])
        .connect(name.clone(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(conn);
    let resp = sender
        .send_request(request(Method::GET, "/obj/4096/tls", &[]))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = collect(resp.into_body()).await.unwrap();
    assert_eq!(sha_hex(&body), content::object_sha256_hex(4096, "tls"));

    // HTTP/2 over TLS (ALPN h2).
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tls_client(&ca, &[b"h2"]).connect(name, tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .uri("https://origin.test/obj/8192/h2")
        .header(header::RANGE, HeaderValue::from_static("bytes=0-99"))
        .body(String::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let body = collect(resp.into_body()).await.unwrap();
    assert_eq!(body, ObjectKey::new("h2").bytes(0, 100));
    let e = wait_log(&origin, "/obj/8192/h2").await;
    assert_eq!(e.request.scheme, "https");
    assert_eq!(e.request.http_version, "HTTP/2.0");

    // A client speaking plaintext to the TLS port is dropped quietly.
    let mut raw = TcpStream::connect(addr).await.unwrap();
    raw.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut sink = Vec::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut raw, &mut sink),
    )
    .await;

    origin.shutdown().await.unwrap();
    let exported: Vec<LogEntry> =
        serde_json::from_str(&std::fs::read_to_string(&export).unwrap()).unwrap();
    assert_eq!(exported.len(), 2);
}

#[tokio::test]
async fn startup_errors() {
    let err = RunningOrigin::start(OriginConfig::default())
        .await
        .unwrap_err();
    assert!(matches!(err, ServerError::NoListener));
    let err = RunningOrigin::start(OriginConfig {
        https: Some("127.0.0.1:0".parse().unwrap()),
        ..OriginConfig::default()
    })
    .await
    .unwrap_err();
    assert!(matches!(err, ServerError::MissingTls));

    let origin = start(AppConfig::default()).await;
    let taken = origin.http_addr().unwrap();
    let err = RunningOrigin::start(OriginConfig {
        http: Some(taken),
        ..OriginConfig::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("cannot bind"));
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("f");
    std::fs::write(&blocker, "x").unwrap();
    let err = RunningOrigin::start(OriginConfig {
        https: Some("127.0.0.1:0".parse().unwrap()),
        tls: Some(TlsSettings {
            cert_dir: blocker.join("sub"),
            sans: vec!["a".into()],
            regenerate: true,
        }),
        ..OriginConfig::default()
    })
    .await
    .unwrap_err();
    assert!(matches!(err, ServerError::Tls(_)));
    let mut bad_export = OriginConfig {
        http: Some("127.0.0.1:0".parse().unwrap()),
        ..OriginConfig::default()
    };
    bad_export.log_export = Some(blocker.join("x").join("log.json"));
    let o2 = RunningOrigin::start(bad_export).await.unwrap();
    assert!(Arc::strong_count(o2.state()) >= 1);
    assert!(matches!(o2.shutdown().await, Err(ServerError::Log(_))));
    origin.shutdown().await.unwrap();
}

#[test]
fn suricata_rules_cover_every_marker() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../suricata/vop-test.rules");
    let text = std::fs::read_to_string(path).unwrap();
    let rules: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let mut sids = std::collections::BTreeSet::new();
    for rule in &rules {
        assert!(rule.starts_with("alert http "), "{rule}");
        assert!(rule.ends_with(";)"), "{rule}");
        let sid: u32 = rule
            .split("sid:")
            .nth(1)
            .and_then(|r| r.split(';').next())
            .and_then(|s| s.parse().ok())
            .unwrap();
        assert!((9_900_001..=9_900_099).contains(&sid), "{sid}");
        assert!(sids.insert(sid), "duplicate sid {sid}");
    }
    for n in 1..=vop_origin::app::MAX_MARKER {
        let resp = vop_origin::app::response_marker(n);
        let hits: Vec<_> = rules
            .iter()
            .filter(|r| r.contains(&format!("content:\"{resp}\"")))
            .collect();
        assert_eq!(hits.len(), 1, "{resp}");
        assert!(hits[0].contains("http.response_body"));
        for (kind, buffer) in [("REQ", "http.request_body"), ("URI", "http.uri")] {
            let marker = format!("VOPNSENSE-TEST-{kind}-{n}");
            assert!(
                rules
                    .iter()
                    .any(|r| r.contains(&format!("content:\"{marker}\"")) && r.contains(buffer)),
                "{marker}"
            );
        }
    }
}

#[tokio::test]
async fn separate_admin_listener() {
    let origin = RunningOrigin::start(OriginConfig {
        http: Some("127.0.0.1:0".parse().unwrap()),
        admin: Some("127.0.0.1:0".parse().unwrap()),
        ..OriginConfig::default()
    })
    .await
    .unwrap();
    let public = origin.http_addr().unwrap();
    let admin = origin.admin_addr().unwrap();
    assert_ne!(public, admin);
    // Fixture clients cannot reach the administrative routes.
    let r = send(public, request(Method::POST, "/admin/reset", &[])).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(
        get(public, "/admin/log", &[]).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(get(public, "/obj/10/x", &[]).await.status, StatusCode::OK);
    // The admin listener serves them, and no fixtures.
    assert_eq!(
        get(admin, "/obj/10/x", &[]).await.status,
        StatusCode::NOT_FOUND
    );
    let r = get(admin, "/admin/log?path_prefix=/obj/10/x", &[]).await;
    let entries: Vec<LogEntry> = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(get(admin, "/healthz", &[]).await.status, StatusCode::OK);
    origin.shutdown().await.unwrap();
}

#[tokio::test]
async fn unauthenticated_admin_is_refused_off_host() {
    use vop_origin::server::check_admin_exposure;
    let open = OriginConfig {
        http: Some("0.0.0.0:0".parse().unwrap()),
        ..OriginConfig::default()
    };
    let err = RunningOrigin::start(open.clone()).await.unwrap_err();
    assert!(matches!(err, ServerError::OpenAdmin(_)), "{err}");
    // A token, a loopback admin listener or the explicit override allow it.
    let mut ok = open.clone();
    ok.app.admin_token = Some("t".into());
    assert!(check_admin_exposure(&ok).is_ok());
    let mut ok = open.clone();
    ok.admin = Some("127.0.0.1:0".parse().unwrap());
    assert!(check_admin_exposure(&ok).is_ok());
    let mut ok = open.clone();
    ok.insecure_open_admin = true;
    assert!(check_admin_exposure(&ok).is_ok());
    let mut bad = open;
    bad.http = Some("127.0.0.1:0".parse().unwrap());
    bad.admin = Some("[::]:0".parse().unwrap());
    assert!(check_admin_exposure(&bad).is_err());
    let err = RunningOrigin::start(OriginConfig {
        http: Some("127.0.0.1:0".parse().unwrap()),
        admin: Some("127.0.0.1:1".parse().unwrap()),
        ..OriginConfig::default()
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("cannot bind"), "{err}");
}

#[tokio::test]
async fn tls_material_is_reused_only_when_names_match() {
    let dir = tempfile::tempdir().unwrap();
    let settings = |sans: &[&str]| TlsSettings {
        cert_dir: dir.path().join("tls"),
        sans: sans.iter().map(|s| (*s).to_owned()).collect(),
        regenerate: false,
    };
    let start_tls = |tls: TlsSettings| {
        RunningOrigin::start(OriginConfig {
            https: Some("127.0.0.1:0".parse().unwrap()),
            tls: Some(tls),
            ..OriginConfig::default()
        })
    };
    let o = start_tls(settings(&["origin.test"])).await.unwrap();
    let ca1 = o.tls_files().unwrap().ca_pem().unwrap();
    o.shutdown().await.unwrap();
    let o = start_tls(settings(&["origin.test"])).await.unwrap();
    assert_eq!(o.tls_files().unwrap().ca_pem().unwrap(), ca1);
    o.shutdown().await.unwrap();
    let o = start_tls(settings(&["other.test"])).await.unwrap();
    let ca2 = o.tls_files().unwrap().ca_pem().unwrap();
    assert_ne!(ca2, ca1);
    // The regenerated certificate is accepted for the new name.
    let tcp = TcpStream::connect(o.https_addr().unwrap()).await.unwrap();
    tls_client(&ca2, &[b"http/1.1"])
        .connect(ServerName::try_from("other.test").unwrap(), tcp)
        .await
        .unwrap();
    o.shutdown().await.unwrap();
}
