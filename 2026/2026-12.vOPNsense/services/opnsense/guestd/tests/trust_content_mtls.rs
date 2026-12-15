//! Requirements: CERT-001, CERT-005, SEC-002, UPD-001, DAT-004, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a67ca9-42ea-4425-b66c-5dac7c2c38d6
//!
//! mTLS integration test of the trust store and content endpoints on the
//! real guestd router (`server::router` over `server::serve_tls` with the
//! mgmt CA fixtures): install the inspection CA, read it back, withdraw the
//! key, read the IDS rule files and versions, export `config.xml`; a
//! client without a certificate gets nothing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use vop_contracts::guest::trust::encode_stored_pem;
use vop_contracts::guest::{
    ConfigExport, ConfigctlAction, GuestContentVersions, IdsRuleFiles, InspectionCaCert,
    InspectionCaKey, InspectionTrustResult, InspectionTrustStatus, InspectionTrustUpdate,
};
use vop_guestd::sys::CmdOutput;
use vop_guestd::sys::fake::{FakeClock, FakeHost, FakeIcapd, FakeRunner};
use vop_guestd::{Deps, Guestd, GuestdConfig, server};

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

fn connector(with_client_cert: bool) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs("ca.pem") {
        roots.add(c).expect("root");
    }
    let b = rustls::ClientConfig::builder_with_provider(server::provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots);
    let cfg = if with_client_cert {
        let pem = std::fs::read(fixture("client.key")).expect("key");
        let key = rustls_pemfile::private_key(&mut pem.as_slice())
            .expect("pem")
            .expect("key present");
        b.with_client_auth_cert(certs("client.pem"), key)
            .expect("client auth")
    } else {
        b.with_no_client_auth()
    };
    TlsConnector::from(Arc::new(cfg))
}

fn config(root: &Path) -> GuestdConfig {
    let mut c = GuestdConfig::default();
    c.server.listen = "127.0.0.1:0".parse().expect("addr");
    let p = &mut c.paths;
    p.config_xml = root.join("conf/config.xml");
    p.backup_dir = root.join("conf/backup");
    p.actions_dir = root.join("actions.d");
    p.state_dir = root.join("db");
    p.run_dir = root.join("run");
    p.log_dir = root.join("log");
    p.enroll_www = root.join("www");
    p.icapd_control = root.join("run/icapd.sock");
    p.squid_cache_dir = root.join("squid/cache");
    p.payload_suricata_conf = root.join("etc/payload.yaml");
    p.files_root = root.join("files");
    c.ids.rules_dir = root.join("rules");
    c.ids.version_file = root.join("rules/version.txt");
    c.clamav.db_dir = root.join("clamav");
    c.trust.squid_ca_files = vec![root.join("squid/ca.pem")];
    c
}

async fn start(
    root: &Path,
) -> (
    std::net::SocketAddr,
    Arc<FakeRunner>,
    tokio::sync::watch::Sender<bool>,
) {
    for d in ["conf", "actions.d", "rules", "clamav", "squid"] {
        std::fs::create_dir_all(root.join(d)).expect("mk");
    }
    std::fs::write(
        root.join("conf/config.xml"),
        "<?xml version=\"1.0\"?>\n<opnsense>\n  <system>\n    <hostname>fw</hostname>\n  </system>\n</opnsense>\n",
    )
    .expect("w");
    std::fs::write(
        root.join("actions.d/actions_proxy.conf"),
        "[reconfigure]\ntype:script\n",
    )
    .expect("w");
    std::fs::write(
        root.join("rules/emerging-scan.rules"),
        "alert tcp any any -> any any (sid:2000001;)\n",
    )
    .expect("w");
    std::fs::write(root.join("rules/version.txt"), "10915\n").expect("w");
    std::fs::write(root.join("clamav/daily.cld"), "db").expect("w");
    let runner = Arc::new(FakeRunner::new());
    runner.on(&["/usr/local/sbin/configctl"], CmdOutput::ok("OK"));
    runner.on(
        &["/usr/local/bin/clamdscan", "--version"],
        CmdOutput::ok("ClamAV 1.4.1/27500/Mon Dec  9 09:35:43 2024\n"),
    );
    let deps = Deps {
        runner: runner.clone(),
        clock: Arc::new(FakeClock::at(1_765_600_000_000)),
        host: Arc::new(FakeHost::default()),
        icapd: Arc::new(FakeIcapd::default()),
        enroll_isolation: None,
    };
    let g = Guestd::new(config(root), deps);
    let tls = server::tls_config(
        &fixture("ca.pem"),
        &fixture("server.pem"),
        &fixture("server.key"),
    )
    .expect("tls");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(server::serve_tls(listener, tls, server::router(g), rx));
    (addr, runner, tx)
}

/// One HTTP/1.1 request over mTLS; returns (status, body).
async fn call(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
) -> std::io::Result<(u16, String)> {
    let tcp = TcpStream::connect(addr).await?;
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("name");
    let mut tls = connector(true).connect(name, tcp).await?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(req.as_bytes()).await?;
    let mut out = Vec::new();
    tls.read_to_end(&mut out).await?;
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    Ok((status, body))
}

fn pem(label: &str, content: &str) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        encode_stored_pem(content)
    )
}

#[tokio::test]
async fn trust_store_and_content_over_mtls() {
    let dir = tempfile::tempdir().expect("tmp");
    let (addr, runner, tx) = start(dir.path()).await;

    let (s, b) = call(addr, "GET", "/v1/trust/inspection-ca", "")
        .await
        .expect("get");
    assert_eq!(s, 200, "{b}");
    assert_eq!(
        serde_json::from_str::<InspectionTrustStatus>(&b).expect("status"),
        InspectionTrustStatus::default()
    );

    let gen2 = rcgen::generate_simple_self_signed(vec!["vop-ca-2.test".to_owned()]).expect("rcgen");
    let key2 = gen2.signing_key.serialize_pem();
    let install = InspectionTrustUpdate {
        trusted: vec![
            InspectionCaCert::new(1, pem("CERTIFICATE", "ca-gen-1")).expect("cert"),
            InspectionCaCert::new(2, gen2.cert.pem()).expect("cert"),
        ],
        signing: Some(InspectionCaKey {
            generation: 2,
            key_pem: key2.clone(),
        }),
        reloads: vec![ConfigctlAction::new("proxy", "reconfigure", &[])],
    };
    let (s, b) = call(
        addr,
        "PUT",
        "/v1/trust/inspection-ca",
        &serde_json::to_string(&install).expect("json"),
    )
    .await
    .expect("put");
    assert_eq!(s, 200, "{b}");
    let r: InspectionTrustResult = serde_json::from_str(&b).expect("result");
    assert!(r.apply.applied && r.status.matches(&install), "{r:?}");
    assert_eq!(r.status.signing_refid(), Some("vopica2"));
    assert!(
        runner
            .call_lines()
            .contains(&"/usr/local/sbin/configctl proxy reconfigure".to_owned())
    );

    let (s, b) = call(addr, "GET", "/v1/config/export?include_ca_keys=true", "")
        .await
        .expect("export");
    assert_eq!(s, 200, "{b}");
    let full: ConfigExport = serde_json::from_str(&b).expect("export");
    full.verify().expect("verify");
    assert!(full.xml.contains(&encode_stored_pem(&key2)));
    let (s, b) = call(addr, "GET", "/v1/config/export", "")
        .await
        .expect("export");
    assert_eq!(s, 200, "{b}");
    let safe: ConfigExport = serde_json::from_str(&b).expect("export");
    assert!(
        !safe.xml.contains("<prv>") && safe.ca_keys_stripped == 1 && safe.xml.contains("vopica1")
    );

    // Compromise: withdraw the key; it leaves config.xml and its backups.
    std::fs::write(dir.path().join("squid/ca.pem"), "derived").expect("w");
    let withdraw = InspectionTrustUpdate {
        signing: None,
        ..install.clone()
    };
    let (s, b) = call(
        addr,
        "PUT",
        "/v1/trust/inspection-ca",
        &serde_json::to_string(&withdraw).expect("json"),
    )
    .await
    .expect("put");
    assert_eq!(s, 200, "{b}");
    let r: InspectionTrustResult = serde_json::from_str(&b).expect("result");
    assert!(
        r.status.key_absent() && r.backups_scrubbed >= 1 && r.key_files_removed.len() == 1,
        "{r:?}"
    );
    assert!(!dir.path().join("squid/ca.pem").exists());
    for e in std::fs::read_dir(dir.path().join("conf/backup")).expect("backups") {
        let text = std::fs::read_to_string(e.expect("entry").path()).expect("read");
        assert!(!text.contains("<prv>"), "key left in a backup");
    }

    let (s, b) = call(addr, "GET", "/v1/ids/rules", "").await.expect("rules");
    assert_eq!(s, 200, "{b}");
    let rules: IdsRuleFiles = serde_json::from_str(&b).expect("rules");
    rules.validate().expect("valid");
    assert_eq!(rules.version.label(), "10915");
    assert_eq!(rules.files.len(), 1);

    let (s, b) = call(addr, "GET", "/v1/versions", "")
        .await
        .expect("versions");
    assert_eq!(s, 200, "{b}");
    let v: GuestContentVersions = serde_json::from_str(&b).expect("versions");
    assert!(v.errors.is_empty(), "{:?}", v.errors);
    assert_eq!(v.ids_rules.expect("ids").version.as_deref(), Some("10915"));
    let av = v.av_signatures.expect("av");
    assert_eq!(
        (av.engine_version.as_str(), av.signature_version.as_deref()),
        ("1.4.1", Some("27500"))
    );
    assert!(av.freshclam_last_update.is_some());

    tx.send(true).expect("shutdown");
}

#[tokio::test]
async fn content_endpoints_refuse_clients_without_a_certificate() {
    let dir = tempfile::tempdir().expect("tmp");
    let (addr, _runner, _tx) = start(dir.path()).await;
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").expect("name");
    let r = async {
        let mut tls = connector(false).connect(name, tcp).await?;
        tls.write_all(b"GET /v1/config/export?include_ca_keys=true HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await?;
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await?;
        Ok::<_, std::io::Error>(out)
    }
    .await;
    assert!(r.is_err() || r.as_ref().is_ok_and(Vec::is_empty), "{r:?}");
}
