//! Requirements: AV-001, AV-002, AV-003, AV-004, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421806e5-e21d-41a9-a28c-301cfdfd94e2
//!
//! Tests of the c-icap configuration overlay.

use super::*;
use crate::sys::fake::FakeRunner;
use crate::sys::icap_client::TcpIcapExchange;
use crate::sys::{CmdOutput, SysError};
use std::collections::VecDeque;

const PGREP: &str = "/bin/pgrep";
const TOML: &str = "mode = \"ips\"\n\n[limits]\neffective_av_limit = 268435456 # bytes\nmax_request_body = 268435456\n\n[clamav]\nmax_recursion = 16\n\n[squid]\npurge_addr = \"127.0.0.1:3127\"\n\n[replay]\nhome_net = [\"192.168.1.0/24\"]\n";
/// os-c-icap 1.9 rendering (localSquid on, access log on).
const BASE: &str = "\nPidFile /var/run/c-icap/c-icap.pid\nCommandsSocket /var/run/c-icap/c-icap.ctl\nTimeout 300\nMaxServers 10\nPort 127.0.0.1:1344\nServerName vopnsense-cicap\nacl localserver srvip 127.0.0.1\nRemoteProxyUsers off\nRemoteProxyUserHeaderEncoded off\nTmpDir /var/tmp\nMaxMemObject 131072\nDebugLevel 1\nModulesDir /usr/local/lib/c_icap\nServicesDir /usr/local/lib/c_icap\nTemplateDir /tmp/c-icap/templates/\nTemplateDefaultLanguage en\nLoadMagicFile /usr/local/etc/c-icap/c-icap.magic\nModule logger sys_logger.so\nLogger sys_logger\nsys_logger.Prefix \"c-icap\"\nService echo srv_echo.so\nInclude virus_scan.conf\n\n";
const CONF: &str = "/usr/local/vopnsense/etc/c-icap/c-icap.conf";

/// Scripted ICAP peer.
#[derive(Default)]
struct FakeIcap {
    replies: Mutex<VecDeque<Result<Vec<u8>, String>>>,
    requests: Mutex<Vec<(SocketAddr, Vec<u8>)>>,
}

impl FakeIcap {
    fn push(&self, r: Result<Vec<u8>, String>) {
        lock(&self.replies).push_back(r);
    }
    fn count(&self) -> usize {
        lock(&self.requests).len()
    }
}

#[async_trait::async_trait]
impl IcapExchange for FakeIcap {
    async fn exchange(
        &self,
        addr: SocketAddr,
        request: &[u8],
        _timeout: Duration,
        _max: usize,
        complete: for<'a> fn(&'a [u8]) -> bool,
    ) -> Result<Vec<u8>, SysError> {
        lock(&self.requests).push((addr, request.to_vec()));
        let next = lock(&self.replies).pop_front();
        match next {
            Some(Ok(b)) => {
                let _ = complete(&b);
                Ok(b)
            }
            Some(Err(e)) => Err(SysError::InvalidArgument(e)),
            None => Err(SysError::Timeout {
                program: "icap".into(),
                secs: 1,
            }),
        }
    }
}

/// c-icap's answer to the self-check with the vOPNsense page (format codes
/// substituted as c-icap does).
fn page() -> String {
    render_virus_found()
        .unwrap()
        .replace("%VVN", "Eicar-Test-Signature")
        .replace("%{X-Vop-Txid}>ih", SELFCHECK_TXID)
}

fn answer(http_status: u16, body: &str) -> Vec<u8> {
    let http = format!("HTTP/1.0 {http_status} Forbidden\r\nContent-Type: text/html\r\n\r\n");
    let mut out = format!(
        "ICAP/1.0 200 OK\r\nServer: C-ICAP/0.6.6\r\nISTag: \"CI0001-1\"\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n{http}",
        http.len()
    )
    .into_bytes();
    let (a, b) = body.as_bytes().split_at(body.len() / 2);
    for part in [a, b] {
        out.extend_from_slice(format!("{:x};ext=1\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

struct Env {
    dir: tempfile::TempDir,
    runner: Arc<FakeRunner>,
    icap: Arc<FakeIcap>,
    overlay: CicapOverlay,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let runner = Arc::new(FakeRunner::new());
    let icap = Arc::new(FakeIcap::default());
    let paths = OverlayPaths::under(dir.path(), &dir.path().join("icapd.toml"));
    let overlay = CicapOverlay::new(runner.clone(), icap.clone(), PGREP, paths)
        .with_settle_delay(Duration::ZERO);
    Env {
        dir,
        runner,
        icap,
        overlay,
    }
}

impl Env {
    fn write(&self, rel: &str, text: &str) {
        let p = self.dir.path().join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(rel.trim_start_matches('/'))).unwrap()
    }
    fn configured(&self) {
        self.write("icapd.toml", TOML);
        self.write(BASE_CONF, BASE);
    }
    fn running(&self, line: &str) {
        self.runner.on(
            &[PGREP, "-l", "-f", "-F", CICAP_PIDFILE, "c-icap"],
            CmdOutput::ok(&format!("{line}\n")),
        );
    }
    fn not_running(&self) {
        self.runner.on(
            &[PGREP, "-l", "-f", "-F", CICAP_PIDFILE, "c-icap"],
            CmdOutput::failed(1, ""),
        );
        self.runner
            .on(&[PGREP, "-x", "c-icap"], CmdOutput::failed(1, ""));
    }
}

fn with_overlay(pid: u32) -> String {
    format!("{pid} /usr/local/bin/c-icap -f {CONF} -f {CONF}")
}

#[test]
fn reads_the_effective_limit_from_icapd_toml() {
    assert_eq!(effective_limit_from_icapd_toml(TOML), Ok(Some(268_435_456)));
    assert_eq!(
        effective_limit_from_icapd_toml("mode = \"ids\"\n"),
        Ok(None)
    );
    for bad in [
        "[limits]\neffective_av_limit = 0\n",
        "[limits]\neffective_av_limit = \"x\"\n",
        "[limits\n",
    ] {
        assert!(effective_limit_from_icapd_toml(bad).is_err(), "{bad}");
    }
}

#[test]
fn sizes_and_placeholders() {
    assert_eq!(format_size(257 * 1024 * 1024), "257M");
    assert_eq!(format_size(3 * 1024), "3K");
    assert_eq!(format_size(1025), "1025");
    assert_eq!(format_size(0), "0");
    assert_eq!(fill("a {{ x }} b", &[("x", "1")]).as_deref(), Ok("a 1 b"));
    assert!(fill("{{ y }}", &[("x", "1")]).is_err());
    assert!(fill("{{ x", &[("x", "1")]).is_err());
    assert!(fill("{% if %}", &[]).is_err());
    assert!(fill("}}", &[]).is_err());
    // Other syntax before or between placeholders is refused too.
    assert!(fill("{% x %} {{ a }}", &[("a", "1")]).is_err());
    assert!(fill("{# c #}{{ a }}", &[("a", "1")]).is_err());
    assert!(fill("a }} {{ a }}", &[("a", "1")]).is_err());
    assert!(fill("{{ a }} }} {{ a }}", &[("a", "1")]).is_err());
}

#[test]
fn virus_scan_follows_design_17_1() {
    let v = render_virus_scan(
        256 * 1024 * 1024,
        "/usr/local/vopnsense/etc/c-icap/clamd_mod.conf",
    )
    .unwrap();
    assert!(v.starts_with(MARKER));
    let directive = |k: &str| {
        let found: Vec<&str> = v
            .lines()
            .filter_map(|l| l.strip_prefix(&format!("{k} ")))
            .collect();
        assert_eq!(found.len(), 1, "{k}");
        found[0].to_owned()
    };
    assert_eq!(directive("ServiceAlias"), "avscan virus_scan?allow204=on");
    assert!(!v.contains("mode=simple"));
    assert_eq!(
        directive("virus_scan.ScanFileTypes"),
        "TEXT DATA EXECUTABLE ARCHIVE GRAPHICS STREAM DOCUMENT"
    );
    assert_eq!(directive("virus_scan.SendPercentData"), "95");
    assert_eq!(directive("virus_scan.StartSendPercentDataAfter"), "1M");
    assert_eq!(directive("virus_scan.PassOnError"), "off");
    assert_eq!(directive("virus_scan.MaxObjectSize"), "257M");
    assert_eq!(directive("virus_scan.DefaultEngine"), "clamd");
    assert_eq!(
        directive("Include"),
        "/usr/local/vopnsense/etc/c-icap/clamd_mod.conf"
    );
    assert!(render_virus_scan(0, "/x").is_err());
    let odd = render_virus_scan(64 * 1024 * 1024 + 3, "/x").unwrap();
    assert!(odd.contains(&format!(
        "virus_scan.MaxObjectSize {}\n",
        65 * 1024 * 1024 + 3
    )));
    let c = render_clamd_mod().unwrap();
    assert!(c.contains("Module common clamd_mod.so\n"));
    // Loopback TCP: on the Unix socket clamd_mod passes descriptors
    // (zFILDES), which clamd on FreeBSD 15 does not receive (live 26.7).
    assert!(c.contains("clamd_mod.ClamdHost 127.0.0.1\n"));
    assert!(c.contains("clamd_mod.ClamdPort 3310\n"));
    assert!(!c.contains("ClamdSocket"));
    assert_eq!(CLAMD_TCP, format!("{CLAMD_TCP_HOST}:{CLAMD_TCP_PORT}"));
}

#[test]
fn the_virus_found_page_is_the_vopnsense_block_page() {
    let p = render_virus_found().unwrap();
    assert!(p.contains(BLOCK_PAGE_MARKER));
    assert!(p.contains(">%VVN<"));
    assert!(p.contains(">%{X-Vop-Txid}>ih<"));
    // The only format codes are the two above: no URL (%huo), no other
    // request data.
    assert_eq!(p.matches('%').count(), 2);
    assert!(!p.contains("{{"));
}

#[test]
fn compose_replaces_includes_templates_and_av_lines() {
    let dir = tempfile::tempdir().unwrap();
    let paths = OverlayPaths::under(dir.path(), Path::new("/x/icapd.toml"));
    let base = format!(
        "{BASE}Service antivirus_module virus_scan.so\nServiceAlias avscan virus_scan?allow204=on&mode=simple\nModule common clamd_mod.so\nclamd_mod.ClamdHost 127.0.0.1\nvirus_scan.MaxObjectSize 65M\n"
    );
    let c = compose(&base, &paths);
    assert!(c.starts_with(MARKER));
    for kept in [
        "Port 127.0.0.1:1344",
        "ServerName vopnsense-cicap",
        "Service echo srv_echo.so",
        "Module logger sys_logger.so",
        "LoadMagicFile /usr/local/etc/c-icap/c-icap.magic",
    ] {
        assert!(c.lines().any(|l| l == kept), "{kept}");
    }
    for gone in [
        "Include virus_scan.conf",
        "TemplateDir /tmp/c-icap/templates/",
        "mode=simple",
        "ClamdHost",
        "65M",
        "Service antivirus_module",
    ] {
        assert!(!c.contains(gone), "{gone}");
    }
    let tail: Vec<&str> = c.lines().rev().take(3).collect();
    assert_eq!(
        tail,
        [
            "Include /usr/local/vopnsense/etc/c-icap/virus_scan.conf",
            "TemplateDefaultLanguage en",
            "TemplateDir /usr/local/vopnsense/etc/c-icap/templates/",
        ]
    );
    assert_eq!(c.matches("\nInclude ").count(), 1);
    assert!(base_enabled(BASE));
    assert!(!base_enabled("\n\n"));
}

#[test]
fn listener_and_arguments() {
    let lo = |p| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p);
    assert_eq!(listener("Port 127.0.0.1:1344\n"), Some(lo(1344)));
    assert_eq!(listener("port 1344\n"), Some(lo(1344)));
    assert_eq!(listener("Port 0.0.0.0:1345\n"), Some(lo(1345)));
    assert_eq!(
        listener("Port [::1]:1344\n"),
        Some("[::1]:1344".parse().unwrap())
    );
    assert_eq!(
        listener("Port ::1:1344\n"),
        Some("[::1]:1344".parse().unwrap())
    );
    assert_eq!(listener("Timeout 3\n"), None);
    assert_eq!(listener("Port x:y\n"), None);
    assert_eq!(listener("Port\n"), None);
    let rc = rc_conf_text(CONF);
    assert!(rc.starts_with(MARKER));
    assert!(rc.contains(&format!("c_icap_conf=\"{CONF}\"\n")));
    assert!(rc.contains(&format!("c_icap_flags=\"-f {CONF}\"\n")));
    assert_eq!(config_file_arg(&with_overlay(7)), Some(CONF));
    assert_eq!(
        config_file_arg(&format!(
            "7 c-icap -f {CONF} -f /usr/local/etc/c-icap/c-icap.conf"
        )),
        Some("/usr/local/etc/c-icap/c-icap.conf"),
        "the last -f wins"
    );
    assert_eq!(config_file_arg("7 c-icap -f/a -N"), Some("/a"));
    assert_eq!(config_file_arg("7 c-icap -f"), None);
    assert_eq!(config_file_arg("7 c-icap"), None);
}

#[test]
fn the_selfcheck_request_is_a_complete_respmod() {
    let addr: SocketAddr = "127.0.0.1:1344".parse().unwrap();
    let r = selfcheck_request(addr);
    let text = String::from_utf8(r.clone()).unwrap();
    assert!(text.starts_with("RESPMOD icap://127.0.0.1:1344/avscan ICAP/1.0\r\n"));
    assert!(text.contains(&format!("X-Vop-Txid: {SELFCHECK_TXID}\r\n")));
    let head_end = text.find("\r\n\r\n").unwrap() + 4;
    let enc = text
        .lines()
        .find_map(|l| l.strip_prefix("Encapsulated: "))
        .unwrap();
    let offs: Vec<usize> = enc
        .split(", ")
        .map(|p| p.split_once('=').unwrap().1.parse().unwrap())
        .collect();
    let body = &text[head_end..];
    assert!(body[offs[0]..].starts_with("GET http://vop-selfcheck.invalid/"));
    assert!(body[offs[1]..].starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(body[offs[2]..].starts_with("44\r\nX5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"));
    assert!(text.ends_with("H+H*\r\n0\r\n\r\n"));
    // The answer parser reads a request-shaped body the same way.
    assert!(!answer_complete(b"ICAP/1.0 200 OK\r\n"));
}

#[test]
fn answers_are_parsed_and_judged() {
    let ok = answer(403, &page());
    // Incomplete at every cut before the last byte.
    for cut in [10, 60, ok.len() - 3] {
        assert_eq!(parse_answer(&ok[..cut]), Ok(None), "{cut}");
    }
    let a = parse_answer(&ok).unwrap().unwrap();
    assert_eq!((a.icap_status, a.http_status), (200, Some(403)));
    assert_eq!(String::from_utf8(a.body.clone()).unwrap(), page());
    let detail = judge_selfcheck(&a).unwrap();
    assert!(detail.contains("\"Eicar-Test-Signature\""), "{detail}");
    assert!(detail.contains("transaction reference shown"));
    let no_txn = answer(403, &page().replace(SELFCHECK_TXID, "-"));
    assert!(
        judge_selfcheck(&parse_answer(&no_txn).unwrap().unwrap())
            .unwrap()
            .contains("not substituted")
    );
    // Failure cases.
    let judge = |raw: &[u8]| judge_selfcheck(&parse_answer(raw).unwrap().unwrap()).unwrap_err();
    assert!(judge(b"ICAP/1.0 204 No Content\r\nISTag: x\r\n\r\n").contains("ICAP 204"));
    assert!(judge(&answer(200, "X5O")).contains("delivered"));
    assert!(judge(&answer(403, "MALWARE FOUND")).contains("not with the vOPNsense block page"));
    assert!(
        judge(b"ICAP/1.0 500 Server Error\r\nEncapsulated: null-body=0\r\n\r\n")
            .contains("ICAP 500")
    );
    assert!(
        judge(b"ICAP/1.0 200 OK\r\nEncapsulated: null-body=0\r\n\r\n").contains("without an HTTP")
    );
    let nb = parse_answer(
        b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, null-body=18\r\n\r\nHTTP/1.0 403 X\r\n\r\n",
    )
    .unwrap()
    .unwrap();
    assert_eq!((nb.http_status, nb.body.len()), (Some(403), 0));
    let no_enc = parse_answer(b"ICAP/1.0 200 OK\r\nISTag: x\r\n\r\n")
        .unwrap()
        .unwrap();
    assert_eq!(no_enc.http_status, None);
    let no_body = parse_answer(b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0\r\n\r\n")
        .unwrap()
        .unwrap();
    assert_eq!(no_body.body.len(), 0);
    assert_eq!(
        parse_answer(b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, res-body=40\r\n\r\nHTTP/1.0"),
        Ok(None)
    );
    for bad in [
        &b"HTTP/1.1 200 OK\r\n\r\n"[..],
        b"ICAP/1.0\r\n\r\n",
        b"ICAP/1.0 2x0 OK\r\n\r\n",
        b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr\r\n\r\n",
        b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=x\r\n\r\n",
        b"ICAP/1.0 200 OK\r\nEncapsulated: res-body=0\r\n\r\nzz\r\n",
    ] {
        assert!(
            parse_answer(bad).is_err(),
            "{}",
            String::from_utf8_lossy(bad)
        );
        assert!(answer_complete(bad));
    }
}

#[tokio::test]
async fn ensure_composes_installs_and_detects_changes() {
    let e = env();
    // Nothing approved yet, then no os-c-icap.
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::NotConfigured));
    e.write("icapd.toml", "mode = \"ids\"\n");
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::NotConfigured));
    e.write("icapd.toml", TOML);
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::NoBase));
    e.write(BASE_CONF, "\n");
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::NoBase));
    assert!(!e.overlay.installed());
    e.write(BASE_CONF, BASE);
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::Updated));
    assert!(e.overlay.installed());
    assert_eq!(e.overlay.fault(), None);
    let main = e.read(CONF);
    assert!(main.contains("Include /usr/local/vopnsense/etc/c-icap/virus_scan.conf\n"));
    assert!(
        e.read("/usr/local/vopnsense/etc/c-icap/virus_scan.conf")
            .contains("virus_scan.MaxObjectSize 257M")
    );
    assert!(
        e.read("/usr/local/vopnsense/etc/c-icap/templates/virus_scan/en/VIRUS_FOUND")
            .contains(BLOCK_PAGE_MARKER)
    );
    assert!(e.read(RC_CONF).contains("c_icap_flags="));
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::Current));
    // A configd template reload changed os-c-icap's file: recomposed.
    e.write(BASE_CONF, &BASE.replace("Timeout 300", "Timeout 301"));
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::Updated));
    assert!(e.read(CONF).contains("Timeout 301"));
    // A new effective limit: recomposed.
    e.write("icapd.toml", &TOML.replace("268435456 # bytes", "67108864"));
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::Updated));
    assert!(
        e.read("/usr/local/vopnsense/etc/c-icap/virus_scan.conf")
            .contains("virus_scan.MaxObjectSize 65M")
    );
}

#[tokio::test]
async fn ensure_faults_fail_closed() {
    let e = env();
    e.configured();
    e.write(RC_CONF, "c_icap_flags=\"-f /elsewhere\"\n");
    let err = e.overlay.ensure().await.unwrap_err();
    assert!(err.contains("not written by vop-guestd"), "{err}");
    assert_eq!(e.overlay.fault(), Some(err));
    std::fs::remove_file(e.dir.path().join(RC_CONF.trim_start_matches('/'))).unwrap();
    e.write("icapd.toml", "[limits]\neffective_av_limit = -1\n");
    assert!(e.overlay.ensure().await.unwrap_err().contains("positive"));
    e.write("icapd.toml", TOML);
    assert_eq!(e.overlay.ensure().await, Ok(OverlayState::Updated));
    assert_eq!(e.overlay.fault(), None);
    // Unreadable inputs (directories).
    let e2 = env();
    std::fs::create_dir_all(e2.dir.path().join("icapd.toml")).unwrap();
    assert!(e2.overlay.ensure().await.is_err());
    let e3 = env();
    e3.write("icapd.toml", TOML);
    std::fs::create_dir_all(e3.dir.path().join(BASE_CONF.trim_start_matches('/'))).unwrap();
    assert!(e3.overlay.ensure().await.is_err());
    // An overlay directory that cannot be created.
    let e4 = env();
    e4.configured();
    e4.write("/usr/local/vopnsense/etc", "a file");
    assert!(e4.overlay.ensure().await.is_err());
    assert!(e4.overlay.fault().is_some());
    // Unsafe paths are refused.
    let dir = tempfile::tempdir().unwrap();
    let bad_root = dir.path().join("a b");
    let paths = OverlayPaths::under(&bad_root, &dir.path().join("icapd.toml"));
    std::fs::write(dir.path().join("icapd.toml"), TOML).unwrap();
    let base = bad_root.join(BASE_CONF.trim_start_matches('/'));
    std::fs::create_dir_all(base.parent().unwrap()).unwrap();
    std::fs::write(&base, BASE).unwrap();
    let mut paths2 = paths.clone();
    paths2.files_root = PathBuf::from("/nonexistent-root");
    let o = CicapOverlay::new(
        Arc::new(FakeRunner::new()),
        Arc::new(FakeIcap::default()),
        PGREP,
        paths2,
    );
    assert!(
        o.ensure()
            .await
            .unwrap_err()
            .contains("unsafe overlay path")
    );
    // Long details are cut.
    o.set_fault(Some("é".repeat(MAX_DETAIL)));
    assert!(o.fault().unwrap().ends_with('…'));
    assert!(format!("{o:?}").contains("CicapOverlay"));
}

#[tokio::test]
async fn running_cicap_is_observed_through_its_pid_file() {
    let e = env();
    e.running(&with_overlay(42));
    assert_eq!(
        e.overlay.running_cicap().await,
        RunningCicap::WithOverlay(with_overlay(42))
    );
    e.running("42 /usr/local/bin/c-icap -f /usr/local/etc/c-icap/c-icap.conf");
    assert!(matches!(
        e.overlay.running_cicap().await,
        RunningCicap::WithoutOverlay(_)
    ));
    e.not_running();
    assert_eq!(e.overlay.running_cicap().await, RunningCicap::NotRunning);
    e.runner.on(&[PGREP, "-x", "c-icap"], CmdOutput::ok("42\n"));
    assert_eq!(e.overlay.running_cicap().await, RunningCicap::Unverified);
    // Observations.
    e.overlay.observe(&RunningCicap::Unverified);
    assert!(
        e.overlay
            .fault()
            .unwrap()
            .contains("names no c-icap process")
    );
    e.overlay.observe(&RunningCicap::NotRunning);
    assert_eq!(e.overlay.fault(), None);
    e.overlay
        .observe(&RunningCicap::WithoutOverlay("9 c-icap".into()));
    assert!(e.overlay.fault().unwrap().contains("runs without"));
    e.overlay.observe(&RunningCicap::NotRunning);
    e.overlay
        .observe(&RunningCicap::WithOverlay(with_overlay(42)));
    assert!(e.overlay.fault().unwrap().contains("not verified yet"));
}

#[tokio::test]
async fn the_self_check_verifies_one_process() {
    let e = env();
    e.configured();
    e.overlay.ensure().await.unwrap();
    let line = with_overlay(42);
    // No answer at all, then a stock page, then the vOPNsense page.
    assert!(
        e.overlay
            .self_check(&line)
            .await
            .unwrap_err()
            .contains("self-check failed")
    );
    assert!(e.overlay.fault().is_some());
    e.icap.push(Ok(answer(403, "MALWARE FOUND")));
    assert!(e.overlay.self_check(&line).await.is_err());
    e.icap.push(Ok(
        b"ICAP/1.0 200 OK\r\nEncapsulated: res-hdr=0, res-body=40\r\n\r\n".to_vec(),
    ));
    assert!(
        e.overlay
            .self_check(&line)
            .await
            .unwrap_err()
            .contains("incomplete")
    );
    e.icap.push(Ok(b"garbage\r\n\r\n".to_vec()));
    assert!(
        e.overlay
            .self_check(&line)
            .await
            .unwrap_err()
            .contains("malformed")
    );
    e.icap.push(Ok(answer(403, &page())));
    let ok = e.overlay.self_check(&line).await.unwrap();
    assert!(ok.contains("vOPNsense block page"));
    assert_eq!(e.overlay.fault(), None);
    let (addr, req) = lock(&e.icap.requests).last().cloned().unwrap();
    assert_eq!(addr, "127.0.0.1:1344".parse::<SocketAddr>().unwrap());
    assert!(req.starts_with(b"RESPMOD icap://127.0.0.1:1344/avscan ICAP/1.0"));
    // The verified process stays verified; another pid does not.
    e.overlay.observe(&RunningCicap::WithOverlay(line.clone()));
    assert_eq!(e.overlay.fault(), None);
    e.overlay
        .observe(&RunningCicap::WithOverlay(with_overlay(43)));
    assert!(e.overlay.fault().is_some());
    // Without a composed configuration there is no listener.
    let e2 = env();
    assert!(
        e2.overlay
            .self_check(&line)
            .await
            .unwrap_err()
            .contains("no Port")
    );
}

#[tokio::test]
async fn verify_started_waits_for_the_process_and_its_self_check() {
    let e = env();
    e.configured();
    e.overlay.ensure().await.unwrap();
    e.not_running();
    assert_eq!(
        e.overlay.verify_started().await.as_deref(),
        Ok("c-icap not running")
    );
    e.running("7 /usr/local/bin/c-icap");
    assert!(
        e.overlay
            .verify_started()
            .await
            .unwrap_err()
            .contains("runs without")
    );
    // Unverifiable on every attempt.
    e.runner.on(
        &[PGREP, "-l", "-f", "-F", CICAP_PIDFILE, "c-icap"],
        CmdOutput::failed(1, ""),
    );
    e.runner.on(&[PGREP, "-x", "c-icap"], CmdOutput::ok("7\n"));
    assert!(e.overlay.verify_started().await.is_err());
    // With the overlay: the self-check is retried while c-icap starts.
    e.running(&with_overlay(8));
    e.icap.push(Err("connection refused".into()));
    e.icap.push(Ok(answer(403, &page())));
    assert!(e.overlay.verify_started().await.is_ok());
    assert_eq!(e.icap.count(), 2);
    assert_eq!(e.overlay.fault(), None);
    // A self-check that never passes fails the start.
    e.running(&with_overlay(9));
    for _ in 0..SETTLE_ATTEMPTS {
        e.icap.push(Ok(answer(200, "X5O")));
    }
    assert!(
        e.overlay
            .verify_started()
            .await
            .unwrap_err()
            .contains("delivered")
    );
    assert!(e.overlay.fault().is_some());
}

#[tokio::test]
async fn reconcile_steps() {
    let e = env();
    // Nothing configured: done, no fault.
    e.overlay.set_runtime_fault(Some("old".into()));
    assert_eq!(e.overlay.reconcile_step().await, ReconcileStep::Done);
    assert_eq!(e.overlay.fault(), None);
    e.configured();
    // Fresh overlay and a c-icap still on the stock configuration: restart.
    e.running("5 /usr/local/bin/c-icap -f /usr/local/etc/c-icap/c-icap.conf");
    assert_eq!(e.overlay.reconcile_step().await, ReconcileStep::Restart);
    assert!(e.overlay.fault().is_some());
    // Current overlay, c-icap with it: the self-check runs once.
    e.running(&with_overlay(6));
    e.icap.push(Ok(answer(403, &page())));
    assert_eq!(e.overlay.reconcile_step().await, ReconcileStep::Done);
    assert_eq!(e.overlay.reconcile_step().await, ReconcileStep::Done);
    assert_eq!(e.icap.count(), 1);
    assert_eq!(e.overlay.fault(), None);
    // A failing self-check is reported and repeated on the next tick.
    e.running(&with_overlay(7));
    e.icap.push(Ok(answer(403, "MALWARE FOUND")));
    assert!(matches!(
        e.overlay.reconcile_step().await,
        ReconcileStep::Failed(_)
    ));
    e.icap.push(Ok(answer(403, &page())));
    assert_eq!(e.overlay.reconcile_step().await, ReconcileStep::Done);
    // The overlay changed under a running c-icap: restart.
    e.write(BASE_CONF, &BASE.replace("Timeout 300", "Timeout 302"));
    assert_eq!(e.overlay.reconcile_step().await, ReconcileStep::Restart);
    assert!(e.overlay.fault().unwrap().contains("outdated"));
    // Not running: done; unverifiable: failed.
    e.not_running();
    assert_eq!(e.overlay.reconcile_step().await, ReconcileStep::Done);
    e.runner.on(&[PGREP, "-x", "c-icap"], CmdOutput::ok("7\n"));
    assert!(matches!(
        e.overlay.reconcile_step().await,
        ReconcileStep::Failed(_)
    ));
    // Composition faults.
    e.write(RC_CONF, "foreign\n");
    assert!(matches!(
        e.overlay.reconcile_step().await,
        ReconcileStep::Failed(d) if d.contains("not written by vop-guestd")
    ));
}

/// The production exchange against a loopback ICAP peer.
#[tokio::test]
async fn tcp_exchange_reads_until_the_answer_is_complete() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let reply = answer(403, &page());
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut req = vec![0u8; 4096];
        let n = s.read(&mut req).await.unwrap();
        req.truncate(n);
        // Answer in two writes and keep the connection open.
        let (a, b) = reply.split_at(reply.len() / 2);
        s.write_all(a).await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        s.write_all(b).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        req
    });
    let got = TcpIcapExchange
        .exchange(
            addr,
            &selfcheck_request(addr),
            Duration::from_secs(3),
            MAX_ANSWER,
            answer_complete,
        )
        .await
        .unwrap();
    assert_eq!(got, answer(403, &page()));
    server.abort();
    // Non-loopback peers are refused; a silent peer times out.
    assert!(
        TcpIcapExchange
            .exchange(
                "192.0.2.1:1344".parse().unwrap(),
                b"x",
                Duration::from_millis(10),
                10,
                answer_complete
            )
            .await
            .is_err()
    );
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saddr = silent.local_addr().unwrap();
    let r = TcpIcapExchange
        .exchange(saddr, b"x", Duration::from_millis(50), 10, answer_complete)
        .await;
    assert!(matches!(r, Err(SysError::Timeout { .. })));
    drop(silent);
}

/// `configctl cicap start|restart` composes the overlay first and checks the
/// started c-icap; the reconcile task restarts a c-icap without it.
#[tokio::test]
async fn configctl_starts_cicap_only_with_the_overlay() {
    use crate::configctl::{Allowlist, Configctl};
    use vop_contracts::guest::ConfigctlAction;
    let e = env();
    let overlay = Arc::new(
        CicapOverlay::new(
            e.runner.clone(),
            e.icap.clone(),
            PGREP,
            e.overlay.paths().clone(),
        )
        .with_settle_delay(Duration::ZERO),
    );
    let bin = "/usr/local/sbin/configctl";
    let mut al = Allowlist::default();
    al.parse_file("cicap", "[restart]\n[start]\n[status]\n");
    let c = Configctl::new(e.runner.clone(), bin, Path::new("/nonexistent"), al)
        .with_cicap_overlay(overlay.clone());
    e.runner.on(&[bin, "cicap"], CmdOutput::ok("OK\n"));
    e.runner.on(
        &[bin, "cicap", "status"],
        CmdOutput::ok("c_icap is running as pid 812.\n"),
    );
    let restart = ConfigctlAction::new("cicap", "restart", &[]);
    // Nothing delivered: c-icap restarts as before.
    let r = c.run_and_verify(&restart).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(c.reconcile_cicap_overlay().await, None);
    // A foreign rc.conf.d file fails the restart before it runs.
    e.configured();
    e.write(RC_CONF, "foreign\n");
    e.runner.clear_calls();
    let r = c.run_and_verify(&restart).await;
    assert!(
        !r.ok && r.detail.contains("not written by vop-guestd"),
        "{r:?}"
    );
    assert!(
        e.runner
            .call_lines()
            .iter()
            .all(|l| !l.contains("cicap restart"))
    );
    assert!(matches!(c.reconcile_cicap_overlay().await, Some(r) if !r.ok));
    std::fs::remove_file(e.dir.path().join(RC_CONF.trim_start_matches('/'))).unwrap();
    // The restarted c-icap runs with the overlay and passes the self-check.
    e.running(&with_overlay(812));
    e.icap.push(Ok(answer(403, &page())));
    let r = c.run_and_verify(&restart).await;
    assert!(r.ok, "{r:?}");
    assert!(r.detail.contains("vOPNsense block page"), "{}", r.detail);
    assert!(overlay.installed());
    assert_eq!(overlay.fault(), None);
    assert_eq!(c.reconcile_cicap_overlay().await, None);
    // A c-icap on the stock configuration fails the start and is restarted
    // by the reconcile task.
    e.running("813 /usr/local/bin/c-icap -f /usr/local/etc/c-icap/c-icap.conf");
    let r = c.run_and_verify(&restart).await;
    assert!(!r.ok && r.detail.contains("runs without"), "{r:?}");
    let r = c.reconcile_cicap_overlay().await.unwrap();
    assert!(!r.ok, "still without the overlay: {r:?}");
    assert_eq!(r.action, "configctl cicap restart");
    // The next tick is inside the restart backoff: no restart.
    e.runner.clear_calls();
    let r = c.reconcile_cicap_overlay().await.unwrap();
    assert!(!r.ok && r.detail.contains("backoff"), "{r:?}");
    assert!(
        e.runner
            .call_lines()
            .iter()
            .all(|l| !l.contains("cicap restart"))
    );
    // Without `cicap restart` in configd the overlay cannot be applied.
    let c2 = Configctl::new(
        e.runner.clone(),
        bin,
        Path::new("/nonexistent"),
        Allowlist::default(),
    )
    .with_cicap_overlay(Arc::new(CicapOverlay::new(
        e.runner.clone(),
        e.icap.clone(),
        PGREP,
        e.overlay.paths().clone(),
    )));
    let r = c2.reconcile_cicap_overlay().await.unwrap();
    assert!(r.detail.contains("no `cicap restart`"), "{r:?}");
    // Other actions are not affected.
    let stop = ConfigctlAction::new("cicap", "stop", &[]);
    let c3 = Configctl::new(e.runner.clone(), bin, Path::new("/nonexistent"), {
        let mut al = Allowlist::default();
        al.parse_file("cicap", "[stop]\n");
        al
    })
    .with_cicap_overlay(overlay.clone());
    assert!(c3.run_and_verify(&stop).await.ok);
}

/// A c-icap overlay fault reports c-icap as not running (fail closed).
#[tokio::test]
async fn a_cicap_fault_reports_cicap_down() {
    use crate::config::GuestdConfig;
    use crate::health::HealthCollector;
    use crate::sys::fake::{FakeClock, FakeHost};
    use vop_contracts::guest::GuestServiceName;
    let e = env();
    e.runner.on(&[PGREP], CmdOutput::ok("42\n"));
    let overlay = Arc::new(CicapOverlay::new(
        e.runner.clone(),
        e.icap.clone(),
        PGREP,
        e.overlay.paths().clone(),
    ));
    let h = HealthCollector::new(
        Arc::new(GuestdConfig::default()),
        e.runner.clone(),
        Arc::new(FakeHost::default()),
        Arc::new(FakeClock::at(9)),
    )
    .with_cicap_overlay(overlay.clone());
    assert!(h.collect().await.is_running(GuestServiceName::CIcap));
    overlay.set_runtime_fault(Some("c-icap configuration not in effect: test".into()));
    let r = h.collect().await;
    assert!(!r.is_running(GuestServiceName::CIcap));
    let s = r
        .services
        .iter()
        .find(|s| s.name == GuestServiceName::CIcap)
        .unwrap();
    assert!(s.detail.ends_with("not in effect: test"), "{}", s.detail);
}

/// c-icap's answer when `virus_scan` has no engine (clamd unreachable at
/// c-icap's start; live 26.7).
fn no_engine() -> Vec<u8> {
    b"ICAP/1.0 204 No Content\r\nServer: C-ICAP/0.6.6\r\nEncapsulated: null-body=0\r\n\r\n".to_vec()
}

impl Env {
    /// clamd runs as `pid` and its Unix socket exists.
    fn clamd(&self, pid: u32) {
        self.write(CLAMD_SOCKET, "");
        self.runner
            .on(&[PGREP, "-x", "clamd"], CmdOutput::ok(&format!("{pid}\n")));
    }
}

#[test]
fn restart_backoff_doubles_up_to_the_cap() {
    let secs = |n| restart_backoff_delay(n).as_secs();
    assert_eq!(secs(0), 120);
    assert_eq!(secs(1), 120);
    assert_eq!(secs(2), 240);
    assert_eq!(secs(4), 960);
    assert_eq!(secs(5), 1800);
    assert_eq!(secs(40), 1800);
}

/// A c-icap with the current overlay that fails the self-check (no AV
/// engine: it answers ICAP 204) is restarted once clamd runs, with backoff.
#[tokio::test]
async fn a_cicap_without_av_engine_is_restarted_with_backoff() {
    let e = env();
    e.configured();
    let t0 = Instant::now();
    let at = |s: u64| t0 + Duration::from_secs(s);
    e.overlay.ensure().await.unwrap();
    e.running(&with_overlay(6));
    // clamd not running yet: reported, no restart.
    e.icap.push(Ok(no_engine()));
    assert!(matches!(
        e.overlay.reconcile_step_at(at(0)).await,
        ReconcileStep::Failed(d) if d.contains("ICAP 204") && d.contains("clamd is not running")
    ));
    // The process alone is not enough: the socket must exist too.
    e.runner.on(&[PGREP, "-x", "clamd"], CmdOutput::ok("300\n"));
    e.icap.push(Ok(no_engine()));
    assert!(matches!(
        e.overlay.reconcile_step_at(at(30)).await,
        ReconcileStep::Failed(d) if d.contains("clamd is not running")
    ));
    // clamd runs (deferred start after freshclam): restart at once.
    e.clamd(300);
    e.icap.push(Ok(no_engine()));
    assert_eq!(
        e.overlay.reconcile_step_at(at(60)).await,
        ReconcileStep::Restart
    );
    assert!(e.overlay.fault().unwrap().contains("ICAP 204"));
    // Still failing inside the backoff window: no second restart.
    e.icap.push(Ok(no_engine()));
    assert!(matches!(
        e.overlay.reconcile_step_at(at(120)).await,
        ReconcileStep::Failed(d) if d.contains("ICAP 204") && d.contains("next c-icap restart in 60 s")
    ));
    // After 2 minutes: restart again; the next window is 4 minutes.
    e.icap.push(Ok(no_engine()));
    assert_eq!(
        e.overlay.reconcile_step_at(at(180)).await,
        ReconcileStep::Restart
    );
    e.icap.push(Ok(no_engine()));
    assert!(matches!(
        e.overlay.reconcile_step_at(at(400)).await,
        ReconcileStep::Failed(d) if d.contains("backoff")
    ));
    // A new clamd process allows a restart at once.
    e.clamd(301);
    e.icap.push(Ok(no_engine()));
    assert_eq!(
        e.overlay.reconcile_step_at(at(401)).await,
        ReconcileStep::Restart
    );
    // A passed self-check resets the backoff.
    e.running(&with_overlay(7));
    e.icap.push(Ok(answer(403, &page())));
    assert_eq!(
        e.overlay.reconcile_step_at(at(402)).await,
        ReconcileStep::Done
    );
    assert_eq!(e.overlay.fault(), None);
    e.running(&with_overlay(8));
    e.icap.push(Ok(no_engine()));
    assert_eq!(
        e.overlay.reconcile_step_at(at(403)).await,
        ReconcileStep::Restart
    );
}

/// A c-icap that keeps running without the overlay (rc script ignoring
/// `c_icap_flags`) is not restarted every tick.
#[tokio::test]
async fn restarts_without_the_overlay_back_off() {
    let e = env();
    e.configured();
    let t0 = Instant::now();
    let at = |s: u64| t0 + Duration::from_secs(s);
    e.running("5 /usr/local/bin/c-icap -f /usr/local/etc/c-icap/c-icap.conf");
    assert_eq!(
        e.overlay.reconcile_step_at(at(0)).await,
        ReconcileStep::Restart
    );
    assert!(matches!(
        e.overlay.reconcile_step_at(at(60)).await,
        ReconcileStep::Failed(d) if d.contains("runs without") && d.contains("backoff")
    ));
    assert_eq!(
        e.overlay.reconcile_step_at(at(120)).await,
        ReconcileStep::Restart
    );
    assert!(matches!(
        e.overlay.reconcile_step_at(at(300)).await,
        ReconcileStep::Failed(_)
    ));
    assert_eq!(
        e.overlay.reconcile_step_at(at(360)).await,
        ReconcileStep::Restart
    );
    // An outdated overlay (new configuration) restarts at once.
    e.running(&with_overlay(9));
    e.write(BASE_CONF, &BASE.replace("Timeout 300", "Timeout 301"));
    assert_eq!(
        e.overlay.reconcile_step_at(at(361)).await,
        ReconcileStep::Restart
    );
}

/// Health compares c-icap's pid file with the verified pid on every
/// collection: a c-icap restarted outside guestd is down until its own
/// self-check passed.
#[tokio::test]
async fn health_reports_an_unverified_cicap_pid_down() {
    use crate::config::GuestdConfig;
    use crate::health::HealthCollector;
    use crate::sys::fake::{FakeClock, FakeHost};
    use vop_contracts::guest::GuestServiceName;
    let e = env();
    e.runner.on(&[PGREP], CmdOutput::ok("42\n"));
    let overlay = Arc::new(CicapOverlay::new(
        e.runner.clone(),
        e.icap.clone(),
        PGREP,
        e.overlay.paths().clone(),
    ));
    let h = HealthCollector::new(
        Arc::new(GuestdConfig::default()),
        e.runner.clone(),
        Arc::new(FakeHost::default()),
        Arc::new(FakeClock::at(9)),
    )
    .with_cicap_overlay(overlay.clone());
    let cicap = |r: &vop_contracts::guest::GuestHealth| {
        r.services
            .iter()
            .find(|s| s.name == GuestServiceName::CIcap)
            .cloned()
            .unwrap()
    };
    // No overlay installed: nothing to verify.
    assert_eq!(overlay.unverified_now(), None);
    assert!(h.collect().await.is_running(GuestServiceName::CIcap));
    e.configured();
    assert_eq!(overlay.ensure().await, Ok(OverlayState::Updated));
    // Installed, but no pid file (or before the first self-check).
    let s = cicap(&h.collect().await);
    assert!(
        !s.running && s.detail.contains("names no c-icap process"),
        "{}",
        s.detail
    );
    e.write(CICAP_PIDFILE, "42\n");
    let s = cicap(&h.collect().await);
    assert!(
        !s.running && s.detail.contains("pid 42 has not passed"),
        "{}",
        s.detail
    );
    // The self-check of pid 42 passed: running, with its detail.
    e.icap.push(Ok(answer(403, &page())));
    overlay.self_check(&with_overlay(42)).await.unwrap();
    let s = cicap(&h.collect().await);
    assert!(s.running, "{}", s.detail);
    assert!(
        s.detail.contains("vOPNsense block page")
            && s.detail.contains("transaction reference shown"),
        "{}",
        s.detail
    );
    // Restarted outside guestd (GUI apply, syshook): down at once.
    e.write(CICAP_PIDFILE, "43\n");
    let s = cicap(&h.collect().await);
    assert!(!s.running && s.detail.contains("pid 43"), "{}", s.detail);
    assert_eq!(overlay.verified_detail(), None);
    // Nothing composed (no effective limit): no verification required.
    e.write("icapd.toml", "mode = \"ips\"\n");
    assert_eq!(overlay.ensure().await, Ok(OverlayState::NotConfigured));
    assert_eq!(overlay.unverified_now(), None);
    // A stopped c-icap is not checked against its pid file.
    e.configured();
    overlay.ensure().await.unwrap();
    e.runner
        .on(&[PGREP, "-x", "c-icap"], CmdOutput::failed(1, ""));
    let s = cicap(&h.collect().await);
    assert!(!s.running && !s.detail.contains("pid 43"), "{}", s.detail);
}

/// Live 26.7 (stage 6): the apply's `cicap restart` ran while clamd was
/// still loading the real databases (no Unix socket yet), so c-icap had no
/// AV engine, answered the self-check with a scan error and failed the
/// whole configuration apply. guestd now waits for clamd, restarts c-icap
/// once and checks again; without clamd the action succeeds with the
/// fault recorded (health reports c-icap down).
#[tokio::test]
async fn a_cicap_started_before_clamd_is_restarted_once_clamd_runs() {
    use crate::configctl::{Allowlist, Configctl};
    use vop_contracts::guest::ConfigctlAction;
    let e = env();
    e.configured();
    let bin = "/usr/local/sbin/configctl";
    let configctl = |wait: Duration| {
        let overlay = Arc::new(
            CicapOverlay::new(
                e.runner.clone(),
                e.icap.clone(),
                PGREP,
                e.overlay.paths().clone(),
            )
            .with_settle_delay(Duration::ZERO)
            .with_clamd_wait(wait),
        );
        let mut al = Allowlist::default();
        al.parse_file("cicap", "[restart]\n[status]\n");
        let c = Configctl::new(e.runner.clone(), bin, Path::new("/nonexistent"), al)
            .with_cicap_overlay(overlay.clone());
        (c, overlay)
    };
    e.runner.on(&[bin, "cicap"], CmdOutput::ok("OK\n"));
    e.runner.on(
        &[bin, "cicap", "status"],
        CmdOutput::ok("c_icap is running as pid 812.\n"),
    );
    e.runner
        .on(&[PGREP, "-x", "clamd"], CmdOutput::failed(1, ""));
    e.running(&with_overlay(812));
    let restart = ConfigctlAction::new("cicap", "restart", &[]);
    let restarts = |e: &Env| {
        e.runner
            .call_lines()
            .iter()
            .filter(|l| l.ends_with("cicap restart"))
            .count()
    };
    // clamd never comes up within the wait: the action succeeds, the fault
    // stays recorded and nothing is restarted.
    let (c, overlay) = configctl(Duration::from_millis(30));
    e.runner.clear_calls();
    let r = c.run_and_verify(&restart).await;
    assert!(r.ok && r.detail.contains("self-check deferred"), "{r:?}");
    assert!(overlay.fault().is_some_and(|f| f.contains("self-check")));
    assert_eq!(restarts(&e), 1, "{:?}", e.runner.call_lines());
    // clamd runs: c-icap is restarted once and passes its self-check.
    e.clamd(300);
    for _ in 0..SETTLE_ATTEMPTS {
        e.icap.push(Ok(no_engine()));
    }
    e.icap.push(Ok(answer(403, &page())));
    e.runner.clear_calls();
    let r = c.run_and_verify(&restart).await;
    assert!(
        r.ok && r.detail.contains("restarted once clamd (300) was ready"),
        "{r:?}"
    );
    assert_eq!(restarts(&e), 2, "{:?}", e.runner.call_lines());
    assert_eq!(overlay.fault(), None);
    // Still no AV engine after that restart: the action fails.
    for _ in 0..2 * SETTLE_ATTEMPTS {
        e.icap.push(Ok(no_engine()));
    }
    let r = c.run_and_verify(&restart).await;
    assert!(!r.ok && r.detail.contains("ICAP 204"), "{r:?}");
    // The restart itself failing fails the action with both details.
    let (c, _) = configctl(Duration::ZERO);
    for _ in 0..SETTLE_ATTEMPTS {
        e.icap.push(Ok(no_engine()));
    }
    e.runner.on_seq(
        &[bin, "cicap", "restart"],
        vec![
            crate::sys::fake::FakeReply::Output(CmdOutput::ok("OK\n")),
            crate::sys::fake::FakeReply::Output(CmdOutput::failed(1, "boom")),
        ],
    );
    let r = c.run_and_verify(&restart).await;
    assert!(
        !r.ok && r.detail.contains("ICAP 204") && r.detail.contains("restart after clamd"),
        "{r:?}"
    );
    lock(&e.icap.replies).clear();
    // A c-icap without the overlay still fails at once (no clamd wait).
    e.running("813 /usr/local/bin/c-icap -f /usr/local/etc/c-icap/c-icap.conf");
    let started = Instant::now();
    let (c, _) = configctl(Duration::from_secs(60));
    e.runner
        .on(&[bin, "cicap", "restart"], CmdOutput::ok("OK\n"));
    let r = c.run_and_verify(&restart).await;
    assert!(!r.ok && r.detail.contains("runs without"), "{r:?}");
    assert!(started.elapsed() < Duration::from_secs(30));
}
