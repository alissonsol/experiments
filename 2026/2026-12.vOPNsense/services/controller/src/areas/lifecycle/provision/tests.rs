//! Requirements: PRE-003, IMG-002, APP-003, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42949ccc-8c05-4ba9-bc0e-ab13f0189770
//!
//! Provisioning against a scripted serial console (which also fetches
//! the bundle from the one-shot server like `first-boot.sh` does), a fake
//! mirror, a fake firmware API and the fake guestd.

use super::*;
use crate::areas::lifecycle::fakes::FakeGuest;
use crate::areas::lifecycle::ports::PreparedImage;
use base64::Engine;
use bytes::Bytes;
use parking_lot::Mutex;
use regex::Regex;
use sha2::Sha256;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream};
use vop_domain::secret::SecretRef;
use vop_opnsense::sys::{FetchError, FetchResponse};

const VERSION: &str = "26.7";

// --- fake console --------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    Normal,
    RefuseLogin,
    SkipBundle,
    WrongWebgui,
    OfflineContent,
}

fn heredoc_after(script: &str, marker: &str) -> Option<String> {
    let start = script.find(marker)?;
    let rest = &script[start..];
    let body_start = rest.find('\n')? + 1;
    let body = &rest[body_start..];
    let end = body.find("\nVOP_EOF")?;
    Some(body[..end].lines().collect::<String>())
}

/// Fingerprint the guest would report for the web GUI certificate in the
/// script.
fn webgui_sha(script: &str) -> Option<String> {
    let b64 = heredoc_after(script, "webgui.pem\" <<'VOP_EOF'")?;
    let pem = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let certs = vop_opnsense::tls::certs_from_pem(&String::from_utf8(pem).ok()?).ok()?;
    Some(hex::encode(Sha256::digest(certs.first()?.as_ref())))
}

async fn fetch_bundle(script: &str) -> bool {
    let Some(url) = Regex::new(r"(?m)^\s*'(https://[^']*/bundle/[^']*)'")
        .ok()
        .and_then(|re| {
            re.captures(script)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_owned())
        })
    else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .tls_danger_accept_invalid_certs(true)
        .build()
    else {
        return false;
    };
    match client.get(url).send().await {
        Ok(r) => r.status().is_success() && r.bytes().await.is_ok(),
        Err(_) => false,
    }
}

/// A FreeBSD serial console that speaks the automaton protocol.
async fn console(io: DuplexStream, behaviour: Behaviour, password: String) {
    let (r, mut w) = tokio::io::split(io);
    let mut lines = BufReader::new(r).lines();
    let mut state = "login";
    let mut echo = true;
    let mut heredoc: Option<Vec<String>> = None;
    let mut chunk = Vec::new();
    let mut script = Vec::new();
    let end = Regex::new(r#"^(.*); echo __VOP_""END_(\d+)_\$\?__$"#).expect("re");
    let hexre = Regex::new(r"= ([0-9a-f]{64}) \]").expect("re");
    let _ = w
        .write_all(b"\r\nFreeBSD/amd64 (OPNsense.localdomain) (ttyu0)\r\n\r\nlogin: ")
        .await;
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim_end_matches('\r').to_owned();
        let mut out = String::new();
        match state {
            "login" => {
                out.push_str(if line == "root" {
                    "Password:"
                } else {
                    "login: "
                });
                if line == "root" {
                    state = "password";
                }
            }
            "password" => {
                if line == password && behaviour != Behaviour::RefuseLogin {
                    out.push_str("\r\n  0) Logout  8) Shell\r\n\r\nEnter an option: ");
                    state = "menu";
                } else {
                    out.push_str("\r\nLogin incorrect\r\nlogin: ");
                    state = "login";
                }
            }
            "menu" => {
                if line == "8" {
                    out.push_str("\r\nroot@OPNsense:~ # ");
                    state = "shell";
                }
            }
            _ => {
                if echo {
                    out.push_str(&line);
                    out.push_str("\r\n");
                }
                if let Some(h) = heredoc.as_mut() {
                    if line == "VOP_EOF" {
                        chunk = base64::engine::general_purpose::STANDARD
                            .decode(h.concat())
                            .unwrap_or_default();
                        heredoc = None;
                    } else {
                        h.push(line.clone());
                        out.push_str("__VOP_P2__ ");
                    }
                } else if line.starts_with("cat > /tmp/vopfb.c <<'VOP_EOF'") {
                    heredoc = Some(Vec::new());
                    out.push_str("__VOP_P2__ ");
                } else if line.starts_with("set +o emacs +o vi; stty -echo") {
                    echo = false;
                    out.push_str("__VOP_PS__ ");
                } else if line == "sh /tmp/vopfb.sh" {
                    let text = String::from_utf8_lossy(&script).into_owned();
                    if behaviour != Behaviour::SkipBundle {
                        fetch_bundle(&text).await;
                    }
                    let sha = match behaviour {
                        Behaviour::WrongWebgui => "ab".repeat(32),
                        _ => webgui_sha(&text).unwrap_or_default(),
                    };
                    out.push_str(&format!(
                        "VOP-FB-STEP config\r\nVOP-FB-STEP bundle\r\nVOP-FB-WEBGUI-SHA256 {sha}\r\nVOP-FB-RESULT ok\r\n"
                    ));
                } else if line == "exit" {
                    state = "login";
                    echo = true;
                    out.push_str("\r\nlogin: ");
                } else if let Some(c) = end.captures(&line) {
                    let cmd = c.get(1).map_or("", |m| m.as_str());
                    let n = c.get(2).map_or("0", |m| m.as_str());
                    let (rc, o) = match cmd {
                        c if behaviour == Behaviour::OfflineContent => {
                            if let Some(i) = c.find("http://127.0.0.1:") {
                                let url = c[i..].split(')').next().unwrap();
                                assert!(
                                    url.ends_with("/pkgcache/security.tar")
                                        || url.contains("/pkgcache/clamav/")
                                            && url.ends_with(".cvd")
                                );
                                let response = reqwest::Client::builder()
                                    .no_proxy()
                                    .build()
                                    .unwrap()
                                    .get(url)
                                    .send()
                                    .await
                                    .unwrap()
                                    .error_for_status()
                                    .unwrap();
                                script = response.bytes().await.unwrap().to_vec();
                            }
                            let bad = c.contains("sha256 -q ")
                                && (script.is_empty()
                                    || !c.contains(&hex::encode(Sha256::digest(&script))));
                            (i32::from(bad), String::new())
                        }
                        "opnsense-version -v" => (0, "26.7_1".to_owned()),
                        "uname -r" => (0, "15.0-RELEASE-p2".to_owned()),
                        c if c.starts_with("umask 077") => {
                            script.clear();
                            (0, String::new())
                        }
                        c if c.starts_with("[ \"$(b64decode") => {
                            let want = hexre
                                .captures(c)
                                .and_then(|m| m.get(1))
                                .map_or("", |m| m.as_str());
                            if hex::encode(Sha256::digest(&chunk)) == want {
                                script.extend_from_slice(&chunk);
                                (0, String::new())
                            } else {
                                (1, String::new())
                            }
                        }
                        "sha256 -q /tmp/vopfb.sh" => (0, hex::encode(Sha256::digest(&script))),
                        c if c.starts_with("rm -f") => (0, String::new()),
                        _ => (127, "sh: not found".to_owned()),
                    };
                    out.push_str(&format!("{o}\r\n__VOP_END_{n}_{rc}__\r\n__VOP_PS__ "));
                }
            }
        }
        if !out.is_empty() && w.write_all(out.as_bytes()).await.is_err() {
            break;
        }
    }
}

// --- fake mirror, firmware and I/O ---------------------------------------

#[derive(Default)]
struct FakeFetch {
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    gets: Mutex<Vec<String>>,
    /// Transport failures still to report per URL (stale kept-alive
    /// connection of the mirror).
    transient: Mutex<BTreeMap<String, u32>>,
    reported_length: Option<u64>,
}

impl FakeFetch {
    fn fail_transport(&self, url: &str, times: u32) {
        self.transient.lock().insert(url.to_owned(), times);
    }

    fn transport_failure(&self, url: &reqwest::Url) -> bool {
        let mut t = self.transient.lock();
        match t.get_mut(url.as_str()) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }

    fn add(&self, url: &str, body: &[u8]) {
        self.files.lock().insert(url.to_owned(), body.to_vec());
    }

    fn get(&self, url: &reqwest::Url) -> Option<Vec<u8>> {
        self.gets.lock().push(url.to_string());
        self.files.lock().get(url.as_str()).cloned()
    }
}

#[async_trait]
impl HttpFetch for FakeFetch {
    async fn get_bytes(&self, url: &reqwest::Url, max: usize) -> Result<Vec<u8>, FetchError> {
        match self.get(url) {
            Some(b) if b.len() > max => Err(FetchError::TooLarge(max)),
            Some(b) => Ok(b),
            None => Err(FetchError::Status(404)),
        }
    }

    async fn get_stream(
        &self,
        url: &reqwest::Url,
        _offset: u64,
    ) -> Result<FetchResponse, FetchError> {
        if self.transport_failure(url) {
            return Err(FetchError::Interrupted(
                "error sending request (connection closed)".into(),
            ));
        }
        let (status, body) = match self.get(url) {
            Some(b) => (200, b),
            None => (404, Vec::new()),
        };
        Ok(FetchResponse {
            status,
            content_length: self.reported_length.or(Some(body.len() as u64)),
            body: futures::stream::once(async move { Ok(Bytes::from(body)) }).boxed(),
        })
    }
}

#[tokio::test]
async fn truncated_and_overlong_repository_files_never_replace_the_cached_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dest = dir.path().join("catalog.txz");
    std::fs::write(&dest, b"old").expect("cache");
    let url = reqwest::Url::parse("https://mirror.example/catalog.txz").expect("url");
    for length in [2, 4] {
        let fetch = FakeFetch {
            reported_length: Some(length),
            ..Default::default()
        };
        fetch.add(url.as_str(), b"new");
        let error = fetch_to(&fetch, &url, &dest, None)
            .await
            .expect_err("length");
        assert_eq!(matches!(error, FetchFailure::Interrupted(_)), length == 4);
        assert_eq!(std::fs::read(&dest).expect("cache"), b"old");
    }
}

#[derive(Default)]
struct FakeFirmware {
    installed: Mutex<Vec<String>>,
    offered: Mutex<Vec<String>>,
    /// Number of installed plugins at each catalog read.
    catalog_reads: Mutex<Vec<usize>>,
    resets: Mutex<u32>,
    /// Mirrors set before the plugin installation.
    mirrors: Mutex<Vec<String>>,
    fail_install: Mutex<bool>,
    fail_reset: Mutex<bool>,
    fail_set: Mutex<bool>,
    /// Installs are refused until [`Firmware::update`] ran.
    core_outdated: Mutex<bool>,
    updates: Mutex<u32>,
    fail_update: Mutex<bool>,
    /// The update leaves the core outdated.
    update_is_noop: Mutex<bool>,
    /// Polls answered `Unavailable` before the update reports its end.
    unavailable_polls: Mutex<u32>,
}

#[async_trait]
impl Firmware for FakeFirmware {
    async fn catalog(&self) -> Result<Vec<PackageInfo>, String> {
        let installed = self.installed.lock().clone();
        self.catalog_reads.lock().push(installed.len());
        Ok(self
            .offered
            .lock()
            .iter()
            .map(|n| PackageInfo {
                name: n.clone(),
                version: Some("1.0".into()),
                installed: installed.contains(n),
            })
            .collect())
    }

    async fn install(&self, plugin: &str) -> Result<(), PluginInstallError> {
        if *self.fail_install.lock() {
            return Err(PluginInstallError::Failed("backend failed".into()));
        }
        if *self.core_outdated.lock() {
            return Err(PluginInstallError::CoreOutOfDate(
                "Installation out of date. The update to opnsense-26.7.11p1 is required.".into(),
            ));
        }
        self.installed.lock().push(plugin.to_owned());
        Ok(())
    }

    async fn start_update(&self) -> Result<vop_opnsense::api::ActionBaseline, String> {
        *self.updates.lock() += 1;
        Ok(vop_opnsense::api::ActionBaseline::default())
    }

    fn update_poll_interval(&self) -> Duration {
        Duration::from_millis(10)
    }

    async fn poll_update(&self, _: &vop_opnsense::api::ActionBaseline) -> UpdatePoll {
        {
            let mut left = self.unavailable_polls.lock();
            if *left > 0 {
                *left -= 1;
                return UpdatePoll::Unavailable;
            }
        }
        if *self.fail_update.lock() {
            return UpdatePoll::Failed("pkg: update failed".into());
        }
        if !*self.update_is_noop.lock() {
            *self.core_outdated.lock() = false;
        }
        UpdatePoll::Done
    }

    async fn set_mirror(&self, url: &str) -> Result<(), String> {
        if *self.fail_set.lock() {
            return Err("mirror not stored".into());
        }
        self.mirrors.lock().push(url.to_owned());
        Ok(())
    }

    async fn reset_mirror(&self) -> Result<(), String> {
        if *self.fail_reset.lock() {
            return Err("mirror reset refused".into());
        }
        *self.resets.lock() += 1;
        Ok(())
    }
}

struct FakeIo {
    bundle: Option<PathBuf>,
    console: Mutex<std::collections::VecDeque<DuplexStream>>,
    fail_guest_connects: Mutex<u32>,
    secrets: Mutex<BTreeMap<String, String>>,
    guest_url: String,
    firmware: Arc<FakeFirmware>,
    guest_addrs: Mutex<Vec<SocketAddr>>,
    api_addrs: Mutex<Vec<SocketAddr>>,
    yaml: String,
    fail_store: bool,
    content_console: bool,
}

impl FakeIo {
    fn new(dir: &Path, guest: &FakeGuest) -> Self {
        Self::with_guest_url(dir, guest.url())
    }

    fn with_guest_url(dir: &Path, guest_url: String) -> Self {
        let bundle = dir.join("vop-guest-1.0.0-freebsd15-amd64.tar.zst");
        std::fs::write(&bundle, b"guest bundle contents").expect("bundle");
        let firmware = Arc::new(FakeFirmware::default());
        *firmware.offered.lock() = vop_opnsense::compat::REQUIRED_PLUGINS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        FakeIo {
            bundle: Some(bundle),
            console: Mutex::new(std::collections::VecDeque::new()),
            fail_guest_connects: Mutex::new(0),
            secrets: Mutex::new(BTreeMap::new()),
            guest_url,
            firmware,
            guest_addrs: Mutex::new(Vec::new()),
            api_addrs: Mutex::new(Vec::new()),
            yaml: String::new(),
            fail_store: false,
            content_console: false,
        }
    }

    /// Attaches a fresh fake console with `behaviour` (image default
    /// root password).
    fn attach(&self, behaviour: Behaviour) {
        self.attach_with(behaviour, "opnsense");
    }

    /// Queues a fake console whose root password is `password`.
    fn attach_with(&self, behaviour: Behaviour, password: &str) {
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(console(b, behaviour, password.to_owned()));
        self.console.lock().push_back(a);
    }

    fn secret_value(&self, id: &str) -> Option<String> {
        self.secrets.lock().get(id).cloned()
    }
}

#[async_trait]
impl ProvisionIo for FakeIo {
    fn mgmt_addrs(&self, _cfg: &DesiredConfig) -> (Ipv4Addr, Ipv4Addr) {
        (Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST)
    }

    fn repo_port(&self) -> u16 {
        0
    }

    fn guest_bundle(&self, freebsd_major: u32) -> Result<PathBuf, String> {
        select_guest_bundle(self.bundle.clone(), freebsd_major)
    }

    async fn open_console(&self) -> Result<Box<dyn ConsoleIo>, String> {
        if self.content_console && self.console.lock().is_empty() {
            let password = self
                .secret_value(secret_ids::ROOT_PASSWORD)
                .expect("stored password");
            self.attach_with(Behaviour::OfflineContent, &password);
        }
        self.console
            .lock()
            .pop_front()
            .map(|c| Box::new(c) as Box<dyn ConsoleIo>)
            .ok_or_else(|| "console socket missing".to_owned())
    }

    async fn store_secrets(
        &self,
        _root: &Path,
        items: Vec<(String, Secret<String>)>,
    ) -> Result<(), String> {
        if self.fail_store {
            return Err("master key unavailable".into());
        }
        let mut s = self.secrets.lock();
        for (k, v) in items {
            vop_storage::secrets::validate_id(&k).map_err(|e| e.to_string())?;
            s.insert(k, v.expose().clone());
        }
        Ok(())
    }

    async fn secret(&self, _root: &Path, id: &str) -> Result<Option<Secret<String>>, String> {
        Ok(self.secrets.lock().get(id).cloned().map(Secret::new))
    }

    fn connect_guest(
        &self,
        link: &GuestLink,
        addr: SocketAddr,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<(), String> {
        {
            let mut n = self.fail_guest_connects.lock();
            if *n > 0 {
                *n -= 1;
                return Err("connection refused".into());
            }
        }
        if !ca_pem.contains("BEGIN CERTIFICATE")
            || !cert_pem.contains("BEGIN CERTIFICATE")
            || !key_pem.contains("PRIVATE KEY")
        {
            return Err("bad mTLS material".into());
        }
        self.guest_addrs.lock().push(addr);
        let base = reqwest::Url::parse(&self.guest_url).map_err(|e| e.to_string())?;
        link.set(
            base,
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .map_err(|e| e.to_string())?,
        );
        Ok(())
    }

    fn connect_api(
        &self,
        _link: &OpnApiLink,
        addr: SocketAddr,
        creds: ApiCredentials,
        _pin: [u8; 32],
    ) -> Result<Arc<dyn Firmware>, String> {
        if creds.key.len() != 80 || creds.secret.expose().len() != 80 {
            return Err("bad API credentials".into());
        }
        self.api_addrs.lock().push(addr);
        Ok(self.firmware.clone())
    }

    async fn extract_packagesite(&self, archive: &Path) -> Result<String, String> {
        if archive.is_file() {
            Ok(self.yaml.clone())
        } else {
            Err("archive missing".into())
        }
    }
}

// --- helpers -------------------------------------------------------------

fn request(root: &Path, cfg: DesiredConfig) -> BootstrapRequest {
    BootstrapRequest {
        config: cfg,
        runtime_root: root.to_path_buf(),
        vm_uuid: Uuid::new_v4(),
        image: PreparedImage {
            version: VERSION.into(),
            path: root.join("images/26.7/OPNsense-26.7-nano-amd64.img"),
            sha256: "00".repeat(32),
            ids_sha256: None,
            av_sha256: None,
        },
        stage_timeout: Duration::from_secs(10),
        poll: Duration::from_millis(10),
    }
}

fn recorder() -> (Reporter, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let l = log.clone();
    (Arc::new(move |m| l.lock().push(m)), log)
}

fn pkg_line(name: &str, deps: &[&str], body: &[u8]) -> String {
    let d: serde_json::Map<String, serde_json::Value> = deps
        .iter()
        .map(|x| {
            (
                (*x).to_owned(),
                serde_json::json!({"origin": format!("x/{x}"), "version": "1.0"}),
            )
        })
        .collect();
    serde_json::json!({
        "name": name,
        "version": "1.0",
        "path": format!("All/{name}-1.0.pkg"),
        // The pkg 2.x catalogue form (BLAKE2b-512, live 26.7 finding).
        "sum": vop_opnsense::pkgsum::PkgSum::blake2b_of(body),
        "repopath": format!("All/{name}-1.0.pkg"),
        "pkgsize": body.len(),
        "deps": d,
    })
    .to_string()
}

/// A mirror with the three plugins and one shared dependency.
fn mirror(fetch: &FakeFetch) -> (reqwest::Url, String) {
    let mirror = reqwest::Url::parse("https://pkg.example.test/mirror").expect("url");
    let caps = vop_opnsense::compat::lookup(VERSION).expect("caps");
    let repo = pkgcache::repo_url(&mirror, caps).expect("repo");
    let mut yaml = String::new();
    for name in ["os-squid", "os-c-icap", "os-clamav", "squid"] {
        let body = format!("package {name}").into_bytes();
        let deps: &[&str] = if name == "os-squid" { &["squid"] } else { &[] };
        yaml.push_str(&pkg_line(name, deps, &body));
        yaml.push('\n');
        fetch.add(
            repo.join(&format!("All/{name}-1.0.pkg"))
                .expect("u")
                .as_str(),
            &body,
        );
    }
    fetch.add(
        repo.join("packagesite.pkg").expect("u").as_str(),
        b"catalogue archive",
    );
    fetch.add(
        repo.join("meta.conf").expect("u").as_str(),
        b"version = 2;\n",
    );
    (mirror, yaml)
}

// --- tests ---------------------------------------------------------------

#[test]
fn sha512_crypt_matches_the_reference_vectors() {
    assert_eq!(
        sha512_crypt(b"Hello world!", "saltstring", None),
        "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
    );
    assert_eq!(
        sha512_crypt(b"Hello world!", "saltstringsaltstring", Some(10000)),
        "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."
    );
    assert_eq!(
        sha512_crypt(
            b"a very much longer text to encrypt.  This one even stretches over morethan one line.",
            "anotherlongsaltstring",
            Some(1400)
        ),
        "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"
    );
    assert_eq!(
        sha512_crypt(
            b"the minimum number is still observed",
            "roundstoolow",
            Some(10)
        ),
        "$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX."
    );
    let h = hash_password("secret");
    assert!(h.starts_with("$6$") && h.len() == 3 + 16 + 1 + 86, "{h}");
    assert_ne!(h, hash_password("secret"), "fresh salt");
    assert_eq!(
        String::from(ProvisionError::BundleNotFetched),
        "the guest did not fetch the vOPNsense bundle"
    );
}

#[test]
fn material_renders_the_initial_document() {
    let cfg = crate::testkit::valid_config();
    let m =
        GuestMaterial::generate(Uuid::new_v4(), &cfg, OffsetDateTime::now_utc()).expect("material");
    let dbg = format!("{m:?}");
    assert!(dbg.contains("GuestMaterial") && !dbg.contains(m.api_secret.expose().as_str()));
    let ids: Vec<String> = m.secrets().into_iter().map(|(k, _)| k).collect();
    for id in &ids {
        vop_storage::secrets::validate_id(id).expect("valid id");
    }
    assert_eq!(ids.len(), 5);
    assert!(m.guestd_tls().key_pem.expose().contains("PRIVATE KEY"));
    let caps = vop_opnsense::compat::lookup(VERSION).expect("caps");
    let doc = initial_document(
        &cfg,
        caps,
        &m,
        None,
        Some("http://10.255.253.1:47480/pkgcache".into()),
    )
    .expect("doc");
    let text = doc.expose();
    assert!(text.contains(&m.api_key));
    assert!(text.contains("pkgcache"));
    assert!(
        !text.contains(m.root_password.expose().as_str()),
        "only the hash"
    );
    assert!(matches!(
        initial_document(&cfg, caps, &m, None, Some("not a url/".into())),
        Err(ProvisionError::Render(_))
    ));
}

/// The first boot already uses the addressing the later apply renders.
#[test]
fn initial_document_resolves_tracking_of_a_static_routed_prefix() {
    let mut cfg = crate::testkit::valid_config();
    cfg.wan.v6 = vop_domain::config::Wan6::Static6 {
        addr: "2001:db8:ffff::2/64".parse().expect("n"),
        gw: "2001:db8:ffff::1".parse().expect("a"),
        prefix: Some("2001:db8:100::/48".parse().expect("n")),
    };
    let m =
        GuestMaterial::generate(Uuid::new_v4(), &cfg, OffsetDateTime::now_utc()).expect("material");
    let caps = vop_opnsense::compat::lookup(VERSION).expect("caps");
    let doc = initial_document(&cfg, caps, &m, None, None).expect("doc");
    let text = doc.expose();
    assert!(text.contains("<ipaddrv6>2001:db8:100:14::1</ipaddrv6>"));
    assert!(!text.contains("track6"));
}

#[test]
fn initial_document_lets_the_controller_reach_the_guest_after_the_reboot() {
    use vop_contracts::pfrules::{PortSpec, RuleAction};
    let cfg = crate::testkit::valid_config();
    let m =
        GuestMaterial::generate(Uuid::new_v4(), &cfg, OffsetDateTime::now_utc()).expect("material");
    let caps = vop_opnsense::compat::lookup(VERSION).expect("caps");
    let text = initial_document(&cfg, caps, &m, None, None).expect("doc");
    let text = text.expose();
    let map = InterfaceMap::assign(&cfg, None).expect("map");
    let policy = vop_network::base_policy(
        &cfg,
        &crate::areas::config_security::render::network_map(&cfg, &map),
    )
    .expect("policy");
    let mut ports = Vec::new();
    for rule in policy
        .filter
        .iter()
        .filter(|r| r.action == RuleAction::Pass && r.interfaces.contains(&map.mgmt.key))
    {
        if let PortSpec::Port { port } = rule.destination_port {
            ports.push(port);
        }
        assert!(
            text.contains(&format!("<descr>{}</descr>", rule.descr)),
            "{} rendered",
            rule.descr
        );
    }
    assert!(
        ports.contains(&cfg.mgmt.opnsense_api_port),
        "mgmt pass rule for the API port"
    );
    assert!(
        ports.contains(&cfg.mgmt.guestd_port),
        "mgmt pass rule for the guestd port"
    );
    assert_eq!(
        (cfg.mgmt.opnsense_api_port, cfg.mgmt.guestd_port),
        (443, 8443)
    );
}

#[tokio::test]
async fn preflight_fills_the_cache_and_bootstrap_provisions_the_guest() {
    let dir = tempfile::tempdir().expect("tmp");
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("root");
    let guest = FakeGuest::start().await.expect("guest");
    let fetch = FakeFetch::default();
    let (mirror_url, yaml) = mirror(&fetch);
    let mut io = FakeIo::new(dir.path(), &guest);
    io.yaml = yaml;
    let cfg = crate::testkit::valid_config();
    let (report, log) = recorder();

    let s = preflight_packages(&io, &fetch, &mirror_url, &root, &cfg, VERSION, &report)
        .await
        .expect("preflight");
    assert_eq!(s.series, "26.7");
    assert_eq!(s.packages.len(), 4);
    assert_eq!(s.fetched, 6, "4 packages + meta.conf + packagesite.pkg");
    let again = preflight_packages(&io, &fetch, &mirror_url, &root, &cfg, VERSION, &report)
        .await
        .expect("again");
    assert_eq!(again.fetched, 2, "verified packages are kept");

    io.attach(Behaviour::Normal);
    let req = request(&root, cfg.clone());
    let (g, o) = (GuestLink::new(), OpnApiLink::new());
    let facts = bootstrap(&io, &req, &g, &o, &report)
        .await
        .expect("bootstrap");
    assert_eq!(facts.opnsense_version, "26.7_1");
    assert_eq!(facts.plugins.len(), 3);
    assert!(g.is_connected());
    assert_eq!(io.firmware.installed.lock().len(), 3);
    assert_eq!(
        *io.firmware.resets.lock(),
        1,
        "mirror restored after the offline install"
    );
    assert_eq!(io.guest_addrs.lock()[0].port(), cfg.mgmt.guestd_port);
    assert_eq!(io.api_addrs.lock()[0].port(), cfg.mgmt.opnsense_api_port);
    let secrets = io.secrets.lock().clone();
    assert_eq!(secrets.len(), 5);
    let transcript = std::fs::read_to_string(root.join(TRANSCRIPT_FILE)).expect("transcript");
    assert!(transcript.contains("<redacted>"));
    for v in secrets.values() {
        assert!(!transcript.contains(v.as_str()), "secret in the transcript");
    }
    assert_eq!(GuestFacts::load(&root).expect("load"), Some(facts.clone()));
    let text = log.lock().join("\n");
    assert!(text.contains("package repository served"), "{text}");
    assert!(text.contains("installing os-squid"), "{text}");

    // A restarted controller reconnects both links.
    let (g2, o2) = (GuestLink::new(), OpnApiLink::new());
    assert!(
        reconnect(&io, &root, &cfg, &g2, &o2)
            .await
            .expect("reconnect")
    );
    assert!(g2.is_connected());
    io.secrets.lock().remove(secret_ids::API_SECRET);
    assert!(
        !reconnect(&io, &root, &cfg, &GuestLink::new(), &o2)
            .await
            .expect("no secret")
    );
    std::fs::write(root.join(FACTS_FILE), b"{").expect("corrupt");
    assert!(matches!(
        reconnect(&io, &root, &cfg, &g2, &o2).await,
        Err(ProvisionError::Store(_))
    ));
}

#[tokio::test]
async fn bootstrap_without_a_cache_uses_the_official_mirror() {
    let dir = tempfile::tempdir().expect("tmp");
    let guest = FakeGuest::start().await.expect("guest");
    let io = FakeIo::new(dir.path(), &guest);
    *io.firmware.installed.lock() = vec!["os-squid".into()];
    io.attach(Behaviour::Normal);
    let (report, log) = recorder();
    let req = request(dir.path(), crate::testkit::valid_config());
    let facts = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
        .await
        .expect("bootstrap");
    assert_eq!(facts.plugins.len(), 3);
    assert_eq!(
        io.firmware.installed.lock().len(),
        3,
        "only the missing two installed"
    );
    assert_eq!(*io.firmware.resets.lock(), 0);
    assert!(log.lock().iter().any(|l| l.contains("official mirror")));
    assert!(
        !reconnect(
            &io,
            &dir.path().join("elsewhere"),
            &req.config,
            &GuestLink::new(),
            &OpnApiLink::new()
        )
        .await
        .expect("never provisioned")
    );
}

#[tokio::test]
async fn console_and_bundle_failures_stop_the_bootstrap() {
    let dir = tempfile::tempdir().expect("tmp");
    let guest = FakeGuest::start().await.expect("guest");
    let io = FakeIo::new(dir.path(), &guest);
    let req = request(dir.path(), crate::testkit::valid_config());
    let r = crate::areas::lifecycle::ports::silent();
    let (g, o) = (GuestLink::new(), OpnApiLink::new());
    let run = || bootstrap(&io, &req, &g, &o, &r);

    // No console attached.
    assert!(matches!(run().await, Err(ProvisionError::Console(e)) if e.contains("console socket")));
    io.attach(Behaviour::RefuseLogin);
    assert!(matches!(run().await, Err(ProvisionError::Console(_))));
    assert!(
        dir.path().join(TRANSCRIPT_FILE).is_file(),
        "transcript kept after a failure"
    );
    io.attach(Behaviour::WrongWebgui);
    assert!(
        matches!(run().await, Err(ProvisionError::Console(e)) if e.to_lowercase().contains("fingerprint"))
    );
    io.attach(Behaviour::SkipBundle);
    let mut short = req.clone();
    short.stage_timeout = Duration::from_secs(2);
    assert_eq!(
        bootstrap(&io, &short, &GuestLink::new(), &OpnApiLink::new(), &r)
            .await
            .err(),
        Some(ProvisionError::BundleNotFetched)
    );
}

#[tokio::test]
async fn guest_and_plugin_failures_are_reported() {
    let dir = tempfile::tempdir().expect("tmp");
    let guest = FakeGuest::start().await.expect("guest");
    let io = FakeIo::new(dir.path(), &guest);
    let mut req = request(dir.path(), crate::testkit::valid_config());
    req.stage_timeout = Duration::from_secs(3);
    let r = crate::areas::lifecycle::ports::silent();

    guest.set_health(None);
    io.attach(Behaviour::Normal);
    assert!(matches!(
        bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &r).await,
        Err(ProvisionError::Guest(_))
    ));
    assert!(
        GuestFacts::load(dir.path()).expect("facts").is_some(),
        "facts saved before the plugins"
    );
    guest.set_health(Some(crate::areas::lifecycle::fakes::healthy_guest()));

    *io.firmware.fail_install.lock() = true;
    io.attach(Behaviour::Normal);
    assert!(matches!(
        bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &r).await,
        Err(ProvisionError::Plugins(e)) if e.contains("os-squid")
    ));
    *io.firmware.fail_install.lock() = false;
    io.firmware.offered.lock().retain(|p| p != "os-clamav");
    io.attach(Behaviour::Normal);
    assert!(matches!(
        bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &r).await,
        Err(ProvisionError::Plugins(_))
    ));
}

#[tokio::test]
async fn inputs_are_checked_before_the_guest_is_touched() {
    let dir = tempfile::tempdir().expect("tmp");
    let guest = FakeGuest::start().await.expect("guest");
    let mut io = FakeIo::new(dir.path(), &guest);
    let r = crate::areas::lifecycle::ports::silent();
    let (g, o) = (GuestLink::new(), OpnApiLink::new());

    let mut req = request(dir.path(), crate::testkit::valid_config());
    req.image.version = "1.0".into();
    assert_eq!(
        bootstrap(&io, &req, &g, &o, &r).await.err(),
        Some(ProvisionError::UnknownRelease("1.0".into()))
    );

    let mut cfg = crate::testkit::valid_config();
    cfg.wan.mode4 = WanMode::Pppoe {
        user: "isp-user".into(),
        secret: SecretRef::new("pppoe"),
        service: None,
    };
    let req = request(dir.path(), cfg);
    assert!(
        matches!(bootstrap(&io, &req, &g, &o, &r).await, Err(ProvisionError::Missing(m)) if m.contains("PPPoE"))
    );
    io.fail_store = true;
    io.secrets
        .lock()
        .insert("pppoe".into(), "isp-password".into());
    assert!(matches!(
        bootstrap(&io, &req, &g, &o, &r).await,
        Err(ProvisionError::Store(_))
    ));
    io.bundle = None;
    assert!(
        matches!(bootstrap(&io, &req, &g, &o, &r).await, Err(ProvisionError::Missing(m)) if m.contains("bundle"))
    );
    assert!(io.secrets.lock().len() == 1, "nothing stored");
}

#[tokio::test]
async fn preflight_failures() {
    let dir = tempfile::tempdir().expect("tmp");
    let guest = FakeGuest::start().await.expect("guest");
    let mut io = FakeIo::new(dir.path(), &guest);
    let cfg = crate::testkit::valid_config();
    let r = crate::areas::lifecycle::ports::silent();
    let root = dir.path();
    let fetch = FakeFetch::default();
    let (mirror_url, yaml) = mirror(&fetch);

    assert_eq!(
        preflight_packages(&io, &fetch, &mirror_url, root, &cfg, "1.0", &r)
            .await
            .err(),
        Some(ProvisionError::UnknownRelease("1.0".into()))
    );
    // Catalogue unparsable.
    io.yaml = "not json".into();
    assert!(matches!(
        preflight_packages(&io, &fetch, &mirror_url, root, &cfg, VERSION, &r).await,
        Err(ProvisionError::Preflight(_))
    ));
    // A transport failure on a kept-alive connection is retried; one that
    // persists for every attempt fails the preflight.
    io.yaml = yaml;
    let caps = vop_opnsense::compat::lookup(VERSION).expect("caps");
    let repo = pkgcache::repo_url(&mirror_url, caps).expect("repo");
    let squid = repo.join("All/squid-1.0.pkg").expect("u");
    fetch.fail_transport(squid.as_str(), FETCH_ATTEMPTS - 1);
    let s = preflight_packages(&io, &fetch, &mirror_url, root, &cfg, VERSION, &r)
        .await
        .expect("retried");
    assert_eq!(s.packages.len(), 4);
    let _ = std::fs::remove_file(
        pkgcache::repo_dir(&root.join(PKGCACHE_DIR), caps).join("All/squid-1.0.pkg"),
    );
    fetch.fail_transport(squid.as_str(), FETCH_ATTEMPTS);
    assert!(matches!(
        preflight_packages(&io, &fetch, &mirror_url, root, &cfg, VERSION, &r).await,
        Err(ProvisionError::Preflight(m)) if m.contains("error sending request")
    ));
    // A package whose content does not match the catalogue.
    fetch.add(
        repo.join("All/squid-1.0.pkg").expect("u").as_str(),
        b"tampered",
    );
    assert!(matches!(
        preflight_packages(&io, &fetch, &mirror_url, root, &cfg, VERSION, &r).await,
        Err(ProvisionError::Preflight(m)) if m.contains("checksum")
    ));
    // A required file missing upstream.
    fetch
        .files
        .lock()
        .remove(repo.join("All/squid-1.0.pkg").expect("u").as_str());
    assert!(matches!(
        preflight_packages(&io, &fetch, &mirror_url, root, &cfg, VERSION, &r).await,
        Err(ProvisionError::Preflight(m)) if m.contains("404")
    ));
    // No catalogue at all.
    let empty = FakeFetch::default();
    assert!(matches!(
        preflight_packages(&io, &empty, &mirror_url, root, &cfg, VERSION, &r).await,
        Err(ProvisionError::Preflight(_))
    ));
}

#[test]
fn the_guest_bundle_matches_the_freebsd_major_and_the_newest_version() {
    let p = |n: &str| PathBuf::from("/release/share/guest").join(n);
    let shipped = vec![
        p("vop-guest-1.9.0-freebsd15-amd64.tar.zst"),
        p("vop-guest-1.10.0-freebsd15-amd64.tar.zst"),
        p("vop-guest-2.0.0-freebsd14-amd64.tar.zst"),
        p("vop-guest--freebsd15-amd64.tar.zst"),
        p("README"),
        p("vop-guest-3.0.0-freebsd15-amd64.tar"),
    ];
    assert_eq!(
        select_guest_bundle(shipped.clone(), 15),
        Ok(p("vop-guest-1.10.0-freebsd15-amd64.tar.zst"))
    );
    assert_eq!(
        select_guest_bundle(shipped.clone(), 14),
        Ok(p("vop-guest-2.0.0-freebsd14-amd64.tar.zst"))
    );
    assert!(select_guest_bundle(shipped, 16).is_err_and(|e| e.contains("FreeBSD 16")));
    assert!(
        select_guest_bundle(vec![p("README")], 15).is_err_and(|e| e.contains("no guest bundle"))
    );
    assert!(select_guest_bundle(Vec::new(), 15).is_err());
}

#[tokio::test]
async fn a_retry_after_a_plugin_failure_resumes_without_the_console() {
    let dir = tempfile::tempdir().expect("tmp");
    let root = dir.path().join("root");
    std::fs::create_dir_all(&root).expect("root");
    let guest = FakeGuest::start().await.expect("guest");
    let fetch = FakeFetch::default();
    let (mirror_url, yaml) = mirror(&fetch);
    let mut io = FakeIo::new(dir.path(), &guest);
    io.yaml = yaml;
    let cfg = crate::testkit::valid_config();
    let (report, log) = recorder();
    preflight_packages(&io, &fetch, &mirror_url, &root, &cfg, VERSION, &report)
        .await
        .expect("preflight");
    let req = request(&root, cfg);

    // First run: the plugins fail after the guest rebooted with the new
    // credentials; the firmware mirror is still restored.
    *io.firmware.fail_install.lock() = true;
    io.attach(Behaviour::Normal);
    let r = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(matches!(r, Err(ProvisionError::Plugins(_))), "{r:?}");
    assert_eq!(
        *io.firmware.resets.lock(),
        1,
        "mirror restored on the error path"
    );
    let root_pw = io
        .secret_value(secret_ids::ROOT_PASSWORD)
        .expect("root password");
    let api = io.secret_value(secret_ids::API_SECRET).expect("api secret");

    // Retry: no console needed, the stored credentials are kept.
    *io.firmware.fail_install.lock() = false;
    let facts = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
        .await
        .expect("resume");
    assert_eq!(facts.plugins.len(), 3);
    assert_eq!(io.secret_value(secret_ids::ROOT_PASSWORD), Some(root_pw));
    assert_eq!(io.secret_value(secret_ids::API_SECRET), Some(api));
    assert_eq!(*io.firmware.resets.lock(), 2);
    assert!(log.lock().iter().any(|l| l.contains("resuming")));
    // Both runs pointed the guest at the host repository before
    // installing: the first attempt restored the official mirror (live
    // 26.7 finding: a resumed guest otherwise sees no plugins).
    let mirrors = io.firmware.mirrors.lock().clone();
    assert_eq!(mirrors.len(), 2, "{mirrors:?}");
    assert!(
        mirrors
            .iter()
            .all(|m| m.ends_with(":47480/pkgcache") || m.contains("/pkgcache")),
        "{mirrors:?}"
    );

    // A mirror that cannot be set fails the plugins step (the official
    // mirror is still restored afterwards).
    *io.firmware.fail_set.lock() = true;
    let r = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(matches!(r, Err(ProvisionError::Plugins(e)) if e.contains("host package repository")));
    assert_eq!(*io.firmware.resets.lock(), 3);
    *io.firmware.fail_set.lock() = false;

    // A failed mirror reset on the success path is reported.
    *io.firmware.fail_reset.lock() = true;
    let r = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(matches!(r, Err(ProvisionError::Plugins(e)) if e.contains("mirror")));
    // ... and only logged when the plugins already failed.
    *io.firmware.fail_install.lock() = true;
    io.firmware.installed.lock().clear();
    let r = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(matches!(r, Err(ProvisionError::Plugins(e)) if e.contains("os-")));
}

/// Live 26.7 finding: OPNsense refuses plugins on a core older than the
/// repository's; provisioning updates the packages once, then installs.
#[tokio::test]
async fn an_outdated_core_is_updated_once_before_the_plugins() {
    let dir = tempfile::tempdir().expect("tmp");
    let guest = FakeGuest::start().await.expect("guest");
    let io = FakeIo::new(dir.path(), &guest);
    let req = request(dir.path(), crate::testkit::valid_config());
    let (report, log) = recorder();

    *io.firmware.core_outdated.lock() = true;
    io.attach(Behaviour::Normal);
    let facts = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
        .await
        .expect("bootstrap");
    assert_eq!(facts.plugins.len(), 3);
    assert_eq!(*io.firmware.updates.lock(), 1);
    // The web GUI was restarted through guestd after the update.
    let applies = guest.applies();
    assert_eq!(applies.len(), 1, "{applies:?}");
    assert!(applies[0].sections.is_empty());
    assert_eq!(
        (
            applies[0].reloads[0].service.as_str(),
            applies[0].reloads[0].action.as_str()
        ),
        ("webgui", "restart")
    );
    assert!(
        log.lock()
            .iter()
            .any(|l| l.contains("updating the OPNsense packages") && l.contains("26.7.11p1"))
    );

    // An update that leaves the core outdated: no second update, an error.
    io.firmware.installed.lock().clear();
    *io.firmware.core_outdated.lock() = true;
    *io.firmware.update_is_noop.lock() = true;
    let r = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(
        matches!(&r, Err(ProvisionError::Plugins(e)) if e.contains("os-squid") && e.contains("older")),
        "{r:?}"
    );
    assert_eq!(*io.firmware.updates.lock(), 2);

    // A failed update fails the plugins step.
    *io.firmware.fail_update.lock() = true;
    let r = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(
        matches!(&r, Err(ProvisionError::Plugins(e))
            if e.contains("core update") && e.contains("pkg: update failed")),
        "{r:?}"
    );

    // Live 26.7: the API stops answering during the update; after
    // GUI_LOST_POLLS polls the web GUI is restarted through guestd.
    *io.firmware.fail_update.lock() = false;
    *io.firmware.update_is_noop.lock() = false;
    *io.firmware.core_outdated.lock() = true;
    io.firmware.installed.lock().clear();
    *io.firmware.unavailable_polls.lock() = GUI_LOST_POLLS + 1;
    let before = guest.applies().len();
    bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
        .await
        .expect("bootstrap after a lost GUI");
    // One restart while the GUI was lost, one after the update.
    assert_eq!(guest.applies().len() - before, 2);
}

const CONFIGCTL_MISSING: &str =
    "cannot start /usr/local/sbin/configctl: No such file or directory (os error 2)";

/// Fail the first few web GUI restarts. Record when each request arrived so
/// an in-flight recovery cannot accidentally replace the final restart.
async fn core_update_with_failed_restart(
    unavailable_polls: u32,
    detail: &'static str,
    failures: usize,
) -> (Result<GuestFacts, ProvisionError>, Vec<&'static str>) {
    use crate::areas::lifecycle::fakes::healthy_guest;
    use vop_contracts::guest::{
        ConfigApply, ConfigApplyResult, ConfigctlAction, ReloadResult, paths,
    };
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let dir = tempfile::tempdir().expect("tmp");
    let server = MockServer::start().await;
    let mut io = FakeIo::with_guest_url(dir.path(), server.uri());
    *io.firmware.core_outdated.lock() = true;
    *io.firmware.unavailable_polls.lock() = unavailable_polls;
    Mock::given(method("GET"))
        .and(path(paths::HEALTH))
        .respond_with(ResponseTemplate::new(200).set_body_json(healthy_guest()))
        .mount(&server)
        .await;
    let restarts = Arc::new(Mutex::new(Vec::new()));
    let calls = restarts.clone();
    let firmware = io.firmware.clone();
    Mock::given(method("POST"))
        .and(path(paths::CONFIG_APPLY))
        .and(body_json(ConfigApply {
            sections: Vec::new(),
            reloads: vec![ConfigctlAction::new("webgui", "restart", &[])],
        }))
        .respond_with(move |_: &wiremock::Request| {
            let mut calls = calls.lock();
            let ok = calls.len() >= failures;
            calls.push(if *firmware.core_outdated.lock() {
                "updating"
            } else {
                "done"
            });
            ResponseTemplate::new(200).set_body_json(ConfigApplyResult {
                applied: ok,
                backup: "/conf/backup/config-1.xml".into(),
                reloads: vec![ReloadResult {
                    action: "configctl webgui restart".into(),
                    ok,
                    detail: if ok { "completed" } else { detail }.into(),
                }],
                rolled_back: !ok,
            })
        })
        .mount(&server)
        .await;

    let fetch = FakeFetch::default();
    let (mirror_url, yaml) = mirror(&fetch);
    io.yaml = yaml;
    let req = request(dir.path(), crate::testkit::valid_config());
    let (report, _) = recorder();
    preflight_packages(
        &io,
        &fetch,
        &mirror_url,
        dir.path(),
        &req.config,
        VERSION,
        &report,
    )
    .await
    .expect("preflight");
    io.attach(Behaviour::Normal);
    let result = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert_eq!(*io.firmware.updates.lock(), 1);
    assert_eq!(io.firmware.mirrors.lock().len(), 1);
    assert_eq!(*io.firmware.resets.lock(), 1);
    if let Ok(facts) = &result {
        assert_eq!(facts.plugins.len(), 3);
        // Plan the install, confirm the API recovered, verify all plugins.
        assert_eq!(*io.firmware.catalog_reads.lock(), [0, 0, 3]);
    } else {
        assert!(io.firmware.installed.lock().is_empty());
    }
    (result, restarts.lock().clone())
}

#[tokio::test]
async fn missing_configctl_during_a_gui_outage_does_not_abort_the_update() {
    let (result, restarts) =
        core_update_with_failed_restart(GUI_LOST_POLLS + 1, CONFIGCTL_MISSING, 1).await;
    result.expect("resume polling and install the plugins");
    assert_eq!(restarts, ["updating", "done"]);
}

#[tokio::test]
async fn missing_configctl_after_the_update_retries_the_final_restart() {
    let (result, restarts) = core_update_with_failed_restart(0, CONFIGCTL_MISSING, 1).await;
    result.expect("retry the restart and verify the API");
    assert_eq!(restarts, ["done", "done"]);
}

#[tokio::test]
async fn a_missing_configctl_after_the_retry_limit_stops_plugin_installation() {
    let (result, restarts) =
        core_update_with_failed_restart(0, CONFIGCTL_MISSING, usize::MAX).await;
    assert!(matches!(result, Err(ProvisionError::Plugins(e)) if e.contains(CONFIGCTL_MISSING)));
    assert_eq!(restarts, vec!["done"; GUI_LOST_POLLS as usize + 1]);
}

#[tokio::test]
async fn a_denied_web_gui_restart_is_not_retried() {
    let (result, restarts) = core_update_with_failed_restart(0, "action denied", 1).await;
    assert!(matches!(result, Err(ProvisionError::Plugins(e)) if e.contains("action denied")));
    assert_eq!(restarts, ["done"]);
}

#[tokio::test]
async fn an_unreachable_guest_is_bootstrapped_again_with_its_stored_root_password() {
    let dir = tempfile::tempdir().expect("tmp");
    let guest = FakeGuest::start().await.expect("guest");
    let io = FakeIo::new(dir.path(), &guest);
    let (report, log) = recorder();
    let req = request(dir.path(), crate::testkit::valid_config());
    io.attach(Behaviour::Normal);
    bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
        .await
        .expect("first");
    let old = io
        .secret_value(secret_ids::ROOT_PASSWORD)
        .expect("root password");

    // guestd does not answer: the console is used again; the default
    // password is refused, the stored one logs in.
    *io.fail_guest_connects.lock() = 1;
    io.attach_with(Behaviour::Normal, &old);
    io.attach_with(Behaviour::Normal, &old);
    bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
        .await
        .expect("again");
    let new = io.secret_value(secret_ids::ROOT_PASSWORD).expect("new");
    assert_ne!(new, old);
    assert_eq!(
        io.secret_value(secret_ids::ROOT_PASSWORD_PREVIOUS),
        Some(old.clone())
    );
    let text = log.lock().join("\n");
    assert!(text.contains("vop-guestd does not answer"), "{text}");
    assert!(text.contains("earlier run"), "{text}");
    let transcript = std::fs::read_to_string(dir.path().join(TRANSCRIPT_FILE)).expect("transcript");
    assert!(!transcript.contains(old.as_str()), "old password redacted");

    // A console run that fails before first-boot.sh restores the stored
    // credentials (the guest still has them).
    std::fs::remove_file(dir.path().join(FACTS_FILE)).expect("forget facts");
    io.attach(Behaviour::RefuseLogin);
    let r = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(matches!(r, Err(ProvisionError::Console(_))), "{r:?}");
    assert_eq!(io.secret_value(secret_ids::ROOT_PASSWORD), Some(new));
    assert_eq!(
        io.secret_value(secret_ids::ROOT_PASSWORD_PREVIOUS),
        Some(old)
    );
}

#[test]
fn console_failures_are_classified() {
    use vop_opnsense::bootstrap::{BootstrapError as E, Stage};
    for e in [
        E::Timeout(Stage::Login),
        E::Closed(Stage::Upload),
        E::Command {
            stage: Stage::Verify,
            status: 1,
        },
        E::LoginRefused,
        E::ScriptDigest,
        E::Config("x".into()),
        E::ChunkFailed {
            index: 0,
            attempts: 3,
        },
        E::FreeBsdMismatch {
            expected: 15,
            found: 14,
        },
        E::SeriesMismatch {
            expected: "26.7".into(),
            found: "26.1".into(),
        },
        E::Probe {
            what: "uname",
            output: String::new(),
        },
    ] {
        assert!(guest_untouched(&e), "{e}");
    }
    for e in [
        E::Timeout(Stage::Execute),
        E::Io {
            stage: Stage::Execute,
            source: std::io::Error::other("x"),
        },
        E::MissingFingerprint,
        E::ScriptFailed {
            step: "config".into(),
            errors: vec![],
        },
        E::WebguiFingerprintMismatch {
            expected: "a".into(),
            reported: "b".into(),
        },
    ] {
        assert!(!guest_untouched(&e), "{e}");
    }
}

#[test]
fn only_releases_of_a_qualified_series_are_provisioned() {
    use vop_opnsense::images::ReleaseVersion;
    let v = |s: &str| ReleaseVersion::parse_stable(s).expect("version");
    assert!(is_qualified(&v("26.7")));
    assert!(is_qualified(&v("26.7.3")));
    assert!(!is_qualified(&v("27.1")));
    assert!(!is_qualified(&v("25.7")));
}

/// A tiny synthetic feed with a selected file and an unrelated category.
/// Exercise the real archive parser, without external network requests.
fn ids_feed(fetch: &FakeFetch, case: &str) {
    let out = std::process::Command::new("/usr/bin/python3")
        .args(["-I", "-B", "-c", r##"
import hashlib, io, sys, tarfile
case = sys.argv[1]
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tar:
    def put(name, data, link=False):
        info = tarfile.TarInfo(name)
        if link:
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/hosts"
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    name = "rules/emerging-scan.rules"
    put(name, b"# disabled" if case == "empty" else b"alert tcp any any -> any any (sid:12345; rev:1;)")
    put("rules/not-selected.rules", b"alert tcp any any -> any any (sid:7; rev:1;)")
    if case == "traversal": put("../escaped", b"test")
    if case == "link": put("rules/emerging-dns.rules", b"", True)
    if case == "duplicate": put(name, b"test")
blob = buf.getvalue()
sys.stdout.buffer.write(hashlib.md5(blob, usedforsecurity=False).hexdigest().encode() + blob)
"##, case])
        .output().expect("test archive");
    assert!(out.status.success());
    let (sum, bytes) = out.stdout.split_at(32);
    fetch.add(&format!("{}.md5", ids::ET_OPEN), sum);
    fetch.add(ids::ET_OPEN, bytes);
}

#[tokio::test]
async fn ids_preflight_filters_the_archive_and_fails_before_publishing_invalid_content() {
    let dir = tempfile::tempdir().expect("tmp");
    let root = dir.path();
    let fetch = FakeFetch::default();
    let (report, _) = recorder();
    let mut cfg = crate::testkit::valid_config();
    cfg.ids.sources.clear();
    assert!(
        ids::prepare(&fetch, root, &cfg, &report)
            .await
            .unwrap()
            .is_none()
    );
    assert!(fetch.gets.lock().is_empty());
    cfg.ids.sources.push(vop_domain::config::RuleSource::EtOpen);
    ids_feed(&fetch, "normal");
    let digest = ids::prepare(&fetch, root, &cfg, &report)
        .await
        .unwrap()
        .unwrap();
    let tar = root.join(PKGCACHE_DIR).join("security.tar");
    let good = std::fs::read(&tar).unwrap();
    assert_eq!(Sha256::digest(&good)[..], digest);
    assert!(good.starts_with(b"rules/emerging-scan.rules\0"));
    assert!(!String::from_utf8_lossy(&good).contains("not-selected"));
    for case in ["empty", "traversal", "link", "duplicate", "checksum"] {
        ids_feed(&fetch, case);
        if case == "checksum" {
            fetch.add(&format!("{}.md5", ids::ET_OPEN), &[b'0'; 32]);
        }
        assert!(
            matches!(
                ids::prepare(&fetch, root, &cfg, &report).await,
                Err(ProvisionError::Ids(_))
            ),
            "{case}"
        );
        assert_eq!(std::fs::read(&tar).unwrap(), good);
    }
}

#[tokio::test]
async fn first_boot_and_resume_deliver_ids_and_antivirus_over_the_same_console() {
    let dir = tempfile::tempdir().expect("tmp");
    let root = dir.path();
    let guest = FakeGuest::start().await.expect("guest");
    let fetch = FakeFetch::default();
    let (mirror_url, yaml) = mirror(&fetch);
    let mut io = FakeIo::new(root, &guest);
    io.yaml = yaml;
    io.content_console = true;
    let (report, log) = recorder();
    let mut req = request(root, crate::testkit::valid_config());
    ids_feed(&fetch, "normal");
    req.image.ids_sha256 = ids::prepare(&fetch, root, &req.config, &report)
        .await
        .unwrap();
    assert!(req.image.ids_sha256.is_some());
    let av = root.join(PKGCACHE_DIR).join("clamav");
    std::fs::create_dir_all(&av).unwrap();
    req.image.av_sha256 = Some(["main.cvd", "daily.cvd", "bytecode.cvd"].map(|name| {
        std::fs::write(av.join(name), name).unwrap();
        Sha256::digest(name.as_bytes()).into()
    }));
    preflight_packages(
        &io,
        &fetch,
        &mirror_url,
        root,
        &req.config,
        VERSION,
        &report,
    )
    .await
    .expect("preflight");
    io.attach(Behaviour::Normal);
    for _ in 0..2 {
        bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
            .await
            .expect("guest receives both content sets");
    }
    assert_eq!(
        log.lock()
            .iter()
            .filter(|msg| msg.contains("verified and staged ET Open"))
            .count(),
        2
    );
    assert_eq!(
        log.lock()
            .iter()
            .filter(|msg| msg.contains("guest prepared ClamAV"))
            .count(),
        2
    );
    let before = io.secret_value(secret_ids::ROOT_PASSWORD);
    std::fs::write(root.join(PKGCACHE_DIR).join("security.tar"), b"changed").unwrap();
    let result = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(
        matches!(&result, Err(ProvisionError::Ids(e)) if e.contains("SHA-256")),
        "{result:?}"
    );
    assert_eq!(io.secret_value(secret_ids::ROOT_PASSWORD), before);

    // A guest without ET Open still boots with antivirus. Verification
    // must reject a changed CVD without retrying with factory credentials.
    req.config.ids.sources.clear();
    req.image.ids_sha256 = None;
    bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report)
        .await
        .expect("antivirus without IDS");
    std::fs::write(av.join("daily.cvd"), b"changed").unwrap();
    let result = bootstrap(&io, &req, &GuestLink::new(), &OpnApiLink::new(), &report).await;
    assert!(
        matches!(&result, Err(ProvisionError::Antivirus(e)) if e.contains("SHA-256")),
        "{result:?}"
    );
    assert_eq!(io.secret_value(secret_ids::ROOT_PASSWORD), before);
}
