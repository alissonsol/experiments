//! Requirements: CERT-002, PRX-003, APP-003, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4283a248-fec2-4cda-95c4-cbba036fa681
//!
//! LAN enrollment download page (design 16.2.1, D19). `PUT /v1/enroll-page`
//! replaces the content and enablement. A `GET` reports listener readiness.
//!
//! * every file is checked by the contract ([`EnrollPageFile::decode_checked`]:
//!   safe name, SHA-256 match, no private-key material) and the whole set is
//!   written to a staging directory and swapped in atomically, together with
//!   a legacy `index.html` ([`render_index`]). With active setup metadata
//!   each listener renders the guided page and optional PAC using its
//!   bound address. All trust checks rely on the separate administrator GUI.
//! * plain-HTTP listeners are bound **only** to the gateway address of each
//!   selected network, on the configured port; WAN and management
//!   interfaces are refused by the contract validation, and guestd itself
//!   refuses a gateway that is unspecified (`0.0.0.0`, `::`), loopback,
//!   multicast or the management listen address, or a port equal to the
//!   management API port ([`check_network`]). Before binding, the gateway
//!   must be assigned to the named interface (`ifconfig <iface>`,
//!   [`parse_iface_addrs`]); otherwise that network is reported in
//!   `errors` and not served;
//! * the server is read-only: `GET`/`HEAD` only, no directory listing, only
//!   the setup page, optional listener-specific proxy.pac and names from
//!   the current manifest under `/enroll/` (path confinement, no
//!   symlinks), `Content-Disposition: attachment` for `.ps1`, `.crt`,
//!   `.cer` and `.zip`;
//! * every download is logged (`Enrollment` telemetry via the stream);
//! * the optional `disable_at` blocks requests at expiry. The next
//!   [`EnrollPage::tick`] shuts down the listeners.
//! * privilege separation (design 16.2.1): in production guestd checks
//!   the networks and starts a separate `vop-guestd enroll-serve` process
//!   ([`PageIsolation`], real adapter in `sys::enroll_isolation`) that
//!   binds the listeners, chroots into the page directory and drops to an
//!   unprivileged user before it accepts a single connection
//!   ([`serve_confined`]). The child reports downloads as NDJSON lines;
//!   guestd re-validates each one ([`accept_child_event`]) before it
//!   writes the enrollment log. Without an isolation adapter (tests,
//!   development) the same handler runs in-process.

use crate::apply::atomic_write;
use crate::error::GuestdError;
use crate::stream::NdjsonLog;
use crate::sys::{Clock, Cmd, CommandRunner};
use async_trait::async_trait;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use tokio::task::JoinHandle;
pub use vop_contracts::guest::GuestEnrollPageStatus as EnrollPageStatus;
use vop_contracts::guest::{EnrollPageNetwork, EnrollPageSetup, EnrollPageUpdate};
use vop_domain::units::UtcTimestamp;

mod portal;

/// URL prefix of the page.
pub const PREFIX: &str = "/enroll/";
/// Largest file served.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Longest download-event line accepted from the isolated server.
pub const MAX_EVENT_LINE: usize = 4096;
/// Most listeners handed to one isolated server.
pub const MAX_LISTENERS: usize = 64;

/// A served file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 (kept for the controller; never shown on the page).
    pub sha256: String,
}

/// Persisted page state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EnrollPageState {
    /// Serving.
    pub enabled: bool,
    /// Networks.
    pub networks: Vec<EnrollPageNetwork>,
    /// Port.
    pub port: u16,
    /// Files.
    pub files: Vec<FileMeta>,
    /// Guided setup settings. Older guest state contains only downloads.
    #[serde(default)]
    pub setup: Option<EnrollPageSetup>,
    /// Automatic switch-off.
    pub disable_at: Option<UtcTimestamp>,
}

/// Download event written to the enrollment log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadEvent {
    /// Time.
    pub ts: UtcTimestamp,
    /// Client address.
    pub client: String,
    /// Network name.
    pub network: String,
    /// File.
    pub file: String,
    /// Bytes sent.
    pub size: u64,
}

fn html_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '&' => "&amp;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

fn human_size(n: u64) -> String {
    if n >= 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / (1024.0 * 1024.0))
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else {
        format!("{n} bytes")
    }
}

/// Renders the static index page. It lists the files with their sizes and
/// the verification instructions, and shows no fingerprint or hash.
pub fn render_index(files: &[FileMeta]) -> String {
    let mut items = String::new();
    for f in files {
        let n = html_escape(&f.name);
        items.push_str(&format!(
            "      <li><a href=\"{n}\" download>{n}</a> ({})</li>\n",
            human_size(f.size)
        ));
    }
    if items.is_empty() {
        items.push_str("      <li>No enrollment package is published.</li>\n");
    }
    format!(
        "<!DOCTYPE html>
<html lang=\"en\">
  <head>
    <meta charset=\"utf-8\">
    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
    <title>vOPNsense client enrollment</title>
    <style>body{{font-family:sans-serif;max-width:48em;margin:2em auto;line-height:1.5}}code{{background:#eee;padding:0 .2em}}.warn{{border-left:4px solid #b35900;padding-left:1em}}</style>
  </head>
  <body>
    <h1>vOPNsense client enrollment</h1>
    <p class=\"warn\"><strong>These files are not trusted until you compare their SHA-256 with the value shown on the vOPNsense administrator's screen.</strong></p>
    <h2>Files</h2>
    <ul>
{items}    </ul>
    <h2>Instructions</h2>
    <ol>
      <li>Run <code>Get-FileHash -Algorithm SHA256 vOPNsense-enrollment-*.zip</code> and compare the result with the value shown in the vOPNsense GUI.</li>
      <li>Extract the zip file.</li>
      <li>Run <code>Install-vOPNsenseCA.ps1 -ExpectedSha256 &lt;value read from the GUI&gt;</code>.</li>
    </ol>
    <p>Downloading these files does not enroll this device. The administrator authorizes devices separately.</p>
  </body>
</html>
"
    )
}

/// Content type by extension.
pub fn content_type(name: &str) -> &'static str {
    match name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "zip" => "application/zip",
        "crt" => "application/x-x509-ca-cert",
        "cer" => "application/pkix-cert",
        "ps1" | "md" | "txt" => "text/plain; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// True if the file is served as an attachment.
pub fn is_attachment(name: &str) -> bool {
    matches!(
        name.rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "ps1" | "crt" | "cer" | "zip"
    )
}

/// What a request path resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Redirect to `/enroll/`.
    Redirect,
    /// The index page.
    Index,
    /// Generated only when the operator enables the explicit proxy.
    Pac,
    /// A manifest file.
    File(String),
    /// Anything else.
    NotFound,
}

/// Resolves a request path against the manifest (exact names only).
pub fn resolve(path: &str, manifest: &[FileMeta]) -> Target {
    match path {
        "/" | "/enroll" => Target::Redirect,
        "/enroll/" | "/enroll/index.html" => Target::Index,
        "/enroll/proxy.pac" => Target::Pac,
        p => match p.strip_prefix(PREFIX) {
            Some(name) if manifest.iter().any(|f| f.name == name) => Target::File(name.to_owned()),
            _ => Target::NotFound,
        },
    }
}

/// Checks one network's gateway and the page port against the management
/// listener (`mgmt`). Returns the reason when the gateway must not be
/// bound.
pub fn check_network(n: &EnrollPageNetwork, port: u16, mgmt: SocketAddr) -> Result<(), String> {
    let gw = n.gateway;
    let mapped = match gw {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4),
        IpAddr::V4(_) => None,
    };
    let ip = mapped.unwrap_or(gw);
    let what = if ip.is_unspecified() {
        Some("an unspecified (wildcard) address")
    } else if ip.is_loopback() {
        Some("a loopback address")
    } else if ip.is_multicast() {
        Some("a multicast address")
    } else if matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
        Some("the broadcast address")
    } else if ip == mgmt.ip() {
        Some("the management listen address")
    } else {
        None
    };
    if let Some(what) = what {
        return Err(format!("network {}: gateway {gw} is {what}", n.name));
    }
    if port == mgmt.port() {
        return Err(format!(
            "network {}: port {port} is the management API port",
            n.name
        ));
    }
    if !crate::health::valid_ifname(&n.interface) {
        return Err(format!(
            "network {}: interface {:?} is not an interface name",
            n.name, n.interface
        ));
    }
    Ok(())
}

/// Addresses (`inet`, `inet6` without zone) in `ifconfig <iface>` output.
pub fn parse_iface_addrs(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            match w.next() {
                Some("inet") | Some("inet6") => {
                    let a = w.next()?;
                    let a = a.split_once('%').map_or(a, |(ip, _)| ip);
                    a.parse().ok()
                }
                _ => None,
            }
        })
        .collect()
}

/// Verifies that a gateway is assigned to its interface before binding.
#[derive(Clone)]
pub struct IfaceCheck {
    runner: Arc<dyn CommandRunner>,
    ifconfig: String,
}

impl std::fmt::Debug for IfaceCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IfaceCheck")
            .field("ifconfig", &self.ifconfig)
            .finish()
    }
}

impl IfaceCheck {
    /// Uses `ifconfig` (fixed argv `ifconfig <iface>`) through `runner`.
    pub fn new(runner: Arc<dyn CommandRunner>, ifconfig: &str) -> IfaceCheck {
        IfaceCheck {
            runner,
            ifconfig: ifconfig.to_owned(),
        }
    }

    /// `Ok` when `gateway` is an address of `iface`.
    pub async fn verify(&self, iface: &str, gateway: IpAddr) -> Result<(), String> {
        if !crate::health::valid_ifname(iface) {
            return Err(format!("{iface:?} is not an interface name"));
        }
        let cmd = Cmd::new(&self.ifconfig, &[iface]).map_err(|e| e.to_string())?;
        let out = self.runner.run(&cmd).await.map_err(|e| e.to_string())?;
        if !out.success() {
            return Err(format!("ifconfig {iface}: {}", out.detail()));
        }
        if parse_iface_addrs(&out.stdout).contains(&gateway) {
            Ok(())
        } else {
            Err(format!("{gateway} is not assigned to {iface}"))
        }
    }
}

/// Receives the downloads served by a listener.
pub trait DownloadSink: Send + Sync {
    /// Records one completed `GET` of a manifest file.
    fn record(&self, ev: &DownloadEvent);
}

/// [`DownloadSink`] appending to the enrollment NDJSON log.
#[derive(Debug, Clone)]
pub struct LogSink(pub NdjsonLog);

impl DownloadSink for LogSink {
    fn record(&self, ev: &DownloadEvent) {
        if let Err(e) = self.0.append(ev) {
            tracing::warn!(error = %e, "cannot log enrollment download");
        }
    }
}

/// [`DownloadSink`] writing one JSON line per download to a writer (the
/// isolated server's stdout, read back by guestd).
pub struct LineSink<W: Write + Send>(pub Mutex<W>);

impl<W: Write + Send> DownloadSink for LineSink<W> {
    fn record(&self, ev: &DownloadEvent) {
        let Ok(mut line) = serde_json::to_vec(ev) else {
            return;
        };
        line.push(b'\n');
        if let Ok(mut w) = self.0.lock()
            && let Err(e) = w.write_all(&line).and_then(|()| w.flush())
        {
            tracing::warn!(error = %e, "cannot report enrollment download");
        }
    }
}

/// One listener of the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenSpec {
    /// Gateway address and port.
    pub addr: SocketAddr,
    /// Network name.
    pub network: String,
}

/// What the isolated server is told (one JSON line on its stdin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSpec {
    /// Listeners to bind (before the privilege drop).
    pub listeners: Vec<ListenSpec>,
    /// Manifest served.
    pub files: Vec<FileMeta>,
    /// Guided setup settings for every listener.
    #[serde(default)]
    pub setup: Option<EnrollPageSetup>,
    /// Enforce this deadline even between the parent's periodic checks.
    #[serde(default)]
    pub disable_at: Option<UtcTimestamp>,
}

/// First line the isolated server writes: what it bound.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ChildReady {
    /// Bound listeners (actual addresses).
    pub bound: Vec<ListenSpec>,
    /// Bind failures.
    pub errors: Vec<String>,
}

/// A running isolated server.
pub struct IsolatedChild {
    /// What it bound.
    pub ready: ChildReady,
    /// Download-event lines from the server (untrusted).
    pub events: tokio::sync::mpsc::Receiver<String>,
    /// Set to `true` to stop (kill) the server.
    pub stop: watch::Sender<bool>,
    /// Supervising task; ends once the server has exited.
    pub task: JoinHandle<()>,
}

/// Starts the page server in a separate unprivileged, confined process.
#[async_trait]
pub trait PageIsolation: Send + Sync + std::fmt::Debug {
    /// Binds `spec.listeners` and serves `spec.files` there; returns once
    /// the server reported what it bound.
    async fn spawn(&self, spec: &ChildSpec) -> Result<IsolatedChild, String>;
}

/// Binds every listener (blocking `bind`/`listen`); failures are reported
/// per address.
pub fn bind_all(specs: &[ListenSpec]) -> (Vec<(std::net::TcpListener, ListenSpec)>, Vec<String>) {
    let mut ok = Vec::new();
    let mut errors = Vec::new();
    for l in specs.iter().take(MAX_LISTENERS) {
        match std::net::TcpListener::bind(l.addr) {
            Ok(sock) => {
                let addr = sock.local_addr().unwrap_or(l.addr);
                ok.push((
                    sock,
                    ListenSpec {
                        addr,
                        network: l.network.clone(),
                    },
                ));
            }
            Err(e) => errors.push(format!("{}: {e}", l.addr)),
        }
    }
    if specs.len() > MAX_LISTENERS {
        errors.push(format!(
            "more than {MAX_LISTENERS} networks; the rest are not served"
        ));
    }
    (ok, errors)
}

/// Re-validates a download event reported by the isolated server: the
/// network, file and size must match what it was given and the client
/// must be an IP address. The time is guestd's own.
pub fn accept_child_event(
    line: &str,
    spec: &ChildSpec,
    now: UtcTimestamp,
) -> Option<DownloadEvent> {
    if line.len() > MAX_EVENT_LINE {
        return None;
    }
    let ev: DownloadEvent = serde_json::from_str(line.trim_end()).ok()?;
    let client: IpAddr = ev.client.parse().ok()?;
    let mut matches = spec.listeners.iter().filter(|l| l.network == ev.network);
    let valid = if ev.file == "proxy.pac" {
        let setup = spec.setup.as_ref()?;
        matches.any(|l| {
            portal::pac(l.addr.ip(), setup).is_some_and(|body| body.len() as u64 == ev.size)
        })
    } else {
        let file = spec.files.iter().find(|f| f.name == ev.file)?;
        matches.next().is_some() && ev.size <= file.size
    };
    if !valid {
        return None;
    }
    Some(DownloadEvent {
        ts: now,
        client: client.to_string(),
        ..ev
    })
}

fn to_tokio(l: std::net::TcpListener) -> std::io::Result<tokio::net::TcpListener> {
    l.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(l)
}

/// Serves a fixed, enabled manifest on already bound `listeners` until
/// `shutdown` turns true. This is the isolated server's body (`www` is
/// `/` after its chroot); tests run it in-process.
pub async fn serve_confined(
    listeners: Vec<(std::net::TcpListener, ListenSpec)>,
    manifest: ChildSpec,
    www: &Path,
    sink: Arc<dyn DownloadSink>,
    clock: Arc<dyn Clock>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), GuestdError> {
    let state = Arc::new(tokio::sync::RwLock::new(EnrollPageState {
        enabled: true,
        files: manifest.files,
        setup: manifest.setup,
        disable_at: manifest.disable_at,
        ..EnrollPageState::default()
    }));
    let mut tasks = Vec::with_capacity(listeners.len());
    for (l, spec) in listeners {
        let listener = to_tokio(l).map_err(|e| GuestdError::io(Path::new("listener"), e))?;
        let ctx = Arc::new(ListenerCtx {
            www: www.to_path_buf(),
            addr: spec.addr,
            network: spec.network.clone(),
            state: state.clone(),
            sink: sink.clone(),
            clock: clock.clone(),
        });
        tracing::info!(addr = %spec.addr, network = %spec.network, "enrollment page serving (confined)");
        tasks.push(tokio::spawn(serve_listener(
            listener,
            ctx,
            shutdown.clone(),
        )));
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

async fn serve_listener(
    listener: tokio::net::TcpListener,
    ctx: Arc<ListenerCtx>,
    mut stop: watch::Receiver<bool>,
) {
    let app = axum::Router::new().fallback(handle).with_state(ctx);
    let serve = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = stop.wait_for(|s| *s).await;
    });
    if let Err(e) = serve.await {
        tracing::warn!(error = %e, "enrollment page listener failed");
    }
}

struct ListenerCtx {
    www: PathBuf,
    addr: SocketAddr,
    network: String,
    state: Arc<tokio::sync::RwLock<EnrollPageState>>,
    sink: Arc<dyn DownloadSink>,
    clock: Arc<dyn Clock>,
}

fn base_headers(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn read_confined(www: &Path, name: &str) -> Option<Vec<u8>> {
    let p = www.join(name);
    let meta = std::fs::symlink_metadata(&p).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_FILE || p.parent() != Some(www) {
        return None;
    }
    std::fs::read(&p).ok()
}

async fn handle(
    State(ctx): State<Arc<ListenerCtx>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
) -> Response {
    let mut resp = if method != Method::GET && method != Method::HEAD {
        let mut r = (StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n").into_response();
        r.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        r
    } else {
        let st = ctx.state.read().await;
        if !st.enabled || st.disable_at.is_some_and(|t| t <= ctx.clock.now()) {
            (StatusCode::NOT_FOUND, "not found\n").into_response()
        } else {
            match resolve(uri.path(), &st.files) {
                Target::Redirect => {
                    let mut r = StatusCode::MOVED_PERMANENTLY.into_response();
                    r.headers_mut()
                        .insert(header::LOCATION, HeaderValue::from_static(PREFIX));
                    r
                }
                Target::Index => {
                    let body = portal::index(&st, ctx.addr);
                    let mut r = (StatusCode::OK, body).into_response();
                    r.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    r
                }
                Target::Pac => match st
                    .setup
                    .as_ref()
                    .and_then(|setup| portal::pac(ctx.addr.ip(), setup))
                {
                    Some(body) => {
                        if method == Method::GET {
                            ctx.sink.record(&DownloadEvent {
                                ts: ctx.clock.now(),
                                client: peer.ip().to_string(),
                                network: ctx.network.clone(),
                                file: "proxy.pac".into(),
                                size: body.len() as u64,
                            });
                        }
                        (
                            [(header::CONTENT_TYPE, "application/x-ns-proxy-autoconfig")],
                            body,
                        )
                            .into_response()
                    }
                    None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
                },
                Target::NotFound => (StatusCode::NOT_FOUND, "not found\n").into_response(),
                Target::File(name) => match read_confined(&ctx.www, &name) {
                    None => (StatusCode::NOT_FOUND, "not found\n").into_response(),
                    Some(bytes) => {
                        let size = bytes.len() as u64;
                        let ev = DownloadEvent {
                            ts: ctx.clock.now(),
                            client: peer.ip().to_string(),
                            network: ctx.network.clone(),
                            file: name.clone(),
                            size: if method == Method::HEAD { 0 } else { size },
                        };
                        if method == Method::GET {
                            ctx.sink.record(&ev);
                        }
                        let mut r = (StatusCode::OK, bytes).into_response();
                        let h = r.headers_mut();
                        h.insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static(content_type(&name)),
                        );
                        if is_attachment(&name)
                            && let Ok(v) =
                                HeaderValue::from_str(&format!("attachment; filename=\"{name}\""))
                        {
                            h.insert(header::CONTENT_DISPOSITION, v);
                        }
                        r
                    }
                },
            }
        }
    };
    base_headers(&mut resp);
    resp
}

/// What currently serves the page.
#[derive(Default)]
struct Serving {
    addrs: Vec<SocketAddr>,
    stops: Vec<(watch::Sender<bool>, JoinHandle<()>)>,
    errors: Vec<String>,
}

/// Enrollment page service.
pub struct EnrollPage {
    www: PathBuf,
    state_path: PathBuf,
    log: NdjsonLog,
    clock: Arc<dyn Clock>,
    state: Arc<tokio::sync::RwLock<EnrollPageState>>,
    serving: tokio::sync::Mutex<Serving>,
    mgmt: SocketAddr,
    iface_check: Option<IfaceCheck>,
    isolation: Option<Arc<dyn PageIsolation>>,
}

impl std::fmt::Debug for EnrollPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollPage")
            .field("www", &self.www)
            .field("isolation", &self.isolation)
            .finish()
    }
}

impl EnrollPage {
    /// Creates the service (nothing is served until [`EnrollPage::restore`]
    /// or [`EnrollPage::update`]). `mgmt` is the management API listener
    /// (`[server] listen`), which the page must never share.
    pub fn new(
        www: &Path,
        state_path: &Path,
        log: NdjsonLog,
        clock: Arc<dyn Clock>,
        mgmt: SocketAddr,
    ) -> EnrollPage {
        EnrollPage {
            www: www.to_path_buf(),
            state_path: state_path.to_path_buf(),
            log,
            clock,
            state: Arc::new(tokio::sync::RwLock::new(EnrollPageState::default())),
            serving: tokio::sync::Mutex::new(Serving::default()),
            mgmt,
            iface_check: None,
            isolation: None,
        }
    }

    /// Serves the page from a separate unprivileged, confined process
    /// (production). Without it the listeners run in-process.
    pub fn with_isolation(mut self, isolation: Option<Arc<dyn PageIsolation>>) -> EnrollPage {
        self.isolation = isolation;
        self
    }

    /// Requires every gateway to be assigned to its interface before it
    /// is bound (production; tests bind loopback listeners directly).
    pub fn with_iface_check(mut self, check: IfaceCheck) -> EnrollPage {
        self.iface_check = Some(check);
        self
    }

    fn write_content(&self, files: &[(String, Vec<u8>)]) -> Result<Vec<FileMeta>, GuestdError> {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        let parent = self.www.parent().unwrap_or(Path::new("/"));
        let base = self
            .www
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("enroll");
        let staging = parent.join(format!(".{base}.new"));
        let old = parent.join(format!(".{base}.old"));
        let io = |p: &Path, e: std::io::Error| GuestdError::io(p, e);
        for d in [&staging, &old] {
            if d.exists() {
                std::fs::remove_dir_all(d).map_err(|e| io(d, e))?;
            }
        }
        std::fs::create_dir_all(&staging).map_err(|e| io(&staging, e))?;
        let mut metas = Vec::with_capacity(files.len());
        for (name, bytes) in files {
            let p = staging.join(name);
            std::fs::write(&p, bytes).map_err(|e| io(&p, e))?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| io(&p, e))?;
            metas.push(FileMeta {
                name: name.clone(),
                size: bytes.len() as u64,
                sha256: hex::encode(Sha256::digest(bytes)),
            });
        }
        let index = staging.join("index.html");
        std::fs::write(&index, render_index(&metas)).map_err(|e| io(&index, e))?;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| io(&staging, e))?;
        if self.www.exists() {
            std::fs::rename(&self.www, &old).map_err(|e| io(&self.www, e))?;
        }
        std::fs::rename(&staging, &self.www).map_err(|e| io(&staging, e))?;
        if old.exists() {
            std::fs::remove_dir_all(&old).map_err(|e| io(&old, e))?;
        }
        Ok(metas)
    }

    fn persist(&self, st: &EnrollPageState) -> Result<(), GuestdError> {
        if let Some(d) = self.state_path.parent() {
            std::fs::create_dir_all(d).map_err(|e| GuestdError::io(d, e))?;
        }
        let json =
            serde_json::to_vec_pretty(st).map_err(|e| GuestdError::parse("enroll state", e))?;
        atomic_write(&self.state_path, &json, 0o600)
    }

    async fn stop_listeners(&self) {
        let mut sv = self.serving.lock().await;
        for (stop, task) in sv.stops.drain(..) {
            let _ = stop.send(true);
            let _ = task.await;
        }
        sv.addrs.clear();
        sv.errors.clear();
    }

    /// Binds one listener per address (network name per address) and
    /// serves them, in a confined child process when an isolation adapter
    /// is set.
    pub async fn start_listeners(
        &self,
        addrs: &[(SocketAddr, String)],
    ) -> (Vec<String>, Vec<String>) {
        self.stop_listeners().await;
        let specs: Vec<ListenSpec> = addrs
            .iter()
            .map(|(addr, network)| ListenSpec {
                addr: *addr,
                network: network.clone(),
            })
            .collect();
        if specs.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let mut sv = self.serving.lock().await;
        let mut errors = Vec::new();
        match &self.isolation {
            Some(iso) => match self.spawn_isolated(iso.as_ref(), specs).await {
                Ok((ready, stop, task)) => {
                    sv.addrs = ready.bound.iter().map(|l| l.addr).collect();
                    errors.extend(ready.errors);
                    sv.stops.push((stop, task));
                }
                Err(e) => {
                    tracing::error!(error = %e, "enrollment page server not started");
                    errors.push(format!("isolated server: {e}"));
                }
            },
            None => {
                let (bound, errs) = bind_all(&specs);
                errors.extend(errs);
                let sink: Arc<dyn DownloadSink> = Arc::new(LogSink(self.log.clone()));
                for (sock, l) in bound {
                    let listener = match to_tokio(sock) {
                        Ok(t) => t,
                        Err(e) => {
                            errors.push(format!("{}: {e}", l.addr));
                            continue;
                        }
                    };
                    let ctx = Arc::new(ListenerCtx {
                        www: self.www.clone(),
                        addr: l.addr,
                        network: l.network.clone(),
                        state: self.state.clone(),
                        sink: sink.clone(),
                        clock: self.clock.clone(),
                    });
                    let (tx, rx) = watch::channel(false);
                    let task = tokio::spawn(serve_listener(listener, ctx, rx));
                    tracing::info!(addr = %l.addr, network = %l.network, "enrollment page listening");
                    sv.addrs.push(l.addr);
                    sv.stops.push((tx, task));
                }
            }
        }
        (sv.addrs.iter().map(ToString::to_string).collect(), errors)
    }

    /// Starts the isolated server and logs the downloads it reports.
    async fn spawn_isolated(
        &self,
        iso: &dyn PageIsolation,
        listeners: Vec<ListenSpec>,
    ) -> Result<(ChildReady, watch::Sender<bool>, JoinHandle<()>), String> {
        let spec = {
            let st = self.state.read().await;
            ChildSpec {
                listeners,
                files: st.files.clone(),
                setup: st.setup.clone(),
                disable_at: st.disable_at,
            }
        };
        let IsolatedChild {
            ready,
            mut events,
            stop,
            task: child_task,
        } = iso.spawn(&spec).await?;
        for l in &ready.bound {
            tracing::info!(addr = %l.addr, network = %l.network, "enrollment page listening (isolated)");
        }
        let log = self.log.clone();
        let clock = self.clock.clone();
        let task = tokio::spawn(async move {
            while let Some(line) = events.recv().await {
                match accept_child_event(&line, &spec, clock.now()) {
                    Some(ev) => LogSink(log.clone()).record(&ev),
                    None => tracing::warn!("ignoring malformed enrollment download report"),
                }
            }
            let _ = child_task.await;
        });
        Ok((ready, stop, task))
    }

    /// Addresses currently bound.
    pub async fn listening(&self) -> Vec<SocketAddr> {
        self.serving.lock().await.addrs.clone()
    }

    /// Listener addresses for the state; networks failing
    /// [`check_network`] or the interface check are skipped and reported.
    async fn bind_addrs(&self, st: &EnrollPageState) -> (Vec<(SocketAddr, String)>, Vec<String>) {
        let mut addrs = Vec::new();
        let mut errors = Vec::new();
        for n in &st.networks {
            let mut res = check_network(n, st.port, self.mgmt);
            if res.is_ok()
                && let Some(c) = &self.iface_check
            {
                res = c
                    .verify(&n.interface, n.gateway)
                    .await
                    .map_err(|e| format!("network {}: {e}", n.name));
            }
            match res {
                Ok(()) => addrs.push((SocketAddr::new(n.gateway, st.port), n.name.clone())),
                Err(e) => {
                    tracing::warn!(error = %e, "enrollment page network not served");
                    errors.push(e);
                }
            }
        }
        (addrs, errors)
    }

    async fn activate(&self, st: EnrollPageState) -> Result<EnrollPageStatus, GuestdError> {
        self.persist(&st)?;
        let enabled = st.enabled;
        let (addrs, mut errors) = if st.enabled {
            self.bind_addrs(&st).await
        } else {
            (Vec::new(), Vec::new())
        };
        *self.state.write().await = st;
        if enabled {
            let (_, errs) = self.start_listeners(&addrs).await;
            errors.extend(errs);
        } else {
            self.stop_listeners().await;
        }
        self.serving.lock().await.errors = errors;
        Ok(self.status().await)
    }

    /// Actual bound addresses. A stopped child or expired publication must
    /// never be advertised merely because the last update succeeded.
    pub async fn status(&self) -> EnrollPageStatus {
        let sv = self.serving.lock().await;
        let st = self.state.read().await;
        let enabled = st.enabled && st.disable_at.is_none_or(|t| t > self.clock.now());
        let mut errors = sv.errors.clone();
        let listening: Vec<_> = if !enabled {
            vec![]
        } else if sv.stops.iter().any(|(_, task)| task.is_finished()) {
            errors.push("Enrollment page listener has stopped.".to_owned());
            vec![]
        } else {
            sv.addrs.iter().map(ToString::to_string).collect()
        };
        let setup_ready = !listening.is_empty() && errors.is_empty() && portal::available(&st);
        EnrollPageStatus {
            enabled,
            listening,
            files: st.files.iter().map(|f| f.name.clone()).collect(),
            disable_at: st.disable_at,
            errors,
            setup_ready,
        }
    }

    /// `PUT /v1/enroll-page`.
    pub async fn update(&self, u: &EnrollPageUpdate) -> Result<EnrollPageStatus, GuestdError> {
        u.validate()?;
        for n in &u.networks {
            check_network(n, u.port, self.mgmt).map_err(GuestdError::BadRequest)?;
        }
        if u.files
            .iter()
            .any(|f| matches!(f.name.as_str(), "index.html" | "proxy.pac"))
        {
            return Err(GuestdError::BadRequest(
                "index.html and proxy.pac are generated by guestd".into(),
            ));
        }
        let mut decoded = Vec::with_capacity(u.files.len());
        for f in &u.files {
            decoded.push((f.name.clone(), f.decode_checked()?));
        }
        let metas = self.write_content(&decoded)?;
        let enabled = u.enabled && u.disable_at.is_none_or(|t| t > self.clock.now());
        self.activate(EnrollPageState {
            enabled,
            networks: u.networks.clone(),
            port: u.port,
            files: metas,
            setup: u.setup.clone(),
            disable_at: u.disable_at,
        })
        .await
    }

    /// Restores the persisted state at start.
    pub async fn restore(&self) -> Result<EnrollPageStatus, GuestdError> {
        let st: EnrollPageState = match std::fs::read(&self.state_path) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| GuestdError::parse("enroll state", e))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => EnrollPageState::default(),
            Err(e) => return Err(GuestdError::io(&self.state_path, e)),
        };
        let expired = st.disable_at.is_some_and(|t| t <= self.clock.now());
        self.activate(EnrollPageState {
            enabled: st.enabled && !expired,
            ..st
        })
        .await
    }

    /// Automatic switch-off; returns true if the page was disabled now.
    pub async fn tick(&self) -> Result<bool, GuestdError> {
        let st = self.state.read().await.clone();
        if !st.enabled || st.disable_at.is_none_or(|t| t > self.clock.now()) {
            return Ok(false);
        }
        tracing::info!("enrollment page switched off automatically");
        self.activate(EnrollPageState {
            enabled: false,
            ..st
        })
        .await?;
        Ok(true)
    }

    /// Current state.
    pub async fn state(&self) -> EnrollPageState {
        self.state.read().await.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeRunner};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vop_contracts::guest::EnrollPageFile;

    #[test]
    fn index_is_golden_and_has_no_hash() {
        let files = vec![
            FileMeta {
                name: "vOPNsense-enrollment-1-ab12cd34.zip".into(),
                size: 18_234,
                sha256: "f".repeat(64),
            },
            FileMeta {
                name: "Install-vOPNsenseCA.ps1".into(),
                size: 912,
                sha256: "e".repeat(64),
            },
            FileMeta {
                name: "vOPNsense-CA-1.crt".into(),
                size: 2 * 1024 * 1024,
                sha256: "d".repeat(64),
            },
        ];
        let html = render_index(&files);
        let golden = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/testdata/enroll-index.html"
        );
        if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
            std::fs::write(golden, &html).expect("write golden");
        }
        assert_eq!(html, include_str!("testdata/enroll-index.html"));
        assert!(!html.contains(&"f".repeat(64)) && !html.contains("ffff"));
        assert!(!html.contains("<form") && !html.contains("<script"));
        assert!(html.contains("not trusted until you compare their SHA-256"));
        assert!(html.contains("-ExpectedSha256"));
        assert!(render_index(&[]).contains("No enrollment package"));
        assert_eq!(html_escape("<a&'\">"), "&lt;a&amp;&#39;&quot;&gt;");
        assert_eq!(human_size(10), "10 bytes");
    }

    #[test]
    fn resolution_and_types() {
        let m = vec![FileMeta {
            name: "a.zip".into(),
            size: 1,
            sha256: String::new(),
        }];
        assert_eq!(resolve("/", &m), Target::Redirect);
        assert_eq!(resolve("/enroll", &m), Target::Redirect);
        assert_eq!(resolve("/enroll/", &m), Target::Index);
        assert_eq!(resolve("/enroll/index.html", &m), Target::Index);
        assert_eq!(resolve("/enroll/a.zip", &m), Target::File("a.zip".into()));
        for bad in [
            "/enroll/../etc/passwd",
            "/enroll/b.zip",
            "/a.zip",
            "/enroll/a.zip/",
            "/enroll/%2e%2e/x",
        ] {
            assert_eq!(resolve(bad, &m), Target::NotFound, "{bad}");
        }
        assert_eq!(content_type("x.ZIP"), "application/zip");
        assert_eq!(content_type("x.crt"), "application/x-x509-ca-cert");
        assert_eq!(content_type("x.cer"), "application/pkix-cert");
        assert_eq!(content_type("INSTALL.md"), "text/plain; charset=utf-8");
        assert_eq!(content_type("x.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("SHA256SUMS"), "application/octet-stream");
        assert!(is_attachment("a.ps1") && is_attachment("a.cer") && !is_attachment("INSTALL.md"));
    }

    const MGMT: &str = "10.255.255.2:8443";

    fn net(gw: &str) -> EnrollPageNetwork {
        EnrollPageNetwork {
            name: "LAN".into(),
            interface: "vtnet1".into(),
            gateway: gw.parse().expect("ip"),
        }
    }

    #[test]
    fn gateway_checks() {
        let mgmt: SocketAddr = MGMT.parse().expect("a");
        check_network(&net("192.168.1.1"), 8089, mgmt).expect("ok");
        check_network(&net("fd00:1::1"), 8089, mgmt).expect("ok v6");
        for (gw, what) in [
            ("0.0.0.0", "unspecified"),
            ("::", "unspecified"),
            ("::ffff:0.0.0.0", "unspecified"),
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("::ffff:127.0.0.1", "loopback"),
            ("224.0.0.1", "multicast"),
            ("ff02::1", "multicast"),
            ("255.255.255.255", "broadcast"),
            ("10.255.255.2", "management"),
        ] {
            let e = check_network(&net(gw), 8089, mgmt).expect_err(gw);
            assert!(e.contains(what), "{gw}: {e}");
        }
        assert!(
            check_network(&net("192.168.1.1"), 8443, mgmt)
                .expect_err("port")
                .contains("management API port")
        );
        let mut n = net("192.168.1.1");
        n.interface = "vtnet1;reboot".into();
        assert!(check_network(&n, 8089, mgmt).is_err());
    }

    #[tokio::test]
    async fn update_rejects_wildcard_and_mgmt_gateways() {
        let dir = tempfile::tempdir().expect("tmp");
        let page = EnrollPage::new(
            &dir.path().join("www/enroll"),
            &dir.path().join("state.json"),
            NdjsonLog::new(&dir.path().join("log")),
            Arc::new(FakeClock::at(0)),
            MGMT.parse().expect("a"),
        );
        for gw in ["0.0.0.0", "::", "10.255.255.2", "127.0.0.1"] {
            let mut u = update(true, None);
            u.networks = vec![net(gw)];
            assert!(
                matches!(page.update(&u).await, Err(GuestdError::BadRequest(_))),
                "{gw}"
            );
        }
        assert!(page.listening().await.is_empty());
        assert!(!dir.path().join("state.json").exists(), "nothing persisted");
    }

    #[test]
    fn iface_addr_parsing() {
        let out = "vtnet1: flags=8863<UP> metric 0 mtu 1500\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n\tinet6 fe80::5054:ff:fe00:1%vtnet1 prefixlen 64 scopeid 0x2\n\tinet6 fd00:1::1 prefixlen 64\n\tstatus: active\n";
        let a = parse_iface_addrs(out);
        assert_eq!(a.len(), 3);
        assert!(a.contains(&"192.168.1.1".parse().expect("ip")));
        assert!(a.contains(&"fe80::5054:ff:fe00:1".parse().expect("ip")));
        assert!(a.contains(&"fd00:1::1".parse().expect("ip")));
    }

    #[tokio::test]
    async fn iface_check_gates_binding() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            &["/sbin/ifconfig", "vtnet1"],
            CmdOutput::ok("vtnet1: flags=8863<UP>\n\tinet 192.0.2.1 netmask 0xffffff00\n"),
        );
        runner.on(
            &["/sbin/ifconfig", "vtnet3"],
            CmdOutput::failed(1, "ifconfig: interface vtnet3 does not exist"),
        );
        let check = IfaceCheck::new(runner.clone(), "/sbin/ifconfig");
        assert!(format!("{check:?}").contains("ifconfig"));
        check
            .verify("vtnet1", "192.0.2.1".parse().expect("ip"))
            .await
            .expect("assigned");
        assert!(
            check
                .verify("vtnet1", "192.0.2.9".parse().expect("ip"))
                .await
                .expect_err("other")
                .contains("not assigned")
        );
        assert!(
            check
                .verify("vtnet3", "192.0.2.1".parse().expect("ip"))
                .await
                .expect_err("missing")
                .contains("does not exist")
        );
        assert!(
            check
                .verify("a b", "192.0.2.1".parse().expect("ip"))
                .await
                .is_err()
        );

        let dir = tempfile::tempdir().expect("tmp");
        let page = EnrollPage::new(
            &dir.path().join("www/enroll"),
            &dir.path().join("state.json"),
            NdjsonLog::new(&dir.path().join("log")),
            Arc::new(FakeClock::at(0)),
            MGMT.parse().expect("a"),
        )
        .with_iface_check(check);
        let mut u = update(true, None);
        u.networks = vec![
            net("192.0.2.9"),
            EnrollPageNetwork {
                interface: "vtnet3".into(),
                ..net("192.0.2.1")
            },
        ];
        let st = page.update(&u).await.expect("update");
        assert!(st.listening.is_empty());
        assert_eq!(st.errors.len(), 2, "{:?}", st.errors);
        assert!(st.errors[0].contains("not assigned"));
        // A tampered persisted state is filtered the same way on restore.
        let mut persisted: EnrollPageState =
            serde_json::from_slice(&std::fs::read(dir.path().join("state.json")).expect("r"))
                .expect("json");
        persisted.networks = vec![net("0.0.0.0")];
        std::fs::write(
            dir.path().join("state.json"),
            serde_json::to_vec(&persisted).expect("j"),
        )
        .expect("w");
        let st = page.restore().await.expect("restore");
        assert!(
            st.listening.is_empty() && st.errors[0].contains("unspecified"),
            "{:?}",
            st.errors
        );
    }

    async fn http(addr: SocketAddr, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        s.write_all(req.as_bytes()).await.expect("write");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read");
        String::from_utf8_lossy(&out).into_owned()
    }

    fn update(enabled: bool, disable_at: Option<UtcTimestamp>) -> EnrollPageUpdate {
        EnrollPageUpdate {
            enabled,
            setup: None,
            networks: vec![EnrollPageNetwork {
                name: "LAN".into(),
                interface: "vtnet1".into(),
                gateway: "192.0.2.1".parse::<IpAddr>().expect("ip"),
            }],
            port: 8089,
            files: vec![
                EnrollPageFile::from_bytes(
                    "vOPNsense-CA-1.crt",
                    b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
                ),
                EnrollPageFile::from_bytes("INSTALL.md", b"# Install\n"),
            ],
            disable_at,
        }
    }

    fn guided() -> EnrollPageUpdate {
        let mut req = update(true, Some(UtcTimestamp(40_000)));
        req.setup = Some(EnrollPageSetup {
            active_generation: 1,
            probe_host: "check.example.test".into(),
            explicit_port: Some(3128),
        });
        req.files.extend([
            EnrollPageFile::from_bytes("vOPNsense-CA-1.cer", b"DER"),
            EnrollPageFile::from_bytes("vOPNsense-enrollment-2-deadbeef.zip", b"Next"),
            EnrollPageFile::from_bytes("vOPNsense-enrollment-1-ab12cd34.zip", b"Active"),
        ]);
        req
    }

    #[test]
    fn guide_selects_the_active_issuer_and_never_supplies_its_own_trust_anchor() {
        let req = guided();
        let mut state = EnrollPageState {
            enabled: true,
            setup: req.setup,
            files: req
                .files
                .into_iter()
                .map(|f| FileMeta {
                    name: f.name,
                    size: 128,
                    sha256: "a".repeat(64),
                })
                .collect(),
            ..Default::default()
        };
        let addr: SocketAddr = "[fd00:1::1]:8181".parse().expect("address");
        let html = portal::index(&state, addr);
        for tab in ["Linux", "Windows", "macOS", "iOS", "Android", "Other"] {
            assert!(html.contains(&format!(">{tab}</label>")));
        }
        assert!(html.contains("https://check.example.test/verify"));
        assert!(html.contains("http://[fd00:1::1]:8181/enroll/proxy.pac"));
        assert!(
            html.contains("href=\"vOPNsense-enrollment-1-ab12cd34.zip\" download>Download package")
        );
        assert_eq!(
            html.matches("vOPNsense-enrollment-2-deadbeef.zip").count(),
            2
        );
        assert!(html.contains("vopnsense-aaaaaaaaaaaaaaaa.crt"));
        assert!(!html.contains(&"a".repeat(64)));
        for unexpected in [
            "<script", "<form", "@GEN@", "@PAC@", "@DEST@", "@FILES@", "@PROBE@",
        ] {
            assert!(!html.contains(unexpected), "{unexpected}");
        }
        let setup = state.setup.as_mut().expect("settings");
        let pac = portal::pac(addr.ip(), setup).expect("pac");
        assert!(pac.contains("PROXY [fd00:1::1]:3128") && pac.contains("check.example.test"));
        assert!(!pac.contains("; DIRECT"));
        setup.explicit_port = None;
        assert!(portal::pac(addr.ip(), setup).is_none());
        assert!(!portal::index(&state, addr).contains("proxy.pac"));

        // Bad or pre-upgrade persisted metadata must never be interpolated.
        state.files[2].sha256 = "'; invalid".into();
        assert!(portal::index(&state, addr).contains("vopnsense-ca-1.crt"));
        let setup = state.setup.as_mut().expect("settings");
        setup.explicit_port = Some(3128);
        setup.probe_host = "system.test\" onclick=\"".into();
        assert!(portal::pac(addr.ip(), setup).is_none());
        assert!(!portal::available(&state));
        assert!(!portal::index(&state, addr).contains("onclick"));
        let mut stored = serde_json::to_value(&state).expect("JSON");
        stored.as_object_mut().expect("state").remove("setup");
        let legacy: EnrollPageState = serde_json::from_value(stored).expect("older state");
        assert!(!portal::available(&legacy));
    }

    /// Writer forwarding complete lines to a channel (the child's stdout).
    struct ChanWriter(tokio::sync::mpsc::Sender<String>, Vec<u8>);

    impl Write for ChanWriter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.1.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            let text = String::from_utf8_lossy(&self.1).into_owned();
            self.1.clear();
            for l in text.lines() {
                let _ = self.0.try_send(l.to_owned());
            }
            Ok(())
        }
    }

    /// Runs the confined server body in-process.
    #[derive(Debug)]
    struct InProcess {
        www: PathBuf,
        fail: bool,
        clock: Arc<FakeClock>,
    }

    #[async_trait]
    impl PageIsolation for InProcess {
        async fn spawn(&self, spec: &ChildSpec) -> Result<IsolatedChild, String> {
            if self.fail {
                return Err("cannot start".into());
            }
            let (listeners, errors) = bind_all(&spec.listeners);
            let ready = ChildReady {
                bound: listeners.iter().map(|(_, l)| l.clone()).collect(),
                errors,
            };
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            // A forged report is dropped by guestd.
            let _ = tx
                .send(
                    r#"{"ts":1,"client":"x","network":"LAN","file":"INSTALL.md","size":1}"#.into(),
                )
                .await;
            let sink = Arc::new(LineSink(Mutex::new(ChanWriter(tx, Vec::new()))));
            let (stop, srx) = watch::channel(false);
            let (manifest, www) = (spec.clone(), self.www.clone());
            let clock = self.clock.clone();
            let task = tokio::spawn(async move {
                let _ = serve_confined(listeners, manifest, &www, sink, clock, srx).await;
            });
            Ok(IsolatedChild {
                ready,
                events: rx,
                stop,
                task,
            })
        }
    }

    #[test]
    fn child_events_are_revalidated() {
        let spec = ChildSpec {
            setup: None,
            disable_at: None,
            listeners: vec![ListenSpec {
                addr: "192.0.2.1:8089".parse().expect("a"),
                network: "LAN".into(),
            }],
            files: vec![FileMeta {
                name: "a.crt".into(),
                size: 10,
                sha256: String::new(),
            }],
        };
        let ev = |client: &str, network: &str, file: &str, size: u64| {
            serde_json::to_string(&DownloadEvent {
                ts: UtcTimestamp(1),
                client: client.into(),
                network: network.into(),
                file: file.into(),
                size,
            })
            .expect("json")
        };
        let ok = accept_child_event(
            &ev("::ffff:10.0.0.1", "LAN", "a.crt", 10),
            &spec,
            UtcTimestamp(77),
        )
        .expect("valid");
        assert_eq!(ok.ts, UtcTimestamp(77), "guestd's clock, not the child's");
        for bad in [
            ev("evil", "LAN", "a.crt", 1),
            ev("10.0.0.1", "WAN", "a.crt", 1),
            ev("10.0.0.1", "LAN", "../etc/passwd", 1),
            ev("10.0.0.1", "LAN", "a.crt", 11),
            "{".into(),
            "x".repeat(MAX_EVENT_LINE + 1),
        ] {
            assert!(
                accept_child_event(&bad, &spec, UtcTimestamp(0)).is_none(),
                "{bad}"
            );
        }
        // Too many networks are reported, the first MAX_LISTENERS bound.
        let many: Vec<ListenSpec> = (0..=MAX_LISTENERS)
            .map(|_| ListenSpec {
                addr: "127.0.0.1:0".parse().expect("a"),
                network: "LAN".into(),
            })
            .collect();
        let (bound, errors) = bind_all(&many);
        assert_eq!(bound.len(), MAX_LISTENERS);
        assert!(errors[0].contains("more than"));
        // The log sink tolerates an unwritable log.
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("f"), "").expect("w");
        LogSink(NdjsonLog::new(&dir.path().join("f/x.ndjson"))).record(&ok);
    }

    #[tokio::test]
    async fn isolated_server_serves_and_guestd_logs() {
        let dir = tempfile::tempdir().expect("tmp");
        let www = dir.path().join("www/enroll");
        let log_path = dir.path().join("log/enroll.ndjson");
        let page = EnrollPage::new(
            &www,
            &dir.path().join("state/enroll.json"),
            NdjsonLog::new(&log_path),
            Arc::new(FakeClock::at(9_000)),
            MGMT.parse().expect("a"),
        )
        .with_isolation(Some(Arc::new(InProcess {
            www: www.clone(),
            fail: false,
            clock: Arc::new(FakeClock::at(5)),
        })));
        assert!(format!("{page:?}").contains("InProcess"));
        page.update(&update(false, None)).await.expect("content");
        let (bound, errors) = page
            .start_listeners(&[
                ("127.0.0.1:0".parse().expect("a"), "LAN".into()),
                ("192.0.2.1:8089".parse().expect("a"), "X".into()),
            ])
            .await;
        assert_eq!((bound.len(), errors.len()), (1, 1), "{errors:?}");
        let addr: SocketAddr = bound[0].parse().expect("addr");
        assert_eq!(page.listening().await, vec![addr]);
        let r = http(
            addr,
            "GET /enroll/INSTALL.md HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 200") && r.contains("# Install"),
            "{r}"
        );
        let mut logged = String::new();
        for _ in 0..100 {
            logged = std::fs::read_to_string(&log_path).unwrap_or_default();
            if !logged.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let ev: DownloadEvent =
            serde_json::from_str(logged.lines().next().expect("line")).expect("j");
        assert_eq!(
            (ev.ts, ev.file.as_str()),
            (UtcTimestamp(9_000), "INSTALL.md")
        );
        assert_eq!(logged.lines().count(), 1, "the forged report is dropped");
        page.stop_listeners().await;
        assert!(page.listening().await.is_empty());
        assert_eq!(page.start_listeners(&[]).await, (vec![], vec![]));

        let failing = EnrollPage::new(
            &www,
            &dir.path().join("state/enroll.json"),
            NdjsonLog::new(&log_path),
            Arc::new(FakeClock::at(0)),
            MGMT.parse().expect("a"),
        )
        .with_isolation(Some(Arc::new(InProcess {
            www,
            fail: true,
            clock: Arc::new(FakeClock::at(5)),
        })));
        let (bound, errors) = failing
            .start_listeners(&[("127.0.0.1:0".parse().expect("a"), "LAN".into())])
            .await;
        assert!(bound.is_empty() && errors[0].contains("isolated server"));
    }

    #[tokio::test]
    async fn guided_setup_and_pac_use_the_bound_address_even_with_an_untrusted_host_header() {
        let dir = tempfile::tempdir().expect("tmp");
        let log = dir.path().join("downloads");
        let www = dir.path().join("www");
        let clock = Arc::new(FakeClock::at(1_000));
        let page = EnrollPage::new(
            &www,
            &dir.path().join("state.json"),
            NdjsonLog::new(&log),
            clock.clone(),
            MGMT.parse().expect("address"),
        )
        .with_isolation(Some(Arc::new(InProcess {
            www: www.clone(),
            fail: false,
            clock: clock.clone(),
        })));
        let mut req = guided();
        page.update(&req).await.expect("publish");
        let (bound, errors) = page
            .start_listeners(&[("127.0.0.1:0".parse().expect("listener"), "LAN".into())])
            .await;
        assert!(errors.is_empty());
        let addr: SocketAddr = bound[0].parse().expect("address");
        let status = page.status().await;
        assert!(status.setup_ready && status.errors.is_empty());
        assert_eq!(status.listening, bound);
        let html = http(
            addr,
            "GET /enroll/ HTTP/1.1\r\nHost: forged.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(html.contains(&format!("http://{addr}/enroll/proxy.pac")));
        assert!(!html.contains("forged.test"));
        assert!(html.contains("default-src 'none'"));
        let head = http(
            addr,
            "HEAD /enroll/proxy.pac HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 200") && head.ends_with("\r\n\r\n"));
        assert!(head.contains("application/x-ns-proxy-autoconfig"));
        let pac = http(
            addr,
            "GET /enroll/proxy.pac HTTP/1.1\r\nHost: forged.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(pac.contains("PROXY 127.0.0.1:3128"));
        assert!(!pac.contains("forged.test"));
        page.stop_listeners().await;
        let downloads = std::fs::read_to_string(log).expect("logged PAC");
        assert_eq!(downloads.lines().count(), 1);
        assert!(downloads.contains("proxy.pac"));
        assert!(!page.status().await.setup_ready);
        assert_eq!(page.state().await.setup, req.setup);
        req.files
            .push(EnrollPageFile::from_bytes("proxy.pac", b"invalid"));
        assert!(matches!(
            page.update(&req).await,
            Err(GuestdError::BadRequest(_))
        ));
        req.files.pop();
        req.setup.as_mut().expect("setup").explicit_port = None;
        page.update(&req).await.expect("disable PAC");
        let (bound, _) = page
            .start_listeners(&[("127.0.0.1:0".parse().expect("listener"), "LAN".into())])
            .await;
        let pac = http(
            bound[0].parse().expect("address"),
            "GET /enroll/proxy.pac HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(pac.starts_with("HTTP/1.1 404"));
        clock.set(40_000);
        let expired = page.status().await;
        assert!(!expired.enabled && !expired.setup_ready && expired.listening.is_empty());
        let closed = http(
            bound[0].parse().expect("address"),
            "GET /enroll/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(closed.starts_with("HTTP/1.1 404"));
        assert!(page.tick().await.expect("automatic switch off"));
    }

    #[tokio::test]
    async fn serves_files_logs_downloads_and_auto_disables() {
        let dir = tempfile::tempdir().expect("tmp");
        let www = dir.path().join("www/enroll");
        let clock = Arc::new(FakeClock::at(1_000));
        let log = NdjsonLog::new(&dir.path().join("log/enroll.ndjson"));
        let page = EnrollPage::new(
            &www,
            &dir.path().join("state/enroll.json"),
            log,
            clock.clone(),
            MGMT.parse().expect("a"),
        );
        // Content written, but listeners are bound on port 0 for the test.
        let mut u = update(true, Some(UtcTimestamp(100_000)));
        let st = page.update(&u).await;
        // Port 8089 may be unavailable on the test host; either way the
        // content is in place.
        assert!(st.is_ok());
        assert!(www.join("index.html").exists() && www.join("INSTALL.md").exists());
        let (bound, errors) = page
            .start_listeners(&[("127.0.0.1:0".parse().expect("a"), "LAN".into())])
            .await;
        assert!(errors.is_empty());
        let addr: SocketAddr = bound[0].parse().expect("addr");
        assert_eq!(page.listening().await, vec![addr]);

        let r = http(
            addr,
            "GET /enroll/vOPNsense-CA-1.crt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(
            r.to_ascii_lowercase()
                .contains("content-disposition: attachment; filename=\"vopnsense-ca-1.crt\"")
        );
        assert!(
            r.to_ascii_lowercase()
                .contains("x-content-type-options: nosniff")
        );
        assert!(r.contains("BEGIN CERTIFICATE"));
        let r = http(
            addr,
            "GET /enroll/INSTALL.md HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 200")
                && !r.to_ascii_lowercase().contains("content-disposition")
        );
        let r = http(
            addr,
            "HEAD /enroll/INSTALL.md HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"));
        let r = http(
            addr,
            "GET /enroll/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.contains("vOPNsense client enrollment"));
        let r = http(
            addr,
            "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 301") && r.to_ascii_lowercase().contains("location: /enroll/")
        );
        let r = http(
            addr,
            "GET /enroll/../state/enroll.json HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 404"), "{r}");
        let r = http(addr, "POST /enroll/INSTALL.md HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 405"));
        // A file removed behind the manifest's back is not found.
        std::fs::remove_file(www.join("INSTALL.md")).expect("rm");
        let r = http(
            addr,
            "GET /enroll/INSTALL.md HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 404"));
        let logged = std::fs::read_to_string(dir.path().join("log/enroll.ndjson")).expect("log");
        let ev: DownloadEvent =
            serde_json::from_str(logged.lines().next().expect("line")).expect("json");
        assert_eq!(
            (ev.client.as_str(), ev.network.as_str(), ev.file.as_str()),
            ("127.0.0.1", "LAN", "vOPNsense-CA-1.crt")
        );
        assert_eq!(
            logged.lines().count(),
            2,
            "HEAD and failures are not downloads"
        );

        // Auto switch-off.
        assert!(!page.tick().await.expect("tick"));
        clock.set(200_000);
        assert!(page.tick().await.expect("tick"));
        assert!(page.listening().await.is_empty());
        assert!(!page.state().await.enabled);
        // Restore keeps it off (expired) but restores the manifest.
        let page2 = EnrollPage::new(
            &www,
            &dir.path().join("state/enroll.json"),
            NdjsonLog::new(&dir.path().join("l2")),
            clock.clone(),
            MGMT.parse().expect("a"),
        );
        let st = page2.restore().await.expect("restore");
        assert!(!st.enabled && st.files.len() == 2);
        // Disabled updates stop serving and reject generated names / keys.
        u.enabled = false;
        u.networks.clear();
        assert!(!page.update(&u).await.expect("off").enabled);
        u.files.push(EnrollPageFile::from_bytes("index.html", b"x"));
        assert!(matches!(
            page.update(&u).await,
            Err(GuestdError::BadRequest(_))
        ));
        u.files.pop();
        u.files.push(EnrollPageFile::from_bytes(
            "k.pem",
            b"-----BEGIN PRIVATE KEY-----",
        ));
        assert!(matches!(
            page.update(&u).await,
            Err(GuestdError::Contract(_))
        ));
        // A disabled page answers 404 even on a running listener.
        let (bound, _) = page
            .start_listeners(&[("127.0.0.1:0".parse().expect("a"), "LAN".into())])
            .await;
        let r = http(
            bound[0].parse().expect("a"),
            "GET /enroll/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 404"));
        // Binding a foreign address fails and is reported.
        let (_, errors) = page
            .start_listeners(&[("192.0.2.1:8089".parse().expect("a"), "X".into())])
            .await;
        assert_eq!(errors.len(), 1);
        assert!(format!("{page:?}").contains("www"));
        // Corrupt state file.
        std::fs::write(dir.path().join("state/enroll.json"), "{").expect("w");
        assert!(page2.restore().await.is_err());
    }
}
