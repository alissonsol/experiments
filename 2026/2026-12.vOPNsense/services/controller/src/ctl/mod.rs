//! Requirements: GUI-002, APP-004, APP-005, DAT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42eb3016-d3c0-4ffb-9d2a-b6a2282221f5
//!
//! `vopnsensectl`: the command-line client of the controller (design 7.1,
//! 20.1) used by the operator, `run.sh` and the `scripts/ops/` wrappers.
//! Every command talks to the controller over its Unix socket; only
//! `host check` also works without a controller (local, read-only
//! discovery). Side effects outside the API (starting a setup-mode
//! controller, opening the GUIs, `certutil`, prompts) go through
//! [`CtlSys`] ([`crate::sys::ctl`] in production).
//!
//! Exit codes: 0 success, 10 waiting for an approval, 64 usage,
//! 69 controller unreachable or feature unavailable, 70 failure, 75 busy /
//! temporary, 77 not authorized, 78 configuration.

pub mod client;

use clap::{Args as ClapArgs, Parser, Subcommand};
use client::{Client, ClientError, Reply};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vop_contracts::api::{OperationAccepted, paths};
use vop_domain::ids::OperationId;
use vop_domain::operation::Operation;

/// Exit codes.
pub mod exit {
    /// Success.
    pub const OK: i32 = 0;
    /// The request waits for a separate approval (printed with its id).
    pub const APPROVAL_PENDING: i32 = 10;
    /// Usage error.
    pub const USAGE: i32 = 64;
    /// Controller unreachable or feature unavailable.
    pub const UNAVAILABLE: i32 = 69;
    /// Failure.
    pub const FAILURE: i32 = 70;
    /// Busy or temporary failure.
    pub const TEMPFAIL: i32 = 75;
    /// Not authorized.
    pub const NOPERM: i32 = 77;
    /// Configuration error.
    pub const CONFIG: i32 = 78;
}

/// Nickname of the admin CA in NSS databases.
pub const NSS_NICKNAME: &str = "vOPNsense Local Admin CA";

/// Command line.
#[derive(Debug, Clone, Parser, PartialEq, Eq)]
#[command(name = "vopnsensectl", version, about = "vOPNsense controller client")]
pub struct Cli {
    /// Command.
    #[command(subcommand)]
    pub command: Command,
}

/// Commands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Controller state and capability health.
    Status {
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Prints a one-time browser login URL (valid 60 s).
    LoginUrl,
    /// Trusts the local admin CA in the user's NSS databases (browsers).
    TrustAdminCert {
        /// Print the commands without running them.
        #[arg(long)]
        dry_run: bool,
    },
    /// Attention items.
    #[command(subcommand)]
    Attention(AttentionCmd),
    /// Approval requests.
    #[command(subcommand)]
    Approvals(ApprovalsCmd),
    /// Operations.
    #[command(subcommand)]
    Operations(OperationsCmd),
    /// Host checks and prerequisites.
    #[command(subcommand)]
    Host(HostCmd),
    /// Backups.
    #[command(subcommand)]
    Backup(BackupCmd),
    /// Updates.
    #[command(subcommand)]
    Updates(UpdatesCmd),
    /// Creates a diagnostics bundle.
    Diagnostics {
        /// Where to copy the bundle.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Host network.
    #[command(subcommand)]
    Network(NetworkCmd),
    /// Opens the GUIs (starting a setup-mode controller if none runs).
    OpenGui(OpenGuiArgs),
}

/// `attention` subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum AttentionCmd {
    /// Unacknowledged items.
    List,
    /// Acknowledges one item.
    Ack {
        /// Item id.
        id: String,
    },
    /// Acknowledges every item.
    AckAll,
}

/// `approvals` subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum ApprovalsCmd {
    /// Pending approvals.
    List,
    /// Approves a request.
    Approve {
        /// Approval id.
        id: String,
        /// Typed confirmation for disruptive approvals (`APPROVE`).
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Denies a request.
    Deny {
        /// Approval id.
        id: String,
    },
}

/// `operations` subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum OperationsCmd {
    /// Recent operations.
    List,
    /// Follows an operation until it ends.
    Watch {
        /// Operation id.
        id: String,
    },
}

/// `host` subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum HostCmd {
    /// Host compatibility and prerequisites (works without a controller).
    Check {
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Installs missing prerequisites (through the controller and polkit).
    InstallPrereqs,
}

/// `backup` subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum BackupCmd {
    /// Creates a backup.
    Create {
        /// Where to copy the backup file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Include the inspection CA key (asks for a passphrase).
        #[arg(long)]
        include_ca_key: bool,
    },
    /// Restores a backup (asks for the passphrase of an encrypted backup
    /// and the typed confirmation `RESTORE`, or `RESTORE AND CHANGE CA
    /// IDENTITY` when the backup holds another inspection CA).
    Restore {
        /// Backup file; its stem is the backup id. A file the controller
        /// does not have yet (a copy kept off the host) is uploaded first.
        file: PathBuf,
        /// Keep the active inspection CA (no CA identity change).
        #[arg(long)]
        keep_ca: bool,
    },
}

/// `updates` subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum UpdatesCmd {
    /// Checks for updates (installs nothing).
    Check {
        /// Wait for the result.
        #[arg(long)]
        wait: bool,
    },
}

/// `network` subcommands.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
pub enum NetworkCmd {
    /// Deactivates vOPNsense and restores the captured host network.
    DeactivateRestore,
}

/// `open-gui` options.
#[derive(Debug, Clone, ClapArgs, PartialEq, Eq)]
pub struct OpenGuiArgs {
    /// Only the native GUI.
    #[arg(long, conflicts_with = "browser")]
    pub native: bool,
    /// Only the browser GUI.
    #[arg(long)]
    pub browser: bool,
}

/// Process environment relevant to the client.
#[derive(Debug, Clone, Default)]
pub struct CtlEnv {
    /// `VOPNSENSE_API_SOCK`.
    pub api_sock: Option<String>,
    /// Installed API socket path.
    pub installed_socket: PathBuf,
    /// Install pointer (service installed when present).
    pub install_toml: PathBuf,
    /// `VOPNSENSE_RELEASE_DIR` (or the directory above this binary).
    pub release_dir: Option<PathBuf>,
    /// `$HOME`.
    pub home: Option<PathBuf>,
    /// `$XDG_RUNTIME_DIR` (private per-user directory; holds the 0600
    /// browser launch page so the login token never appears in an argv).
    pub runtime_dir: Option<PathBuf>,
    /// A graphical session is available.
    pub graphical: bool,
    /// Per-request timeout.
    pub timeout: Duration,
    /// Poll interval for watched operations and controller start.
    pub poll: Duration,
    /// How long to wait for a started setup controller.
    pub start_wait: Duration,
}

/// Side effects of the client.
pub trait CtlSys: Send + Sync {
    /// Starts `program` detached from this process (setup controller,
    /// native GUI).
    fn spawn_detached(&self, program: &Path, args: &[String]) -> std::io::Result<()>;
    /// Runs a fixed-argv command and returns its exit status and output.
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<(i32, String)>;
    /// Reads one line from the operator (prompt on stderr).
    fn read_line(&self, prompt: &str) -> std::io::Result<String>;
    /// Reads a secret line from the operator without echoing it.
    fn read_secret(&self, prompt: &str) -> std::io::Result<String> {
        self.read_line(prompt)
    }
    /// Local read-only host check (no controller).
    fn local_host_check(&self) -> Result<Value, String>;
}

/// Output streams.
pub struct Io<'a> {
    /// Standard output.
    pub out: &'a mut dyn Write,
    /// Standard error.
    pub err: &'a mut dyn Write,
}

fn emit(w: &mut dyn Write, text: &str) {
    let _ = writeln!(w, "{text}");
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

/// `warning: [subject: ]message; remedy` for every `advisories[]` entry of
/// level `warning` in a host check result (the controller's prerequisite
/// report or the local check; both carry `advisories`). Advisories never
/// change the exit code.
fn advisory_warnings(v: &Value) -> Vec<String> {
    let s = |a: &Value, k: &str| a.get(k).and_then(Value::as_str).map(str::to_owned);
    v.get("advisories")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|a| a.get("level").and_then(Value::as_str) == Some("warning"))
        .map(|a| {
            let mut line = String::from("warning: ");
            if let Some(subject) = s(a, "subject") {
                line.push_str(&subject);
                line.push_str(": ");
            }
            line.push_str(&s(a, "message").unwrap_or_default());
            if let Some(r) = s(a, "remedy") {
                line.push_str("; ");
                line.push_str(&r);
            }
            line
        })
        .collect()
}

/// Exit code for an HTTP error status.
pub fn code_for_status(status: u16) -> i32 {
    match status {
        200..=299 => exit::OK,
        401 | 403 => exit::NOPERM,
        409 | 503 | 504 => exit::TEMPFAIL,
        400 | 422 => exit::USAGE,
        501 => exit::UNAVAILABLE,
        _ => exit::FAILURE,
    }
}

fn client_error(io: &mut Io<'_>, e: &ClientError) -> i32 {
    emit(io.err, &format!("vopnsensectl: {e}"));
    match e {
        ClientError::Unreachable { .. } | ClientError::Timeout(_) => exit::UNAVAILABLE,
        ClientError::Protocol(_) => exit::FAILURE,
    }
}

/// Runs one API call and reports errors; `Ok(reply)` only for 2xx.
async fn call(
    c: &Client,
    io: &mut Io<'_>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<Reply, i32> {
    checked_reply(
        io,
        method,
        path,
        c.request(method, path, body.as_ref()).await,
    )
}

fn checked_reply(
    io: &mut Io<'_>,
    method: &str,
    path: &str,
    reply: Result<Reply, ClientError>,
) -> Result<Reply, i32> {
    match reply {
        Ok(r) if r.ok() => Ok(r),
        Ok(r) => {
            emit(
                io.err,
                &format!(
                    "vopnsensectl: {method} {path}: HTTP {}: {}",
                    r.status,
                    r.message()
                ),
            );
            Err(code_for_status(r.status))
        }
        Err(e) => Err(client_error(io, &e)),
    }
}

async fn watch(c: &Client, env: &CtlEnv, io: &mut Io<'_>, id: OperationId) -> i32 {
    let path = format!("/operations/{id}");
    let mut last = String::new();
    let mut retries = 0;
    loop {
        // Only retry status reads. Losing the socket during a network
        // change says nothing about the outcome of the accepted operation.
        let reply = c.request("GET", &path, None).await;
        let transient = match &reply {
            Ok(r) => matches!(r.status, 408 | 429 | 500 | 502 | 503 | 504),
            Err(_) => true,
        };
        if transient && retries < 2 {
            retries += 1;
            emit(
                io.err,
                &format!(
                    "Status of operation {id} unavailable. Retrying the status check ({retries}/2)."
                ),
            );
            tokio::time::sleep(env.poll).await;
            continue;
        }
        let r = match checked_reply(io, "GET", &path, reply) {
            Ok(r) => r,
            Err(code) => {
                if transient {
                    emit(
                        io.err,
                        &format!(
                            "The operation may still be running. Check with `vopnsensectl operations watch {id}`."
                        ),
                    );
                }
                return code;
            }
        };
        retries = 0;
        let state = r.json["state"].as_str().unwrap_or_default().to_owned();
        let op = match serde_json::from_value::<Operation>(r.json) {
            Ok(op) if op.id == id && op.progress_pct <= 100 => op,
            _ => {
                emit(
                    io.err,
                    &format!(
                        "Invalid status for operation {id}. Check `vopnsensectl operations list` before trying again."
                    ),
                );
                return exit::FAILURE;
            }
        };
        let line = format!(
            "{} {}% {}",
            state,
            op.progress_pct,
            op.message.as_deref().unwrap_or("")
        );
        if line != last {
            emit(io.out, &line);
            last = line;
        }
        if op.state.is_terminal() {
            if op.kind == crate::ops::RESTORE_NETWORK {
                for step in op.steps {
                    if let Some(note) = step.message {
                        emit(io.out, &format!("{} — {note}", step.name));
                    }
                }
            }
            return if op.state.is_failure() {
                exit::FAILURE
            } else {
                exit::OK
            };
        }
        tokio::time::sleep(env.poll).await;
    }
}

async fn accepted_then_watch(
    c: &Client,
    env: &CtlEnv,
    io: &mut Io<'_>,
    r: Reply,
    wait: bool,
) -> i32 {
    let Ok(OperationAccepted { operation_id: id }) = serde_json::from_value(r.json) else {
        emit(
            io.err,
            "The controller did not return a valid operation ID. Check `vopnsensectl operations list` before trying again.",
        );
        return exit::FAILURE;
    };
    emit(io.out, &format!("operation {id}"));
    if wait {
        watch(c, env, io, id).await
    } else {
        exit::OK
    }
}

fn summarize_state(state: &Value, caps: &Value) -> String {
    let mut s = format!("state: {}", state["state"].as_str().unwrap_or("unknown"));
    if let Some(reason) = state["reason"].as_str().filter(|r| !r.is_empty()) {
        s.push_str(&format!(" ({reason})"));
    }
    if let Some(list) = caps["capabilities"].as_array() {
        for c in list {
            s.push_str(&format!(
                "\n  {:<16} {}",
                c["id"].as_str().unwrap_or("?"),
                c["status"].as_str().unwrap_or("?")
            ));
        }
    }
    s
}

/// NSS databases of the user: `~/.pki/nssdb` and every Firefox profile
/// with a `cert9.db`.
pub fn nss_databases(home: &Path) -> Vec<PathBuf> {
    let mut out = vec![home.join(".pki/nssdb")];
    for base in [".mozilla/firefox", "snap/firefox/common/.mozilla/firefox"] {
        if let Ok(entries) = std::fs::read_dir(home.join(base)) {
            let mut profiles: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.join("cert9.db").is_file())
                .collect();
            profiles.sort();
            out.extend(profiles);
        }
    }
    out
}

async fn trust_admin_cert(
    c: &Client,
    env: &CtlEnv,
    sys: &dyn CtlSys,
    io: &mut Io<'_>,
    dry_run: bool,
) -> i32 {
    let r = match call(c, io, "GET", crate::api::SESSION_ADMIN_CA, None).await {
        Ok(r) => r,
        Err(code) => return code,
    };
    let Some(pem) = r.json["pem"].as_str() else {
        emit(
            io.err,
            "vopnsensectl: the controller returned no certificate",
        );
        return exit::FAILURE;
    };
    let Some(home) = env.home.clone() else {
        emit(io.err, "vopnsensectl: HOME is not set");
        return exit::CONFIG;
    };
    let cert_dir = home.join(".cache/vopnsense");
    let cert_path = cert_dir.join("admin-ca.crt");
    emit(
        io.out,
        &format!(
            "admin CA fingerprint (SHA-256): {}",
            r.json["fingerprint_sha256"].as_str().unwrap_or("?")
        ),
    );
    if !dry_run
        && let Err(e) =
            std::fs::create_dir_all(&cert_dir).and_then(|()| std::fs::write(&cert_path, pem))
    {
        emit(
            io.err,
            &format!("vopnsensectl: {}: {e}", cert_path.display()),
        );
        return exit::FAILURE;
    }
    let mut code = exit::OK;
    for db in nss_databases(&home) {
        let args = vec![
            "-A".to_owned(),
            "-d".to_owned(),
            format!("sql:{}", db.display()),
            "-n".to_owned(),
            NSS_NICKNAME.to_owned(),
            "-t".to_owned(),
            "C,,".to_owned(),
            "-i".to_owned(),
            cert_path.display().to_string(),
        ];
        if dry_run {
            emit(io.out, &format!("certutil {}", args.join(" ")));
            continue;
        }
        if let Err(e) = std::fs::create_dir_all(&db) {
            emit(io.err, &format!("vopnsensectl: {}: {e}", db.display()));
            code = exit::FAILURE;
            continue;
        }
        match sys.run("certutil", &args) {
            Ok((0, _)) => emit(io.out, &format!("trusted in {}", db.display())),
            Ok((status, output)) => {
                emit(
                    io.err,
                    &format!(
                        "certutil failed for {} ({status}): {}",
                        db.display(),
                        output.trim()
                    ),
                );
                code = exit::FAILURE;
            }
            Err(e) => {
                emit(
                    io.err,
                    &format!("vopnsensectl: certutil unavailable ({e}); install libnss3-tools"),
                );
                return exit::UNAVAILABLE;
            }
        }
    }
    code
}

fn installed(env: &CtlEnv) -> bool {
    installed_with(env, Path::try_exists)
}

fn installed_with(env: &CtlEnv, exists: impl Fn(&Path) -> std::io::Result<bool>) -> bool {
    if exists(&env.installed_socket).unwrap_or(false) {
        return true;
    }
    match exists(&env.install_toml) {
        Ok(found) => found,
        // Ordinary operators cannot traverse /etc/vopnsense (0750). When
        // the service is stopped its runtime socket is also absent.
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && env.install_toml == vop_storage::bootstrap::InstallToml::default_path()
                && env.installed_socket == client::installed_socket()
                && env
                    .api_sock
                    .as_deref()
                    .is_none_or(|s| s.is_empty() || Path::new(s) == client::installed_socket()) =>
        {
            [
                "/opt/vopnsense/current",
                "/etc/systemd/system/vopnsensed.service",
            ]
            .iter()
            .any(|path| exists(Path::new(path)).unwrap_or(false))
        }
        Err(_) => false,
    }
}

async fn ensure_controller(
    c: &Client,
    env: &CtlEnv,
    sys: &dyn CtlSys,
    io: &mut Io<'_>,
) -> Result<(), i32> {
    match c.request("GET", paths::STATE, None).await {
        Ok(_) => return Ok(()),
        Err(e) if installed(env) => {
            emit(
                io.err,
                &format!("vopnsensectl: controller unresponsive ({e})"),
            );
            emit(
                io.err,
                "Check `systemctl status vopnsensed`. If stopped, run `sudo systemctl start vopnsensed` and retry open-gui. A second controller is never started.",
            );
            return Err(exit::UNAVAILABLE);
        }
        Err(_) => {}
    }
    let Some(release) = env.release_dir.clone() else {
        emit(
            io.err,
            "vopnsensectl: no controller runs and VOPNSENSE_RELEASE_DIR is not set",
        );
        return Err(exit::CONFIG);
    };
    let daemon = release.join("bin/vopnsensed");
    emit(io.out, "starting a setup-mode controller for this session");
    let mut args = vec!["--setup".to_owned()];
    if env.api_sock.is_some() {
        args.push("--api-socket".to_owned());
        args.push(c.endpoint().to_string());
    }
    if let Err(e) = sys.spawn_detached(&daemon, &args) {
        emit(
            io.err,
            &format!("vopnsensectl: cannot start {}: {e}", daemon.display()),
        );
        return Err(exit::UNAVAILABLE);
    }
    let deadline = tokio::time::Instant::now() + env.start_wait;
    while tokio::time::Instant::now() < deadline {
        if c.request("GET", paths::STATE, None).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(env.poll).await;
    }
    emit(
        io.err,
        "vopnsensectl: the setup-mode controller did not come up",
    );
    Err(exit::UNAVAILABLE)
}

async fn open_gui(
    c: &Client,
    env: &CtlEnv,
    sys: &dyn CtlSys,
    io: &mut Io<'_>,
    a: &OpenGuiArgs,
) -> i32 {
    if let Err(code) = ensure_controller(c, env, sys, io).await {
        return code;
    }
    let want_native = a.native || (!a.browser && env.graphical);
    let want_browser = a.browser || !a.native;
    let mut code = exit::OK;
    if want_native {
        let native = env
            .release_dir
            .as_ref()
            .map(|r| r.join("bin/vopnsense-native"));
        match native {
            Some(p) if p.is_file() => {
                if let Err(e) = sys.spawn_detached(&p, &[]) {
                    emit(
                        io.err,
                        &format!("vopnsensectl: cannot start the native GUI: {e}"),
                    );
                    code = exit::FAILURE;
                }
            }
            _ => emit(
                io.err,
                "the native GUI is not part of this build; use the browser GUI",
            ),
        }
    }
    if want_browser {
        let r = match call(c, io, "POST", crate::api::SESSION_LOGIN_TOKEN, None).await {
            Ok(r) => r,
            Err(e) => return e,
        };
        let url = r.json["url"].as_str().unwrap_or_default().to_owned();
        if !env.graphical
            && let Ok(s) = c.request("GET", paths::STATE, None).await
        {
            emit(io.out, &summarize_state(&s.json, &Value::Null));
        }
        emit(
            io.out,
            &format!("Browser login (valid 60 s, single use): {url}"),
        );
        if let Some(fp) = r.json["admin_cert_fp_sha256"].as_str() {
            emit(io.out, &format!("Expected certificate fingerprint: {fp}"));
        }
        if env.graphical {
            let snap = default_browser_is_snap(sys);
            let opened = match launch_dir(env, snap).and_then(|dir| launch_page(&dir, &url)) {
                Ok(page) => matches!(
                    sys.run("xdg-open", &[page.display().to_string()]),
                    Ok((0, _))
                ),
                Err(e) => {
                    emit(
                        io.err,
                        &format!("vopnsensectl: cannot write the browser launch page: {e}"),
                    );
                    false
                }
            };
            if !opened {
                emit(
                    io.err,
                    "could not open a browser; open the URL above manually",
                );
            }
        }
    }
    code
}

/// File name of the browser launch page in `$XDG_RUNTIME_DIR`.
pub const LAUNCH_PAGE: &str = "vopnsense-login.html";

fn html_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

/// The launch page: redirects the browser to the login URL. The single-use
/// token is only in this file, never in an argv that other local users
/// could read from `/proc/<pid>/cmdline` (APP-003).
pub fn launch_page_html(url: &str) -> String {
    let u = html_escape(url);
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\
         <meta name=\"referrer\" content=\"no-referrer\">\
         <meta http-equiv=\"refresh\" content=\"0;url={u}\">\
         <title>vOPNsense login</title></head>\
         <body><p><a href=\"{u}\">Continue to the vOPNsense GUI</a></p></body></html>\n"
    )
}

/// Private launch-page directory under `$HOME` for snap-confined browsers.
/// Strictly confined snaps (Firefox and Chromium on stock Ubuntu) can read
/// only non-hidden files in the home directory, not `$XDG_RUNTIME_DIR`.
pub const SNAP_LAUNCH_DIR: &str = "vOPNsense-login";

/// True when the desktop's default web browser is a snap. Snap desktop
/// file ids have the form `<snap>_<app>.desktop` (e.g.
/// `firefox_firefox.desktop`); deb-packaged browsers do not contain `_`.
fn default_browser_is_snap(sys: &dyn CtlSys) -> bool {
    match sys.run(
        "xdg-settings",
        &["get".to_owned(), "default-web-browser".to_owned()],
    ) {
        Ok((0, out)) => is_snap_desktop_id(out.trim()),
        _ => false,
    }
}

/// Matches `<snap>_<app>.desktop`.
pub fn is_snap_desktop_id(id: &str) -> bool {
    id.strip_suffix(".desktop")
        .and_then(|stem| stem.split_once('_'))
        .is_some_and(|(snap, app)| {
            let ok = |s: &str| {
                !s.is_empty()
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            };
            ok(snap) && ok(app)
        })
}

/// The private directory for the launch page: `$XDG_RUNTIME_DIR`, or, for a
/// snap browser, a 0700 `~/vOPNsense-login` directory the browser can read.
fn launch_dir(env: &CtlEnv, snap: bool) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if !snap {
        return env.runtime_dir.clone().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "XDG_RUNTIME_DIR is not set")
        });
    }
    let home = env
        .home
        .as_ref()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "HOME is not set"))?;
    let dir = home.join(SNAP_LAUNCH_DIR);
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // Never follow a planted link or use a directory others can read.
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != nix::unistd::getuid().as_raw()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} must be a directory owned by you with mode 0700",
                dir.display()
            ),
        ));
    }
    Ok(dir)
}

/// Writes the launch page for `url` as a fresh 0600 file in the private
/// directory `dir` and returns its path.
fn launch_page(dir: &Path, url: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join(LAUNCH_PAGE);
    // A fresh file: never write through an existing file or link.
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&path)?;
    f.write_all(launch_page_html(url).as_bytes())?;
    f.sync_all()?;
    Ok(path)
}

fn confirm(sys: &dyn CtlSys, io: &mut Io<'_>, phrase: &str, what: &str) -> Result<String, i32> {
    match sys.read_line(&format!("{what}\nType {phrase} to continue: ")) {
        Ok(typed) if typed.trim() == phrase => Ok(typed.trim().to_owned()),
        Ok(_) => {
            emit(
                io.err,
                "vopnsensectl: confirmation mismatch; nothing was changed",
            );
            Err(exit::USAGE)
        }
        Err(e) => {
            emit(
                io.err,
                &format!("vopnsensectl: no confirmation ({e}); nothing was changed"),
            );
            Err(exit::USAGE)
        }
    }
}

/// Writes downloaded bytes to `out` (mode 0600, replacing the file).
fn write_private(io: &mut Io<'_>, out: &Path, bytes: &[u8]) -> i32 {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let r = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(out)
        .and_then(|mut f| {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            f.write_all(bytes)?;
            f.sync_all()
        });
    match r {
        Ok(()) => {
            emit(io.out, &format!("written to {}", out.display()));
            exit::OK
        }
        Err(e) => {
            emit(
                io.err,
                &format!("vopnsensectl: writing {}: {e}", out.display()),
            );
            exit::FAILURE
        }
    }
}

/// Downloads `path` over the API into `out`.
async fn download(c: &Client, io: &mut Io<'_>, path: &str, out: &Path) -> i32 {
    match call(c, io, "GET", path, None).await {
        Ok(r) => write_private(io, out, &r.raw),
        Err(e) => e,
    }
}

async fn backup_create(
    c: &Client,
    env: &CtlEnv,
    sys: &dyn CtlSys,
    io: &mut Io<'_>,
    output: Option<&Path>,
    ca_key: bool,
) -> i32 {
    let passphrase = if ca_key {
        match sys.read_secret("Passphrase protecting the secrets and the inspection CA key: ") {
            Ok(p) if !p.trim().is_empty() => Some(p.trim().to_owned()),
            _ => {
                emit(
                    io.err,
                    "vopnsensectl: a passphrase is required with --include-ca-key",
                );
                return exit::USAGE;
            }
        }
    } else {
        None
    };
    let r = match call(
        c,
        io,
        "POST",
        paths::BACKUPS,
        Some(json!({"passphrase": passphrase, "note": null})),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return e,
    };
    let code = accepted_then_watch(c, env, io, r, true).await;
    if code != exit::OK {
        return code;
    }
    let list = match call(c, io, "GET", paths::BACKUPS, None).await {
        Ok(l) => l,
        Err(e) => return e,
    };
    let newest = list.json["backups"]
        .as_array()
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null);
    emit(io.out, &pretty(&newest));
    if let Some(out) = output {
        let Some(id) = newest["id"].as_str() else {
            emit(
                io.err,
                "vopnsensectl: the controller did not report the backup",
            );
            return exit::FAILURE;
        };
        return download(c, io, &format!("/backups/{id}/download"), out).await;
    }
    exit::OK
}

/// Whether backup `id` is encrypted (`None`: unknown).
async fn backup_encrypted(c: &Client, id: &str) -> Option<bool> {
    let r = c.request("GET", paths::BACKUPS, None).await.ok()?;
    if !r.ok() {
        return None;
    }
    r.json["backups"]
        .as_array()?
        .iter()
        .find(|b| b["id"].as_str() == Some(id))
        .map(|b| b["encrypted"].as_bool().unwrap_or(false))
}

/// Upload throughput assumed for the import timeout (a Unix socket is far
/// faster; the margin covers the controller's checks on a busy host).
const UPLOAD_BYTES_PER_SEC: u64 = 20 << 20;
/// Fixed part of the import timeout.
const UPLOAD_BASE: Duration = Duration::from_secs(60);

/// Timeout of uploading `len` bytes: at least `base` (the per-request
/// timeout), else one minute plus the time at [`UPLOAD_BYTES_PER_SEC`].
pub fn upload_timeout(base: Duration, len: u64) -> Duration {
    base.max(UPLOAD_BASE + Duration::from_secs(len.div_ceil(UPLOAD_BYTES_PER_SEC)))
}

/// Whether the controller lists backup `id`.
async fn controller_lists(c: &Client, io: &mut Io<'_>, id: &str) -> Result<bool, i32> {
    match c.request("GET", paths::BACKUPS, None).await {
        Ok(r) if r.ok() => Ok(r.json["backups"]
            .as_array()
            .is_some_and(|a| a.iter().any(|b| b["id"].as_str() == Some(id)))),
        Ok(_) => Ok(false),
        Err(e) => Err(client_error(io, &e)),
    }
}

/// Uploads the local backup `file` as backup `id` (`PUT /backups/{id}`,
/// streamed, with a size-scaled timeout) so that exactly this file is
/// restored: a copy kept off the host, which the controller user usually
/// cannot read. The controller accepts a file identical to the backup it
/// already holds under this name and refuses a different one (409), so
/// another file under a stored backup's name is never silently replaced by
/// the stored copy. Nothing is sent when `file` is not a local file (the
/// restore then names a backup the controller knows, or reports it
/// unknown); a file the operator cannot read is restored from the
/// controller's own copy when it holds one (said so on stderr).
async fn import_local_file(c: &Client, io: &mut Io<'_>, file: &Path, id: &str) -> Result<(), i32> {
    if !file.is_file() {
        return Ok(());
    }
    let listed = controller_lists(c, io, id).await?;
    let opened = match tokio::fs::File::open(file).await {
        Ok(f) => f.metadata().await.map(|m| (f, m.len())),
        Err(e) => Err(e),
    };
    let (handle, len) = match opened {
        Ok(v) => v,
        Err(e) if listed => {
            emit(
                io.err,
                &format!(
                    "vopnsensectl: cannot read {} ({e}); restoring the controller's stored backup {id}",
                    file.display()
                ),
            );
            return Ok(());
        }
        Err(e) => {
            emit(
                io.err,
                &format!("vopnsensectl: cannot read {}: {e}", file.display()),
            );
            return Err(exit::FAILURE);
        }
    };
    let path = paths::BACKUP_ITEM.replace("{id}", id);
    let upload = c.with_timeout(upload_timeout(c.timeout(), len));
    let r = match upload
        .request_file("PUT", &path, handle, len, "application/octet-stream")
        .await
    {
        Ok(r) => r,
        Err(e) => return Err(client_error(io, &e)),
    };
    if r.status == 409 {
        emit(
            io.err,
            &format!(
                "vopnsensectl: the controller already holds a different backup {id}; {} was not imported and nothing was restored ({})",
                file.display(),
                r.message()
            ),
        );
        return Err(exit::FAILURE);
    }
    if !r.ok() {
        emit(
            io.err,
            &format!(
                "vopnsensectl: importing {} failed: {}",
                file.display(),
                r.message()
            ),
        );
        return Err(code_for_status(r.status));
    }
    if listed {
        emit(
            io.err,
            &format!(
                "{} is identical to the controller's backup {id}",
                file.display()
            ),
        );
    } else {
        emit(
            io.err,
            &format!("imported {} as backup {id}", file.display()),
        );
    }
    Ok(())
}

fn ask_passphrase(sys: &dyn CtlSys, io: &mut Io<'_>, id: &str) -> Result<String, i32> {
    match sys.read_secret(&format!("Passphrase of backup {id}: ")) {
        Ok(p) if !p.trim().is_empty() => Ok(p.trim().to_owned()),
        _ => {
            emit(
                io.err,
                "vopnsensectl: this backup is encrypted and needs its passphrase; nothing was changed",
            );
            Err(exit::USAGE)
        }
    }
}

/// The validation issue at `path` of an error reply.
fn issue_at<'a>(r: &'a Reply, path: &str) -> Option<&'a str> {
    r.json["issues"]
        .as_array()?
        .iter()
        .find(|i| i["path"].as_str() == Some(path))
        .map(|i| i["message"].as_str().unwrap_or_default())
}

/// The first UUID in `text`.
fn first_uuid(text: &str) -> Option<String> {
    text.split(|c: char| !(c.is_ascii_hexdigit() || c == '-'))
        .find(|w| uuid::Uuid::parse_str(w).is_ok() && w.len() == 36)
        .map(str::to_owned)
}

async fn backup_restore(
    c: &Client,
    env: &CtlEnv,
    sys: &dyn CtlSys,
    io: &mut Io<'_>,
    file: &Path,
    keep_ca: bool,
) -> i32 {
    let Some(id) = file.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
        emit(
            io.err,
            "vopnsensectl: cannot derive the backup id from the file name",
        );
        return exit::USAGE;
    };
    if let Err(code) = import_local_file(c, io, file, &id).await {
        return code;
    }
    let mut passphrase = None;
    if backup_encrypted(c, &id).await == Some(true) {
        match ask_passphrase(sys, io, &id) {
            Ok(p) => passphrase = Some(p),
            Err(e) => return e,
        }
    }
    let mut typed = match confirm(
        sys,
        io,
        crate::confirm::RESTORE,
        &format!("Restore backup {id}?"),
    ) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let path = if keep_ca {
        format!("/backups/{id}/restore?keep_ca=true")
    } else {
        format!("/backups/{id}/restore")
    };
    let (mut asked_pass, mut asked_ca) = (false, false);
    loop {
        let body = json!({"passphrase": passphrase, "confirmation": typed});
        let r = match c.request("POST", &path, Some(&body)).await {
            Ok(r) => r,
            Err(e) => return client_error(io, &e),
        };
        if r.ok() {
            return accepted_then_watch(c, env, io, r, true).await;
        }
        if r.status == 422 && !asked_pass && issue_at(&r, "passphrase").is_some() {
            asked_pass = true;
            if let Some(m) = issue_at(&r, "passphrase") {
                emit(io.err, &format!("vopnsensectl: {m}"));
            }
            match ask_passphrase(sys, io, &id) {
                Ok(p) => passphrase = Some(p),
                Err(e) => return e,
            }
            continue;
        }
        if r.status == 422
            && !asked_ca
            && issue_at(&r, "confirmation").is_some_and(|m| {
                m.contains(vop_maintenance::restore::RESTORE_CA_CHANGE_CONFIRMATION)
            })
        {
            asked_ca = true;
            typed = match confirm(
                sys,
                io,
                vop_maintenance::restore::RESTORE_CA_CHANGE_CONFIRMATION,
                &format!(
                    "Backup {id} holds another inspection CA. Restoring it changes the CA \
                     identity: every enrolled client must trust the restored CA again \
                     (use --keep-ca to keep the active CA)."
                ),
            ) {
                Ok(t) => t,
                Err(e) => return e,
            };
            continue;
        }
        if r.status == 428 {
            emit(io.err, &format!("vopnsensectl: {}", r.message()));
            match first_uuid(&r.message()) {
                Some(a) => emit(
                    io.out,
                    &format!(
                        "approval {a} is pending; approve it with: vopnsensectl approvals approve {a} --confirm {}",
                        crate::confirm::APPROVE
                    ),
                ),
                None => emit(
                    io.out,
                    "an approval is pending; see vopnsensectl approvals list",
                ),
            }
            return exit::APPROVAL_PENDING;
        }
        let detail = issue_at(&r, "passphrase")
            .or_else(|| issue_at(&r, "confirmation"))
            .map_or_else(|| r.message(), str::to_owned);
        emit(
            io.err,
            &format!("vopnsensectl: POST {path}: HTTP {}: {detail}", r.status),
        );
        return code_for_status(r.status);
    }
}

/// Runs a command; returns the exit code.
pub async fn run(cli: Cli, env: &CtlEnv, sys: &dyn CtlSys, io: &mut Io<'_>) -> i32 {
    let endpoint = client::resolve_endpoint(env.api_sock.as_deref(), &env.installed_socket);
    let c = Client::new(endpoint, env.timeout);
    match cli.command {
        Command::Status { json } => {
            let state = match call(&c, io, "GET", paths::STATE, None).await {
                Ok(r) => r.json,
                Err(e) => return e,
            };
            let caps = match call(&c, io, "GET", paths::CAPABILITIES, None).await {
                Ok(r) => r.json,
                Err(e) => return e,
            };
            if json {
                emit(
                    io.out,
                    &pretty(&json!({"state": state, "capabilities": caps["capabilities"]})),
                );
            } else {
                emit(io.out, &summarize_state(&state, &caps));
            }
            exit::OK
        }
        Command::LoginUrl => {
            match call(&c, io, "POST", crate::api::SESSION_LOGIN_TOKEN, None).await {
                Ok(r) => {
                    emit(io.out, r.json["url"].as_str().unwrap_or_default());
                    exit::OK
                }
                Err(e) => e,
            }
        }
        Command::TrustAdminCert { dry_run } => trust_admin_cert(&c, env, sys, io, dry_run).await,
        Command::Attention(cmd) => {
            let (method, path) = match &cmd {
                AttentionCmd::List => ("GET", paths::ATTENTION.to_owned()),
                AttentionCmd::Ack { id } => ("POST", format!("/attention/{id}/ack")),
                AttentionCmd::AckAll => ("POST", paths::ATTENTION_ACK_ALL.to_owned()),
            };
            print_call(&c, io, method, &path, None).await
        }
        Command::Approvals(cmd) => {
            let (path, body) = match &cmd {
                ApprovalsCmd::List => {
                    return print_call(&c, io, "GET", paths::APPROVALS, None).await;
                }
                ApprovalsCmd::Approve { id, confirm } => (
                    format!("/approvals/{id}/approve"),
                    json!({"confirmation": confirm, "comment": null}),
                ),
                ApprovalsCmd::Deny { id } => (
                    format!("/approvals/{id}/deny"),
                    json!({"confirmation": null, "comment": null}),
                ),
            };
            print_call(&c, io, "POST", &path, Some(body)).await
        }
        Command::Operations(OperationsCmd::List) => {
            print_call(&c, io, "GET", paths::OPERATIONS, None).await
        }
        Command::Operations(OperationsCmd::Watch { id }) => match id.parse() {
            Ok(id) => watch(&c, env, io, id).await,
            Err(_) => {
                emit(
                    io.err,
                    "Expected an operation ID from `vopnsensectl operations list`.",
                );
                exit::USAGE
            }
        },
        Command::Host(HostCmd::Check { json: as_json }) => {
            let report = match c.request("GET", paths::HOST_PREREQUISITES, None).await {
                Ok(r) if r.ok() => Ok(r.json),
                _ => sys.local_host_check(),
            };
            match report {
                Ok(v) if as_json => {
                    emit(io.out, &v.to_string());
                    exit::OK
                }
                Ok(v) => {
                    emit(io.out, &pretty(&v));
                    for w in advisory_warnings(&v) {
                        emit(io.err, &w);
                    }
                    exit::OK
                }
                Err(e) => {
                    emit(io.err, &format!("vopnsensectl: host check failed: {e}"));
                    exit::FAILURE
                }
            }
        }
        Command::Host(HostCmd::InstallPrereqs) => match call(
            &c,
            io,
            "POST",
            paths::HOST_PREREQUISITES_INSTALL,
            Some(json!({})),
        )
        .await
        {
            Ok(r) => accepted_then_watch(&c, env, io, r, true).await,
            Err(e) => e,
        },
        Command::Backup(BackupCmd::Create {
            output,
            include_ca_key,
        }) => backup_create(&c, env, sys, io, output.as_deref(), include_ca_key).await,
        Command::Backup(BackupCmd::Restore { file, keep_ca }) => {
            backup_restore(&c, env, sys, io, &file, keep_ca).await
        }
        Command::Updates(UpdatesCmd::Check { wait }) => {
            let r = match call(&c, io, "POST", paths::UPDATES_CHECK, Some(json!({}))).await {
                Ok(r) => r,
                Err(e) => return e,
            };
            let code = accepted_then_watch(&c, env, io, r, wait).await;
            if code != exit::OK || !wait {
                return code;
            }
            print_call(&c, io, "GET", paths::UPDATES, None).await
        }
        Command::Diagnostics { output } => {
            let body = json!({"console_tail": true, "privileged_journal": true, "config": true});
            let r = match call(&c, io, "POST", paths::DIAGNOSTICS, Some(body)).await {
                Ok(r) => r,
                Err(e) => return e,
            };
            let id = r.json["operation_id"].as_str().map(str::to_owned);
            let code = accepted_then_watch(&c, env, io, r, true).await;
            if code != exit::OK {
                return code;
            }
            if let (Some(out), Some(id)) = (output, id) {
                return download(
                    &c,
                    io,
                    &format!("{}/{id}/download", paths::DIAGNOSTICS),
                    &out,
                )
                .await;
            }
            exit::OK
        }
        Command::Network(NetworkCmd::DeactivateRestore) => {
            let typed = match confirm(
                sys,
                io,
                crate::confirm::DEACTIVATE,
                "Deactivate vOPNsense and restore the captured host network?",
            ) {
                Ok(t) => t,
                Err(e) => return e,
            };
            match call(
                &c,
                io,
                "POST",
                paths::NETWORK_DEACTIVATE_RESTORE,
                Some(json!({"capture_id": null, "confirmation": typed})),
            )
            .await
            {
                Ok(r) => accepted_then_watch(&c, env, io, r, true).await,
                Err(e) => e,
            }
        }
        Command::OpenGui(a) => open_gui(&c, env, sys, io, &a).await,
    }
}

async fn print_call(
    c: &Client,
    io: &mut Io<'_>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> i32 {
    match call(c, io, method, path, body).await {
        Ok(r) => {
            emit(io.out, &pretty(&r.json));
            exit::OK
        }
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests;
