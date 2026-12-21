//! Requirements: PRE-003, APP-003, IMG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42de3570-f0b8-4df8-9cc6-e1db1cb2ca34
//!
//! Console automaton (design 11.2 step 3): drives the guest's serial
//! console (any `AsyncRead + AsyncWrite`, normally the UNIX socket behind
//! `console.sock`) through the documented default login, the OPNsense
//! console menu (option 8, shell), a release/FreeBSD probe, the upload of
//! `first-boot.sh` as base64 in 4 KiB chunks with a SHA-256 check and retry
//! per chunk, a whole-script SHA-256 check, and the execution of the script
//! whose markers ([`crate::first_boot::parse_markers`]) are returned.
//!
//! Every wait is bounded by a per-stage deadline (600 s by default). Command
//! completion uses end markers split by an empty quoted string
//! (`__VOP_""END_7_$?__`) so the echoed command line never matches the
//! printed marker. The transcript never contains the password, chunk
//! contents or any configured secret: they are replaced by `<redacted>`.

use crate::first_boot::{self, FirstBootReport, FirstBootResult, FirstBootScript};
use crate::images::{ImageKind, ReleaseVersion};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use vop_domain::Secret;

/// Console prompts and fixed inputs (data, so a release change is a table edit).
pub mod prompts {
    /// getty login prompt.
    pub const LOGIN: &str = "login:";
    /// Password prompt.
    pub const PASSWORD: &str = "Password:";
    /// Failed login.
    pub const LOGIN_INCORRECT: &str = "Login incorrect";
    /// OPNsense console menu prompt.
    pub const MENU: &str = "Enter an option:";
    /// Menu option that opens a root shell.
    pub const MENU_SHELL_OPTION: &str = "8";
    /// First-boot interface assignment countdown of the factory image
    /// (OPNsense 26.7 nano, no `vtnet` interfaces in the factory config):
    /// any key starts the interactive assignment, silence lets it assign
    /// WAN/LAN automatically and continue to `login:`.
    pub const ASSIGNMENT: &str = "Press any key to start the manual interface assignment";
    /// Regex of a root shell prompt when no menu is shown.
    pub const ROOT_SHELL: &str = r"root@[^\r\n]*[#%] ?$";
    /// Documented default user of the OPNsense image.
    pub const DEFAULT_USER: &str = "root";
    /// Documented default password of the OPNsense image (replaced by first-boot.sh).
    pub const DEFAULT_PASSWORD: &str = "opnsense";
    /// Prompt set for the automaton's shell (printed form).
    pub const PS1_MARKER: &str = "__VOP_PS__ ";
    /// Continuation prompt (printed form): the shell prints it after each
    /// here-document line it has read, which paces the upload.
    pub const PS2_MARKER: &str = "__VOP_P2__ ";
    /// Shell set-up line: POSIX sh without line editing, no echo, a known
    /// prompt (quote trick), no PS2. FreeBSD's interactive `sh` enables
    /// emacs editing (root's `.shrc`); libedit then echoes by itself and
    /// switches the tty modes per line, which discards type-ahead: on the
    /// live 26.7 guest the here-document of the first upload chunk lost
    /// every line after the first and the upload hung.
    pub const SHELL_SETUP: &str =
        "set +o emacs +o vi; stty -echo; PS1='__VOP_''PS__ '; PS2='__VOP_''P2__ '; export PS1 PS2";
}

/// Console menu option that logs out (after [`Automaton::diagnose`]).
const MENU_LOGOUT_OPTION: &str = "0";
/// Longest diagnostic command, so that the sent line (command plus the end
/// marker suffix) stays below the guest uart(4) 384-byte receive ring
/// ([`Automaton::send_paced`]): a longer line lost its tail on the live
/// 26.7 guest, the shell never saw a complete command and the session
/// hung until the stage timeout.
pub const MAX_DIAGNOSTIC_COMMAND: usize = 340;
/// How long the console menu shown after `exit` may take to end by itself
/// before the logout option is sent.
const MENU_SETTLE: Duration = Duration::from_secs(3);

/// One command of an [`Automaton::diagnose`] session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleCommandOutput {
    /// Command line as sent.
    pub command: String,
    /// Exit status (`-1` if the marker carried none).
    pub status: i32,
    /// Output without the prompt, redacted.
    pub output: String,
}

/// Remote work files.
pub const REMOTE_CHUNK: &str = "/tmp/vopfb.c";
/// Assembled script on the guest.
pub const REMOTE_SCRIPT: &str = "/tmp/vopfb.sh";

const REDACTED: &str = "<redacted>";
const MAX_BUFFER: usize = 1 << 20;
const KEEP_ON_TRIM: usize = 64 * 1024;
const MAX_TRANSCRIPT: usize = 4 << 20;

/// Automaton stages (each with its own deadline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Waiting for the login prompt (boot).
    Login,
    /// User name, password, menu.
    Authenticate,
    /// Shell set-up.
    Shell,
    /// Release and FreeBSD probe.
    Probe,
    /// Chunked upload.
    Upload,
    /// Whole-script check.
    Verify,
    /// Script execution.
    Execute,
}

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Stage::Login => "login",
            Stage::Authenticate => "authenticate",
            Stage::Shell => "shell",
            Stage::Probe => "probe",
            Stage::Upload => "upload",
            Stage::Verify => "verify",
            Stage::Execute => "execute",
        };
        f.write_str(s)
    }
}

/// Automaton errors.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    /// A stage did not finish in time.
    #[error("console stage {0} timed out")]
    Timeout(Stage),
    /// The console closed.
    #[error("console closed during stage {0}")]
    Closed(Stage),
    /// I/O error.
    #[error("console I/O during stage {stage}: {source}")]
    Io {
        /// Stage.
        stage: Stage,
        /// Cause.
        source: std::io::Error,
    },
    /// The default credentials were refused.
    #[error("default console login was refused")]
    LoginRefused,
    /// Unexpected probe output.
    #[error("unexpected {what} output: {output:?}")]
    Probe {
        /// Probe.
        what: &'static str,
        /// Output (first line).
        output: String,
    },
    /// FreeBSD major differs from the guest bundle's.
    #[error("guest runs FreeBSD {found}, the guest bundle needs FreeBSD {expected}")]
    FreeBsdMismatch {
        /// Expected major.
        expected: u32,
        /// Found major.
        found: u32,
    },
    /// OPNsense series differs from the expected one.
    #[error("guest runs OPNsense {found}, expected series {expected}")]
    SeriesMismatch {
        /// Expected series.
        expected: String,
        /// Found version.
        found: String,
    },
    /// A chunk failed its check too many times.
    #[error("chunk {index} failed its SHA-256 check {attempts} times")]
    ChunkFailed {
        /// Chunk index.
        index: usize,
        /// Attempts made.
        attempts: u32,
    },
    /// A shell command failed.
    #[error("guest command for stage {stage} exited with status {status}")]
    Command {
        /// Stage.
        stage: Stage,
        /// Exit status.
        status: i32,
    },
    /// A checked guest content provisioning command failed.
    #[error("guest provisioning: {step} failed (status {status})")]
    SecurityContent {
        /// Fixed description of the failed operation.
        step: &'static str,
        /// Exit status.
        status: i32,
    },
    /// The assembled script differs.
    #[error("assembled first-boot script digest mismatch")]
    ScriptDigest,
    /// first-boot.sh reported a failed step.
    #[error("first-boot.sh failed at step {step}: {errors:?}")]
    ScriptFailed {
        /// Step.
        step: String,
        /// Error lines.
        errors: Vec<String>,
    },
    /// first-boot.sh finished without the web GUI fingerprint marker.
    #[error("first-boot.sh did not report the web GUI certificate fingerprint")]
    MissingFingerprint,
    /// The web GUI certificate the guest installed is not the one the
    /// controller generated.
    #[error(
        "web GUI certificate fingerprint mismatch: expected {expected}, guest reported {reported}"
    )]
    WebguiFingerprintMismatch {
        /// Expected lowercase hex SHA-256.
        expected: String,
        /// Reported value.
        reported: String,
    },
    /// Invalid configuration.
    #[error("invalid bootstrap configuration: {0}")]
    Config(String),
}

/// Automaton configuration.
#[derive(Clone)]
pub struct BootstrapConfig {
    /// Deadline of each stage except execution (default 600 s).
    pub stage_timeout: Duration,
    /// Deadline of the script execution (default 600 s).
    pub execute_timeout: Duration,
    /// Interval of empty lines sent while waiting for the login prompt.
    pub nudge_interval: Duration,
    /// Raw bytes per chunk (default 4096).
    pub chunk_size: usize,
    /// Attempts per chunk (default 3).
    pub max_chunk_attempts: u32,
    /// Login user.
    pub username: String,
    /// Login password (the image default).
    pub password: Secret<String>,
    /// FreeBSD major the guest bundle was built for.
    pub expected_freebsd_major: u32,
    /// Expected OPNsense series (`26.7`), if checked.
    pub expected_series: Option<String>,
    /// Further secrets to redact from received console text (API secrets).
    pub redact: Vec<Secret<String>>,
    /// Kind of the image the guest booted. Only [`ImageKind::Nano`] is
    /// supported; a DVD needs the scripted installer stage (FG-01), so
    /// [`Automaton::new`] refuses it.
    pub image_kind: ImageKind,
    /// SHA-256 of the DER web GUI certificate the controller generated and
    /// put into `config.xml`. When set, [`Automaton::run`] fails with
    /// [`BootstrapError::WebguiFingerprintMismatch`] unless the guest
    /// reports exactly this value. The controller pins its own value for
    /// the API, never the reported one.
    pub expected_webgui_sha256: Option<[u8; 32]>,
}

impl std::fmt::Debug for BootstrapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapConfig")
            .field("stage_timeout", &self.stage_timeout)
            .field("chunk_size", &self.chunk_size)
            .field("expected_freebsd_major", &self.expected_freebsd_major)
            .field("password", &REDACTED)
            .finish_non_exhaustive()
    }
}

impl BootstrapConfig {
    /// Production defaults for a guest bundle built for `freebsd_major`.
    pub fn new(expected_freebsd_major: u32) -> BootstrapConfig {
        BootstrapConfig {
            stage_timeout: Duration::from_secs(600),
            execute_timeout: Duration::from_secs(600),
            nudge_interval: Duration::from_secs(15),
            chunk_size: 4096,
            max_chunk_attempts: 3,
            username: prompts::DEFAULT_USER.to_owned(),
            password: Secret::new(prompts::DEFAULT_PASSWORD.to_owned()),
            expected_freebsd_major,
            expected_series: None,
            redact: Vec::new(),
            image_kind: ImageKind::Nano,
            expected_webgui_sha256: None,
        }
    }

    fn validate(&self) -> Result<(), BootstrapError> {
        let user_ok = !self.username.is_empty()
            && self
                .username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        let pw_ok = !self.password.expose().is_empty()
            && !self.password.expose().bytes().any(|b| b.is_ascii_control());
        if !user_ok || !pw_ok {
            return Err(BootstrapError::Config(
                "username/password must be non-empty printable text".into(),
            ));
        }
        if !self.image_kind.unattended() {
            return Err(BootstrapError::Config(format!(
                "{:?} images need the scripted installer, which is not implemented (FG-01); use a nano image",
                self.image_kind
            )));
        }
        if !(256..=16384).contains(&self.chunk_size) {
            return Err(BootstrapError::Config(
                "chunk_size must be 256..=16384".into(),
            ));
        }
        if self.max_chunk_attempts == 0
            || self.stage_timeout.is_zero()
            || self.execute_timeout.is_zero()
            || self.nudge_interval.is_zero()
        {
            return Err(BootstrapError::Config(
                "attempts and timeouts must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// Direction of a transcript entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Sent to the guest.
    Sent,
    /// Received from the guest.
    Received,
}

/// One transcript entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptEntry {
    /// Stage.
    pub stage: Stage,
    /// Direction.
    pub direction: Direction,
    /// Redacted text.
    pub text: String,
}

/// Redacted console transcript (bounded; the oldest entries are dropped).
#[derive(Debug, Clone, Default)]
pub struct Transcript {
    entries: std::collections::VecDeque<TranscriptEntry>,
    bytes: usize,
    dropped: usize,
}

impl Transcript {
    fn push(&mut self, stage: Stage, direction: Direction, text: String) {
        if text.is_empty() {
            return;
        }
        self.bytes += text.len();
        self.entries.push_back(TranscriptEntry {
            stage,
            direction,
            text,
        });
        while self.bytes > MAX_TRANSCRIPT {
            match self.entries.pop_front() {
                Some(e) => {
                    self.bytes -= e.text.len();
                    self.dropped += 1;
                }
                None => break,
            }
        }
    }

    /// Entries in order.
    pub fn entries(&self) -> impl Iterator<Item = &TranscriptEntry> {
        self.entries.iter()
    }

    /// Entries dropped to bound memory.
    pub fn dropped(&self) -> usize {
        self.dropped
    }

    /// Plain-text rendering (`> ` sent, `< ` received).
    pub fn render(&self) -> String {
        let mut out = String::new();
        if self.dropped > 0 {
            out.push_str(&format!("[{} earlier entries dropped]\n", self.dropped));
        }
        for e in &self.entries {
            let p = match e.direction {
                Direction::Sent => "> ",
                Direction::Received => "< ",
            };
            for line in e.text.lines() {
                out.push_str(&format!("[{}] {p}{line}\n", e.stage));
            }
        }
        out
    }
}

/// Successful bootstrap.
#[derive(Debug, Clone)]
pub struct BootstrapReport {
    /// `opnsense-version -v`.
    pub opnsense_version: String,
    /// `uname -r`.
    pub freebsd_release: String,
    /// FreeBSD major.
    pub freebsd_major: u32,
    /// Web GUI certificate SHA-256 reported by the script (hex).
    pub webgui_sha256: String,
    /// All parsed script markers.
    pub first_boot: FirstBootReport,
    /// Number of chunks uploaded.
    pub chunks: usize,
    /// Chunk retries needed.
    pub chunk_retries: u32,
}

/// Parses the FreeBSD major out of `uname -r` (`15.0-RELEASE-p2` → 15).
pub fn freebsd_major(release: &str) -> Option<u32> {
    let digits: String = release
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() || !release.trim()[digits.len()..].starts_with('.') {
        return None;
    }
    digits.parse().ok()
}

/// Parses `opnsense-version -v` (`26.7`, `26.7.2`, `26.7_3`).
pub fn opnsense_version(output: &str) -> Option<ReleaseVersion> {
    let v = output.trim();
    let base = v.split_once('_').map_or(v, |(b, rev)| {
        if !rev.is_empty() && rev.bytes().all(|c| c.is_ascii_digit()) {
            b
        } else {
            v
        }
    });
    ReleaseVersion::parse_stable(base)
}

/// The console automaton.
pub struct Automaton<S> {
    io: S,
    cfg: BootstrapConfig,
    buf: String,
    transcript: Transcript,
    seq: u64,
    end_re: Regex,
    /// Bytes received so far (idle detection while waiting for `login:`).
    received: u64,
}

fn sanitize(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            b'\n' | b'\r' | b'\t' | 0x20..=0x7e => b as char,
            _ => '?',
        })
        .collect()
}

impl<S: AsyncRead + AsyncWrite + Unpin> Automaton<S> {
    /// Wraps a console stream.
    pub fn new(io: S, cfg: BootstrapConfig) -> Result<Automaton<S>, BootstrapError> {
        cfg.validate()?;
        let end_re = Regex::new(r"__VOP_END_(\d+)_(\d+)__")
            .map_err(|e| BootstrapError::Config(e.to_string()))?;
        Ok(Automaton {
            io,
            cfg,
            buf: String::new(),
            transcript: Transcript::default(),
            seq: 0,
            end_re,
            received: 0,
        })
    }

    /// Transcript so far (also after a failure).
    pub fn transcript(&self) -> &Transcript {
        &self.transcript
    }

    /// Consumes the automaton, returning the transcript.
    pub fn into_transcript(self) -> Transcript {
        self.transcript
    }

    fn redact_received(&self, mut text: String) -> String {
        for s in &self.cfg.redact {
            let s = s.expose();
            if s.len() >= 4 && text.contains(s.as_str()) {
                text = text.replace(s.as_str(), REDACTED);
            }
        }
        text
    }

    async fn send(&mut self, stage: Stage, data: &str, logged: &str) -> Result<(), BootstrapError> {
        self.transcript
            .push(stage, Direction::Sent, logged.to_owned());
        self.io
            .write_all(data.as_bytes())
            .await
            .map_err(|source| BootstrapError::Io { stage, source })?;
        self.io
            .flush()
            .await
            .map_err(|source| BootstrapError::Io { stage, source })
    }

    async fn send_line(&mut self, stage: Stage, line: &str) -> Result<(), BootstrapError> {
        let data = format!("{line}\n");
        let logged = self.redact_received(data.clone());
        self.send(stage, &data, &logged).await
    }

    /// Sends a multi-line here-document one line at a time, waiting for the
    /// shell's continuation prompt after every line but the last. The
    /// guest's uart(4) keeps only a 384-byte receive ring: on the live 26.7
    /// guest a burst of more than about 380 bytes lost the rest of the
    /// here-document, so the upload never completed. Every line here is
    /// shorter than that (base64 lines are [`first_boot::B64_LINE`] wide).
    async fn send_paced(
        &mut self,
        stage: Stage,
        data: &str,
        logged: &str,
        until: Instant,
    ) -> Result<(), BootstrapError> {
        self.transcript
            .push(stage, Direction::Sent, logged.to_owned());
        let ps2 = Self::re(&regex::escape(prompts::PS2_MARKER))?;
        let lines: Vec<&str> = data.split_inclusive('\n').collect();
        for (i, line) in lines.iter().enumerate() {
            self.io
                .write_all(line.as_bytes())
                .await
                .map_err(|source| BootstrapError::Io { stage, source })?;
            self.io
                .flush()
                .await
                .map_err(|source| BootstrapError::Io { stage, source })?;
            if i + 1 < lines.len() {
                self.expect(stage, &ps2, until).await?;
            }
        }
        Ok(())
    }

    /// Reads until `re` matches; returns the text before the match and the
    /// captures. `Ok(None)` when `until` passes first.
    async fn read_until(
        &mut self,
        stage: Stage,
        re: &Regex,
        until: Instant,
    ) -> Result<Option<(String, Vec<String>)>, BootstrapError> {
        loop {
            if let Some(c) = re.captures(&self.buf) {
                let (start, end) = c.get(0).map_or((0, 0), |m| (m.start(), m.end()));
                let caps = c
                    .iter()
                    .map(|m| m.map_or(String::new(), |m| m.as_str().to_owned()))
                    .collect();
                let before = self.buf[..start].to_owned();
                self.buf.drain(..end);
                return Ok(Some((before, caps)));
            }
            let now = Instant::now();
            if now >= until {
                return Ok(None);
            }
            let mut tmp = [0u8; 4096];
            let n = match tokio::time::timeout(until - now, self.io.read(&mut tmp)).await {
                Err(_) => return Ok(None),
                Ok(Err(source)) => return Err(BootstrapError::Io { stage, source }),
                Ok(Ok(0)) => return Err(BootstrapError::Closed(stage)),
                Ok(Ok(n)) => n,
            };
            self.received += n as u64;
            let text = sanitize(&tmp[..n]);
            let logged = self.redact_received(text.clone());
            self.transcript.push(stage, Direction::Received, logged);
            self.buf.push_str(&text);
            if self.buf.len() > MAX_BUFFER {
                let cut = self.buf.len() - KEEP_ON_TRIM;
                self.buf.drain(..cut);
            }
        }
    }

    async fn expect(
        &mut self,
        stage: Stage,
        re: &Regex,
        until: Instant,
    ) -> Result<(String, Vec<String>), BootstrapError> {
        self.read_until(stage, re, until)
            .await?
            .ok_or(BootstrapError::Timeout(stage))
    }

    /// Runs `cmd` (after an optional here-document `payload`) and returns
    /// its exit status and output.
    async fn command(
        &mut self,
        stage: Stage,
        payload: Option<(&str, String)>,
        cmd: &str,
        until: Instant,
    ) -> Result<(i32, String), BootstrapError> {
        self.seq += 1;
        let n = self.seq;
        if let Some((data, logged)) = payload {
            self.send_paced(stage, data, &logged, until).await?;
        }
        self.send_line(stage, &format!("{cmd}; echo __VOP_\"\"END_{n}_$?__"))
            .await?;
        let re = self.end_re.clone();
        loop {
            let (before, caps) = self.expect(stage, &re, until).await?;
            if caps.get(1).and_then(|s| s.parse::<u64>().ok()) != Some(n) {
                continue; // a stale marker of an earlier command
            }
            let status = caps
                .get(2)
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(-1);
            let out = before
                .replace(prompts::PS1_MARKER, "")
                .replace(prompts::PS2_MARKER, "")
                .replace('\r', "");
            return Ok((status, out.trim().to_owned()));
        }
    }

    async fn checked(
        &mut self,
        stage: Stage,
        cmd: &str,
        until: Instant,
    ) -> Result<String, BootstrapError> {
        let (status, out) = self.command(stage, None, cmd, until).await?;
        if status != 0 {
            return Err(BootstrapError::Command { stage, status });
        }
        Ok(out
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("")
            .to_owned())
    }

    fn deadline(&self) -> Instant {
        Instant::now() + self.cfg.stage_timeout
    }

    fn re(pattern: &str) -> Result<Regex, BootstrapError> {
        Regex::new(pattern).map_err(|e| BootstrapError::Config(e.to_string()))
    }

    async fn login(&mut self) -> Result<(), BootstrapError> {
        let stage = Stage::Login;
        let until = self.deadline();
        // The rendered config.xml protects the console menu
        // (`system/disableconsolemenu`), so every session starts at
        // `login:`. A menu shown without a login means an unprotected
        // console: it is refused, never used as a root session.
        let re = Self::re(&format!(
            "({})|({})",
            regex::escape(prompts::LOGIN),
            regex::escape(prompts::MENU)
        ))?;
        // A newline is sent only while the console is idle (attached after
        // the prompt was printed). While the guest boots it prints output,
        // and a key press during the first-boot interface assignment
        // countdown would start the interactive assignment (live 26.7 VM):
        // after that prompt the automaton never sends a nudge.
        let mut quiet = false;
        let menu = loop {
            let seen = self.received;
            let step = (Instant::now() + self.cfg.nudge_interval).min(until);
            if let Some((_, caps)) = self.read_until(stage, &re, step).await? {
                break caps.get(2).is_some_and(|m| !m.is_empty());
            }
            if Instant::now() >= until {
                return Err(BootstrapError::Timeout(stage));
            }
            quiet = quiet || self.buf.contains(prompts::ASSIGNMENT);
            if !quiet && self.received == seen {
                self.send(stage, "\n", "\n").await?;
            }
        };
        if menu {
            return Err(BootstrapError::Probe {
                what: "console login",
                output: "console menu shown without a login (unprotected console menu)".into(),
            });
        }
        let stage = Stage::Authenticate;
        let until = self.deadline();
        let user = self.cfg.username.clone();
        self.send_line(stage, &user).await?;
        self.expect(stage, &Self::re(&regex::escape(prompts::PASSWORD))?, until)
            .await?;
        let pw = format!("{}\n", self.cfg.password.expose());
        self.send(stage, &pw, &format!("{REDACTED}\n")).await?;
        let after = Self::re(&format!(
            "(?m)({})|({})|({})",
            regex::escape(prompts::MENU),
            regex::escape(prompts::LOGIN_INCORRECT),
            prompts::ROOT_SHELL
        ))?;
        let (_, caps) = self.expect(stage, &after, until).await?;
        if caps.get(2).is_some_and(|s| !s.is_empty()) {
            return Err(BootstrapError::LoginRefused);
        }
        if caps.get(1).is_some_and(|s| !s.is_empty()) {
            self.send_line(stage, prompts::MENU_SHELL_OPTION).await?;
        }
        self.open_shell().await
    }

    async fn open_shell(&mut self) -> Result<(), BootstrapError> {
        let stage = Stage::Shell;
        let until = self.deadline();
        self.send_line(stage, "exec /bin/sh").await?;
        self.send_line(stage, prompts::SHELL_SETUP).await?;
        self.expect(
            stage,
            &Self::re(&regex::escape(prompts::PS1_MARKER))?,
            until,
        )
        .await?;
        Ok(())
    }

    async fn probe(&mut self) -> Result<(String, String, u32), BootstrapError> {
        let stage = Stage::Probe;
        let until = self.deadline();
        let version = self.checked(stage, "opnsense-version -v", until).await?;
        let parsed = opnsense_version(&version).ok_or_else(|| BootstrapError::Probe {
            what: "opnsense-version",
            output: version.clone(),
        })?;
        if let Some(expected) = &self.cfg.expected_series
            && &parsed.series() != expected
        {
            return Err(BootstrapError::SeriesMismatch {
                expected: expected.clone(),
                found: version,
            });
        }
        let release = self.checked(stage, "uname -r", until).await?;
        let major = freebsd_major(&release).ok_or_else(|| BootstrapError::Probe {
            what: "uname",
            output: release.clone(),
        })?;
        if major != self.cfg.expected_freebsd_major {
            return Err(BootstrapError::FreeBsdMismatch {
                expected: self.cfg.expected_freebsd_major,
                found: major,
            });
        }
        Ok((version, release, major))
    }

    async fn upload(&mut self, script: &FirstBootScript) -> Result<(usize, u32), BootstrapError> {
        let stage = Stage::Upload;
        let until = self.deadline();
        self.checked(
            stage,
            &format!("umask 077; rm -f {REMOTE_SCRIPT} {REMOTE_CHUNK}; : > {REMOTE_SCRIPT}"),
            until,
        )
        .await?;
        let chunks: Vec<&[u8]> = script.bytes().chunks(self.cfg.chunk_size).collect();
        let total = chunks.len();
        let mut retries = 0;
        for (index, chunk) in chunks.into_iter().enumerate() {
            let until = self.deadline();
            let hex = hex::encode(Sha256::digest(chunk));
            let payload = format!(
                "cat > {REMOTE_CHUNK} <<'VOP_EOF'\n{}\nVOP_EOF\n",
                first_boot::b64_lines(chunk)
            );
            let logged = format!(
                "<chunk {}/{total}: {} bytes {REDACTED}>\n",
                index + 1,
                chunk.len()
            );
            let cmd = format!(
                "[ \"$(b64decode -r < {REMOTE_CHUNK} | sha256 -q)\" = {hex} ] && b64decode -r < {REMOTE_CHUNK} >> {REMOTE_SCRIPT}"
            );
            let mut attempts = 0;
            loop {
                attempts += 1;
                let (status, _) = self
                    .command(stage, Some((&payload, logged.clone())), &cmd, until)
                    .await?;
                if status == 0 {
                    break;
                }
                if attempts >= self.cfg.max_chunk_attempts {
                    return Err(BootstrapError::ChunkFailed { index, attempts });
                }
                retries += 1;
                tracing::warn!(
                    chunk = index,
                    attempts,
                    "first-boot chunk check failed; resending"
                );
            }
        }
        self.checked(stage, &format!("rm -f {REMOTE_CHUNK}"), until)
            .await?;
        Ok((total, retries))
    }

    async fn execute(&mut self) -> Result<FirstBootReport, BootstrapError> {
        let stage = Stage::Execute;
        let until = Instant::now() + self.cfg.execute_timeout;
        self.send_line(stage, &format!("sh {REMOTE_SCRIPT}"))
            .await?;
        // The console delivers the output in pieces (often byte by byte):
        // the result is complete only with its line end, or `fail bundle`
        // would be read as `fail b`.
        let re = Self::re(&format!(
            r"{} (ok|fail [A-Za-z0-9-]+)[ \t]*[\r\n]",
            first_boot::MARKER_RESULT
        ))?;
        let (before, caps) = self.expect(stage, &re, until).await?;
        // The prompt of the previous command precedes the script's output.
        let before = before.replace(prompts::PS1_MARKER, "\n");
        let full = format!(
            "{before}\n{} {}\n",
            first_boot::MARKER_RESULT,
            caps.get(1).map_or("", String::as_str)
        );
        Ok(first_boot::parse_markers(&full))
    }

    /// Stages network IDS rules for guestd on a new or resumed guest.
    /// The host builds a tar containing only selected regular files in
    /// rules/ and supplies its digest through the authenticated console.
    /// Guestd applies the enabled files through OPNsense during activation.
    pub async fn install_security_content(
        &mut self,
        repo: std::net::SocketAddrV4,
        sha256: [u8; 32],
    ) -> Result<(), BootstrapError> {
        let url = format!(
            "http://{repo}{}/security.tar",
            crate::pkgcache::SERVE_PREFIX
        );
        let digest = hex::encode(sha256);
        let commands: &[(&str, &str)] = &[
            (
                "create private workspace",
                "umask 077 && work=$(mktemp -d /var/db/vop-ids.XXXXXXXXXX) && \
                 trap 'cd / && rm -rf \"$work\"' EXIT && cd \"$work\"",
            ),
            // Limit the unauthenticated response to 256 MiB (512-byte
            // blocks), allowing for tar overhead on the 128 MiB ruleset.
            // Only the fetch subprocess inherits the file size limit.
            (
                "fetch security.tar",
                &format!("(ulimit -f 524288 && fetch -qAd -T 120 -o security.tar {url})"),
            ),
            (
                "verify security.tar SHA-256",
                &format!("[ \"$(sha256 -q security.tar)\" = {digest} ]"),
            ),
            ("extract security.tar", "tar -xf security.tar"),
            (
                "check for active Suricata rules",
                "set -- rules/*.rules; LC_ALL=C grep -Eq \
                 '^[[:space:]]*(alert|drop|pass|reject(src|dst|both)?|config)[[:space:]]' \"$@\"",
            ),
            // FreeBSD stat reports the full octal mode, including the
            // directory bit. First boot creates the parent root:vopicap
            // 1775. Only that sticky parent may be group-writable.
            (
                "check /var/db/vopnsense",
                "base=/var/db/vopnsense && dst=$base/ids-rules && \
                 case $(stat -f '%u:%Op' \"$base\") in 0:41775|0:407[0145][0145]) :;; *) false;; esac",
            ),
            (
                "check root-owned offline IDS directory",
                "[ ! -L \"$dst\" ] && { [ -d \"$dst\" ] || mkdir -m 0755 \"$dst\"; } && \
                 case $(stat -f '%u:%Op' \"$dst\") in 0:407[0145][0145]) :;; *) false;; esac",
            ),
            (
                "check offline rule destinations",
                "if [ -f rules/version.txt ]; then set -- \"$@\" rules/version.txt; fi; \
                 (for src in \"$@\"; do file=$dst/${src##*/}; \
                 [ ! -L \"$file\" ] && { [ ! -e \"$file\" ] || [ -f \"$file\" ]; } || exit 1; done)",
            ),
            // Safe replacement per file. Keep local additions and newer
            // files, and preserve upstream timestamps for guestd's own
            // comparison against files downloaded online by OPNsense.
            (
                "install offline IDS rules",
                "(for src in \"$@\"; do file=$dst/${src##*/}; \
                 if [ ! -e \"$file\" ] || [ \"$src\" -nt \"$file\" ]; then \
                 install -pS -m 0644 -o root -g wheel \"$src\" \"$file\" || exit 1; fi; done)",
            ),
            (
                "remove private workspace",
                "cd / && rm -rf \"$work\" && trap - EXIT",
            ),
        ];
        self.install_content(commands).await
    }

    /// Seeds missing ClamAV databases before the guest has WAN access.
    /// The digests are in main, daily, bytecode order. Freshclam owns
    /// subsequent updates, which may replace a CVD with a local CLD.
    pub async fn install_antivirus_content(
        &mut self,
        repo: std::net::SocketAddrV4,
        sha256: [[u8; 32]; 3],
    ) -> Result<(), BootstrapError> {
        let base = format!("http://{repo}{}/clamav", crate::pkgcache::SERVE_PREFIX);
        let mut commands: Vec<(&str, String)> = vec![
            (
                "check ClamAV database parent",
                "case $(stat -f '%u:%Op' /var/db) in 0:407[0145][0145]) :;; *) false;; esac".into(),
            ),
            (
                "create private ClamAV workspace",
                "umask 077 && work=$(mktemp -d /var/db/vop-av.XXXXXXXXXX) && \
                 trap 'cd / && rm -rf \"$work\"' EXIT && cd \"$work\"".into(),
            ),
            (
                "check ClamAV database directory",
                "dst=/var/db/clamav && uid=$(id -u clamav) && [ ! -L \"$dst\" ] && \
                 { [ -d \"$dst\" ] || install -d -m 0755 -o clamav -g clamav \"$dst\"; } && \
                 case $(stat -f '%u:%Op' \"$dst\") in 0:407[0145][0145]|\"$uid\":407[0145][0145]) :;; *) false;; esac".into(),
            ),
            (
                "check ClamAV database paths",
                "(for n in main daily bytecode; do for f in \"$dst/$n.cvd\" \"$dst/$n.cld\"; do \
                 [ ! -L \"$f\" ] && { [ ! -e \"$f\" ] || { [ -f \"$f\" ] && [ -s \"$f\" ]; }; } \
                 || exit 1; done; done)".into(),
            ),
        ];
        for (name, digest) in ["main", "daily", "bytecode"].into_iter().zip(sha256) {
            // Only fetch inherits the 256 MiB file size limit. Verify the
            // transfer and the vendor signature before publishing any file.
            commands.push((
                "fetch ClamAV database",
                format!(
                    "need=no; if [ ! -e \"$dst/{name}.cvd\" ] && [ ! -e \"$dst/{name}.cld\" ]; then need=yes; \
                     (ulimit -f 524288 && fetch -qAd -T 120 -o {name}.cvd {base}/{name}.cvd); fi"
                ),
            ));
            commands.push((
                "verify ClamAV database SHA-256",
                format!(
                    "if [ \"$need\" = yes ]; then [ \"$(sha256 -q {name}.cvd)\" = {} ]; fi",
                    hex::encode(digest)
                ),
            ));
            commands.push((
                "verify ClamAV database signature",
                format!(
                    "if [ \"$need\" = yes ]; then sigtool --info {name}.cvd >info 2>&1 && \
                     grep -Exq 'Verification OK\\.?[[:space:]]*' info; fi"
                ),
            ));
        }
        // Publish without clobbering a concurrent freshclam download. A
        // partial run leaves only complete verified files for the next run.
        commands.push((
            "install verified ClamAV databases",
            "(for n in main daily bytecode; do f=$n.cvd; [ -f \"$f\" ] || continue; \
             [ ! -e \"$dst/$n.cld\" ] && [ ! -L \"$dst/$n.cld\" ] && [ ! -e \"$dst/$f\" ] && \
             chmod 0644 \"$f\" && chown clamav:clamav \"$f\" && ln -h \"$f\" \"$dst/$f\" && \
             [ \"$f\" -ef \"$dst/$f\" ] || exit 1; done)"
                .into(),
        ));
        self.install_content(&commands).await
    }

    /// Stage guestd, its startup script, and the ICAP trust probe responder.
    /// Running processes keep their old executables until the operator
    /// restarts the guest. Configuration and trust material are unchanged.
    pub async fn stage_cache_agent(
        &mut self,
        bundle: &crate::bundle_server::BundleServer,
    ) -> Result<(), BootstrapError> {
        use base64::Engine;
        let hex = |s: &str, n| {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        let prefix = format!("https://{}/bundle/", bundle.local_addr);
        let pin = bundle.curl_pin.strip_prefix("sha256//");
        if bundle.local_addr.ip().is_unspecified()
            || bundle.local_addr.port() == 0
            || !bundle.url.strip_prefix(&prefix).is_some_and(|s| hex(s, 32))
            || !hex(&bundle.file_sha256, 64)
            || !pin.is_some_and(|s| {
                s.len() == 44
                    && base64::engine::general_purpose::STANDARD
                        .decode(s)
                        .is_ok_and(|b| b.len() == 32)
            })
        {
            return Err(BootstrapError::Config("invalid guest agent bundle".into()));
        }
        let fetch = format!(
            "(ulimit -f 524288 && curl -q --fail --silent --insecure --noproxy '*' \
             --pinnedpubkey '{}' --connect-timeout 30 --max-time 90 -o bundle.tar -- '{}')",
            bundle.curl_pin, bundle.url
        );
        let verify = format!("[ \"$(sha256 -q bundle.tar)\" = {} ]", bundle.file_sha256);
        let abi = format!(
            "major={} && kernel=$(uname -r) && userland=$(freebsd-version -u) && \
             [ \"${{kernel%%.*}}\" = \"$major\" ] && [ \"${{userland%%.*}}\" = \"$major\" ] && \
             [ \"$(uname -m)\" = amd64 ]",
            self.cfg.expected_freebsd_major
        );
        let commands = cache_agent_commands(&fetch, &verify, &abi);
        // The URL carries the one-time download token.
        self.cfg.redact.push(Secret::new(bundle.url.clone()));
        let result = self.install_content(&commands).await;
        self.cfg.redact.pop();
        result
    }

    async fn install_content(
        &mut self,
        commands: &[(&'static str, impl AsRef<str>)],
    ) -> Result<(), BootstrapError> {
        if commands.iter().any(|(_, c)| {
            c.as_ref().len() > MAX_DIAGNOSTIC_COMMAND || c.as_ref().contains(['\n', '\r'])
        }) {
            return Err(BootstrapError::Config(
                "invalid guest provisioning console command".into(),
            ));
        }
        self.login().await?;
        let install = async {
            for (step, cmd) in commands {
                let (status, _) = self
                    .command(Stage::Execute, None, cmd.as_ref(), self.deadline())
                    .await?;
                if status != 0 {
                    return Err(BootstrapError::SecurityContent { step, status });
                }
            }
            Ok(())
        }
        .await;
        // Logout runs the cleanup trap even on a failed check. Keep the
        // first failure if the console also goes away during logout.
        let logout = self.logout().await;
        install.and(logout)
    }

    /// Diagnostics session (design 10.3 "guest service list", live VM
    /// validation): logs in with the configured credentials, runs each
    /// read-only `commands` entry in the automaton's shell and returns its
    /// exit status and output (redacted like the transcript), then leaves
    /// the shell and the console menu so the next session finds `login:`.
    /// Commands run as root: pass only fixed, read-only command lines.
    pub async fn diagnose(
        &mut self,
        commands: &[String],
    ) -> Result<Vec<ConsoleCommandOutput>, BootstrapError> {
        if commands
            .iter()
            .any(|c| c.trim().is_empty() || c.contains(['\n', '\r']))
        {
            return Err(BootstrapError::Config(
                "diagnostic commands must be single non-empty lines".into(),
            ));
        }
        if let Some(c) = commands.iter().find(|c| c.len() > MAX_DIAGNOSTIC_COMMAND) {
            return Err(BootstrapError::Config(format!(
                "diagnostic command of {} bytes exceeds {MAX_DIAGNOSTIC_COMMAND} (console receive ring): {}",
                c.len(),
                c.chars().take(60).collect::<String>()
            )));
        }
        self.login().await?;
        let mut out = Vec::with_capacity(commands.len());
        for cmd in commands {
            let until = self.deadline();
            let (status, output) = self.command(Stage::Probe, None, cmd, until).await?;
            out.push(ConsoleCommandOutput {
                command: cmd.clone(),
                status,
                output: self.redact_received(output),
            });
        }
        self.logout().await?;
        Ok(out)
    }

    /// Leaves the root shell and the console menu and waits for `login:`.
    /// The logout option is sent only once the menu prompt is shown: sent
    /// right after `exit`, the 26.7 console menu discarded it while it was
    /// redrawn and the next session found the menu still logged in (live
    /// VM, refused as an unprotected console).
    async fn logout(&mut self) -> Result<(), BootstrapError> {
        let stage = Stage::Probe;
        let until = self.deadline();
        self.send_line(stage, "exit").await?;
        let re = Self::re(&format!(
            "({})|({})",
            regex::escape(prompts::MENU),
            regex::escape(prompts::LOGIN)
        ))?;
        let (_, caps) = self.expect(stage, &re, until).await?;
        if caps.get(2).is_some_and(|s| !s.is_empty()) {
            return Ok(());
        }
        // On the live 26.7 console the menu sometimes ends by itself
        // (`read: read error`) and getty prints `login:`; the option is then
        // not sent, or it would be taken as a user name.
        let login = Self::re(&regex::escape(prompts::LOGIN))?;
        let settle = (Instant::now() + MENU_SETTLE).min(until);
        if self.read_until(stage, &login, settle).await?.is_some() {
            return Ok(());
        }
        self.send_line(stage, MENU_LOGOUT_OPTION).await?;
        self.expect(stage, &login, until).await?;
        Ok(())
    }

    /// Runs the whole sequence.
    pub async fn run(
        &mut self,
        script: &FirstBootScript,
    ) -> Result<BootstrapReport, BootstrapError> {
        self.login().await?;
        let (opnsense_version, freebsd_release, freebsd_major) = self.probe().await?;
        let (chunks, chunk_retries) = self.upload(script).await?;
        let until = self.deadline();
        let digest = self
            .checked(Stage::Verify, &format!("sha256 -q {REMOTE_SCRIPT}"), until)
            .await?;
        if digest != script.sha256_hex() {
            return Err(BootstrapError::ScriptDigest);
        }
        let report = self.execute().await?;
        match &report.result {
            Some(FirstBootResult::Ok) => {}
            Some(FirstBootResult::Failed { step }) => {
                return Err(BootstrapError::ScriptFailed {
                    step: step.clone(),
                    errors: report.errors.clone(),
                });
            }
            None => return Err(BootstrapError::Timeout(Stage::Execute)),
        }
        let webgui_sha256 = report
            .webgui_sha256
            .clone()
            .ok_or(BootstrapError::MissingFingerprint)?;
        if let Some(expected) = self.cfg.expected_webgui_sha256 {
            let expected = hex::encode(expected);
            if !expected.eq_ignore_ascii_case(&webgui_sha256) {
                return Err(BootstrapError::WebguiFingerprintMismatch {
                    expected,
                    reported: webgui_sha256,
                });
            }
        }
        Ok(BootstrapReport {
            opnsense_version,
            freebsd_release,
            freebsd_major,
            webgui_sha256,
            first_boot: report,
            chunks,
            chunk_retries,
        })
    }
}

/// Keep each line short enough for the serial console. Only the pinned
/// download and the two host-supplied checks vary. Never run or source
/// anything from the archive during staging.
fn cache_agent_commands<'a>(
    fetch: &'a str,
    verify: &'a str,
    abi: &'a str,
) -> Vec<(&'static str, &'a str)> {
    vec![
        (
            "check guest agent parent directories",
            r#"dir_ok() { [ ! -L "$1" ] && case $(stat -f '%u:%Op' "$1") in 0:407[0145][0145]) :;; *) false;; esac; }; base=/usr/local/vopnsense && bin=$base/bin/vop-guestd && icap=$base/bin/vop-icapd && rc=/usr/local/etc/rc.d/vop_guestd && (for d in /usr /usr/local /usr/local/etc /usr/local/etc/rc.d; do dir_ok "$d" || exit 1; done)"#,
        ),
        // Older bundles inherited umask 002. Tighten only the exact
        // root:wheel modes from those archives. Check each parent before
        // descending and recheck the result with the normal guards.
        (
            "prepare legacy bundle permissions check",
            r#"harden() { [ ! -L "$1" ] && if [ "$(stat -f '%u:%g:%Op' "$1")" = "0:0:$2" ]; then { [ "$2" != 100664 ] || [ "$(stat -f %l "$1")" = 1 ]; } && chmod -h "$3" "$1"; fi; }"#,
        ),
        (
            "check guest agent installation directories",
            r#"harden "$base" 40775 0755 && dir_ok "$base" && harden "$base/bin" 40775 0755 && dir_ok "$base/bin""#,
        ),
        (
            "check installed guest agent and ICAP files",
            r#"safe() { [ ! -L "$1" ] && [ -f "$1" ] && [ -s "$1" ] && case $(stat -f '%u:%Op' "$1") in 0:100[4567][0145][0145]) :;; *) false;; esac; }; (for f in "$bin" "$icap" "$rc"; do safe "$f" && [ -x "$f" ] || exit 1; done)"#,
        ),
        (
            "create private guest agent workspace",
            r#"umask 077 && work=$(mktemp -d "$base/.agent-stage.XXXXXXXXXX") && trap 'cd / && rm -rf "$work"' EXIT && cd "$work""#,
        ),
        // Keep the same order and relative names as the bundle manifest.
        // A separate receipt covers only the three files being updated.
        (
            "identify guest agent and ICAP files",
            r#"receipt() { b=$(sha256 -q "$1") && i=$(sha256 -q "$2") && r=$(sha256 -q "$3") && printf '%s  ./bin/vop-guestd\n%s  ./bin/vop-icapd\n%s  ./rc.d/vop_guestd\n' "$b" "$i" "$r"; }; receipt "$bin" "$icap" "$rc" > old"#,
        ),
        (
            "prepare guest bundle manifest check",
            r#"manifest() { grep -E '  \./(bin/vop-(guestd|icapd)|rc\.d/vop_guestd)$' "$1"; }; original() { m=$base/SHA256SUMS && harden "$m" 100664 0644 && safe "$m" && manifest "$m" > initial; }"#,
        ),
        // Earlier cache upgrades recorded guestd and its rc script only.
        // Verify that exact pair against the old receipt. The untouched
        // ICAP executable must still match its first-boot digest.
        (
            "prepare legacy two-file receipt check",
            r#"legacy() { sed '2d' old > pair && cmp -s pair "$stamp" && original && sed -n '2p' old > probe && grep -F '  ./bin/vop-icapd' initial > installed && cmp -s probe installed; }"#,
        ),
        (
            "refuse locally modified guest agent, ICAP responder or rc script",
            r#"stamp=$base/.cache-agent.sha256 && if [ -e "$stamp" ] || [ -L "$stamp" ]; then safe "$stamp" && { cmp -s old "$stamp" || legacy; }; else original && cmp -s initial old; fi"#,
        ),
        ("check running FreeBSD ABI", abi),
        ("fetch pinned guest agent bundle", fetch),
        ("verify guest agent bundle SHA-256", verify),
        (
            "identify guest bundle directory",
            r#"tar -tf bundle.tar > names && root=$(head -n 1 names) && printf '%s\n' "$root" | grep -Eq '^vop-guest-[0-9][a-zA-Z0-9.+_-]*/$'"#,
        ),
        // Extract to stdout only. No archive path, symlink, permission or
        // owner is ever installed by tar.
        (
            "extract guest agent and ICAP files",
            r#"(ulimit -f 524288 && for f in BUNDLE_INFO SHA256SUMS bin/vop-guestd bin/vop-icapd rc.d/vop_guestd; do [ "$(grep -Fxc "$root$f" names)" = 1 ] && tar -xOf bundle.tar "$root$f" > "${f##*/}" && [ -s "${f##*/}" ] || exit 1; done)"#,
        ),
        (
            "verify guest agent ABI",
            r#"version=${root#vop-guest-} && [ "$(wc -l < BUNDLE_INFO)" -eq 4 ] && grep -Fxq "VOP_VERSION=${version%/}" BUNDLE_INFO && grep -Fxq "FREEBSD_MAJOR=$major" BUNDLE_INFO && grep -Eq "^FREEBSD_RELEASE=$major\.[0-9]+-" BUNDLE_INFO && grep -Fxq ARCH=amd64 BUNDLE_INFO"#,
        ),
        (
            "verify guest agent, ICAP responder and rc script",
            r#"receipt vop-guestd vop-icapd vop_guestd > next && manifest SHA256SUMS > staged && cmp -s staged next && sh -n vop_guestd && grep -Fxq "vop_guestd_bin=\"$bin\"" vop_guestd"#,
        ),
        (
            "prepare guest agent and ICAP permissions",
            r#"chown root:wheel vop-guestd vop-icapd vop_guestd next && chmod 0755 vop-guestd vop-icapd && chmod 0555 vop_guestd && chmod 0600 next"#,
        ),
        // Hard links preserve the old files and prove that both target
        // directories share the workspace filesystem for atomic renames.
        (
            "back up guest agent, ICAP responder and rc script",
            r#"if ! cmp -s old next; then save=$(mktemp -d "$base/agent-backup.XXXXXXXXXX") && ln "$bin" "$save/vop-guestd" && ln "$icap" "$save/vop-icapd" && ln "$rc" "$save/vop_guestd" && cp old "$save/SHA256SUMS"; fi"#,
        ),
        (
            "prepare guest agent and ICAP rollback",
            r#"rollback() { [ -e next ] || return 0; [ -e vop-guestd ] || mv -f "$save/vop-guestd" "$bin"; [ -e vop-icapd ] || mv -f "$save/vop-icapd" "$icap"; [ -e vop_guestd ] || mv -f "$save/vop_guestd" "$rc"; }"#,
        ),
        // Publish the receipt last. If a rename fails or the shell exits
        // before that point, put the originals back before cleaning up.
        (
            "publish guest agent, ICAP responder and rc script",
            r#"if ! cmp -s old next; then (trap 'rollback' EXIT && trap 'exit 1' HUP INT TERM && mv -f vop-guestd "$bin" && mv -f vop-icapd "$icap" && mv -f vop_guestd "$rc" && mv -f next "$stamp" && trap - EXIT); fi"#,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream};

    #[derive(Clone)]
    struct Fake {
        menu: bool,
        password: &'static str,
        uname: &'static str,
        version: &'static str,
        corrupt_chunks: u32,
        result: String,
        silent: bool,
        close_after_login: bool,
        tamper_script: bool,
        /// Deliver the first-boot output byte by byte.
        trickle: bool,
        start_at_menu: bool,
        /// The menu shown after `exit` ends by itself with `login:`.
        menu_ends: bool,
        /// Reply to console commands outside of the first-boot sequence.
        other_command: fn(&str) -> (i32, String),
    }

    impl Default for Fake {
        fn default() -> Self {
            Fake {
                menu: true,
                password: "opnsense",
                uname: "15.0-RELEASE-p2",
                version: "26.7_1",
                corrupt_chunks: 0,
                result: format!(
                    "VOP-FB-STEP config\r\nVOP-FB-WEBGUI-SHA256 {}\r\nVOP-FB-RESULT ok\r\n",
                    "ef".repeat(32)
                ),
                silent: false,
                close_after_login: false,
                tamper_script: false,
                trickle: false,
                start_at_menu: false,
                menu_ends: false,
                other_command: |_| (127, "sh: not found".to_owned()),
            }
        }
    }

    async fn console(io: DuplexStream, mut f: Fake) -> Vec<u8> {
        let (r, mut w) = tokio::io::split(io);
        let mut lines = BufReader::new(r).lines();
        let mut state = "login";
        let mut echo = true;
        let mut heredoc: Option<Vec<String>> = None;
        let mut chunk = Vec::new();
        let mut script = Vec::new();
        let end = Regex::new(r#"^(.*); echo __VOP_""END_(\d+)_\$\?__$"#).unwrap();
        let hexre = Regex::new(r"= ([0-9a-f]{64}) \]").unwrap();
        if f.silent {
            while let Ok(Some(_)) = lines.next_line().await {}
            return script;
        }
        if f.start_at_menu {
            let _ = w
                .write_all(b"\r\n  0) Logout  8) Shell\r\n\r\nEnter an option: ")
                .await;
            state = "menu";
        } else {
            let _ = w
                .write_all(b"\r\nFreeBSD/amd64 (OPNsense.localdomain) (ttyu0)\r\n\r\nlogin: ")
                .await;
        }
        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim_end_matches('\r').to_owned();
            let mut out = String::new();
            match state {
                "login" => {
                    if line == "root" {
                        out.push_str("Password:");
                        state = "password";
                    } else {
                        out.push_str("login: ");
                    }
                }
                "password" => {
                    if line == f.password {
                        if f.close_after_login {
                            return script;
                        }
                        if f.menu {
                            out.push_str("\r\n  0) Logout  8) Shell\r\n\r\nEnter an option: ");
                            state = "menu";
                        } else {
                            out.push_str("\r\nroot@OPNsense:~ # ");
                            state = "shell";
                        }
                    } else {
                        out.push_str("\r\nLogin incorrect\r\nlogin: ");
                        state = "login";
                    }
                }
                "menu" => {
                    if line == "8" {
                        out.push_str("\r\nroot@OPNsense:~ # ");
                        state = "shell";
                    } else if line == "0" {
                        out.push_str("\r\nlogin: ");
                        state = "login";
                    }
                }
                _ => {
                    if echo {
                        out.push_str(&line);
                        out.push_str("\r\n");
                    }
                    if let Some(h) = heredoc.as_mut() {
                        if line == "VOP_EOF" {
                            let joined: String = h.concat();
                            chunk = base64::engine::general_purpose::STANDARD
                                .decode(joined)
                                .unwrap();
                            heredoc = None;
                        } else {
                            h.push(line.clone());
                            out.push_str(prompts::PS2_MARKER);
                        }
                    } else if line.starts_with("cat > /tmp/vopfb.c <<'VOP_EOF'") {
                        heredoc = Some(Vec::new());
                        out.push_str(prompts::PS2_MARKER);
                    } else if line == "exit" {
                        echo = true;
                        if f.menu && f.menu_ends {
                            out.push_str("\r\n  0) Logout  8) Shell\r\n\r\nEnter an option: ");
                            out.push_str("read: read error: Input/output error\r\nlogin: ");
                            state = "login";
                        } else if f.menu {
                            out.push_str("\r\n  0) Logout  8) Shell\r\n\r\nEnter an option: ");
                            state = "menu";
                        } else {
                            out.push_str("\r\nlogin: ");
                            state = "login";
                        }
                    } else if line == "exec /bin/sh" {
                    } else if line.starts_with("set +o emacs +o vi; stty -echo") {
                        echo = false;
                        out.push_str("__VOP_PS__ ");
                    } else if line == "sh /tmp/vopfb.sh" && f.trickle {
                        for b in f.result.bytes() {
                            let _ = w.write_all(&[b]).await;
                            let _ = w.flush().await;
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    } else if line == "sh /tmp/vopfb.sh" {
                        out.push_str(&f.result);
                    } else if let Some(c) = end.captures(&line) {
                        let cmd = c.get(1).unwrap().as_str();
                        let n = c.get(2).unwrap().as_str();
                        let (rc, o) = match cmd {
                            "opnsense-version -v" => (0, f.version.to_owned()),
                            "uname -r" => (0, f.uname.to_owned()),
                            c if c.starts_with("umask 077") => {
                                script.clear();
                                (0, String::new())
                            }
                            c if c.starts_with("[ \"$(b64decode") => {
                                let want = hexre
                                    .captures(c)
                                    .unwrap()
                                    .get(1)
                                    .unwrap()
                                    .as_str()
                                    .to_owned();
                                if f.corrupt_chunks > 0 {
                                    f.corrupt_chunks -= 1;
                                    (1, String::new())
                                } else if hex::encode(Sha256::digest(&chunk)) == want {
                                    script.extend_from_slice(&chunk);
                                    (0, String::new())
                                } else {
                                    (1, String::new())
                                }
                            }
                            "sha256 -q /tmp/vopfb.sh" => {
                                if f.tamper_script {
                                    script.push(b'x');
                                }
                                (0, hex::encode(Sha256::digest(&script)))
                            }
                            c if c.starts_with("rm -f") => (0, String::new()),
                            _ => (f.other_command)(cmd),
                        };
                        // A stale marker first, to exercise the sequence check.
                        out.push_str(&format!(
                            "__VOP_END_0_0__\r\n{o}\r\n__VOP_END_{n}_{rc}__\r\n__VOP_PS__ "
                        ));
                    }
                }
            }
            if !out.is_empty() && w.write_all(out.as_bytes()).await.is_err() {
                break;
            }
        }
        script
    }

    fn script() -> FirstBootScript {
        // Not a multiple of the chunk size, with bytes of every value.
        let text: String = (0..10_000)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        FirstBootScript::from_text(Secret::new(format!("#!/bin/sh\n{text}\n")))
    }

    fn cfg() -> BootstrapConfig {
        let mut c = BootstrapConfig::new(15);
        c.stage_timeout = Duration::from_secs(5);
        c.execute_timeout = Duration::from_secs(5);
        c.expected_series = Some("26.7".into());
        c.redact = vec![Secret::new("topsecretapi".into())];
        c
    }

    async fn drive(
        f: Fake,
        c: BootstrapConfig,
    ) -> (Result<BootstrapReport, BootstrapError>, Transcript, Vec<u8>) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let fake = tokio::spawn(console(b, f));
        let s = script();
        let mut auto = Automaton::new(a, c).unwrap();
        let r = auto.run(&s).await;
        let t = auto.into_transcript();
        let uploaded = fake.await.unwrap();
        (r, t, uploaded)
    }

    #[tokio::test]
    async fn cache_agent_is_pinned_checked_and_staged_without_restart() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bundle.tar.zst");
        std::fs::write(&file, b"test bundle").unwrap();
        let addr = "127.0.0.1".parse().unwrap();
        let mut bundle = crate::bundle_server::start(crate::bundle_server::BundleServerConfig {
            bind: (addr, 0).into(),
            file,
            timeout: Duration::from_secs(60),
            identity: Some(crate::x509::SelfSigned::generate_for_test(addr)),
            allowed_peer: Some(addr),
        })
        .await
        .unwrap();
        // The scripted console never downloads a file.
        bundle.abort();
        let (a, b) = tokio::io::duplex(1 << 16);
        let mut c = cfg();
        c.nudge_interval = Duration::from_millis(40);
        let mut auto = Automaton::new(a, c).unwrap();
        for field in ["url", "pin", "digest"] {
            let (url, pin, digest) = (
                bundle.url.clone(),
                bundle.curl_pin.clone(),
                bundle.file_sha256.clone(),
            );
            match field {
                "url" => bundle.url.push_str("';false"),
                "pin" => bundle.curl_pin = "sha256//AA==".into(),
                _ => bundle.file_sha256 = "AB".repeat(32),
            }
            assert!(matches!(
                auto.stage_cache_agent(&bundle).await,
                Err(BootstrapError::Config(_))
            ));
            (bundle.url, bundle.curl_pin, bundle.file_sha256) = (url, pin, digest);
        }
        assert_eq!(auto.transcript().entries().count(), 0);
        let fake = tokio::spawn(console(
            b,
            Fake {
                other_command: |_| (0, String::new()),
                menu_ends: true,
                ..Fake::default()
            },
        ));
        auto.stage_cache_agent(&bundle).await.unwrap();
        let sent: String = auto
            .transcript()
            .entries()
            .filter(|e| e.direction == Direction::Sent)
            .map(|e| {
                assert!(e.text.len() < 384 && e.text.lines().count() == 1, "{e:?}");
                e.text.as_str()
            })
            .collect();
        assert!(!sent.contains(&bundle.url));
        assert!(sent.contains(&format!("--pinnedpubkey '{}'", bundle.curl_pin)));
        assert!(sent.contains(&bundle.file_sha256));
        let position = |s: &str| sent.find(s).unwrap();
        assert!(position("sha256 -q bundle.tar") < position("tar -tf"));
        assert!(position("tar -xOf") < position("FREEBSD_MAJOR="));
        assert!(position("FREEBSD_MAJOR=") < position("agent-backup."));
        assert!(position("agent-backup.") < position("mv -f vop-guestd"));
        assert!(position("mv -f vop-icapd") < position("mv -f next"));
        assert!(!sent.contains("restart"));
        assert!(sent.ends_with("exit\n"));
        assert_eq!(
            auto.diagnose(&["uname -r".into()]).await.unwrap()[0].status,
            0
        );
        drop(auto);
        fake.await.unwrap();

        let (a, b) = tokio::io::duplex(1 << 16);
        let fake = tokio::spawn(console(
            b,
            Fake {
                other_command: |c| (i32::from(c.contains("FREEBSD_MAJOR=")), String::new()),
                menu_ends: true,
                ..Fake::default()
            },
        ));
        let mut auto = Automaton::new(a, cfg()).unwrap();
        assert!(matches!(
            auto.stage_cache_agent(&bundle).await,
            Err(BootstrapError::SecurityContent {
                step: "verify guest agent ABI",
                status: 1,
            })
        ));
        assert!(!auto.transcript().render().contains("agent-backup."));
        drop(auto);
        fake.await.unwrap();
    }

    #[test]
    fn cache_agent_hardens_only_legacy_root_wheel_entries() {
        // Run the actual guard with FreeBSD stat/chmod stubs. No test
        // needs real root ownership or permission to change a system file.
        let commands = cache_agent_commands("", "", "");
        let (_, harden) = commands
            .iter()
            .find(|(_, cmd)| cmd.starts_with("harden()"))
            .unwrap();
        let script = format!(
            r#"stat() {{ if [ "$2" = %l ]; then echo "$links"; else echo "$mode"; fi; }}
chmod() {{ [ "$1" = -h ] && [ "$3" = "$target" ] && echo "$2"; }}
{harden}
harden "$target" "$old" "$new"
"#
        );
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        for (old, new) in [("40775", "0755"), ("100664", "0644")] {
            for (mode, symlink, links, changed) in [
                (format!("0:0:{old}"), false, "1", true),
                (format!("0:1:{old}"), false, "1", false),
                (format!("1:0:{old}"), false, "1", false),
                (format!("0:0:{old}"), true, "1", false),
                ("0:0:40777".to_owned(), false, "1", false),
                ("0:0:100664".to_owned(), false, "2", false),
            ] {
                let out = std::process::Command::new("sh")
                    .args(["-c", &script])
                    .env("mode", &mode)
                    .env("target", if symlink { &link } else { dir.path() })
                    .env("links", links)
                    .env("old", old)
                    .env("new", new)
                    .output()
                    .unwrap();
                assert_eq!(
                    String::from_utf8(out.stdout).unwrap().trim(),
                    if changed { new } else { "" },
                    "{mode}, symlink={symlink}, links={links}"
                );
            }
        }
    }

    #[test]
    fn cache_agent_upgrade_checks_legacy_and_current_receipts() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        // Exercise the staging commands in a temporary prefix. Substitute
        // only console paths, FreeBSD tools, ownership and the download.
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let bin = base.join("bin/vop-guestd");
        let icap = base.join("bin/vop-icapd");
        let rc = base.join("rc.d/vop_guestd");
        let stamp = base.join(".cache-agent.sha256");
        let folder = base.join("vop-guest-1.0");
        for root in [base, folder.as_path()] {
            fs::create_dir_all(root.join("bin")).unwrap();
            fs::create_dir_all(root.join("rc.d")).unwrap();
        }
        let contents =
            |name: &str, value: &str| format!("{}  ./{name}\n", hex::encode(Sha256::digest(value)));
        let guest = contents("bin/vop-guestd", "old agent");
        let responder = contents("bin/vop-icapd", "old ICAP");
        let startup = contents("rc.d/vop_guestd", "old rc");
        let first = base.join("SHA256SUMS");
        fs::write(&first, format!("{guest}{responder}{startup}")).unwrap();
        for (file, value) in [(&bin, "old agent"), (&icap, "old ICAP"), (&rc, "old rc")] {
            fs::write(file, value).unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rc_text = format!("vop_guestd_bin=\"{}\"\n", bin.display());
        let mut next = String::new();
        for (file, value) in [
            ("bin/vop-guestd", "new agent"),
            ("bin/vop-icapd", "new ICAP"),
            ("rc.d/vop_guestd", rc_text.as_str()),
        ] {
            fs::write(folder.join(file), value).unwrap();
            next.push_str(&contents(file, value));
        }
        fs::write(folder.join("SHA256SUMS"), &next).unwrap();
        fs::write(
            folder.join("BUNDLE_INFO"),
            "FREEBSD_RELEASE=15.1-RELEASE\nFREEBSD_MAJOR=15\nARCH=amd64\nVOP_VERSION=1.0\n",
        )
        .unwrap();
        let mut script = String::from(
            r#"base="$PWD"
bin="$base/bin/vop-guestd"
icap="$base/bin/vop-icapd"
rc="$base/rc.d/vop_guestd"
stat() { echo 0:100755; }
sha256() { sha256sum "$2" | cut -d ' ' -f1; }
chown() { :; }
harden() { [ ! -L "$1" ]; }
"#,
        );
        for (_, cmd) in cache_agent_commands(
            r#"tar -C "$base" -cf bundle.tar vop-guest-1.0"#,
            "true",
            "major=15",
        )
        .into_iter()
        .skip_while(|(step, _)| *step != "check installed guest agent and ICAP files")
        {
            // The console checks the final status of each line, including
            // failed tests before && which set -e would otherwise ignore.
            script.push_str(cmd);
            script.push_str("\n[ \"$?\" = 0 ] || exit 1\n");
        }
        let check = |case: &str, ok| {
            let out = Command::new("sh")
                .args(["-c", &script])
                .current_dir(base)
                .output()
                .unwrap();
            assert_eq!(out.status.success(), ok, "{case}: {out:?}");
        };
        // First-boot checks cover all three files before any backup.
        fs::write(&icap, "unexpected").unwrap();
        check("first boot modified responder", false);
        fs::write(&icap, "old ICAP").unwrap();
        fs::write(folder.join("bin/vop-icapd"), "bad archive content").unwrap();
        check("tampered replacement", false);
        fs::write(folder.join("bin/vop-icapd"), "new ICAP").unwrap();
        // The legacy receipt supersedes only the agent and rc digests.
        fs::write(&stamp, format!("{guest}{startup}")).unwrap();
        fs::write(
            &first,
            format!("earlier  ./bin/vop-guestd\n{responder}earlier  ./rc.d/vop_guestd\n"),
        )
        .unwrap();
        fs::write(&icap, "unexpected").unwrap();
        check("legacy modified responder", false);
        fs::write(&icap, "old ICAP").unwrap();
        fs::write(&bin, "unexpected").unwrap();
        check("legacy modified guest agent", false);
        fs::write(&bin, "old agent").unwrap();
        check("legacy upgrade", true);
        assert_eq!(fs::read_to_string(&stamp).unwrap(), next);
        assert_eq!(fs::read_to_string(&icap).unwrap(), "new ICAP");
        check("idempotent repeat", true);
        let backups = fs::read_dir(base)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("agent-backup."))
            .collect::<Vec<_>>();
        assert_eq!(backups.len(), 1);
        assert_eq!(
            fs::read_to_string(backups[0].path().join("vop-icapd")).unwrap(),
            "old ICAP"
        );
        fs::write(&icap, "old ICAP").unwrap();
        check("modified after upgrade", false);
    }

    #[test]
    fn cache_agent_publication_restores_all_files_if_any_rename_fails() {
        // Exercise the real shell transaction against disposable files.
        // None of the installation paths or network commands are run.
        let mut script = String::from(
            r#"set -e
base="$PWD"
bin="$base/current-bin"
icap="$base/current-icap"
rc="$base/current-rc"
stamp="$base/receipt"
mv() { [ "$2" != "$FAIL" ] && command mv "$@"; }
"#,
        );
        for (_, command) in cache_agent_commands("", "", "")
            .into_iter()
            .skip_while(|(step, _)| *step != "back up guest agent, ICAP responder and rc script")
        {
            script.push_str(command);
            script.push('\n');
        }
        for fail in ["", "vop-guestd", "vop-icapd", "vop_guestd", "next"] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path();
            let files = [
                ("current-bin", "vop-guestd"),
                ("current-icap", "vop-icapd"),
                ("current-rc", "vop_guestd"),
                ("receipt", "next"),
            ];
            std::fs::write(base.join("old"), "old receipt").unwrap();
            for (current, staged) in files {
                std::fs::write(base.join(current), format!("old {current}")).unwrap();
                std::fs::write(base.join(staged), format!("new {current}")).unwrap();
            }
            let out = std::process::Command::new("sh")
                .current_dir(base)
                .env("FAIL", fail)
                .args(["-c", &script])
                .output()
                .unwrap();
            assert_eq!(out.status.success(), fail.is_empty(), "{fail}: {out:?}");
            let version = if fail.is_empty() { "new" } else { "old" };
            for (current, _) in files {
                assert_eq!(
                    std::fs::read_to_string(base.join(current)).unwrap(),
                    format!("{version} {current}")
                );
            }
        }
    }

    #[tokio::test]
    async fn security_content_verifies_before_installing_and_logs_out() {
        let (result, sent) = security_session(false, |_| (0, String::new())).await;
        result.unwrap();
        let index = |text: &str| {
            sent.find(text)
                .unwrap_or_else(|| panic!("{text:?} missing: {sent}"))
        };
        let workspace = index("mktemp -d /var/db/vop-ids.");
        let fetch = index("http://255.255.255.255:65535/pkgcache/security.tar");
        let verify = index(&format!("sha256 -q security.tar)\" = {}", "ab".repeat(32)));
        let extract = index("tar -xf security.tar");
        let rules = index("grep -Eq");
        let offline = index("dst=$base/ids-rules");
        let install = index("install -pS -m 0644 -o root -g wheel");
        assert!(workspace < fetch && fetch < verify && verify < extract);
        assert!(extract < rules && rules < offline && offline < install);
        assert!(index("[ ! -L \"$dst\" ]") < install);
        assert!(index("[ ! -L \"$file\" ]") < install);
        assert!(index("[ \"$src\" -nt \"$file\" ]") < install);
        assert!(index("rules/version.txt") < install);
        assert!(install < index("trap - EXIT"));
    }

    #[tokio::test]
    async fn security_content_rejects_bad_digest_and_logs_out_without_extracting() {
        let (result, sent) = security_session(false, |c| {
            (
                i32::from(c.contains("sha256 -q security.tar")),
                String::new(),
            )
        })
        .await;
        assert!(
            matches!(
                result,
                Err(BootstrapError::SecurityContent {
                    step: "verify security.tar SHA-256",
                    status: 1
                })
            ),
            "{result:?}"
        );
        assert!(sent.contains("trap 'cd / && rm -rf \"$work\"' EXIT"));
        assert!(!sent.contains("tar -xf"));
        assert!(!sent.contains("install -pS"));
    }

    #[tokio::test]
    async fn antivirus_content_verifies_all_databases_before_publishing_and_logs_out() {
        let (result, sent) = security_session(true, |_| (0, String::new())).await;
        result.unwrap();
        let install = sent.find("ln -h").unwrap();
        let mut previous = sent.find("mktemp -d /var/db/vop-av.").unwrap();
        for (name, byte) in [("main", "ab"), ("daily", "cd"), ("bytecode", "ef")] {
            let url = format!("http://255.255.255.255:65535/pkgcache/clamav/{name}.cvd");
            let fetch = sent.find(&url).unwrap();
            let check = sent
                .find(&format!("sha256 -q {name}.cvd)\" = {}", byte.repeat(32)))
                .unwrap();
            let verify = sent.find(&format!("sigtool --info {name}.cvd")).unwrap();
            assert!(previous < fetch && fetch < check && check < verify && verify < install);
            assert!(sent.contains(&format!("[ ! -e \"$dst/{name}.cld\" ]")));
            assert!(sent.contains(&format!("[ ! -e \"$dst/{name}.cvd\" ]")));
            previous = verify;
        }
        assert_eq!(sent.matches("ulimit -f 524288").count(), 3);
        assert_eq!(sent.matches("grep -Exq 'Verification OK").count(), 3);
        assert!(sent.contains("[ ! -L \"$dst\" ]"));
        assert!(sent.contains("[ ! -L \"$f\" ]"));
        assert!(sent.contains("chmod 0644 \"$f\" && chown clamav:clamav \"$f\""));
        assert!(!sent.contains("restart"));
    }

    #[tokio::test]
    async fn antivirus_content_stops_before_install_on_bad_path_digest_or_signature() {
        for failure in [
            |c: &str| (i32::from(c.contains("id -u clamav")), String::new()),
            |c: &str| (i32::from(c.contains("sha256 -q daily.cvd")), String::new()),
            |c: &str| {
                (
                    i32::from(c.contains("sigtool --info bytecode.cvd")),
                    String::new(),
                )
            },
        ] {
            let (result, sent) = security_session(true, failure).await;
            assert!(matches!(
                result,
                Err(BootstrapError::SecurityContent { status: 1, .. })
            ));
            assert!(sent.contains("trap 'cd / && rm -rf \"$work\"' EXIT"));
            assert!(!sent.contains("ln -h"));
        }
    }

    async fn security_session(
        antivirus: bool,
        other_command: fn(&str) -> (i32, String),
    ) -> (Result<(), BootstrapError>, String) {
        let (a, b) = tokio::io::duplex(1 << 16);
        let fake = tokio::spawn(console(
            b,
            Fake {
                other_command,
                menu_ends: true,
                ..Fake::default()
            },
        ));
        let mut c = cfg();
        c.nudge_interval = Duration::from_millis(40);
        let mut auto = Automaton::new(a, c).unwrap();
        let repo = "255.255.255.255:65535".parse().unwrap();
        let result = if antivirus {
            auto.install_antivirus_content(repo, [[0xab; 32], [0xcd; 32], [0xef; 32]])
                .await
        } else {
            auto.install_security_content(repo, [0xab; 32]).await
        };
        let sent: String = auto
            .transcript()
            .entries()
            .filter(|e| e.direction == Direction::Sent)
            .map(|e| {
                assert!(e.text.len() < 384 && e.text.lines().count() == 1, "{e:?}");
                e.text.as_str()
            })
            .collect();
        assert!(sent.ends_with("exit\n"), "{sent}");
        // The next session must start at the protected login prompt.
        let out = auto.diagnose(&["uname -r".to_owned()]).await.unwrap();
        assert_eq!(out[0].status, 0);
        drop(auto);
        fake.await.unwrap();
        (result, sent)
    }

    #[tokio::test]
    async fn diagnose_waits_for_login_so_the_next_session_logs_in() {
        for (menu, menu_ends) in [(true, false), (true, true), (false, false)] {
            let (a, b) = tokio::io::duplex(1 << 16);
            let fake = tokio::spawn(console(
                b,
                Fake {
                    menu,
                    menu_ends,
                    ..Fake::default()
                },
            ));
            let mut c = cfg();
            c.nudge_interval = Duration::from_millis(40);
            let mut auto = Automaton::new(a, c).unwrap();
            for _ in 0..2 {
                let out = auto
                    .diagnose(&["uname -r".to_owned()])
                    .await
                    .unwrap_or_else(|e| {
                        panic!(
                            "menu={menu} ends={menu_ends}: {e:?} {:?}",
                            auto.transcript()
                                .entries()
                                .map(|e| e.text.clone())
                                .collect::<Vec<_>>()
                        )
                    });
                assert_eq!(out[0].status, 0, "menu={menu}");
            }
            let sent: Vec<String> = auto
                .transcript()
                .entries()
                .filter(|e| e.direction == Direction::Sent)
                .map(|e| e.text.clone())
                .collect();
            let logouts = sent.iter().filter(|s| s.as_str() == "0\n").count();
            assert_eq!(logouts, if menu && !menu_ends { 2 } else { 0 }, "{sent:?}");
            drop(auto);
            fake.abort();
        }
    }

    #[tokio::test]
    async fn diagnose_runs_commands_and_logs_out() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let fake = tokio::spawn(console(b, Fake::default()));
        let mut auto = Automaton::new(a, cfg()).unwrap();
        let out = auto
            .diagnose(&["uname -r".to_owned(), "pkg info -q".to_owned()])
            .await
            .unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(
            (out[0].status, out[0].output.as_str()),
            (0, "15.0-RELEASE-p2")
        );
        assert_eq!(out[1].command, "pkg info -q");
        assert_eq!(out[1].status, 127);
        let sent: Vec<String> = auto
            .transcript()
            .entries()
            .filter(|e| e.direction == Direction::Sent)
            .map(|e| e.text.clone())
            .collect();
        assert!(
            sent.ends_with(&["exit\n".to_owned(), "0\n".to_owned()]),
            "{sent:?}"
        );
        assert!(matches!(
            auto.diagnose(&["a\nb".to_owned()]).await,
            Err(BootstrapError::Config(_))
        ));
        assert!(matches!(
            auto.diagnose(&[" ".to_owned()]).await,
            Err(BootstrapError::Config(_))
        ));
        assert!(matches!(
            auto.diagnose(&["x".repeat(MAX_DIAGNOSTIC_COMMAND + 1)]).await,
            Err(BootstrapError::Config(m)) if m.contains("receive ring")
        ));
        drop(auto);
        fake.abort();
    }

    #[tokio::test]
    async fn full_run_with_menu_and_one_retry() {
        let f = Fake {
            corrupt_chunks: 1,
            ..Fake::default()
        };
        let (r, t, uploaded) = drive(f, cfg()).await;
        let r = r.unwrap();
        assert_eq!(uploaded, script().bytes());
        assert_eq!(r.chunks, 3);
        assert_eq!(r.chunk_retries, 1);
        assert_eq!(r.freebsd_major, 15);
        assert_eq!(r.opnsense_version, "26.7_1");
        assert_eq!(r.freebsd_release, "15.0-RELEASE-p2");
        assert_eq!(r.webgui_sha256, "ef".repeat(32));
        assert_eq!(r.first_boot.steps, vec!["config"]);
        let text = t.render();
        assert!(!text.contains("opnsense\n"), "password leaked: {text}");
        assert!(text.contains("<redacted>"));
        assert!(text.contains("<chunk 1/3: 4096 bytes <redacted>>"));
        let b64 = first_boot::b64_lines(&script().bytes()[..4096]);
        assert!(
            !text.contains(b64.lines().nth(1).unwrap()),
            "chunk content leaked"
        );
        assert!(text.contains("[probe] > opnsense-version -v"));
        assert_eq!(t.dropped(), 0);
        assert!(t.entries().any(|e| e.direction == Direction::Received));
    }

    #[tokio::test]
    async fn no_menu_shell() {
        let f = Fake {
            menu: false,
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(r.is_ok(), "{r:?}");
    }

    #[tokio::test]
    async fn refused_login() {
        let f = Fake {
            password: "other",
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(matches!(r, Err(BootstrapError::LoginRefused)), "{r:?}");
    }

    #[tokio::test]
    async fn freebsd_and_series_mismatch() {
        let f = Fake {
            uname: "14.3-RELEASE",
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(
            matches!(
                r,
                Err(BootstrapError::FreeBsdMismatch {
                    expected: 15,
                    found: 14
                })
            ),
            "{r:?}"
        );
        let f = Fake {
            version: "26.1.4",
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(
            matches!(r, Err(BootstrapError::SeriesMismatch { .. })),
            "{r:?}"
        );
        let f = Fake {
            version: "devel",
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(
            matches!(
                r,
                Err(BootstrapError::Probe {
                    what: "opnsense-version",
                    ..
                })
            ),
            "{r:?}"
        );
        let f = Fake {
            uname: "garbage",
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(
            matches!(r, Err(BootstrapError::Probe { what: "uname", .. })),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn chunk_failure_exhausts_attempts() {
        let f = Fake {
            corrupt_chunks: 3,
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(
            matches!(
                r,
                Err(BootstrapError::ChunkFailed {
                    index: 0,
                    attempts: 3
                })
            ),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn digest_mismatch() {
        let f = Fake {
            tamper_script: true,
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(matches!(r, Err(BootstrapError::ScriptDigest)), "{r:?}");
    }

    /// Live 26.7 finding: the serial console delivers single bytes and the
    /// failed step `bundle` was reported as `b`.
    #[tokio::test]
    async fn a_result_line_in_pieces_is_read_whole() {
        let f = Fake {
            trickle: true,
            result: "VOP-FB-STEP bundle\r\nVOP-FB-ERROR cannot download\r\nVOP-FB-RESULT fail bundle\r\n".into(),
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        match r {
            Err(BootstrapError::ScriptFailed { step, errors }) => {
                assert_eq!(step, "bundle");
                assert_eq!(errors, vec!["cannot download"]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn script_failure_and_missing_fingerprint() {
        let f = Fake { result: "VOP-FB-STEP bundle\r\nVOP-FB-ERROR sha256 mismatch\r\nVOP-FB-RESULT fail bundle\r\n".into(), ..Fake::default() };
        let (r, _, _) = drive(f, cfg()).await;
        match r {
            Err(BootstrapError::ScriptFailed { step, errors }) => {
                assert_eq!(step, "bundle");
                assert_eq!(errors, vec!["sha256 mismatch"]);
            }
            other => panic!("{other:?}"),
        }
        let f = Fake {
            result: "VOP-FB-RESULT ok\r\n".into(),
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(
            matches!(r, Err(BootstrapError::MissingFingerprint)),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn webgui_fingerprint_is_checked() {
        let mut c = cfg();
        c.expected_webgui_sha256 = Some([0xef; 32]);
        let (r, _, _) = drive(Fake::default(), c).await;
        assert_eq!(
            r.expect("matching fingerprint").webgui_sha256,
            "ef".repeat(32)
        );
        let mut c = cfg();
        c.expected_webgui_sha256 = Some([0x01; 32]);
        let (r, _, _) = drive(Fake::default(), c).await;
        match r {
            Err(BootstrapError::WebguiFingerprintMismatch { expected, reported }) => {
                assert_eq!(expected, "01".repeat(32));
                assert_eq!(reported, "ef".repeat(32));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn dvd_images_fail_closed() {
        let (a, _b) = tokio::io::duplex(64);
        let mut c = BootstrapConfig::new(15);
        c.image_kind = ImageKind::Dvd;
        match Automaton::new(a, c) {
            Err(BootstrapError::Config(m)) => assert!(m.contains("installer")),
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("DVD accepted"),
        }
    }

    #[tokio::test]
    async fn silent_console_times_out_and_redacts() {
        let mut c = cfg();
        c.stage_timeout = Duration::from_millis(150);
        c.nudge_interval = Duration::from_millis(40);
        let f = Fake {
            silent: true,
            ..Fake::default()
        };
        let (r, t, _) = drive(f, c).await;
        assert!(
            matches!(r, Err(BootstrapError::Timeout(Stage::Login))),
            "{r:?}"
        );
        assert!(
            t.entries()
                .filter(|e| e.direction == Direction::Sent)
                .count()
                >= 2,
            "nudges sent"
        );
    }

    #[tokio::test]
    async fn no_key_press_during_the_interface_assignment_countdown() {
        // Live 26.7 nano boot: the factory image asks for the interface
        // assignment; a nudge would start the interactive dialogue.
        let (a, b) = tokio::io::duplex(1 << 16);
        let (mut r, mut w) = tokio::io::split(b);
        let boot = tokio::spawn(async move {
            w.write_all(
                b"Default interfaces not found -- Running interface assignment option.\r\n\r\n",
            )
            .await
            .unwrap();
            w.write_all(format!("{} ", prompts::ASSIGNMENT).as_bytes())
                .await
                .unwrap();
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                w.write_all(b".").await.unwrap();
            }
            // Silence while the guest assigns and configures (longer than
            // the nudge interval), then the login prompt.
            tokio::time::sleep(Duration::from_millis(250)).await;
            w.write_all(b"\r\nFreeBSD/amd64 (OPNsense.internal) (ttyu0)\r\n\r\nlogin: ")
                .await
                .unwrap();
            let mut got = Vec::new();
            let mut tmp = [0u8; 256];
            while let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(100), r.read(&mut tmp)).await
            {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
            }
            got
        });
        let mut c = cfg();
        c.nudge_interval = Duration::from_millis(50);
        c.stage_timeout = Duration::from_millis(500);
        let mut auto = Automaton::new(a, c).unwrap();
        let r = auto.diagnose(&["true".to_owned()]).await;
        assert!(
            matches!(
                r,
                Err(BootstrapError::Timeout(Stage::Authenticate)
                    | BootstrapError::Closed(Stage::Authenticate))
            ),
            "{r:?}"
        );
        let sent: Vec<(Stage, String)> = auto
            .transcript()
            .entries()
            .filter(|e| e.direction == Direction::Sent)
            .map(|e| (e.stage, e.text.clone()))
            .collect();
        assert_eq!(
            sent,
            vec![(Stage::Authenticate, "root\n".to_owned())],
            "only the user name, no nudge"
        );
        assert_eq!(boot.await.unwrap(), b"root\n");
    }

    #[tokio::test]
    async fn unprotected_console_menu_is_refused() {
        // Live 26.7 VM before `disableconsolemenu` was rendered: the
        // console showed the root menu without a login. The automaton
        // refuses such a console instead of using it as a root session.
        let (a, b) = tokio::io::duplex(1 << 16);
        let fake = tokio::spawn(console(
            b,
            Fake {
                start_at_menu: true,
                ..Fake::default()
            },
        ));
        let mut auto = Automaton::new(a, cfg()).unwrap();
        let r = auto.diagnose(&["uname -r".to_owned()]).await;
        assert!(
            matches!(
                r,
                Err(BootstrapError::Probe {
                    what: "console login",
                    ..
                })
            ),
            "{r:?}"
        );
        let sent: Vec<String> = auto
            .transcript()
            .entries()
            .filter(|e| e.direction == Direction::Sent)
            .map(|e| e.text.clone())
            .collect();
        assert!(
            !sent
                .iter()
                .any(|t| t == "8\n" || t == "root\n" || t.contains(REDACTED)),
            "{sent:?}"
        );
        drop(auto);
        fake.abort();
    }

    #[tokio::test]
    async fn closed_console() {
        let f = Fake {
            close_after_login: true,
            ..Fake::default()
        };
        let (r, _, _) = drive(f, cfg()).await;
        assert!(
            matches!(r, Err(BootstrapError::Closed(Stage::Authenticate))),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn execute_timeout_and_received_redaction() {
        let mut c = cfg();
        c.execute_timeout = Duration::from_millis(200);
        let f = Fake {
            result: "VOP-FB-STEP config\r\napi topsecretapi here\r\n".into(),
            ..Fake::default()
        };
        let (r, t, _) = drive(f, c).await;
        assert!(
            matches!(r, Err(BootstrapError::Timeout(Stage::Execute))),
            "{r:?}"
        );
        let text = t.render();
        assert!(!text.contains("topsecretapi"));
        assert!(text.contains("api <redacted> here"));
    }

    #[test]
    fn parsers_and_config() {
        assert_eq!(freebsd_major("15.0-RELEASE-p2"), Some(15));
        assert_eq!(freebsd_major("14"), None);
        assert_eq!(freebsd_major(""), None);
        assert_eq!(opnsense_version("26.7").unwrap().series(), "26.7");
        assert_eq!(opnsense_version("26.7.2_1").unwrap().series(), "26.7");
        assert!(opnsense_version("26.7_x").is_none());
        assert!(opnsense_version("26.7.r1").is_none());
        let (a, _b) = tokio::io::duplex(64);
        let mut c = BootstrapConfig::new(15);
        c.chunk_size = 100;
        assert!(Automaton::new(a, c).is_err());
        let (a, _b) = tokio::io::duplex(64);
        let mut c = BootstrapConfig::new(15);
        c.password = Secret::new("a\nb".into());
        assert!(Automaton::new(a, c).is_err());
        let (a, _b) = tokio::io::duplex(64);
        let mut c = BootstrapConfig::new(15);
        c.max_chunk_attempts = 0;
        assert!(Automaton::new(a, c).is_err());
        assert!(!format!("{:?}", BootstrapConfig::new(15)).contains("opnsense"));
        assert_eq!(sanitize(b"a\x1b[0m\xffb\r\n"), "a?[0m?b\r\n");
        for s in [
            Stage::Login,
            Stage::Authenticate,
            Stage::Shell,
            Stage::Probe,
            Stage::Upload,
            Stage::Verify,
            Stage::Execute,
        ] {
            assert!(!s.to_string().is_empty());
        }
    }

    #[test]
    fn transcript_is_bounded() {
        let mut t = Transcript::default();
        let big = "x".repeat(MAX_TRANSCRIPT / 2 + 1);
        t.push(Stage::Login, Direction::Received, big.clone());
        t.push(Stage::Login, Direction::Received, big.clone());
        t.push(Stage::Login, Direction::Received, String::new());
        assert_eq!(t.dropped(), 1);
        assert!(t.render().starts_with("[1 earlier entries dropped]"));
    }
}
