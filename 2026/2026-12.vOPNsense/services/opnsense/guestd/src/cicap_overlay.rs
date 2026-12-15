//! Requirements: AV-001, AV-002, AV-003, AV-004, SEC-005, FAIL-002, REQ-005
//!
//! Delivery of the vOPNsense c-icap configuration on OPNsense 26.7
//! (design 17.1). os-c-icap 1.9 renders its own `c-icap.conf` and
//! `virus_scan.conf` from the `OPNsense/cicap` model: `virus_scan` in
//! `mode=simple` (no streaming while scanning, Q75), only the model's file
//! type groups (`GRAPHICS`, `STREAM` and `DOCUMENT` are not selectable),
//! `clamd_mod` hard-coded to `127.0.0.1:3310`, and the stock "MALWARE
//! FOUND" page. Every configd template reload (GUI save, firmware or plugin
//! update) rewrites those files, so editing them would be undone.
//!
//! guestd therefore owns a **composed configuration**, as for clamd
//! ([`crate::clamd_limits`]):
//!
//! 1. the effective AV limit comes from `[limits] effective_av_limit` of the
//!    controller-rendered `icapd.toml` (the value vop-icapd enforces);
//! 2. `virus_scan.conf` and `clamd_mod.conf` are rendered from the
//!    vOPNsense templates (`packaging/opnsense/templates/c-icap/`, the same
//!    files `vop-malware` renders its reference configuration from):
//!    service alias `avscan` without simple mode, every file type group,
//!    `SendPercentData 95` after 1 MiB, `PassOnError off`,
//!    `MaxObjectSize` = effective limit + 1 MiB, and `clamd_mod` on the
//!    clamd **Unix socket** (design 17.1; clamd's TCP listener is off);
//! 3. the c-icap `VIRUS_FOUND` template is the vOPNsense block page
//!    (`packaging/opnsense/templates/block-page/block-page.html`, the page
//!    vop-icapd sends) with c-icap format codes for the signature (`%VVN`)
//!    and the transaction reference (`%{X-Vop-Txid}>ih`, Squid's
//!    `adaptation_meta`); it shows no URL;
//! 4. [`compose`] takes os-c-icap's rendered `c-icap.conf` (listener,
//!    threads, logging: the model's settings), drops its `Include`,
//!    `TemplateDir`/`TemplateDefaultLanguage` and any antivirus service or
//!    module line, and appends the vOPNsense template directory and the
//!    `Include` of the composed `virus_scan.conf`;
//! 5. the files go to `/usr/local/vopnsense/etc/c-icap/`, and
//!    `/usr/local/etc/rc.conf.d/c_icap` sets `c_icap_conf` and
//!    `c_icap_flags="-f <composed c-icap.conf>"` (rc.subr reads it after
//!    os-c-icap's `/etc/rc.conf.d/c_icap`; no package owns it), so every
//!    rc start (configd, boot, the `50-c-icap` syshook) uses it.
//!
//! c-icap has no configuration test mode, so the result is verified on the
//! running service:
//!
//! * the c-icap process of `/var/run/c-icap/c-icap.pid` must name the
//!   composed file as its **last** `-f` argument (`pgrep -l -f -F`);
//! * a **self-check** sends the EICAR test file through
//!   `icap://<listener>/avscan` (RESPMOD, loopback): c-icap must answer
//!   with an HTTP `403` that is the vOPNsense block page. This proves the
//!   composed configuration, the template, clamd reachability over the Unix
//!   socket and detection at once. It runs once per c-icap process (pid);
//!   until it passed, c-icap is reported down.
//!
//! The overlay is applied before every `configctl cicap start|restart`
//! ([`crate::configctl::Configctl::with_cicap_overlay`]) and checked after
//! it; a 60 s guestd task recomposes after template reloads, restarts a
//! c-icap that runs without the current overlay and repeats a failed
//! self-check. Any fault reports `c_icap` as not running in guestd health,
//! so AV inspection fails closed (FAIL-002).

use crate::sys::icap_client::IcapExchange;
use crate::sys::{Cmd, CommandRunner};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// os-c-icap's rendered `c-icap.conf`.
pub const BASE_CONF: &str = "/usr/local/etc/c-icap/c-icap.conf";
/// Directory of the composed configuration.
pub const OVERLAY_DIR: &str = "/usr/local/vopnsense/etc/c-icap";
/// rc.conf.d file read by the `c-icap` rc script (`name=c_icap`) after
/// `/etc/rc.conf.d/c_icap`.
pub const RC_CONF: &str = "/usr/local/etc/rc.conf.d/c_icap";
/// c-icap pid file (`PidFile` of the os-c-icap template).
pub const CICAP_PIDFILE: &str = "/var/run/c-icap/c-icap.pid";
/// clamd's Unix socket (`LocalSocket` of the os-clamav template).
pub const CLAMD_SOCKET: &str = "/var/run/clamav/clamd.sock";
/// ICAP service of the AV scan (Squid `icap://127.0.0.1:1344/avscan`).
pub const SERVICE_NAME: &str = "avscan";
/// First line of every configuration file guestd writes here.
pub const MARKER: &str =
    "# Written by vop-guestd (vOPNsense design 17.1 c-icap configuration); do not edit.";
/// Marker of the vOPNsense block page.
pub const BLOCK_PAGE_MARKER: &str = "vop-block-page";
/// Every c-icap file type group (`c-icap.magic`): every object is scanned.
pub const SCAN_FILE_TYPES: [&str; 7] = [
    "TEXT",
    "DATA",
    "EXECUTABLE",
    "ARCHIVE",
    "GRAPHICS",
    "STREAM",
    "DOCUMENT",
];
/// `virus_scan.SendPercentData` (Q75 streaming with tail hold).
pub const SEND_PERCENT_DATA: u8 = 95;
/// `virus_scan.StartSendPercentDataAfter`.
pub const START_SEND_PERCENT_DATA_AFTER: u64 = 1024 * 1024;
/// `MaxObjectSize` margin above the effective limit.
pub const OBJECT_MARGIN: u64 = 1024 * 1024;
/// Transaction reference of the self-check request.
pub const SELFCHECK_TXID: &str = "vop-guestd-selfcheck";
/// Timeout of `pgrep` and of one self-check exchange.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
/// Attempts to observe and self-check a just-started c-icap.
pub const SETTLE_ATTEMPTS: u32 = 10;
/// Pause between those attempts.
pub const SETTLE_DELAY: Duration = Duration::from_secs(1);
/// Largest self-check answer read.
const MAX_ANSWER: usize = 256 * 1024;
/// Longest fault detail kept.
const MAX_DETAIL: usize = 1024;

/// vOPNsense `virus_scan.conf` template (shared with `vop-malware`).
pub const VIRUS_SCAN_TEMPLATE: &str =
    include_str!("../../../../packaging/opnsense/templates/c-icap/virus_scan.conf.tera");
/// vOPNsense `clamd_mod.conf` template (shared with `vop-malware`).
pub const CLAMD_MOD_TEMPLATE: &str =
    include_str!("../../../../packaging/opnsense/templates/c-icap/clamd_mod.conf.tera");
/// The vOPNsense block page (shared with `vop-icapd`).
pub const BLOCK_PAGE_TEMPLATE: &str =
    include_str!("../../../../packaging/opnsense/templates/block-page/block-page.html");

/// Reads `[limits] effective_av_limit` of `icapd.toml`. `Ok(None)` when the
/// file has no such key (nothing approved yet).
pub fn effective_limit_from_icapd_toml(text: &str) -> Result<Option<u64>, String> {
    let doc = crate::toml_lite::TomlDoc::parse(text).map_err(|e| format!("icapd.toml: {e}"))?;
    match doc
        .tables
        .get("limits")
        .and_then(|t| t.get("effective_av_limit"))
    {
        None => Ok(None),
        Some(crate::toml_lite::TomlValue::Int(v)) if *v > 0 => Ok(Some(v.unsigned_abs())),
        Some(_) => Err("icapd.toml [limits] effective_av_limit: not a positive integer".into()),
    }
}

/// c-icap size notation (as `vop-malware`'s renderer writes it).
pub fn format_size(v: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    if v != 0 && v.is_multiple_of(MIB) {
        format!("{}M", v / MIB)
    } else if v != 0 && v.is_multiple_of(KIB) {
        format!("{}K", v / KIB)
    } else {
        v.to_string()
    }
}

/// Replaces every `{{ name }}` of `template`. Any name without a value,
/// and any other template syntax, is an error (the templates are shared
/// with the Tera renderer of `vop-malware`; only plain placeholders are
/// allowed in them).
pub fn fill(template: &str, values: &[(&str, &str)]) -> Result<String, String> {
    let mut out = String::with_capacity(template.len() + 128);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or_else(|| "unterminated placeholder".to_owned())?;
        let name = after[..end].trim();
        let (_, value) = values
            .iter()
            .find(|(n, _)| *n == name)
            .ok_or_else(|| format!("no value for placeholder {name}"))?;
        out.push_str(value);
        rest = &after[end + 2..];
    }
    if rest.contains("{%") || rest.contains("}}") {
        return Err("unsupported template syntax".into());
    }
    out.push_str(rest);
    Ok(out)
}

/// Paths of the overlay (absolute; below `[paths] files_root`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayPaths {
    /// os-c-icap's `c-icap.conf`.
    pub base: PathBuf,
    /// Composed configuration directory.
    pub overlay_dir: PathBuf,
    /// `c_icap` rc.conf.d file.
    pub rc_conf: PathBuf,
    /// `icapd.toml`.
    pub limits_source: PathBuf,
    /// Prefix removed from the overlay paths written into the files and
    /// the rc.conf.d file (`files_root`; `/` in production).
    pub files_root: PathBuf,
}

impl OverlayPaths {
    /// The production paths below `files_root`.
    pub fn under(files_root: &Path, limits_source: &Path) -> OverlayPaths {
        let at = |p: &str| files_root.join(p.trim_start_matches('/'));
        OverlayPaths {
            base: at(BASE_CONF),
            overlay_dir: at(OVERLAY_DIR),
            rc_conf: at(RC_CONF),
            limits_source: limits_source.to_path_buf(),
            files_root: files_root.to_path_buf(),
        }
    }

    /// The composed `c-icap.conf` on disk.
    pub fn conf(&self) -> PathBuf {
        self.overlay_dir.join("c-icap.conf")
    }

    /// Guest path (as c-icap sees it) of a file below the overlay dir.
    pub fn guest(&self, rel: &str) -> String {
        let p = self.overlay_dir.join(rel);
        let s = p
            .strip_prefix(&self.files_root)
            .map(|r| Path::new("/").join(r))
            .unwrap_or(p);
        s.display().to_string()
    }
}

/// Relative paths of the composed files.
pub mod files {
    /// Composed `c-icap.conf`.
    pub const CICAP_CONF: &str = "c-icap.conf";
    /// vOPNsense `virus_scan.conf`.
    pub const VIRUS_SCAN_CONF: &str = "virus_scan.conf";
    /// vOPNsense `clamd_mod.conf`.
    pub const CLAMD_MOD_CONF: &str = "clamd_mod.conf";
    /// c-icap template directory.
    pub const TEMPLATE_DIR: &str = "templates";
    /// The block page of the `virus_scan` service.
    pub const VIRUS_FOUND: &str = "templates/virus_scan/en/VIRUS_FOUND";
}

/// The rendered overlay: `(relative path, content)`, configuration files
/// first; `c-icap.conf` last.
pub fn render(
    base: &str,
    effective: u64,
    paths: &OverlayPaths,
) -> Result<Vec<(&'static str, String)>, String> {
    let virus_scan = render_virus_scan(effective, &paths.guest(files::CLAMD_MOD_CONF))?;
    let clamd_mod = render_clamd_mod()?;
    let page = render_virus_found()?;
    let main = compose(base, paths);
    Ok(vec![
        (files::VIRUS_SCAN_CONF, virus_scan),
        (files::CLAMD_MOD_CONF, clamd_mod),
        (files::VIRUS_FOUND, page),
        (files::CICAP_CONF, main),
    ])
}

/// The vOPNsense `virus_scan.conf` for the effective limit.
pub fn render_virus_scan(effective: u64, clamd_mod_conf: &str) -> Result<String, String> {
    if effective == 0 {
        return Err("effective AV limit 0".into());
    }
    let body = fill(
        VIRUS_SCAN_TEMPLATE,
        &[
            ("service_name", SERVICE_NAME),
            ("scan_file_types", &SCAN_FILE_TYPES.join(" ")),
            ("send_percent_data", &SEND_PERCENT_DATA.to_string()),
            (
                "start_send_percent_data_after",
                &format_size(START_SEND_PERCENT_DATA_AFTER),
            ),
            (
                "max_object_size",
                &format_size(effective.saturating_add(OBJECT_MARGIN)),
            ),
            ("clamd_mod_conf", clamd_mod_conf),
        ],
    )?;
    Ok(format!("{MARKER}\n{body}"))
}

/// The vOPNsense `clamd_mod.conf` (clamd Unix socket).
pub fn render_clamd_mod() -> Result<String, String> {
    let body = fill(CLAMD_MOD_TEMPLATE, &[("clamd_socket", CLAMD_SOCKET)])?;
    Ok(format!("{MARKER}\n{body}"))
}

/// The c-icap `VIRUS_FOUND` template: the vOPNsense block page with c-icap
/// format codes (signature `%VVN`, transaction reference `X-Vop-Txid`).
pub fn render_virus_found() -> Result<String, String> {
    if BLOCK_PAGE_TEMPLATE.contains('%') {
        // A literal '%' would be read as a c-icap format code.
        return Err("the block page template contains '%'".into());
    }
    fill(
        BLOCK_PAGE_TEMPLATE,
        &[
            ("reason", "Malware detected by the antivirus scan (malware)"),
            ("signature", "%VVN"),
            ("txn_ref", "%{X-Vop-Txid}>ih"),
        ],
    )
}

fn first_word(line: &str) -> Option<String> {
    line.split_whitespace().next().map(str::to_ascii_lowercase)
}

/// True for the lines of os-c-icap's `c-icap.conf` that the overlay
/// replaces: includes, the template location and any antivirus service,
/// module or option (only the composed `virus_scan.conf` defines them).
fn replaced(line: &str) -> bool {
    let t = line.trim_start();
    let Some(word) = first_word(t) else {
        return false;
    };
    let lower = t.to_ascii_lowercase();
    matches!(
        word.as_str(),
        "include" | "templatedir" | "templatedefaultlanguage"
    ) || word.starts_with("virus_scan.")
        || word.starts_with("clamd_mod.")
        || word.starts_with("clamav_mod.")
        || (matches!(word.as_str(), "service" | "servicealias" | "module")
            && (lower.contains("virus_scan")
                || lower.contains("clamd_mod")
                || lower.contains("clamav_mod")))
}

/// The composed `c-icap.conf`: os-c-icap's file without the lines the
/// overlay replaces, followed by the vOPNsense template directory and the
/// `Include` of the composed `virus_scan.conf`.
pub fn compose(base: &str, paths: &OverlayPaths) -> String {
    let mut out = format!(
        "{MARKER}\n# os-c-icap's {BASE_CONF} plus the vOPNsense virus_scan service (design 17.1).\n"
    );
    for line in base.lines() {
        if !replaced(line) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "\n# vOPNsense: block page, virus_scan with clamd_mod on the clamd Unix socket.\nTemplateDir {}/\nTemplateDefaultLanguage en\nInclude {}\n",
        paths.guest(files::TEMPLATE_DIR),
        paths.guest(files::VIRUS_SCAN_CONF),
    ));
    out
}

/// True if os-c-icap rendered an enabled configuration (it renders an
/// empty file while c-icap is disabled).
pub fn base_enabled(base: &str) -> bool {
    base.lines()
        .any(|l| first_word(l).is_some_and(|w| w == "port"))
}

/// The ICAP listener of a `c-icap.conf` (`Port [addr:]port`; an unspecified
/// or missing address is reached on loopback). `None` without a `Port`.
pub fn listener(conf: &str) -> Option<SocketAddr> {
    let value = conf.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next()?.eq_ignore_ascii_case("port"))
            .then(|| w.next())
            .flatten()
    })?;
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    if let Ok(port) = value.parse::<u16>() {
        return Some(SocketAddr::new(loopback, port));
    }
    let (host, port) = value.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = host.parse().ok()?;
    Some(SocketAddr::new(
        if ip.is_unspecified() { loopback } else { ip },
        port,
    ))
}

/// The `c_icap` rc.conf.d file that points c-icap at `conf`.
pub fn rc_conf_text(conf: &str) -> String {
    format!(
        "{MARKER}\n# c-icap reads os-c-icap's c-icap.conf plus the vOPNsense virus_scan service.\nc_icap_conf=\"{conf}\"\nc_icap_flags=\"-f {conf}\"\n"
    )
}

/// The configuration file a c-icap argument list selects: the last
/// `-f X` or `-fX` (c-icap applies its options in order). `None` when
/// there is none (c-icap then reads its compiled-in default).
pub fn config_file_arg(pgrep_line: &str) -> Option<&str> {
    let mut words = pgrep_line.split_whitespace();
    let mut last = None;
    while let Some(w) = words.next() {
        if w == "-f" {
            last = words.next().or(last);
        } else if let Some(v) = w.strip_prefix("-f")
            && !v.is_empty()
        {
            last = Some(v);
        }
    }
    last
}

/// What is known about the running c-icap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunningCicap {
    /// No c-icap process runs.
    NotRunning,
    /// c-icap runs with the composed configuration (its `pgrep` line).
    WithOverlay(String),
    /// c-icap runs without it (its `pgrep` line).
    WithoutOverlay(String),
    /// A c-icap process runs, but its pid file names none (or `pgrep`
    /// failed): its arguments cannot be checked.
    Unverified,
}

/// Result of [`CicapOverlay::ensure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayState {
    /// No effective AV limit delivered yet: nothing is composed.
    NotConfigured,
    /// os-c-icap is not installed or c-icap is disabled.
    NoBase,
    /// The composed files and the rc.conf.d file are current.
    Current,
    /// They were (re)written now.
    Updated,
}

/// The self-check request: RESPMOD of the EICAR test file.
pub fn selfcheck_request(addr: SocketAddr) -> Vec<u8> {
    // Two halves: the binary never holds the test string in one piece.
    let eicar = [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat();
    let req = "GET http://vop-selfcheck.invalid/eicar.com HTTP/1.1\r\nHost: vop-selfcheck.invalid\r\n\r\n";
    let res = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        eicar.len()
    );
    let mut out = format!(
        "RESPMOD icap://{addr}/{SERVICE_NAME} ICAP/1.0\r\nHost: {addr}\r\nConnection: close\r\nX-Vop-Txid: {SELFCHECK_TXID}\r\nEncapsulated: req-hdr=0, res-hdr={}, res-body={}\r\n\r\n{req}{res}",
        req.len(),
        req.len() + res.len()
    )
    .into_bytes();
    out.extend_from_slice(format!("{:x}\r\n{eicar}\r\n0\r\n\r\n", eicar.len()).as_bytes());
    out
}

/// A parsed ICAP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcapAnswer {
    /// ICAP status.
    pub icap_status: u16,
    /// Status of the encapsulated HTTP response, if any.
    pub http_status: Option<u16>,
    /// De-chunked encapsulated body.
    pub body: Vec<u8>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Parses an ICAP answer. `Ok(None)` while it is incomplete.
pub fn parse_answer(buf: &[u8]) -> Result<Option<IcapAnswer>, String> {
    let Some(head_end) = find(buf, b"\r\n\r\n") else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let (Some(proto), Some(code)) = (parts.next(), parts.next()) else {
        return Err(format!("malformed ICAP status line {status_line:?}"));
    };
    let icap_status: u16 = match (proto.starts_with("ICAP/"), code.parse()) {
        (true, Ok(c)) => c,
        _ => return Err(format!("malformed ICAP status line {status_line:?}")),
    };
    let encapsulated = lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("Encapsulated")
            .then(|| v.trim().to_owned())
    });
    let rest = &buf[head_end + 4..];
    let Some(encapsulated) = encapsulated else {
        return Ok(Some(IcapAnswer {
            icap_status,
            http_status: None,
            body: Vec::new(),
        }));
    };
    let mut res_hdr = None;
    let mut body_at = None;
    let mut null_body = false;
    for part in encapsulated.split(',') {
        let (k, v) = part
            .trim()
            .split_once('=')
            .ok_or_else(|| format!("malformed Encapsulated {encapsulated:?}"))?;
        let off: usize = v
            .trim()
            .parse()
            .map_err(|_| format!("malformed Encapsulated {encapsulated:?}"))?;
        match k.trim() {
            "res-hdr" => res_hdr = Some(off),
            "res-body" => body_at = Some(off),
            "null-body" => {
                body_at = Some(off);
                null_body = true;
            }
            _ => {}
        }
    }
    let Some(body_at) = body_at else {
        return Ok(Some(IcapAnswer {
            icap_status,
            http_status: None,
            body: Vec::new(),
        }));
    };
    if rest.len() < body_at {
        return Ok(None);
    }
    let http_status = res_hdr.and_then(|h| {
        let head = String::from_utf8_lossy(rest.get(h..body_at)?).into_owned();
        head.lines().next()?.split_whitespace().nth(1)?.parse().ok()
    });
    if null_body {
        return Ok(Some(IcapAnswer {
            icap_status,
            http_status,
            body: Vec::new(),
        }));
    }
    let Some(body) = dechunk(&rest[body_at..])? else {
        return Ok(None);
    };
    Ok(Some(IcapAnswer {
        icap_status,
        http_status,
        body,
    }))
}

/// De-chunks an ICAP body; `Ok(None)` while incomplete.
fn dechunk(mut data: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    loop {
        let Some(eol) = find(data, b"\r\n") else {
            return Ok(None);
        };
        let size_text = String::from_utf8_lossy(&data[..eol]);
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| format!("malformed chunk size {size_text:?}"))?;
        data = &data[eol + 2..];
        if size == 0 {
            return Ok(find(data, b"\r\n").map(|_| out));
        }
        if data.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// Completeness test for [`IcapExchange::exchange`].
pub fn answer_complete(buf: &[u8]) -> bool {
    !matches!(parse_answer(buf), Ok(None))
}

/// Judges the self-check answer: `Ok(detail)` when c-icap blocked the EICAR
/// test file with the vOPNsense block page.
pub fn judge_selfcheck(answer: &IcapAnswer) -> Result<String, String> {
    match (answer.icap_status, answer.http_status) {
        (204, _) => {
            return Err(
                "c-icap passed the EICAR test file unmodified (ICAP 204): the AV scan is not in effect"
                    .into(),
            );
        }
        (200, Some(403)) => {}
        (200, Some(s)) => {
            return Err(format!(
                "c-icap delivered the EICAR test file (HTTP {s}): the AV scan is not in effect"
            ));
        }
        (200, None) => return Err("c-icap answered without an HTTP response".into()),
        (s, _) => {
            return Err(format!(
                "c-icap answered ICAP {s} to the EICAR test file (scan error; clamd unreachable on {CLAMD_SOCKET}?)"
            ));
        }
    }
    let page = String::from_utf8_lossy(&answer.body);
    if !page.contains(BLOCK_PAGE_MARKER) {
        return Err("c-icap blocked the EICAR test file, but not with the vOPNsense block page (the composed TemplateDir is not in effect)".into());
    }
    let signature = page
        .split_once("id=\"vop-signature\">")
        .and_then(|(_, r)| r.split_once('<'))
        .map(|(s, _)| s.trim().to_owned())
        .unwrap_or_default();
    let txn = if page.contains(SELFCHECK_TXID) {
        "transaction reference shown"
    } else {
        "transaction reference not substituted"
    };
    Ok(format!(
        "c-icap blocked the EICAR test file with the vOPNsense block page (signature {signature:?}; {txn})"
    ))
}

fn path_is_safe(p: &str) -> bool {
    p.starts_with('/')
        && !p.contains("..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
}

fn pid_of(line: &str) -> Option<&str> {
    line.split_whitespace().next()
}

/// Applies and verifies the c-icap overlay; keeps the last faults.
pub struct CicapOverlay {
    runner: Arc<dyn CommandRunner>,
    icap: Arc<dyn IcapExchange>,
    pgrep: String,
    paths: OverlayPaths,
    /// Owned by [`CicapOverlay::ensure`].
    composition_fault: Mutex<Option<String>>,
    /// Set from observations and self-checks of the running c-icap.
    runtime_fault: Mutex<Option<String>>,
    /// pid of the c-icap process whose self-check passed.
    verified_pid: Mutex<Option<String>>,
    /// Serializes [`CicapOverlay::ensure`].
    apply: tokio::sync::Mutex<()>,
    settle_delay: Duration,
}

impl std::fmt::Debug for CicapOverlay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CicapOverlay")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What the reconcile task has to do after [`CicapOverlay::reconcile_step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileStep {
    /// Nothing (or nothing more) to do.
    Done,
    /// A fault was found; the detail is recorded.
    Failed(String),
    /// c-icap must be restarted to pick up the overlay.
    Restart,
}

impl CicapOverlay {
    /// `pgrep` binary, ICAP client and paths.
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        icap: Arc<dyn IcapExchange>,
        pgrep: &str,
        paths: OverlayPaths,
    ) -> CicapOverlay {
        CicapOverlay {
            runner,
            icap,
            pgrep: pgrep.to_owned(),
            paths,
            composition_fault: Mutex::new(None),
            runtime_fault: Mutex::new(None),
            verified_pid: Mutex::new(None),
            apply: tokio::sync::Mutex::new(()),
            settle_delay: SETTLE_DELAY,
        }
    }

    /// Pause between the observations of a just-started c-icap.
    pub fn with_settle_delay(mut self, delay: Duration) -> CicapOverlay {
        self.settle_delay = delay;
        self
    }

    /// The paths.
    pub fn paths(&self) -> &OverlayPaths {
        &self.paths
    }

    /// The recorded faults, joined (`None` = in effect, or nothing to do).
    pub fn fault(&self) -> Option<String> {
        match (
            lock(&self.composition_fault).clone(),
            lock(&self.runtime_fault).clone(),
        ) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a),
            (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        }
    }

    fn store(slot: &Mutex<Option<String>>, fault: Option<String>) {
        let fault = fault.map(|mut d| {
            if d.len() > MAX_DETAIL {
                let mut cut = MAX_DETAIL;
                while !d.is_char_boundary(cut) {
                    cut -= 1;
                }
                d.truncate(cut);
                d.push('…');
            }
            tracing::error!(detail = %d, "c-icap configuration not in effect");
            d
        });
        *lock(slot) = fault;
    }

    /// Records (or clears) the composition fault.
    pub fn set_fault(&self, fault: Option<String>) {
        Self::store(&self.composition_fault, fault);
    }

    /// Records (or clears) the runtime fault.
    pub fn set_runtime_fault(&self, fault: Option<String>) {
        Self::store(&self.runtime_fault, fault);
    }

    fn fail(&self, detail: String) -> Result<OverlayState, String> {
        let detail = format!("c-icap configuration not in effect: {detail}");
        self.set_fault(Some(detail.clone()));
        Err(detail)
    }

    /// True once an overlay is installed (the rc.conf.d file exists).
    pub fn installed(&self) -> bool {
        self.paths.rc_conf.is_file()
    }

    /// Composes and installs the overlay when it is missing or out of
    /// date. Errors are also kept as the composition fault. Concurrent
    /// calls run one at a time.
    pub async fn ensure(&self) -> Result<OverlayState, String> {
        let _apply = self.apply.lock().await;
        let p = &self.paths;
        let effective = match std::fs::read_to_string(&p.limits_source) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.set_fault(None);
                return Ok(OverlayState::NotConfigured);
            }
            Err(e) => return self.fail(format!("{}: {e}", p.limits_source.display())),
            Ok(text) => match effective_limit_from_icapd_toml(&text) {
                Ok(Some(v)) => v,
                Ok(None) => {
                    self.set_fault(None);
                    return Ok(OverlayState::NotConfigured);
                }
                Err(e) => return self.fail(e),
            },
        };
        let base = match std::fs::read_to_string(&p.base) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.set_fault(None);
                return Ok(OverlayState::NoBase);
            }
            Err(e) => return self.fail(format!("{}: {e}", p.base.display())),
            Ok(b) if !base_enabled(&b) => {
                self.set_fault(None);
                return Ok(OverlayState::NoBase);
            }
            Ok(b) => b,
        };
        let conf = p.guest(files::CICAP_CONF);
        if !path_is_safe(&conf) || !path_is_safe(&p.guest(files::TEMPLATE_DIR)) {
            return self.fail(format!("unsafe overlay path {conf}"));
        }
        let rendered = match render(&base, effective, p) {
            Ok(r) => r,
            Err(e) => return self.fail(e),
        };
        let rc = rc_conf_text(&conf);
        let current_rc = std::fs::read_to_string(&p.rc_conf).ok();
        if let Some(text) = current_rc.as_deref()
            && !text.starts_with(MARKER)
        {
            return self.fail(format!(
                "{} exists and was not written by vop-guestd",
                p.rc_conf.display()
            ));
        }
        let unchanged = rendered.iter().all(|(rel, text)| {
            std::fs::read_to_string(p.overlay_dir.join(rel))
                .ok()
                .as_deref()
                == Some(text.as_str())
        });
        if unchanged && current_rc.as_deref() == Some(rc.as_str()) {
            self.set_fault(None);
            return Ok(OverlayState::Current);
        }
        let write = |path: &Path, text: &str| -> Result<(), String> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            crate::apply::atomic_write_exact(path, text.as_bytes(), 0o644)
                .map_err(|e| e.to_string())
        };
        for (rel, text) in &rendered {
            if let Err(e) = write(&p.overlay_dir.join(rel), text) {
                return self.fail(e);
            }
        }
        if let Err(e) = write(&p.rc_conf, &rc) {
            return self.fail(e);
        }
        tracing::info!(overlay = %conf, "c-icap configuration overlay installed");
        self.set_fault(None);
        Ok(OverlayState::Updated)
    }

    async fn pgrep(&self, args: &[&str]) -> Option<Result<String, ()>> {
        let cmd = Cmd::new(&self.pgrep, args).ok()?;
        Some(
            match self.runner.run(&cmd.with_timeout(CHECK_TIMEOUT)).await {
                Ok(o) if o.success() && !o.stdout.trim().is_empty() => Ok(o.stdout),
                Ok(_) => Err(()),
                Err(_) => return None,
            },
        )
    }

    /// Observes the running c-icap: its pid file's process
    /// (`pgrep -l -f -F <pidfile> c-icap`) and, when that names none, any
    /// c-icap process (`pgrep -x c-icap`). A failed `pgrep` run counts as
    /// [`RunningCicap::Unverified`] (fail closed).
    pub async fn running_cicap(&self) -> RunningCicap {
        let want = self.paths.guest(files::CICAP_CONF);
        if let Some(Ok(out)) = self
            .pgrep(&["-l", "-f", "-F", CICAP_PIDFILE, "c-icap"])
            .await
        {
            let line = out
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_owned();
            return if config_file_arg(&line) == Some(want.as_str()) {
                RunningCicap::WithOverlay(line)
            } else {
                RunningCicap::WithoutOverlay(line)
            };
        }
        match self.pgrep(&["-x", "c-icap"]).await {
            Some(Err(())) => RunningCicap::NotRunning,
            Some(Ok(_)) | None => RunningCicap::Unverified,
        }
    }

    /// Updates the runtime fault from an observation: a c-icap with the
    /// overlay counts as in effect only once its self-check passed; no
    /// c-icap clears the fault (health reports it down anyway).
    pub fn observe(&self, running: &RunningCicap) {
        let conf = self.paths.guest(files::CICAP_CONF);
        match running {
            RunningCicap::NotRunning => self.set_runtime_fault(None),
            RunningCicap::WithOverlay(line) => {
                if self.verified(line) {
                    self.set_runtime_fault(None);
                } else if lock(&self.runtime_fault).is_none() {
                    self.set_runtime_fault(Some(format!(
                        "c-icap configuration not verified yet: the AV self-check of c-icap ({}) has not passed",
                        line.trim()
                    )));
                }
            }
            RunningCicap::WithoutOverlay(line) => self.set_runtime_fault(Some(format!(
                "c-icap configuration not in effect: c-icap runs without {conf} ({})",
                line.trim()
            ))),
            RunningCicap::Unverified => self.set_runtime_fault(Some(format!(
                "c-icap configuration not verified: a c-icap runs but {CICAP_PIDFILE} names no c-icap process"
            ))),
        }
    }

    fn verified(&self, line: &str) -> bool {
        let pid = pid_of(line);
        pid.is_some() && lock(&self.verified_pid).as_deref() == pid
    }

    /// Runs the EICAR self-check against the composed listener; on success
    /// the c-icap of `line` counts as verified.
    pub async fn self_check(&self, line: &str) -> Result<String, String> {
        let conf = std::fs::read_to_string(self.paths.conf()).unwrap_or_default();
        let addr = listener(&conf).ok_or_else(|| {
            format!(
                "c-icap configuration not verified: no Port in {}",
                self.paths.conf().display()
            )
        })?;
        let result = match self
            .icap
            .exchange(
                addr,
                &selfcheck_request(addr),
                CHECK_TIMEOUT,
                MAX_ANSWER,
                answer_complete,
            )
            .await
        {
            Err(e) => Err(format!("c-icap AV self-check failed: {e}")),
            Ok(raw) => match parse_answer(&raw) {
                Ok(Some(a)) => {
                    judge_selfcheck(&a).map_err(|e| format!("c-icap AV self-check failed: {e}"))
                }
                Ok(None) => Err("c-icap AV self-check failed: incomplete answer".into()),
                Err(e) => Err(format!("c-icap AV self-check failed: {e}")),
            },
        };
        match &result {
            Ok(detail) => {
                *lock(&self.verified_pid) = pid_of(line).map(str::to_owned);
                self.set_runtime_fault(None);
                tracing::info!(%detail, "c-icap AV self-check passed");
            }
            Err(detail) => {
                *lock(&self.verified_pid) = None;
                self.set_runtime_fault(Some(detail.clone()));
            }
        }
        result
    }

    /// Checks a just-started c-icap: it must run with the overlay (observed
    /// up to [`SETTLE_ATTEMPTS`] times) and pass the self-check (retried as
    /// long as c-icap may still be starting). `Ok(detail)` also when no
    /// c-icap runs (health reports it down).
    pub async fn verify_started(&self) -> Result<String, String> {
        let mut seen = self.running_cicap().await;
        for _ in 1..SETTLE_ATTEMPTS {
            if seen != RunningCicap::Unverified {
                break;
            }
            tokio::time::sleep(self.settle_delay).await;
            seen = self.running_cicap().await;
        }
        self.observe(&seen);
        match seen {
            RunningCicap::NotRunning => Ok("c-icap not running".into()),
            RunningCicap::Unverified | RunningCicap::WithoutOverlay(_) => {
                Err(self.fault().unwrap_or_default())
            }
            RunningCicap::WithOverlay(line) => {
                let mut last = Err(String::new());
                for attempt in 0..SETTLE_ATTEMPTS {
                    if attempt > 0 {
                        tokio::time::sleep(self.settle_delay).await;
                    }
                    last = self.self_check(&line).await;
                    if last.is_ok() {
                        break;
                    }
                }
                last
            }
        }
    }

    /// One step of the reconcile task (see [`ReconcileStep`]).
    pub async fn reconcile_step(&self) -> ReconcileStep {
        let state = match self.ensure().await {
            Ok(s) => s,
            Err(detail) => return ReconcileStep::Failed(detail),
        };
        if matches!(state, OverlayState::NotConfigured | OverlayState::NoBase) {
            self.set_runtime_fault(None);
            return ReconcileStep::Done;
        }
        let running = self.running_cicap().await;
        self.observe(&running);
        match running {
            RunningCicap::NotRunning => ReconcileStep::Done,
            RunningCicap::Unverified => ReconcileStep::Failed(self.fault().unwrap_or_default()),
            RunningCicap::WithOverlay(line) if state == OverlayState::Current => {
                if self.verified(&line) {
                    return ReconcileStep::Done;
                }
                match self.self_check(&line).await {
                    Ok(_) => ReconcileStep::Done,
                    Err(detail) => ReconcileStep::Failed(detail),
                }
            }
            RunningCicap::WithOverlay(_) => {
                *lock(&self.verified_pid) = None;
                self.set_runtime_fault(Some(format!(
                    "c-icap configuration not in effect: c-icap runs with an outdated {}",
                    self.paths.guest(files::CICAP_CONF)
                )));
                ReconcileStep::Restart
            }
            RunningCicap::WithoutOverlay(_) => ReconcileStep::Restart,
        }
    }
}

#[cfg(test)]
mod tests;
