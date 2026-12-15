//! Requirements: PRX-003, PRX-006, CACHE-002, CACHE-005, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420956ad-a5d3-4d8d-9857-22d835e4169d
//!
//! Squid external ACL helper (`vop-guestd aclhelper <name>`), design 18.1
//! and 18.2. Squid runs it as
//!
//! ```text
//! external_acl_type vop_enrolled  concurrency=50 ttl=5 %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper vop_enrolled
//! external_acl_type vop_admission concurrency=50 ttl=5 %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper vop_admission
//! ```
//!
//! Protocol: one request per line, `[channel-id] %SRC [...]`; the answer is
//! `[channel-id] OK` or `[channel-id] ERR`, flushed per line. Answers come
//! from the live table snapshot ([`AclSnapshot`]) that guestd rewrites
//! atomically after every table change; the helper re-reads it at most once
//! per second when its modification time or size changes, so lookups never
//! block on guestd. A missing or unreadable snapshot answers `ERR`, which
//! is the safe direction for both helpers (no cache hits, no admission).
//!
//! `vop_admission` semantics (design 18.1): the helper answers `OK` only
//! when `%SRC` lies inside an entry of the snapshot table `vop_admission`,
//! and the cache include uses `store_miss deny !vop_admission`. Admission
//! is therefore **off** until the controller enables it with
//! `POST /v1/cache/admission {"state":"allow"}` (`crate::cache_admission`;
//! it sets the snapshot table to `["0.0.0.0/0", "::/0"]` and persists it,
//! so it survives a guestd restart); `{"state":"stop"}` empties the table.
//! `PUT /v1/aliases/vop_admission` remains possible for narrower entries.
//! No snapshot, or no `vop_admission` table in it, means no admission
//! (fail-safe).

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use vop_contracts::names::{VOP_ENROLLED4, VOP_ENROLLED6};
use vop_domain::units::UtcTimestamp;

/// Snapshot format version.
pub const SNAPSHOT_VERSION: u32 = 1;
/// How often the helper checks the snapshot for changes.
pub const RELOAD_CHECK: Duration = Duration::from_secs(1);

/// Snapshot table answered by the `vop_admission` helper (cache admission,
/// design 18.1; set through `POST /v1/cache/admission`).
pub const ADMISSION_TABLE: &str = "vop_admission";
/// Tables that exist only in the snapshot (no pf table).
pub const ACL_ONLY_TABLES: [&str; 1] = [ADMISSION_TABLE];

/// Live pf table snapshot shared with the helper.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AclSnapshot {
    /// Format version.
    pub version: u32,
    /// Write time.
    pub generated_at: UtcTimestamp,
    /// Table name → entries.
    pub tables: BTreeMap<String, Vec<IpNet>>,
}

impl AclSnapshot {
    /// True if `ip` is in any of `tables`.
    pub fn contains(&self, tables: &[String], ip: IpAddr) -> bool {
        tables
            .iter()
            .filter_map(|t| self.tables.get(t))
            .any(|entries| entries.iter().any(|n| n.contains(&ip)))
    }
}

/// Tables consulted by a helper name: `vop_enrolled` covers both address
/// families; any other `vop_*` name is the table of that name. The `vop_`
/// prefix may be omitted (`aclhelper enrolled` in the Squid include).
pub fn helper_tables(name: &str) -> Result<Vec<String>, String> {
    match name {
        "vop_enrolled" | "enrolled" => Ok(vec![VOP_ENROLLED4.into(), VOP_ENROLLED6.into()]),
        n if vop_contracts::guest::validate_alias_name(n).is_ok() => Ok(vec![n.to_owned()]),
        n if vop_contracts::guest::validate_alias_name(&format!("vop_{n}")).is_ok() => {
            Ok(vec![format!("vop_{n}")])
        }
        n => Err(format!("unknown helper {n:?}")),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One parsed request line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclRequest {
    /// Concurrency channel ID.
    pub channel: Option<String>,
    /// First argument (`%SRC`), decoded.
    pub src: Option<String>,
}

/// Snapshot the helper reads when no `--snapshot` is given:
/// `<run_dir>/acl-tables.json` from `config`. Squid runs the helper as user
/// `squid`, which cannot read the root-only `guestd.toml`; an unreadable
/// or absent file therefore means the default run directory. A readable
/// but invalid file is an error.
pub fn snapshot_path(config: &Path) -> Result<PathBuf, String> {
    resolve_snapshot(config).map(|(p, _)| p)
}

/// Like [`snapshot_path`], plus the diagnostic to print once (to stderr,
/// which Squid writes to `cache.log`) when the compiled-in default is used
/// because `config` could not be read: a changed `run_dir` then does not
/// reach the helper unless its command line passes `--snapshot`.
pub fn resolve_snapshot(config: &Path) -> Result<(PathBuf, Option<String>), String> {
    use crate::config::{ConfigError, GuestdConfig};
    match GuestdConfig::load(config) {
        Ok(c) => Ok((c.paths.acl_snapshot(), None)),
        Err(ConfigError::Read { source, .. })
            if matches!(
                source.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
            ) =>
        {
            let p = GuestdConfig::default().paths.acl_snapshot();
            let note = format!(
                "{} not readable ({source}); using the default snapshot {} (pass --snapshot <path> if run_dir differs)",
                config.display(),
                p.display()
            );
            Ok((p, Some(note)))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Parses `[channel] %SRC [...]`. A leading all-digit token is the channel.
pub fn parse_request(line: &str) -> AclRequest {
    let mut tokens = line.split_whitespace();
    let first = tokens.next();
    let (channel, src) = match first {
        Some(t) if t.bytes().all(|b| b.is_ascii_digit()) => (Some(t.to_owned()), tokens.next()),
        other => (None, other),
    };
    AclRequest {
        channel,
        src: src.map(percent_decode),
    }
}

/// Formats an answer.
fn answer(channel: Option<&str>, ok: bool, msg: Option<&str>) -> String {
    let verdict = if ok { "OK" } else { "ERR" };
    let mut s = match channel {
        Some(c) => format!("{c} {verdict}"),
        None => verdict.to_owned(),
    };
    if let Some(m) = msg {
        s.push_str(" message=");
        s.push_str(m);
    }
    s
}

/// Pure answer for a request against a snapshot.
pub fn decide(req: &AclRequest, tables: &[String], snap: Option<&AclSnapshot>) -> String {
    let ch = req.channel.as_deref();
    let Some(src) = req.src.as_deref() else {
        return answer(ch, false, Some("missing%20source"));
    };
    let Ok(ip) = src
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    else {
        return answer(ch, false, Some("bad%20source"));
    };
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    answer(ch, snap.is_some_and(|s| s.contains(tables, ip)), None)
}

/// The helper state: tables, snapshot path and cached snapshot.
#[derive(Debug)]
pub struct AclHelper {
    tables: Vec<String>,
    path: PathBuf,
    cached: Option<AclSnapshot>,
    stamp: Option<(SystemTime, u64)>,
    last_check: Option<Instant>,
}

impl AclHelper {
    /// Creates a helper for `name` reading `snapshot`.
    pub fn new(name: &str, snapshot: &Path) -> Result<AclHelper, String> {
        Ok(AclHelper {
            tables: helper_tables(name)?,
            path: snapshot.to_path_buf(),
            cached: None,
            stamp: None,
            last_check: None,
        })
    }

    fn refresh(&mut self) {
        let now = Instant::now();
        if self
            .last_check
            .is_some_and(|t| now.duration_since(t) < RELOAD_CHECK)
        {
            return;
        }
        self.last_check = Some(now);
        let Ok(meta) = std::fs::metadata(&self.path) else {
            self.cached = None;
            self.stamp = None;
            return;
        };
        let stamp = (
            meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            meta.len(),
        );
        if self.stamp == Some(stamp) {
            return;
        }
        self.cached = std::fs::read(&self.path)
            .ok()
            .and_then(|b| serde_json::from_slice::<AclSnapshot>(&b).ok())
            .filter(|s| s.version == SNAPSHOT_VERSION);
        self.stamp = self.cached.as_ref().map(|_| stamp);
    }

    /// Forces the next request to re-check the snapshot.
    pub fn invalidate(&mut self) {
        self.last_check = None;
        self.stamp = None;
    }

    /// Answers one request line.
    pub fn answer_line(&mut self, line: &str) -> String {
        self.refresh();
        decide(&parse_request(line), &self.tables, self.cached.as_ref())
    }

    /// Serves Squid until EOF on `input`.
    pub fn run<R: BufRead, W: Write>(&mut self, input: R, mut output: W) -> std::io::Result<()> {
        for line in input.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let reply = self.answer_line(&line);
            output.write_all(reply.as_bytes())?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap() -> AclSnapshot {
        let mut tables = BTreeMap::new();
        tables.insert(
            "vop_enrolled4".to_owned(),
            vec!["192.168.1.10/32".parse().expect("n")],
        );
        tables.insert(
            "vop_enrolled6".to_owned(),
            vec!["fd00:1::/64".parse().expect("n")],
        );
        tables.insert(
            "vop_admission".to_owned(),
            vec!["0.0.0.0/0".parse().expect("n"), "::/0".parse().expect("n")],
        );
        AclSnapshot {
            version: SNAPSHOT_VERSION,
            generated_at: UtcTimestamp(1),
            tables,
        }
    }

    #[test]
    fn parsing_and_decisions() {
        assert_eq!(
            parse_request("7 192.168.1.10"),
            AclRequest {
                channel: Some("7".into()),
                src: Some("192.168.1.10".into())
            }
        );
        assert_eq!(
            parse_request("192.168.1.10 x"),
            AclRequest {
                channel: None,
                src: Some("192.168.1.10".into())
            }
        );
        assert_eq!(parse_request("3").src, None);
        assert_eq!(
            parse_request("0 fd00%3A1%3A%3A5").src.as_deref(),
            Some("fd00:1::5")
        );
        assert_eq!(parse_request("0 a%zz%4").src.as_deref(), Some("a%zz%4"));
        let t = helper_tables("vop_enrolled").expect("t");
        let s = snap();
        assert_eq!(
            decide(&parse_request("1 192.168.1.10"), &t, Some(&s)),
            "1 OK"
        );
        assert_eq!(
            decide(&parse_request("2 192.168.1.11"), &t, Some(&s)),
            "2 ERR"
        );
        assert_eq!(decide(&parse_request("3 fd00:1::99"), &t, Some(&s)), "3 OK");
        assert_eq!(
            decide(&parse_request("4 ::ffff:192.168.1.10"), &t, Some(&s)),
            "4 OK"
        );
        assert_eq!(decide(&parse_request("192.168.1.10"), &t, Some(&s)), "OK");
        assert_eq!(decide(&parse_request("5 192.168.1.10"), &t, None), "5 ERR");
        assert_eq!(
            decide(&parse_request("6 nope"), &t, Some(&s)),
            "6 ERR message=bad%20source"
        );
        assert_eq!(
            decide(&parse_request("6"), &t, Some(&s)),
            "6 ERR message=missing%20source"
        );
        let adm = helper_tables("vop_admission").expect("a");
        assert_eq!(decide(&parse_request("0 10.9.9.9"), &adm, Some(&s)), "0 OK");
        assert_eq!(
            helper_tables("enrolled").expect("short name"),
            t,
            "design 15.x: `aclhelper enrolled`"
        );
        assert_eq!(
            helper_tables("admission").expect("short"),
            vec!["vop_admission".to_owned()]
        );
        assert!(helper_tables("../x").is_err());
        assert!(helper_tables("vop_probe_clients").is_ok());
        assert_eq!(ACL_ONLY_TABLES, ["vop_admission"]);
    }

    #[test]
    fn snapshot_path_falls_back_for_unreadable_config() {
        let dir = tempfile::tempdir().expect("tmp");
        let default = PathBuf::from("/var/run/vopnsense/acl-tables.json");
        assert_eq!(
            snapshot_path(&dir.path().join("missing.toml")).expect("missing"),
            default
        );
        let (p, note) = resolve_snapshot(&dir.path().join("missing.toml")).expect("missing");
        assert_eq!(p, default);
        assert!(note.is_some_and(|n| n.contains("--snapshot") && n.contains("missing.toml")));
        let cfg = dir.path().join("guestd.toml");
        std::fs::write(&cfg, "[paths]\nrun_dir = \"/r\"\n").expect("w");
        assert_eq!(
            snapshot_path(&cfg).expect("ok"),
            PathBuf::from("/r/acl-tables.json")
        );
        assert_eq!(
            resolve_snapshot(&cfg).expect("ok").1,
            None,
            "no diagnostic when the config is read"
        );
        std::fs::write(&cfg, "[paths]\nbogus = 1\n").expect("w");
        assert!(snapshot_path(&cfg).is_err());
        // A directory cannot be read either, but not for a permission
        // reason: refused.
        assert!(snapshot_path(dir.path()).is_err());
    }

    #[test]
    fn helper_reads_snapshot_and_serves_lines() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("acl.json");
        let mut h = AclHelper::new("vop_enrolled", &p).expect("helper");
        assert!(AclHelper::new("bad name", &p).is_err());
        // Missing snapshot: ERR.
        assert_eq!(h.answer_line("0 192.168.1.10"), "0 ERR");
        std::fs::write(&p, serde_json::to_vec(&snap()).expect("json")).expect("w");
        h.invalidate();
        assert_eq!(h.answer_line("0 192.168.1.10"), "0 OK");
        // Cached within the check interval even if the file disappears.
        std::fs::remove_file(&p).expect("rm");
        assert_eq!(h.answer_line("1 192.168.1.10"), "1 OK");
        h.invalidate();
        assert_eq!(h.answer_line("1 192.168.1.10"), "1 ERR");
        // Wrong version or garbage: ERR.
        let mut bad = snap();
        bad.version = 99;
        std::fs::write(&p, serde_json::to_vec(&bad).expect("json")).expect("w");
        h.invalidate();
        assert_eq!(h.answer_line("1 192.168.1.10"), "1 ERR");
        std::fs::write(&p, serde_json::to_vec(&snap()).expect("json")).expect("w");
        h.invalidate();
        let input = b"0 192.168.1.10\n\n1 192.168.1.20\n2 fd00:1::1\n";
        let mut out = Vec::new();
        h.run(&input[..], &mut out).expect("run");
        assert_eq!(String::from_utf8(out).expect("utf8"), "0 OK\n1 ERR\n2 OK\n");
    }
}
