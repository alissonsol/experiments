//! Requirements: CFG-002, LOG-002, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cd7659-55b1-4e65-85b2-b54ff8f75920
//! Diagnostics bundle (design 22): a zip with redacted logs, state
//! snapshot, versions, inventory, guest health, privileged journal tail and
//! console tail. Every text is redacted first; then a secret scanner runs
//! over **every file of the finished zip** and blocks the bundle if it
//! finds a PEM private key, an API key/token pattern, a `password=` style
//! assignment or any known secret value supplied by the caller. Findings
//! report file, line and kind only — never the matched text.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use vop_contracts::api::DiagnosticsRequest;
use vop_domain::versions::VersionInventoryEntry;
use vop_domain::{Secret, UtcTimestamp};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::backup::validate_member_path;
use crate::error::{MaintenanceError, MaintenanceResult};

/// Redaction marker.
pub const REDACTED: &str = "<redacted>";
/// Minimum length of a known secret value that is searched for.
pub const MIN_KNOWN_SECRET_LEN: usize = 4;

/// Kind of a potential secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// PEM private key block.
    PemPrivateKey,
    /// Token pattern (API key, bearer/basic credentials, cloud keys).
    ApiKey,
    /// `password=`/`secret:` style assignment with a value.
    PasswordAssignment,
    /// A known secret value supplied by the caller.
    KnownSecret,
}

/// One scanner finding (location and kind only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// File inside the bundle.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
    /// Kind.
    pub kind: SecretKind,
}

fn re(p: &str) -> Option<Regex> {
    Regex::new(p).ok()
}

static PEM_KEY_RE: Lazy<Option<Regex>> =
    Lazy::new(|| re(r"-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----"));
static PEM_BLOCK_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    re(
        r"(?s)-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----.*?(-----END ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----|\z)",
    )
});
static ASSIGN_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    re(
        r#"(?i)(\b(?:password|passwd|passphrase|pass|pwd|secret|api[_-]?key|api[_-]?secret|apikey|token|psk|client[_-]?secret|private[_-]?key)\b"?\s*[=:]\s*"?)([^"\s,;}&]+)"#,
    )
});
/// Names of XML elements whose text content is a secret (OPNsense
/// `config.xml`, guest health dumps): matched case-insensitively.
pub const SECRET_XML_ELEMENTS: [&str; 16] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "apikey",
    "api_key",
    "api_secret",
    "psk",
    "prv",
    "private_key",
    "privatekey",
    "privkey",
    "pre-shared-key",
    "presharedkey",
    "sharedkey",
    "token",
];

/// `<name attrs>text</close>`; the regex crate has no back-references,
/// so the closing tag is captured and compared in code.
static XML_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    re(&format!(
        r"(?i)<({})((?:\s[^>]*)?)>([^<]+)</\s*([A-Za-z0-9_.:-]+)\s*>",
        SECRET_XML_ELEMENTS.map(regex::escape).join("|")
    ))
});

/// True when an XML match is a secret element with a real value.
fn xml_match_is_secret(c: &regex::Captures<'_>) -> bool {
    let open = c.get(1).map_or("", |m| m.as_str());
    let close = c.get(4).map_or("", |m| m.as_str());
    let value = c.get(3).map_or("", |m| m.as_str()).trim();
    open.eq_ignore_ascii_case(close) && !is_marker(value)
}

static TOKEN_RES: Lazy<Vec<Regex>> = Lazy::new(|| {
    [
        r"(?i)\b(?:bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
        r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b",
        r"\bsk-[A-Za-z0-9_-]{20,}\b",
        r"\b[A-Za-z0-9+/]{40,}={0,2}",
    ]
    .iter()
    .filter_map(|p| re(p))
    .collect()
});

fn is_marker(v: &str) -> bool {
    let v = v.trim_matches(|c| c == '"' || c == '\'');
    v.is_empty()
        || v == REDACTED
        || v == "***"
        || v == "<redacted"
        || v.eq_ignore_ascii_case("null")
        || v == "none"
}

/// A generic long token is a secret unless it is plain hex (hashes,
/// fingerprints) or a single-case word run.
fn token_is_secret(m: &str) -> bool {
    let core = m.trim_end_matches('=');
    if core.bytes().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let lower = core.bytes().any(|c| c.is_ascii_lowercase());
    let upper = core.bytes().any(|c| c.is_ascii_uppercase());
    let digit = core.bytes().any(|c| c.is_ascii_digit());
    lower && upper && digit
}

/// Redacts and scans text.
pub struct SecretScanner {
    known: Vec<Secret<String>>,
}

impl std::fmt::Debug for SecretScanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretScanner")
            .field("known", &self.known.len())
            .finish()
    }
}

impl SecretScanner {
    /// Creates a scanner; `known` are secret values that must never appear
    /// (e.g. the OPNsense API secret, PPPoE password). Values shorter than
    /// [`MIN_KNOWN_SECRET_LEN`] are ignored to avoid matching noise.
    pub fn new(known: &[Secret<String>]) -> Self {
        let mut known: Vec<Secret<String>> = known
            .iter()
            .filter(|s| s.expose().len() >= MIN_KNOWN_SECRET_LEN)
            .cloned()
            .collect();
        // Longest first, so a secret containing another is fully replaced.
        known.sort_by_key(|s| std::cmp::Reverse(s.expose().len()));
        Self { known }
    }

    /// Redacts `text`: known values, PEM private key blocks, secret XML
    /// elements ([`SECRET_XML_ELEMENTS`]), credential assignments and token
    /// patterns.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for s in &self.known {
            out = out.replace(s.expose().as_str(), REDACTED);
        }
        if let Some(r) = PEM_BLOCK_RE.as_ref() {
            out = r.replace_all(&out, "<redacted private key>").into_owned();
        }
        if let Some(r) = XML_RE.as_ref() {
            out = r
                .replace_all(&out, |c: &regex::Captures<'_>| {
                    let whole = c.get(0).map_or("", |m| m.as_str());
                    if xml_match_is_secret(c) {
                        format!(
                            "<{}{}>{REDACTED}</{}>",
                            c.get(1).map_or("", |m| m.as_str()),
                            c.get(2).map_or("", |m| m.as_str()),
                            c.get(4).map_or("", |m| m.as_str())
                        )
                    } else {
                        whole.to_owned()
                    }
                })
                .into_owned();
        }
        if let Some(r) = ASSIGN_RE.as_ref() {
            out = r
                .replace_all(&out, |c: &regex::Captures<'_>| {
                    let value = c.get(2).map_or("", |m| m.as_str());
                    if is_marker(value) {
                        c.get(0).map_or(String::new(), |m| m.as_str().to_owned())
                    } else {
                        format!("{}{REDACTED}", c.get(1).map_or("", |m| m.as_str()))
                    }
                })
                .into_owned();
        }
        for (k, r) in TOKEN_RES.iter().enumerate() {
            let generic = k + 1 == TOKEN_RES.len();
            out = r
                .replace_all(&out, |c: &regex::Captures<'_>| {
                    let whole = c.get(0).map_or("", |m| m.as_str());
                    match c.get(1) {
                        // bearer/basic: keep the scheme word.
                        Some(tok) if !is_marker(tok.as_str()) => {
                            whole.replacen(tok.as_str(), REDACTED, 1)
                        }
                        Some(_) => whole.to_owned(),
                        None if !generic || token_is_secret(whole) => REDACTED.to_owned(),
                        None => whole.to_owned(),
                    }
                })
                .into_owned();
        }
        out
    }

    /// Scans `content` of `file`; returns all findings.
    pub fn scan(&self, file: &str, content: &[u8]) -> Vec<SecretFinding> {
        let text = String::from_utf8_lossy(content);
        let mut out = Vec::new();
        let mut push = |line: usize, kind| {
            let f = SecretFinding {
                file: file.to_owned(),
                line,
                kind,
            };
            if !out.contains(&f) {
                out.push(f);
            }
        };
        for s in &self.known {
            let needle = s.expose().as_bytes();
            if content.windows(needle.len()).any(|w| w == needle) {
                let line = text
                    .lines()
                    .position(|l| l.contains(s.expose().as_str()))
                    .map_or(0, |p| p + 1);
                push(line, SecretKind::KnownSecret);
            }
        }
        // XML elements may span lines (`<prv>` base64 blobs).
        if let Some(r) = XML_RE.as_ref() {
            for c in r.captures_iter(&text) {
                if xml_match_is_secret(&c) {
                    let start = c.get(0).map_or(0, |m| m.start());
                    let line = text[..start].bytes().filter(|b| *b == b'\n').count() + 1;
                    push(line, SecretKind::PasswordAssignment);
                }
            }
        }
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            if PEM_KEY_RE.as_ref().is_some_and(|r| r.is_match(line)) {
                push(n, SecretKind::PemPrivateKey);
            }
            if let Some(r) = ASSIGN_RE.as_ref()
                && r.captures_iter(line)
                    .any(|c| c.get(2).is_some_and(|v| !is_marker(v.as_str())))
            {
                push(n, SecretKind::PasswordAssignment);
            }
            for (k, r) in TOKEN_RES.iter().enumerate() {
                let hit = r.captures_iter(line).any(|c| match c.get(1) {
                    Some(tok) => !is_marker(tok.as_str()),
                    None => {
                        let w = c.get(0).map_or("", |m| m.as_str());
                        // The generic pattern (last) needs mixed-class content.
                        k + 1 < TOKEN_RES.len() || token_is_secret(w)
                    }
                });
                if hit {
                    push(n, SecretKind::ApiKey);
                }
            }
        }
        out
    }
}

/// A file supplied for the bundle (path relative to the bundle root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFile {
    /// Path inside the bundle (`logs/vopnsensed.log`).
    pub path: String,
    /// Content (text; binary content is scanned as lossy UTF-8).
    pub content: Vec<u8>,
}

/// Data gathered by the controller for a diagnostics bundle.
#[derive(Debug, Clone, Default)]
pub struct DiagnosticsSources {
    /// Component versions.
    pub versions: BTreeMap<String, String>,
    /// Version inventory.
    pub inventory: Vec<VersionInventoryEntry>,
    /// State snapshot (JSON, already secret-free by type).
    pub state: serde_json::Value,
    /// Guest health (JSON).
    pub guest_health: Option<serde_json::Value>,
    /// Log files (under `logs/`).
    pub logs: Vec<BundleFile>,
    /// Privileged journal tail.
    pub privileged_journal: Option<String>,
    /// VM console tail.
    pub console_tail: Option<String>,
    /// Applied configuration TOML (secret references only).
    pub config_toml: Option<String>,
}

/// Renders `README.txt` of the bundle.
pub fn render_readme(
    req: &DiagnosticsRequest,
    created_at: UtcTimestamp,
    files: &[String],
) -> String {
    let mut s = String::new();
    s.push_str("vOPNsense diagnostics bundle\n");
    s.push_str("============================\n\n");
    s.push_str(&format!("Created: {}\n", created_at.to_rfc3339()));
    if let Some(n) = &req.note {
        s.push_str(&format!("Note: {}\n", n.replace(['\r', '\n'], " ")));
    }
    if let Some(t) = req.events_since {
        s.push_str(&format!("Events since: {}\n", t.to_rfc3339()));
    }
    s.push_str("\nAll content was redacted and passed the secret scanner before\n");
    s.push_str("this bundle was offered. It contains no passwords, keys or tokens.\n\n");
    s.push_str("Files:\n");
    for f in files {
        s.push_str(&format!("  {f}\n"));
    }
    s
}

fn json_bytes<T: Serialize>(v: &T) -> MaintenanceResult<Vec<u8>> {
    let mut b = serde_json::to_vec_pretty(v).map_err(|e| MaintenanceError::Zip(e.to_string()))?;
    b.push(b'\n');
    Ok(b)
}

/// Builds the bundle and scans it. Returns the zip bytes, or
/// [`MaintenanceError::DiagnosticsBlocked`] if anything looks like a
/// secret after redaction.
pub fn build_bundle(
    req: &DiagnosticsRequest,
    sources: &DiagnosticsSources,
    created_at: UtcTimestamp,
    known_secrets: &[Secret<String>],
) -> MaintenanceResult<Vec<u8>> {
    let scanner = SecretScanner::new(known_secrets);
    let mut files: Vec<(String, Vec<u8>)> = vec![
        ("versions.json".to_owned(), json_bytes(&sources.versions)?),
        ("inventory.json".to_owned(), json_bytes(&sources.inventory)?),
        ("state.json".to_owned(), json_bytes(&sources.state)?),
    ];
    if let Some(h) = &sources.guest_health {
        files.push(("guest-health.json".to_owned(), json_bytes(h)?));
    }
    for l in &sources.logs {
        validate_member_path(&l.path)?;
        files.push((format!("logs/{}", l.path), l.content.clone()));
    }
    if req.privileged_journal
        && let Some(j) = &sources.privileged_journal
    {
        files.push(("privileged-journal.txt".to_owned(), j.clone().into_bytes()));
    }
    if req.console_tail
        && let Some(c) = &sources.console_tail
    {
        files.push(("console-tail.txt".to_owned(), c.clone().into_bytes()));
    }
    if req.config
        && let Some(c) = &sources.config_toml
    {
        files.push(("config/applied.toml".to_owned(), c.clone().into_bytes()));
    }
    for (_, content) in files.iter_mut() {
        let redacted = scanner.redact(&String::from_utf8_lossy(content));
        *content = redacted.into_bytes();
    }
    let names: Vec<String> = files.iter().map(|(n, _)| n.clone()).collect();
    files.insert(
        0,
        (
            "README.txt".to_owned(),
            render_readme(req, created_at, &names).into_bytes(),
        ),
    );

    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in &files {
        zw.start_file(name.as_str(), opts)?;
        zw.write_all(data)
            .map_err(|e| MaintenanceError::Zip(e.to_string()))?;
    }
    let bytes = zw.finish()?.into_inner();
    let findings = scan_bundle(&bytes, &scanner)?;
    if findings.is_empty() {
        Ok(bytes)
    } else {
        Err(MaintenanceError::DiagnosticsBlocked {
            count: findings.len(),
            findings,
        })
    }
}

/// Scans every file of a zip bundle.
pub fn scan_bundle(bytes: &[u8], scanner: &SecretScanner) -> MaintenanceResult<Vec<SecretFinding>> {
    let mut z = zip::ZipArchive::new(Cursor::new(bytes))?;
    let mut out = Vec::new();
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        let name = f.name()?.into_owned();
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .map_err(|e| MaintenanceError::Zip(e.to_string()))?;
        out.extend(scanner.scan(&name, &buf));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::versions::CheckStatus;

    const API_SECRET: &str = "Zx9qLmN4pR7sT2vW8yB3cD6fG1hJ5kQ0";

    fn sources() -> DiagnosticsSources {
        let mut versions = BTreeMap::new();
        versions.insert("vopnsense".to_owned(), "0.1.0".to_owned());
        versions.insert("opnsense".to_owned(), "26.7.1".to_owned());
        DiagnosticsSources {
            versions,
            inventory: vec![VersionInventoryEntry {
                component: "opnsense".into(),
                installed: Some("26.7.1".into()),
                available: Some("26.7.2".into()),
                compatible: Some(true),
                qualified: true,
                checked_at: UtcTimestamp(1),
                source: "opnsense-firmware".into(),
                status: CheckStatus::Ok,
            }],
            state: serde_json::json!({"app_state": "running", "image_sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}),
            guest_health: Some(serde_json::json!({"squid": "ok"})),
            logs: vec![BundleFile {
                path: "vopnsensed.log".into(),
                content: format!(
                    "2026-12-14T10:00:00Z INFO apply ok\n\
                     2026-12-14T10:00:01Z DEBUG opnsense api secret={API_SECRET}\n\
                     2026-12-14T10:00:02Z DEBUG header Authorization: Bearer abcDEF123456ghiJKL\n\
                     2026-12-14T10:00:03Z DEBUG pppoe password: hunter2-pppoe\n\
                     2026-12-14T10:00:04Z DEBUG key -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----\n\
                     2026-12-14T10:00:05Z INFO password_ref = \"opnsense-root\"\n"
                )
                .into_bytes(),
            }],
            privileged_journal: Some("op=apt_upgrade outcome=ok\n".into()),
            console_tail: Some("login: root\nPassword: s3cr3t-root\n".into()),
            config_toml: Some("[wan]\nmode = \"pppoe\"\npassword_ref = \"pppoe\"\n".into()),
        }
    }

    fn req() -> DiagnosticsRequest {
        DiagnosticsRequest {
            console_tail: true,
            privileged_journal: true,
            config: true,
            events_since: Some(UtcTimestamp(0)),
            note: Some("slow\nproxy".into()),
        }
    }

    fn read(bytes: &[u8], name: &str) -> String {
        let mut z = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut f = z.by_name(name).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        s
    }

    #[test]
    fn bundle_is_redacted_and_clean() {
        let known = vec![
            Secret::new(API_SECRET.to_owned()),
            Secret::new("s3cr3t-root".to_owned()),
        ];
        let bytes = build_bundle(
            &req(),
            &sources(),
            UtcTimestamp::from_secs(1_797_249_600),
            &known,
        )
        .unwrap();
        let log = read(&bytes, "logs/vopnsensed.log");
        assert!(!log.contains(API_SECRET));
        assert!(!log.contains("hunter2"));
        assert!(!log.contains("MIIEvQ"));
        assert!(!log.contains("abcDEF123456"));
        assert!(log.contains("Bearer <redacted>"));
        assert!(
            log.contains("password_ref = \"opnsense-root\""),
            "references are kept: {log}"
        );
        let console = read(&bytes, "console-tail.txt");
        assert!(!console.contains("s3cr3t-root"));
        let state = read(&bytes, "state.json");
        assert!(
            state.contains("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
            "hashes are not secrets"
        );
        let readme = read(&bytes, "README.txt");
        assert_eq!(readme, include_str!("golden/diagnostics_readme.txt"));
        assert!(
            scan_bundle(&bytes, &SecretScanner::new(&known))
                .unwrap()
                .is_empty()
        );
        // Optional parts are left out when not requested.
        let bytes = build_bundle(
            &DiagnosticsRequest::default(),
            &sources(),
            UtcTimestamp(0),
            &known,
        )
        .unwrap();
        let mut z = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        assert!(z.by_name("console-tail.txt").is_err());
        assert!(z.by_name("config/applied.toml").is_err());
    }

    #[test]
    fn scanner_blocks_planted_secrets() {
        let known = vec![Secret::new("planted-known-value".to_owned())];
        let s = SecretScanner::new(&known);
        let planted = "ok line\n\
            -----BEGIN RSA PRIVATE KEY-----\n\
            api_key: AbCdEf0123456789xyz\n\
            token AKIAIOSFODNN7EXAMPLE\n\
            leak planted-known-value here\n\
            gh ghp_abcdefghijklmnopqrstuvwxyz0123456789\n\
            blob QWxhZGRpbjpvcGVuIHNlc2FtZQ0K0123abcdefGHIJKLmnopqrstuv\n";
        let f = s.scan("x.txt", planted.as_bytes());
        let kinds: Vec<(usize, SecretKind)> = f.iter().map(|x| (x.line, x.kind)).collect();
        assert!(kinds.contains(&(2, SecretKind::PemPrivateKey)));
        assert!(kinds.contains(&(3, SecretKind::PasswordAssignment)));
        assert!(kinds.contains(&(4, SecretKind::ApiKey)));
        assert!(kinds.contains(&(5, SecretKind::KnownSecret)));
        assert!(kinds.contains(&(6, SecretKind::ApiKey)));
        assert!(kinds.contains(&(7, SecretKind::ApiKey)));
        assert!(!kinds.iter().any(|(l, _)| *l == 1));
        // Findings never carry the secret text.
        let dbg = format!("{f:?}");
        assert!(!dbg.contains("planted-known-value") && !dbg.contains("AKIA"));
        // Markers and hashes are not findings.
        let clean = "password=<redacted>\nsecret: ***\ntoken=\nsha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\nBearer <redacted>\n";
        assert!(
            s.scan("c.txt", clean.as_bytes()).is_empty(),
            "{:?}",
            s.scan("c.txt", clean.as_bytes())
        );
        assert!(format!("{s:?}").contains("known: 1"));
        assert_eq!(
            SecretScanner::new(&[Secret::new("ab".to_owned())])
                .known
                .len(),
            0
        );
    }

    #[test]
    fn bundle_blocked_when_secret_survives_redaction() {
        // Known secrets inside non-UTF-8 content are still redacted.
        let mut src = sources();
        let mut content = b"prefix ".to_vec();
        content.extend_from_slice(b"\xffsupersecretvalue");
        src.logs.push(BundleFile {
            path: "raw.bin".into(),
            content,
        });
        let known = vec![Secret::new("supersecretvalue".to_owned())];
        let bytes = build_bundle(&req(), &src, UtcTimestamp(0), &known).unwrap();
        assert!(!read(&bytes, "logs/raw.bin").contains("supersecretvalue"));
        // The final scan works on the zipped bytes of every file.
        let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
        zw.start_file("logs/x.log", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"user=admin password=hunter2\n").unwrap();
        let bytes = zw.finish().unwrap().into_inner();
        let f = scan_bundle(&bytes, &SecretScanner::new(&[])).unwrap();
        assert_eq!(
            f,
            vec![SecretFinding {
                file: "logs/x.log".into(),
                line: 1,
                kind: SecretKind::PasswordAssignment
            }]
        );
        // Invalid log path is refused.
        let mut src = sources();
        src.logs.push(BundleFile {
            path: "../etc/shadow".into(),
            content: vec![],
        });
        assert!(build_bundle(&req(), &src, UtcTimestamp(0), &[]).is_err());
    }

    #[test]
    fn known_secret_in_note_blocks_bundle() {
        let known = vec![Secret::new("operator-typed-secret".to_owned())];
        let mut r = req();
        r.note = Some("my password is operator-typed-secret".into());
        match build_bundle(&r, &sources(), UtcTimestamp(0), &known) {
            Err(MaintenanceError::DiagnosticsBlocked { count, findings }) => {
                assert!(count >= 1);
                assert!(findings.iter().all(|f| f.file == "README.txt"));
                assert!(findings.iter().any(|f| f.kind == SecretKind::KnownSecret));
            }
            other => panic!("expected blocked bundle, got {:?}", other.map(|b| b.len())),
        }
    }

    #[test]
    fn redaction_rules() {
        let s = SecretScanner::new(&[]);
        assert_eq!(s.redact("password=abc"), "password=<redacted>");
        assert_eq!(
            s.redact("\"api_key\": \"xyz\""),
            "\"api_key\": \"<redacted>\""
        );
        assert_eq!(s.redact("password=<redacted>"), "password=<redacted>");
        assert_eq!(
            s.redact("Authorization: Basic dXNlcjpwYXNz"),
            "Authorization: Basic <redacted>"
        );
        assert_eq!(s.redact("x AKIAIOSFODNN7EXAMPLE y"), "x <redacted> y");
        assert_eq!(
            s.redact("-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----\nafter"),
            "<redacted private key>\nafter"
        );
        assert_eq!(
            s.redact("-----BEGIN PRIVATE KEY-----\ntruncated"),
            "<redacted private key>"
        );
        let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        assert_eq!(s.redact(hex), hex);
    }

    #[test]
    fn xml_secret_elements_are_redacted_and_blocked() {
        let s = SecretScanner::new(&[]);
        let xml = "<opnsense>\n<ca uuid=\"1\">\n<descr>inspection</descr>\n<prv>bXlrZXk=\nbW9yZQ==</prv>\n</ca>\n\
            <user><password>x</password></user>\n<PSK type=\"wg\">abc</PSK>\n<prv></prv>\n<prv><redacted></prv>\n\
            <secret>a</other>\n</opnsense>\n";
        let f = s.scan("guest/config.xml", xml.as_bytes());
        let lines: Vec<usize> = f
            .iter()
            .filter(|x| x.kind == SecretKind::PasswordAssignment)
            .map(|x| x.line)
            .collect();
        assert_eq!(lines, vec![4, 7, 8], "{f:?}");
        let r = s.redact(xml);
        assert!(
            !r.contains("bXlrZXk") && !r.contains("<password>x<") && !r.contains(">abc<"),
            "{r}"
        );
        assert!(
            r.contains("<prv><redacted></prv>") && r.contains("<PSK type=\"wg\"><redacted></PSK>")
        );
        assert!(r.contains("<descr>inspection</descr>"));
        assert!(
            s.scan("guest/config.xml", r.as_bytes()).is_empty(),
            "{:?}",
            s.scan("x", r.as_bytes())
        );
        // A bundle carrying the XML is redacted, so it passes.
        let mut src = sources();
        src.logs.push(BundleFile {
            path: "guest-health.xml".into(),
            content: xml.as_bytes().to_vec(),
        });
        let bytes = build_bundle(&req(), &src, UtcTimestamp(0), &[]).unwrap();
        assert!(!read(&bytes, "logs/guest-health.xml").contains("bXlrZXk"));
        // ...while unredacted XML in a zip is blocked by the final scan.
        let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
        zw.start_file("logs/x.xml", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"<cert><prv>bXlrZXk=</prv></cert>\n").unwrap();
        let bytes = zw.finish().unwrap().into_inner();
        assert_eq!(scan_bundle(&bytes, &s).unwrap().len(), 1);
    }
}
