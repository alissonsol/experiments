//! Requirements: DAT-004, UPD-004, CERT-005, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427979a7-fecd-4dce-a3ee-b7be8de7598f
//! `.vopbak` backup creation (design 5.4) and retention.
//!
//! A `.vopbak` is a zip containing:
//! * `manifest.json`: format, kind, creation time, component versions,
//!   database schema, CA fingerprint and the SHA-256 and size of every
//!   other member;
//! * `config/...`: current revision TOML and the OPNsense `config.xml`.
//!   XML members never carry secrets in plaintext: without a passphrase
//!   every secret element (`<prv>`, `<password>`, PSKs, WireGuard keys,
//!   RADIUS secrets, ...) is emptied ([`crate::xml_secrets`]); with a
//!   passphrase the XML is stored encrypted as `config/<path>.enc`, with
//!   the CA `<prv>` stripped first unless `include_ca_key` (design 15);
//!   the manifest records what was stripped;
//! * `db.sqlite`: a consistent snapshot taken with the SQLite online
//!   backup API;
//! * `ca/ca.crt` (public) and, only with `include_ca_key` and a
//!   passphrase, `ca/ca.key.enc` (Argon2id + ChaCha20-Poly1305 through
//!   `vop_storage::secrets::protect_with_passphrase`);
//! * `secrets.enc`: the secret store re-encrypted under the passphrase
//!   (`SecretStore::export_protected`);
//! * `manifest.mac.enc`: whenever a passphrase is supplied, the manifest
//!   digest sealed under the passphrase, so a rewritten manifest is
//!   detected.
//!
//! The CA fingerprint in the manifest is computed from the certificate
//! (SHA-256 of the DER), never taken from the caller (CERT-005).
//!
//! Retention keeps the newest 10 backups plus the newest backup of each of
//! the last 7 UTC days, and any pinned backup.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vop_domain::{Secret, UtcTimestamp};
use vop_storage::secrets::{KdfParams, SecretStore, protect_with_passphrase};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::error::{MaintenanceError, MaintenanceResult};
use crate::xml_secrets::{StripScope, is_xml_member, strip_xml_secrets};

/// Manifest format identifier.
pub const FORMAT: &str = "vopbak/1";
/// File extension.
pub const EXTENSION: &str = "vopbak";
/// Manifest member.
pub const MANIFEST: &str = "manifest.json";
/// Passphrase-sealed manifest digest member.
pub const MANIFEST_MAC: &str = "manifest.mac.enc";
/// Database snapshot member.
pub const DB_MEMBER: &str = "db.sqlite";
/// Secret store export member.
pub const SECRETS_MEMBER: &str = "secrets.enc";
/// CA certificate member.
pub const CA_CERT_MEMBER: &str = "ca/ca.crt";
/// Encrypted CA key member.
pub const CA_KEY_MEMBER: &str = "ca/ca.key.enc";
/// Prefix of configuration members.
pub const CONFIG_PREFIX: &str = "config/";
/// Suffix of passphrase-encrypted configuration members.
pub const ENCRYPTED_SUFFIX: &str = ".enc";
/// Number of newest backups always kept.
pub const KEEP_LAST: usize = 10;
/// Number of days with one kept backup each.
pub const KEEP_DAILY_DAYS: i64 = 7;

/// Why a backup was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackupKind {
    /// Operator request.
    Manual,
    /// Automatic, before a disruptive change (UPD-004).
    PreUpdate,
    /// Scheduled.
    Scheduled,
}

impl BackupKind {
    /// File-name token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::PreUpdate => "pre-update",
            Self::Scheduled => "scheduled",
        }
    }

    /// Parses a file-name token.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "manual" => Self::Manual,
            "pre-update" => Self::PreUpdate,
            "scheduled" => Self::Scheduled,
            _ => return None,
        })
    }
}

/// Hash and size of one member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    /// SHA-256, lowercase hex.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Format (`vopbak/1`).
    pub format: String,
    /// Kind.
    pub kind: BackupKind,
    /// Creation time (ms since epoch).
    pub created_at: UtcTimestamp,
    /// Creation time, RFC 3339.
    pub created: String,
    /// Operator note.
    pub note: Option<String>,
    /// Configuration revision captured.
    pub revision: Option<u64>,
    /// Component versions (`vopnsense`, `opnsense`, `guest_bundle`, ...).
    pub versions: BTreeMap<String, String>,
    /// Database schema version.
    pub db_schema_version: Option<i64>,
    /// A passphrase protects this backup: the manifest digest is sealed
    /// in `manifest.mac.enc` and protected members (secrets, CA key,
    /// configuration XML) are encrypted under it.
    pub encrypted: bool,
    /// The inspection CA key is included.
    pub includes_ca_key: bool,
    /// SHA-256 fingerprint of the inspection CA certificate (computed from
    /// `ca/ca.crt`).
    pub ca_fingerprint_sha256: Option<String>,
    /// Members encrypted under the passphrase (`config/<path>.enc`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encrypted_members: Vec<String>,
    /// Per configuration member (path relative to `config/`), the secret
    /// elements whose values were stripped (`ca/prv`, `password`, ...).
    /// A restored file with stripped values needs its secrets re-injected
    /// by the controller.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stripped_secrets: BTreeMap<String, Vec<String>>,
    /// Members (except the manifest and its MAC).
    pub members: BTreeMap<String, MemberEntry>,
}

/// Everything a backup captures. The caller gathers the data; this
/// module only packages it.
pub struct BackupInput<'a> {
    /// Kind.
    pub kind: BackupKind,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Operator note.
    pub note: Option<String>,
    /// Revision captured.
    pub revision: Option<u64>,
    /// Component versions.
    pub versions: BTreeMap<String, String>,
    /// Configuration files, paths relative to `config/`.
    pub config_files: Vec<(String, Vec<u8>)>,
    /// Live database to snapshot.
    pub db: Option<&'a rusqlite::Connection>,
    /// Database schema version.
    pub db_schema_version: Option<i64>,
    /// Inspection CA certificate (PEM); its SHA-256 fingerprint is
    /// computed from the DER.
    pub ca_cert: Option<Vec<u8>>,
    /// Inspection CA private key (PEM); only used with `include_ca_key`.
    pub ca_key: Option<&'a [u8]>,
    /// Include the CA key (CERT-005); requires a passphrase.
    pub include_ca_key: bool,
    /// Secret store to export; requires a passphrase.
    pub secrets: Option<&'a SecretStore>,
    /// Passphrase protecting secrets and the CA key.
    pub passphrase: Option<&'a Secret<String>>,
    /// Argon2id parameters.
    pub kdf: KdfParams,
}

impl std::fmt::Debug for BackupInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupInput")
            .field("kind", &self.kind)
            .field("created_at", &self.created_at)
            .field(
                "config_files",
                &self.config_files.iter().map(|(p, _)| p).collect::<Vec<_>>(),
            )
            .field("include_ca_key", &self.include_ca_key)
            .field("secrets", &self.secrets.is_some())
            .field("passphrase", &self.passphrase.map(|_| "***"))
            .finish_non_exhaustive()
    }
}

/// SHA-256 as lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Validates a relative member path (`[A-Za-z0-9._-]` components, no
/// `..`, at most 6 levels).
pub fn validate_member_path(path: &str) -> MaintenanceResult<()> {
    let parts: Vec<&str> = path.split('/').collect();
    let ok = !path.is_empty()
        && parts.len() <= 6
        && parts.iter().all(|p| {
            !p.is_empty()
                && *p != "."
                && *p != ".."
                && p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        });
    if ok {
        Ok(())
    } else {
        Err(MaintenanceError::invalid("member path", path))
    }
}

/// Takes a consistent snapshot of `conn` with the online backup API.
pub fn snapshot_db(conn: &rusqlite::Connection) -> MaintenanceResult<Vec<u8>> {
    let dir = tempfile_dir()?;
    let path = dir.join("snapshot.sqlite");
    let result = conn
        .backup(
            rusqlite::MAIN_DB,
            &path,
            None::<fn(rusqlite::backup::Progress)>,
        )
        .map_err(MaintenanceError::from)
        .and_then(|()| std::fs::read(&path).map_err(|e| MaintenanceError::io(&path, e)));
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn tempfile_dir() -> MaintenanceResult<PathBuf> {
    let dir = std::env::temp_dir().join(format!("vop-backup-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).map_err(|e| MaintenanceError::io(&dir, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| MaintenanceError::io(&dir, e))?;
    }
    Ok(dir)
}

fn zip_time(ts: UtcTimestamp) -> zip::DateTime {
    ts.to_datetime()
        .ok()
        .and_then(|dt| {
            zip::DateTime::from_date_and_time(
                u16::try_from(dt.year()).ok()?,
                u8::from(dt.month()),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second(),
            )
            .ok()
        })
        .unwrap_or_default()
}

/// Builds the manifest and member list (without writing the zip).
/// Archive members as (name, bytes).
type Members = Vec<(String, Vec<u8>)>;

fn collect(input: &BackupInput<'_>) -> MaintenanceResult<(Manifest, Members)> {
    let needs_pass = input.secrets.is_some() || input.include_ca_key;
    if needs_pass && input.passphrase.is_none() {
        return Err(MaintenanceError::PassphraseRequired(
            "secrets or the CA key in a backup",
        ));
    }
    if input.include_ca_key && input.ca_key.is_none() {
        return Err(MaintenanceError::invalid(
            "include_ca_key",
            "no CA key supplied",
        ));
    }
    let pass = input.passphrase.map(|p| p.expose().as_bytes());
    let mut members: Members = Vec::new();
    let mut encrypted_members = Vec::new();
    let mut stripped_secrets = BTreeMap::new();
    for (rel, data) in &input.config_files {
        validate_member_path(rel)?;
        if !is_xml_member(rel) {
            members.push((format!("{CONFIG_PREFIX}{rel}"), data.clone()));
            continue;
        }
        match pass {
            Some(pass) => {
                let (xml, stripped) = if input.include_ca_key {
                    (data.clone(), Vec::new())
                } else {
                    strip_xml_secrets(data, StripScope::CaPrivateKeys)?
                };
                let name = format!("{CONFIG_PREFIX}{rel}{ENCRYPTED_SUFFIX}");
                members.push((
                    name.clone(),
                    protect_with_passphrase(&xml, pass, input.kdf)?,
                ));
                encrypted_members.push(name);
                if !stripped.is_empty() {
                    stripped_secrets.insert(rel.clone(), stripped);
                }
            }
            None => {
                let (xml, stripped) = strip_xml_secrets(data, StripScope::AllSecrets)?;
                members.push((format!("{CONFIG_PREFIX}{rel}"), xml));
                if !stripped.is_empty() {
                    stripped_secrets.insert(rel.clone(), stripped);
                }
            }
        }
    }
    if let Some(conn) = input.db {
        members.push((DB_MEMBER.to_owned(), snapshot_db(conn)?));
    }
    let ca_fingerprint = match &input.ca_cert {
        Some(pem) => {
            let fp = crate::pem::certificate_fingerprint(pem)?;
            members.push((CA_CERT_MEMBER.to_owned(), pem.clone()));
            Some(fp)
        }
        None => None,
    };
    if input.include_ca_key
        && let (Some(key), Some(pass)) = (input.ca_key, pass)
    {
        members.push((
            CA_KEY_MEMBER.to_owned(),
            protect_with_passphrase(key, pass, input.kdf)?,
        ));
    }
    if let (Some(store), Some(pass)) = (input.secrets, pass) {
        members.push((
            SECRETS_MEMBER.to_owned(),
            store.export_protected(None, pass, input.kdf)?,
        ));
    }
    let mut seen = BTreeSet::new();
    for (name, _) in &members {
        if !seen.insert(name.clone()) {
            return Err(MaintenanceError::invalid(
                "member path",
                format!("duplicate {name}"),
            ));
        }
    }
    let manifest = Manifest {
        format: FORMAT.to_owned(),
        kind: input.kind,
        created_at: input.created_at,
        created: input.created_at.to_rfc3339(),
        note: input.note.clone(),
        revision: input.revision,
        versions: input.versions.clone(),
        db_schema_version: input.db_schema_version,
        encrypted: pass.is_some(),
        includes_ca_key: input.include_ca_key,
        ca_fingerprint_sha256: ca_fingerprint,
        encrypted_members,
        stripped_secrets,
        members: members
            .iter()
            .map(|(n, d)| {
                (
                    n.clone(),
                    MemberEntry {
                        sha256: sha256_hex(d),
                        size: d.len() as u64,
                    },
                )
            })
            .collect(),
    };
    Ok((manifest, members))
}

/// Normalizes a fingerprint to lowercase hex without separators.
pub fn normalize_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Serializes the manifest exactly as stored (pretty JSON, trailing newline).
pub fn render_manifest(m: &Manifest) -> MaintenanceResult<Vec<u8>> {
    let mut v = serde_json::to_vec_pretty(m).map_err(|e| MaintenanceError::Zip(e.to_string()))?;
    v.push(b'\n');
    Ok(v)
}

/// Creates a `.vopbak` in memory; returns the zip bytes and the manifest.
pub fn create_backup(input: &BackupInput<'_>) -> MaintenanceResult<(Vec<u8>, Manifest)> {
    let (manifest, members) = collect(input)?;
    let manifest_bytes = render_manifest(&manifest)?;
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(zip_time(input.created_at))
        .unix_permissions(0o600);
    let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
    let put =
        |zw: &mut ZipWriter<Cursor<Vec<u8>>>, name: &str, data: &[u8]| -> MaintenanceResult<()> {
            zw.start_file(name, opts)?;
            zw.write_all(data)
                .map_err(|e| MaintenanceError::Zip(e.to_string()))
        };
    put(&mut zw, MANIFEST, &manifest_bytes)?;
    if manifest.encrypted
        && let Some(p) = input.passphrase
    {
        let digest = Sha256::digest(&manifest_bytes);
        let mac = protect_with_passphrase(&digest, p.expose().as_bytes(), input.kdf)?;
        put(&mut zw, MANIFEST_MAC, &mac)?;
    }
    for (name, data) in &members {
        put(&mut zw, name, data)?;
    }
    let bytes = zw.finish()?.into_inner();
    Ok((bytes, manifest))
}

/// File name `YYYYMMDDThhmmssZ-<kind>.vopbak`.
pub fn backup_file_name(created_at: UtcTimestamp, kind: BackupKind) -> String {
    let stamp = created_at
        .to_datetime()
        .map(|dt| {
            format!(
                "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
                dt.year(),
                u8::from(dt.month()),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second()
            )
        })
        .unwrap_or_else(|_| "19700101T000000Z".to_owned());
    format!("{stamp}-{}.{EXTENSION}", kind.as_str())
}

/// Parses a backup file name into its time and kind.
pub fn parse_backup_file_name(name: &str) -> Option<(UtcTimestamp, BackupKind)> {
    let stem = name.strip_suffix(".vopbak")?;
    let (stamp, kind) = stem.split_once('-')?;
    let kind = BackupKind::parse(kind)?;
    let b = stamp.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| stamp.get(r)?.parse::<u32>().ok();
    let month = time::Month::try_from(u8::try_from(num(4..6)?).ok()?).ok()?;
    let date = time::Date::from_calendar_date(
        i32::try_from(num(0..4)?).ok()?,
        month,
        u8::try_from(num(6..8)?).ok()?,
    )
    .ok()?;
    let t = time::Time::from_hms(
        u8::try_from(num(9..11)?).ok()?,
        u8::try_from(num(11..13)?).ok()?,
        u8::try_from(num(13..15)?).ok()?,
    )
    .ok()?;
    Some((
        UtcTimestamp::from_datetime(date.with_time(t).assume_utc()),
        kind,
    ))
}

/// Writes a backup into `dir` atomically (mode 0600); returns its path.
pub fn write_backup(dir: &Path, input: &BackupInput<'_>) -> MaintenanceResult<(PathBuf, Manifest)> {
    let (bytes, manifest) = create_backup(input)?;
    let path = dir.join(backup_file_name(input.created_at, input.kind));
    vop_storage::atomic::atomic_write_mode(&path, &bytes, 0o600)?;
    Ok((path, manifest))
}

/// A backup known to the retention policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRef {
    /// ID (file name).
    pub id: String,
    /// Creation time.
    pub created_at: UtcTimestamp,
}

/// Retention decision.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RetentionDecision {
    /// IDs kept, newest first.
    pub keep: Vec<String>,
    /// IDs to delete, newest first.
    pub delete: Vec<String>,
}

const DAY_MS: i64 = 86_400_000;

/// Selects backups to keep: the newest [`KEEP_LAST`], the newest of each
/// of the last [`KEEP_DAILY_DAYS`] UTC days (today included), and every
/// pinned ID (e.g. referenced by an active operation). Everything else is
/// deleted (DAT-004: specified retention).
pub fn select_retention(
    backups: &[BackupRef],
    pinned: &[String],
    now: UtcTimestamp,
) -> RetentionDecision {
    let mut sorted: Vec<&BackupRef> = backups.iter().collect();
    sorted.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    let mut keep: BTreeSet<&str> = sorted
        .iter()
        .take(KEEP_LAST)
        .map(|b| b.id.as_str())
        .collect();
    let today = now.as_millis().div_euclid(DAY_MS);
    let mut days_seen = BTreeSet::new();
    for b in &sorted {
        let day = b.created_at.as_millis().div_euclid(DAY_MS);
        if day <= today && today - day < KEEP_DAILY_DAYS && days_seen.insert(day) {
            keep.insert(b.id.as_str());
        }
    }
    for p in pinned {
        keep.insert(p.as_str());
    }
    let mut d = RetentionDecision::default();
    for b in sorted {
        if keep.contains(b.id.as_str()) {
            d.keep.push(b.id.clone());
        } else {
            d.delete.push(b.id.clone());
        }
    }
    d
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: KdfParams::MIN_PROTECT_M_COST_KIB,
            t_cost: KdfParams::MIN_PROTECT_T_COST,
            p_cost: 1,
        }
    }

    pub(crate) const CA_DER: &[u8] = b"test inspection CA DER";
    const CA_PRV: &str = "Q0EtUFJJVkFURS1LRVktTUFURVJJQUw=";
    const PPPOE_PW: &str = "pppoe-secret-pw";
    const CONFIG_XML: &str = "<opnsense>\n<ppps><ppp><password>pppoe-secret-pw</password></ppp></ppps>\n\
        <ca uuid=\"1\"><descr>inspection</descr><crt>Q0VSVA==</crt><prv>Q0EtUFJJVkFURS1LRVktTUFURVJJQUw=</prv></ca>\n</opnsense>\n";

    /// Every member of the zip, decompressed.
    fn unzip_all(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let mut z = zip::ZipArchive::new(Cursor::new(bytes.to_vec())).unwrap();
        let mut out = BTreeMap::new();
        for i in 0..z.len() {
            let mut f = z.by_index(i).unwrap();
            let name = f.name().unwrap().into_owned();
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut buf).unwrap();
            out.insert(name, buf);
        }
        out
    }

    fn contains(hay: &[u8], needle: &str) -> bool {
        hay.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    fn input_plain() -> BackupInput<'static> {
        let mut versions = BTreeMap::new();
        versions.insert("vopnsense".to_owned(), "0.1.0".to_owned());
        versions.insert("opnsense".to_owned(), "26.7.1".to_owned());
        BackupInput {
            kind: BackupKind::PreUpdate,
            created_at: UtcTimestamp::from_secs(1_797_249_600),
            note: Some("before 26.7.2".into()),
            revision: Some(42),
            versions,
            config_files: vec![
                ("revision.toml".into(), b"[wan]\nmode = \"dhcp\"\n".to_vec()),
                ("opnsense/config.xml".into(), CONFIG_XML.as_bytes().to_vec()),
            ],
            db: None,
            db_schema_version: Some(3),
            ca_cert: Some(crate::pem::tests::pem_of(CA_DER)),
            ca_key: None,
            include_ca_key: false,
            secrets: None,
            passphrase: None,
            kdf: fast_kdf(),
        }
    }

    #[test]
    fn manifest_golden() {
        let (bytes, m) = create_backup(&input_plain()).unwrap();
        let rendered = String::from_utf8(render_manifest(&m).unwrap()).unwrap();
        let golden = include_str!("golden/manifest_plain.json");
        assert_eq!(
            rendered, golden,
            "manifest.json differs from the golden file"
        );
        // Semantic checks: parse back and verify members.
        let parsed: Manifest = serde_json::from_str(golden).unwrap();
        assert_eq!(parsed.format, FORMAT);
        assert!(!parsed.encrypted);
        assert_eq!(
            parsed.ca_fingerprint_sha256,
            Some(sha256_hex(CA_DER)),
            "computed from the certificate"
        );
        assert_eq!(
            parsed.stripped_secrets["opnsense/config.xml"],
            vec!["password", "prv"]
        );
        assert!(parsed.encrypted_members.is_empty());
        assert!(parsed.members.contains_key("config/opnsense/config.xml"));
        assert!(!parsed.members.contains_key(SECRETS_MEMBER));
        let mut z = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        let names: Vec<String> = z.file_names().map(|n| n.unwrap().into_owned()).collect();
        assert_eq!(names[0], MANIFEST);
        assert!(!names.contains(&MANIFEST_MAC.to_owned()));
        let mut f = z.by_name("config/revision.toml").unwrap();
        let mut s = String::new();
        std::io::Read::read_to_string(&mut f, &mut s).unwrap();
        assert_eq!(
            sha256_hex(s.as_bytes()),
            parsed.members["config/revision.toml"].sha256
        );
    }

    #[test]
    fn plaintext_backup_never_contains_xml_secrets() {
        let (bytes, m) = create_backup(&input_plain()).unwrap();
        for (name, data) in unzip_all(&bytes) {
            assert!(
                !contains(&data, CA_PRV),
                "CA key in plaintext member {name}"
            );
            assert!(
                !contains(&data, PPPOE_PW),
                "PPPoE password in plaintext member {name}"
            );
        }
        assert!(!contains(&bytes, CA_PRV));
        let files = unzip_all(&bytes);
        let xml = String::from_utf8(files["config/opnsense/config.xml"].clone()).unwrap();
        assert!(xml.contains("<prv></prv>") && xml.contains("<crt>Q0VSVA==</crt>"));
        assert!(m.members.contains_key("config/opnsense/config.xml"));
    }

    #[test]
    fn passphrase_backup_encrypts_xml_and_strips_ca_key() {
        let pass = Secret::new("correct horse battery staple".to_owned());
        let mut i = input_plain();
        i.passphrase = Some(&pass);
        let (bytes, m) = create_backup(&i).unwrap();
        assert!(
            m.encrypted,
            "a supplied passphrase always seals the manifest"
        );
        assert_eq!(m.encrypted_members, vec!["config/opnsense/config.xml.enc"]);
        assert_eq!(
            m.stripped_secrets["opnsense/config.xml"],
            vec![crate::xml_secrets::CA_PRV_LABEL]
        );
        let files = unzip_all(&bytes);
        assert!(files.contains_key(MANIFEST_MAC));
        assert!(!files.contains_key("config/opnsense/config.xml"));
        for (name, data) in &files {
            assert!(
                !contains(data, CA_PRV) && !contains(data, PPPOE_PW),
                "plaintext secret in {name}"
            );
        }
        let xml = vop_storage::secrets::unprotect_with_passphrase(
            &files["config/opnsense/config.xml.enc"],
            pass.expose().as_bytes(),
        )
        .unwrap();
        assert!(
            !contains(&xml, CA_PRV),
            "CA key stripped without include_ca_key"
        );
        assert!(contains(&xml, PPPOE_PW), "other secrets kept, encrypted");

        // With the CA backup option, the encrypted XML keeps the CA key.
        let key = b"-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n";
        let mut i = input_plain();
        i.passphrase = Some(&pass);
        i.include_ca_key = true;
        i.ca_key = Some(key);
        let (bytes, m) = create_backup(&i).unwrap();
        assert!(m.stripped_secrets.is_empty());
        let files = unzip_all(&bytes);
        for (name, data) in &files {
            assert!(!contains(data, CA_PRV), "plaintext CA key in {name}");
        }
        let xml = vop_storage::secrets::unprotect_with_passphrase(
            &files["config/opnsense/config.xml.enc"],
            pass.expose().as_bytes(),
        )
        .unwrap();
        assert!(contains(&xml, CA_PRV));
    }

    #[test]
    fn unstrippable_xml_and_bad_certificate_are_refused() {
        let mut i = input_plain();
        i.config_files = vec![(
            "opnsense/config.xml".into(),
            b"<ca><prv><x>k</x></prv></ca>".to_vec(),
        )];
        assert!(matches!(
            create_backup(&i),
            Err(MaintenanceError::InvalidArgument { .. })
        ));
        let mut i = input_plain();
        i.ca_cert = Some(b"CERT".to_vec());
        assert!(matches!(
            create_backup(&i),
            Err(MaintenanceError::InvalidArgument { .. })
        ));
    }

    #[test]
    fn input_validation() {
        let mut i = input_plain();
        i.include_ca_key = true;
        assert!(matches!(
            create_backup(&i),
            Err(MaintenanceError::PassphraseRequired(_))
        ));
        let pass = Secret::new("correct horse battery staple".to_owned());
        i.passphrase = Some(&pass);
        assert!(matches!(
            create_backup(&i),
            Err(MaintenanceError::InvalidArgument { .. })
        ));
        let mut i = input_plain();
        i.config_files.push(("../etc/passwd".into(), vec![]));
        assert!(create_backup(&i).is_err());
        let mut i = input_plain();
        i.config_files.push(("revision.toml".into(), vec![]));
        assert!(create_backup(&i).is_err(), "duplicate member");
        for bad in ["", "/abs", "a//b", "a/./b", "a b", "a/b/c/d/e/f/g"] {
            assert!(validate_member_path(bad).is_err(), "{bad}");
        }
        assert!(validate_member_path("opnsense/config.xml").is_ok());
        let dbg = format!("{:?}", input_plain());
        assert!(dbg.contains("revision.toml") && !dbg.contains("dhcp"));
    }

    #[test]
    fn db_snapshot_is_consistent() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (1),(2),(3);")
            .unwrap();
        let bytes = snapshot_db(&conn).unwrap();
        assert!(bytes.starts_with(b"SQLite format 3\0"));
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.sqlite");
        std::fs::write(&p, &bytes).unwrap();
        let back = rusqlite::Connection::open(&p).unwrap();
        let n: i64 = back
            .query_row("SELECT sum(x) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 6);
    }

    #[test]
    fn file_names() {
        let t = UtcTimestamp::from_secs(1_797_249_600);
        let n = backup_file_name(t, BackupKind::PreUpdate);
        assert_eq!(n, "20261214T120000Z-pre-update.vopbak");
        assert_eq!(parse_backup_file_name(&n), Some((t, BackupKind::PreUpdate)));
        assert_eq!(
            parse_backup_file_name("20261214T120000Z-manual.vopbak").map(|x| x.1),
            Some(BackupKind::Manual)
        );
        assert_eq!(
            parse_backup_file_name("20261214T120000Z-scheduled.vopbak").map(|x| x.1),
            Some(BackupKind::Scheduled)
        );
        for bad in [
            "x.vopbak",
            "20261214T120000Z-other.vopbak",
            "20261314T120000Z-manual.vopbak",
            "2026121T120000Z-manual.vopbak",
            "20261214T120000Z-manual.zip",
            "20261214T126000Z-manual.vopbak",
        ] {
            assert_eq!(parse_backup_file_name(bad), None, "{bad}");
        }
        assert_eq!(
            backup_file_name(UtcTimestamp(i64::MAX), BackupKind::Manual),
            "19700101T000000Z-manual.vopbak"
        );
        assert_eq!(BackupKind::parse("nope"), None);
    }

    #[test]
    fn write_to_directory() {
        let dir = tempfile::tempdir().unwrap();
        let (path, m) = write_backup(dir.path(), &input_plain()).unwrap();
        assert!(path.ends_with("20261214T120000Z-pre-update.vopbak"));
        assert_eq!(m.kind, BackupKind::PreUpdate);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    fn refs(times: &[(i64, &str)]) -> Vec<BackupRef> {
        times
            .iter()
            .map(|(t, id)| BackupRef {
                id: (*id).into(),
                created_at: UtcTimestamp(*t),
            })
            .collect()
    }

    #[test]
    fn retention_last_ten_plus_daily() {
        let now = UtcTimestamp(100 * DAY_MS + 12 * 3_600_000);
        let mut list = Vec::new();
        // 12 backups today (hourly) and 2 per day for the previous 9 days.
        for h in 0..12 {
            list.push((100 * DAY_MS + h * 3_600_000, format!("today-{h:02}")));
        }
        for d in 1..=9 {
            list.push(((100 - d) * DAY_MS + 3_600_000, format!("d{d}-a")));
            list.push(((100 - d) * DAY_MS + 7_200_000, format!("d{d}-b")));
        }
        let refs: Vec<BackupRef> = list
            .iter()
            .map(|(t, id)| BackupRef {
                id: id.clone(),
                created_at: UtcTimestamp(*t),
            })
            .collect();
        let d = select_retention(&refs, &["d9-a".to_owned()], now);
        // Newest 10 of today, plus newest of days 1..6, plus pinned.
        let expected_keep: BTreeSet<String> = (2..12)
            .map(|h| format!("today-{h:02}"))
            .chain((1..=6).map(|d| format!("d{d}-b")))
            .chain(["d9-a".to_owned()])
            .collect();
        assert_eq!(
            d.keep.iter().cloned().collect::<BTreeSet<_>>(),
            expected_keep
        );
        assert_eq!(d.keep.len() + d.delete.len(), refs.len());
        assert!(d.delete.contains(&"today-00".to_owned()));
        assert!(
            d.delete.contains(&"d7-b".to_owned()),
            "day 7 is outside the 7-day window"
        );
    }

    #[test]
    fn retention_small_and_future() {
        let now = UtcTimestamp(10 * DAY_MS);
        let r = refs(&[(10 * DAY_MS - 5, "a"), (20 * DAY_MS, "future"), (0, "old")]);
        let d = select_retention(&r, &[], now);
        assert_eq!(
            d.keep,
            vec!["future", "a", "old"],
            "fewer than 10: all kept"
        );
        assert!(d.delete.is_empty());
        assert_eq!(
            select_retention(&[], &[], now),
            RetentionDecision::default()
        );
    }
}
