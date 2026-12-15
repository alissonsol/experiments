//! Requirements: DAT-004, UPD-004, CERT-005, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429970e0-a4ef-484e-bea2-45b3f63e57a3
//! `.vopbak` restore validation (design 5.4). Nothing is written until the
//! whole archive validates:
//! * the manifest format is known, every member is listed with a matching
//!   SHA-256 and size, and no unlisted member is present;
//! * with a passphrase, the sealed manifest digest matches (a rewritten
//!   manifest is detected) and secrets, the CA key and encrypted
//!   configuration XML decrypt; a passphrase supplied for a backup without
//!   a sealed manifest yields [`RestorePlan::authenticated`] `false`, which
//!   the GUI must show;
//! * the CA fingerprint is recomputed from `ca/ca.crt` and must equal the
//!   manifest value;
//! * size guards: per member, in total and in member count (zip bombs);
//! * versions: a backup from a newer vOPNsense release or a newer
//!   database schema is refused;
//! * a CA fingerprint that differs from the active one is reported as a
//!   CA identity change that needs explicit approval (CERT-005).
//!
//! The validated [`RestorePlan`] can be staged into a directory with
//! [`stage_files`]; the controller swaps the staged files in and imports
//! [`RestorePlan::secrets`] into the secret store.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vop_domain::Secret;
use vop_storage::secrets::{SecretMap, SecretStore, unprotect_with_passphrase};

use crate::backup::{
    CA_CERT_MEMBER, CA_KEY_MEMBER, CONFIG_PREFIX, DB_MEMBER, ENCRYPTED_SUFFIX, FORMAT, MANIFEST,
    MANIFEST_MAC, Manifest, SECRETS_MEMBER, normalize_fingerprint, sha256_hex,
    validate_member_path,
};
use crate::error::{MaintenanceError, MaintenanceResult};

/// Maximum size of one member (1 GiB) — zip-bomb guard.
pub const MAX_MEMBER_SIZE: u64 = 1 << 30;
/// Maximum size of the manifest.
pub const MAX_MANIFEST_SIZE: u64 = 1 << 20;
/// Maximum total uncompressed size of all members (4 GiB).
pub const MAX_TOTAL_SIZE: u64 = 4 << 30;
/// Maximum number of members (besides the manifest and its MAC).
pub const MAX_MEMBERS: usize = 4096;
/// Typed confirmation for a restore.
pub const RESTORE_CONFIRMATION: &str = "RESTORE";
/// Typed confirmation for a restore that changes the CA identity.
pub const RESTORE_CA_CHANGE_CONFIRMATION: &str = "RESTORE AND CHANGE CA IDENTITY";
/// Entry name of the CA key inside [`CaKey`].
const CA_KEY_ENTRY: &str = "inspection-ca-key";

/// The installation the backup is restored into.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RestoreContext {
    /// Running vOPNsense version (semver).
    pub vopnsense_version: String,
    /// Highest database schema this build understands.
    pub supported_db_schema: i64,
    /// Fingerprint of the active inspection CA, if any.
    pub active_ca_fingerprint: Option<String>,
}

/// A CA identity change detected on restore (CERT-005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaIdentityChange {
    /// Active fingerprint (none if no CA is active).
    pub active: Option<String>,
    /// Fingerprint in the backup.
    pub restored: String,
}

/// A decrypted CA private key (zeroized on drop; Debug is redacted).
pub struct CaKey(SecretMap);

impl CaKey {
    /// The PEM bytes.
    pub fn expose(&self) -> &[u8] {
        self.0
            .get(CA_KEY_ENTRY)
            .map(|v| v.as_slice())
            .unwrap_or_default()
    }
}

impl std::fmt::Debug for CaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaKey(***)")
    }
}

/// A fully validated restore.
pub struct RestorePlan {
    /// Manifest.
    pub manifest: Manifest,
    /// Configuration files (relative to `config/`).
    pub config_files: BTreeMap<String, Vec<u8>>,
    /// Database snapshot.
    pub db: Option<Vec<u8>>,
    /// CA certificate (PEM).
    pub ca_cert: Option<Vec<u8>>,
    /// CA key, when included and decrypted.
    pub ca_key: Option<CaKey>,
    /// Secrets, when included and decrypted.
    pub secrets: Option<SecretMap>,
    /// CA identity change needing explicit approval.
    pub ca_change: Option<CaIdentityChange>,
    /// The manifest was verified against the passphrase-sealed digest.
    /// `false` for backups made without a passphrase; when the operator
    /// supplied a passphrase and this is `false`, the GUI must warn that
    /// the backup is not authenticated.
    pub authenticated: bool,
}

impl std::fmt::Debug for RestorePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestorePlan")
            .field("manifest", &self.manifest)
            .field(
                "config_files",
                &self.config_files.keys().collect::<Vec<_>>(),
            )
            .field("db", &self.db.as_ref().map(Vec::len))
            .field("ca_key", &self.ca_key)
            .field(
                "secrets",
                &self.secrets.as_ref().map(|s| s.keys().collect::<Vec<_>>()),
            )
            .field("ca_change", &self.ca_change)
            .field("authenticated", &self.authenticated)
            .finish()
    }
}

impl RestorePlan {
    /// Typed confirmation required for this plan.
    pub fn required_confirmation(&self) -> &'static str {
        if self.ca_change.is_some() {
            RESTORE_CA_CHANGE_CONFIRMATION
        } else {
            RESTORE_CONFIRMATION
        }
    }

    /// Checks the operator's typed confirmation.
    pub fn check_confirmation(&self, typed: &str) -> MaintenanceResult<()> {
        if typed.trim() == self.required_confirmation() {
            Ok(())
        } else {
            Err(MaintenanceError::invalid(
                "confirmation",
                format!("type \"{}\" to confirm", self.required_confirmation()),
            ))
        }
    }
}

fn read_member<R: Read + std::io::Seek>(
    z: &mut zip::ZipArchive<R>,
    name: &str,
    limit: u64,
) -> MaintenanceResult<Vec<u8>> {
    let f = z
        .by_name(name)
        .map_err(|_| MaintenanceError::InvalidBackup(format!("missing member {name}")))?;
    if f.size() > limit {
        return Err(MaintenanceError::InvalidBackup(format!(
            "member {name} is too large"
        )));
    }
    let mut buf = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| MaintenanceError::Zip(e.to_string()))?;
    if buf.len() as u64 > limit {
        return Err(MaintenanceError::InvalidBackup(format!(
            "member {name} is too large"
        )));
    }
    Ok(buf)
}

/// Reads and parses only the manifest (for listing backups).
pub fn read_manifest(bytes: &[u8]) -> MaintenanceResult<Manifest> {
    let mut z = zip::ZipArchive::new(Cursor::new(bytes))?;
    let raw = read_member(&mut z, MANIFEST, MAX_MANIFEST_SIZE)?;
    let m: Manifest = serde_json::from_slice(&raw)
        .map_err(|e| MaintenanceError::InvalidBackup(format!("manifest: {e}")))?;
    if m.format != FORMAT {
        return Err(MaintenanceError::InvalidBackup(format!(
            "unsupported format {}",
            m.format
        )));
    }
    Ok(m)
}

fn check_versions(m: &Manifest, ctx: &RestoreContext) -> MaintenanceResult<()> {
    if let Some(s) = m.db_schema_version
        && s > ctx.supported_db_schema
    {
        return Err(MaintenanceError::Incompatible(format!(
            "database schema {s} is newer than supported {}",
            ctx.supported_db_schema
        )));
    }
    if let Some(v) = m.versions.get("vopnsense") {
        let backup = semver::Version::parse(v)
            .map_err(|e| MaintenanceError::InvalidBackup(format!("vopnsense version {v}: {e}")))?;
        let running = semver::Version::parse(&ctx.vopnsense_version)
            .map_err(|e| MaintenanceError::invalid("vopnsense_version", e))?;
        if backup > running {
            return Err(MaintenanceError::Incompatible(format!(
                "backup from vOPNsense {backup} is newer than the running {running}"
            )));
        }
    }
    Ok(())
}

/// Checks member count and declared sizes before anything is read.
fn check_sizes<R: Read + std::io::Seek>(
    z: &mut zip::ZipArchive<R>,
    manifest: &Manifest,
) -> MaintenanceResult<()> {
    if manifest.members.len() > MAX_MEMBERS || z.len() > MAX_MEMBERS + 2 {
        return Err(MaintenanceError::InvalidBackup(
            "too many members".to_owned(),
        ));
    }
    let listed: u64 = manifest
        .members
        .values()
        .fold(0u64, |a, e| a.saturating_add(e.size));
    let mut declared = 0u64;
    for i in 0..z.len() {
        declared = declared.saturating_add(z.by_index_raw(i)?.size());
    }
    if listed > MAX_TOTAL_SIZE || declared > MAX_TOTAL_SIZE.saturating_add(2 * MAX_MANIFEST_SIZE) {
        return Err(MaintenanceError::InvalidBackup(
            "backup is too large".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a backup and decrypts its protected parts.
pub fn validate_restore(
    bytes: &[u8],
    passphrase: Option<&Secret<String>>,
    ctx: &RestoreContext,
) -> MaintenanceResult<RestorePlan> {
    let mut z = zip::ZipArchive::new(Cursor::new(bytes))?;
    let manifest_raw = read_member(&mut z, MANIFEST, MAX_MANIFEST_SIZE)?;
    let manifest = read_manifest(bytes)?;
    check_sizes(&mut z, &manifest)?;

    // Every archive member must be the manifest, its MAC or listed.
    let names: Vec<String> = z
        .file_names()
        .map(|n| n.map(|s| s.into_owned()))
        .collect::<Result<_, _>>()?;
    for n in &names {
        if n != MANIFEST && n != MANIFEST_MAC && !manifest.members.contains_key(n) {
            return Err(MaintenanceError::InvalidBackup(format!(
                "unlisted member {n}"
            )));
        }
    }
    let mut data: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut total = 0u64;
    for (name, entry) in &manifest.members {
        validate_member_path(name)?;
        let buf = read_member(
            &mut z,
            name,
            MAX_MEMBER_SIZE.min(MAX_TOTAL_SIZE.saturating_sub(total)),
        )?;
        total = total.saturating_add(buf.len() as u64);
        if buf.len() as u64 != entry.size || sha256_hex(&buf) != entry.sha256 {
            return Err(MaintenanceError::HashMismatch { path: name.clone() });
        }
        data.insert(name.clone(), buf);
    }
    check_versions(&manifest, ctx)?;
    for name in &manifest.encrypted_members {
        let ok = name.starts_with(CONFIG_PREFIX)
            && name.ends_with(ENCRYPTED_SUFFIX)
            && data.contains_key(name);
        if !ok {
            return Err(MaintenanceError::InvalidBackup(format!(
                "bad encrypted member {name}"
            )));
        }
    }

    let mut secrets = None;
    let mut ca_key = None;
    let mut authenticated = false;
    if manifest.encrypted {
        let pass = passphrase.ok_or(MaintenanceError::PassphraseRequired(
            "this encrypted backup",
        ))?;
        let pass = pass.expose().as_bytes();
        let mac = read_member(&mut z, MANIFEST_MAC, MAX_MANIFEST_SIZE)?;
        let digest = unprotect_with_passphrase(&mac, pass)?;
        if digest.as_slice() != Sha256::digest(&manifest_raw).as_slice() {
            return Err(MaintenanceError::HashMismatch {
                path: MANIFEST.to_owned(),
            });
        }
        authenticated = true;
        if let Some(blob) = data.get(SECRETS_MEMBER) {
            secrets = Some(SecretStore::read_protected_export(blob, pass)?);
        }
        if let Some(blob) = data.get(CA_KEY_MEMBER) {
            let mut m = SecretMap::new();
            m.insert(
                CA_KEY_ENTRY.to_owned(),
                unprotect_with_passphrase(blob, pass)?,
            );
            ca_key = Some(CaKey(m));
        }
        for name in &manifest.encrypted_members {
            if let Some(blob) = data.remove(name) {
                let plain = unprotect_with_passphrase(&blob, pass)?;
                let plain_name = name
                    .strip_suffix(ENCRYPTED_SUFFIX)
                    .unwrap_or(name)
                    .to_owned();
                if data.contains_key(&plain_name) {
                    return Err(MaintenanceError::InvalidBackup(format!(
                        "duplicate member {plain_name}"
                    )));
                }
                data.insert(plain_name, plain.to_vec());
            }
        }
    } else if data.contains_key(SECRETS_MEMBER)
        || data.contains_key(CA_KEY_MEMBER)
        || manifest.includes_ca_key
        || !manifest.encrypted_members.is_empty()
    {
        return Err(MaintenanceError::InvalidBackup(
            "protected members in a backup not marked encrypted".to_owned(),
        ));
    } else if passphrase.is_some() {
        tracing::warn!(
            "passphrase supplied for a backup without a sealed manifest; restore is not authenticated"
        );
    }
    if manifest.includes_ca_key && ca_key.is_none() {
        return Err(MaintenanceError::InvalidBackup(
            "CA key announced but missing".to_owned(),
        ));
    }
    if let Some(db) = data.get(DB_MEMBER)
        && !db.starts_with(b"SQLite format 3\0")
    {
        return Err(MaintenanceError::InvalidBackup(
            "db.sqlite is not a SQLite database".to_owned(),
        ));
    }

    // CA identity: recomputed from the certificate itself (CERT-005).
    let restored_fp = match (data.get(CA_CERT_MEMBER), &manifest.ca_fingerprint_sha256) {
        (None, None) => None,
        (Some(pem), Some(listed)) => {
            let computed = crate::pem::certificate_fingerprint(pem)
                .map_err(|e| MaintenanceError::InvalidBackup(format!("ca/ca.crt: {e}")))?;
            if computed != normalize_fingerprint(listed) {
                return Err(MaintenanceError::InvalidBackup(
                    "CA fingerprint in the manifest does not match ca/ca.crt".to_owned(),
                ));
            }
            Some(computed)
        }
        _ => {
            return Err(MaintenanceError::InvalidBackup(
                "CA certificate and manifest fingerprint must both be present or both absent"
                    .to_owned(),
            ));
        }
    };
    let ca_change = restored_fp.and_then(|restored| {
        let active = ctx
            .active_ca_fingerprint
            .as_deref()
            .map(normalize_fingerprint);
        (active.as_deref() != Some(restored.as_str()))
            .then_some(CaIdentityChange { active, restored })
    });

    let mut config_files = BTreeMap::new();
    let mut db = None;
    let mut ca_cert = None;
    for (name, buf) in data {
        if let Some(rel) = name.strip_prefix(CONFIG_PREFIX) {
            config_files.insert(rel.to_owned(), buf);
        } else if name == DB_MEMBER {
            db = Some(buf);
        } else if name == CA_CERT_MEMBER {
            ca_cert = Some(buf);
        }
    }
    Ok(RestorePlan {
        manifest,
        config_files,
        db,
        ca_cert,
        ca_key,
        secrets,
        ca_change,
        authenticated,
    })
}

/// Writes the non-secret parts of a plan into `staging` (`config/...`,
/// `db.sqlite`, `ca/ca.crt`), mode 0600; returns the written paths.
/// `staging` must be an empty directory created by the caller.
pub fn stage_files(plan: &RestorePlan, staging: &Path) -> MaintenanceResult<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut write = |rel: &str, data: &[u8]| -> MaintenanceResult<()> {
        validate_member_path(rel)?;
        let path = staging.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| MaintenanceError::io(parent, e))?;
        }
        vop_storage::atomic::atomic_write_mode(&path, data, 0o600)?;
        out.push(path);
        Ok(())
    };
    for (rel, data) in &plan.config_files {
        write(&format!("{CONFIG_PREFIX}{rel}"), data)?;
    }
    if let Some(db) = &plan.db {
        write(DB_MEMBER, db)?;
    }
    if let Some(c) = &plan.ca_cert {
        write(CA_CERT_MEMBER, c)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::{BackupInput, BackupKind, create_backup, render_manifest};
    use std::io::Write;
    use vop_domain::UtcTimestamp;
    use vop_storage::secrets::{KdfParams, MasterKey};
    use zip::write::SimpleFileOptions;

    const PASS: &str = "correct horse battery staple";
    const XML: &str = "<opnsense><ca><crt>Q0VSVA==</crt><prv>Q0FLRVk=</prv></ca></opnsense>\n";
    const CA_KEY: &[u8] =
        b"-----BEGIN PRIVATE KEY-----\nMIIEvQ-test-only\n-----END PRIVATE KEY-----\n";

    fn kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: KdfParams::MIN_PROTECT_M_COST_KIB,
            t_cost: KdfParams::MIN_PROTECT_T_COST,
            p_cost: 1,
        }
    }

    fn ca_pem() -> Vec<u8> {
        crate::pem::tests::pem_of(crate::backup::tests::CA_DER)
    }

    fn ca_fp() -> String {
        sha256_hex(crate::backup::tests::CA_DER)
    }

    fn ctx() -> RestoreContext {
        RestoreContext {
            vopnsense_version: "0.1.0".into(),
            supported_db_schema: 3,
            active_ca_fingerprint: Some(ca_fp()),
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        store: SecretStore,
        conn: rusqlite::Connection,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let mk = MasterKey::from_bytes([9u8; 32]);
        let mut store = SecretStore::create(dir.path().join("secrets.enc"), &mk).unwrap();
        store
            .put("opnsense-api-secret", b"s3cr3t-api".to_vec())
            .unwrap();
        store.put("pppoe-password", b"pppoe-pw".to_vec()).unwrap();
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE audit(id INTEGER PRIMARY KEY, action TEXT); INSERT INTO audit(action) VALUES ('x');").unwrap();
        Fixture {
            _dir: dir,
            store,
            conn,
        }
    }

    fn full_backup(f: &Fixture, pass: &Secret<String>) -> Vec<u8> {
        let mut versions = BTreeMap::new();
        versions.insert("vopnsense".to_owned(), "0.1.0".to_owned());
        let input = BackupInput {
            kind: BackupKind::Manual,
            created_at: UtcTimestamp::from_secs(1_797_249_600),
            note: None,
            revision: Some(7),
            versions,
            config_files: vec![
                ("revision.toml".into(), b"a = 1\n".to_vec()),
                ("opnsense/config.xml".into(), XML.as_bytes().to_vec()),
            ],
            db: Some(&f.conn),
            db_schema_version: Some(3),
            ca_cert: Some(ca_pem()),
            ca_key: Some(CA_KEY),
            include_ca_key: true,
            secrets: Some(&f.store),
            passphrase: Some(pass),
            kdf: kdf(),
        };
        create_backup(&input).unwrap().0
    }

    /// Rebuilds a zip, applying `edit` to each (name, data) pair.
    fn rewrite(
        bytes: &[u8],
        edit: impl Fn(&str, Vec<u8>) -> Option<Vec<u8>>,
        extra: Option<(&str, &[u8])>,
    ) -> Vec<u8> {
        let mut z = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for i in 0..z.len() {
            let mut f = z.by_index(i).unwrap();
            let name = f.name().unwrap().into_owned();
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).unwrap();
            if let Some(b) = edit(&name, buf) {
                w.start_file(name, SimpleFileOptions::default()).unwrap();
                w.write_all(&b).unwrap();
            }
        }
        if let Some((n, d)) = extra {
            w.start_file(n, SimpleFileOptions::default()).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn round_trip_with_secrets_and_ca_key() {
        let f = fixture();
        let pass = Secret::new(PASS.to_owned());
        let bytes = full_backup(&f, &pass);
        let m = read_manifest(&bytes).unwrap();
        assert!(m.encrypted && m.includes_ca_key);
        let plan = validate_restore(&bytes, Some(&pass), &ctx()).unwrap();
        assert!(plan.ca_change.is_none(), "same CA fingerprint");
        assert_eq!(plan.ca_key.as_ref().unwrap().expose(), CA_KEY);
        let s = plan.secrets.as_ref().unwrap();
        assert_eq!(
            s.get("opnsense-api-secret").unwrap().as_slice(),
            b"s3cr3t-api"
        );
        assert_eq!(plan.config_files["revision.toml"], b"a = 1\n");
        assert_eq!(
            plan.config_files["opnsense/config.xml"],
            XML.as_bytes(),
            "encrypted XML decrypted"
        );
        assert!(plan.authenticated);
        assert_eq!(plan.required_confirmation(), RESTORE_CONFIRMATION);
        plan.check_confirmation("RESTORE").unwrap();
        assert!(plan.check_confirmation("restore").is_err());
        let dbg = format!("{plan:?}");
        assert!(
            !dbg.contains("s3cr3t") && !dbg.contains("PRIVATE KEY"),
            "{dbg}"
        );

        let staging = tempfile::tempdir().unwrap();
        let written = stage_files(&plan, staging.path()).unwrap();
        assert_eq!(written.len(), 4);
        assert_eq!(
            std::fs::read(staging.path().join("config/opnsense/config.xml")).unwrap(),
            XML.as_bytes()
        );
        let db = rusqlite::Connection::open(staging.path().join(DB_MEMBER)).unwrap();
        let n: i64 = db
            .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            std::fs::read(staging.path().join("config/revision.toml")).unwrap(),
            b"a = 1\n"
        );
        // No secret material is staged.
        assert!(!staging.path().join(SECRETS_MEMBER).exists());
    }

    #[test]
    fn wrong_or_missing_passphrase() {
        let f = fixture();
        let pass = Secret::new(PASS.to_owned());
        let bytes = full_backup(&f, &pass);
        let wrong = Secret::new("not the right passphrase".to_owned());
        assert!(matches!(
            validate_restore(&bytes, Some(&wrong), &ctx()),
            Err(MaintenanceError::WrongPassphrase)
        ));
        assert!(matches!(
            validate_restore(&bytes, None, &ctx()),
            Err(MaintenanceError::PassphraseRequired(_))
        ));
    }

    #[test]
    fn tamper_is_detected() {
        let f = fixture();
        let pass = Secret::new(PASS.to_owned());
        let bytes = full_backup(&f, &pass);
        // Member content changed.
        let t = rewrite(
            &bytes,
            |n, mut b| {
                if n == "config/revision.toml" {
                    b[0] = b'b';
                }
                Some(b)
            },
            None,
        );
        assert!(
            matches!(validate_restore(&t, Some(&pass), &ctx()), Err(MaintenanceError::HashMismatch { path }) if path == "config/revision.toml")
        );
        // Member and manifest rewritten consistently: caught by the sealed digest.
        let mut m = read_manifest(&bytes).unwrap();
        let new = b"a = 2\n".to_vec();
        if let Some(e) = m.members.get_mut("config/revision.toml") {
            e.sha256 = sha256_hex(&new);
        }
        let mbytes = render_manifest(&m).unwrap();
        let t = rewrite(
            &bytes,
            |n, b| match n {
                "config/revision.toml" => Some(new.clone()),
                MANIFEST => Some(mbytes.clone()),
                _ => Some(b),
            },
            None,
        );
        assert!(
            matches!(validate_restore(&t, Some(&pass), &ctx()), Err(MaintenanceError::HashMismatch { path }) if path == MANIFEST)
        );
        // Extra member.
        let t = rewrite(&bytes, |_, b| Some(b), Some(("evil.sh", b"rm -rf /")));
        assert!(matches!(
            validate_restore(&t, Some(&pass), &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        // Missing member.
        let t = rewrite(&bytes, |n, b| (n != DB_MEMBER).then_some(b), None);
        assert!(matches!(
            validate_restore(&t, Some(&pass), &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        // Missing MAC.
        let t = rewrite(&bytes, |n, b| (n != MANIFEST_MAC).then_some(b), None);
        assert!(validate_restore(&t, Some(&pass), &ctx()).is_err());
        // Not a zip at all.
        assert!(validate_restore(b"garbage", None, &ctx()).is_err());
    }

    #[test]
    fn ca_identity_change_requires_approval() {
        let f = fixture();
        let pass = Secret::new(PASS.to_owned());
        let bytes = full_backup(&f, &pass);
        let mut c = ctx();
        c.active_ca_fingerprint = Some("11:22:33".into());
        let plan = validate_restore(&bytes, Some(&pass), &c).unwrap();
        assert_eq!(
            plan.ca_change,
            Some(CaIdentityChange {
                active: Some("112233".into()),
                restored: ca_fp()
            })
        );
        assert_eq!(plan.required_confirmation(), RESTORE_CA_CHANGE_CONFIRMATION);
        assert!(plan.check_confirmation(RESTORE_CONFIRMATION).is_err());
        plan.check_confirmation(RESTORE_CA_CHANGE_CONFIRMATION)
            .unwrap();
        c.active_ca_fingerprint = None;
        let plan = validate_restore(&bytes, Some(&pass), &c).unwrap();
        assert_eq!(plan.ca_change.unwrap().active, None);
    }

    fn plain_with(edit: impl Fn(&mut Manifest)) -> Vec<u8> {
        plain_backup(None, None, edit)
    }

    fn plain_backup(
        ca_cert: Option<Vec<u8>>,
        pass: Option<&Secret<String>>,
        edit: impl Fn(&mut Manifest),
    ) -> Vec<u8> {
        let mut versions = BTreeMap::new();
        versions.insert("vopnsense".to_owned(), "0.1.0".to_owned());
        let input = BackupInput {
            kind: BackupKind::Scheduled,
            created_at: UtcTimestamp::from_secs(1_797_249_600),
            note: None,
            revision: None,
            versions,
            config_files: vec![("revision.toml".into(), b"a = 1\n".to_vec())],
            db: None,
            db_schema_version: Some(3),
            ca_cert,
            ca_key: None,
            include_ca_key: false,
            secrets: None,
            passphrase: pass,
            kdf: kdf(),
        };
        let (bytes, mut m) = create_backup(&input).unwrap();
        edit(&mut m);
        let mb = render_manifest(&m).unwrap();
        rewrite(
            &bytes,
            |n, b| Some(if n == MANIFEST { mb.clone() } else { b }),
            None,
        )
    }

    #[test]
    fn version_and_format_checks() {
        let ok = plain_with(|_| {});
        let plan = validate_restore(&ok, None, &ctx()).unwrap();
        assert!(plan.secrets.is_none() && plan.ca_key.is_none() && plan.ca_change.is_none());
        let newer = plain_with(|m| {
            m.versions.insert("vopnsense".into(), "0.2.0".into());
        });
        assert!(matches!(
            validate_restore(&newer, None, &ctx()),
            Err(MaintenanceError::Incompatible(_))
        ));
        let schema = plain_with(|m| m.db_schema_version = Some(4));
        assert!(matches!(
            validate_restore(&schema, None, &ctx()),
            Err(MaintenanceError::Incompatible(_))
        ));
        let badver = plain_with(|m| {
            m.versions.insert("vopnsense".into(), "x".into());
        });
        assert!(matches!(
            validate_restore(&badver, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        let mut c = ctx();
        c.vopnsense_version = "bad".into();
        assert!(validate_restore(&ok, None, &c).is_err());
        let fmt = plain_with(|m| m.format = "vopbak/9".into());
        assert!(matches!(
            read_manifest(&fmt),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        let ca = plain_with(|m| m.includes_ca_key = true);
        assert!(matches!(
            validate_restore(&ca, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        let bad_db = {
            let b = plain_with(|_| {});
            let data = b"not sqlite".to_vec();
            let mut m = read_manifest(&b).unwrap();
            m.members.insert(
                DB_MEMBER.into(),
                crate::backup::MemberEntry {
                    sha256: sha256_hex(&data),
                    size: data.len() as u64,
                },
            );
            let mb = render_manifest(&m).unwrap();
            rewrite(
                &b,
                |n, x| Some(if n == MANIFEST { mb.clone() } else { x }),
                Some((DB_MEMBER, &data)),
            )
        };
        assert!(matches!(
            validate_restore(&bad_db, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        let manifest_garbage = rewrite(
            &ok,
            |n, b| Some(if n == MANIFEST { b"{".to_vec() } else { b }),
            None,
        );
        assert!(read_manifest(&manifest_garbage).is_err());
        let enc_member = {
            let data = b"x".to_vec();
            let mut m = read_manifest(&ok).unwrap();
            m.members.insert(
                SECRETS_MEMBER.into(),
                crate::backup::MemberEntry {
                    sha256: sha256_hex(&data),
                    size: 1,
                },
            );
            let mb = render_manifest(&m).unwrap();
            rewrite(
                &ok,
                |n, x| Some(if n == MANIFEST { mb.clone() } else { x }),
                Some((SECRETS_MEMBER, &data)),
            )
        };
        assert!(matches!(
            validate_restore(&enc_member, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        let traversal = {
            let data = b"x".to_vec();
            let mut m = read_manifest(&ok).unwrap();
            m.members.insert(
                "config/../x".into(),
                crate::backup::MemberEntry {
                    sha256: sha256_hex(&data),
                    size: 1,
                },
            );
            let mb = render_manifest(&m).unwrap();
            rewrite(
                &ok,
                |n, x| Some(if n == MANIFEST { mb.clone() } else { x }),
                Some(("config/../x", &data)),
            )
        };
        assert!(validate_restore(&traversal, None, &ctx()).is_err());
    }

    /// Replaces `ca/ca.crt` in a plain backup, keeping the manifest hashes
    /// consistent and setting the manifest fingerprint to `listed_fp`.
    fn swap_ca(bytes: &[u8], new_pem: &[u8], listed_fp: Option<String>) -> Vec<u8> {
        let mut m = read_manifest(bytes).unwrap();
        m.members.insert(
            CA_CERT_MEMBER.into(),
            crate::backup::MemberEntry {
                sha256: sha256_hex(new_pem),
                size: new_pem.len() as u64,
            },
        );
        m.ca_fingerprint_sha256 = listed_fp;
        let mb = render_manifest(&m).unwrap();
        rewrite(
            bytes,
            |n, b| match n {
                MANIFEST => Some(mb.clone()),
                CA_CERT_MEMBER => Some(new_pem.to_vec()),
                _ => Some(b),
            },
            None,
        )
    }

    #[test]
    fn ca_fingerprint_is_recomputed_from_the_certificate() {
        let ok = plain_backup(Some(ca_pem()), None, |_| {});
        let plan = validate_restore(&ok, None, &ctx()).unwrap();
        assert!(plan.ca_change.is_none());
        assert!(!plan.authenticated);

        // Tamper: foreign certificate, manifest fingerprint set to the active one.
        let foreign = crate::pem::tests::pem_of(b"attacker CA DER");
        let t = swap_ca(&ok, &foreign, Some(ca_fp()));
        assert!(
            matches!(validate_restore(&t, None, &ctx()), Err(MaintenanceError::InvalidBackup(m)) if m.contains("fingerprint"))
        );
        // Consistent foreign CA: reported as an identity change.
        let t = swap_ca(&ok, &foreign, Some(sha256_hex(b"attacker CA DER")));
        let plan = validate_restore(&t, None, &ctx()).unwrap();
        assert_eq!(
            plan.ca_change.as_ref().map(|c| c.restored.clone()),
            Some(sha256_hex(b"attacker CA DER"))
        );
        assert_eq!(plan.required_confirmation(), RESTORE_CA_CHANGE_CONFIRMATION);
        // Fingerprint without certificate, certificate without fingerprint, garbage certificate.
        let t = plain_with(|m| m.ca_fingerprint_sha256 = Some(ca_fp()));
        assert!(matches!(
            validate_restore(&t, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        let t = swap_ca(&ok, &ca_pem(), None);
        assert!(matches!(
            validate_restore(&t, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        let t = swap_ca(&ok, b"CERT", Some(ca_fp()));
        assert!(matches!(
            validate_restore(&t, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
    }

    #[test]
    fn passphrase_always_seals_and_unauthenticated_is_flagged() {
        let pass = Secret::new(PASS.to_owned());
        // Passphrase but nothing secret: the manifest is still sealed.
        let sealed = plain_backup(None, Some(&pass), |_| {});
        let plan = validate_restore(&sealed, Some(&pass), &ctx()).unwrap();
        assert!(plan.manifest.encrypted && plan.authenticated);
        // The sealed manifest cannot be downgraded to "not encrypted".
        let mut m = read_manifest(&sealed).unwrap();
        m.encrypted = false;
        let mb = render_manifest(&m).unwrap();
        let downgraded = rewrite(
            &sealed,
            |n, b| match n {
                MANIFEST => Some(mb.clone()),
                MANIFEST_MAC => None,
                _ => Some(b),
            },
            None,
        );
        let plan = validate_restore(&downgraded, Some(&pass), &ctx()).unwrap();
        assert!(
            !plan.authenticated,
            "the GUI must show the backup as not authenticated"
        );
        assert!(format!("{plan:?}").contains("authenticated: false"));
    }

    #[test]
    fn encrypted_members_require_an_encrypted_backup() {
        let ok = plain_with(|_| {});
        let data = b"x".to_vec();
        let mut m = read_manifest(&ok).unwrap();
        m.members.insert(
            "config/a.xml.enc".into(),
            crate::backup::MemberEntry {
                sha256: sha256_hex(&data),
                size: 1,
            },
        );
        m.encrypted_members = vec!["config/a.xml.enc".into()];
        let mb = render_manifest(&m).unwrap();
        let t = rewrite(
            &ok,
            |n, x| Some(if n == MANIFEST { mb.clone() } else { x }),
            Some(("config/a.xml.enc", &data)),
        );
        assert!(matches!(
            validate_restore(&t, None, &ctx()),
            Err(MaintenanceError::InvalidBackup(_))
        ));
        // Encrypted member names must be listed config members.
        let t = plain_with(|m| m.encrypted_members = vec!["db.sqlite".into()]);
        assert!(
            matches!(validate_restore(&t, None, &ctx()), Err(MaintenanceError::InvalidBackup(m)) if m.contains("bad encrypted"))
        );
    }

    #[test]
    fn size_and_count_guards() {
        let huge = plain_with(|m| {
            for i in 0..5u64 {
                m.members.insert(
                    format!("config/h{i}"),
                    crate::backup::MemberEntry {
                        sha256: String::new(),
                        size: MAX_MEMBER_SIZE,
                    },
                );
            }
        });
        assert!(
            matches!(validate_restore(&huge, None, &ctx()), Err(MaintenanceError::InvalidBackup(m)) if m.contains("too large"))
        );
        let many = plain_with(|m| {
            for i in 0..=MAX_MEMBERS {
                m.members.insert(
                    format!("config/m{i}"),
                    crate::backup::MemberEntry {
                        sha256: String::new(),
                        size: 0,
                    },
                );
            }
        });
        assert!(
            matches!(validate_restore(&many, None, &ctx()), Err(MaintenanceError::InvalidBackup(m)) if m.contains("too many"))
        );
    }
}
