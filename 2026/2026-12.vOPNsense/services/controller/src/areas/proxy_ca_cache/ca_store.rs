//! Requirements: CERT-001, CERT-005, DAT-002, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426519b1-0543-45f1-ae35-bd3f543dca7f
//!
//! Persistent [`CaStore`] of the inspection CA (design 5.2, 5.3, 16.1):
//! one `ca_generation` row per generation plus
//! `<dir>/gen-<n>/ca.crt` (PEM), `<dir>/gen-<n>/ca.key.enc` (the PKCS#8
//! key sealed with the `inspection-ca` subkey, mode 0600) and
//! `<dir>/gen-<n>/generation.json` (the full record, including the key
//! algorithm, which has no column). The key never leaves this module
//! unencrypted except as a [`vop_domain::Secret`].

use crate::db::Db;
use rusqlite::params;
use std::path::{Path, PathBuf};
use vop_certs::ca::{CaStore, GenerationRecord, StoredCa};
use vop_certs::error::CertError;
use vop_certs::keys::{PrivateKeyDer, cert_der_from_bytes, cert_to_pem};
use vop_contracts::api::CaGenerationState;
use vop_domain::{Secret, UtcTimestamp};
use vop_storage::atomic::{atomic_write_json, atomic_write_mode, read_json};
use vop_storage::secrets::SubKey;

/// Certificate file name.
pub const CERT_FILE: &str = "ca.crt";
/// Sealed key file name.
pub const KEY_FILE: &str = "ca.key.enc";
/// Record file name.
pub const RECORD_FILE: &str = "generation.json";

/// Database- and file-backed inspection CA store.
pub struct DbCaStore {
    db: Db,
    dir: PathBuf,
    key: SubKey,
}

impl std::fmt::Debug for DbCaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbCaStore")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

fn store_err(what: &str, e: impl std::fmt::Display) -> CertError {
    CertError::Store(format!("{what}: {e}"))
}

fn state_text(s: CaGenerationState) -> &'static str {
    match s {
        CaGenerationState::Active => "active",
        CaGenerationState::Next => "next",
        CaGenerationState::Retired => "retired",
        CaGenerationState::Compromised => "compromised",
    }
}

fn state_parse(s: &str) -> Result<CaGenerationState, CertError> {
    Ok(match s {
        "active" => CaGenerationState::Active,
        "next" => CaGenerationState::Next,
        "retired" => CaGenerationState::Retired,
        "compromised" => CaGenerationState::Compromised,
        other => return Err(store_err("ca_generation.state", format!("{other:?}"))),
    })
}

impl DbCaStore {
    /// A store over `db` with files below `dir` (normally
    /// `<runtime root>/ca/inspection`); `key` is the `inspection-ca` subkey.
    pub fn new(db: Db, dir: &Path, key: SubKey) -> Self {
        DbCaStore {
            db,
            dir: dir.to_owned(),
            key,
        }
    }

    fn gen_dir(&self, generation: u32) -> PathBuf {
        self.dir.join(format!("gen-{generation}"))
    }
}

impl CaStore for DbCaStore {
    fn records(&self) -> Result<Vec<GenerationRecord>, CertError> {
        type Row = (i64, String, String, i64, i64, String, String, i64);
        let rows: Vec<Row> = self
            .db
            .with(|d| {
                let mut stmt = d.conn().prepare(
                    "SELECT gen, subject, serial, not_before, not_after, fp_sha256, state, \
                     created_at FROM ca_generation ORDER BY gen",
                )?;
                stmt.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(|e| store_err("ca_generation", e))?;
        rows.into_iter()
            .map(|(g, subject, serial, nb, na, fp, state, created)| {
                let generation = u32::try_from(g).map_err(|_| store_err("ca_generation.gen", g))?;
                let algorithm =
                    read_json::<GenerationRecord>(&self.gen_dir(generation).join(RECORD_FILE))
                        .map(|r| r.algorithm)
                        .unwrap_or_default();
                Ok(GenerationRecord {
                    generation,
                    state: state_parse(&state)?,
                    subject,
                    serial_hex: serial,
                    not_before: UtcTimestamp::from_millis(nb),
                    not_after: UtcTimestamp::from_millis(na),
                    fp_sha256: fp,
                    algorithm,
                    created_at: UtcTimestamp::from_millis(created),
                })
            })
            .collect()
    }

    fn insert(
        &mut self,
        record: &GenerationRecord,
        cert_der: &[u8],
        key: &PrivateKeyDer,
    ) -> Result<(), CertError> {
        let dir = self.gen_dir(record.generation);
        if dir.join(CERT_FILE).exists() {
            return Err(CertError::Store(format!(
                "generation {} already exists",
                record.generation
            )));
        }
        std::fs::create_dir_all(&dir).map_err(|e| store_err("create directory", e))?;
        let sealed = self
            .key
            .seal(key.expose())
            .map_err(|e| store_err("seal key", e))?;
        atomic_write_mode(&dir.join(KEY_FILE), &sealed, 0o600)
            .map_err(|e| store_err("write key", e))?;
        atomic_write_mode(
            &dir.join(CERT_FILE),
            cert_to_pem(cert_der).as_bytes(),
            0o644,
        )
        .map_err(|e| store_err("write certificate", e))?;
        atomic_write_json(&dir.join(RECORD_FILE), record, 0o644)
            .map_err(|e| store_err("write record", e))?;
        self.db
            .with(|d| {
                d.conn().execute(
                    "INSERT INTO ca_generation (gen, subject, serial, not_before, not_after, \
                     fp_sha256, state, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        i64::from(record.generation),
                        record.subject,
                        record.serial_hex,
                        record.not_before.as_millis(),
                        record.not_after.as_millis(),
                        record.fp_sha256,
                        state_text(record.state),
                        record.created_at.as_millis(),
                    ],
                )
            })
            .map_err(|e| store_err("insert ca_generation", e))?;
        Ok(())
    }

    fn set_state(&mut self, generation: u32, state: CaGenerationState) -> Result<(), CertError> {
        let n = self
            .db
            .with(|d| {
                d.conn().execute(
                    "UPDATE ca_generation SET state = ?2 WHERE gen = ?1",
                    params![i64::from(generation), state_text(state)],
                )
            })
            .map_err(|e| store_err("update ca_generation", e))?;
        if n == 0 {
            return Err(CertError::Store(format!("unknown generation {generation}")));
        }
        let path = self.gen_dir(generation).join(RECORD_FILE);
        if let Ok(mut r) = read_json::<GenerationRecord>(&path) {
            r.state = state;
            atomic_write_json(&path, &r, 0o644).map_err(|e| store_err("write record", e))?;
        }
        Ok(())
    }

    fn load(&self, generation: u32) -> Result<Option<StoredCa>, CertError> {
        if !self.records()?.iter().any(|r| r.generation == generation) {
            return Ok(None);
        }
        let dir = self.gen_dir(generation);
        let cert_der = match std::fs::read(dir.join(CERT_FILE)) {
            Ok(b) => Some(cert_der_from_bytes(&b)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(store_err("read certificate", e)),
        };
        let key = match std::fs::read(dir.join(KEY_FILE)) {
            Ok(b) => match self.key.open(&b) {
                Ok(plain) => Some(Secret::new(plain.to_vec())),
                // A key that does not open is reported as missing; the pair
                // validation then fails (CERT-001, never regenerated).
                Err(_) => None,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(store_err("read key", e)),
        };
        Ok(Some(StoredCa { cert_der, key }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_certs::ca::{ApplianceIdentity, StartupOutcome, provision_initial, startup_check};
    use vop_certs::keys::KeyGenerator;
    use vop_domain::config::{CaAlgorithm, CaCfg};
    use vop_storage::secrets::MasterKey;

    #[test]
    fn generations_persist_and_tampering_is_detected() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("c.db"), dir.path()).expect("db");
        let master = MasterKey::generate();
        let mut store = DbCaStore::new(
            db.clone(),
            &dir.path().join("ca"),
            master.derive("inspection-ca").expect("subkey"),
        );
        assert!(format!("{store:?}").contains("DbCaStore"));
        let cfg = CaCfg {
            algorithm: CaAlgorithm::EcdsaP256,
            ..CaCfg::default()
        };
        let id = ApplianceIdentity {
            short_id: "test".into(),
            root_uuid_prefix: "abcd".into(),
        };
        let now = time::OffsetDateTime::now_utc();
        let ca = provision_initial(&mut store, &KeyGenerator::ecdsa_only(), &cfg, &id, now)
            .expect("provision");
        let recs = store.records().expect("records");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].algorithm, CaAlgorithm::EcdsaP256);
        assert_eq!(recs[0].fp_sha256, ca.info.fp_sha256);
        assert!(matches!(
            startup_check(&store, now, 30, 0).expect("check"),
            StartupOutcome::Ready { generation: 1, .. }
        ));
        assert!(store.load(9).expect("load").is_none());
        let rec = recs[0].clone();
        assert!(
            store
                .insert(&rec, &ca.material.cert_der, &ca.material.key)
                .is_err()
        );
        store
            .set_state(1, CaGenerationState::Compromised)
            .expect("state");
        assert_eq!(
            store.records().expect("r")[0].state,
            CaGenerationState::Compromised
        );
        assert!(store.set_state(7, CaGenerationState::Retired).is_err());
        store
            .set_state(1, CaGenerationState::Active)
            .expect("state");
        // A key sealed under another master key does not open: missing.
        let other = DbCaStore::new(
            db.clone(),
            &dir.path().join("ca"),
            MasterKey::generate().derive("inspection-ca").expect("k"),
        );
        let loaded = other.load(1).expect("load").expect("some");
        assert!(loaded.key.is_none() && loaded.cert_der.is_some());
        assert!(matches!(
            startup_check(&other, now, 30, 1).expect("check"),
            StartupOutcome::Failed { .. }
        ));
        std::fs::remove_file(dir.path().join("ca/gen-1/ca.crt")).expect("rm");
        assert!(store.load(1).expect("load").expect("s").cert_der.is_none());
        for s in ["active", "next", "retired", "compromised"] {
            assert_eq!(state_text(state_parse(s).expect("p")), s);
        }
        assert!(state_parse("x").is_err());
    }
}
