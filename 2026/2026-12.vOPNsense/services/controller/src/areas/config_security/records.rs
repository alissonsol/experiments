//! Requirements: CFG-001, NET-002, NET-010, DAT-002
//!
//! Per-revision render records (design 7.3, vop-opnsense integration
//! note): the [`InterfaceMap`], the fingerprint of the sections the guest
//! contract does not own and the digests of what was delivered, persisted
//! with every applied revision so the next render keeps interface keys
//! stable and a rollback can re-render the previous revision exactly.
//!
//! Stored in the `applied_state` table: component
//! [`CURRENT_COMPONENT`] holds the record of the revision currently
//! applied in the guest, `guest-render:r<id>` the record of each applied
//! revision. The JSON record is kept in the `detail` column.

use crate::config_txn::APPLIED_COMPONENT;
use crate::db::Db;
use crate::error::{internal, storage_error};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vop_contracts::errors::ApiError;
use vop_domain::UtcTimestamp;
use vop_domain::ids::RevisionId;
use vop_opnsense::InterfaceMap;
use vop_opnsense::config_xml::ExtraFingerprint;

/// Component of the record currently applied in the guest.
pub const CURRENT_COMPONENT: &str = "guest-render";

/// What was rendered and delivered for one revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderRecord {
    /// Revision.
    pub revision: RevisionId,
    /// Interface map.
    pub map: InterfaceMap,
    /// Fingerprint of the sections outside the guest contract.
    pub extra: ExtraFingerprint,
    /// Digest of the delivered `config.xml` sections.
    pub sections_digest: String,
    /// Digest of the delivered guest files.
    pub files_digest: String,
    /// Digest of every delivered section by xpath (selects the reloads
    /// of the next delivery). Empty in records written before it existed:
    /// every section then counts as changed.
    #[serde(default)]
    pub section_digests: BTreeMap<String, String>,
    /// Digest of every delivered guest file by target name.
    #[serde(default)]
    pub file_digests: BTreeMap<String, String>,
}

fn component_of(revision: RevisionId) -> String {
    format!("{CURRENT_COMPONENT}:r{revision}")
}

fn db_id(r: RevisionId) -> i64 {
    i64::try_from(r.0).unwrap_or(i64::MAX)
}

fn load_component(db: &Db, component: &str) -> Result<Option<RenderRecord>, ApiError> {
    let row = db
        .with(|d| d.get_applied_state(component))
        .map_err(|e| storage_error(&e))?;
    Ok(row
        .and_then(|r| r.detail)
        .and_then(|j| serde_json::from_str(&j).ok()))
}

/// Record of the revision currently applied in the guest.
pub fn current(db: &Db) -> Result<Option<RenderRecord>, ApiError> {
    load_component(db, CURRENT_COMPONENT)
}

/// Record of one revision.
pub fn of_revision(db: &Db, revision: RevisionId) -> Result<Option<RenderRecord>, ApiError> {
    load_component(db, &component_of(revision))
}

/// Stores `rec` for its revision and marks it current.
pub fn store(db: &Db, rec: &RenderRecord, now: UtcTimestamp) -> Result<(), ApiError> {
    let json = serde_json::to_string(rec).map_err(internal)?;
    let at = crate::convert::ts(now);
    let id = db_id(rec.revision);
    db.with(|d| -> Result<(), vop_storage::StorageError> {
        d.record_applied_state(&component_of(rec.revision), id, "applied", Some(&json), at)?;
        d.record_applied_state(CURRENT_COMPONENT, id, "applied", Some(&json), at)
    })
    .map_err(|e| storage_error(&e))
}

/// Makes `rec` current again (rollback of [`store`]); with `None` the
/// current record is removed.
pub fn restore_current(db: &Db, rec: Option<&RenderRecord>, now: UtcTimestamp) -> Result<(), ApiError> {
    match rec {
        Some(r) => {
            let json = serde_json::to_string(r).map_err(internal)?;
            db.with(|d| {
                d.record_applied_state(CURRENT_COMPONENT, db_id(r.revision), "applied", Some(&json), crate::convert::ts(now))
            })
            .map_err(|e| storage_error(&e))
        }
        None => db
            .with(|d| {
                d.conn().execute(
                    "DELETE FROM applied_state WHERE component = ?1",
                    rusqlite::params![CURRENT_COMPONENT],
                )
            })
            .map(|_| ())
            .map_err(internal),
    }
}

/// The applied configuration revision id (core `applied_state`).
pub fn applied_revision(db: &Db) -> Result<Option<RevisionId>, ApiError> {
    Ok(db
        .with(|d| d.get_applied_state(APPLIED_COMPONENT))
        .map_err(|e| storage_error(&e))?
        .map(|s| RevisionId(u64::try_from(s.revision_id).unwrap_or(0))))
}
