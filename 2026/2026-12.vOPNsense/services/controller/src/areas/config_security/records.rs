//! Requirements: CFG-001, NET-002, NET-010, DAT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42421634-0111-4d92-995b-615a5ed22b3a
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
    /// pf rule labels (filterlog `tracker`) to the `vop:` description of
    /// the delivered filter rule ([`pf_labels`]); attribution of firewall
    /// events, in particular fail-closed blocks (FLT-002).
    #[serde(default)]
    pub pf_labels: BTreeMap<String, String>,
}

/// The pf rule labels of a rendered filter rule set: each `vop:` rule is
/// delivered as a `config.xml` filter item whose UUID derives from its
/// description ([`vop_opnsense::config_xml::firewall::item_keys`]); the
/// rule label pf reports as the filterlog `tracker` is keyed by that
/// UUID, with and without dashes. **[FG-08]**: the label form OPNsense
/// 26.7 derives for `config.xml` rules is to be confirmed on a live guest;
/// unknown trackers fall back to the tracker text.
pub fn pf_labels(rules: &vop_contracts::pfrules::RuleSet) -> BTreeMap<String, String> {
    let items = rules.ordered_filter();
    let descrs: Vec<&str> = items
        .iter()
        .map(vop_contracts::pfrules::OrderedRule::descr)
        .collect();
    let keys = vop_opnsense::config_xml::firewall::item_keys(descrs.iter().copied());
    let mut out = BTreeMap::new();
    for (d, k) in descrs.iter().zip(keys) {
        let uuid = vop_opnsense::config_xml::stable_uuid("filter", &k);
        out.insert(uuid.replace('-', ""), (*d).to_owned());
        out.insert(uuid, (*d).to_owned());
    }
    out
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
pub fn restore_current(
    db: &Db,
    rec: Option<&RenderRecord>,
    now: UtcTimestamp,
) -> Result<(), ApiError> {
    match rec {
        Some(r) => {
            let json = serde_json::to_string(r).map_err(internal)?;
            db.with(|d| {
                d.record_applied_state(
                    CURRENT_COMPONENT,
                    db_id(r.revision),
                    "applied",
                    Some(&json),
                    crate::convert::ts(now),
                )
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
