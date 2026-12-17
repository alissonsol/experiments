//! Requirements: VM-001, NET-010, FAIL-001, FAIL-005, DAT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425e919a-8255-461f-adab-e3a47c99b5dc
//!
//! Persistent lifecycle facts:
//!
//! * `lifecycle.json` next to the state database (atomic writes): the
//!   managed domain identity (UUID generated once, VM-001), the host
//!   network captures (NET-010) and the capture taken before activation,
//!   whether activation completed, and the enrolled set last forwarded to
//!   recovery (FAIL-005: a controller that starts into an inspection
//!   outage blocks or routes the clients the guest's persisted
//!   `vop_enrolled4/6` hold before the proxy area classified again);
//! * the `failure_event` table (design 13.4): one row per failure episode,
//!   upserted from `vop_recovery`'s records and read back for
//!   `GET /failure/events`.

use crate::db::Db;
use crate::error::{internal, storage_error};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use vop_contracts::api::{FailureEvent, HostCapture};
use vop_contracts::errors::ApiError;
use vop_domain::UtcTimestamp;
use vop_domain::policy::{FailureClass, FailurePolicy};
use vop_recovery::EnrolledSet;
use vop_recovery::timing::FailureEventRow;

/// File name of the persisted lifecycle facts.
pub const STATE_FILE: &str = "lifecycle.json";
/// Keep the original backup and a rolling history of later backups.
/// The capture directories stay under the runtime root.
pub const CAPTURES_KEPT: usize = 50;

/// Identity of the managed domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRecord {
    /// libvirt UUID.
    pub uuid: Uuid,
    /// Installation (runtime root) UUID.
    pub install_id: Uuid,
}

/// Everything in `lifecycle.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Persisted {
    /// Managed domain.
    pub vm: Option<VmRecord>,
    /// Host network captures, in the order taken. The first is the default
    /// restore target even if the clock moves backwards between captures.
    pub captures: Vec<HostCapture>,
    /// Pre-activation identifier retained for compatibility. Older versions
    /// replaced it on each activation, so it cannot identify the original.
    pub activation_capture: Option<String>,
    /// Activation finished successfully.
    pub activated: bool,
    /// The enrolled set last forwarded to recovery
    /// ([`super::Lifecycle::enrolled_changed`]).
    pub enrolled: Option<EnrolledSet>,
}

/// The lifecycle store.
#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    cached: Mutex<Option<Persisted>>,
}

impl Store {
    /// A store whose file lives in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Store {
            path: dir.join(STATE_FILE),
            cached: Mutex::new(None),
        }
    }

    /// File path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current facts (empty when the file does not exist).
    pub fn load(&self) -> Result<Persisted, ApiError> {
        self.load_locked(&mut self.cached.lock())
    }

    fn load_locked(&self, c: &mut Option<Persisted>) -> Result<Persisted, ApiError> {
        if let Some(p) = c.as_ref() {
            return Ok(p.clone());
        }
        let p = if self.path.exists() {
            vop_storage::atomic::read_json(&self.path).map_err(|e| storage_error(&e))?
        } else {
            Persisted::default()
        };
        *c = Some(p.clone());
        Ok(p)
    }

    /// Drops the cached facts: the next [`Store::load`] reads the file (a
    /// controller restart, in tests).
    pub fn invalidate(&self) {
        *self.cached.lock() = None;
    }

    /// Applies `f` and writes the result atomically (mode 0600).
    pub fn update<R>(&self, f: impl FnOnce(&mut Persisted) -> R) -> Result<R, ApiError> {
        // Serialize the whole read-modify-write. An enrollment update must
        // never write an older copy over a backup or a deactivation.
        let mut cached = self.cached.lock();
        let mut p = self.load_locked(&mut cached)?;
        let r = f(&mut p);
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(internal)?;
        }
        vop_storage::atomic::atomic_write_json(&self.path, &p, 0o600)
            .map_err(|e| storage_error(&e))?;
        *cached = Some(p);
        Ok(r)
    }

    /// Pin the first capture, including the oldest retained on upgrade.
    /// A retry of an already recorded id must not move it to the end.
    pub fn add_capture(&self, capture: HostCapture, pre_activation: bool) -> Result<(), ApiError> {
        self.update(|p| {
            if pre_activation && p.activation_capture.is_none() {
                p.activation_capture = Some(capture.id.clone());
            }
            if p.captures.iter().any(|c| c.id == capture.id) {
                return;
            }
            p.captures.push(capture);
            let excess = p.captures.len().saturating_sub(CAPTURES_KEPT);
            p.captures.drain(1..1 + excess);
        })
    }
}

fn snake<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(e) => format!("unserializable: {e}"),
    }
}

/// Inserts or updates a `failure_event` row.
pub fn upsert_failure_event(db: &Db, row: &FailureEventRow) -> Result<(), ApiError> {
    db.with(|d| {
        d.conn().execute(
            "INSERT INTO failure_event (id, entered_at, exited_at, policy, class, absent_protections_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET exited_at = excluded.exited_at, policy = excluded.policy,
               class = excluded.class, absent_protections_json = excluded.absent_protections_json",
            rusqlite::params![
                row.id,
                row.entered_at,
                row.exited_at,
                row.policy,
                row.class,
                row.absent_protections_json
            ],
        )
    })
    .map(|_| ())
    .map_err(internal)
}

fn parse_enum<T: for<'de> Deserialize<'de>>(text: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(text.to_owned())).ok()
}

/// The newest `limit` failure events, newest first.
pub fn failure_events(db: &Db, limit: u32) -> Result<Vec<FailureEvent>, ApiError> {
    let rows: Vec<FailureEventRow> = db
        .with(|d| -> rusqlite::Result<Vec<FailureEventRow>> {
            let mut st = d.conn().prepare(
                "SELECT id, entered_at, exited_at, policy, class, absent_protections_json
                 FROM failure_event ORDER BY entered_at DESC, id DESC LIMIT ?1",
            )?;
            let it = st.query_map([limit], |r| {
                Ok(FailureEventRow {
                    id: r.get(0)?,
                    entered_at: r.get(1)?,
                    exited_at: r.get(2)?,
                    policy: r.get(3)?,
                    class: r.get(4)?,
                    absent_protections_json: r.get(5)?,
                })
            })?;
            it.collect()
        })
        .map_err(internal)?;
    Ok(rows.iter().map(event_of).collect())
}

/// API view of a row.
pub fn event_of(row: &FailureEventRow) -> FailureEvent {
    let class: Option<FailureClass> = parse_enum(&row.class);
    let policy: FailurePolicy = parse_enum(&row.policy).unwrap_or_default();
    let absent: Vec<String> =
        serde_json::from_str::<Vec<serde_json::Value>>(&row.absent_protections_json)
            .unwrap_or_default()
            .iter()
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            .collect();
    FailureEvent {
        class: class.unwrap_or(FailureClass::GuiControlTelemetry),
        policy,
        reason: format!(
            "{} failure ({})",
            row.class.replace('_', " "),
            snake(&policy).replace('_', "-")
        ),
        started_at: UtcTimestamp::from_millis(row.entered_at),
        ended_at: row.exited_at.map(UtcTimestamp::from_millis),
        absent_protections: absent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_round_trip_and_capture_list() {
        let dir = tempfile::tempdir().expect("tmp");
        let s = Store::in_dir(&dir.path().join("sub"));
        assert_eq!(s.load().expect("load"), Persisted::default());
        let uuid = Uuid::new_v4();
        s.update(|p| {
            p.vm = Some(VmRecord {
                uuid,
                install_id: Uuid::nil(),
            });
        })
        .expect("update");
        for i in 0..(CAPTURES_KEPT + 3) {
            let c = HostCapture {
                id: format!("cap-{i}"),
                captured_at: UtcTimestamp::from_millis(i as i64),
                reason: "test".into(),
                files: vec![],
            };
            s.add_capture(c, i == 0 || i == 3).expect("capture");
        }
        let fresh = Store::in_dir(&dir.path().join("sub"));
        let p = fresh.load().expect("reload");
        assert_eq!(p.vm.map(|v| v.uuid), Some(uuid));
        assert_eq!(p.captures.len(), CAPTURES_KEPT);
        assert_eq!(p.activation_capture.as_deref(), Some("cap-0"));
        assert_eq!(p.captures[0].id, "cap-0");
        assert_eq!(p.captures[1].id, "cap-4");
        assert_eq!(
            p.captures.last().expect("last").id,
            format!("cap-{}", CAPTURES_KEPT + 2)
        );
        fresh
            .add_capture(p.captures[0].clone(), true)
            .expect("duplicate");
        assert_eq!(fresh.load().expect("load"), p);
        assert!(fresh.path().ends_with(STATE_FILE));
    }

    #[test]
    fn failure_events_round_trip() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("t.db"), dir.path()).expect("db");
        let mut row = FailureEventRow {
            id: "f1".into(),
            entered_at: 1_000,
            exited_at: None,
            policy: "fail_open".into(),
            class: "vm".into(),
            absent_protections_json: "[\"ids_network\",\"proxy\"]".into(),
        };
        upsert_failure_event(&db, &row).expect("insert");
        row.exited_at = Some(5_000);
        upsert_failure_event(&db, &row).expect("update");
        let mut other = row.clone();
        other.id = "f0".into();
        other.entered_at = 10;
        other.class = "bogus".into();
        other.policy = "bogus".into();
        other.absent_protections_json = "not json".into();
        upsert_failure_event(&db, &other).expect("insert 2");
        let ev = failure_events(&db, 10).expect("list");
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].class, FailureClass::Vm);
        assert_eq!(ev[0].policy, FailurePolicy::FailOpen);
        assert_eq!(ev[0].ended_at, Some(UtcTimestamp::from_millis(5_000)));
        assert_eq!(ev[0].absent_protections, vec!["ids_network", "proxy"]);
        assert!(ev[0].reason.contains("vm failure"));
        assert_eq!(ev[1].policy, FailurePolicy::FailClosed);
        assert!(ev[1].absent_protections.is_empty());
        assert_eq!(snake(&FailurePolicy::FailOpen), "fail_open");
    }
}
