//! Requirements: GUI-001, GUI-002, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a1feab-a6c7-4822-92a2-e273681535f9
//!
//! Audible attention items (decision D11, design 21.3). The controller
//! creates an [`AttentionItem`] when an operation started from a GUI or
//! `vopnsensectl` reaches a terminal state (unless it finished within 5 s
//! of its request), for every critical alarm and for every pending
//! approval. Items are persisted in the `attention` table, so they survive
//! GUI and controller restarts, and broadcast as SSE `attention` events.
//! Acknowledgement records the operator in `attention` and `audit` and is
//! broadcast, so every GUI stops at once; it never resolves the underlying
//! alarm or approval. Sound preferences are per user and kept in a small
//! JSON file next to the database (they are not revisioned configuration).

use crate::clock::Clock;
use crate::convert::{attention_from_storage, attention_kind_to_storage, severity_to_storage, ts};
use crate::db::Db;
use crate::error::{internal, storage_error};
use crate::events::EventBus;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use vop_contracts::api::SetAttentionPreferences;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::approval::Approval;
use vop_domain::attention::{AttentionItem, UserAttentionPrefs};
use vop_domain::events::DomainEvent;
use vop_domain::ids::{Actor, AttentionId};
use vop_domain::operation::{Operation, OperationOutcome};

/// File mode of the preferences file.
const PREFS_MODE: u32 = 0o640;

/// Attention item service.
#[derive(Debug)]
pub struct AttentionService {
    db: Db,
    bus: Arc<EventBus>,
    clock: Arc<dyn Clock>,
    prefs_path: Option<PathBuf>,
    prefs: Mutex<BTreeMap<u32, UserAttentionPrefs>>,
}

impl AttentionService {
    /// Creates the service and loads stored preferences (`prefs_path`, if
    /// any; an unreadable file is logged and ignored).
    pub fn new(
        db: Db,
        bus: Arc<EventBus>,
        clock: Arc<dyn Clock>,
        prefs_path: Option<PathBuf>,
    ) -> Self {
        let mut prefs = BTreeMap::new();
        if let Some(p) = prefs_path.as_deref().filter(|p| p.exists()) {
            match vop_storage::atomic::read_json::<Vec<UserAttentionPrefs>>(p) {
                Ok(list) => prefs.extend(list.into_iter().map(|x| (x.uid, x))),
                Err(e) => {
                    tracing::warn!(error = %e, "attention preferences unreadable; using defaults")
                }
            }
        }
        AttentionService {
            db,
            bus,
            clock,
            prefs_path,
            prefs: Mutex::new(prefs),
        }
    }

    fn create(&self, item: &AttentionItem) -> Result<AttentionItem, ApiError> {
        let (kind, ref_id, outcome) = attention_kind_to_storage(&item.kind);
        let row = self
            .db
            .with(|d| {
                d.insert_attention(
                    kind,
                    &ref_id,
                    outcome,
                    severity_to_storage(item.severity),
                    ts(item.created_at),
                )
            })
            .map_err(|e| storage_error(&e))?;
        let stored = attention_from_storage(&row)
            .ok_or_else(|| internal("stored attention item does not convert"))?;
        self.bus.publish(DomainEvent::Attention(stored.clone()));
        Ok(stored)
    }

    /// Records the end of an operation started by an operator. Returns the
    /// item, or `None` for short operations (≤ 5 s) or non-terminal state.
    pub fn operation_finished(&self, op: &Operation) -> Result<Option<AttentionItem>, ApiError> {
        let (Some(outcome), Some(ended)) = (OperationOutcome::from_state(op.state), op.ended_at)
        else {
            return Ok(None);
        };
        match AttentionItem::for_operation(op.id, outcome, op.requested_at, ended) {
            Some(item) => self.create(&item).map(Some),
            None => Ok(None),
        }
    }

    /// Records a critical alarm (other severities create no item).
    pub fn critical_alarm(&self, alarm: &Alarm) -> Result<Option<AttentionItem>, ApiError> {
        if alarm.severity != AlarmSeverity::Critical {
            return Ok(None);
        }
        self.create(&AttentionItem::for_alarm(alarm.id, alarm.raised_at))
            .map(Some)
    }

    /// Records a pending approval.
    pub fn approval_required(&self, approval: &Approval) -> Result<AttentionItem, ApiError> {
        self.create(&AttentionItem::for_approval(
            approval.id,
            approval.requested_at,
        ))
    }

    /// Unacknowledged items, oldest first.
    pub fn unacknowledged(&self) -> Result<Vec<AttentionItem>, ApiError> {
        let rows = self
            .db
            .with(|d| d.list_unacked_attention())
            .map_err(|e| storage_error(&e))?;
        Ok(rows.iter().filter_map(attention_from_storage).collect())
    }

    /// Acknowledges one item (idempotent: an acknowledged item is returned
    /// unchanged) and broadcasts it.
    pub fn acknowledge(&self, id: AttentionId, actor: &Actor) -> Result<AttentionItem, ApiError> {
        let now = ts(self.clock.now());
        let changed = self
            .db
            .with(|d| d.ack_attention(*id.as_uuid(), actor.uid, &actor.user, now))
            .map_err(|e| storage_error(&e))?;
        let row = self
            .db
            .with(|d| d.get_attention(*id.as_uuid()))
            .map_err(|e| storage_error(&e))?
            .ok_or_else(|| {
                ApiError::new(
                    ApiErrorCode::NotFound,
                    format!("attention item {id} not found"),
                )
            })?;
        let item = attention_from_storage(&row)
            .ok_or_else(|| internal("stored attention item does not convert"))?;
        if changed {
            self.bus.publish(DomainEvent::Attention(item.clone()));
        }
        Ok(item)
    }

    /// Acknowledges every pending item; returns how many were acknowledged.
    pub fn acknowledge_all(&self, actor: &Actor) -> Result<u32, ApiError> {
        let now = ts(self.clock.now());
        let ids = self
            .db
            .with(|d| d.ack_all_attention(actor.uid, &actor.user, now))
            .map_err(|e| storage_error(&e))?;
        for id in &ids {
            if let Some(item) = self
                .db
                .with(|d| d.get_attention(*id))
                .ok()
                .flatten()
                .as_ref()
                .and_then(attention_from_storage)
            {
                self.bus.publish(DomainEvent::Attention(item));
            }
        }
        Ok(u32::try_from(ids.len()).unwrap_or(u32::MAX))
    }

    /// Preferences of `uid` (defaults when never set).
    pub fn preferences(&self, uid: u32) -> UserAttentionPrefs {
        self.prefs
            .lock()
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| UserAttentionPrefs::defaults_for(uid))
    }

    /// Validates and stores the preferences of `uid` (mute clamped to 1 h).
    pub fn set_preferences(
        &self,
        uid: u32,
        req: SetAttentionPreferences,
    ) -> Result<UserAttentionPrefs, ApiError> {
        let prefs = req.into_prefs(uid, self.clock.now());
        let issues = prefs.validate();
        if !issues.is_empty() {
            return Err(ApiError::validation(issues));
        }
        let snapshot: Vec<UserAttentionPrefs> = {
            let mut map = self.prefs.lock();
            map.insert(uid, prefs.clone());
            map.values().cloned().collect()
        };
        if let Some(p) = &self.prefs_path {
            vop_storage::atomic::atomic_write_json(p, &snapshot, PREFS_MODE)
                .map_err(|e| storage_error(&e))?;
        }
        Ok(prefs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use vop_domain::UtcTimestamp;
    use vop_domain::attention::{AttentionKind, SoundChoice};
    use vop_domain::operation::{OperationState, ResourceDomain};
    use vop_domain::security::Component;

    struct Fx {
        _dir: tempfile::TempDir,
        svc: AttentionService,
        bus: Arc<EventBus>,
        clock: Arc<ManualClock>,
        prefs: PathBuf,
        db: Db,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("a.db"), dir.path()).expect("db");
        let clock = Arc::new(ManualClock::new(UtcTimestamp::from_millis(
            1_765_000_000_000,
        )));
        let bus = Arc::new(EventBus::new(clock.clone()));
        let prefs = dir.path().join("prefs.json");
        let svc =
            AttentionService::new(db.clone(), bus.clone(), clock.clone(), Some(prefs.clone()));
        Fx {
            _dir: dir,
            svc,
            bus,
            clock,
            prefs,
            db,
        }
    }

    fn actor() -> Actor {
        Actor {
            uid: 1000,
            user: "op".into(),
        }
    }

    fn finished(state: OperationState, duration_ms: i64, now: UtcTimestamp) -> Operation {
        let mut op = Operation::new(
            "vm.restart",
            ResourceDomain::Vm,
            &[],
            now.minus_millis(duration_ms),
        );
        op.state = state;
        op.ended_at = Some(now);
        op
    }

    #[test]
    fn lifecycle_create_list_ack_broadcast() {
        let f = fx();
        let now = f.clock.now();
        let mut rx = f.bus.subscribe();
        // Short operations create nothing, long ones do.
        assert!(
            f.svc
                .operation_finished(&finished(OperationState::Succeeded, 1_000, now))
                .expect("ok")
                .is_none()
        );
        let running = Operation::new("x", ResourceDomain::Vm, &[], now);
        assert!(f.svc.operation_finished(&running).expect("ok").is_none());
        let item = f
            .svc
            .operation_finished(&finished(OperationState::Failed, 6_000, now))
            .expect("ok")
            .expect("item");
        assert!(matches!(
            item.kind,
            AttentionKind::OperationCompleted {
                outcome: OperationOutcome::Failed,
                ..
            }
        ));
        assert!(matches!(
            rx.try_recv().expect("event").event,
            DomainEvent::Attention(_)
        ));

        let mut alarm = Alarm::raise("c", AlarmSeverity::Warning, Component::Controller, "w", now);
        assert!(f.svc.critical_alarm(&alarm).expect("ok").is_none());
        alarm.severity = AlarmSeverity::Critical;
        let crit = f.svc.critical_alarm(&alarm).expect("ok").expect("item");
        assert_eq!(crit.severity, AlarmSeverity::Critical);

        assert_eq!(f.svc.unacknowledged().expect("list").len(), 2);
        let acked = f.svc.acknowledge(item.id, &actor()).expect("ack");
        assert_eq!(acked.acknowledged_by, Some(actor()));
        // Idempotent and no second broadcast.
        let _ = rx.try_recv();
        let _ = rx.try_recv();
        let again = f.svc.acknowledge(item.id, &actor()).expect("ack again");
        assert_eq!(again.acknowledged_at, acked.acknowledged_at);
        assert!(rx.try_recv().is_err());
        assert_eq!(f.svc.unacknowledged().expect("list").len(), 1);
        let missing = f
            .svc
            .acknowledge(AttentionId::new(), &actor())
            .expect_err("missing");
        assert_eq!(missing.code, ApiErrorCode::NotFound);
        // The acknowledgement is audited with the operator.
        let audit = f.db.with(|d| d.list_audit(10)).expect("audit");
        assert!(
            audit
                .iter()
                .any(|a| a.entry.action == "attention.ack" && a.entry.uid == 1000)
        );
    }

    #[test]
    fn ack_all_and_approval_items() {
        let f = fx();
        let now = f.clock.now();
        let approval = Approval {
            id: vop_domain::ApprovalId::new(),
            kind: vop_domain::approval::ApprovalKind::Update,
            subject_hash: "h".into(),
            summary: "s".into(),
            disruptive: false,
            impact: None,
            requested_at: now,
            requested_by: None,
            decided_at: None,
            decided_by: None,
            decision: None,
            expires_at: now.plus_millis(1000),
        };
        f.svc.approval_required(&approval).expect("item");
        f.svc.approval_required(&approval).expect("item");
        assert_eq!(f.svc.acknowledge_all(&actor()).expect("all"), 2);
        assert!(f.svc.unacknowledged().expect("list").is_empty());
        assert_eq!(f.svc.acknowledge_all(&actor()).expect("none"), 0);
    }

    #[test]
    fn preferences_are_per_user_validated_and_persisted() {
        let f = fx();
        assert_eq!(f.svc.preferences(5), UserAttentionPrefs::defaults_for(5));
        let bad = SetAttentionPreferences {
            sound: SoundChoice::Bell,
            volume_pct: 50,
            repeat_interval_secs: 1,
            muted_until: None,
        };
        assert_eq!(
            f.svc.set_preferences(5, bad).expect_err("invalid").code,
            ApiErrorCode::ValidationFailed
        );
        let far = f.clock.now().plus_millis(10 * 3_600_000);
        let good = SetAttentionPreferences {
            sound: SoundChoice::Bell,
            volume_pct: 50,
            repeat_interval_secs: 20,
            muted_until: Some(far),
        };
        let stored = f.svc.set_preferences(5, good).expect("valid");
        assert_eq!(
            stored.muted_until,
            Some(f.clock.now().plus_millis(3_600_000))
        );
        assert_eq!(f.svc.preferences(6), UserAttentionPrefs::defaults_for(6));
        let reloaded = AttentionService::new(
            f.db.clone(),
            f.bus.clone(),
            f.clock.clone(),
            Some(f.prefs.clone()),
        );
        assert_eq!(reloaded.preferences(5), stored);
        std::fs::write(&f.prefs, "not json").expect("write");
        let broken = AttentionService::new(
            f.db.clone(),
            f.bus.clone(),
            f.clock.clone(),
            Some(f.prefs.clone()),
        );
        assert_eq!(broken.preferences(5), UserAttentionPrefs::defaults_for(5));
    }
}
