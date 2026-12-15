//! Requirements: DAT-002, DAT-004, CFG-001, VM-005, FAIL-006, APP-002, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426828d1-13fc-4a87-a210-28da4e43af8e
//! Typed helpers over the state database tables: configuration revisions with
//! optimistic concurrency, applied state, approvals, operations, audit,
//! restart-attempt sliding window and attention items (design 5.2, 10.3, 21.3).
//!
//! All timestamps are stored as INTEGER Unix milliseconds (UTC).

use std::fmt;
use std::str::FromStr;

use rusqlite::types::{Assign, FromSql, FromSqlError, FromSqlResult, ValueRef};
use rusqlite::{OptionalExtension, Row, ToSql, TransactionBehavior, params};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::Database;
use crate::error::{StorageError, StorageResult};

/// Converts a timestamp to Unix milliseconds.
pub fn to_ms(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

/// Converts Unix milliseconds to a UTC timestamp.
pub fn from_ms(ms: i64) -> StorageResult<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .map_err(|e| StorageError::InvalidInput(format!("timestamp {ms}: {e}")))
}

fn conv_err(idx: usize, msg: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        idx,
        rusqlite::types::Type::Text,
        Box::new(StorageError::InvalidInput(msg)),
    )
}

fn get_ts(row: &Row<'_>, idx: usize) -> rusqlite::Result<OffsetDateTime> {
    let ms: i64 = row.get(idx)?;
    from_ms(ms).map_err(|e| conv_err(idx, e.to_string()))
}

fn get_opt_ts(row: &Row<'_>, idx: usize) -> rusqlite::Result<Option<OffsetDateTime>> {
    let ms: Option<i64> = row.get(idx)?;
    ms.map(|ms| from_ms(ms).map_err(|e| conv_err(idx, e.to_string())))
        .transpose()
}

fn get_uuid(row: &Row<'_>, idx: usize) -> rusqlite::Result<Uuid> {
    let s: String = row.get(idx)?;
    Uuid::parse_str(&s).map_err(|e| conv_err(idx, e.to_string()))
}

/// Error returned when parsing a text enum fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown {kind} value {value:?}")]
pub struct ParseEnumError {
    kind: &'static str,
    value: String,
}

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident, $label:literal { $($(#[$vmeta:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $variant),+
        }

        impl $name {
            /// Database text value.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ParseEnumError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok(Self::$variant),)+
                    other => Err(ParseEnumError { kind: $label, value: other.to_owned() }),
                }
            }
        }

        impl ToSql for $name {
            fn to_sql(&self, a: Assign<'_>) -> rusqlite::Result<()> {
                self.as_str().to_sql(a)
            }
        }

        impl FromSql for $name {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                let s = value.as_str()?;
                s.parse().map_err(|e: ParseEnumError| FromSqlError::Other(Box::new(e)))
            }
        }
    };
}

text_enum!(
    /// Lifecycle of a configuration revision.
    RevisionStatus, "revision status" {
        /// Edited, not yet approved.
        Draft => "draft",
        /// Approved for apply.
        Approved => "approved",
        /// Fully applied.
        Applied => "applied",
        /// Apply failed.
        Failed => "failed",
        /// Applied and later rolled back.
        RolledBack => "rolled_back",
    }
);

impl RevisionStatus {
    /// Whether `self → to` is an allowed transition. An incomplete apply can
    /// never become `applied` without passing through `approved` (DAT-004).
    pub fn can_transition_to(self, to: RevisionStatus) -> bool {
        use RevisionStatus::*;
        matches!(
            (self, to),
            (Draft, Approved)
                | (Draft, Failed)
                | (Approved, Applied)
                | (Approved, Failed)
                | (Applied, RolledBack)
        )
    }
}

text_enum!(
    /// Decision recorded on an approval.
    ApprovalDecision, "approval decision" {
        /// Approved.
        Approved => "approved",
        /// Denied.
        Denied => "denied",
    }
);

text_enum!(
    /// State of a long-running operation.
    OperationState, "operation state" {
        /// Accepted, not started.
        Pending => "pending",
        /// Running.
        Running => "running",
        /// Completed successfully.
        Succeeded => "succeeded",
        /// Failed.
        Failed => "failed",
        /// Failed and rolled back.
        RolledBack => "rolled_back",
        /// Cancelled by an operator.
        Cancelled => "cancelled",
    }
);

impl OperationState {
    /// Terminal states cannot change any more.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::RolledBack | Self::Cancelled
        )
    }
}

text_enum!(
    /// Reason for an attention item (design 21.3).
    AttentionKind, "attention kind" {
        /// A long operation reached a terminal state.
        OperationCompleted => "operation_completed",
        /// A critical alarm was raised.
        CriticalAlarm => "critical_alarm",
        /// An approval is pending.
        ApprovalRequired => "approval_required",
    }
);

text_enum!(
    /// Severity of an attention item.
    Severity, "severity" {
        /// Informational (successful completion).
        Info => "info",
        /// Warning (failure of an operation).
        Warning => "warning",
        /// Critical (always sounds).
        Critical => "critical",
    }
);

/// A stored configuration revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRevision {
    /// Revision id.
    pub id: i64,
    /// Revision this one was based on.
    pub parent_id: Option<i64>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Author Unix uid.
    pub author_uid: u32,
    /// Author user name.
    pub author_name: String,
    /// Status.
    pub status: RevisionStatus,
    /// Secret-free TOML configuration.
    pub toml: String,
    /// Identifiers of secrets referenced by the configuration.
    pub secret_refs: Vec<String>,
    /// Apply plan, if computed.
    pub plan_json: Option<String>,
}

/// Input for [`Database::insert_config_revision`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewConfigRevision {
    /// Author Unix uid.
    pub author_uid: u32,
    /// Author user name.
    pub author_name: String,
    /// Secret-free TOML configuration.
    pub toml: String,
    /// Referenced secret identifiers.
    pub secret_refs: Vec<String>,
    /// Apply plan, if computed.
    pub plan_json: Option<String>,
}

/// Last applied revision of a component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedState {
    /// Component name.
    pub component: String,
    /// Revision applied.
    pub revision_id: i64,
    /// When.
    pub applied_at: OffsetDateTime,
    /// Outcome text.
    pub outcome: String,
    /// Optional detail.
    pub detail: Option<String>,
}

/// A stored approval request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// Id.
    pub id: Uuid,
    /// Kind of action needing approval.
    pub kind: String,
    /// Hash of the exact subject being approved.
    pub subject_hash: String,
    /// Request time.
    pub requested_at: OffsetDateTime,
    /// Requesting user.
    pub requested_by: String,
    /// Decision time.
    pub decided_at: Option<OffsetDateTime>,
    /// Deciding user.
    pub decided_by: Option<String>,
    /// Decision.
    pub decision: Option<ApprovalDecision>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
}

/// A stored operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    /// Id.
    pub id: Uuid,
    /// Kind.
    pub kind: String,
    /// Start time.
    pub started_at: OffsetDateTime,
    /// End time, for terminal states.
    pub ended_at: Option<OffsetDateTime>,
    /// State.
    pub state: OperationState,
    /// Progress 0–100.
    pub progress_pct: u8,
    /// Last message.
    pub message: Option<String>,
    /// Result payload.
    pub result_json: Option<String>,
    /// Requesting user.
    pub requested_by: String,
}

/// Input for [`Database::append_audit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAudit {
    /// Acting uid.
    pub uid: u32,
    /// Acting user name.
    pub user: String,
    /// Action identifier.
    pub action: String,
    /// Target identifier.
    pub target: String,
    /// Hash of the state before.
    pub before_hash: Option<String>,
    /// Hash of the state after.
    pub after_hash: Option<String>,
    /// Outcome.
    pub outcome: String,
}

/// A stored audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Sequence id.
    pub id: i64,
    /// Time.
    pub ts: OffsetDateTime,
    /// Entry content.
    pub entry: NewAudit,
}

/// Acknowledgement of an attention item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledgement {
    /// Operator uid.
    pub uid: u32,
    /// Operator name.
    pub user: String,
    /// When.
    pub at: OffsetDateTime,
}

/// A stored attention item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionItem {
    /// Id.
    pub id: Uuid,
    /// Kind.
    pub kind: AttentionKind,
    /// Operation, alarm or approval id.
    pub ref_id: String,
    /// Terminal state of the operation for
    /// [`AttentionKind::OperationCompleted`] (selects the tone); `None` for
    /// the other kinds.
    pub outcome: Option<OperationState>,
    /// Severity.
    pub severity: Severity,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Acknowledgement, once acknowledged.
    pub acknowledged: Option<Acknowledgement>,
}

const REVISION_COLS: &str =
    "id, parent_id, created_at, author_uid, author_name, status, toml, secret_refs, plan_json";
const APPROVAL_COLS: &str = "id, kind, subject_hash, requested_at, requested_by, decided_at, decided_by, decision, expires_at";
const OPERATION_COLS: &str =
    "id, kind, started_at, ended_at, state, progress_pct, message, result_json, requested_by";
const ATTENTION_COLS: &str = "id, kind, ref_id, severity, created_at, acknowledged_by_uid, acknowledged_by, acknowledged_at, outcome";

fn revision_from_row(row: &Row<'_>) -> rusqlite::Result<ConfigRevision> {
    let refs: String = row.get(7)?;
    let secret_refs = serde_json::from_str(&refs).map_err(|e| conv_err(7, e.to_string()))?;
    Ok(ConfigRevision {
        id: row.get(0)?,
        parent_id: row.get(1)?,
        created_at: get_ts(row, 2)?,
        author_uid: row.get(3)?,
        author_name: row.get(4)?,
        status: row.get(5)?,
        toml: row.get(6)?,
        secret_refs,
        plan_json: row.get(8)?,
    })
}

fn approval_from_row(row: &Row<'_>) -> rusqlite::Result<Approval> {
    Ok(Approval {
        id: get_uuid(row, 0)?,
        kind: row.get(1)?,
        subject_hash: row.get(2)?,
        requested_at: get_ts(row, 3)?,
        requested_by: row.get(4)?,
        decided_at: get_opt_ts(row, 5)?,
        decided_by: row.get(6)?,
        decision: row.get(7)?,
        expires_at: get_ts(row, 8)?,
    })
}

fn operation_from_row(row: &Row<'_>) -> rusqlite::Result<Operation> {
    Ok(Operation {
        id: get_uuid(row, 0)?,
        kind: row.get(1)?,
        started_at: get_ts(row, 2)?,
        ended_at: get_opt_ts(row, 3)?,
        state: row.get(4)?,
        progress_pct: row.get(5)?,
        message: row.get(6)?,
        result_json: row.get(7)?,
        requested_by: row.get(8)?,
    })
}

fn attention_from_row(row: &Row<'_>) -> rusqlite::Result<AttentionItem> {
    let uid: Option<u32> = row.get(5)?;
    let user: Option<String> = row.get(6)?;
    let at = get_opt_ts(row, 7)?;
    let acknowledged = match (uid, user, at) {
        (Some(uid), Some(user), Some(at)) => Some(Acknowledgement { uid, user, at }),
        _ => None,
    };
    Ok(AttentionItem {
        id: get_uuid(row, 0)?,
        kind: row.get(1)?,
        ref_id: row.get(2)?,
        outcome: row.get(8)?,
        severity: row.get(3)?,
        created_at: get_ts(row, 4)?,
        acknowledged,
    })
}

fn insert_audit(
    conn: &rusqlite::Connection,
    a: &NewAudit,
    now: OffsetDateTime,
) -> StorageResult<i64> {
    conn.execute(
        "INSERT INTO audit (ts_utc, uid, user, action, target, before_hash, after_hash, outcome)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            to_ms(now),
            a.uid,
            a.user,
            a.action,
            a.target,
            a.before_hash,
            a.after_hash,
            a.outcome
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

impl Database {
    // ----- configuration revisions -------------------------------------------------

    /// Id of the newest configuration revision, if any.
    pub fn head_revision_id(&self) -> StorageResult<Option<i64>> {
        Ok(self
            .conn
            .query_row("SELECT max(id) FROM config_revision", [], |r| r.get(0))?)
    }

    /// Inserts a draft revision based on `base_revision`. Fails with
    /// [`StorageError::Conflict`] if another revision was created since the
    /// caller read `base_revision` (optimistic concurrency).
    pub fn insert_config_revision(
        &mut self,
        base_revision: Option<i64>,
        new: &NewConfigRevision,
        now: OffsetDateTime,
    ) -> StorageResult<ConfigRevision> {
        let refs = serde_json::to_string(&new.secret_refs)
            .map_err(|e| StorageError::InvalidInput(e.to_string()))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let head: Option<i64> =
            tx.query_row("SELECT max(id) FROM config_revision", [], |r| r.get(0))?;
        if head != base_revision {
            return Err(StorageError::Conflict(format!(
                "configuration changed: base revision {base_revision:?}, current head {head:?}"
            )));
        }
        tx.execute(
            "INSERT INTO config_revision (parent_id, created_at, author_uid, author_name, status, toml, secret_refs, plan_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                base_revision,
                to_ms(now),
                new.author_uid,
                new.author_name,
                RevisionStatus::Draft,
                new.toml,
                refs,
                new.plan_json
            ],
        )?;
        let id = tx.last_insert_rowid();
        let rev = tx.query_row(
            &format!("SELECT {REVISION_COLS} FROM config_revision WHERE id = ?1"),
            [id],
            revision_from_row,
        )?;
        tx.commit()?;
        Ok(rev)
    }

    /// Fetches one revision.
    pub fn get_config_revision(&self, id: i64) -> StorageResult<Option<ConfigRevision>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {REVISION_COLS} FROM config_revision WHERE id = ?1"),
                [id],
                revision_from_row,
            )
            .optional()?)
    }

    /// Lists the newest `limit` revisions, newest first.
    pub fn list_config_revisions(&self, limit: u32) -> StorageResult<Vec<ConfigRevision>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {REVISION_COLS} FROM config_revision ORDER BY id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([limit], revision_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Moves revision `id` from `from` to `to`. Fails with
    /// [`StorageError::Conflict`] when the stored status is no longer `from`.
    pub fn set_revision_status(
        &mut self,
        id: i64,
        from: RevisionStatus,
        to: RevisionStatus,
    ) -> StorageResult<()> {
        if !from.can_transition_to(to) {
            return Err(StorageError::InvalidTransition(format!(
                "revision {id}: {from} -> {to}"
            )));
        }
        let n = self.conn.execute(
            "UPDATE config_revision SET status = ?1 WHERE id = ?2 AND status = ?3",
            params![to, id, from],
        )?;
        if n == 1 {
            return Ok(());
        }
        match self.get_config_revision(id)? {
            None => Err(StorageError::NotFound(format!("config revision {id}"))),
            Some(r) => Err(StorageError::Conflict(format!(
                "revision {id} is {}, expected {from}",
                r.status
            ))),
        }
    }

    /// Records that `component` now runs `revision_id`.
    pub fn record_applied_state(
        &self,
        component: &str,
        revision_id: i64,
        outcome: &str,
        detail: Option<&str>,
        now: OffsetDateTime,
    ) -> StorageResult<()> {
        self.conn.execute(
            "INSERT INTO applied_state (component, revision_id, applied_at, outcome, detail)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(component) DO UPDATE SET revision_id = excluded.revision_id,
               applied_at = excluded.applied_at, outcome = excluded.outcome, detail = excluded.detail",
            params![component, revision_id, to_ms(now), outcome, detail],
        )?;
        Ok(())
    }

    /// Applied state of `component`.
    pub fn get_applied_state(&self, component: &str) -> StorageResult<Option<AppliedState>> {
        Ok(self
            .conn
            .query_row(
                "SELECT component, revision_id, applied_at, outcome, detail FROM applied_state WHERE component = ?1",
                [component],
                |r| {
                    Ok(AppliedState {
                        component: r.get(0)?,
                        revision_id: r.get(1)?,
                        applied_at: get_ts(r, 2)?,
                        outcome: r.get(3)?,
                        detail: r.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    // ----- approvals --------------------------------------------------------------

    /// Records a pending approval request that expires after `ttl`.
    pub fn insert_approval(
        &self,
        kind: &str,
        subject_hash: &str,
        requested_by: &str,
        ttl: Duration,
        now: OffsetDateTime,
    ) -> StorageResult<Approval> {
        let approval = Approval {
            id: Uuid::new_v4(),
            kind: kind.to_owned(),
            subject_hash: subject_hash.to_owned(),
            requested_at: now,
            requested_by: requested_by.to_owned(),
            decided_at: None,
            decided_by: None,
            decision: None,
            expires_at: now + ttl,
        };
        self.conn.execute(
            "INSERT INTO approval (id, kind, subject_hash, requested_at, requested_by, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                approval.id.to_string(),
                approval.kind,
                approval.subject_hash,
                to_ms(now),
                approval.requested_by,
                to_ms(approval.expires_at)
            ],
        )?;
        Ok(approval)
    }

    /// Fetches an approval.
    pub fn get_approval(&self, id: Uuid) -> StorageResult<Option<Approval>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {APPROVAL_COLS} FROM approval WHERE id = ?1"),
                [id.to_string()],
                approval_from_row,
            )
            .optional()?)
    }

    /// Undecided, unexpired approvals, oldest first.
    pub fn list_pending_approvals(&self, now: OffsetDateTime) -> StorageResult<Vec<Approval>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {APPROVAL_COLS} FROM approval WHERE decision IS NULL AND expires_at > ?1 ORDER BY requested_at"
        ))?;
        let rows = stmt.query_map([to_ms(now)], approval_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Records a decision. Fails if already decided (conflict) or expired.
    pub fn decide_approval(
        &mut self,
        id: Uuid,
        decided_by: &str,
        decision: ApprovalDecision,
        now: OffsetDateTime,
    ) -> StorageResult<Approval> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = tx
            .query_row(
                &format!("SELECT {APPROVAL_COLS} FROM approval WHERE id = ?1"),
                [id.to_string()],
                approval_from_row,
            )
            .optional()?
            .ok_or_else(|| StorageError::NotFound(format!("approval {id}")))?;
        if let Some(d) = current.decision {
            return Err(StorageError::Conflict(format!("approval {id} already {d}")));
        }
        if now >= current.expires_at {
            return Err(StorageError::InvalidTransition(format!(
                "approval {id} expired"
            )));
        }
        tx.execute(
            "UPDATE approval SET decided_at = ?1, decided_by = ?2, decision = ?3 WHERE id = ?4",
            params![to_ms(now), decided_by, decision, id.to_string()],
        )?;
        tx.commit()?;
        Ok(Approval {
            decided_at: Some(now),
            decided_by: Some(decided_by.to_owned()),
            decision: Some(decision),
            ..current
        })
    }

    // ----- operations -------------------------------------------------------------

    /// Records a new running operation.
    pub fn insert_operation(
        &self,
        kind: &str,
        requested_by: &str,
        now: OffsetDateTime,
    ) -> StorageResult<Operation> {
        let op = Operation {
            id: Uuid::new_v4(),
            kind: kind.to_owned(),
            started_at: now,
            ended_at: None,
            state: OperationState::Running,
            progress_pct: 0,
            message: None,
            result_json: None,
            requested_by: requested_by.to_owned(),
        };
        self.conn.execute(
            "INSERT INTO operation (id, kind, started_at, state, progress_pct, requested_by)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![
                op.id.to_string(),
                op.kind,
                to_ms(now),
                op.state,
                op.requested_by
            ],
        )?;
        Ok(op)
    }

    /// Fetches an operation.
    pub fn get_operation(&self, id: Uuid) -> StorageResult<Option<Operation>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {OPERATION_COLS} FROM operation WHERE id = ?1"),
                [id.to_string()],
                operation_from_row,
            )
            .optional()?)
    }

    /// Lists the newest `limit` operations.
    pub fn list_operations(&self, limit: u32) -> StorageResult<Vec<Operation>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {OPERATION_COLS} FROM operation ORDER BY started_at DESC, rowid DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map([limit], operation_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Updates progress of a non-terminal operation.
    pub fn update_operation_progress(
        &self,
        id: Uuid,
        progress_pct: u8,
        message: Option<&str>,
    ) -> StorageResult<()> {
        if progress_pct > 100 {
            return Err(StorageError::InvalidInput(format!(
                "progress {progress_pct} > 100"
            )));
        }
        let n = self.conn.execute(
            "UPDATE operation SET progress_pct = ?1, message = ?2
             WHERE id = ?3 AND state IN ('pending','running')",
            params![progress_pct, message, id.to_string()],
        )?;
        self.check_operation_update(id, n)
    }

    /// Moves an operation to a terminal state. A terminal operation is never
    /// rewritten, so a failed apply cannot later be marked successful.
    pub fn finish_operation(
        &self,
        id: Uuid,
        state: OperationState,
        message: Option<&str>,
        result_json: Option<&str>,
        now: OffsetDateTime,
    ) -> StorageResult<()> {
        if !state.is_terminal() {
            return Err(StorageError::InvalidTransition(format!(
                "{state} is not a terminal state"
            )));
        }
        let progress: Option<u8> = (state == OperationState::Succeeded).then_some(100);
        let n = self.conn.execute(
            "UPDATE operation SET state = ?1, message = ?2, result_json = ?3, ended_at = ?4,
               progress_pct = coalesce(?5, progress_pct)
             WHERE id = ?6 AND state IN ('pending','running')",
            params![
                state,
                message,
                result_json,
                to_ms(now),
                progress,
                id.to_string()
            ],
        )?;
        self.check_operation_update(id, n)
    }

    fn check_operation_update(&self, id: Uuid, changed: usize) -> StorageResult<()> {
        if changed == 1 {
            return Ok(());
        }
        match self.get_operation(id)? {
            None => Err(StorageError::NotFound(format!("operation {id}"))),
            Some(op) => Err(StorageError::Conflict(format!(
                "operation {id} is already {}",
                op.state
            ))),
        }
    }

    // ----- audit ------------------------------------------------------------------

    /// Appends an audit entry and returns its id.
    pub fn append_audit(&self, entry: &NewAudit, now: OffsetDateTime) -> StorageResult<i64> {
        insert_audit(&self.conn, entry, now)
    }

    /// Lists the newest `limit` audit entries.
    pub fn list_audit(&self, limit: u32) -> StorageResult<Vec<AuditEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, ts_utc, uid, user, action, target, before_hash, after_hash, outcome
             FROM audit ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |r| {
            Ok(AuditEntry {
                id: r.get(0)?,
                ts: get_ts(r, 1)?,
                entry: NewAudit {
                    uid: r.get(2)?,
                    user: r.get(3)?,
                    action: r.get(4)?,
                    target: r.get(5)?,
                    before_hash: r.get(6)?,
                    after_hash: r.get(7)?,
                    outcome: r.get(8)?,
                },
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    // ----- restart attempts (VM-005, FAIL-006) ---------------------------------------

    /// Records one automatic restart attempt.
    pub fn record_restart_attempt(
        &self,
        now: OffsetDateTime,
        reason: &str,
        outcome: &str,
    ) -> StorageResult<()> {
        self.conn.execute(
            "INSERT INTO restart_attempt (ts_utc, reason, outcome) VALUES (?1, ?2, ?3)",
            params![to_ms(now), reason, outcome],
        )?;
        Ok(())
    }

    /// Number of attempts in the sliding window `(now - window, now]`.
    pub fn count_restart_attempts(
        &self,
        now: OffsetDateTime,
        window: Duration,
    ) -> StorageResult<u32> {
        let since = to_ms(now - window);
        Ok(self.conn.query_row(
            "SELECT count(*) FROM restart_attempt WHERE ts_utc > ?1 AND ts_utc <= ?2",
            params![since, to_ms(now)],
            |r| r.get(0),
        )?)
    }

    /// Deletes attempts at or before `before`; returns the number removed.
    pub fn prune_restart_attempts(&self, before: OffsetDateTime) -> StorageResult<usize> {
        Ok(self.conn.execute(
            "DELETE FROM restart_attempt WHERE ts_utc <= ?1",
            [to_ms(before)],
        )?)
    }

    // ----- attention (design 21.3) ---------------------------------------------------

    /// Creates an unacknowledged attention item. `outcome` is required (and
    /// must be a terminal state) for [`AttentionKind::OperationCompleted`] and
    /// must be `None` for the other kinds.
    pub fn insert_attention(
        &self,
        kind: AttentionKind,
        ref_id: &str,
        outcome: Option<OperationState>,
        severity: Severity,
        now: OffsetDateTime,
    ) -> StorageResult<AttentionItem> {
        match (kind, outcome) {
            (AttentionKind::OperationCompleted, Some(o)) if o.is_terminal() => {}
            (AttentionKind::OperationCompleted, _) => {
                return Err(StorageError::InvalidInput(
                    "operation_completed attention needs a terminal outcome".to_owned(),
                ));
            }
            (_, Some(_)) => {
                return Err(StorageError::InvalidInput(format!(
                    "{kind} attention does not carry an outcome"
                )));
            }
            (_, None) => {}
        }
        let item = AttentionItem {
            id: Uuid::new_v4(),
            kind,
            ref_id: ref_id.to_owned(),
            outcome,
            severity,
            created_at: now,
            acknowledged: None,
        };
        self.conn.execute(
            "INSERT INTO attention (id, kind, ref_id, outcome, severity, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![item.id.to_string(), kind, ref_id, outcome, severity, to_ms(now)],
        )?;
        Ok(item)
    }

    /// Fetches an attention item.
    pub fn get_attention(&self, id: Uuid) -> StorageResult<Option<AttentionItem>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {ATTENTION_COLS} FROM attention WHERE id = ?1"),
                [id.to_string()],
                attention_from_row,
            )
            .optional()?)
    }

    /// Acknowledges an item and records the acknowledgement in `audit`, in one
    /// transaction. Returns `false` when it was already acknowledged.
    pub fn ack_attention(
        &mut self,
        id: Uuid,
        uid: u32,
        user: &str,
        now: OffsetDateTime,
    ) -> StorageResult<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "UPDATE attention SET acknowledged_by_uid = ?1, acknowledged_by = ?2, acknowledged_at = ?3
             WHERE id = ?4 AND acknowledged_at IS NULL",
            params![uid, user, to_ms(now), id.to_string()],
        )?;
        if n == 0 {
            let exists: bool = tx.query_row(
                "SELECT count(*) > 0 FROM attention WHERE id = ?1",
                [id.to_string()],
                |r| r.get(0),
            )?;
            return if exists {
                Ok(false)
            } else {
                Err(StorageError::NotFound(format!("attention {id}")))
            };
        }
        insert_audit(
            &tx,
            &NewAudit {
                uid,
                user: user.to_owned(),
                action: "attention.ack".to_owned(),
                target: id.to_string(),
                before_hash: None,
                after_hash: None,
                outcome: "ok".to_owned(),
            },
            now,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Acknowledges every unacknowledged item (`POST /attention/ack-all`) and
    /// writes one `attention.ack` audit row per item, all in one transaction.
    /// Returns the acknowledged ids, oldest first.
    pub fn ack_all_attention(
        &mut self,
        uid: u32,
        user: &str,
        now: OffsetDateTime,
    ) -> StorageResult<Vec<Uuid>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM attention WHERE acknowledged_at IS NULL ORDER BY created_at, rowid",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut acked = Vec::with_capacity(ids.len());
        for id in ids {
            let uuid = Uuid::parse_str(&id)
                .map_err(|e| StorageError::InvalidInput(format!("attention id {id}: {e}")))?;
            tx.execute(
                "UPDATE attention SET acknowledged_by_uid = ?1, acknowledged_by = ?2, acknowledged_at = ?3
                 WHERE id = ?4",
                params![uid, user, to_ms(now), id],
            )?;
            insert_audit(
                &tx,
                &NewAudit {
                    uid,
                    user: user.to_owned(),
                    action: "attention.ack".to_owned(),
                    target: id,
                    before_hash: None,
                    after_hash: None,
                    outcome: "ok".to_owned(),
                },
                now,
            )?;
            acked.push(uuid);
        }
        tx.commit()?;
        Ok(acked)
    }

    /// Unacknowledged items, oldest first.
    pub fn list_unacked_attention(&self) -> StorageResult<Vec<AttentionItem>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {ATTENTION_COLS} FROM attention WHERE acknowledged_at IS NULL ORDER BY created_at, rowid"
        ))?;
        let rows = stmt.query_map([], attention_from_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-12-13 10:00:00 UTC);

    fn db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_and_migrate(dir.path().join("t.db"), dir.path()).unwrap();
        (dir, db)
    }

    fn new_rev(toml: &str) -> NewConfigRevision {
        NewConfigRevision {
            author_uid: 1000,
            author_name: "op".into(),
            toml: toml.into(),
            secret_refs: vec!["pppoe-password".into()],
            plan_json: None,
        }
    }

    #[test]
    fn timestamps_round_trip() {
        let t = datetime!(2026-12-13 10:00:00.123 UTC);
        assert_eq!(from_ms(to_ms(t)).unwrap(), t);
        assert!(from_ms(i64::MAX).is_err());
    }

    #[test]
    fn enums_parse_and_display() {
        for s in [
            RevisionStatus::Draft,
            RevisionStatus::Approved,
            RevisionStatus::Applied,
            RevisionStatus::Failed,
            RevisionStatus::RolledBack,
        ] {
            assert_eq!(s.to_string().parse::<RevisionStatus>().unwrap(), s);
        }
        for s in [
            OperationState::Pending,
            OperationState::Running,
            OperationState::Succeeded,
            OperationState::Failed,
            OperationState::RolledBack,
            OperationState::Cancelled,
        ] {
            assert_eq!(s.as_str().parse::<OperationState>().unwrap(), s);
        }
        for k in [
            AttentionKind::OperationCompleted,
            AttentionKind::CriticalAlarm,
            AttentionKind::ApprovalRequired,
        ] {
            assert_eq!(k.as_str().parse::<AttentionKind>().unwrap(), k);
        }
        for s in [Severity::Info, Severity::Warning, Severity::Critical] {
            assert_eq!(s.as_str().parse::<Severity>().unwrap(), s);
        }
        assert_eq!(
            "denied".parse::<ApprovalDecision>().unwrap(),
            ApprovalDecision::Denied
        );
        let err = "bogus".parse::<Severity>().unwrap_err();
        assert!(err.to_string().contains("bogus"));
    }

    #[test]
    fn revision_transitions() {
        use RevisionStatus::*;
        assert!(Draft.can_transition_to(Approved));
        assert!(Approved.can_transition_to(Applied));
        assert!(Applied.can_transition_to(RolledBack));
        assert!(!Draft.can_transition_to(Applied));
        assert!(!Failed.can_transition_to(Applied));
        assert!(!RolledBack.can_transition_to(Applied));
    }

    #[test]
    fn config_revisions_with_optimistic_concurrency() {
        let (_d, mut db) = db();
        assert_eq!(db.head_revision_id().unwrap(), None);
        let r1 = db
            .insert_config_revision(None, &new_rev("a = 1"), T0)
            .unwrap();
        assert_eq!(r1.status, RevisionStatus::Draft);
        assert_eq!(r1.parent_id, None);
        assert_eq!(r1.secret_refs, vec!["pppoe-password".to_owned()]);
        assert_eq!(r1.created_at, T0);

        // Two editors both based on r1: the first wins, the second conflicts.
        let r2 = db
            .insert_config_revision(Some(r1.id), &new_rev("a = 2"), T0)
            .unwrap();
        assert_eq!(r2.parent_id, Some(r1.id));
        let err = db
            .insert_config_revision(Some(r1.id), &new_rev("a = 3"), T0)
            .unwrap_err();
        assert!(matches!(err, StorageError::Conflict(_)), "{err}");
        let err = db
            .insert_config_revision(None, &new_rev("a = 3"), T0)
            .unwrap_err();
        assert!(matches!(err, StorageError::Conflict(_)));
        assert_eq!(db.head_revision_id().unwrap(), Some(r2.id));

        let list = db.list_config_revisions(10).unwrap();
        assert_eq!(
            list.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![r2.id, r1.id]
        );
        assert_eq!(db.list_config_revisions(1).unwrap().len(), 1);
        assert_eq!(db.get_config_revision(r2.id).unwrap().unwrap(), r2);
        assert!(db.get_config_revision(999).unwrap().is_none());
    }

    #[test]
    fn revision_status_updates() {
        use RevisionStatus::*;
        let (_d, mut db) = db();
        let r = db
            .insert_config_revision(None, &new_rev("x = 1"), T0)
            .unwrap();
        assert!(matches!(
            db.set_revision_status(r.id, Draft, Applied),
            Err(StorageError::InvalidTransition(_))
        ));
        db.set_revision_status(r.id, Draft, Approved).unwrap();
        // A concurrent writer that still believes it is a draft loses.
        assert!(matches!(
            db.set_revision_status(r.id, Draft, Approved),
            Err(StorageError::Conflict(_))
        ));
        db.set_revision_status(r.id, Approved, Applied).unwrap();
        db.set_revision_status(r.id, Applied, RolledBack).unwrap();
        assert_eq!(
            db.get_config_revision(r.id).unwrap().unwrap().status,
            RolledBack
        );
        assert!(matches!(
            db.set_revision_status(42, Draft, Approved),
            Err(StorageError::NotFound(_))
        ));

        db.record_applied_state("network", r.id, "ok", None, T0)
            .unwrap();
        db.record_applied_state("network", r.id, "failed", Some("timeout"), T0)
            .unwrap();
        let st = db.get_applied_state("network").unwrap().unwrap();
        assert_eq!(st.outcome, "failed");
        assert_eq!(st.detail.as_deref(), Some("timeout"));
        assert_eq!(st.applied_at, T0);
        assert!(db.get_applied_state("proxy").unwrap().is_none());
        // Foreign keys are enforced.
        assert!(db.record_applied_state("x", 999, "ok", None, T0).is_err());
    }

    #[test]
    fn approvals() {
        let (_d, mut db) = db();
        let a = db
            .insert_approval("wan.change", "abc", "op", Duration::minutes(5), T0)
            .unwrap();
        assert_eq!(db.get_approval(a.id).unwrap().unwrap(), a);
        assert_eq!(db.list_pending_approvals(T0).unwrap().len(), 1);
        assert!(
            db.list_pending_approvals(T0 + Duration::minutes(6))
                .unwrap()
                .is_empty()
        );
        let decided = db
            .decide_approval(
                a.id,
                "admin",
                ApprovalDecision::Approved,
                T0 + Duration::minutes(1),
            )
            .unwrap();
        assert_eq!(decided.decision, Some(ApprovalDecision::Approved));
        assert_eq!(db.get_approval(a.id).unwrap().unwrap(), decided);
        assert!(matches!(
            db.decide_approval(a.id, "admin", ApprovalDecision::Denied, T0),
            Err(StorageError::Conflict(_))
        ));
        let b = db
            .insert_approval("ca.rotate", "def", "op", Duration::minutes(5), T0)
            .unwrap();
        assert!(matches!(
            db.decide_approval(
                b.id,
                "admin",
                ApprovalDecision::Approved,
                T0 + Duration::minutes(5)
            ),
            Err(StorageError::InvalidTransition(_))
        ));
        assert!(matches!(
            db.decide_approval(Uuid::new_v4(), "admin", ApprovalDecision::Approved, T0),
            Err(StorageError::NotFound(_))
        ));
        assert!(db.get_approval(Uuid::new_v4()).unwrap().is_none());
    }

    #[test]
    fn operations_lifecycle() {
        let (_d, db) = db();
        let op = db.insert_operation("vm.start", "op", T0).unwrap();
        assert_eq!(db.get_operation(op.id).unwrap().unwrap(), op);
        db.update_operation_progress(op.id, 50, Some("booting"))
            .unwrap();
        assert!(matches!(
            db.update_operation_progress(op.id, 101, None),
            Err(StorageError::InvalidInput(_))
        ));
        assert!(matches!(
            db.finish_operation(op.id, OperationState::Running, None, None, T0),
            Err(StorageError::InvalidTransition(_))
        ));
        let end = T0 + Duration::seconds(30);
        db.finish_operation(
            op.id,
            OperationState::Succeeded,
            Some("done"),
            Some("{}"),
            end,
        )
        .unwrap();
        let got = db.get_operation(op.id).unwrap().unwrap();
        assert_eq!(got.state, OperationState::Succeeded);
        assert_eq!(got.progress_pct, 100);
        assert_eq!(got.ended_at, Some(end));
        // A terminal operation cannot be rewritten.
        assert!(matches!(
            db.finish_operation(op.id, OperationState::Failed, None, None, end),
            Err(StorageError::Conflict(_))
        ));
        assert!(matches!(
            db.update_operation_progress(op.id, 10, None),
            Err(StorageError::Conflict(_))
        ));
        assert!(matches!(
            db.update_operation_progress(Uuid::new_v4(), 10, None),
            Err(StorageError::NotFound(_))
        ));
        let op2 = db.insert_operation("apply", "op", end).unwrap();
        db.finish_operation(op2.id, OperationState::Failed, Some("x"), None, end)
            .unwrap();
        assert_eq!(db.get_operation(op2.id).unwrap().unwrap().progress_pct, 0);
        let list = db.list_operations(10).unwrap();
        assert_eq!(list[0].id, op2.id);
        assert_eq!(list.len(), 2);
        assert!(db.get_operation(Uuid::new_v4()).unwrap().is_none());
    }

    #[test]
    fn audit_append_and_list() {
        let (_d, db) = db();
        let e = NewAudit {
            uid: 1000,
            user: "op".into(),
            action: "config.apply".into(),
            target: "rev/1".into(),
            before_hash: Some("a".into()),
            after_hash: Some("b".into()),
            outcome: "ok".into(),
        };
        let id1 = db.append_audit(&e, T0).unwrap();
        let id2 = db.append_audit(&e, T0 + Duration::seconds(1)).unwrap();
        assert!(id2 > id1);
        let list = db.list_audit(10).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, id2);
        assert_eq!(list[1].entry, e);
        assert_eq!(list[1].ts, T0);
    }

    #[test]
    fn restart_window_counting() {
        let (_d, db) = db();
        let window = Duration::minutes(10);
        // Attempts at T0, T0+4m, T0+9m.
        for m in [0, 4, 9] {
            db.record_restart_attempt(T0 + Duration::minutes(m), "crashed", "started")
                .unwrap();
        }
        assert_eq!(
            db.count_restart_attempts(T0 + Duration::minutes(9), window)
                .unwrap(),
            3
        );
        // Exactly 10 minutes after T0 the first attempt leaves the window.
        assert_eq!(
            db.count_restart_attempts(T0 + Duration::minutes(10), window)
                .unwrap(),
            2
        );
        assert_eq!(
            db.count_restart_attempts(T0 + Duration::minutes(15), window)
                .unwrap(),
            1
        );
        assert_eq!(
            db.count_restart_attempts(T0 + Duration::minutes(30), window)
                .unwrap(),
            0
        );
        // Attempts in the future of `now` do not count.
        assert_eq!(
            db.count_restart_attempts(T0 + Duration::minutes(1), window)
                .unwrap(),
            1
        );
        assert_eq!(
            db.prune_restart_attempts(T0 + Duration::minutes(4))
                .unwrap(),
            2
        );
        assert_eq!(
            db.count_restart_attempts(T0 + Duration::minutes(9), window)
                .unwrap(),
            1
        );
    }

    #[test]
    fn attention_insert_ack_list() {
        let (_d, mut db) = db();
        let a = db
            .insert_attention(
                AttentionKind::OperationCompleted,
                "op-1",
                Some(OperationState::Succeeded),
                Severity::Info,
                T0,
            )
            .unwrap();
        let b = db
            .insert_attention(
                AttentionKind::CriticalAlarm,
                "alarm-1",
                None,
                Severity::Critical,
                T0 + Duration::seconds(1),
            )
            .unwrap();
        let pending = db.list_unacked_attention().unwrap();
        assert_eq!(
            pending.iter().map(|i| i.id).collect::<Vec<_>>(),
            vec![a.id, b.id]
        );

        let at = T0 + Duration::seconds(5);
        assert!(db.ack_attention(a.id, 1000, "op", at).unwrap());
        assert!(
            !db.ack_attention(a.id, 1001, "other", at).unwrap(),
            "second ack is a no-op"
        );
        let got = db.get_attention(a.id).unwrap().unwrap();
        assert_eq!(
            got.acknowledged,
            Some(Acknowledgement {
                uid: 1000,
                user: "op".into(),
                at
            })
        );
        assert_eq!(db.list_unacked_attention().unwrap(), vec![b.clone()]);
        let audit = db.list_audit(10).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].entry.action, "attention.ack");
        assert!(matches!(
            db.ack_attention(Uuid::new_v4(), 1, "x", at),
            Err(StorageError::NotFound(_))
        ));
        assert!(db.get_attention(Uuid::new_v4()).unwrap().is_none());
        assert_eq!(got.outcome, Some(OperationState::Succeeded));
        assert_eq!(db.get_attention(b.id).unwrap().unwrap().outcome, None);
    }

    #[test]
    fn attention_outcome_rules() {
        let (_d, db) = db();
        let bad = [
            (AttentionKind::OperationCompleted, None),
            (
                AttentionKind::OperationCompleted,
                Some(OperationState::Running),
            ),
            (AttentionKind::CriticalAlarm, Some(OperationState::Failed)),
            (
                AttentionKind::ApprovalRequired,
                Some(OperationState::Succeeded),
            ),
        ];
        for (kind, outcome) in bad {
            assert!(
                matches!(
                    db.insert_attention(kind, "r", outcome, Severity::Info, T0),
                    Err(StorageError::InvalidInput(_))
                ),
                "{kind} {outcome:?}"
            );
        }
        for o in [
            OperationState::Failed,
            OperationState::RolledBack,
            OperationState::Cancelled,
        ] {
            let item = db
                .insert_attention(
                    AttentionKind::OperationCompleted,
                    "op",
                    Some(o),
                    Severity::Warning,
                    T0,
                )
                .unwrap();
            assert_eq!(db.get_attention(item.id).unwrap().unwrap().outcome, Some(o));
        }
        // The schema itself rejects an invalid outcome value.
        assert!(
            db.conn()
                .execute(
                    "INSERT INTO attention (id, kind, ref_id, outcome, severity, created_at)
                     VALUES ('x', 'operation_completed', 'r', 'running', 'info', 0)",
                    [],
                )
                .is_err()
        );
    }

    #[test]
    fn attention_ack_all() {
        let (_d, mut db) = db();
        let at = T0 + Duration::seconds(9);
        assert!(db.ack_all_attention(1000, "op", at).unwrap().is_empty());
        let a = db
            .insert_attention(
                AttentionKind::ApprovalRequired,
                "ap-1",
                None,
                Severity::Warning,
                T0,
            )
            .unwrap();
        let b = db
            .insert_attention(
                AttentionKind::CriticalAlarm,
                "al-1",
                None,
                Severity::Critical,
                T0 + Duration::seconds(1),
            )
            .unwrap();
        let c = db
            .insert_attention(
                AttentionKind::OperationCompleted,
                "op-9",
                Some(OperationState::Failed),
                Severity::Warning,
                T0 + Duration::seconds(2),
            )
            .unwrap();
        assert!(
            db.ack_attention(b.id, 1, "early", T0 + Duration::seconds(3))
                .unwrap()
        );
        let acked = db.ack_all_attention(1000, "op", at).unwrap();
        assert_eq!(acked, vec![a.id, c.id]);
        assert!(db.list_unacked_attention().unwrap().is_empty());
        let got = db.get_attention(c.id).unwrap().unwrap();
        assert_eq!(got.acknowledged.unwrap().user, "op");
        // The earlier acknowledgement is untouched.
        assert_eq!(
            db.get_attention(b.id)
                .unwrap()
                .unwrap()
                .acknowledged
                .unwrap()
                .user,
            "early"
        );
        let audit = db.list_audit(10).unwrap();
        assert_eq!(audit.len(), 3);
        let mut targets: Vec<_> = audit
            .iter()
            .filter(|e| e.entry.user == "op")
            .map(|e| e.entry.target.clone())
            .collect();
        targets.sort();
        let mut want = vec![a.id.to_string(), c.id.to_string()];
        want.sort();
        assert_eq!(targets, want);
        assert!(audit.iter().all(|e| e.entry.action == "attention.ack"));
        assert!(db.ack_all_attention(1000, "op", at).unwrap().is_empty());
    }

    #[test]
    fn ack_all_rolls_back_on_corrupt_row() {
        let (_d, mut db) = db();
        let a = db
            .insert_attention(
                AttentionKind::CriticalAlarm,
                "x",
                None,
                Severity::Critical,
                T0,
            )
            .unwrap();
        db.conn()
            .execute(
                "INSERT INTO attention (id, kind, ref_id, severity, created_at) VALUES ('not-a-uuid', 'critical_alarm', 'y', 'info', 1)",
                [],
            )
            .unwrap();
        assert!(matches!(
            db.ack_all_attention(1, "u", T0),
            Err(StorageError::InvalidInput(_))
        ));
        assert!(
            db.get_attention(a.id)
                .unwrap()
                .unwrap()
                .acknowledged
                .is_none()
        );
        assert!(db.list_audit(10).unwrap().is_empty());
    }

    #[test]
    fn corrupt_rows_are_reported_not_panicking() {
        let (_d, db) = db();
        db.conn()
            .execute(
                "INSERT INTO attention (id, kind, ref_id, severity, created_at) VALUES ('not-a-uuid', 'critical_alarm', 'x', 'info', 0)",
                [],
            )
            .unwrap();
        assert!(db.list_unacked_attention().is_err());
        db.conn()
            .execute(
                "INSERT INTO config_revision (created_at, author_uid, author_name, status, toml, secret_refs)
                 VALUES (0, 1, 'x', 'draft', '', 'not json')",
                [],
            )
            .unwrap();
        assert!(db.list_config_revisions(5).is_err());
        db.conn()
            .execute(
                "INSERT INTO audit (ts_utc, uid, user, action, target, outcome) VALUES (?1, 1, 'u', 'a', 't', 'o')",
                [i64::MAX],
            )
            .unwrap();
        assert!(db.list_audit(5).is_err());
        db.conn()
            .execute(
                "INSERT INTO operation (id, kind, started_at, ended_at, state, requested_by) VALUES (?1, 'k', 0, ?2, 'failed', 'u')",
                params![Uuid::new_v4().to_string(), i64::MAX],
            )
            .unwrap();
        assert!(db.list_operations(5).is_err());
    }
}
