//! Requirements: GUI-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42636598-8ac5-48c9-b628-a6d49ed87ad1
//!
//! Audible attention items (operator decision D11, design 21.3). An item is
//! created when a GUI- or CLI-started operation reaches a terminal state
//! (unless it finished within 5 s of its request), for every critical alarm
//! and for every pending approval. It repeats until acknowledged by an
//! authorized operator; acknowledgement is shared by all sessions and does
//! not resolve the underlying alarm or approval.
//!
//! Sound preferences are **per user** ([`UserAttentionPrefs`], keyed by the
//! operator's UID, `GET`/`PUT /attention/preferences`). They are not part of
//! the revisioned `DesiredConfig`: changing them creates no configuration
//! revision and affects only the operator who changed them.

use crate::alarm::AlarmSeverity;
use crate::ids::{Actor, AlarmId, ApprovalId, AttentionId, OperationId};
use crate::operation::OperationOutcome;
use crate::units::UtcTimestamp;
use crate::validation::{IssueSeverity, ValidationIssue};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Operations finishing within this delay of their request create no item.
pub const SHORT_OPERATION_MS: i64 = 5_000;
/// Minimum repeat interval (s).
pub const MIN_REPEAT_SECS: u32 = 5;
/// Maximum repeat interval (s).
pub const MAX_REPEAT_SECS: u32 = 60;
/// Maximum mute duration (1 h).
pub const MAX_MUTE_MS: i64 = 3_600_000;

/// Default repeat interval (s).
pub const DEFAULT_REPEAT_SECS: u32 = 10;
/// Default volume (%).
pub const DEFAULT_VOLUME_PCT: u8 = 80;

/// Sound choice for attention alerts (D11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum SoundChoice {
    /// Default chime.
    #[default]
    Chime,
    /// Bell.
    Bell,
    /// Short beep.
    Beep,
}

/// One operator's attention alert preferences (D11, design 21.3).
///
/// Stored per UID by the controller; never part of `DesiredConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct UserAttentionPrefs {
    /// Operator UID the preferences belong to.
    pub uid: u32,
    /// Sound.
    pub sound: SoundChoice,
    /// Volume, 0–100.
    pub volume_pct: u8,
    /// Repeat interval, 5–60 s (default 10).
    pub repeat_interval_secs: u32,
    /// Non-critical repetition muted until (at most 1 h ahead). A mute
    /// never hides the banner and never silences critical alarms.
    pub muted_until: Option<UtcTimestamp>,
}

impl UserAttentionPrefs {
    /// Defaults for an operator who has not set preferences.
    pub fn defaults_for(uid: u32) -> Self {
        UserAttentionPrefs {
            uid,
            sound: SoundChoice::Chime,
            volume_pct: DEFAULT_VOLUME_PCT,
            repeat_interval_secs: DEFAULT_REPEAT_SECS,
            muted_until: None,
        }
    }

    /// Validates the preferences (paths relative to the preferences
    /// object, for form mapping).
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut out = Vec::new();
        let mut err = |path: &str, message: &str| {
            out.push(ValidationIssue {
                path: path.to_owned(),
                severity: IssueSeverity::Error,
                message: message.to_owned(),
                req: "GUI-001".to_owned(),
            });
        };
        if !(MIN_REPEAT_SECS..=MAX_REPEAT_SECS).contains(&self.repeat_interval_secs) {
            err("repeat_interval_secs", "the repeat interval must be 5–60 s");
        }
        if self.volume_pct > 100 {
            err("volume_pct", "the volume is a percentage (0–100)");
        }
        out
    }

    /// True while non-critical repetition is muted at `now`.
    pub fn is_muted(&self, now: UtcTimestamp) -> bool {
        self.muted_until.is_some_and(|m| now < m)
    }
}

/// What needs attention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum AttentionKind {
    /// A long operation finished.
    OperationCompleted {
        /// Operation.
        operation_id: OperationId,
        /// Outcome.
        outcome: OperationOutcome,
    },
    /// A critical alarm was raised.
    CriticalAlarm {
        /// Alarm.
        alarm_id: AlarmId,
    },
    /// An approval is required.
    ApprovalRequired {
        /// Approval.
        approval_id: ApprovalId,
    },
}

/// Which tone to play.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Tone {
    /// Success tone.
    Success,
    /// Failure or critical tone.
    Alert,
}

/// An attention item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct AttentionItem {
    /// Identifier.
    pub id: AttentionId,
    /// Kind.
    pub kind: AttentionKind,
    /// Severity.
    pub severity: AlarmSeverity,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Who acknowledged.
    pub acknowledged_by: Option<Actor>,
    /// When acknowledged.
    pub acknowledged_at: Option<UtcTimestamp>,
}

impl AttentionItem {
    /// Item for a finished operation, or `None` for short operations
    /// (finished within 5 s of the request) and non-terminal states.
    pub fn for_operation(
        operation_id: OperationId,
        outcome: OperationOutcome,
        requested_at: UtcTimestamp,
        ended_at: UtcTimestamp,
    ) -> Option<AttentionItem> {
        if ended_at.millis_since(requested_at) <= SHORT_OPERATION_MS {
            return None;
        }
        let severity = if outcome == OperationOutcome::Succeeded {
            AlarmSeverity::Info
        } else {
            AlarmSeverity::Warning
        };
        Some(Self::new(
            AttentionKind::OperationCompleted {
                operation_id,
                outcome,
            },
            severity,
            ended_at,
        ))
    }

    /// Item for a critical alarm.
    pub fn for_alarm(alarm_id: AlarmId, at: UtcTimestamp) -> AttentionItem {
        Self::new(
            AttentionKind::CriticalAlarm { alarm_id },
            AlarmSeverity::Critical,
            at,
        )
    }

    /// Item for a pending approval.
    pub fn for_approval(approval_id: ApprovalId, at: UtcTimestamp) -> AttentionItem {
        Self::new(
            AttentionKind::ApprovalRequired { approval_id },
            AlarmSeverity::Warning,
            at,
        )
    }

    fn new(kind: AttentionKind, severity: AlarmSeverity, at: UtcTimestamp) -> AttentionItem {
        AttentionItem {
            id: AttentionId::new(),
            kind,
            severity,
            created_at: at,
            acknowledged_by: None,
            acknowledged_at: None,
        }
    }

    /// True once acknowledged.
    pub fn is_acknowledged(&self) -> bool {
        self.acknowledged_at.is_some()
    }

    /// Acknowledges; returns `false` if it already was (idempotent).
    pub fn acknowledge(&mut self, by: Actor, at: UtcTimestamp) -> bool {
        if self.is_acknowledged() {
            return false;
        }
        self.acknowledged_by = Some(by);
        self.acknowledged_at = Some(at);
        true
    }

    /// The tone: success for a successful operation, alert otherwise.
    pub fn tone(&self) -> Tone {
        match self.kind {
            AttentionKind::OperationCompleted {
                outcome: OperationOutcome::Succeeded,
                ..
            } => Tone::Success,
            _ => Tone::Alert,
        }
    }

    /// True if this item should sound at `now`: unacknowledged and, unless
    /// critical, not muted. Critical alarms always sound (D11).
    pub fn should_sound(&self, prefs: &UserAttentionPrefs, now: UtcTimestamp) -> bool {
        if self.is_acknowledged() {
            return false;
        }
        self.severity == AlarmSeverity::Critical || !prefs.is_muted(now)
    }
}

/// Effective repeat interval in ms, clamped to 5–60 s.
pub fn repeat_interval_ms(prefs: &UserAttentionPrefs) -> i64 {
    i64::from(
        prefs
            .repeat_interval_secs
            .clamp(MIN_REPEAT_SECS, MAX_REPEAT_SECS),
    ) * 1000
}

/// Clamps a requested mute end to at most 1 h after `now`.
pub fn clamp_mute(requested_until: UtcTimestamp, now: UtcTimestamp) -> UtcTimestamp {
    requested_until.min(now.plus_millis(MAX_MUTE_MS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    fn op() -> Actor {
        Actor {
            uid: 1,
            user: "a".into(),
        }
    }

    #[test]
    fn short_operations_are_excluded() {
        let id = OperationId::new();
        assert!(
            AttentionItem::for_operation(
                id,
                OperationOutcome::Succeeded,
                UtcTimestamp(0),
                UtcTimestamp(5_000)
            )
            .is_none()
        );
        let ok = AttentionItem::for_operation(
            id,
            OperationOutcome::Succeeded,
            UtcTimestamp(0),
            UtcTimestamp(5_001),
        )
        .expect("item");
        assert_eq!(ok.tone(), Tone::Success);
        assert_eq!(ok.severity, AlarmSeverity::Info);
        let bad = AttentionItem::for_operation(
            id,
            OperationOutcome::RolledBack,
            UtcTimestamp(0),
            UtcTimestamp(9_000),
        )
        .expect("item");
        assert_eq!(bad.tone(), Tone::Alert);
        assert_eq!(bad.severity, AlarmSeverity::Warning);
        json_round_trip(&bad);
    }

    #[test]
    fn sounding_rules() {
        let now = UtcTimestamp(10_000);
        let mut prefs = UserAttentionPrefs {
            muted_until: Some(UtcTimestamp(20_000)),
            ..UserAttentionPrefs::defaults_for(1000)
        };
        let crit = AttentionItem::for_alarm(AlarmId::new(), now);
        let appr = AttentionItem::for_approval(ApprovalId::new(), now);
        assert!(crit.should_sound(&prefs, now), "critical ignores mute");
        assert!(!appr.should_sound(&prefs, now));
        assert!(appr.should_sound(&prefs, UtcTimestamp(20_000)));
        prefs.muted_until = None;
        assert!(appr.should_sound(&prefs, now));
        let mut acked = crit.clone();
        assert!(acked.acknowledge(op(), now));
        assert!(!acked.acknowledge(op(), now));
        assert!(!acked.should_sound(&prefs, now));
        assert_eq!(crit.tone(), Tone::Alert);
        json_round_trip(&acked);
        json_round_trip(&appr);
    }

    #[test]
    fn intervals_and_mute() {
        let mut p = UserAttentionPrefs::defaults_for(1000);
        assert!(p.validate().is_empty());
        json_round_trip(&p);
        assert_eq!(p.uid, 1000);
        assert_eq!(p.sound, SoundChoice::Chime);
        assert_eq!(p.volume_pct, 80);
        assert_eq!(repeat_interval_ms(&p), 10_000);
        p.volume_pct = 101;
        p.repeat_interval_secs = 4;
        let issues = p.validate();
        assert_eq!(issues.len(), 2);
        assert!(issues.iter().all(|i| i.req == "GUI-001"));
        assert_eq!(issues[0].path, "repeat_interval_secs");
        assert_eq!(issues[1].path, "volume_pct");
        p.repeat_interval_secs = 1;
        assert_eq!(repeat_interval_ms(&p), 5_000);
        p.repeat_interval_secs = 600;
        assert_eq!(repeat_interval_ms(&p), 60_000);
        let now = UtcTimestamp(0);
        assert_eq!(
            clamp_mute(UtcTimestamp(10_000_000), now),
            UtcTimestamp(3_600_000)
        );
        assert_eq!(clamp_mute(UtcTimestamp(1_000), now), UtcTimestamp(1_000));
    }
}
