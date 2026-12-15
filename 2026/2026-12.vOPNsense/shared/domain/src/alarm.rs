//! Requirements: APP-006, GUI-002, MON-001, FAIL-006, VM-003, PRE-004, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fc2fb9-71ca-4f19-8f4e-888a1adf4b07
//!
//! Alarms: conditions that need operator awareness. An alarm is raised,
//! optionally acknowledged (acknowledgement never clears it) and cleared
//! when the condition ends.

use crate::ids::{Actor, AlarmId};
use crate::security::Component;
use crate::units::UtcTimestamp;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Alarm severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum AlarmSeverity {
    /// Informational.
    Info,
    /// Needs attention.
    Warning,
    /// Needs immediate action; always sounds (D11).
    Critical,
}

/// An alarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Alarm {
    /// Identifier.
    pub id: AlarmId,
    /// Stable machine code, e.g. `restart-limit-reached`, `foreign-vm`.
    pub code: String,
    /// Severity.
    pub severity: AlarmSeverity,
    /// Affected component.
    pub component: Component,
    /// Human-readable message.
    pub message: String,
    /// Suggested remediation, if any.
    pub remediation: Option<String>,
    /// When raised.
    pub raised_at: UtcTimestamp,
    /// When the condition cleared (`None` while active).
    pub cleared_at: Option<UtcTimestamp>,
    /// Who acknowledged it.
    pub acknowledged_by: Option<Actor>,
    /// When acknowledged.
    pub acknowledged_at: Option<UtcTimestamp>,
}

/// Error returned by alarm state transitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AlarmError {
    /// Already acknowledged.
    #[error("alarm already acknowledged")]
    AlreadyAcknowledged,
    /// Already cleared.
    #[error("alarm already cleared")]
    AlreadyCleared,
}

impl AlarmSeverity {
    /// Log level used when the alarm is written to the service log.
    pub fn tracing_level(self) -> tracing::Level {
        match self {
            AlarmSeverity::Info => tracing::Level::INFO,
            AlarmSeverity::Warning => tracing::Level::WARN,
            AlarmSeverity::Critical => tracing::Level::ERROR,
        }
    }
}

impl Alarm {
    /// Raises a new alarm.
    pub fn raise(
        code: impl Into<String>,
        severity: AlarmSeverity,
        component: Component,
        message: impl Into<String>,
        at: UtcTimestamp,
    ) -> Self {
        Alarm {
            id: AlarmId::new(),
            code: code.into(),
            severity,
            component,
            message: message.into(),
            remediation: None,
            raised_at: at,
            cleared_at: None,
            acknowledged_by: None,
            acknowledged_at: None,
        }
    }

    /// True while the condition persists.
    pub fn is_active(&self) -> bool {
        self.cleared_at.is_none()
    }

    /// True if acknowledged.
    pub fn is_acknowledged(&self) -> bool {
        self.acknowledged_at.is_some()
    }

    /// Acknowledges the alarm (does not clear it).
    pub fn acknowledge(&mut self, by: Actor, at: UtcTimestamp) -> Result<(), AlarmError> {
        if self.is_acknowledged() {
            return Err(AlarmError::AlreadyAcknowledged);
        }
        self.acknowledged_by = Some(by);
        self.acknowledged_at = Some(at);
        Ok(())
    }

    /// Marks the condition as cleared.
    pub fn clear(&mut self, at: UtcTimestamp) -> Result<(), AlarmError> {
        if !self.is_active() {
            return Err(AlarmError::AlreadyCleared);
        }
        self.cleared_at = Some(at);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    #[test]
    fn severity_log_levels() {
        assert_eq!(AlarmSeverity::Info.tracing_level(), tracing::Level::INFO);
        assert_eq!(AlarmSeverity::Warning.tracing_level(), tracing::Level::WARN);
        assert_eq!(
            AlarmSeverity::Critical.tracing_level(),
            tracing::Level::ERROR
        );
    }

    #[test]
    fn lifecycle() {
        let mut a = Alarm::raise(
            "foreign-vm",
            AlarmSeverity::Critical,
            Component::Hypervisor,
            "A foreign VM started",
            UtcTimestamp(1),
        );
        assert!(a.is_active() && !a.is_acknowledged());
        let op = Actor {
            uid: 1000,
            user: "op".into(),
        };
        a.acknowledge(op.clone(), UtcTimestamp(2)).expect("ack");
        assert!(a.is_active(), "acknowledgement must not clear");
        assert_eq!(
            a.acknowledge(op, UtcTimestamp(3)),
            Err(AlarmError::AlreadyAcknowledged)
        );
        a.clear(UtcTimestamp(4)).expect("clear");
        assert!(!a.is_active());
        assert_eq!(a.clear(UtcTimestamp(5)), Err(AlarmError::AlreadyCleared));
        json_round_trip(&a);
        assert!(AlarmSeverity::Critical > AlarmSeverity::Warning);
    }
}
