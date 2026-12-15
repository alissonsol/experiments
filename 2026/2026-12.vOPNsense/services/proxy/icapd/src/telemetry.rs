//! Requirements: LOG-003, FLT-001, AV-003, SEC-003, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4295bb2c-6f4d-4a71-a54d-d6e95db2e6fa
//!
//! icapd event stream (`/var/log/vopnsense/icapd.events`): one
//! [`IcapdEvent`] JSON line per record, appended and rotated by size
//! (`icapd.events.1` … `.N`); `vop-guestd` tails it as the `icapd` stream
//! source. Also the builders of the [`SecurityEvent`]s icapd emits, with
//! source-derived event IDs (LOG-003).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use vop_contracts::probe::IcapdEvent;
use vop_domain::enrollment::FlowTreatment;
use vop_domain::ids::EventId;
use vop_domain::security::{
    Action, Component, EventCategory, InspectionOutcome, RuleRef, SecurityEvent, Severity,
};
use vop_domain::units::{Bytes, UtcTimestamp};

use crate::txn::TxnContext;

/// Destination of icapd events.
pub trait EventSink: Send + Sync {
    /// Emits one event (failures are logged, never propagated).
    fn emit(&self, ev: &IcapdEvent);
}

/// In-memory sink (tests).
#[derive(Debug, Default)]
pub struct MemoryEvents {
    events: Mutex<Vec<IcapdEvent>>,
}

impl MemoryEvents {
    /// New sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot.
    pub fn events(&self) -> Vec<IcapdEvent> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }
}

impl EventSink for MemoryEvents {
    fn emit(&self, ev: &IcapdEvent) {
        if let Ok(mut e) = self.events.lock() {
            e.push(ev.clone());
        }
    }
}

struct LogState {
    file: Option<File>,
    size: u64,
}

/// Size-rotated JSON-lines event log.
pub struct EventLog {
    path: PathBuf,
    max_bytes: u64,
    keep: u32,
    state: Mutex<LogState>,
}

impl EventLog {
    /// Opens (creating) the log.
    pub fn open(path: &Path, max_bytes: u64, keep: u32) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(EventLog {
            path: path.to_owned(),
            max_bytes,
            keep,
            state: Mutex::new(LogState {
                file: Some(file),
                size,
            }),
        })
    }

    fn rotated(&self, n: u32) -> PathBuf {
        let mut s = self.path.clone().into_os_string();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    }

    fn rotate(&self, st: &mut LogState) -> std::io::Result<()> {
        st.file = None;
        if self.keep == 0 {
            std::fs::remove_file(&self.path)?;
        } else {
            let _ = std::fs::remove_file(self.rotated(self.keep));
            for n in (1..self.keep).rev() {
                let from = self.rotated(n);
                if from.exists() {
                    std::fs::rename(&from, self.rotated(n + 1))?;
                }
            }
            std::fs::rename(&self.path, self.rotated(1))?;
        }
        st.file = Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?,
        );
        st.size = 0;
        Ok(())
    }

    /// Appends one line, rotating first when it would exceed the size.
    pub fn append(&self, line: &str) -> std::io::Result<()> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| std::io::Error::other("poisoned"))?;
        let len = line.len() as u64 + 1;
        if st.size > 0 && st.size + len > self.max_bytes {
            self.rotate(&mut st)?;
        }
        if st.file.is_none() {
            st.file = Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)?,
            );
        }
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        if let Some(f) = st.file.as_mut() {
            f.write_all(&buf)?;
        }
        st.size += len;
        Ok(())
    }
}

impl EventSink for EventLog {
    fn emit(&self, ev: &IcapdEvent) {
        match ev.to_line() {
            Ok(line) => {
                if let Err(e) = self.append(&line) {
                    tracing::error!(error = %e, "cannot write icapd event");
                }
            }
            Err(e) => tracing::error!(error = %e, "cannot serialize icapd event"),
        }
    }
}

/// Parameters of a security event.
#[derive(Debug, Clone)]
pub struct SecurityParams<'a> {
    /// Transaction context (attribution).
    pub ctx: Option<&'a TxnContext>,
    /// Producing component.
    pub component: Component,
    /// Category.
    pub category: EventCategory,
    /// Severity.
    pub severity: Severity,
    /// Rule, if any.
    pub rule: Option<RuleRef>,
    /// Description.
    pub description: String,
    /// Action.
    pub action: Action,
    /// Outcome.
    pub outcome: InspectionOutcome,
    /// Bytes released before the action.
    pub bytes_before_action: Option<u64>,
    /// Time.
    pub now: UtcTimestamp,
}

/// Builds a [`SecurityEvent`] with a deterministic ID derived from the
/// transaction, outcome kind and rule.
pub fn security_event(p: SecurityParams<'_>) -> SecurityEvent {
    let txid = p.ctx.map_or("-", |c| c.txid.as_str());
    let sid = p
        .rule
        .as_ref()
        .map_or_else(|| "-".to_owned(), |r| r.sid.to_string());
    let id = EventId::derive(
        "icapd",
        &[
            txid,
            p.outcome.kind_name(),
            &sid,
            &p.now.as_millis().to_string(),
        ],
    );
    SecurityEvent {
        id,
        source_ts: p.now,
        ingest_ts: p.now,
        component: p.component,
        category: p.category,
        severity: p.severity,
        src: p.ctx.map(TxnContext::client_addr),
        dst: p.ctx.map(TxnContext::server_addr),
        proto: Some("tcp".into()),
        iface: None,
        vlan: None,
        rule: p.rule,
        description: p.description,
        action: p.action,
        outcome: p.outcome,
        client_id: None,
        request_id: p.ctx.map(|c| c.txid.clone()),
        bytes_before_action: p.bytes_before_action.map(Bytes),
        treatment: Some(
            p.ctx
                .map_or(FlowTreatment::TransparentInterception, |c| c.treatment),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::probe::ProbeCompleted;

    fn ev(n: i64) -> IcapdEvent {
        IcapdEvent::ProbeCompleted(ProbeCompleted {
            ts: UtcTimestamp(n),
            client_ip: "192.168.1.2".parse().unwrap(),
            client_nonce: "c".into(),
            arm_nonce: "a".into(),
            ca_fp: "f".into(),
            code: "AAAA-BBBB".into(),
        })
    }

    #[test]
    fn appends_and_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("log/icapd.events");
        let log = EventLog::open(&p, 400, 2).unwrap();
        for i in 0..12 {
            log.emit(&ev(i));
        }
        let cur = std::fs::read_to_string(&p).unwrap();
        assert!(cur.lines().all(|l| IcapdEvent::parse_line(l).is_ok()));
        assert!(dir.path().join("log/icapd.events.1").exists());
        assert!(dir.path().join("log/icapd.events.2").exists());
        assert!(!dir.path().join("log/icapd.events.3").exists());
        let total: usize = ["", ".1", ".2"]
            .iter()
            .map(|s| {
                std::fs::read_to_string(format!("{}{s}", p.display()))
                    .unwrap()
                    .lines()
                    .count()
            })
            .sum();
        assert!(total < 12, "oldest records rotate away");
        let none = EventLog::open(&dir.path().join("k0"), 100, 0).unwrap();
        for i in 0..5 {
            none.append(&format!("{i}-{}", "x".repeat(60))).unwrap();
        }
        assert!(
            std::fs::read_to_string(dir.path().join("k0"))
                .unwrap()
                .lines()
                .count()
                <= 2
        );
    }

    #[test]
    fn memory_sink_and_security_event() {
        let m = MemoryEvents::new();
        m.emit(&ev(1));
        assert_eq!(m.events().len(), 1);
        let e = security_event(SecurityParams {
            ctx: None,
            component: Component::Icapd,
            category: EventCategory::Malware,
            severity: Severity::High,
            rule: None,
            description: "d".into(),
            action: Action::Terminated,
            outcome: InspectionOutcome::LimitExceededLate {
                released: Some(Bytes(5)),
            },
            bytes_before_action: Some(5),
            now: UtcTimestamp(9),
        });
        assert_eq!(e.id.as_str(), "icapd:-:limit_exceeded_late:-:9");
        assert_eq!(e.action_label(), "terminated (5 bytes delivered)");
        assert!(e.src.is_none());
    }
}
