//! Requirements: SEC-003, SEC-005, AV-003, SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ff65db-38bc-482c-b339-4dcd0e5056be
//!
//! Payload IDS/IPS policy (design 14.2–14.3):
//!
//! * IDS mode: every alert is reported (`Alerted`), delivery continues;
//! * IPS mode: an alert blocks only when `(source, sid)` is in the
//!   **approved drop set** loaded from the policy file rendered by the
//!   controller (never "all drop");
//! * the **tail-hold** buffer keeps the last `hold_window` body bytes until
//!   the flow verdict is final (flow end seen, or the 2 s deadline, which is
//!   a `ScanError` that terminates under mandatory scope).

use std::collections::{BTreeMap, HashMap, HashSet};

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use vop_domain::config::IdsMode;
use vop_domain::security::RuleRef;

use crate::eve::EveAlert;
use crate::replay::FlowObservation;

/// One approved drop rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DropRule {
    /// Rule source (`et-open`, `abuse.ch-urlhaus`, ...).
    pub source: String,
    /// Signature ID.
    pub sid: u32,
}

/// The payload drop policy file (JSON, written by `vop-guestd` from the
/// controller's approved inventory).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropPolicyFile {
    /// Policy version (recorded with verdicts).
    pub version: String,
    /// Approved drop set.
    #[serde(default)]
    pub drop: Vec<DropRule>,
    /// Source of each known sid (used when an alert carries no
    /// `vop_source` metadata).
    #[serde(default)]
    pub sid_sources: BTreeMap<u32, String>,
}

/// Compiled drop policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DropPolicy {
    /// Version.
    pub version: String,
    drop: HashSet<(String, u32)>,
    sid_sources: HashMap<u32, String>,
}

impl From<DropPolicyFile> for DropPolicy {
    fn from(f: DropPolicyFile) -> Self {
        DropPolicy {
            version: f.version,
            drop: f.drop.into_iter().map(|r| (r.source, r.sid)).collect(),
            sid_sources: f.sid_sources.into_iter().collect(),
        }
    }
}

impl DropPolicy {
    /// Rule source of an alert: rule metadata first, then the sid map.
    pub fn source_of(&self, alert: &EveAlert) -> Option<String> {
        alert
            .source
            .clone()
            .or_else(|| self.sid_sources.get(&alert.sid).cloned())
    }

    /// True if `(source, sid)` is an approved drop.
    pub fn is_drop(&self, source: &str, sid: u32) -> bool {
        self.drop.contains(&(source.to_owned(), sid))
    }

    /// Number of approved drops.
    pub fn drop_count(&self) -> usize {
        self.drop.len()
    }

    /// Rule reference of an alert.
    pub fn rule_ref(&self, alert: &EveAlert) -> RuleRef {
        RuleRef {
            source: self.source_of(alert).unwrap_or_else(|| "unknown".into()),
            sid: alert.sid,
            rev: alert.rev,
            msg: alert.msg.clone(),
            classtype: alert.category.clone(),
        }
    }

    /// Decision for one alert under `mode`. An alert with untrusted rule
    /// metadata ([`EveAlert::metadata_error`]) never blocks.
    pub fn decide(&self, mode: IdsMode, alert: &EveAlert) -> AlertDecision {
        if alert.metadata_error.is_some() {
            return AlertDecision::Alert;
        }
        match (mode, self.source_of(alert)) {
            (IdsMode::Ips, Some(src)) if self.is_drop(&src, alert.sid) => AlertDecision::Block,
            _ => AlertDecision::Alert,
        }
    }

    /// First alert that blocks under `mode`, if any.
    pub fn first_block<'a>(&self, mode: IdsMode, obs: &'a FlowObservation) -> Option<&'a EveAlert> {
        obs.alerts
            .iter()
            .find(|a| self.decide(mode, a) == AlertDecision::Block)
    }

    /// Final verdict of a flow once the response is complete.
    /// `ended` is false when the flow-end deadline passed.
    pub fn finalize(&self, mode: IdsMode, obs: &FlowObservation, ended: bool) -> FinalVerdict {
        if let Some(b) = self.first_block(mode, obs) {
            return FinalVerdict::Block(self.rule_ref(b));
        }
        if !ended {
            return FinalVerdict::ScanError(
                "payload inspection did not complete before the deadline".into(),
            );
        }
        FinalVerdict::Release
    }
}

/// Decision for a single alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertDecision {
    /// Report only.
    Alert,
    /// Block (approved drop in IPS mode).
    Block,
}

/// Final verdict of a transaction's payload inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalVerdict {
    /// Inspection complete, nothing blocking: release the tail.
    Release,
    /// Approved drop matched.
    Block(RuleRef),
    /// Inspection did not complete (deadline): `ScanError`.
    ScanError(String),
}

/// Tail-hold buffer (design 14.3 step 4).
#[derive(Debug)]
pub struct TailHold {
    window: usize,
    buf: BytesMut,
    released: u64,
}

impl TailHold {
    /// New buffer holding back the last `window` bytes.
    pub fn new(window: usize) -> Self {
        TailHold {
            window,
            buf: BytesMut::new(),
            released: 0,
        }
    }

    /// Adds data; returns the bytes that may be released now.
    pub fn push(&mut self, data: &[u8]) -> Bytes {
        self.buf.extend_from_slice(data);
        if self.buf.len() > self.window {
            let n = self.buf.len() - self.window;
            self.released += n as u64;
            self.buf.split_to(n).freeze()
        } else {
            Bytes::new()
        }
    }

    /// Releases everything held.
    pub fn drain(&mut self) -> Bytes {
        self.released += self.buf.len() as u64;
        self.buf.split().freeze()
    }

    /// Bytes currently held.
    pub fn held(&self) -> usize {
        self.buf.len()
    }

    /// Bytes released so far.
    pub fn released(&self) -> u64 {
        self.released
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(sid: u32, source: Option<&str>) -> EveAlert {
        EveAlert {
            flow_id: Some(1),
            src: "1.1.1.1:1".parse().unwrap(),
            dst: "2.2.2.2:2".parse().unwrap(),
            sid,
            rev: 2,
            msg: Some("m".into()),
            category: Some("c".into()),
            severity: 1,
            source: source.map(str::to_owned),
            metadata_error: None,
            timestamp: None,
        }
    }

    #[test]
    fn untrusted_metadata_never_drops() {
        let p: DropPolicy = serde_json::from_str::<DropPolicyFile>(
            r#"{"version":"p7","drop":[{"source":"et-open","sid":100}],"sid_sources":{"100":"et-open"}}"#,
        )
        .unwrap()
        .into();
        let mut a = alert(100, Some("et-open"));
        assert_eq!(p.decide(IdsMode::Ips, &a), AlertDecision::Block);
        a.metadata_error = Some("vop_source has 2 values".into());
        a.source = None;
        assert_eq!(
            p.decide(IdsMode::Ips, &a),
            AlertDecision::Alert,
            "sid map fallback must not drop either"
        );
    }

    fn policy() -> DropPolicy {
        let f: DropPolicyFile = serde_json::from_str(
            r#"{"version":"p7","drop":[{"source":"et-open","sid":100}],"sid_sources":{"100":"et-open","200":"et-open"}}"#,
        )
        .unwrap();
        f.into()
    }

    #[test]
    fn ids_alerts_ips_blocks_only_approved() {
        let p = policy();
        assert_eq!(p.version, "p7");
        assert_eq!(p.drop_count(), 1);
        assert_eq!(
            p.decide(IdsMode::Ids, &alert(100, None)),
            AlertDecision::Alert
        );
        assert_eq!(
            p.decide(IdsMode::Ips, &alert(100, None)),
            AlertDecision::Block
        );
        assert_eq!(
            p.decide(IdsMode::Ips, &alert(200, None)),
            AlertDecision::Alert
        );
        assert_eq!(
            p.decide(IdsMode::Ips, &alert(100, Some("abuse.ch"))),
            AlertDecision::Alert,
            "source must match"
        );
        assert_eq!(
            p.decide(IdsMode::Ips, &alert(300, None)),
            AlertDecision::Alert,
            "unknown source never drops"
        );
        assert_eq!(p.rule_ref(&alert(300, None)).source, "unknown");
        assert_eq!(p.rule_ref(&alert(100, Some("x"))).source, "x");
    }

    #[test]
    fn finalize_outcomes() {
        let p = policy();
        let mut obs = FlowObservation::default();
        assert_eq!(p.finalize(IdsMode::Ips, &obs, true), FinalVerdict::Release);
        assert!(matches!(
            p.finalize(IdsMode::Ips, &obs, false),
            FinalVerdict::ScanError(_)
        ));
        obs.alerts.push(alert(200, None));
        assert_eq!(p.finalize(IdsMode::Ips, &obs, true), FinalVerdict::Release);
        obs.alerts.push(alert(100, None));
        assert!(
            matches!(p.finalize(IdsMode::Ips, &obs, false), FinalVerdict::Block(r) if r.sid == 100)
        );
        assert_eq!(p.finalize(IdsMode::Ids, &obs, true), FinalVerdict::Release);
        assert_eq!(p.first_block(IdsMode::Ips, &obs).map(|a| a.sid), Some(100));
        assert_eq!(DropPolicy::default().drop_count(), 0);
        let back: DropPolicyFile =
            serde_json::from_str(&serde_json::to_string(&DropPolicyFile::default()).unwrap())
                .unwrap();
        assert_eq!(back, DropPolicyFile::default());
    }

    #[test]
    fn tail_hold_keeps_last_window() {
        let mut h = TailHold::new(4);
        assert!(h.push(b"ab").is_empty());
        assert_eq!(h.push(b"cdef").as_ref(), b"ab");
        assert_eq!(h.held(), 4);
        assert_eq!(h.push(b"g").as_ref(), b"c");
        assert_eq!(h.released(), 3);
        assert_eq!(h.drain().as_ref(), b"defg");
        assert_eq!(h.released(), 7);
        assert_eq!(h.held(), 0);
        let mut z = TailHold::new(0);
        assert_eq!(z.push(b"xy").as_ref(), b"xy");
    }
}
