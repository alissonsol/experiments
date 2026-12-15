//! Requirements: APP-002, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ea1f0d-d08f-4607-90d9-c05495448990
//!
//! Persistent admission state (design 4.3, 8): the single-use nonces of
//! accepted approval tokens (until they expire) and the fail-open policy
//! floor (newest accepted [`PolicyGrant`] revision), stored in
//! `privileged-state.json` (root, `0600`, atomic writes).
//!
//! The contract's [`ReplayGuard`] is not serializable, so the store keeps a
//! parallel nonce map and rebuilds the guard when loading. A state file
//! that exists but cannot be parsed is an error: the helper fails closed
//! rather than forgetting used tokens.
//!
//! [`PolicyGrant`]: vop_contracts::privileged::PolicyGrant

use crate::fsutil::{atomic_write, read_no_follow};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use vop_contracts::privileged::{
    AdmissionContext, AdmissionState, ApprovalKey, ApprovalPurpose, ApprovalToken, PrivErrorCode,
    PrivRequest, ReplayGuard,
};
use vop_domain::units::UtcTimestamp;

/// Current schema of the state file.
pub const STATE_SCHEMA: u32 = 1;

/// State file errors.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Read or write failure.
    #[error("admission state {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// The file is corrupt or has an unknown schema.
    #[error("admission state {path} is invalid: {reason}")]
    Invalid {
        /// Path.
        path: PathBuf,
        /// Reason.
        reason: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct PersistedAdmission {
    schema: u32,
    policy_floor: u64,
    /// nonce → expiry (ms since epoch).
    nonces: BTreeMap<String, i64>,
}

/// Admission state with persistence.
#[derive(Debug)]
pub struct AdmissionStore {
    path: PathBuf,
    persisted: PersistedAdmission,
    state: AdmissionState,
}

fn nonce_token(nonce: &str, expires_at: UtcTimestamp) -> ApprovalToken {
    ApprovalToken {
        purpose: ApprovalPurpose::PrivOp,
        op_hash: String::new(),
        nonce: nonce.to_owned(),
        expires_at,
        mac: String::new(),
    }
}

impl AdmissionStore {
    /// Loads the state at `path` (absent ⇒ empty), dropping nonces that
    /// expired before `now`.
    pub fn load(path: &Path, now: UtcTimestamp) -> Result<Self, StateError> {
        let persisted = match read_no_follow(path, 64 * 1024 * 1024) {
            Ok(bytes) => {
                let p: PersistedAdmission =
                    serde_json::from_slice(&bytes).map_err(|e| StateError::Invalid {
                        path: path.to_path_buf(),
                        reason: e.to_string(),
                    })?;
                if p.schema != STATE_SCHEMA {
                    return Err(StateError::Invalid {
                        path: path.to_path_buf(),
                        reason: format!("unknown schema {}", p.schema),
                    });
                }
                p
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PersistedAdmission {
                schema: STATE_SCHEMA,
                ..PersistedAdmission::default()
            },
            Err(source) => {
                return Err(StateError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let mut store = AdmissionStore {
            path: path.to_path_buf(),
            persisted,
            state: AdmissionState::default(),
        };
        store.rebuild(now);
        Ok(store)
    }

    fn rebuild(&mut self, now: UtcTimestamp) {
        let now_ms = now.as_millis();
        self.persisted.nonces.retain(|_, exp| *exp > now_ms);
        let mut guard = ReplayGuard::new();
        for (nonce, exp) in &self.persisted.nonces {
            // `record` only fails on duplicates or a full cache; the map has
            // unique keys and is bounded by the same limit.
            let _ = guard.record(&nonce_token(nonce, UtcTimestamp::from_millis(*exp)), now);
        }
        self.state = AdmissionState {
            replay: guard,
            policy_floor: self.persisted.policy_floor,
        };
    }

    /// Newest accepted fail-open grant revision.
    pub fn policy_floor(&self) -> u64 {
        self.state.policy_floor
    }

    /// Number of remembered (unexpired) nonces.
    pub fn nonce_count(&self) -> usize {
        self.persisted.nonces.len()
    }

    /// Runs the contract admission check ([`PrivRequest::authorize`]) and,
    /// on success, persists the new state before returning. A persistence
    /// failure denies the request (fail closed).
    pub fn authorize(
        &mut self,
        req: &PrivRequest,
        key: &ApprovalKey,
        now: UtcTimestamp,
        upgradable: &[String],
    ) -> Result<(), (PrivErrorCode, String)> {
        let mut ctx = AdmissionContext {
            key,
            now,
            upgradable,
            state: &mut self.state,
        };
        req.authorize(&mut ctx)?;
        let now_ms = now.as_millis();
        self.persisted.nonces.retain(|_, exp| *exp > now_ms);
        if let Some(t) = &req.approval {
            self.persisted
                .nonces
                .insert(t.nonce.clone(), t.expires_at.as_millis());
        }
        self.persisted.policy_floor = self.state.policy_floor;
        self.save().map_err(|e| {
            (
                PrivErrorCode::Internal,
                format!("cannot persist admission state: {e}"),
            )
        })
    }

    fn save(&self) -> Result<(), StateError> {
        let bytes =
            serde_json::to_vec_pretty(&self.persisted).map_err(|e| StateError::Invalid {
                path: self.path.clone(),
                reason: e.to_string(),
            })?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|source| StateError::Io {
                path: self.path.clone(),
                source,
            })?;
        }
        atomic_write(&self.path, &bytes, 0o600).map_err(|source| StateError::Io {
            path: self.path.clone(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::privileged::{PolicyGrant, PrivOp};

    fn key() -> ApprovalKey {
        ApprovalKey::new(vec![9; 32]).expect("key")
    }

    #[test]
    fn replay_survives_restart() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("s/state.json");
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let op = PrivOp::SetSysctl {
            key: "net.ipv4.ip_forward".into(),
            value: "1".into(),
        };
        let tok = ApprovalToken::issue_op(&key(), &op, now).expect("tok");
        let req = PrivRequest::new(op, Some(tok));
        let mut s = AdmissionStore::load(&p, now).expect("load");
        s.authorize(&req, &key(), now, &[]).expect("first");
        assert_eq!(s.nonce_count(), 1);
        let mut s2 = AdmissionStore::load(&p, now).expect("reload");
        let err = s2.authorize(&req, &key(), now, &[]).expect_err("replay");
        assert_eq!(err.0, PrivErrorCode::ApprovalInvalid);
        // after expiry the nonce is forgotten on load
        let later = now.plus_millis(10 * 60 * 1000);
        let s3 = AdmissionStore::load(&p, later).expect("later");
        assert_eq!(s3.nonce_count(), 0);
    }

    #[test]
    fn policy_floor_persisted() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("state.json");
        let now = UtcTimestamp::from_millis(1_800_000_000_000);
        let g7 = PolicyGrant::issue(&key(), 7, now).expect("g");
        let g5 = PolicyGrant::issue(&key(), 5, now).expect("g");
        let mut s = AdmissionStore::load(&p, now).expect("load");
        s.authorize(
            &PrivRequest::new(PrivOp::FallbackDeactivate, None).with_policy_grant(g7),
            &key(),
            now,
            &[],
        )
        .expect("grant");
        assert_eq!(s.policy_floor(), 7);
        let mut s2 = AdmissionStore::load(&p, now).expect("reload");
        assert_eq!(s2.policy_floor(), 7);
        assert!(
            s2.authorize(
                &PrivRequest::new(PrivOp::FallbackDeactivate, None).with_policy_grant(g5),
                &key(),
                now,
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn corrupt_or_unwritable_state() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("state.json");
        std::fs::write(&p, "{not json").expect("w");
        assert!(matches!(
            AdmissionStore::load(&p, UtcTimestamp::EPOCH),
            Err(StateError::Invalid { .. })
        ));
        std::fs::write(&p, r#"{"schema":99,"policy_floor":0,"nonces":{}}"#).expect("w");
        assert!(matches!(
            AdmissionStore::load(&p, UtcTimestamp::EPOCH),
            Err(StateError::Invalid { .. })
        ));
        assert!(matches!(
            AdmissionStore::load(d.path(), UtcTimestamp::EPOCH),
            Err(StateError::Io { .. })
        ));
        // a state path whose parent is a file cannot be written: denied
        let f = d.path().join("sub");
        let mut s =
            AdmissionStore::load(&f.join("state.json"), UtcTimestamp::EPOCH).expect("absent");
        std::fs::write(&f, "x").expect("w");
        let err = s
            .authorize(
                &PrivRequest::new(PrivOp::CaptureHostNetwork, None),
                &key(),
                UtcTimestamp::EPOCH,
                &[],
            )
            .expect_err("persist");
        assert_eq!(err.0, PrivErrorCode::Internal);
    }
}
