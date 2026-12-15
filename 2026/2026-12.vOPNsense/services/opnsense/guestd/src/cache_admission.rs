//! Requirements: CACHE-005, CACHE-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42da8baa-f485-4fd2-a888-5867c0b1c107
//!
//! Cache admission push (`POST /v1/cache/admission`, design 18.1): the
//! controller's capacity monitor (`vop_cache::capacity::AdmissionMonitor`)
//! sends `allow` or `stop` on every transition and on controller start.
//! Squid asks the external ACL helper `vop_admission`
//! (`store_miss deny !vop_admission`), which answers from the ACL snapshot
//! table [`ADMISSION_TABLE`]: `allow` sets it to `0.0.0.0/0` and `::/0`,
//! `stop` empties it. No Squid reconfigure is needed; the helper re-reads
//! the snapshot within a second and Squid's helper cache expires after
//! `ttl=5`. Hits keep being served in both states.
//!
//! The table is persisted like any other snapshot table (restored at guestd
//! start), and the last pushed state with its transition time is kept in
//! `<state_dir>/cache-admission.json`, so a repeated push reports
//! `changed: false` with the original transition time.

use crate::aclhelper::ADMISSION_TABLE;
use crate::aliases::PfTables;
use crate::apply::atomic_write;
use crate::error::GuestdError;
use ipnet::IpNet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vop_contracts::guest::{
    AliasUpdate, CacheAdmission, CacheAdmissionState, CacheAdmissionStatus,
};

/// Snapshot entries for a state: everything for `allow`, nothing for
/// `stop`.
pub fn admission_entries(state: CacheAdmissionState) -> Vec<IpNet> {
    match state {
        CacheAdmissionState::Allow => vec![
            IpNet::new_assert(Ipv4Addr::UNSPECIFIED.into(), 0),
            IpNet::new_assert(Ipv6Addr::UNSPECIFIED.into(), 0),
        ],
        CacheAdmissionState::Stop => Vec::new(),
    }
}

/// Cache admission service.
pub struct CacheAdmissionControl {
    tables: Arc<PfTables>,
    state_path: PathBuf,
    serial: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for CacheAdmissionControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheAdmissionControl")
            .field("state_path", &self.state_path)
            .finish()
    }
}

impl CacheAdmissionControl {
    /// Creates the service; the state file lives at `state_path`.
    pub fn new(tables: Arc<PfTables>, state_path: &Path) -> CacheAdmissionControl {
        CacheAdmissionControl {
            tables,
            state_path: state_path.to_path_buf(),
            serial: tokio::sync::Mutex::new(()),
        }
    }

    /// Last pushed state (`None` before the first push; an unreadable file
    /// counts as none, so the next push re-applies the table).
    pub fn last(&self) -> Option<CacheAdmission> {
        let bytes = std::fs::read(&self.state_path).ok()?;
        match serde_json::from_slice(&bytes) {
            Ok(a) => Some(a),
            Err(e) => {
                tracing::warn!(error = %e, "unreadable cache admission state ignored");
                None
            }
        }
    }

    /// Applies a pushed state.
    pub async fn set(&self, req: &CacheAdmission) -> Result<CacheAdmissionStatus, GuestdError> {
        let _guard = self.serial.lock().await;
        let prev = self.last();
        let changed = prev.is_none_or(|p| p.state != req.state);
        let since = match prev {
            Some(p) if !changed => p.since,
            _ => req.since,
        };
        // Always re-applied: the snapshot may have been lost (tmpfs) even
        // when the state is unchanged.
        let update = AliasUpdate {
            name: ADMISSION_TABLE.to_owned(),
            entries: admission_entries(req.state),
            persist: true,
            kill_removed_states: false,
        };
        self.tables.update(&update).await?;
        let record = CacheAdmission {
            state: req.state,
            since,
        };
        let json = serde_json::to_vec(&record)
            .map_err(|e| GuestdError::parse("cache admission state", e))?;
        if let Some(dir) = self.state_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| GuestdError::io(dir, e))?;
        }
        atomic_write(&self.state_path, &json, 0o600)?;
        if changed {
            tracing::info!(state = ?req.state, "cache admission changed");
        }
        Ok(CacheAdmissionStatus {
            state: req.state,
            since,
            changed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aclhelper::{AclHelper, AclSnapshot};
    use crate::configctl::{Allowlist, Configctl};
    use crate::sys::fake::{FakeClock, FakeHost, FakeRunner};
    use vop_domain::units::UtcTimestamp;

    fn service(dir: &Path) -> CacheAdmissionControl {
        let runner = Arc::new(FakeRunner::new());
        let cc = Arc::new(Configctl::new(
            runner.clone(),
            "/usr/local/sbin/configctl",
            dir,
            Allowlist::default(),
        ));
        let tables = Arc::new(PfTables::new(
            runner,
            "/sbin/pfctl",
            &dir.join("tables"),
            &dir.join("run/acl.json"),
            cc,
            Arc::new(FakeHost::default()),
            Arc::new(FakeClock::at(1)),
        ));
        CacheAdmissionControl::new(tables, &dir.join("db/cache-admission.json"))
    }

    fn push(state: CacheAdmissionState, since: i64) -> CacheAdmission {
        CacheAdmission {
            state,
            since: UtcTimestamp(since),
        }
    }

    #[tokio::test]
    async fn allow_and_stop_drive_the_helper() {
        let dir = tempfile::tempdir().expect("tmp");
        let s = service(dir.path());
        assert!(s.last().is_none());
        let mut helper =
            AclHelper::new("vop_admission", &dir.path().join("run/acl.json")).expect("helper");

        let r = s
            .set(&push(CacheAdmissionState::Allow, 10))
            .await
            .expect("allow");
        assert_eq!(
            r,
            CacheAdmissionStatus {
                state: CacheAdmissionState::Allow,
                since: UtcTimestamp(10),
                changed: true
            }
        );
        helper.invalidate();
        assert_eq!(helper.answer_line("0 192.168.1.20"), "0 OK");
        assert_eq!(helper.answer_line("1 fd00::20"), "1 OK");
        assert!(
            dir.path().join("tables/vop_admission.json").exists(),
            "persisted for restarts"
        );

        // Repeated push: unchanged, original transition time kept.
        let r = s
            .set(&push(CacheAdmissionState::Allow, 20))
            .await
            .expect("again");
        assert_eq!((r.changed, r.since), (false, UtcTimestamp(10)));

        let r = s
            .set(&push(CacheAdmissionState::Stop, 30))
            .await
            .expect("stop");
        assert_eq!(
            (r.state, r.changed, r.since),
            (CacheAdmissionState::Stop, true, UtcTimestamp(30))
        );
        helper.invalidate();
        assert_eq!(helper.answer_line("2 192.168.1.20"), "2 ERR");
        let snap: AclSnapshot =
            serde_json::from_slice(&std::fs::read(dir.path().join("run/acl.json")).expect("r"))
                .expect("json");
        assert_eq!(snap.tables[ADMISSION_TABLE], Vec::<IpNet>::new());
        assert_eq!(s.last(), Some(push(CacheAdmissionState::Stop, 30)));
        assert!(format!("{s:?}").contains("cache-admission"));
    }

    #[tokio::test]
    async fn corrupt_state_is_reapplied() {
        let dir = tempfile::tempdir().expect("tmp");
        let s = service(dir.path());
        std::fs::create_dir_all(dir.path().join("db")).expect("mk");
        std::fs::write(dir.path().join("db/cache-admission.json"), "garbage").expect("w");
        assert!(s.last().is_none());
        let r = s
            .set(&push(CacheAdmissionState::Stop, 5))
            .await
            .expect("stop");
        assert!(r.changed);
        assert_eq!(admission_entries(CacheAdmissionState::Allow).len(), 2);
        assert!(admission_entries(CacheAdmissionState::Stop).is_empty());
    }
}
