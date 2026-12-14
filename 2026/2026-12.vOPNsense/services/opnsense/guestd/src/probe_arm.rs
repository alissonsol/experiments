//! Requirements: CERT-004, PRX-007, PRX-003
//!
//! Enrollment probe arming (design 15.5). `POST /v1/probe/arm` records an
//! arm (nonce, client addresses, expiry) in the arm state file consumed by
//! `vop-icapd` (`/var/run/vopnsense/probe-arm.json`, [`ArmState`]) and
//! narrows interception for those clients by setting the pf table
//! `vop_probe_clients` to the union of every unexpired arm's addresses
//! (the rdr for that table only matches the probe address, so unrelated
//! traffic of a pending client stays direct). Arms expire automatically:
//! [`ProbeArming::expire_tick`] runs periodically and removes them from
//! both the file and the table. Re-arming a client replaces its previous
//! arm.

use crate::aliases::PfTables;
use crate::apply::atomic_write;
use crate::error::GuestdError;
use crate::sys::{Clock, HostOps};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vop_contracts::guest::ProbeArm;
use vop_domain::units::UtcTimestamp;

/// pf table of armed clients.
pub const PROBE_TABLE: &str = "vop_probe_clients";
/// Group of the `vop-icapd` process that must read the arm file: the
/// dedicated supplementary group of user `vopicap`, created by the
/// `vop_guestd` and `vop_icapd` rc.d scripts (its only member is
/// `vopicap`, unlike `squid`, so Squid cannot read arm nonces).
pub const ICAPD_GROUP: &str = "vopicap";
/// Arm file format version.
pub const ARM_FILE_VERSION: u32 = 1;

/// One active arm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmEntry {
    /// Controller arm nonce (32 lowercase hex).
    pub nonce: String,
    /// Client addresses.
    pub client_addrs: Vec<IpAddr>,
    /// Arm time.
    pub armed_at: UtcTimestamp,
    /// Expiry.
    pub expires_at: UtcTimestamp,
    /// CA generation for the probe leaf (`None` = active).
    pub ca_generation: Option<u32>,
}

/// Arm state file content (read by `vop-icapd`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArmState {
    /// Format version.
    pub version: u32,
    /// Active arms.
    pub arms: Vec<ArmEntry>,
}

impl ArmState {
    /// Adds an arm; addresses already armed move to the new arm.
    pub fn arm(&mut self, req: &ProbeArm, now: UtcTimestamp) -> ArmEntry {
        self.version = ARM_FILE_VERSION;
        for a in &mut self.arms {
            a.client_addrs.retain(|ip| !req.client_addrs.contains(ip));
        }
        self.arms.retain(|a| !a.client_addrs.is_empty() && a.nonce != req.nonce);
        let mut addrs = req.client_addrs.clone();
        addrs.sort();
        addrs.dedup();
        let entry = ArmEntry {
            nonce: req.nonce.clone(),
            client_addrs: addrs,
            armed_at: now,
            expires_at: now.plus_secs(i64::from(req.ttl_secs)),
            ca_generation: req.ca_generation,
        };
        self.arms.push(entry.clone());
        entry
    }

    /// Drops expired arms; returns true if anything changed.
    pub fn expire(&mut self, now: UtcTimestamp) -> bool {
        let before = self.arms.len();
        self.arms.retain(|a| a.expires_at > now);
        before != self.arms.len()
    }

    /// Table entries for `vop_probe_clients`.
    pub fn table_entries(&self) -> Vec<IpNet> {
        let mut v: Vec<IpNet> = self.arms.iter().flat_map(|a| a.client_addrs.iter().map(|ip| IpNet::from(*ip))).collect();
        v.sort();
        v.dedup();
        v
    }

    /// The active arm for a client address.
    pub fn active_for(&self, ip: IpAddr, now: UtcTimestamp) -> Option<&ArmEntry> {
        self.arms.iter().find(|a| a.expires_at > now && a.client_addrs.contains(&ip))
    }
}

/// Response of `POST /v1/probe/arm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeArmed {
    /// Expiry.
    pub expires_at: UtcTimestamp,
    /// Addresses now in `vop_probe_clients`.
    pub table_entries: usize,
}

/// Probe arming service.
pub struct ProbeArming {
    path: PathBuf,
    state: tokio::sync::Mutex<ArmState>,
    tables: Arc<PfTables>,
    host: Arc<dyn HostOps>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for ProbeArming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeArming").field("path", &self.path).finish()
    }
}

impl ProbeArming {
    /// Creates the service, starting from an empty state (a restart
    /// disarms every probe; the controller re-arms on demand).
    pub fn new(path: &Path, tables: Arc<PfTables>, host: Arc<dyn HostOps>, clock: Arc<dyn Clock>) -> ProbeArming {
        ProbeArming {
            path: path.to_path_buf(),
            state: tokio::sync::Mutex::new(ArmState { version: ARM_FILE_VERSION, arms: Vec::new() }),
            tables,
            host,
            clock,
        }
    }

    async fn publish(&self, state: &ArmState) -> Result<(), GuestdError> {
        let json = serde_json::to_vec_pretty(state).map_err(|e| GuestdError::parse("arm state", e))?;
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| GuestdError::io(dir, e))?;
        }
        atomic_write(&self.path, &json, 0o640)?;
        // Without the group, icapd cannot read the file and every probe
        // would fail as not_armed; surface that at arm time instead.
        self.host.chown(&self.path, None, Some(ICAPD_GROUP)).map_err(|e| {
            GuestdError::Unavailable(format!("probe arm file not readable by vop-icapd ({ICAPD_GROUP}): {e}"))
        })?;
        self.tables.set_transient(PROBE_TABLE, &state.table_entries()).await
    }

    /// Arms a probe.
    pub async fn arm(&self, req: &ProbeArm) -> Result<ProbeArmed, GuestdError> {
        req.validate()?;
        let now = self.clock.now();
        let mut st = self.state.lock().await;
        st.expire(now);
        let entry = st.arm(req, now);
        self.publish(&st).await?;
        tracing::info!(clients = entry.client_addrs.len(), expires_at = %entry.expires_at, "enrollment probe armed");
        Ok(ProbeArmed { expires_at: entry.expires_at, table_entries: st.table_entries().len() })
    }

    /// Clears every arm at start so the file and table are consistent.
    pub async fn reset(&self) -> Result<(), GuestdError> {
        let st = self.state.lock().await;
        self.publish(&st).await
    }

    /// Expires arms; returns true if the file/table changed.
    pub async fn expire_tick(&self) -> Result<bool, GuestdError> {
        let now = self.clock.now();
        let mut st = self.state.lock().await;
        if !st.expire(now) {
            return Ok(false);
        }
        self.publish(&st).await?;
        Ok(true)
    }

    /// Current state.
    pub async fn state(&self) -> ArmState {
        self.state.lock().await.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configctl::{Allowlist, Configctl};
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeHost, FakeRunner};

    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    fn arm_req(addrs: &[&str], nonce: &str, ttl: u32) -> ProbeArm {
        ProbeArm {
            client_addrs: addrs.iter().map(|a| a.parse().expect("ip")).collect(),
            nonce: nonce.into(),
            ttl_secs: ttl,
            ca_generation: Some(1),
        }
    }

    #[test]
    fn state_machine() {
        let mut s = ArmState::default();
        let e = s.arm(&arm_req(&["192.168.1.10", "fd00::10", "192.168.1.10"], NONCE, 900), UtcTimestamp(0));
        assert_eq!(e.client_addrs.len(), 2);
        assert_eq!(e.expires_at, UtcTimestamp(900_000));
        let other = "fedcba9876543210fedcba9876543210";
        s.arm(&arm_req(&["192.168.1.10", "192.168.1.20"], other, 60), UtcTimestamp(1000));
        assert_eq!(s.arms.len(), 2);
        assert_eq!(s.arms[0].client_addrs, vec!["fd00::10".parse::<IpAddr>().expect("ip")]);
        assert_eq!(s.table_entries().len(), 3);
        let ip: IpAddr = "192.168.1.10".parse().expect("ip");
        assert_eq!(s.active_for(ip, UtcTimestamp(2000)).map(|a| a.nonce.as_str()), Some(other));
        assert!(s.active_for(ip, UtcTimestamp(61_000)).is_none());
        assert!(!s.expire(UtcTimestamp(10_000)));
        assert!(s.expire(UtcTimestamp(61_000)));
        assert_eq!(s.arms.len(), 1);
        // Re-arming the same nonce replaces it.
        s.arm(&arm_req(&["fd00::10"], NONCE, 10), UtcTimestamp(0));
        assert_eq!(s.arms.len(), 1);
    }

    #[tokio::test]
    async fn arming_writes_file_and_table_and_expires() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/sbin/pfctl"], CmdOutput::ok(""));
        let cc = Arc::new(Configctl::new(runner.clone(), "/usr/local/sbin/configctl", dir.path(), Allowlist::default()));
        let clock = Arc::new(FakeClock::at(1_000_000));
        let host = Arc::new(FakeHost::default());
        let tables = Arc::new(PfTables::new(
            runner.clone(),
            "/sbin/pfctl",
            &dir.path().join("tables"),
            &dir.path().join("acl.json"),
            cc,
            host.clone(),
            clock.clone(),
        ));
        let p = ProbeArming::new(&dir.path().join("run/probe-arm.json"), tables.clone(), host.clone(), clock.clone());
        p.reset().await.expect("reset");
        let r = p.arm(&arm_req(&["192.168.1.10"], NONCE, 60)).await.expect("arm");
        assert_eq!(r.table_entries, 1);
        assert_eq!(r.expires_at, UtcTimestamp(1_060_000));
        let file: ArmState = serde_json::from_slice(&std::fs::read(dir.path().join("run/probe-arm.json")).expect("r")).expect("json");
        assert_eq!(file.arms[0].nonce, NONCE);
        let last = runner.calls().into_iter().rev().find(|c| c.args.contains(&"replace".to_owned())).expect("replace");
        assert!(last.args.contains(&PROBE_TABLE.to_owned()));
        assert_eq!(last.stdin.as_deref(), Some(&b"192.168.1.10\n"[..]));
        assert!(!p.expire_tick().await.expect("tick"));
        clock.advance_secs(61);
        assert!(p.expire_tick().await.expect("tick"));
        assert!(p.state().await.arms.is_empty());
        let last = runner.calls().into_iter().rev().find(|c| c.args.contains(&"replace".to_owned())).expect("replace");
        assert_eq!(last.stdin.as_deref(), Some(&b""[..]));
        assert!(p.arm(&arm_req(&[], NONCE, 60)).await.is_err());
        assert!(host.chowns().iter().any(|c| c.2.as_deref() == Some("vopicap")));
        assert!(format!("{p:?}").contains("probe-arm"));
        assert_eq!(tables.known(PROBE_TABLE).await, Some(vec![]));
        host.forget_principal(ICAPD_GROUP);
        let e = p.arm(&arm_req(&["192.168.1.11"], NONCE, 60)).await.expect_err("no group");
        assert!(e.to_string().contains(ICAPD_GROUP), "{e}");
    }
}
