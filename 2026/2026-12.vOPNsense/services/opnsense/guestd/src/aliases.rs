//! Requirements: PRX-003, PRX-007, FAIL-002, FAIL-003, CERT-004, CACHE-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42179d0f-c3da-4f64-9dd0-ad93ad343c1e
//!
//! Live pf table management (design 11.4 "aliases that change often",
//! 13.2, 15.3–15.5):
//!
//! * `pfctl -t <table> -T replace -f -` with the entries on stdin;
//! * `pfctl -t <table> -T show` to compute removed/added entries;
//! * `pfctl -k <addr>` to kill states of removed entries
//!   (`kill_removed_states`) and, for the fail-closed tables
//!   `vop_inspect_down4/6`, of added entries (design 13.2);
//! * persistence: the table content is saved under
//!   `<state_dir>/tables/<name>.json` and restored at start; OPNsense's
//!   `configctl filter refresh_aliases` is run when available so the
//!   `external` aliases survive a filter reload;
//! * every change rewrites the Squid ACL snapshot
//!   ([`crate::aclhelper::AclSnapshot`]). `vop_admission` exists only in the
//!   snapshot.

use crate::aclhelper::{ACL_ONLY_TABLES, AclSnapshot, SNAPSHOT_VERSION};
use crate::apply::atomic_write;
use crate::configctl::Configctl;
use crate::error::GuestdError;
use crate::sys::{Clock, Cmd, CommandRunner, HostOps};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::guest::{
    AliasUpdate, ConfigctlAction, PfKillStates, PfKillStatesResult, validate_alias_name,
};

/// Tables whose added entries get their states killed (fail-closed). The
/// literals equal `vop_contracts::names::VOP_INSPECT_DOWN4/6` (checked by a
/// test here) and are cross-checked verbatim by `vop-recovery`.
pub const KILL_ON_ADD: [&str; 2] = ["vop_inspect_down4", "vop_inspect_down6"];
/// Timeout of pfctl calls.
pub const PFCTL_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum entries per table update.
pub const MAX_ENTRIES: usize = 65_536;

/// Result of a table update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasApplied {
    /// Table.
    pub name: String,
    /// Entries now in the table.
    pub entries: usize,
    /// Entries added.
    pub added: Vec<IpNet>,
    /// Entries removed.
    pub removed: Vec<IpNet>,
    /// States killed.
    pub killed_states: u64,
    /// Persisted for restart and filter reloads.
    pub persisted: bool,
}

/// Parses `pfctl -T show` output.
pub fn parse_table_show(text: &str) -> Vec<IpNet> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim().trim_start_matches('!').trim();
            t.parse::<IpNet>()
                .ok()
                .or_else(|| t.parse::<std::net::IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

/// Parses the state count of `pfctl -k` (`killed N states ...`).
pub fn parse_killed(text: &str) -> u64 {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            (it.next() == Some("killed"))
                .then(|| it.next()?.parse::<u64>().ok())
                .flatten()
        })
        .sum()
}

/// Normalizes entries (host routes for single addresses, sorted, unique).
pub fn normalize(entries: &[IpNet]) -> Vec<IpNet> {
    let set: BTreeSet<IpNet> = entries.iter().map(IpNet::trunc).collect();
    set.into_iter().collect()
}

fn pf_entry(n: &IpNet) -> String {
    if n.prefix_len() == n.max_prefix_len() {
        n.addr().to_string()
    } else {
        n.to_string()
    }
}

/// pf table manager.
pub struct PfTables {
    runner: Arc<dyn CommandRunner>,
    pfctl: String,
    tables_dir: PathBuf,
    snapshot_path: PathBuf,
    configctl: Arc<Configctl>,
    host: Arc<dyn HostOps>,
    clock: Arc<dyn Clock>,
    current: tokio::sync::Mutex<BTreeMap<String, Vec<IpNet>>>,
}

impl std::fmt::Debug for PfTables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PfTables")
            .field("pfctl", &self.pfctl)
            .finish()
    }
}

impl PfTables {
    /// Creates the manager.
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        pfctl: &str,
        tables_dir: &Path,
        snapshot_path: &Path,
        configctl: Arc<Configctl>,
        host: Arc<dyn HostOps>,
        clock: Arc<dyn Clock>,
    ) -> PfTables {
        PfTables {
            runner,
            pfctl: pfctl.to_owned(),
            tables_dir: tables_dir.to_path_buf(),
            snapshot_path: snapshot_path.to_path_buf(),
            configctl,
            host,
            clock,
            current: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    async fn pfctl(
        &self,
        args: &[&str],
        stdin: Option<Vec<u8>>,
    ) -> Result<crate::sys::CmdOutput, GuestdError> {
        let mut cmd = Cmd::new(&self.pfctl, args)?.with_timeout(PFCTL_TIMEOUT);
        if let Some(s) = stdin {
            cmd = cmd.with_stdin(s);
        }
        Ok(self.runner.run(&cmd).await?)
    }

    /// Current pf table content (empty if the table does not exist).
    pub async fn show(&self, table: &str) -> Result<Vec<IpNet>, GuestdError> {
        validate_alias_name(table)?;
        let out = self.pfctl(&["-t", table, "-T", "show"], None).await?;
        if !out.success() {
            if out.stderr.contains("does not exist") {
                return Ok(Vec::new());
            }
            return Err(GuestdError::Command {
                program: format!("pfctl -t {table} -T show"),
                detail: out.detail(),
            });
        }
        Ok(normalize(&parse_table_show(&out.stdout)))
    }

    /// Replaces the pf table content.
    pub async fn replace(&self, table: &str, entries: &[IpNet]) -> Result<(), GuestdError> {
        validate_alias_name(table)?;
        let body: String = entries
            .iter()
            .map(|e| format!("{}\n", pf_entry(e)))
            .collect();
        let out = self
            .pfctl(
                &["-t", table, "-T", "replace", "-f", "-"],
                Some(body.into_bytes()),
            )
            .await?;
        if !out.success() {
            return Err(GuestdError::Command {
                program: format!("pfctl -t {table} -T replace"),
                detail: out.detail(),
            });
        }
        Ok(())
    }

    /// Kills states originating from each entry; returns the count.
    pub async fn kill_states(&self, entries: &[IpNet]) -> u64 {
        let mut total = 0;
        for e in entries {
            let target = pf_entry(e);
            match self.pfctl(&["-k", &target], None).await {
                Ok(out) => total += parse_killed(&format!("{}\n{}", out.stdout, out.stderr)),
                Err(err) => tracing::warn!(entry = %target, error = %err, "pfctl -k failed"),
            }
        }
        total
    }

    /// `POST /v1/pf/kill-states`: kills the states of every source in
    /// `req.addrs` (`pfctl -k <entry>` each, fixed argv). Every entry is
    /// attempted; any `pfctl` failure makes the request fail after the
    /// others ran, so the controller can retry.
    pub async fn kill_states_checked(
        &self,
        req: &PfKillStates,
    ) -> Result<PfKillStatesResult, GuestdError> {
        req.validate()?;
        let mut killed = 0;
        let mut failures = Vec::new();
        for e in &req.addrs {
            let target = pf_entry(e);
            match self.pfctl(&["-k", &target], None).await {
                Ok(out) if out.success() => {
                    killed += parse_killed(&format!("{}\n{}", out.stdout, out.stderr))
                }
                Ok(out) => failures.push(format!("{target}: {}", out.detail())),
                Err(err) => failures.push(format!("{target}: {err}")),
            }
        }
        tracing::info!(
            entries = req.addrs.len(),
            killed,
            failed = failures.len(),
            "pf states killed"
        );
        if failures.is_empty() {
            Ok(PfKillStatesResult { killed })
        } else {
            Err(GuestdError::Command {
                program: "pfctl -k".into(),
                detail: failures.join("; "),
            })
        }
    }

    fn persist_path(&self, table: &str) -> PathBuf {
        self.tables_dir.join(format!("{table}.json"))
    }

    fn persist(&self, table: &str, entries: &[IpNet]) -> Result<(), GuestdError> {
        std::fs::create_dir_all(&self.tables_dir)
            .map_err(|e| GuestdError::io(&self.tables_dir, e))?;
        let json = serde_json::to_vec(entries).map_err(|e| GuestdError::parse("table", e))?;
        atomic_write(&self.persist_path(table), &json, 0o600)
    }

    async fn write_snapshot(
        &self,
        tables: &BTreeMap<String, Vec<IpNet>>,
    ) -> Result<(), GuestdError> {
        let snap = AclSnapshot {
            version: SNAPSHOT_VERSION,
            generated_at: self.clock.now(),
            tables: tables.clone(),
        };
        let json = serde_json::to_vec(&snap).map_err(|e| GuestdError::parse("snapshot", e))?;
        if let Some(dir) = self.snapshot_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| GuestdError::io(dir, e))?;
        }
        atomic_write(&self.snapshot_path, &json, 0o640)?;
        if let Err(e) = self.host.chown(&self.snapshot_path, None, Some("squid")) {
            tracing::warn!(error = %e, "cannot give the squid group access to the ACL snapshot");
        }
        Ok(())
    }

    /// Applies an alias update (`PUT /v1/aliases/{name}`).
    pub async fn update(&self, u: &AliasUpdate) -> Result<AliasApplied, GuestdError> {
        u.validate()?;
        if u.entries.len() > MAX_ENTRIES {
            return Err(GuestdError::BadRequest(format!(
                "more than {MAX_ENTRIES} entries"
            )));
        }
        let new = normalize(&u.entries);
        let acl_only = ACL_ONLY_TABLES.contains(&u.name.as_str());
        let mut current = self.current.lock().await;
        let old = if acl_only {
            current.get(&u.name).cloned().unwrap_or_default()
        } else {
            self.show(&u.name).await?
        };
        let old_set: BTreeSet<&IpNet> = old.iter().collect();
        let new_set: BTreeSet<&IpNet> = new.iter().collect();
        let added: Vec<IpNet> = new_set.difference(&old_set).map(|n| **n).collect();
        let removed: Vec<IpNet> = old_set.difference(&new_set).map(|n| **n).collect();
        let mut killed = 0;
        if !acl_only {
            self.replace(&u.name, &new).await?;
            if u.kill_removed_states {
                killed += self.kill_states(&removed).await;
            }
            if KILL_ON_ADD.contains(&u.name.as_str()) {
                killed += self.kill_states(&added).await;
            }
        }
        current.insert(u.name.clone(), new.clone());
        self.write_snapshot(&current).await?;
        let mut persisted = false;
        if u.persist {
            self.persist(&u.name, &new)?;
            persisted = true;
            let refresh = ConfigctlAction::new("filter", "refresh_aliases", &[]);
            if !acl_only
                && self.configctl.has("filter", &["refresh_aliases"])
                && let Err(e) = self.configctl.run(&refresh).await
            {
                tracing::warn!(error = %e, "configctl filter refresh_aliases failed");
            }
        } else if let Err(e) = std::fs::remove_file(self.persist_path(&u.name))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(GuestdError::io(&self.persist_path(&u.name), e));
        }
        tracing::info!(table = %u.name, entries = new.len(), added = added.len(), removed = removed.len(), killed, "pf table updated");
        Ok(AliasApplied {
            name: u.name.clone(),
            entries: new.len(),
            added,
            removed,
            killed_states: killed,
            persisted,
        })
    }

    /// Replaces a table without persistence or state kills (probe arming).
    pub async fn set_transient(&self, name: &str, entries: &[IpNet]) -> Result<(), GuestdError> {
        let new = normalize(entries);
        let mut current = self.current.lock().await;
        self.replace(name, &new).await?;
        current.insert(name.to_owned(), new);
        self.write_snapshot(&current).await
    }

    /// Restores persisted tables at start; returns the restored names.
    pub async fn restore_persisted(&self) -> Result<Vec<String>, GuestdError> {
        let rd = match std::fs::read_dir(&self.tables_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(GuestdError::io(&self.tables_dir, e)),
        };
        let mut names: Vec<(String, PathBuf)> = rd
            .filter_map(Result::ok)
            .filter_map(|e| {
                let p = e.path();
                let n = p.file_name()?.to_str()?.strip_suffix(".json")?.to_owned();
                validate_alias_name(&n).ok().map(|_| (n, p))
            })
            .collect();
        names.sort();
        let mut current = self.current.lock().await;
        let mut restored = Vec::new();
        for (name, path) in names {
            let entries: Vec<IpNet> = match std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
            {
                Some(v) => v,
                None => {
                    tracing::warn!(table = %name, "unreadable persisted table skipped");
                    continue;
                }
            };
            if !ACL_ONLY_TABLES.contains(&name.as_str()) {
                self.replace(&name, &entries).await?;
            }
            current.insert(name.clone(), normalize(&entries));
            restored.push(name);
        }
        self.write_snapshot(&current).await?;
        Ok(restored)
    }

    /// Last known content of a table managed by guestd.
    pub async fn known(&self, name: &str) -> Option<Vec<IpNet>> {
        self.current.lock().await.get(name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configctl::Allowlist;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeHost, FakeRunner};

    const PF: &str = "/sbin/pfctl";
    const CC: &str = "/usr/local/sbin/configctl";

    struct Env {
        dir: tempfile::TempDir,
        runner: Arc<FakeRunner>,
        host: Arc<FakeHost>,
        t: PfTables,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        let mut al = Allowlist::default();
        al.parse_file("filter", "[refresh_aliases]\ntype:script\n");
        let cc = Arc::new(Configctl::new(runner.clone(), CC, dir.path(), al));
        let host = Arc::new(FakeHost::default());
        let t = PfTables::new(
            runner.clone(),
            PF,
            &dir.path().join("tables"),
            &dir.path().join("run/acl.json"),
            cc,
            host.clone(),
            Arc::new(FakeClock::at(5)),
        );
        Env {
            dir,
            runner,
            host,
            t,
        }
    }

    fn net(s: &str) -> IpNet {
        s.parse().expect("net")
    }

    fn snapshot(e: &Env) -> AclSnapshot {
        serde_json::from_slice(&std::fs::read(e.dir.path().join("run/acl.json")).expect("snap"))
            .expect("json")
    }

    #[test]
    fn parsers() {
        assert_eq!(
            parse_table_show(
                "   192.168.1.10\n   10.0.0.0/8\n   fd00::1\n  !10.1.1.1\nNo ALTQ support\n"
            ),
            vec![
                net("192.168.1.10/32"),
                net("10.0.0.0/8"),
                net("fd00::1/128"),
                net("10.1.1.1/32")
            ]
        );
        assert_eq!(
            parse_killed("killed 3 states from 1 sources and 0 destinations\nkilled 2 states\nx"),
            5
        );
        assert_eq!(
            normalize(&[net("10.0.0.5/8"), net("10.0.0.0/8")]),
            vec![net("10.0.0.0/8")]
        );
        assert_eq!(pf_entry(&net("10.0.0.1/32")), "10.0.0.1");
        assert_eq!(pf_entry(&net("10.0.0.0/8")), "10.0.0.0/8");
    }

    #[tokio::test]
    async fn update_replaces_kills_persists_and_snapshots() {
        let e = env();
        e.runner.on(
            &[PF, "-t", "vop_enrolled4", "-T", "show"],
            CmdOutput::ok("   192.168.1.10\n   192.168.1.11\n"),
        );
        e.runner.on(
            &[PF, "-t", "vop_enrolled4", "-T", "replace"],
            CmdOutput::ok(""),
        );
        e.runner.on(
            &[PF, "-k"],
            CmdOutput {
                status: Some(0),
                stdout: String::new(),
                stderr: "killed 4 states from 1 sources and 0 destinations\n".into(),
            },
        );
        e.runner
            .on(&[CC, "filter", "refresh_aliases"], CmdOutput::ok("OK"));
        let u = AliasUpdate {
            name: "vop_enrolled4".into(),
            entries: vec![net("192.168.1.11/32"), net("192.168.1.12/32")],
            persist: true,
            kill_removed_states: true,
        };
        let r = e.t.update(&u).await.expect("update");
        assert_eq!(r.added, vec![net("192.168.1.12/32")]);
        assert_eq!(r.removed, vec![net("192.168.1.10/32")]);
        assert_eq!(r.killed_states, 4);
        assert!(r.persisted);
        let calls = e.runner.calls();
        let replace = calls
            .iter()
            .find(|c| c.args.contains(&"replace".to_owned()))
            .expect("replace");
        assert_eq!(
            replace.args,
            vec!["-t", "vop_enrolled4", "-T", "replace", "-f", "-"]
        );
        assert_eq!(
            replace.stdin.as_deref(),
            Some(&b"192.168.1.11\n192.168.1.12\n"[..])
        );
        assert!(
            e.runner
                .call_lines()
                .contains(&format!("{PF} -k 192.168.1.10"))
        );
        assert!(
            e.runner
                .call_lines()
                .contains(&format!("{CC} filter refresh_aliases"))
        );
        let snap = snapshot(&e);
        assert_eq!(snap.tables["vop_enrolled4"].len(), 2);
        assert_eq!(e.host.chowns().len(), 1);
        assert!(e.dir.path().join("tables/vop_enrolled4.json").exists());
        assert_eq!(e.t.known("vop_enrolled4").await.map(|v| v.len()), Some(2));
        // Not persisting removes the saved copy.
        let r =
            e.t.update(&AliasUpdate {
                persist: false,
                ..u.clone()
            })
            .await
            .expect("update");
        assert!(!r.persisted);
        assert!(!e.dir.path().join("tables/vop_enrolled4.json").exists());
    }

    #[tokio::test]
    async fn inspect_down_kills_added_and_admission_is_snapshot_only() {
        let e = env();
        e.runner.on(
            &[PF, "-t", "vop_inspect_down4", "-T", "show"],
            CmdOutput::failed(1, "pfctl: Table does not exist.\n"),
        );
        e.runner.on(
            &[PF, "-t", "vop_inspect_down4", "-T", "replace"],
            CmdOutput::ok(""),
        );
        e.runner.on(
            &[PF, "-k"],
            CmdOutput::ok("killed 1 states from 1 sources and 0 destinations\n"),
        );
        let r =
            e.t.update(&AliasUpdate {
                name: "vop_inspect_down4".into(),
                entries: vec![net("192.168.1.10/32")],
                persist: false,
                kill_removed_states: false,
            })
            .await
            .expect("update");
        assert_eq!(r.killed_states, 1);
        e.runner.clear_calls();
        let r =
            e.t.update(&AliasUpdate {
                name: "vop_admission".into(),
                entries: vec![net("0.0.0.0/0"), net("::/0")],
                persist: true,
                kill_removed_states: true,
            })
            .await
            .expect("admission");
        assert_eq!(r.entries, 2);
        assert!(
            e.runner.calls().is_empty(),
            "no pfctl or configctl for snapshot-only tables"
        );
        assert_eq!(snapshot(&e).tables["vop_admission"].len(), 2);
    }

    #[tokio::test]
    async fn errors_and_restore() {
        let e = env();
        assert!(matches!(
            e.t.update(&AliasUpdate {
                name: "bad".into(),
                entries: vec![],
                persist: false,
                kill_removed_states: false
            })
            .await,
            Err(GuestdError::Contract(_))
        ));
        e.runner.on(
            &[PF, "-t", "vop_x", "-T", "show"],
            CmdOutput::failed(1, "pfctl: permission denied"),
        );
        assert!(matches!(
            e.t.show("vop_x").await,
            Err(GuestdError::Command { .. })
        ));
        e.runner
            .on(&[PF, "-t", "vop_x", "-T", "show"], CmdOutput::ok(""));
        e.runner.on(
            &[PF, "-t", "vop_x", "-T", "replace"],
            CmdOutput::failed(1, "no"),
        );
        assert!(matches!(
            e.t.update(&AliasUpdate {
                name: "vop_x".into(),
                entries: vec![],
                persist: false,
                kill_removed_states: false
            })
            .await,
            Err(GuestdError::Command { .. })
        ));
        let too_many = AliasUpdate {
            name: "vop_x".into(),
            entries: vec![net("10.0.0.1/32"); MAX_ENTRIES + 1],
            persist: false,
            kill_removed_states: false,
        };
        assert!(matches!(
            e.t.update(&too_many).await,
            Err(GuestdError::BadRequest(_))
        ));
        // pfctl -k failing is logged, not fatal.
        assert_eq!(e.t.kill_states(&[net("10.0.0.1/32")]).await, 0);

        // Restore from persisted files.
        assert!(e.t.restore_persisted().await.expect("none").is_empty());
        let tables = e.dir.path().join("tables");
        std::fs::create_dir_all(&tables).expect("mk");
        std::fs::write(tables.join("vop_enrolled6.json"), r#"["fd00::5/128"]"#).expect("w");
        std::fs::write(tables.join("vop_admission.json"), r#"["0.0.0.0/0"]"#).expect("w");
        std::fs::write(tables.join("vop_broken.json"), "nope").expect("w");
        std::fs::write(tables.join("Invalid.json"), "[]").expect("w");
        e.runner.on(
            &[PF, "-t", "vop_enrolled6", "-T", "replace"],
            CmdOutput::ok(""),
        );
        let r = e.t.restore_persisted().await.expect("restore");
        assert_eq!(r, vec!["vop_admission", "vop_enrolled6"]);
        assert_eq!(snapshot(&e).tables.len(), 2);
        e.runner.on(
            &[PF, "-t", "vop_probe_clients", "-T", "replace"],
            CmdOutput::ok(""),
        );
        e.t.set_transient("vop_probe_clients", &[net("192.168.1.9/32")])
            .await
            .expect("transient");
        assert_eq!(snapshot(&e).tables.len(), 3);
        assert!(format!("{:?}", e.t).contains("pfctl"));
    }

    #[tokio::test]
    async fn kill_states_endpoint() {
        assert_eq!(
            KILL_ON_ADD,
            [
                vop_contracts::names::VOP_INSPECT_DOWN4,
                vop_contracts::names::VOP_INSPECT_DOWN6
            ]
        );
        let e = env();
        e.runner.on(
            &[PF, "-k"],
            CmdOutput::ok("killed 2 states from 1 sources and 0 destinations\n"),
        );
        let req = PfKillStates {
            addrs: vec![
                net("192.168.1.10/32"),
                net("10.20.0.0/16"),
                net("fd00:1::/64"),
            ],
        };
        let r = e.t.kill_states_checked(&req).await.expect("kill");
        assert_eq!(r.killed, 6);
        let lines = e.runner.call_lines();
        for want in ["-k 192.168.1.10", "-k 10.20.0.0/16", "-k fd00:1::/64"] {
            assert!(lines.contains(&format!("{PF} {want}")), "{want}: {lines:?}");
        }
        // Validation happens before any pfctl call.
        e.runner.clear_calls();
        let all = PfKillStates {
            addrs: vec![net("0.0.0.0/0")],
        };
        assert!(matches!(
            e.t.kill_states_checked(&all).await,
            Err(GuestdError::Contract(_))
        ));
        assert!(e.runner.calls().is_empty());
        // One failing entry fails the request after every entry ran.
        e.runner.on(
            &[PF, "-k", "10.20.0.0/16"],
            CmdOutput::failed(1, "pfctl: invalid address"),
        );
        let err = e.t.kill_states_checked(&req).await.expect_err("failure");
        assert!(err.to_string().contains("10.20.0.0/16"), "{err}");
        assert_eq!(e.runner.calls().len(), 3);
    }
}
