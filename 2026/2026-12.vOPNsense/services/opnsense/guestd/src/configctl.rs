//! Requirements: PRE-003, REQ-005, UPD-004
//!
//! `configctl` allowlist and execution (design 11.4, FG-08). The allowed
//! actions are read at runtime from configd's
//! `/usr/local/opnsense/service/conf/actions.d/actions_<service>.conf`
//! files: each `[section]` is an action whose dots separate command words
//! (`[list.states]` = `configctl filter list states`), and `parameters`
//! gives how many `%s` arguments it takes. Any action absent from that list
//! is refused before anything runs and reported as a compatibility conflict
//! (REQ-005). Commands run with a fixed argv; every token is validated by
//! the contract ([`ConfigctlAction::validate`]).

use crate::error::GuestdError;
use crate::sys::{Cmd, CmdOutput, CommandRunner};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use vop_contracts::guest::{ConfigctlAction, ReloadResult};

/// Timeout of a single `configctl` call (reconfigure actions can be slow).
pub const CONFIGCTL_TIMEOUT: Duration = Duration::from_secs(300);

/// One action defined in `actions.d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionDef {
    /// Service (from the file name).
    pub service: String,
    /// Command words (section name split at dots).
    pub words: Vec<String>,
    /// Number of `%s` parameters.
    pub params: usize,
    /// `type:` (script, script_output, inline, ...).
    pub kind: String,
}

/// The set of actions available on this OPNsense release.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allowlist {
    actions: BTreeMap<(String, Vec<String>), ActionDef>,
}

impl Allowlist {
    /// Parses one `actions_<service>.conf` file.
    pub fn parse_file(&mut self, service: &str, text: &str) {
        let mut current: Option<ActionDef> = None;
        let flush = |cur: Option<ActionDef>,
                     map: &mut BTreeMap<(String, Vec<String>), ActionDef>| {
            if let Some(d) = cur {
                map.insert((d.service.clone(), d.words.clone()), d);
            }
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                flush(current.take(), &mut self.actions);
                let words: Vec<String> = name.split('.').map(|w| w.trim().to_owned()).collect();
                if words.iter().all(|w| !w.is_empty()) {
                    current = Some(ActionDef {
                        service: service.to_owned(),
                        words,
                        params: 0,
                        kind: String::new(),
                    });
                }
                continue;
            }
            let Some(def) = current.as_mut() else {
                continue;
            };
            let Some(idx) = line.find([':', '=']) else {
                continue;
            };
            let (k, v) = (line[..idx].trim(), line[idx + 1..].trim());
            match k {
                "parameters" => def.params = v.matches("%s").count(),
                "type" => def.kind = v.to_owned(),
                _ => {}
            }
        }
        flush(current, &mut self.actions);
    }

    /// Loads every `actions_*.conf` in `dir`.
    pub fn load_dir(dir: &Path) -> Result<Allowlist, GuestdError> {
        let mut a = Allowlist::default();
        let rd = std::fs::read_dir(dir).map_err(|e| GuestdError::io(dir, e))?;
        let mut files: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
        files.sort();
        for p in files {
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(service) = name
                .strip_prefix("actions_")
                .and_then(|n| n.strip_suffix(".conf"))
            else {
                continue;
            };
            let text = std::fs::read_to_string(&p).map_err(|e| GuestdError::io(&p, e))?;
            a.parse_file(service, &text);
        }
        Ok(a)
    }

    /// Number of actions.
    pub fn len(&self) -> usize {
        self.actions.len()
    }

    /// No actions known.
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// True if `service words...` exists.
    pub fn has(&self, service: &str, words: &[&str]) -> bool {
        self.actions.contains_key(&(
            service.to_owned(),
            words.iter().map(|w| (*w).to_owned()).collect(),
        ))
    }

    /// Resolves an action: the longest defined command whose words prefix
    /// `[action, args...]`; the remaining arguments must not exceed the
    /// declared parameters.
    pub fn resolve(&self, a: &ConfigctlAction) -> Result<&ActionDef, GuestdError> {
        a.validate()?;
        let tokens: Vec<String> = std::iter::once(a.action.clone())
            .chain(a.args.iter().cloned())
            .collect();
        let found = (1..=tokens.len()).rev().find_map(|n| {
            self.actions
                .get(&(a.service.clone(), tokens[..n].to_vec()))
                .filter(|d| tokens.len() - n <= d.params)
        });
        found.ok_or_else(|| GuestdError::ActionRefused(a.command_line()))
    }
}

/// Markers of a failed configd action in `configctl` output.
const FAILURE_MARKERS: [&str; 4] = [
    "Action not found",
    "Execute error",
    "Action not allowed",
    "error in configd",
];

/// Executes allowlisted `configctl` actions.
pub struct Configctl {
    runner: Arc<dyn CommandRunner>,
    bin: String,
    dir: PathBuf,
    allowlist: RwLock<Allowlist>,
}

impl std::fmt::Debug for Configctl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Configctl")
            .field("bin", &self.bin)
            .field("dir", &self.dir)
            .finish()
    }
}

impl Configctl {
    /// Creates the executor with an already loaded allowlist.
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        bin: &str,
        dir: &Path,
        allowlist: Allowlist,
    ) -> Configctl {
        Configctl {
            runner,
            bin: bin.to_owned(),
            dir: dir.to_path_buf(),
            allowlist: RwLock::new(allowlist),
        }
    }

    /// Re-reads `actions.d` (after firmware updates).
    pub fn reload_allowlist(&self) -> Result<usize, GuestdError> {
        let a = Allowlist::load_dir(&self.dir)?;
        let n = a.len();
        *self
            .allowlist
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = a;
        Ok(n)
    }

    fn with_allowlist<T>(&self, f: impl FnOnce(&Allowlist) -> T) -> T {
        f(&self
            .allowlist
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Checks that the action is allowed (without running it).
    pub fn check(&self, a: &ConfigctlAction) -> Result<(), GuestdError> {
        self.with_allowlist(|l| l.resolve(a).map(|_| ()))
    }

    /// True if `service words...` is defined.
    pub fn has(&self, service: &str, words: &[&str]) -> bool {
        self.with_allowlist(|l| l.has(service, words))
    }

    /// Runs an allowlisted action and returns its output. A non-zero exit
    /// or a configd failure marker is an error.
    pub async fn run(&self, a: &ConfigctlAction) -> Result<CmdOutput, GuestdError> {
        self.check(a)?;
        let mut argv: Vec<&str> = vec![a.service.as_str(), a.action.as_str()];
        argv.extend(a.args.iter().map(String::as_str));
        let cmd = Cmd::new(&self.bin, &argv)?.with_timeout(CONFIGCTL_TIMEOUT);
        let out = self.runner.run(&cmd).await?;
        let text = format!("{}\n{}", out.stdout, out.stderr);
        if !out.success() || FAILURE_MARKERS.iter().any(|m| text.contains(m)) {
            return Err(GuestdError::Command {
                program: a.command_line(),
                detail: out.detail(),
            });
        }
        Ok(out)
    }

    /// Runs the action, then verifies the service with its `status` action
    /// when configd defines one (design 11.4 step 6).
    pub async fn run_and_verify(&self, a: &ConfigctlAction) -> ReloadResult {
        let action = a.command_line();
        if let Err(e) = self.run(a).await {
            return ReloadResult {
                action,
                ok: false,
                detail: e.to_string(),
            };
        }
        let is_status = a.action == "status";
        if is_status || !self.has(&a.service, &["status"]) {
            return ReloadResult {
                action,
                ok: true,
                detail: "completed".into(),
            };
        }
        let status = ConfigctlAction::new(&a.service, "status", &[]);
        match self.run(&status).await {
            Ok(out) => {
                let text = out.stdout.to_ascii_lowercase();
                let down = text.contains("not running")
                    || text.contains("is stopped")
                    || text.contains("stopped");
                ReloadResult {
                    action,
                    ok: !down,
                    detail: if down {
                        format!("status: {}", out.stdout.trim())
                    } else {
                        "verified".into()
                    },
                }
            }
            Err(e) => ReloadResult {
                action,
                ok: false,
                detail: format!("status check failed: {e}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::fake::FakeRunner;

    const FILTER: &str = "[reload]\ncommand:/usr/local/etc/rc.filter_configure\nparameters:\ntype:script\nmessage:Reloading filter\n\n[list.states]\ncommand:/usr/local/opnsense/scripts/filter/list_states.py\nparameters:%s %s\ntype:script_output\n\n[refresh_aliases]\ncommand:/usr/local/opnsense/scripts/filter/update_tables.py\nparameters:\ntype:script\n";
    const PROXY: &str = "# squid\n[reconfigure]\ncommand:/usr/local/etc/rc.d/squid reload\ntype:script\n[status]\ncommand:/usr/local/etc/rc.d/squid status\ntype=script_output\n[]\n[x..y]\ncommand:x\n";

    fn allowlist() -> Allowlist {
        let mut a = Allowlist::default();
        a.parse_file("filter", FILTER);
        a.parse_file("proxy", PROXY);
        a.parse_file("interface", "[reconfigure]\nparameters:%s\ntype:script\n");
        a
    }

    #[test]
    fn parses_actions_and_resolves() {
        let a = allowlist();
        assert_eq!(a.len(), 6);
        assert!(!a.is_empty());
        assert!(a.has("filter", &["list", "states"]));
        assert!(a.has("proxy", &["status"]));
        let d = a
            .resolve(&ConfigctlAction::new(
                "filter",
                "list",
                &["states", "10", "x"],
            ))
            .expect("resolve");
        assert_eq!(d.words, vec!["list", "states"]);
        assert_eq!(d.params, 2);
        assert_eq!(d.kind, "script_output");
        a.resolve(&ConfigctlAction::new(
            "interface",
            "reconfigure",
            &["vtnet1"],
        ))
        .expect("one param");
        for bad in [
            ConfigctlAction::new("interface", "reconfigure", &["a", "b"]),
            ConfigctlAction::new("filter", "reload", &["x"]),
            ConfigctlAction::new("ids", "restart", &[]),
            ConfigctlAction::new("filter", "list", &[]),
        ] {
            assert!(
                matches!(a.resolve(&bad), Err(GuestdError::ActionRefused(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            a.resolve(&ConfigctlAction::new("filter", "reload;id", &[])),
            Err(GuestdError::Contract(_))
        ));
    }

    #[test]
    fn loads_directory() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("actions_filter.conf"), FILTER).expect("w");
        std::fs::write(dir.path().join("actions_proxy.conf"), PROXY).expect("w");
        std::fs::write(dir.path().join("README"), "x").expect("w");
        std::fs::write(dir.path().join("other.conf"), "[a]").expect("w");
        let a = Allowlist::load_dir(dir.path()).expect("load");
        assert_eq!(a.len(), 5);
        assert!(Allowlist::load_dir(&dir.path().join("missing")).is_err());
        let runner = Arc::new(FakeRunner::new());
        let c = Configctl::new(
            runner,
            "/usr/local/sbin/configctl",
            dir.path(),
            Allowlist::default(),
        );
        assert!(!c.has("filter", &["reload"]));
        assert_eq!(c.reload_allowlist().expect("reload"), 5);
        assert!(c.has("filter", &["reload"]));
        assert!(format!("{c:?}").contains("configctl"));
    }

    #[tokio::test]
    async fn runs_with_fixed_argv_and_verifies_status() {
        let runner = Arc::new(FakeRunner::new());
        let bin = "/usr/local/sbin/configctl";
        runner.on(&[bin, "proxy", "reconfigure"], CmdOutput::ok("OK\n"));
        runner.on(
            &[bin, "proxy", "status"],
            CmdOutput::ok("squid is running as pid 42.\n"),
        );
        runner.on(&[bin, "filter", "reload"], CmdOutput::ok("OK\n"));
        runner.on(
            &[bin, "interface", "reconfigure"],
            CmdOutput::ok("Execute error\n"),
        );
        let c = Configctl::new(runner.clone(), bin, Path::new("/nonexistent"), allowlist());
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(r.ok, "{r:?}");
        assert_eq!(r.detail, "verified");
        let r = c
            .run_and_verify(&ConfigctlAction::new("filter", "reload", &[]))
            .await;
        assert!(r.ok);
        assert_eq!(r.detail, "completed");
        let r = c
            .run_and_verify(&ConfigctlAction::new(
                "interface",
                "reconfigure",
                &["vtnet1"],
            ))
            .await;
        assert!(!r.ok);
        let r = c
            .run_and_verify(&ConfigctlAction::new("ids", "restart", &[]))
            .await;
        assert!(!r.ok && r.detail.contains("compatibility"), "{r:?}");
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "status", &[]))
            .await;
        assert!(r.ok);
        assert_eq!(
            runner.call_lines()[..2],
            [
                format!("{bin} proxy reconfigure"),
                format!("{bin} proxy status")
            ]
        );
        // Status reporting a stopped service fails verification.
        runner.on(
            &[bin, "proxy", "status"],
            CmdOutput::ok("squid is not running.\n"),
        );
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(!r.ok && r.detail.starts_with("status:"), "{r:?}");
        runner.on(&[bin, "proxy", "status"], CmdOutput::failed(1, "boom"));
        let r = c
            .run_and_verify(&ConfigctlAction::new("proxy", "reconfigure", &[]))
            .await;
        assert!(!r.ok && r.detail.contains("status check failed"), "{r:?}");
    }
}
