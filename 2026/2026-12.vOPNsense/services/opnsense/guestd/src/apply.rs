//! Requirements: PRE-003, CFG-001, UPD-004, REQ-005
//!
//! `POST /v1/config/apply` workflow (design 11.4):
//!
//! 1. validate the request and refuse it if any reload action is absent
//!    from configd's `actions.d` (nothing is changed);
//! 2. take OPNsense's `flock` on `/conf/config.xml`;
//! 3. back it up as `/conf/backup/config-<secs>.<frac>.xml` (OPNsense's
//!    naming) and prune to the configured count;
//! 4. merge the sections ([`crate::config_merge`]) and write the result
//!    in place through the locked descriptor (write, truncate, fsync), as
//!    OPNsense's own `Config::save` does: a rename would leave writers
//!    blocked on the lock holding the orphaned old inode. The backup
//!    written in step 3 is the crash-recovery copy;
//! 5. release the lock and run the reloads in order, verifying each;
//! 6. on any failure restore the backup and re-run the reloads, reporting
//!    `rolled_back` (UPD-004).
//!
//! [`ConfigApplier::apply_merge`] runs the same workflow with a caller's
//! merge function (the inspection CA trust store); a caller may disable
//! the rollback when restoring the old document would re-install a
//! removed secret.

use crate::config_merge;
use crate::configctl::Configctl;
use crate::error::GuestdError;
use crate::sys::{Clock, lock};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::guest::{ConfigApply, ConfigApplyResult, ConfigctlAction, ReloadResult};

/// How long to wait for OPNsense's config lock.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Writes `data` to `path` atomically: temporary file in the same
/// directory, fsync, rename, directory fsync. The mode of an existing file
/// is preserved (else `mode`).
///
/// The temporary file is created exclusively (`O_CREAT|O_EXCL`, which
/// never follows a symlink) under a fresh name, so a pre-planted file or
/// symlink in a directory shared with a less privileged service (e.g.
/// `/var/run/vopnsense`, writable by `vop-icapd`) cannot redirect the
/// write.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<(), GuestdError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.permissions().mode() & 0o7777)
        .unwrap_or(mode);
    atomic_write_exact(path, data, mode)
}

/// Like [`atomic_write`], but the file always gets exactly `mode` (the
/// temporary file carries it before the rename, so the content is never
/// visible with a wider mode).
pub fn atomic_write_exact(path: &Path, data: &[u8], mode: u32) -> Result<(), GuestdError> {
    atomic_write_exact_with(path, data, mode, &|_| Ok(()))
}

/// [`atomic_write_exact`] with a hook that runs on the temporary file
/// while it is still `0600` (e.g. giving it its group), before it gets
/// `mode` and is renamed into place. A secret therefore never exists at
/// `path`, nor with group bits, under the directory's inherited group.
pub fn atomic_write_exact_with(
    path: &Path,
    data: &[u8],
    mode: u32,
    prepare: &dyn Fn(&Path) -> Result<(), GuestdError>,
) -> Result<(), GuestdError> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().unwrap_or(Path::new("/"));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut attempt = 0u32;
    let (tmp, mut f) = loop {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{name}.vop-tmp-{}-{seq}", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
            Err(e) => return Err(GuestdError::io(path, e)),
        }
    };
    let result = (|| -> Result<(), GuestdError> {
        let io = |e| GuestdError::io(path, e);
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(io)?;
        f.write_all(data).map_err(io)?;
        f.sync_all().map_err(io)?;
        prepare(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(io)?;
        std::fs::rename(&tmp, path).map_err(io)?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Backup file name for a time in ms (`config-<secs>.<4 digits>.xml`).
pub fn backup_name(ms: i64) -> String {
    format!(
        "config-{}.{:04}.xml",
        ms.div_euclid(1000),
        ms.rem_euclid(1000) * 10
    )
}

/// Removes the oldest `config-*.xml` backups beyond `keep`.
pub fn prune_backups(dir: &Path, keep: usize) -> Result<usize, GuestdError> {
    let mut backups: Vec<(f64, PathBuf)> = std::fs::read_dir(dir)
        .map_err(|e| GuestdError::io(dir, e))?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let p = e.path();
            let ts = p
                .file_name()?
                .to_str()?
                .strip_prefix("config-")?
                .strip_suffix(".xml")?
                .parse::<f64>()
                .ok()?;
            Some((ts, p))
        })
        .collect();
    backups.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut removed = 0;
    for (_, p) in backups.into_iter().skip(keep) {
        std::fs::remove_file(&p).map_err(|e| GuestdError::io(&p, e))?;
        removed += 1;
    }
    Ok(removed)
}

/// A merge of the current `config.xml` text into the new one.
pub type Merge<'a> = &'a (dyn Fn(&str) -> Result<config_merge::MergeOutcome, GuestdError> + Sync);

/// Applies vOPNsense-owned configuration sections.
pub struct ConfigApplier {
    config_xml: PathBuf,
    backup_dir: PathBuf,
    backup_keep: usize,
    configctl: Arc<Configctl>,
    clock: Arc<dyn Clock>,
    serial: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for ConfigApplier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigApplier")
            .field("config_xml", &self.config_xml)
            .finish()
    }
}

impl ConfigApplier {
    /// Creates the applier.
    pub fn new(
        config_xml: &Path,
        backup_dir: &Path,
        backup_keep: usize,
        configctl: Arc<Configctl>,
        clock: Arc<dyn Clock>,
    ) -> ConfigApplier {
        ConfigApplier {
            config_xml: config_xml.to_path_buf(),
            backup_dir: backup_dir.to_path_buf(),
            backup_keep,
            configctl,
            clock,
            serial: tokio::sync::Mutex::new(()),
        }
    }

    /// Writes `data` under the config lock.
    async fn locked_write(&self, data: &[u8]) -> Result<(), GuestdError> {
        let mut guard = lock::lock_exclusive_async(&self.config_xml, LOCK_TIMEOUT).await?;
        Ok(guard.rewrite(data)?)
    }

    /// Reads `config.xml` under the config lock (a consistent snapshot).
    pub async fn read_locked(&self) -> Result<String, GuestdError> {
        let mut guard = lock::lock_exclusive_async(&self.config_xml, LOCK_TIMEOUT).await?;
        String::from_utf8(guard.read_all()?).map_err(|e| GuestdError::parse("config.xml", e))
    }

    /// Path of `config.xml`.
    pub fn config_path(&self) -> &Path {
        &self.config_xml
    }

    /// Directory of the `config.xml` backups.
    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// Merges and writes; returns the original text and backup path.
    async fn write_merged(&self, merge: Merge<'_>) -> Result<(String, PathBuf), GuestdError> {
        let mut guard = lock::lock_exclusive_async(&self.config_xml, LOCK_TIMEOUT).await?;
        let original = String::from_utf8(guard.read_all()?)
            .map_err(|e| GuestdError::parse("config.xml", e))?;
        let merged = merge(&original)?;
        std::fs::create_dir_all(&self.backup_dir)
            .map_err(|e| GuestdError::io(&self.backup_dir, e))?;
        let mut ms = self.clock.now().as_millis();
        let mut backup = self.backup_dir.join(backup_name(ms));
        while backup.exists() {
            ms += 1;
            backup = self.backup_dir.join(backup_name(ms));
        }
        atomic_write(&backup, original.as_bytes(), 0o640)?;
        prune_backups(&self.backup_dir, self.backup_keep)?;
        if merged.xml != original {
            guard.rewrite(merged.xml.as_bytes())?;
        }
        for c in &merged.changes {
            tracing::info!(xpath = %c.xpath, action = ?c.action, "config.xml section merged");
        }
        Ok((original, backup))
    }

    /// Runs the whole apply workflow. Requests are serialized.
    pub async fn apply(&self, req: &ConfigApply) -> Result<ConfigApplyResult, GuestdError> {
        req.validate()?;
        let sections = &req.sections;
        self.apply_merge(
            &|doc| Ok(config_merge::merge_sections(doc, sections)?),
            &req.reloads,
            true,
        )
        .await
    }

    /// The apply workflow with a caller's merge function (validated
    /// before; reload actions are checked against `actions.d` here).
    /// With `rollback == false` a failed reload leaves the new document in
    /// place (`applied: false`, `rolled_back: false`).
    pub async fn apply_merge(
        &self,
        merge: Merge<'_>,
        reloads: &[ConfigctlAction],
        rollback: bool,
    ) -> Result<ConfigApplyResult, GuestdError> {
        for r in reloads {
            self.configctl.check(r)?;
        }
        let _serial = self.serial.lock().await;
        let (original, backup) = self.write_merged(merge).await?;
        let mut results: Vec<ReloadResult> = Vec::with_capacity(reloads.len());
        for r in reloads {
            let res = self.configctl.run_and_verify(r).await;
            let failed = !res.ok;
            results.push(res);
            if failed {
                break;
            }
        }
        let applied = results.len() == reloads.len() && results.iter().all(|r| r.ok);
        let mut rolled_back = false;
        if !applied && !rollback {
            tracing::warn!("config apply failed; the new document is kept (no rollback requested)");
        } else if !applied {
            tracing::warn!(backup = %backup.display(), "config apply failed; restoring backup");
            self.locked_write(original.as_bytes()).await?;
            for r in reloads {
                let res = self.configctl.run_and_verify(r).await;
                if !res.ok {
                    tracing::warn!(action = %res.action, detail = %res.detail, "reload after rollback failed");
                }
            }
            rolled_back = true;
        }
        Ok(ConfigApplyResult {
            applied,
            backup: backup.display().to_string(),
            reloads: results,
            rolled_back,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configctl::Allowlist;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeRunner};
    use vop_contracts::guest::{ConfigctlAction, XmlSection};

    const BIN: &str = "/usr/local/sbin/configctl";
    const DOC: &str = "<?xml version=\"1.0\"?>\n<opnsense>\n  <unbound>\n    <enable>0</enable>\n  </unbound>\n</opnsense>\n";

    struct Env {
        _dir: tempfile::TempDir,
        cfg: PathBuf,
        backups: PathBuf,
        runner: Arc<FakeRunner>,
        applier: ConfigApplier,
    }

    fn env() -> Env {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = dir.path().join("config.xml");
        std::fs::write(&cfg, DOC).expect("w");
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        let backups = dir.path().join("backup");
        let mut al = Allowlist::default();
        al.parse_file(
            "unbound",
            "[restart]\ntype:script\n[status]\ntype:script_output\n",
        );
        al.parse_file("filter", "[reload]\ntype:script\n");
        let runner = Arc::new(FakeRunner::new());
        let cc = Arc::new(Configctl::new(runner.clone(), BIN, dir.path(), al));
        let applier = ConfigApplier::new(
            &cfg,
            &backups,
            3,
            cc,
            Arc::new(FakeClock::at(1_765_600_000_123)),
        );
        Env {
            _dir: dir,
            cfg,
            backups,
            runner,
            applier,
        }
    }

    fn req() -> ConfigApply {
        ConfigApply {
            sections: vec![XmlSection {
                xpath: "unbound".into(),
                xml: "<unbound>\n  <enable>1</enable>\n</unbound>".into(),
            }],
            reloads: vec![
                ConfigctlAction::new("unbound", "restart", &[]),
                ConfigctlAction::new("filter", "reload", &[]),
            ],
        }
    }

    #[tokio::test]
    async fn applies_backs_up_and_reloads() {
        use std::os::unix::fs::MetadataExt;
        let e = env();
        e.runner.on(&[BIN], CmdOutput::ok("OK"));
        e.runner.on(
            &[BIN, "unbound", "status"],
            CmdOutput::ok("unbound is running"),
        );
        let ino = std::fs::metadata(&e.cfg).expect("m").ino();
        let r = e.applier.apply(&req()).await.expect("apply");
        assert_eq!(
            std::fs::metadata(&e.cfg).expect("m").ino(),
            ino,
            "written in place, not renamed"
        );
        assert!(r.applied && !r.rolled_back, "{r:?}");
        assert_eq!(r.reloads.len(), 2);
        assert!(
            r.backup.ends_with("config-1765600000.1230.xml"),
            "{}",
            r.backup
        );
        assert_eq!(std::fs::read_to_string(&r.backup).expect("backup"), DOC);
        let now = std::fs::read_to_string(&e.cfg).expect("cfg");
        assert!(now.contains("<enable>1</enable>"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&e.cfg).expect("m").permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(
            e.runner.call_lines(),
            vec![
                format!("{BIN} unbound restart"),
                format!("{BIN} unbound status"),
                format!("{BIN} filter reload")
            ]
        );
        // A second apply in the same millisecond gets a distinct backup.
        let r2 = e.applier.apply(&req()).await.expect("apply2");
        assert_ne!(r2.backup, r.backup);
    }

    #[tokio::test]
    async fn refuses_unknown_actions_before_any_change() {
        let e = env();
        let mut q = req();
        q.reloads.push(ConfigctlAction::new("ids", "restart", &[]));
        assert!(matches!(
            e.applier.apply(&q).await,
            Err(GuestdError::ActionRefused(_))
        ));
        assert_eq!(std::fs::read_to_string(&e.cfg).expect("cfg"), DOC);
        assert!(!e.backups.exists());
        assert!(e.runner.calls().is_empty());
        let mut q = req();
        q.sections[0].xpath = "system/user".into();
        assert!(matches!(
            e.applier.apply(&q).await,
            Err(GuestdError::Contract(_))
        ));
        let mut q = req();
        q.sections[0].xml = "<dnsmasq/>".into();
        assert!(matches!(
            e.applier.apply(&q).await,
            Err(GuestdError::Merge(_))
        ));
        assert_eq!(std::fs::read_to_string(&e.cfg).expect("cfg"), DOC);
    }

    #[tokio::test]
    async fn rolls_back_on_reload_failure() {
        let e = env();
        e.runner.on(&[BIN], CmdOutput::ok("OK"));
        e.runner.on(
            &[BIN, "unbound", "status"],
            CmdOutput::ok("unbound is not running"),
        );
        let r = e.applier.apply(&req()).await.expect("apply");
        assert!(!r.applied && r.rolled_back);
        assert_eq!(r.reloads.len(), 1, "stops at first failure");
        assert_eq!(std::fs::read_to_string(&e.cfg).expect("cfg"), DOC);
        // Reloads re-run after the restore.
        assert_eq!(e.runner.call_lines().len(), 2 + 3);
    }

    #[test]
    fn backup_naming_and_pruning() {
        assert_eq!(backup_name(1_000_001), "config-1000.0010.xml");
        let dir = tempfile::tempdir().expect("tmp");
        for i in 0..5 {
            std::fs::write(dir.path().join(backup_name(1000 + i * 1000)), "x").expect("w");
        }
        std::fs::write(dir.path().join("other.xml"), "x").expect("w");
        assert_eq!(prune_backups(dir.path(), 2).expect("prune"), 3);
        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .expect("rd")
            .filter_map(|e| e.ok().and_then(|e| e.file_name().into_string().ok()))
            .collect();
        left.sort();
        assert_eq!(
            left,
            vec!["config-4.0000.xml", "config-5.0000.xml", "other.xml"]
        );
        assert!(prune_backups(&dir.path().join("none"), 1).is_err());
        assert!(atomic_write(&dir.path().join("none/x"), b"x", 0o600).is_err());
        // A planted symlink at the target is replaced, never followed.
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").expect("w");
        let target = dir.path().join("arm.json");
        std::os::unix::fs::symlink(&victim, &target).expect("symlink");
        atomic_write(&target, b"new", 0o640).expect("write");
        assert_eq!(std::fs::read_to_string(&victim).expect("r"), "keep");
        assert_eq!(std::fs::read_to_string(&target).expect("r"), "new");
        assert!(
            !std::fs::symlink_metadata(&target)
                .expect("m")
                .file_type()
                .is_symlink()
        );
        assert!(format!("{:?}", env().applier).contains("config.xml"));
    }
}
