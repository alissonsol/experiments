//! Requirements: UPD-004, IMG-003, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42643831-9036-42a0-874b-ec892852153c
//! Snapshot and rollback plan for guest firmware updates (design 22):
//! before the update, the inactive domain XML is saved and an external
//! disk-only snapshot of the **system disk only** is taken
//! (`virsh snapshot-create-as --disk-only`, cache disk excluded with
//! `snapshot=no`). The snapshot is taken with `--quiesce` (filesystem
//! freeze through the QEMU guest agent) and retried without it when the
//! agent is unavailable (crash-consistent base).
//!
//! On success the overlay is merged back by libvirt (QEMU), never by the
//! controller user: `blockcommit --active --pivot` on the **running**
//! domain. libvirt only commits while the domain runs, so a domain the
//! update left shut off is refused ([`CommitState::NotStarted`], nothing
//! changed): the controller starts it through its lifecycle start path
//! (which its recovery expects) and retries; vop-maintenance never starts,
//! pauses or destroys the domain on its own during a commit (review
//! finding snapshot-1). [`ExecReport::commit`] tells how far the commit
//! got (review finding snapshot-2): once `blockcommit` was issued the
//! base image may be partly merged and the overlay must never be
//! discarded again (no revert); after a successful pivot the update is in
//! the base for good and only the cleanup may still fail.
//!
//! On failure (before any commit) the VM is stopped, the saved domain XML
//! (which points at the base image) is redefined, the overlay is
//! discarded, and the controller starts the VM again through its lifecycle
//! ([`Step::StartDomain`]) and restores the guest `config.xml` backup
//! ([`Step::RestoreGuestConfig`]).
//!
//! File ownership (host review finding host-7): libvirt creates the
//! overlay mode 0600; under the qemu driver's dynamic ownership it belongs
//! to `libvirt-qemu` while the domain runs and goes back to root when it
//! stops. The controller user therefore never reads or writes the overlay
//! contents (no offline `qemu-img commit`; design 0.3: there is no
//! snapshot `PrivOp`). [`Step::RemoveFile`] only needs the VM directory to
//! be writable by the controller user: the controller user owns `<root>/vm`
//! (0750, created by vop-storage and kept so by the installer at every
//! install and upgrade; QEMU gets search access through an ACL). It is
//! never group-writable for the QEMU user, which could otherwise swap the
//! saved domain XML that the revert redefines. Unlinking does not depend on
//! the file's owner or mode. A removal failure is reported as an error of
//! the step, never ignored. The create list starts with [`Step::SaveOutput`]
//! into the VM directory, so a VM directory the controller cannot write
//! fails before any snapshot exists.
//!
//! The plan is pure data (fixed argv); [`execute`] runs a step list through
//! a [`CommandRunner`].

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;

use crate::error::{MaintenanceError, MaintenanceResult};
use crate::sys::{CommandRunner, CommandSpec};

/// virsh binary.
pub const VIRSH: &str = "/usr/bin/virsh";
/// libvirt connection URI.
pub const LIBVIRT_URI: &str = "qemu:///system";
/// Timeout of a virsh call.
pub const VIRSH_TIMEOUT: Duration = Duration::from_secs(120);
/// Timeout of `blockcommit --wait`.
pub const COMMIT_TIMEOUT: Duration = Duration::from_secs(3600);

static DOMAIN_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$").ok());
static DISK_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r"^(vd|sd|hd)[a-z]{1,2}$").ok());

/// What to snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTarget {
    /// libvirt domain name.
    pub domain: String,
    /// Target device of the system disk (`vda`).
    pub system_disk: String,
    /// Other disks of the domain, excluded from the snapshot (cache disk).
    pub excluded_disks: Vec<String>,
    /// Directory of the VM files (`<root>/vm`).
    pub vm_dir: PathBuf,
    /// Where the guest `config.xml` backup is stored.
    pub guest_config_backup: PathBuf,
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Run a command.
    Run(CommandSpec, String),
    /// Run the first command; if it fails, run the second instead
    /// (snapshot with `--quiesce`, then without).
    RunWithFallback(CommandSpec, CommandSpec, String),
    /// Merge the overlay into the base image with `blockcommit --active
    /// --pivot` on the running domain. A domain that is not active is
    /// refused without any change ([`CommitState::NotStarted`]): the
    /// controller starts it through its lifecycle first.
    CommitOverlay {
        /// Domain.
        domain: String,
        /// System disk target.
        disk: String,
        /// Overlay file.
        overlay: PathBuf,
    },
    /// Run a command and save its stdout to a file (mode 0600).
    SaveOutput(CommandSpec, String, PathBuf),
    /// Stop the domain: graceful shutdown, then force off after `grace`.
    StopDomain {
        /// Domain.
        domain: String,
        /// Grace period.
        grace_secs: u64,
    },
    /// Delete a file if it exists.
    RemoveFile(PathBuf),
    /// Start the domain again (performed by the controller through its
    /// lifecycle start path: boot guard, links down, recovery in boot
    /// mode), never by a bare `virsh start` behind recovery's back.
    StartDomain(String),
    /// Restore the guest `config.xml` from this backup (performed by the
    /// controller through `vop-guestd`).
    RestoreGuestConfig(PathBuf),
}

impl Step {
    fn run(spec: CommandSpec) -> Self {
        let text = spec.argv().join(" ");
        Step::Run(spec, text)
    }

    /// One-line description (used in plans shown to the operator).
    pub fn describe(&self) -> String {
        match self {
            Step::Run(_, t) => format!("run {t}"),
            Step::RunWithFallback(_, _, t) => {
                format!("run {t} (if the guest agent cannot quiesce: without --quiesce)")
            }
            Step::CommitOverlay {
                domain,
                disk,
                overlay,
            } => format!(
                "commit {} into the base of {domain}/{disk} with virsh blockcommit --active --pivot \
                 (the domain must be running; the controller starts it through its lifecycle first)",
                overlay.display()
            ),
            Step::SaveOutput(_, t, p) => format!("run {t} > {}", p.display()),
            Step::StopDomain { domain, grace_secs } => {
                format!("stop domain {domain} (shutdown, force off after {grace_secs} s)")
            }
            Step::RemoveFile(p) => format!("remove {}", p.display()),
            Step::StartDomain(d) => {
                format!("start domain {d} (by the controller, through its lifecycle start path)")
            }
            Step::RestoreGuestConfig(p) => format!("restore guest config.xml from {}", p.display()),
        }
    }
}

/// Snapshot plan with its commit and rollback procedures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPlan {
    /// Snapshot name.
    pub name: String,
    /// libvirt domain.
    pub domain: String,
    /// Target device of the snapshotted system disk.
    pub disk: String,
    /// Overlay file receiving writes after the snapshot.
    pub overlay: PathBuf,
    /// Saved inactive domain XML.
    pub saved_domain_xml: PathBuf,
    /// Steps before the update.
    pub create: Vec<Step>,
    /// Steps after a successful update.
    pub commit: Vec<Step>,
    /// Steps after a failed update.
    pub rollback: Vec<Step>,
}

impl SnapshotPlan {
    /// Text rendering of the whole plan (stable; golden-tested).
    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "snapshot {}", self.name);
        for (title, steps) in [
            ("create", &self.create),
            ("commit", &self.commit),
            ("rollback", &self.rollback),
        ] {
            let _ = writeln!(s, "[{title}]");
            for (i, st) in steps.iter().enumerate() {
                let _ = writeln!(s, "{}. {}", i + 1, st.describe());
            }
        }
        s
    }
}

fn check_path(name: &'static str, p: &Path) -> MaintenanceResult<String> {
    let s = p
        .to_str()
        .ok_or_else(|| MaintenanceError::invalid(name, "not UTF-8"))?;
    if !p.is_absolute()
        || s.contains(',')
        || s.contains('\n')
        || p.components().any(|c| c.as_os_str() == "..")
    {
        return Err(MaintenanceError::invalid(
            name,
            "must be absolute, without ',' or '..'",
        ));
    }
    Ok(s.to_owned())
}

fn virsh(args: &[&str], timeout: Duration) -> CommandSpec {
    let mut a = vec!["-c", LIBVIRT_URI];
    a.extend_from_slice(args);
    CommandSpec::new(VIRSH, &a, timeout)
}

/// Builds the snapshot plan for a guest firmware update.
pub fn plan_firmware_snapshot(
    target: &SnapshotTarget,
    created_at: UtcTimestamp,
) -> MaintenanceResult<SnapshotPlan> {
    if !DOMAIN_RE
        .as_ref()
        .is_some_and(|r| r.is_match(&target.domain))
    {
        return Err(MaintenanceError::invalid("domain", &target.domain));
    }
    for d in std::iter::once(&target.system_disk).chain(target.excluded_disks.iter()) {
        if !DISK_RE.as_ref().is_some_and(|r| r.is_match(d)) {
            return Err(MaintenanceError::invalid("disk", d));
        }
    }
    if target.excluded_disks.contains(&target.system_disk) {
        return Err(MaintenanceError::invalid(
            "excluded_disks",
            "contains the system disk",
        ));
    }
    check_path("vm_dir", &target.vm_dir)?;
    check_path("guest_config_backup", &target.guest_config_backup)?;
    let stamp = crate::backup::backup_file_name(created_at, crate::backup::BackupKind::PreUpdate);
    let stamp = stamp.split('-').next().unwrap_or("snapshot");
    let name = format!("vop-fw-{stamp}");
    let overlay = target.vm_dir.join(format!("system.{name}.qcow2"));
    let saved_xml = target.vm_dir.join(format!("domain.{name}.xml"));
    let overlay_s = check_path("overlay", &overlay)?;
    let d = target.domain.as_str();

    let mut create_args: Vec<String> = [
        "snapshot-create-as",
        "--domain",
        d,
        "--name",
        &name,
        "--description",
        "vOPNsense pre firmware update",
        "--disk-only",
        "--atomic",
        "--no-metadata",
        "--quiesce",
        "--diskspec",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    create_args.push(format!(
        "{},snapshot=external,file={overlay_s}",
        target.system_disk
    ));
    for x in &target.excluded_disks {
        create_args.push("--diskspec".to_owned());
        create_args.push(format!("{x},snapshot=no"));
    }
    let create_refs: Vec<&str> = create_args.iter().map(String::as_str).collect();
    let no_quiesce: Vec<&str> = create_refs
        .iter()
        .copied()
        .filter(|a| *a != "--quiesce")
        .collect();
    let quiesced = virsh(&create_refs, VIRSH_TIMEOUT);
    let quiesced_text = quiesced.argv().join(" ");
    let dump = virsh(&["dumpxml", "--inactive", d], VIRSH_TIMEOUT);
    let dump_text = dump.argv().join(" ");
    let create = vec![
        Step::SaveOutput(dump, dump_text, saved_xml.clone()),
        Step::RunWithFallback(quiesced, virsh(&no_quiesce, VIRSH_TIMEOUT), quiesced_text),
    ];
    let saved_s = check_path("saved_domain_xml", &saved_xml)?;
    let commit = vec![
        Step::CommitOverlay {
            domain: d.to_owned(),
            disk: target.system_disk.clone(),
            overlay: overlay.clone(),
        },
        Step::RemoveFile(overlay.clone()),
        Step::RemoveFile(saved_xml.clone()),
    ];
    let rollback = vec![
        Step::StopDomain {
            domain: d.to_owned(),
            grace_secs: 120,
        },
        Step::run(virsh(&["define", &saved_s], VIRSH_TIMEOUT)),
        Step::RemoveFile(overlay.clone()),
        Step::StartDomain(d.to_owned()),
        Step::RestoreGuestConfig(target.guest_config_backup.clone()),
    ];
    Ok(SnapshotPlan {
        name,
        domain: d.to_owned(),
        disk: target.system_disk.clone(),
        overlay,
        saved_domain_xml: saved_xml,
        create,
        commit,
        rollback,
    })
}

/// Whether a `virsh domstate` answer means the domain is active.
fn domain_active(state: &str) -> MaintenanceResult<bool> {
    match state.trim() {
        "running" | "paused" | "idle" | "blocked" | "pmsuspended" => Ok(true),
        "shut off" | "crashed" => Ok(false),
        other => Err(MaintenanceError::Command {
            program: VIRSH.to_owned(),
            detail: format!("domain in transitional state '{other}'; retry the commit later"),
        }),
    }
}

/// `blockcommit --active --pivot --wait` of the overlay of `disk` (the
/// overlay path is validated even though libvirt finds it in the chain).
fn blockcommit_command(domain: &str, disk: &str, overlay: &Path) -> MaintenanceResult<CommandSpec> {
    check_path("overlay", overlay)?;
    Ok(virsh(
        &[
            "blockcommit",
            domain,
            disk,
            "--active",
            "--pivot",
            "--wait",
            "--verbose",
        ],
        COMMIT_TIMEOUT,
    ))
}

/// Whether `domain` is active (`virsh domstate`: running, paused, ...).
/// A transitional state is an error (retry later).
pub async fn domain_is_active(runner: &dyn CommandRunner, domain: &str) -> MaintenanceResult<bool> {
    if !DOMAIN_RE.as_ref().is_some_and(|r| r.is_match(domain)) {
        return Err(MaintenanceError::invalid("domain", domain));
    }
    let state = run_checked(runner, &virsh(&["domstate", domain], VIRSH_TIMEOUT)).await?;
    domain_active(&state)
}

/// How far the overlay commit got (review finding snapshot-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitState {
    /// No `blockcommit` was issued: the base image is the pre-update
    /// image and reverting to it (discarding the overlay) is safe.
    #[default]
    NotStarted,
    /// `blockcommit` was issued but did not report success: the base may
    /// be partly merged. The overlay chain is still consistent; the
    /// overlay must never be discarded (no revert), an operator finishes
    /// the commit.
    Attempted,
    /// The pivot succeeded: the update is in the base image. Only the
    /// cleanup of the overlay and saved XML may still fail.
    Committed,
}

/// Result of executing steps.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExecReport {
    /// Descriptions of completed steps.
    pub completed: Vec<String>,
    /// Guest config restores the controller must perform.
    pub guest_config_restores: Vec<PathBuf>,
    /// Domains the controller must start through its lifecycle.
    pub domain_starts: Vec<String>,
    /// How far an overlay commit got.
    pub commit: CommitState,
}

async fn run_checked(runner: &dyn CommandRunner, spec: &CommandSpec) -> MaintenanceResult<String> {
    let out = runner.run(spec).await?;
    if out.success() {
        Ok(out.stdout)
    } else {
        Err(MaintenanceError::Command {
            program: spec.program.clone(),
            detail: format!(
                "exit {:?}: {}",
                out.status,
                out.stderr.lines().last().unwrap_or_default()
            ),
        })
    }
}

/// A failed [`execute`]: what completed before the failure, and the error.
pub type ExecFailure = Box<(ExecReport, MaintenanceError)>;

/// Executes steps in order, stopping at the first failure (the error
/// names the failed step; completed steps are not undone).
pub async fn execute(
    runner: &dyn CommandRunner,
    steps: &[Step],
) -> Result<ExecReport, ExecFailure> {
    let mut rep = ExecReport::default();
    for st in steps {
        let r: MaintenanceResult<()> = async {
            match st {
                Step::Run(spec, _) => run_checked(runner, spec).await.map(|_| ()),
                Step::RunWithFallback(primary, fallback, _) => match run_checked(runner, primary).await {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        tracing::warn!(error = %e, "quiesced snapshot failed; retrying without --quiesce");
                        run_checked(runner, fallback).await.map(|_| ())
                    }
                },
                Step::CommitOverlay { domain, disk, overlay } => {
                    let commit = blockcommit_command(domain, disk, overlay)?;
                    if !domain_is_active(runner, domain).await? {
                        return Err(MaintenanceError::Command {
                            program: VIRSH.to_owned(),
                            detail: format!(
                                "domain {domain} is not running: libvirt commits the overlay only while \
                                 the domain runs; start it through the controller first (nothing was changed)"
                            ),
                        });
                    }
                    rep.commit = CommitState::Attempted;
                    run_checked(runner, &commit).await?;
                    rep.commit = CommitState::Committed;
                    Ok(())
                }
                Step::SaveOutput(spec, _, path) => {
                    let out = run_checked(runner, spec).await?;
                    vop_storage::atomic::atomic_write_mode(path, out.as_bytes(), 0o600)?;
                    Ok(())
                }
                Step::StopDomain { domain, grace_secs } => {
                    let state = run_checked(runner, &virsh(&["domstate", domain], VIRSH_TIMEOUT)).await?;
                    if state.trim() == "shut off" {
                        return Ok(());
                    }
                    let _ = run_checked(runner, &virsh(&["shutdown", domain], VIRSH_TIMEOUT)).await;
                    let polls = (*grace_secs / 5).max(1);
                    for i in 0..polls {
                        let s = run_checked(runner, &virsh(&["domstate", domain], VIRSH_TIMEOUT)).await?;
                        if s.trim() == "shut off" {
                            return Ok(());
                        }
                        if i + 1 < polls {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                    run_checked(runner, &virsh(&["destroy", domain], VIRSH_TIMEOUT)).await.map(|_| ())
                }
                Step::RemoveFile(p) => match std::fs::remove_file(p) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(MaintenanceError::io(p, e)),
                },
                Step::StartDomain(d) => {
                    rep.domain_starts.push(d.clone());
                    Ok(())
                }
                Step::RestoreGuestConfig(p) => {
                    rep.guest_config_restores.push(p.clone());
                    Ok(())
                }
            }
        }
        .await;
        match r {
            Ok(()) => rep.completed.push(st.describe()),
            Err(e) => return Err(Box::new((rep, e))),
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{CommandOutput, FakeCommandRunner};

    fn target(dir: &Path) -> SnapshotTarget {
        SnapshotTarget {
            domain: "vopnsense".into(),
            system_disk: "vda".into(),
            excluded_disks: vec!["vdb".into()],
            vm_dir: dir.to_path_buf(),
            guest_config_backup: dir.join("guest-config.xml"),
        }
    }

    fn t0() -> UtcTimestamp {
        UtcTimestamp::from_secs(1_797_249_600)
    }

    #[test]
    fn plan_golden_and_semantics() {
        let p = plan_firmware_snapshot(&target(Path::new("/srv/vopnsense/vm")), t0()).unwrap();
        assert_eq!(p.render(), include_str!("golden/snapshot_plan.txt"));
        let Step::RunWithFallback(spec, fallback, _) = &p.create[1] else {
            panic!("create step")
        };
        let argv = spec.argv();
        assert!(argv.contains(&"--disk-only".to_owned()));
        assert!(argv.contains(&"--quiesce".to_owned()));
        let fb = fallback.argv();
        assert!(!fb.contains(&"--quiesce".to_owned()));
        assert_eq!(fb.len() + 1, argv.len());
        assert!(argv.contains(&"vda,snapshot=external,file=/srv/vopnsense/vm/system.vop-fw-20261214T120000Z.qcow2".to_owned()));
        assert!(
            argv.contains(&"vdb,snapshot=no".to_owned()),
            "cache disk excluded"
        );
        assert!(!argv.iter().any(|a| a.starts_with("vdb,snapshot=external")));
        assert_eq!(&argv[..3], &["/usr/bin/virsh", "-c", "qemu:///system"]);
    }

    #[test]
    fn create_plan_saves_domain_xml_first() {
        let vm = Path::new("/srv/vopnsense/vm");
        let p = plan_firmware_snapshot(&target(vm), t0()).unwrap();
        let Step::SaveOutput(_, _, path) = &p.create[0] else {
            panic!("the create list starts with the saved domain XML")
        };
        assert_eq!(path.parent(), Some(vm));
        assert_eq!(path, &p.saved_domain_xml);
    }

    #[tokio::test]
    async fn unwritable_vm_dir_fails_before_the_snapshot() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = plan_firmware_snapshot(&target(dir.path()), t0()).unwrap();
        let f = FakeCommandRunner::new();
        answer(&f, &argv_of(&p.create[0]), "<domain/>");
        let mode = |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m));
        mode(0o550).unwrap();
        if std::fs::write(dir.path().join("probe"), b"").is_ok() {
            mode(0o750).unwrap();
            return; // running as root: the directory mode is not enforced
        }
        let r = execute(&f, &p.create).await;
        mode(0o750).unwrap();
        let (rep, e) = *r.unwrap_err();
        assert!(rep.completed.is_empty());
        assert!(
            matches!(
                e,
                MaintenanceError::Storage(_) | MaintenanceError::Io { .. }
            ),
            "{e}"
        );
        assert_eq!(
            f.calls(),
            vec![argv_of(&p.create[0])],
            "no snapshot-create-as"
        );
    }

    #[test]
    fn plan_validation() {
        let base = Path::new("/srv/vm");
        let mut t = target(base);
        t.domain = "bad name;".into();
        assert!(plan_firmware_snapshot(&t, t0()).is_err());
        let mut t = target(base);
        t.system_disk = "vda,file=/x".into();
        assert!(plan_firmware_snapshot(&t, t0()).is_err());
        let mut t = target(base);
        t.excluded_disks = vec!["vda".into()];
        assert!(plan_firmware_snapshot(&t, t0()).is_err());
        let mut t = target(base);
        t.vm_dir = "relative/vm".into();
        assert!(plan_firmware_snapshot(&t, t0()).is_err());
        let mut t = target(base);
        t.vm_dir = "/srv/a,b".into();
        assert!(plan_firmware_snapshot(&t, t0()).is_err());
        let mut t = target(base);
        t.guest_config_backup = "/srv/../etc/x".into();
        assert!(plan_firmware_snapshot(&t, t0()).is_err());
    }

    fn argv_of(step: &Step) -> Vec<String> {
        match step {
            Step::Run(s, _) | Step::SaveOutput(s, _, _) | Step::RunWithFallback(s, _, _) => {
                s.argv()
            }
            _ => Vec::new(),
        }
    }

    fn answer(f: &FakeCommandRunner, argv: &[String], out: &str) {
        f.answer(&argv.iter().map(String::as_str).collect::<Vec<_>>(), out);
    }

    fn v(args: &[&str]) -> Vec<String> {
        virsh(args, VIRSH_TIMEOUT).argv()
    }

    #[tokio::test]
    async fn create_commit_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let p = plan_firmware_snapshot(&target(dir.path()), t0()).unwrap();
        let f = FakeCommandRunner::new();
        answer(&f, &argv_of(&p.create[0]), "<domain>base</domain>\n");
        answer(&f, &argv_of(&p.create[1]), "Domain snapshot created\n");
        let rep = execute(&f, &p.create).await.unwrap();
        assert_eq!(rep.completed.len(), 2);
        assert_eq!(
            std::fs::read_to_string(&p.saved_domain_xml).unwrap(),
            "<domain>base</domain>\n"
        );

        // Rollback: domain running, shuts down on first poll; the start is
        // left to the controller's lifecycle (no `virsh start`).
        std::fs::write(&p.overlay, b"overlay").unwrap();
        answer(&f, &v(&["domstate", "vopnsense"]), "running\n");
        answer(&f, &v(&["shutdown", "vopnsense"]), "");
        answer(&f, &v(&["domstate", "vopnsense"]), "shut off\n");
        answer(&f, &argv_of(&p.rollback[1]), "defined\n");
        let before = f.calls().len();
        let rep = execute(&f, &p.rollback).await.unwrap();
        assert!(!p.overlay.exists(), "overlay discarded");
        assert_eq!(
            rep.guest_config_restores,
            vec![dir.path().join("guest-config.xml")]
        );
        assert_eq!(rep.domain_starts, vec!["vopnsense".to_owned()]);
        assert_eq!(rep.commit, CommitState::NotStarted);
        assert_eq!(rep.completed.len(), 5);
        assert!(
            f.calls()[before..]
                .iter()
                .all(|c| c[3] != "start" && c[3] != "destroy"),
            "{:?}",
            f.calls()
        );

        // Commit on success, domain running: online blockcommit.
        std::fs::write(&p.overlay, b"overlay").unwrap();
        let commit = blockcommit_command("vopnsense", "vda", &p.overlay).unwrap();
        answer(&f, &v(&["domstate", "vopnsense"]), "running\n");
        answer(&f, &commit.argv(), "Successfully pivoted\n");
        let before = f.calls().len();
        let rep = execute(&f, &p.commit).await.unwrap();
        assert_eq!(rep.completed.len(), 3);
        assert_eq!(rep.commit, CommitState::Committed);
        assert!(!p.overlay.exists() && !p.saved_domain_xml.exists());
        assert_eq!(
            f.calls()[before..],
            [v(&["domstate", "vopnsense"]), commit.argv()]
        );
    }

    fn failed(f: &FakeCommandRunner, argv: &[String], stderr: &str) {
        f.push(
            &argv.iter().map(String::as_str).collect::<Vec<_>>(),
            Ok(CommandOutput {
                status: Some(1),
                stdout: String::new(),
                stderr: stderr.into(),
            }),
        );
    }

    #[tokio::test]
    async fn commit_refuses_a_domain_that_is_not_running() {
        // snapshot-1: a shut-off domain is never started, paused or
        // destroyed here (recovery would see unexpected transitions): the
        // commit is refused before anything changes and the controller
        // starts the domain through its lifecycle.
        let dir = tempfile::tempdir().unwrap();
        let p = plan_firmware_snapshot(&target(dir.path()), t0()).unwrap();
        std::fs::write(&p.overlay, b"overlay").unwrap();
        std::fs::write(&p.saved_domain_xml, b"<domain/>").unwrap();
        for state in ["shut off\n", "crashed\n"] {
            let f = FakeCommandRunner::new();
            answer(&f, &v(&["domstate", "vopnsense"]), state);
            let (rep, e) = *execute(&f, &p.commit).await.unwrap_err();
            assert_eq!(rep.commit, CommitState::NotStarted);
            assert!(rep.completed.is_empty());
            assert!(e.to_string().contains("not running"), "{e}");
            assert!(e.to_string().contains("nothing was changed"), "{e}");
            assert_eq!(f.calls(), vec![v(&["domstate", "vopnsense"])]);
        }
        assert!(p.overlay.exists() && p.saved_domain_xml.exists());
        // Transitional state: refused, overlay kept.
        let f = FakeCommandRunner::new();
        answer(&f, &v(&["domstate", "vopnsense"]), "in shutdown\n");
        let (rep, e) = *execute(&f, &p.commit).await.unwrap_err();
        assert!(rep.completed.is_empty() && e.to_string().contains("transitional"));
        assert_eq!(rep.commit, CommitState::NotStarted);
        // domstate itself fails: not started either.
        let f = FakeCommandRunner::new();
        failed(&f, &v(&["domstate", "vopnsense"]), "error: no connection");
        let (rep, _) = *execute(&f, &p.commit).await.unwrap_err();
        assert_eq!(rep.commit, CommitState::NotStarted);
        assert!(p.overlay.exists());
    }

    #[tokio::test]
    async fn commit_state_tells_how_far_the_commit_got() {
        // snapshot-2: the caller must know whether the base was touched.
        let dir = tempfile::tempdir().unwrap();
        let p = plan_firmware_snapshot(&target(dir.path()), t0()).unwrap();
        let commit = blockcommit_command("vopnsense", "vda", &p.overlay).unwrap();
        std::fs::write(&p.overlay, b"overlay").unwrap();
        std::fs::write(&p.saved_domain_xml, b"<domain/>").unwrap();

        // blockcommit fails: attempted (the base may be partly merged),
        // the overlay and the saved XML are kept.
        let f = FakeCommandRunner::new();
        answer(&f, &v(&["domstate", "vopnsense"]), "paused\n");
        failed(
            &f,
            &commit.argv(),
            "error: block commit failed: No space left",
        );
        let (rep, e) = *execute(&f, &p.commit).await.unwrap_err();
        assert_eq!(rep.commit, CommitState::Attempted);
        assert!(rep.completed.is_empty());
        assert!(e.to_string().contains("No space left"), "{e}");
        assert!(p.overlay.exists() && p.saved_domain_xml.exists());

        // The pivot succeeds but the cleanup fails: committed.
        std::fs::remove_file(&p.overlay).unwrap();
        std::fs::create_dir(&p.overlay).unwrap();
        std::fs::write(p.overlay.join("busy"), b"x").unwrap();
        let f = FakeCommandRunner::new();
        answer(&f, &v(&["domstate", "vopnsense"]), "running\n");
        answer(&f, &commit.argv(), "Successfully pivoted\n");
        let (rep, e) = *execute(&f, &p.commit).await.unwrap_err();
        assert_eq!(rep.commit, CommitState::Committed);
        assert_eq!(rep.completed.len(), 1);
        assert!(matches!(e, MaintenanceError::Io { .. }), "{e}");

        // The state is part of the report and serializes in snake_case.
        assert_eq!(
            serde_json::to_string(&CommitState::NotStarted).unwrap(),
            "\"not_started\""
        );
        assert_eq!(ExecReport::default().commit, CommitState::NotStarted);
    }

    #[tokio::test]
    async fn domain_activity_is_validated_and_queried() {
        let f = FakeCommandRunner::new();
        assert!(domain_is_active(&f, "bad name;").await.is_err());
        assert!(f.calls().is_empty());
        answer(&f, &v(&["domstate", "vm1"]), "idle\n");
        assert!(domain_is_active(&f, "vm1").await.unwrap());
        answer(&f, &v(&["domstate", "vm1"]), "shut off\n");
        assert!(!domain_is_active(&f, "vm1").await.unwrap());
        assert!(blockcommit_command("vm1", "vda", Path::new("relative")).is_err());
    }

    #[tokio::test]
    async fn snapshot_falls_back_without_quiesce() {
        let dir = tempfile::tempdir().unwrap();
        let p = plan_firmware_snapshot(&target(dir.path()), t0()).unwrap();
        let Step::RunWithFallback(q, nq, _) = &p.create[1] else {
            panic!("create step")
        };
        let f = FakeCommandRunner::new();
        f.push(
            &q.argv().iter().map(String::as_str).collect::<Vec<_>>(),
            Ok(CommandOutput {
                status: Some(1),
                stdout: String::new(),
                stderr: "error: QEMU guest agent is not connected".into(),
            }),
        );
        answer(&f, &nq.argv(), "Domain snapshot created\n");
        execute(&f, &p.create[1..]).await.unwrap();
        assert_eq!(f.calls(), vec![q.argv(), nq.argv()]);
    }

    #[tokio::test]
    async fn stop_forces_off_after_grace() {
        let f = FakeCommandRunner::new();
        answer(&f, &v(&["domstate", "vm1"]), "running\n");
        f.push(
            &v(&["shutdown", "vm1"])
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            Ok(CommandOutput {
                status: Some(1),
                stdout: String::new(),
                stderr: "error: agent".into(),
            }),
        );
        answer(&f, &v(&["domstate", "vm1"]), "running\n");
        answer(&f, &v(&["destroy", "vm1"]), "destroyed\n");
        let steps = [Step::StopDomain {
            domain: "vm1".into(),
            grace_secs: 1,
        }];
        execute(&f, &steps).await.unwrap();
        assert_eq!(f.calls().last().unwrap(), &v(&["destroy", "vm1"]));
        // Already off: nothing else is called.
        let f = FakeCommandRunner::new();
        answer(&f, &v(&["domstate", "vm1"]), "shut off\n");
        execute(&f, &steps).await.unwrap();
        assert_eq!(f.calls().len(), 1);
    }

    #[tokio::test]
    async fn failures_stop_execution() {
        let dir = tempfile::tempdir().unwrap();
        let p = plan_firmware_snapshot(&target(dir.path()), t0()).unwrap();
        let f = FakeCommandRunner::new();
        answer(&f, &argv_of(&p.create[0]), "<domain/>");
        let Step::RunWithFallback(q, nq, _) = &p.create[1] else {
            panic!("create step")
        };
        let failing = |spec: &CommandSpec| {
            f.push(
                &spec.argv().iter().map(String::as_str).collect::<Vec<_>>(),
                Ok(CommandOutput {
                    status: Some(1),
                    stdout: String::new(),
                    stderr: "error: unsupported".into(),
                }),
            );
        };
        failing(q);
        failing(nq);
        let (rep, e) = *execute(&f, &p.create).await.unwrap_err();
        assert_eq!(rep.completed.len(), 1);
        assert!(e.to_string().contains("error: unsupported"));
        // RemoveFile on a directory fails with an I/O error.
        let (_, e) = *execute(&f, &[Step::RemoveFile(dir.path().to_path_buf())])
            .await
            .unwrap_err();
        assert!(matches!(e, MaintenanceError::Io { .. }));
        // Missing file is fine.
        execute(&f, &[Step::RemoveFile(dir.path().join("nope"))])
            .await
            .unwrap();
    }
}
