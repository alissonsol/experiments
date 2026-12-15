//! Requirements: APP-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bb48b5-385c-4d60-ba01-8d1bc807c794
//!
//! Single-instance lock contention (design 7.5, APP-004) across processes:
//! a child process (this test binary re-executed in holder mode) takes the
//! controller's lock file and abstract instance socket; while it lives,
//! the lock reports the holder's pid, the abstract socket is refused and a
//! controller started with `daemon::prepare` exits with code 75 without
//! touching its state directory. When the holder dies, the kernel releases
//! both and a new controller starts.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use vopnsensed::auth::FakeAccounts;
use vopnsensed::daemon::{Args, DaemonError, prepare};
use vopnsensed::instance::{InstanceError, InstanceGuard, InstanceLock};

const HOLDER_ENV: &str = "VOP_ITEST_LOCK_HOLDER";

/// Holder mode: only does something when re-executed by the test below.
#[test]
fn lock_holder_child() {
    let Ok(spec) = std::env::var(HOLDER_ENV) else {
        return;
    };
    let (dir, name) = spec.split_once('|').expect("dir|name");
    let _lock = InstanceLock::acquire(Path::new(dir)).expect("child lock");
    let _guard = InstanceGuard::acquire(name).expect("child guard");
    let mut out = std::io::stdout();
    writeln!(out, "\nHELD {}", std::process::id()).expect("stdout");
    out.flush().expect("flush");
    // Hold until the parent closes stdin (or kills us).
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

struct Holder {
    child: Child,
    pid: u32,
}

impl Holder {
    fn spawn(dir: &Path, name: &str) -> Holder {
        let exe = std::env::current_exe().expect("test binary");
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "lock_holder_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HOLDER_ENV, format!("{}|{name}", dir.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn holder");
        let stdout = child.stdout.take().expect("stdout");
        let mut pid = None;
        for line in BufReader::new(stdout).lines() {
            let line = line.expect("line");
            // libtest prints "test name ... " before the test's own output.
            if let Some((_, p)) = line.split_once("HELD ") {
                pid = p.trim().parse().ok();
                break;
            }
        }
        let pid = pid.expect("holder acquired the lock");
        Holder { child, pid }
    }

    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn setup_args(state: PathBuf, sock: PathBuf, instance: &str, lock_dir: PathBuf) -> Args {
    Args {
        runtime_root_from: None,
        setup_mode: true,
        api_socket: Some(sock.display().to_string()),
        listen: Vec::new(),
        no_https: true,
        log_level: "info".into(),
        ui_dir: None,
        privileged_socket: PathBuf::from("/nonexistent/privileged.sock"),
        approval_key: Some(PathBuf::from("/nonexistent")),
        admin_group: vop_contracts::api::ADMIN_GROUP.into(),
        state_dir: Some(state),
        instance_socket: format!("@{instance}"),
        // A contended instance is refused at once (no handover wait), and
        // the setup controller watches a private install pointer.
        handover_wait_secs: 0,
        install_pointer: Some(lock_dir.join("install.toml")),
        lock_dir,
    }
}

fn admin_accounts() -> Arc<FakeAccounts> {
    let a = Arc::new(FakeAccounts::new());
    a.add_user(
        nix::unistd::getuid().as_raw(),
        "tester",
        &[vop_contracts::api::ADMIN_GROUP],
    );
    a
}

#[test]
fn contention_between_processes() {
    if std::env::var(HOLDER_ENV).is_ok() {
        return;
    }
    let dir = tempfile::tempdir().expect("tmp");
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("chmod");
    let lock_dir = dir.path().join("run");
    let name = format!("vop-itest-{}", uuid::Uuid::new_v4().simple());
    let holder = Holder::spawn(&lock_dir, &name);

    // The lock file names the holder.
    match InstanceLock::acquire(&lock_dir) {
        Err(InstanceError::AlreadyRunning { pid, path }) => {
            assert_eq!(pid, Some(holder.pid));
            assert_eq!(path, lock_dir.join(vopnsensed::instance::LOCK_FILE));
        }
        other => panic!("lock not contended: {other:?}"),
    }
    // The abstract instance socket is taken.
    assert!(matches!(
        InstanceGuard::acquire(&name),
        Err(InstanceError::AlreadyRunning { .. })
    ));
    // A controller is refused with exit code 75 before touching state.
    let state = dir.path().join("setup");
    let sock = dir.path().join("api.sock");
    let args = setup_args(state.clone(), sock.clone(), &name, lock_dir.clone());
    let err = prepare(&args, admin_accounts()).expect_err("second instance refused");
    assert!(
        matches!(
            err,
            DaemonError::Instance(InstanceError::AlreadyRunning { .. })
        ),
        "{err:?}"
    );
    assert_eq!(err.exit_code(), 75);
    assert!(!state.exists(), "state directory untouched");
    assert!(!sock.exists(), "API socket not bound");

    // The holder dies (no clean shutdown): the kernel releases both.
    holder.kill();
    let lock = InstanceLock::acquire(&lock_dir).expect("lock free after holder death");
    let written = std::fs::read_to_string(lock.path()).expect("lock file");
    assert_eq!(written.trim(), std::process::id().to_string());
    drop(lock);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    rt.block_on(async {
        let prepared = prepare(&args, admin_accounts()).expect("controller starts");
        assert!(prepared.ctx.is_setup());
        // And now the controller itself holds the instance socket.
        assert!(matches!(
            InstanceGuard::acquire(&name),
            Err(InstanceError::AlreadyRunning { .. })
        ));
        let again = prepare(&args, admin_accounts()).expect_err("refused");
        assert_eq!(again.exit_code(), 75);
        drop(prepared);
        assert!(InstanceGuard::acquire(&name).is_ok(), "released on drop");
    });
}
