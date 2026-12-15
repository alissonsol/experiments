//! Requirements: APP-004, APP-005, GUI-002, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c69b2a-c68e-4298-ad92-3b2c070369e1
//!
//! End-to-end tests of the real binaries: a setup-mode `vopnsensed` in a
//! temporary directory (own Unix socket, loopback HTTPS on an ephemeral
//! port), `vopnsensectl` against it, single-instance refusal and clean
//! SIGTERM shutdown. Nothing outside the temporary directory is touched.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn start(state: &Path, sock: &Path, instance: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_vopnsensed"))
        .args([
            "--setup-mode",
            "--listen",
            "127.0.0.1:0",
            "--log-level",
            "warn",
        ])
        .arg("--state-dir")
        .arg(state)
        .arg("--api-socket")
        .arg(sock)
        .arg("--instance-socket")
        .arg(instance)
        .env_remove("NOTIFY_SOCKET")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn vopnsensed")
}

fn ctl(sock: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vopnsensectl"))
        .args(args)
        .env("VOPNSENSE_API_SOCK", sock)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::null())
        .output()
        .expect("run vopnsensectl");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn wait_exit(child: &mut Child, limit: Duration) -> Option<i32> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            return st.code();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[test]
fn setup_controller_serves_ctl_refuses_a_second_instance_and_stops_on_sigterm() {
    let dir = tempfile::tempdir().expect("tmp");
    let state = dir.path().join("setup");
    let sock = dir.path().join("api.sock");
    // A private instance socket so the test never meets a real controller.
    let instance = format!("@vop-e2e-{}-{}", std::process::id(), dir.path().display());
    let mut first = start(&state, &sock, &instance);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut status = (-1, String::new());
    while Instant::now() < deadline {
        status = ctl(&sock, &["status", "--json"]);
        if status.0 == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(status.0, 0, "status never succeeded: {}", status.1);
    let v: serde_json::Value = serde_json::from_str(&status.1).expect("json");
    assert!(v["capabilities"].is_array());
    let (code, url) = ctl(&sock, &["login-url"]);
    assert_eq!(code, 0);
    assert!(url.contains("/login#ott="), "{url}");
    // Usage error.
    assert_eq!(ctl(&sock, &["no-such-command"]).0, 64);
    // A second controller is refused (APP-004), on the same state and on
    // another state directory alike (the abstract instance socket).
    let mut second = start(&state, &dir.path().join("other.sock"), &instance);
    assert_eq!(wait_exit(&mut second, Duration::from_secs(20)), Some(75));
    let mut third = start(
        &dir.path().join("elsewhere"),
        &dir.path().join("third.sock"),
        &instance,
    );
    assert_eq!(wait_exit(&mut third, Duration::from_secs(20)), Some(75));
    assert!(!dir.path().join("elsewhere").exists());
    // SIGTERM: graceful stop, socket removed.
    let pid = nix::unistd::Pid::from_raw(i32::try_from(first.id()).expect("pid"));
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).expect("signal");
    assert_eq!(wait_exit(&mut first, Duration::from_secs(30)), Some(0));
    assert!(!sock.exists());
    assert_eq!(ctl(&sock, &["status"]).0, 69);
}

#[test]
fn missing_mode_is_a_configuration_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_vopnsensed"))
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(78));
}
