//! Requirements: CERT-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4297c792-8948-43b5-831f-471167dfd6ff
//!
//! The real `vop-guestd enroll-serve` child started through
//! `ProcessIsolation`: it binds, then must confine itself before it
//! reports ready. Tests run unprivileged, so the chroot fails and the child
//! must refuse to serve (fail closed) and say why.

use std::path::Path;
use vop_guestd::enroll_page::{ChildSpec, FileMeta, ListenSpec, PageIsolation};
use vop_guestd::sys::enroll_isolation::ProcessIsolation;

fn spec() -> ChildSpec {
    ChildSpec {
        setup: None,
        disable_at: None,
        listeners: vec![ListenSpec {
            addr: "127.0.0.1:0".parse().expect("addr"),
            network: "LAN".into(),
        }],
        files: vec![FileMeta {
            name: "INSTALL.md".into(),
            size: 3,
            sha256: "0".repeat(64),
        }],
    }
}

#[tokio::test]
async fn child_refuses_to_serve_without_confinement() {
    if nix::unistd::geteuid().is_root() {
        return; // As root the child really confines itself; not hermetic.
    }
    let dir = tempfile::tempdir().expect("tmp");
    let bin = Path::new(env!("CARGO_BIN_EXE_vop-guestd"));
    for user in ["nobody", "root", "no-such-user-vop"] {
        let iso = ProcessIsolation::new(bin, dir.path(), user);
        let mut child = iso.spawn(&spec()).await.expect("spawned");
        assert!(child.ready.bound.is_empty(), "{user}: {:?}", child.ready);
        assert!(
            child.ready.errors[0].contains("confinement failed"),
            "{user}: {:?}",
            child.ready.errors
        );
        assert!(child.events.recv().await.is_none(), "child exited");
        child.task.await.expect("supervisor");
    }
    let missing = ProcessIsolation::new(&dir.path().join("nope"), dir.path(), "nobody");
    assert!(missing.spawn(&spec()).await.is_err());
}
