//! Requirements: GUI-001, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42502fe6-5f73-48fb-af3f-801352e5784d
//!
//! Single-instance guard of the native shell (design 21.4). The window
//! closes to the tray, so launching the GUI again (desktop entry,
//! `vopnsensectl open-gui --native`) must show the running instance instead
//! of starting a second tray icon, relay and notifier. The first instance
//! binds the abstract Unix socket `@vopnsense-native-<uid>`; a later one
//! finds it in use, sends `show` and exits. Both sides check `SO_PEERCRED`
//! so another local user can neither raise nor impersonate the instance.
//! This is local IPC only; no network listener exists.

use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// Message asking the running instance to show its window.
pub const SHOW: &[u8] = b"show";
/// Longest message read from a peer.
const MAX_MESSAGE: u64 = 16;

/// Abstract socket name (without the leading `@`) of `uid`'s instance.
pub fn instance_name(uid: u32) -> String {
    format!("vopnsense-native-{uid}")
}

/// Outcome of [`claim`].
#[derive(Debug)]
pub enum Claim {
    /// This process is the first instance; serve the listener.
    Primary(UnixListener),
    /// Another instance of the same user was asked to show itself.
    Forwarded,
}

fn abstract_path(name: &str) -> String {
    format!("\0{name}")
}

/// Claims the instance socket `@name`, or forwards `show` to its owner.
///
/// Fails with `PermissionDenied` when the socket is held by another uid
/// (the caller then runs without the guard).
pub async fn claim(name: &str, own_uid: u32) -> io::Result<Claim> {
    match UnixListener::bind(abstract_path(name)) {
        Ok(listener) => Ok(Claim::Primary(listener)),
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
            let mut stream = UnixStream::connect(abstract_path(name)).await?;
            let peer = stream.peer_cred()?.uid();
            if peer != own_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("instance socket held by uid {peer}"),
                ));
            }
            stream.write_all(SHOW).await?;
            stream.shutdown().await?;
            Ok(Claim::Forwarded)
        }
        Err(e) => Err(e),
    }
}

/// Reads one request; true when it is a `show` from `own_uid`.
async fn is_show(mut stream: UnixStream, own_uid: u32) -> bool {
    if !stream.peer_cred().is_ok_and(|c| c.uid() == own_uid) {
        return false;
    }
    let mut buf = Vec::new();
    let mut limited = (&mut stream).take(MAX_MESSAGE);
    let read = limited.read_to_end(&mut buf);
    match tokio::time::timeout(std::time::Duration::from_secs(2), read).await {
        Ok(Ok(_)) => buf.trim_ascii() == SHOW,
        _ => false,
    }
}

/// Serves the instance socket: calls `on_show` for every valid `show`.
pub async fn serve(listener: UnixListener, own_uid: u32, on_show: impl Fn() + Send + 'static) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        if is_show(stream, own_uid).await {
            on_show();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn uid() -> u32 {
        crate::uds_bridge::own_uid().unwrap()
    }

    fn unique(tag: &str) -> String {
        format!("vopnsense-native-test-{tag}-{}", std::process::id())
    }

    async fn wait_for(count: &AtomicUsize, n: usize) {
        for _ in 0..200 {
            if count.load(Ordering::SeqCst) >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {n} show requests");
    }

    #[test]
    fn names_are_per_user() {
        assert_eq!(instance_name(1000), "vopnsense-native-1000");
    }

    #[tokio::test]
    async fn second_instance_forwards_show_to_the_first() {
        let name = unique("fwd");
        let Claim::Primary(listener) = claim(&name, uid()).await.unwrap() else {
            panic!("first claim must be primary")
        };
        let shows = Arc::new(AtomicUsize::new(0));
        let counter = shows.clone();
        let server = tokio::spawn(serve(listener, uid(), move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        assert!(matches!(
            claim(&name, uid()).await.unwrap(),
            Claim::Forwarded
        ));
        wait_for(&shows, 1).await;
        assert!(matches!(
            claim(&name, uid()).await.unwrap(),
            Claim::Forwarded
        ));
        wait_for(&shows, 2).await;

        // Garbage is ignored.
        let mut s = UnixStream::connect(abstract_path(&name)).await.unwrap();
        s.write_all(b"quit everything now please").await.unwrap();
        s.shutdown().await.unwrap();
        drop(s);
        // An abandoned connection does not block later requests.
        let idle = UnixStream::connect(abstract_path(&name)).await.unwrap();
        drop(idle);
        assert!(matches!(
            claim(&name, uid()).await.unwrap(),
            Claim::Forwarded
        ));
        wait_for(&shows, 3).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(shows.load(Ordering::SeqCst), 3);
        server.abort();
    }

    #[tokio::test]
    async fn foreign_owner_or_sender_is_refused() {
        let name = unique("foreign");
        let Claim::Primary(listener) = claim(&name, uid()).await.unwrap() else {
            panic!("first claim must be primary")
        };
        // We pretend to be another uid: the holder is not trusted.
        let err = claim(&name, uid().wrapping_add(1)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // A server expecting another uid ignores our `show`.
        let shows = Arc::new(AtomicUsize::new(0));
        let counter = shows.clone();
        let server = tokio::spawn(serve(listener, uid().wrapping_add(1), move || {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        let mut s = UnixStream::connect(abstract_path(&name)).await.unwrap();
        // The server may already have dropped us (broken pipe): either way
        // nothing is shown.
        let _ = s.write_all(SHOW).await;
        let _ = s.shutdown().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(shows.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn other_bind_errors_are_reported() {
        let long = "x".repeat(200);
        assert!(claim(&long, uid()).await.is_err());
    }
}
