//! Requirements: VM-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42149742-3d19-4e5e-b6fb-5e8b7f54e661
//! Reads the guest serial console from its Unix socket
//! (`/run/vopnsense/console.sock`, design 10.1) into a [`ConsoleTail`].

use crate::console::ConsoleTail;
use crate::error::{VirtError, VirtResult};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;

/// Connects to the console socket and appends everything read to `tail`
/// until EOF, an error, or `duration` elapsed. Returns the bytes read. The
/// connection is read-only: nothing is written to the guest.
pub async fn read_console(
    path: &Path,
    tail: Arc<Mutex<ConsoleTail>>,
    duration: Duration,
) -> VirtResult<usize> {
    let mut stream = UnixStream::connect(path)
        .await
        .map_err(|e| VirtError::Path {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;
    let mut total = 0usize;
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + duration;
    loop {
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Err(_) | Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                return Err(VirtError::Path {
                    path: path.to_path_buf(),
                    reason: e.to_string(),
                });
            }
        };
        total += n;
        tail.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_bytes(&buf[..n]);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn reads_until_eof() {
        let dir = tempfile::tempdir().expect("tmp");
        let sock = dir.path().join("console.sock");
        let listener = UnixListener::bind(&sock).expect("bind");
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"FreeBSD/amd64 (OPNsense)\nlogin: ").await;
            }
        });
        let tail = Arc::new(Mutex::new(ConsoleTail::default()));
        let n = read_console(&sock, tail.clone(), Duration::from_secs(5))
            .await
            .expect("read");
        assert_eq!(n, 32);
        assert_eq!(
            tail.lock().expect("l").lines(),
            vec!["FreeBSD/amd64 (OPNsense)", "login: "]
        );
        assert!(
            read_console(&dir.path().join("none"), tail, Duration::from_millis(10))
                .await
                .is_err()
        );
    }
}
