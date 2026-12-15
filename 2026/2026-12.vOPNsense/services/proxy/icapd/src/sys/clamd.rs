//! Requirements: AV-002, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428e2c0c-08ff-4d74-8e84-b9bd154cadb4
//!
//! clamd connector: opens the clamd Unix socket and runs the `INSTREAM`
//! protocol of [`crate::clamd`].

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncRead;
use tokio::net::UnixStream;

use crate::clamd::{AvScanner, ClamdError, ClamdVerdict, instream, version};

/// clamd over its local Unix socket.
#[derive(Debug, Clone)]
pub struct UnixClamd {
    path: PathBuf,
    timeout: Duration,
}

impl UnixClamd {
    /// Scanner using `path` with a per-scan `timeout`.
    pub fn new(path: impl Into<PathBuf>, timeout: Duration) -> Self {
        UnixClamd {
            path: path.into(),
            timeout,
        }
    }
}

#[async_trait]
impl AvScanner for UnixClamd {
    async fn scan(
        &self,
        data: &mut (dyn AsyncRead + Send + Unpin),
    ) -> Result<ClamdVerdict, ClamdError> {
        let mut s = UnixStream::connect(&self.path).await?;
        instream(&mut s, data, self.timeout).await
    }

    async fn version(&self) -> Result<String, ClamdError> {
        let mut s = UnixStream::connect(&self.path).await?;
        version(&mut s, self.timeout).await
    }
}
