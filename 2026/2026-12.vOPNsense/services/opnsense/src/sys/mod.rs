//! Requirements: IMG-001, IMG-002, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f2c573-c390-4708-9948-e00064d6ed63
//!
//! Side-effecting adapters behind traits. Only real network downloads live
//! here ([`http::ReqwestFetcher`]); tests use in-memory fakes or `wiremock`
//! servers on 127.0.0.1.

pub mod http;

use async_trait::async_trait;
use bytes::Bytes;
use futures::stream::BoxStream;
use url::Url;

/// HTTP fetch errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// Non-success HTTP status.
    #[error("HTTP status {0}")]
    Status(u16),
    /// A connection was interrupted or the mirror is temporarily unavailable.
    #[error("interrupted transfer: {0}")]
    Interrupted(String),
    /// A partial response cannot be safely appended.
    #[error("invalid Content-Range for requested byte offset {0}")]
    InvalidRange(u64),
    /// Other transport failure, including rejected TLS or redirects.
    #[error("transport error: {0}")]
    Transport(String),
    /// The response exceeded the allowed size.
    #[error("response larger than {0} bytes")]
    TooLarge(usize),
}

/// A streamed response body.
pub struct FetchResponse {
    /// HTTP status (200 or 206).
    pub status: u16,
    /// Content length of this response, if announced.
    pub content_length: Option<u64>,
    /// Body chunks.
    pub body: BoxStream<'static, Result<Bytes, FetchError>>,
}

impl std::fmt::Debug for FetchResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchResponse")
            .field("status", &self.status)
            .field("content_length", &self.content_length)
            .finish_non_exhaustive()
    }
}

/// Minimal HTTP client used for mirror discovery and downloads.
#[async_trait]
pub trait HttpFetch: Send + Sync {
    /// GETs a small resource fully (listing pages, checksums, signatures,
    /// keys). Fails with [`FetchError::TooLarge`] above `max_bytes`.
    async fn get_bytes(&self, url: &Url, max_bytes: usize) -> Result<Vec<u8>, FetchError>;

    /// GETs a resource as a stream, starting at byte `offset` (a `Range`
    /// request when `offset > 0`). A server ignoring the range answers 200.
    async fn get_stream(&self, url: &Url, offset: u64) -> Result<FetchResponse, FetchError>;
}
