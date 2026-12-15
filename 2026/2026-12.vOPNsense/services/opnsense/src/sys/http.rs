//! Requirements: IMG-001, IMG-002
//!
//! `reqwest`-based [`HttpFetch`] implementation used for the official
//! mirror (system trust roots through rustls; plain HTTP is allowed only
//! for loopback test servers).

use super::{FetchError, FetchResponse, HttpFetch};
use async_trait::async_trait;
use futures::StreamExt;
use std::time::Duration;
use url::Url;

/// Real HTTP(S) fetcher.
#[derive(Debug, Clone)]
pub struct ReqwestFetcher {
    client: reqwest::Client,
}

impl ReqwestFetcher {
    /// Builds a fetcher with connect/read timeouts and no automatic
    /// decompression (checksums are over the transferred bytes).
    pub fn new() -> Result<Self, FetchError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(120))
            .user_agent(concat!("vopnsense/", env!("CARGO_PKG_VERSION")))
            .https_only(false)
            .build()
            .map_err(|e| FetchError::Transport(e.to_string()))?;
        Ok(ReqwestFetcher { client })
    }

    fn check_scheme(url: &Url) -> Result<(), FetchError> {
        let loopback = url
            .host_str()
            .is_some_and(|h| h == "127.0.0.1" || h == "localhost" || h == "[::1]");
        if url.scheme() == "https" || (url.scheme() == "http" && loopback) {
            Ok(())
        } else {
            Err(FetchError::Transport(format!(
                "refusing non-HTTPS URL {url}"
            )))
        }
    }
}

/// The error with its source chain ("error sending request" alone hides
/// whether the connection was reset, timed out or refused).
fn transport(e: reqwest::Error) -> FetchError {
    let mut msg = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    FetchError::Transport(msg)
}

#[async_trait]
impl HttpFetch for ReqwestFetcher {
    async fn get_bytes(&self, url: &Url, max_bytes: usize) -> Result<Vec<u8>, FetchError> {
        Self::check_scheme(url)?;
        let resp = self
            .client
            .get(url.clone())
            .send()
            .await
            .map_err(transport)?;
        if !resp.status().is_success() {
            return Err(FetchError::Status(resp.status().as_u16()));
        }
        let mut out = Vec::new();
        let mut body = resp.bytes_stream();
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(transport)?;
            if out.len() + chunk.len() > max_bytes {
                return Err(FetchError::TooLarge(max_bytes));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    async fn get_stream(&self, url: &Url, offset: u64) -> Result<FetchResponse, FetchError> {
        Self::check_scheme(url)?;
        let mut req = self.client.get(url.clone());
        if offset > 0 {
            req = req.header("Range", format!("bytes={offset}-"));
        }
        let resp = req.send().await.map_err(transport)?;
        let status = resp.status().as_u16();
        if !(status == 200 || status == 206) {
            return Err(FetchError::Status(status));
        }
        let content_length = resp.content_length();
        let body = resp.bytes_stream().map(|r| r.map_err(transport)).boxed();
        Ok(FetchResponse {
            status,
            content_length,
            body,
        })
    }
}
