//! Requirements: IMG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ba78a5-d45e-4884-9572-8902e494b9f9
//!
//! Test helpers: cached RSA test keys and signing (tests only).

use rsa::pkcs8::EncodePublicKey;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

static KEYS: OnceLock<Mutex<HashMap<usize, RsaPrivateKey>>> = OnceLock::new();

/// A cached 2048-bit test key pair (generated once per index and process).
pub fn test_key(i: usize) -> (RsaPrivateKey, RsaPublicKey) {
    let m = KEYS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = m.lock().expect("lock");
    let sk = g
        .entry(i)
        .or_insert_with(|| RsaPrivateKey::new(&mut rand::rng(), 2048).expect("keygen"))
        .clone();
    let pk = sk.to_public_key();
    (sk, pk)
}

/// PEM of the public half of [`test_key`].
pub fn test_key_pem(i: usize) -> String {
    let (_, pk) = test_key(i);
    pk.to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .expect("pem")
}

/// PKCS#1 v1.5 SHA-256 signature of `data`.
pub fn sign_sha256(sk: &RsaPrivateKey, data: &[u8]) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(data).into();
    crate::rsa_pkcs1::sign_sha256(sk, &digest).expect("sign")
}

/// bzip2-compresses `data`.
pub fn bz2(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
    enc.write_all(data).expect("compress");
    enc.finish().expect("finish")
}

/// In-memory [`crate::sys::HttpFetch`] fake.
#[derive(Default)]
pub struct FakeFetch {
    files: Mutex<HashMap<String, Result<Vec<u8>, crate::sys::FetchError>>>,
    /// Answer range requests with 206 (otherwise 200 with the full body).
    pub ignore_range: bool,
    /// Fail the stream after this many bytes (once).
    pub cut_after: Mutex<Option<usize>>,
    /// Override the stream length to simulate a dishonest or interrupted mirror.
    pub reported_length: Option<u64>,
    /// Offsets requested by `get_stream`.
    pub requested_offsets: Mutex<Vec<u64>>,
}

impl FakeFetch {
    /// Serves `body` at `url`.
    pub fn add(&mut self, url: &str, body: &[u8]) {
        self.files
            .lock()
            .expect("lock")
            .insert(url.to_owned(), Ok(body.to_vec()));
    }

    /// Fails `url` with `err`.
    pub fn fail(&mut self, url: &str, err: crate::sys::FetchError) {
        self.files
            .lock()
            .expect("lock")
            .insert(url.to_owned(), Err(err));
    }

    fn lookup(&self, url: &url::Url) -> Result<Vec<u8>, crate::sys::FetchError> {
        self.files
            .lock()
            .expect("lock")
            .get(url.as_str())
            .cloned()
            .unwrap_or(Err(crate::sys::FetchError::Status(404)))
    }
}

#[async_trait::async_trait]
impl crate::sys::HttpFetch for FakeFetch {
    async fn get_bytes(
        &self,
        url: &url::Url,
        max: usize,
    ) -> Result<Vec<u8>, crate::sys::FetchError> {
        let b = self.lookup(url)?;
        if b.len() > max {
            return Err(crate::sys::FetchError::TooLarge(max));
        }
        Ok(b)
    }

    async fn get_stream(
        &self,
        url: &url::Url,
        offset: u64,
    ) -> Result<crate::sys::FetchResponse, crate::sys::FetchError> {
        use futures::StreamExt;
        self.requested_offsets.lock().expect("lock").push(offset);
        let b = self.lookup(url)?;
        let (status, body) = if offset > 0 && !self.ignore_range {
            (206, b.get(offset as usize..).unwrap_or_default().to_vec())
        } else {
            (200, b)
        };
        let cut = self.cut_after.lock().expect("lock").take();
        let mut chunks: Vec<Result<bytes::Bytes, crate::sys::FetchError>> = Vec::new();
        let limit = cut.unwrap_or(body.len()).min(body.len());
        for c in body[..limit].chunks(1000) {
            chunks.push(Ok(bytes::Bytes::copy_from_slice(c)));
        }
        if cut.is_some() {
            chunks.push(Err(crate::sys::FetchError::Interrupted(
                "connection reset".into(),
            )));
        }
        Ok(crate::sys::FetchResponse {
            status,
            content_length: self.reported_length.or(Some(body.len() as u64)),
            body: futures::stream::iter(chunks).boxed(),
        })
    }
}
