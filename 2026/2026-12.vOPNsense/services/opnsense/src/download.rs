//! Requirements: IMG-002, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bca2b7-a614-4216-a765-98891b730daf
//!
//! Resumable image download and verification (design 11.1, AT-06).
//!
//! [`DownloadPlan`] fixes every path: the compressed image is written to
//! `<name>.bz2.partial` (resumed with a `Range` request when it exists), its
//! SHA-256 is checked against the release checksum file, it is decompressed
//! with streaming bzip2 into `<name>.partial` while hashing, and the
//! signature is verified over the decompressed image with the pinned key
//! ring. Only then is the image renamed to its final name and a manifest
//! (`<name>.json`, a [`StoredImage`]) written. A verification failure
//! deletes both partial files and never exposes an installable image.

use crate::images::{MAX_METADATA_BYTES, ReleaseFiles, StoredImage};
use crate::sys::{FetchError, HttpFetch};
use crate::verify::{self, KeyRing, VerifyError};
use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use vop_domain::UtcTimestamp;

/// Default ceiling for a decompressed image (bzip2 bomb guard): 64 GiB.
pub const DEFAULT_MAX_IMAGE_BYTES: u64 = 64 << 30;

/// Download errors.
#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    /// Network failure; the `.partial` file is kept for resumption.
    #[error("download of {url} failed (resumable): {source}")]
    Fetch {
        /// URL.
        url: String,
        /// Cause.
        source: FetchError,
    },
    /// Verification failure; partial files were deleted.
    #[error("verification failed: {0}")]
    Verify(#[from] VerifyError),
    /// Decompression failure; partial files were deleted.
    #[error("decompression failed: {0}")]
    Decompress(String),
    /// Decompressed image exceeds the configured ceiling.
    #[error("decompressed image exceeds {0} bytes")]
    TooLarge(u64),
    /// Local I/O failure.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> DownloadError + '_ {
    move |source| DownloadError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Paths and URLs of one image acquisition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadPlan {
    /// Release files.
    pub files: ReleaseFiles,
    /// `<dir>/<image>.bz2.partial`.
    pub compressed_partial: PathBuf,
    /// `<dir>/<image>.partial`.
    pub image_partial: PathBuf,
    /// `<dir>/<image>` (exists only after verification).
    pub image_final: PathBuf,
    /// `<dir>/<image>.json` manifest.
    pub manifest: PathBuf,
}

impl DownloadPlan {
    /// Plans an acquisition into `dir` (normally `<root>/images`).
    pub fn new(files: ReleaseFiles, dir: &Path) -> DownloadPlan {
        let name = files.kind.image_name(&files.version);
        DownloadPlan {
            compressed_partial: dir.join(format!(
                "{}.partial",
                files.kind.compressed_name(&files.version)
            )),
            image_partial: dir.join(format!("{name}.partial")),
            image_final: dir.join(&name),
            manifest: dir.join(format!("{name}.json")),
            files,
        }
    }

    /// Bytes already downloaded (resume offset).
    pub fn resume_offset(&self) -> u64 {
        std::fs::metadata(&self.compressed_partial)
            .map(|m| m.len())
            .unwrap_or(0)
    }

    fn discard_partials(&self) {
        // Best effort: a missing file is fine.
        let _ = std::fs::remove_file(&self.compressed_partial);
        let _ = std::fs::remove_file(&self.image_partial);
    }
}

/// Progress callback payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Bytes of the compressed image on disk / total if known.
    Downloading {
        /// Done.
        done: u64,
        /// Total.
        total: Option<u64>,
    },
    /// Checksum verified.
    ChecksumOk,
    /// Decompressed bytes.
    Decompressing {
        /// Done.
        done: u64,
    },
    /// Signature verified; image installed.
    Verified,
}

/// Downloads and verifies the image described by `plan`.
pub async fn acquire(
    fetch: &dyn HttpFetch,
    plan: &DownloadPlan,
    keys: &KeyRing,
    max_image_bytes: u64,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<StoredImage, DownloadError> {
    if let Some(parent) = plan.image_final.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(io_err(parent))?;
    }
    let small = |url: &url::Url| {
        let url = url.clone();
        async move {
            fetch
                .get_bytes(&url, MAX_METADATA_BYTES)
                .await
                .map_err(|source| DownloadError::Fetch {
                    url: url.to_string(),
                    source,
                })
        }
    };
    let sums_text = small(&plan.files.checksums).await?;
    let sig_bytes = small(&plan.files.signature).await?;
    let checksums = verify::parse_checksums(&String::from_utf8_lossy(&sums_text))?;
    let signature = verify::decode_signature(&sig_bytes)?;

    // Each interruption leaves only flushed bytes in the partial. Reopen
    // the file and request just the tail. Never retry verification failures.
    for attempt in 0..3 {
        match download_resumable(fetch, plan, progress).await {
            Err(DownloadError::Fetch {
                source: FetchError::Interrupted(_),
                ..
            }) if attempt < 2 => {
                tokio::time::sleep(std::time::Duration::from_millis(250 << attempt)).await;
            }
            result => {
                result?;
                break;
            }
        }
    }

    let compressed_name = plan.files.kind.compressed_name(&plan.files.version);
    // Hashing the full image must not hold up health checks or other
    // connection deadlines on the async runtime.
    let compressed = plan.compressed_partial.clone();
    let bz_hash = tokio::task::spawn_blocking(move || verify::sha256_file(&compressed))
        .await
        .map_err(|e| io_err(&plan.compressed_partial)(std::io::Error::other(e)))?
        .inspect_err(|_| plan.discard_partials())?;
    if let Err(e) = verify::check_checksum(&checksums, &compressed_name, &hex::encode(bz_hash)) {
        plan.discard_partials();
        return Err(e.into());
    }
    progress(Progress::ChecksumOk);

    let src = plan.compressed_partial.clone();
    let dst = plan.image_partial.clone();
    let decompressed =
        tokio::task::spawn_blocking(move || decompress_hashing(&src, &dst, max_image_bytes))
            .await
            .map_err(|e| DownloadError::Decompress(e.to_string()))
            .and_then(|r| r);
    let digest = match decompressed {
        Ok((digest, n)) => {
            progress(Progress::Decompressing { done: n });
            digest
        }
        Err(e) => {
            plan.discard_partials();
            return Err(e);
        }
    };
    let fingerprint = match keys.verify_digest(&plan.files.version.series(), &digest, &signature) {
        Ok(fp) => fp,
        Err(e) => {
            plan.discard_partials();
            return Err(e.into());
        }
    };
    tokio::fs::rename(&plan.image_partial, &plan.image_final)
        .await
        .map_err(io_err(&plan.image_final))?;
    // The compressed copy is no longer needed once the image is verified.
    let _ = tokio::fs::remove_file(&plan.compressed_partial).await;
    let stored = StoredImage {
        version: plan.files.version,
        kind: plan.files.kind,
        path: plan.image_final.clone(),
        verified_at: UtcTimestamp::now(),
        sha256: hex::encode(digest),
        key_fingerprint: fingerprint,
        provisioned_ok: false,
    };
    let json = serde_json::to_vec_pretty(&stored).map_err(|e| DownloadError::Io {
        path: plan.manifest.clone(),
        source: std::io::Error::other(e),
    })?;
    let manifest = plan.manifest.clone();
    tokio::task::spawn_blocking(move || {
        vop_storage::atomic::atomic_write_mode(&manifest, &json, 0o644)
            .map_err(|e| std::io::Error::other(e.to_string()))
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))
    .and_then(|r| r)
    .map_err(io_err(&plan.manifest))?;
    progress(Progress::Verified);
    Ok(stored)
}

async fn download_resumable(
    fetch: &dyn HttpFetch,
    plan: &DownloadPlan,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<(), DownloadError> {
    let url = &plan.files.image;
    let fetch_err = |source| DownloadError::Fetch {
        url: url.to_string(),
        source,
    };
    let mut offset = match tokio::fs::metadata(&plan.compressed_partial).await {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(io_err(&plan.compressed_partial)(e)),
    };
    let resp = match fetch.get_stream(url, offset).await {
        // Range not satisfiable: the partial file is unusable; restart.
        Err(FetchError::Status(416)) if offset > 0 => {
            // Preserve the partial until a fresh response is available.
            offset = 0;
            fetch.get_stream(url, offset).await.map_err(fetch_err)?
        }
        other => other.map_err(fetch_err)?,
    };
    let append = resp.status == 206 && offset > 0;
    if resp.status != 200 && !append {
        return Err(fetch_err(FetchError::Status(resp.status)));
    }
    let mut done = if append { offset } else { 0 };
    let total = resp
        .content_length
        .map(|n| {
            n.checked_add(done)
                .ok_or_else(|| fetch_err(FetchError::InvalidRange(done)))
        })
        .transpose()?;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .open(&plan.compressed_partial)
        .await
        .map_err(io_err(&plan.compressed_partial))?;
    if append
        && file
            .metadata()
            .await
            .map_err(io_err(&plan.compressed_partial))?
            .len()
            != offset
    {
        return Err(fetch_err(FetchError::InvalidRange(offset)));
    }
    let mut body = resp.body;
    while let Some(chunk) = body.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                file.flush()
                    .await
                    .map_err(io_err(&plan.compressed_partial))?;
                return Err(fetch_err(e));
            }
        };
        let next = done
            .checked_add(chunk.len() as u64)
            .filter(|n| total.is_none_or(|t| *n <= t))
            .ok_or_else(|| fetch_err(FetchError::InvalidRange(done)))?;
        file.write_all(&chunk)
            .await
            .map_err(io_err(&plan.compressed_partial))?;
        done = next;
        progress(Progress::Downloading { done, total });
    }
    file.flush()
        .await
        .map_err(io_err(&plan.compressed_partial))?;
    if let Some(expected) = total
        && expected != done
    {
        return Err(fetch_err(FetchError::Interrupted(format!(
            "received {done} of {expected} bytes"
        ))));
    }
    file.sync_all()
        .await
        .map_err(io_err(&plan.compressed_partial))?;
    Ok(())
}

/// Decompresses a (multi-stream) bzip2 file into `dst`, returning the
/// SHA-256 and size of the decompressed data.
pub fn decompress_hashing(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
) -> Result<([u8; 32], u64), DownloadError> {
    let input = std::fs::File::open(src).map_err(io_err(src))?;
    let mut dec = bzip2::read::MultiBzDecoder::new(std::io::BufReader::new(input));
    let mut out = std::io::BufWriter::new(std::fs::File::create(dst).map_err(io_err(dst))?);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = dec
            .read(&mut buf)
            .map_err(|e| DownloadError::Decompress(e.to_string()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes {
            return Err(DownloadError::TooLarge(max_bytes));
        }
        h.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(io_err(dst))?;
    }
    out.flush().map_err(io_err(dst))?;
    out.get_ref().sync_all().map_err(io_err(dst))?;
    Ok((h.finalize().into(), total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::images::{ImageKind, ReleaseVersion};
    use crate::test_support::{FakeFetch, bz2, sign_sha256, test_key, test_key_pem};
    use base64::Engine;
    use std::sync::Mutex;

    struct Fixture {
        fetch: FakeFetch,
        plan: DownloadPlan,
        ring: KeyRing,
        image: Vec<u8>,
        _dir: tempfile::TempDir,
    }

    fn fixture(tamper_sig: bool, tamper_sum: bool) -> Fixture {
        let dir = tempfile::tempdir().expect("dir");
        let v = ReleaseVersion::parse_stable("99.1").expect("v");
        let m = url::Url::parse("https://m.example/").expect("u");
        let files = ReleaseFiles::new(&m, v, ImageKind::Nano).expect("files");
        let image: Vec<u8> = (0..50_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let compressed = bz2(&image);
        let (sk, _) = test_key(0);
        let mut sig = sign_sha256(&sk, &image);
        if tamper_sig {
            sig[5] ^= 0xff;
        }
        let mut sum = verify::sha256_hex(&compressed);
        if tamper_sum {
            sum = "0".repeat(64);
        }
        let mut fetch = FakeFetch::default();
        fetch.add(files.image.as_str(), &compressed);
        fetch.add(
            files.signature.as_str(),
            base64::engine::general_purpose::STANDARD
                .encode(sig)
                .as_bytes(),
        );
        fetch.add(
            files.checksums.as_str(),
            format!(
                "SHA256 (OPNsense-99.1-nano-amd64.img.bz2) = {sum}\nSHA256 (other.bz2) = {}\n",
                "1".repeat(64)
            )
            .as_bytes(),
        );
        let ring =
            KeyRing::from_pem_bundle(&format!("# series=99.1\n{}", test_key_pem(0))).expect("ring");
        let plan = DownloadPlan::new(files, &dir.path().join("images"));
        Fixture {
            fetch,
            plan,
            ring,
            image,
            _dir: dir,
        }
    }

    #[tokio::test]
    async fn downloads_verifies_and_installs() {
        let f = fixture(false, false);
        let events = Mutex::new(Vec::new());
        let stored = acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|p| {
            events.lock().expect("l").push(p)
        })
        .await
        .expect("acquire");
        assert_eq!(std::fs::read(&f.plan.image_final).expect("img"), f.image);
        assert!(!f.plan.compressed_partial.exists() && !f.plan.image_partial.exists());
        assert_eq!(stored.sha256, verify::sha256_hex(&f.image));
        assert_eq!(stored.key_fingerprint, f.ring.keys()[0].fingerprint);
        let manifest: StoredImage =
            serde_json::from_slice(&std::fs::read(&f.plan.manifest).expect("m")).expect("json");
        assert_eq!(manifest, stored);
        let ev = events.lock().expect("l");
        assert!(ev.contains(&Progress::ChecksumOk) && ev.last() == Some(&Progress::Verified));
        assert!(
            ev.iter()
                .any(|p| matches!(p, Progress::Downloading { total: Some(_), .. }))
        );
    }

    #[tokio::test]
    async fn resumes_after_interruption() {
        let f = fixture(false, false);
        std::fs::create_dir_all(f.plan.compressed_partial.parent().expect("p")).expect("mk");
        *f.fetch.cut_after.lock().expect("l") = Some(5_000);
        let err = download_resumable(&f.fetch, &f.plan, &|_| {})
            .await
            .expect_err("cut");
        assert!(matches!(err, DownloadError::Fetch { .. }));
        assert_eq!(f.plan.resume_offset(), 5_000);
        assert!(!f.plan.image_final.exists());
        acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {})
            .await
            .expect("resume");
        assert_eq!(
            *f.fetch.requested_offsets.lock().expect("l"),
            vec![0, 5_000]
        );
        assert_eq!(std::fs::read(&f.plan.image_final).expect("img"), f.image);
    }

    #[tokio::test]
    async fn uninterrupted_acquire_resumes_a_transient_failure_automatically() {
        let f = fixture(false, false);
        *f.fetch.cut_after.lock().expect("l") = Some(2500);
        acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {})
            .await
            .expect("auto resume");
        assert_eq!(*f.fetch.requested_offsets.lock().expect("l"), vec![0, 2500]);
        assert_eq!(std::fs::read(f.plan.image_final).expect("img"), f.image);
    }

    #[tokio::test]
    async fn repeated_interruptions_stop_after_three_attempts_and_preserve_partial() {
        let mut f = fixture(false, false);
        std::fs::create_dir_all(f.plan.compressed_partial.parent().expect("p")).expect("mk");
        std::fs::write(&f.plan.compressed_partial, b"previous").expect("partial");
        f.fetch.fail(
            f.plan.files.image.as_str(),
            FetchError::Interrupted("reset".into()),
        );
        let err = acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {})
            .await
            .expect_err("bounded");
        assert!(matches!(
            err,
            DownloadError::Fetch {
                source: FetchError::Interrupted(_),
                ..
            }
        ));
        assert_eq!(*f.fetch.requested_offsets.lock().expect("l"), vec![8, 8, 8]);
        assert_eq!(
            std::fs::read(f.plan.compressed_partial).expect("unchanged"),
            b"previous"
        );
        assert!(!f.plan.image_final.exists());
    }

    #[tokio::test]
    async fn silent_truncation_is_resumable_and_an_overlong_chunk_is_not_appended() {
        let mut f = fixture(false, false);
        let partial = &f.plan.compressed_partial;
        std::fs::create_dir_all(partial.parent().expect("p")).expect("mk");
        f.fetch.add(f.plan.files.image.as_str(), b"abcde");
        f.fetch.reported_length = Some(6);
        let result = download_resumable(&f.fetch, &f.plan, &|_| {}).await;
        assert!(matches!(
            result,
            Err(DownloadError::Fetch {
                source: FetchError::Interrupted(_),
                ..
            })
        ));
        assert_eq!(std::fs::read(partial).expect("saved"), b"abcde");
        f.fetch.add(f.plan.files.image.as_str(), b"abcdefgh");
        for length in [2, u64::MAX] {
            f.fetch.reported_length = Some(length);
            let result = download_resumable(&f.fetch, &f.plan, &|_| {}).await;
            assert!(matches!(
                result,
                Err(DownloadError::Fetch {
                    source: FetchError::InvalidRange(5),
                    ..
                })
            ));
            assert_eq!(std::fs::read(partial).expect("unchanged"), b"abcde");
        }
        assert!(!f.plan.image_final.exists());
    }

    #[tokio::test]
    async fn an_unreadable_partial_path_stops_before_fetching_any_data() {
        let f = fixture(false, false);
        let parent = f.plan.compressed_partial.parent().expect("p");
        std::fs::write(parent, b"existing file").expect("file");
        let result = download_resumable(&f.fetch, &f.plan, &|_| {}).await;
        assert!(matches!(result, Err(DownloadError::Io { .. })));
        assert!(f.fetch.requested_offsets.lock().expect("lock").is_empty());
        assert_eq!(std::fs::read(parent).expect("unchanged"), b"existing file");
    }

    #[tokio::test]
    async fn bad_range_preserves_partial_and_416_restarts_only_after_a_fresh_response() {
        use crate::sys::http::ReqwestFetcher;
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{header, method, path},
        };
        let server = MockServer::start().await;
        let fetch = ReqwestFetcher::new().expect("client");
        let mut f = fixture(false, false);
        std::fs::create_dir_all(f.plan.compressed_partial.parent().expect("p")).expect("mk");
        std::fs::write(&f.plan.compressed_partial, b"abc").expect("partial");
        for (route, response) in [
            (
                "wrong",
                ResponseTemplate::new(206).insert_header("Content-Range", "bytes 2-4/5"),
            ),
            ("missing", ResponseTemplate::new(206)),
        ] {
            f.plan.files.image =
                url::Url::parse(&format!("{}/{route}", server.uri())).expect("url");
            Mock::given(method("GET"))
                .and(path(format!("/{route}")))
                .and(header("Range", "bytes=3-"))
                .respond_with(response.set_body_string("xyz"))
                .expect(1)
                .mount(&server)
                .await;
            let result = download_resumable(&fetch, &f.plan, &|_| {}).await;
            assert!(matches!(
                result,
                Err(DownloadError::Fetch {
                    source: FetchError::InvalidRange(3),
                    ..
                })
            ));
            assert_eq!(
                std::fs::read(&f.plan.compressed_partial).expect("partial"),
                b"abc"
            );
        }
        for (route, status) in [("unavailable", 503), ("restart", 200)] {
            f.plan.files.image =
                url::Url::parse(&format!("{}/{route}", server.uri())).expect("url");
            Mock::given(method("GET"))
                .and(path(format!("/{route}")))
                .and(header("Range", "bytes=3-"))
                .respond_with(ResponseTemplate::new(416))
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(format!("/{route}")))
                .respond_with(ResponseTemplate::new(status).set_body_string("fresh"))
                .expect(1)
                .mount(&server)
                .await;
            let result = download_resumable(&fetch, &f.plan, &|_| {}).await;
            assert_eq!(result.is_ok(), status == 200);
            let expected: &[u8] = if status == 200 { b"fresh" } else { b"abc" };
            assert_eq!(
                std::fs::read(&f.plan.compressed_partial).expect("partial"),
                expected
            );
        }
    }

    #[tokio::test]
    async fn restarts_when_server_ignores_range() {
        let mut f = fixture(false, false);
        f.fetch.ignore_range = true;
        std::fs::create_dir_all(f.plan.compressed_partial.parent().expect("p")).expect("mk");
        std::fs::write(&f.plan.compressed_partial, b"garbage-prefix").expect("w");
        acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {})
            .await
            .expect("restart");
        assert_eq!(std::fs::read(&f.plan.image_final).expect("img"), f.image);
    }

    #[tokio::test]
    async fn bad_signature_deletes_partials() {
        let f = fixture(true, false);
        let err = acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {})
            .await
            .expect_err("bad sig");
        assert!(matches!(
            err,
            DownloadError::Verify(VerifyError::BadSignature(_))
        ));
        assert!(
            !f.plan.compressed_partial.exists()
                && !f.plan.image_partial.exists()
                && !f.plan.image_final.exists()
        );
    }

    #[tokio::test]
    async fn bad_checksum_deletes_partials() {
        let f = fixture(false, true);
        let err = acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {})
            .await
            .expect_err("bad sum");
        assert!(matches!(
            err,
            DownloadError::Verify(VerifyError::ChecksumMismatch { .. })
        ));
        assert!(!f.plan.compressed_partial.exists() && !f.plan.image_final.exists());
    }

    #[tokio::test]
    async fn size_ceiling_and_corrupt_stream() {
        let f = fixture(false, false);
        let err = acquire(&f.fetch, &f.plan, &f.ring, 1000, &|_| {})
            .await
            .expect_err("too large");
        assert!(matches!(err, DownloadError::TooLarge(1000)));
        assert!(!f.plan.image_partial.exists());

        let mut f = fixture(false, false);
        let junk = b"this is not bzip2 data".to_vec();
        f.fetch.add(f.plan.files.image.as_str(), &junk);
        f.fetch.add(
            f.plan.files.checksums.as_str(),
            format!(
                "SHA256 (OPNsense-99.1-nano-amd64.img.bz2) = {}\n",
                verify::sha256_hex(&junk)
            )
            .as_bytes(),
        );
        let err = acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {})
            .await
            .expect_err("corrupt");
        assert!(matches!(err, DownloadError::Decompress(_)));
        assert!(!f.plan.compressed_partial.exists());
    }

    #[tokio::test]
    async fn metadata_failures() {
        let mut f = fixture(false, false);
        f.fetch
            .fail(f.plan.files.signature.as_str(), FetchError::Status(404));
        assert!(matches!(
            acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {}).await,
            Err(DownloadError::Fetch { .. })
        ));
        let mut f = fixture(false, false);
        f.fetch
            .fail(f.plan.files.image.as_str(), FetchError::Status(416));
        assert!(matches!(
            acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {}).await,
            Err(DownloadError::Fetch {
                source: FetchError::Status(416),
                ..
            })
        ));
        let mut f = fixture(false, false);
        f.fetch.add(f.plan.files.checksums.as_str(), b"bogus line");
        assert!(matches!(
            acquire(&f.fetch, &f.plan, &f.ring, DEFAULT_MAX_IMAGE_BYTES, &|_| {}).await,
            Err(DownloadError::Verify(VerifyError::MalformedChecksum(_)))
        ));
    }

    #[tokio::test]
    async fn real_fetcher_against_wiremock_with_range() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let body: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        Mock::given(method("GET"))
            .and(path("/f"))
            .and(header("Range", "bytes=4000-"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("Content-Range", "bytes 4000-9999/10000")
                    .set_body_bytes(body[4000..].to_vec()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/f"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/missing"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let f = crate::sys::http::ReqwestFetcher::new().expect("client");
        let url = url::Url::parse(&format!("{}/f", server.uri())).expect("u");
        assert_eq!(f.get_bytes(&url, 1 << 20).await.expect("bytes"), body);
        assert!(matches!(
            f.get_bytes(&url, 10).await,
            Err(FetchError::TooLarge(10))
        ));
        let r = f.get_stream(&url, 4000).await.expect("stream");
        assert_eq!(r.status, 206);
        let got: Vec<u8> = r.body.map(|c| c.expect("chunk").to_vec()).concat().await;
        assert_eq!(got, body[4000..]);
        let missing = url::Url::parse(&format!("{}/missing", server.uri())).expect("u");
        assert_eq!(
            f.get_bytes(&missing, 10).await,
            Err(FetchError::Status(404))
        );
        assert!(matches!(
            f.get_stream(&missing, 0).await,
            Err(FetchError::Status(404))
        ));
        let plain = url::Url::parse("http://example.com/x").expect("u");
        assert!(matches!(
            f.get_bytes(&plain, 10).await,
            Err(FetchError::Transport(_))
        ));
        // Redirects: within loopback followed, off loopback refused before
        // any connection is made.
        Mock::given(method("GET"))
            .and(path("/hop"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("Location", format!("{}/f", server.uri())),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/escape"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("Location", "http://192.0.2.1:9/image"),
            )
            .mount(&server)
            .await;
        let hop = url::Url::parse(&format!("{}/hop", server.uri())).expect("u");
        assert_eq!(f.get_bytes(&hop, 1 << 20).await.expect("followed"), body);
        let escape = url::Url::parse(&format!("{}/escape", server.uri())).expect("u");
        match f.get_stream(&escape, 0).await {
            Err(FetchError::Transport(m)) => assert!(m.contains("refusing redirect"), "{m}"),
            Err(e) => panic!("unexpected {e:?}"),
            Ok(r) => panic!("redirect followed: {}", r.status),
        }
    }
}
