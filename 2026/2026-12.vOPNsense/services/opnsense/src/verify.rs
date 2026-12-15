//! Requirements: IMG-002, PRE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42abd82a-922c-48cb-85a0-076624666405
//!
//! Integrity and authenticity checks of official OPNsense images (design
//! 11.1):
//!
//! 1. the SHA-256 of the downloaded `.bz2` must match the BSD-format line
//!    `SHA256 (file) = hex` of `OPNsense-<ver>-checksums-amd64.sha256`;
//! 2. the per-image `.sig` (base64 of an RSA PKCS#1 v1.5 SHA-256 signature)
//!    must verify over the **decompressed** image with a pinned release key.
//!
//! Release keys are pinned in `packaging/opnsense/opnsense-release-keys.pem`
//! ([`KeyRing::shipped`]) **per release series** (design 11.1: "pinned per
//! major version"): an image of series `S` is only accepted with a key
//! pinned for `S`, so a retired or compromised key of one series cannot
//! validate images of another. A new release key is accepted automatically
//! only when its `.pub.sig` verifies with an already pinned key
//! ([`KeyRing::evaluate_new_key`] → [`KeyAcceptance::Accepted`]); it is then
//! pinned for the new series only. Otherwise operator approval is required.

use base64::Engine;
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

/// The shipped pinned key bundle.
pub const SHIPPED_RELEASE_KEYS: &str =
    include_str!("../../../packaging/opnsense/opnsense-release-keys.pem");

/// Minimum accepted release key size in bits.
pub const MIN_KEY_BITS: usize = 2048;

/// Verification errors.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// The checksum file has no entry for the file.
    #[error("checksum file has no entry for {0}")]
    MissingChecksum(String),
    /// The checksum file is malformed.
    #[error("malformed checksum line {0:?}")]
    MalformedChecksum(String),
    /// SHA-256 mismatch.
    #[error("SHA-256 mismatch for {file}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        /// File name.
        file: String,
        /// Expected hex digest.
        expected: String,
        /// Actual hex digest.
        actual: String,
    },
    /// The signature file could not be decoded.
    #[error("signature file is neither base64 nor a raw RSA signature")]
    MalformedSignature,
    /// No pinned key verifies the signature.
    #[error("signature does not verify with any pinned release key{0}")]
    BadSignature(String),
    /// A public key could not be parsed.
    #[error("invalid public key: {0}")]
    InvalidKey(String),
    /// The pinned key bundle is empty.
    #[error("no pinned release key")]
    NoPinnedKey,
    /// No key is pinned for the image's series: evaluate the series'
    /// release key with [`KeyRing::evaluate_new_key`] (chain acceptance or
    /// operator approval) first.
    #[error(
        "no release key is pinned for series {0}; key acceptance or operator approval is required"
    )]
    NoKeyForSeries(String),
    /// I/O error while hashing.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Streams a file through SHA-256.
pub fn sha256_file(path: &Path) -> Result<[u8; 32], VerifyError> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

/// Parses a checksum file. Accepts the BSD format `SHA256 (file) = hex`
/// (used by the OPNsense mirror) and the GNU format `hex  file`. Blank lines
/// and `#` comments are skipped; other lines are errors.
pub fn parse_checksums(text: &str) -> Result<BTreeMap<String, String>, VerifyError> {
    let mut out = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || VerifyError::MalformedChecksum(line.to_owned());
        let (file, hex) = if let Some(rest) = line.strip_prefix("SHA256 (") {
            let (file, tail) = rest.split_once(") = ").ok_or_else(bad)?;
            (file.to_owned(), tail.trim().to_ascii_lowercase())
        } else {
            let (hex, file) = line.split_once(char::is_whitespace).ok_or_else(bad)?;
            (
                file.trim().trim_start_matches('*').to_owned(),
                hex.to_ascii_lowercase(),
            )
        };
        if hex.len() != 64
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || file.is_empty()
            || file.contains('/')
        {
            return Err(bad());
        }
        out.insert(file, hex);
    }
    Ok(out)
}

/// Checks `actual` (hex) against the entry for `file`.
pub fn check_checksum(
    checksums: &BTreeMap<String, String>,
    file: &str,
    actual: &str,
) -> Result<(), VerifyError> {
    let expected = checksums
        .get(file)
        .ok_or_else(|| VerifyError::MissingChecksum(file.to_owned()))?;
    if expected.eq_ignore_ascii_case(actual) {
        Ok(())
    } else {
        Err(VerifyError::ChecksumMismatch {
            file: file.to_owned(),
            expected: expected.clone(),
            actual: actual.to_owned(),
        })
    }
}

/// Decodes a signature file: base64 text (the mirror format, whitespace
/// ignored) or a raw binary signature of a plausible RSA size.
pub fn decode_signature(bytes: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let text: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(&text)
        && sig.len() >= MIN_KEY_BITS / 8
    {
        return Ok(sig);
    }
    if bytes.len() >= MIN_KEY_BITS / 8 && bytes.len() <= 1024 && bytes.len().is_multiple_of(128) {
        return Ok(bytes.to_vec());
    }
    Err(VerifyError::MalformedSignature)
}

/// A pinned release key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedKey {
    /// Release series the key was pinned for (e.g. `26.7`). A key without
    /// a series can sign new release keys but never verifies an image.
    pub series: Option<String>,
    /// The key.
    pub key: RsaPublicKey,
    /// Lowercase hex SHA-256 of the DER SubjectPublicKeyInfo.
    pub fingerprint: String,
}

impl PinnedKey {
    /// Parses a PEM `PUBLIC KEY` block.
    pub fn from_pem(pem_text: &str, series: Option<String>) -> Result<PinnedKey, VerifyError> {
        let key = RsaPublicKey::from_public_key_pem(pem_text.trim())
            .map_err(|e| VerifyError::InvalidKey(e.to_string()))?;
        Self::from_key(key, series)
    }

    fn from_key(key: RsaPublicKey, series: Option<String>) -> Result<PinnedKey, VerifyError> {
        use rsa::traits::PublicKeyParts;
        if key.size() * 8 < MIN_KEY_BITS {
            return Err(VerifyError::InvalidKey(format!(
                "{} bits is below {MIN_KEY_BITS}",
                key.size() * 8
            )));
        }
        let der = key
            .to_public_key_der()
            .map_err(|e| VerifyError::InvalidKey(e.to_string()))?;
        let fingerprint = sha256_hex(der.as_bytes());
        Ok(PinnedKey {
            series,
            key,
            fingerprint,
        })
    }

    /// Verifies a PKCS#1 v1.5 SHA-256 signature over a pre-computed digest.
    pub fn verify_digest(&self, digest: &[u8; 32], sig: &[u8]) -> bool {
        crate::rsa_pkcs1::verify_sha256(&self.key, digest, sig)
    }
}

/// Outcome of presenting a new release key (design 11.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAcceptance {
    /// The key is already pinned.
    AlreadyPinned {
        /// Key fingerprint.
        fingerprint: String,
    },
    /// The key's `.pub.sig` verifies with a pinned key; it may be pinned.
    Accepted {
        /// Key fingerprint.
        fingerprint: String,
        /// Fingerprint of the pinned key that signed it.
        signed_by: String,
    },
    /// Operator approval is required (rotation without a valid chain).
    ApprovalRequired {
        /// Key fingerprint.
        fingerprint: String,
        /// Why automatic acceptance was refused.
        reason: String,
    },
}

/// The set of pinned release keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyRing {
    keys: Vec<PinnedKey>,
}

impl KeyRing {
    /// Parses a PEM bundle; a `# series=<x>` comment line names the series
    /// of the following key block.
    pub fn from_pem_bundle(text: &str) -> Result<KeyRing, VerifyError> {
        let mut keys = Vec::new();
        let mut series: Option<String> = None;
        let mut block: Option<String> = None;
        for line in text.lines() {
            let t = line.trim();
            if let Some(b) = block.as_mut() {
                b.push_str(t);
                b.push('\n');
                if t.starts_with("-----END ") {
                    let pem_text = block.take().unwrap_or_default();
                    keys.push(PinnedKey::from_pem(&pem_text, series.take())?);
                }
            } else if let Some(s) = t.strip_prefix("# series=") {
                series = Some(s.trim().to_owned());
            } else if t.starts_with("-----BEGIN ") {
                block = Some(format!("{t}\n"));
            }
        }
        if block.is_some() {
            return Err(VerifyError::InvalidKey("unterminated PEM block".into()));
        }
        if keys.is_empty() {
            return Err(VerifyError::NoPinnedKey);
        }
        Ok(KeyRing { keys })
    }

    /// The key ring shipped with vOPNsense.
    pub fn shipped() -> Result<KeyRing, VerifyError> {
        Self::from_pem_bundle(SHIPPED_RELEASE_KEYS)
    }

    /// Pinned keys.
    pub fn keys(&self) -> &[PinnedKey] {
        &self.keys
    }

    /// Adds a key for its series (after approval or chain acceptance).
    /// The same key pinned again for the same series is ignored.
    pub fn pin(&mut self, key: PinnedKey) {
        if !self
            .keys
            .iter()
            .any(|k| k.fingerprint == key.fingerprint && k.series == key.series)
        {
            self.keys.push(key);
        }
    }

    /// Keys pinned for `series`.
    pub fn keys_for(&self, series: &str) -> impl Iterator<Item = &PinnedKey> {
        self.keys
            .iter()
            .filter(move |k| k.series.as_deref() == Some(series))
    }

    /// Verifies `sig` over `digest` of an image of `series`; only keys
    /// pinned for that series are used. Returns the fingerprint of the key
    /// that verified.
    pub fn verify_digest(
        &self,
        series: &str,
        digest: &[u8; 32],
        sig: &[u8],
    ) -> Result<String, VerifyError> {
        if self.keys.is_empty() {
            return Err(VerifyError::NoPinnedKey);
        }
        let mut candidates = self.keys_for(series).peekable();
        if candidates.peek().is_none() {
            return Err(VerifyError::NoKeyForSeries(series.to_owned()));
        }
        candidates
            .find(|k| k.verify_digest(digest, sig))
            .map(|k| k.fingerprint.clone())
            .ok_or_else(|| VerifyError::BadSignature(format!(" (series {series})")))
    }

    /// Evaluates a new release key file (`OPNsense-<ver>.pub`) and its
    /// signature (`OPNsense-<ver>.pub.sig`, signature over the exact key
    /// file bytes) against the pinned keys. `AlreadyPinned` means pinned
    /// for this `series`; key material pinned only for another series still
    /// needs a verifying `.pub.sig` (or approval) to be used for `series`.
    pub fn evaluate_new_key(
        &self,
        pub_file: &[u8],
        pub_sig: Option<&[u8]>,
        series: &str,
    ) -> Result<(KeyAcceptance, PinnedKey), VerifyError> {
        let text = String::from_utf8_lossy(pub_file);
        let key = PinnedKey::from_pem(&text, Some(series.to_owned()))?;
        let fingerprint = key.fingerprint.clone();
        if self.keys_for(series).any(|k| k.fingerprint == fingerprint) {
            return Ok((KeyAcceptance::AlreadyPinned { fingerprint }, key));
        }
        let Some(sig_bytes) = pub_sig else {
            return Ok((
                KeyAcceptance::ApprovalRequired {
                    fingerprint,
                    reason: "no .pub.sig published".into(),
                },
                key,
            ));
        };
        let Ok(sig) = decode_signature(sig_bytes) else {
            return Ok((
                KeyAcceptance::ApprovalRequired {
                    fingerprint,
                    reason: "malformed .pub.sig".into(),
                },
                key,
            ));
        };
        let digest: [u8; 32] = Sha256::digest(pub_file).into();
        let acceptance = match self.keys.iter().find(|k| k.verify_digest(&digest, &sig)) {
            Some(signer) => KeyAcceptance::Accepted {
                fingerprint,
                signed_by: signer.fingerprint.clone(),
            },
            None => KeyAcceptance::ApprovalRequired {
                fingerprint,
                reason: ".pub.sig does not verify with any pinned key".into(),
            },
        };
        Ok((acceptance, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{sign_sha256, test_key, test_key_pem};

    #[test]
    fn parses_bsd_and_gnu_checksums() {
        let text = "SHA256 (OPNsense-26.7-nano-amd64.img.bz2) = 28D5E2F37E40D87468A924E3006EF10E2DDC6DE485B85333D9E3958C84D0CB9D\n\
                    # comment\n\n\
                    95cafedda6d5b22ce832e249dc2309110fbee19f813ad78cf28bb3d387186bfb  OPNsense-26.7-dvd-amd64.iso.bz2\n\
                    95cafedda6d5b22ce832e249dc2309110fbee19f813ad78cf28bb3d387186bfb *bin.file\n";
        let m = parse_checksums(text).expect("parse");
        assert_eq!(m.len(), 3);
        assert_eq!(
            m["OPNsense-26.7-nano-amd64.img.bz2"],
            "28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d"
        );
        assert!(m.contains_key("bin.file"));
        check_checksum(
            &m,
            "OPNsense-26.7-nano-amd64.img.bz2",
            "28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d",
        )
        .expect("ok");
        assert!(matches!(
            check_checksum(&m, "nope", "00"),
            Err(VerifyError::MissingChecksum(_))
        ));
        assert!(matches!(
            check_checksum(&m, "bin.file", &"0".repeat(64)),
            Err(VerifyError::ChecksumMismatch { .. })
        ));
        for bad in [
            "SHA256 (x) 1234",
            "SHA256 (x) = 12",
            "zz",
            "abc file",
            &format!("SHA256 (a/b) = {}", "a".repeat(64)),
        ] {
            assert!(parse_checksums(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn signature_decoding() {
        let raw = vec![7u8; 512];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
        let wrapped: String = b64
            .as_bytes()
            .chunks(64)
            .map(|c| format!("{}\n", String::from_utf8_lossy(c)))
            .collect();
        assert_eq!(decode_signature(wrapped.as_bytes()).expect("b64"), raw);
        assert_eq!(decode_signature(&raw).expect("raw"), raw);
        assert!(decode_signature(b"short").is_err());
    }

    #[test]
    fn sha256_helpers() {
        let dir = tempfile::tempdir().expect("dir");
        let p = dir.path().join("f");
        std::fs::write(&p, b"abc").expect("write");
        assert_eq!(
            hex::encode(sha256_file(&p).expect("hash")),
            sha256_hex(b"abc")
        );
        assert!(sha256_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn shipped_keyring_has_26_7_key() {
        let ring = KeyRing::shipped().expect("shipped");
        assert_eq!(ring.keys().len(), 1);
        let k = &ring.keys()[0];
        assert_eq!(k.series.as_deref(), Some("26.7"));
        use rsa::traits::PublicKeyParts;
        assert_eq!(k.key.size() * 8, 4096);
        assert_eq!(k.fingerprint.len(), 64);
    }

    #[test]
    fn keyring_parsing_errors() {
        assert!(matches!(
            KeyRing::from_pem_bundle("# nothing"),
            Err(VerifyError::NoPinnedKey)
        ));
        assert!(KeyRing::from_pem_bundle("-----BEGIN PUBLIC KEY-----\nAAAA\n").is_err());
        assert!(
            KeyRing::from_pem_bundle(
                "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
            )
            .is_err()
        );
        assert!(PinnedKey::from_pem("garbage", None).is_err());
    }

    #[test]
    fn verifies_signatures_and_rejects_tampering() {
        let (sk, _) = test_key(0);
        let ring =
            KeyRing::from_pem_bundle(&format!("# series=99.1\n{}", test_key_pem(0))).expect("ring");
        let data = b"decompressed image bytes";
        let digest: [u8; 32] = Sha256::digest(data).into();
        let sig = sign_sha256(&sk, data);
        let fp = ring.verify_digest("99.1", &digest, &sig).expect("verifies");
        assert_eq!(fp, ring.keys()[0].fingerprint);
        let mut bad = sig.clone();
        bad[10] ^= 1;
        assert!(matches!(
            ring.verify_digest("99.1", &digest, &bad),
            Err(VerifyError::BadSignature(_))
        ));
        let other: [u8; 32] = Sha256::digest(b"tampered").into();
        assert!(ring.verify_digest("99.1", &other, &sig).is_err());
        assert!(matches!(
            KeyRing::default().verify_digest("99.1", &digest, &sig),
            Err(VerifyError::NoPinnedKey)
        ));
    }

    #[test]
    fn keys_are_scoped_to_their_series() {
        // A key pinned for 26.1 signs a 26.7 image: refused.
        let (sk, _) = test_key(0);
        let ring =
            KeyRing::from_pem_bundle(&format!("# series=26.1\n{}", test_key_pem(0))).expect("ring");
        let data = b"26.7 image";
        let digest: [u8; 32] = Sha256::digest(data).into();
        let sig = sign_sha256(&sk, data);
        assert!(ring.verify_digest("26.1", &digest, &sig).is_ok());
        assert!(
            matches!(ring.verify_digest("26.7", &digest, &sig), Err(VerifyError::NoKeyForSeries(ref s)) if s == "26.7")
        );
        // With a (different) 26.7 key pinned the 26.1 key is still not used.
        let mut ring2 = ring.clone();
        let other = PinnedKey::from_pem(&test_key_pem(1), Some("26.7".into())).expect("key");
        ring2.pin(other);
        assert!(matches!(
            ring2.verify_digest("26.7", &digest, &sig),
            Err(VerifyError::BadSignature(_))
        ));
        assert_eq!(ring2.keys_for("26.7").count(), 1);
        // Unscoped keys never verify images.
        let unscoped = KeyRing::from_pem_bundle(&test_key_pem(0)).expect("ring");
        assert!(matches!(
            unscoped.verify_digest("26.1", &digest, &sig),
            Err(VerifyError::NoKeyForSeries(_))
        ));
    }

    #[test]
    fn key_chain_acceptance() {
        let (old_sk, _) = test_key(0);
        let mut ring =
            KeyRing::from_pem_bundle(&format!("# series=99.1\n{}", test_key_pem(0))).expect("ring");
        let new_pub = test_key_pem(1);
        // Signed by the pinned key: accepted.
        let sig = base64::engine::general_purpose::STANDARD
            .encode(sign_sha256(&old_sk, new_pub.as_bytes()));
        let (acc, key) = ring
            .evaluate_new_key(new_pub.as_bytes(), Some(sig.as_bytes()), "99.7")
            .expect("eval");
        assert!(
            matches!(acc, KeyAcceptance::Accepted { ref signed_by, .. } if *signed_by == ring.keys()[0].fingerprint)
        );
        // Signed by itself (unknown key): approval required.
        let (new_sk, _) = test_key(1);
        let self_sig = sign_sha256(&new_sk, new_pub.as_bytes());
        let (acc, _) = ring
            .evaluate_new_key(new_pub.as_bytes(), Some(&self_sig), "99.7")
            .expect("eval");
        assert!(matches!(acc, KeyAcceptance::ApprovalRequired { .. }));
        let (acc, _) = ring
            .evaluate_new_key(new_pub.as_bytes(), None, "99.7")
            .expect("eval");
        assert!(
            matches!(acc, KeyAcceptance::ApprovalRequired { ref reason, .. } if reason.contains("no .pub.sig"))
        );
        let (acc, _) = ring
            .evaluate_new_key(new_pub.as_bytes(), Some(b"!!"), "99.7")
            .expect("eval");
        assert!(
            matches!(acc, KeyAcceptance::ApprovalRequired { ref reason, .. } if reason.contains("malformed"))
        );
        ring.pin(key.clone());
        ring.pin(key.clone());
        assert_eq!(ring.keys().len(), 2);
        // The same key material for another series is a separate pin.
        let (acc, _) = ring
            .evaluate_new_key(new_pub.as_bytes(), None, "99.8")
            .expect("eval");
        assert!(matches!(acc, KeyAcceptance::ApprovalRequired { .. }));
        ring.pin(PinnedKey {
            series: Some("99.8".into()),
            ..key
        });
        assert_eq!(ring.keys().len(), 3);
        let (acc, _) = ring
            .evaluate_new_key(new_pub.as_bytes(), None, "99.7")
            .expect("eval");
        assert!(matches!(acc, KeyAcceptance::AlreadyPinned { .. }));
        assert!(ring.evaluate_new_key(b"not a key", None, "1").is_err());
    }

    #[test]
    #[ignore = "needs the verified 26.7 nano image in ~/.cache/vopnsense-dev (3 GiB)"]
    fn real_26_7_nano_image_verifies() {
        let base = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join(".cache/vopnsense-dev");
        let sums = parse_checksums(
            &std::fs::read_to_string(base.join("OPNsense-26.7-checksums-amd64.sha256"))
                .expect("sums"),
        )
        .expect("parse");
        let bz = sha256_file(&base.join("OPNsense-26.7-nano-amd64.img.bz2")).expect("bz2");
        check_checksum(&sums, "OPNsense-26.7-nano-amd64.img.bz2", &hex::encode(bz))
            .expect("checksum");
        let img = sha256_file(&base.join("OPNsense-26.7-nano-amd64.img")).expect("img");
        let sig = decode_signature(
            &std::fs::read(base.join("OPNsense-26.7-nano-amd64.img.sig")).expect("sig"),
        )
        .expect("decode");
        KeyRing::shipped()
            .expect("ring")
            .verify_digest("26.7", &img, &sig)
            .expect("signature verifies");
    }
}
