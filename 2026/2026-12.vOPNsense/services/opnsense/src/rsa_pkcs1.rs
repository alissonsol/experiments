//! Requirements: IMG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cdab69-5388-47de-85fd-f9c89c26ff9d
//!
//! RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 §8.2) over the `rsa` crate's
//! key types and its re-exported big-integer arithmetic.
//!
//! The workspace builds `rsa` without its `pkcs1v15` feature, so the
//! encoding (EMSA-PKCS1-v1_5 with the SHA-256 `DigestInfo` prefix) is
//! implemented here. Verification is a public-key operation only; signing
//! is used for the bundle server's self-signed certificate and for test
//! vectors.

use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, PrivateKey, PublicKey};

/// DER `DigestInfo` prefix for SHA-256 (RFC 8017 §9.2 note 1).
const SHA256_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// EMSA-PKCS1-v1_5 encoding of a SHA-256 digest for a `k`-byte modulus.
fn encode(digest: &[u8; 32], k: usize) -> Option<Vec<u8>> {
    let t_len = SHA256_PREFIX.len() + digest.len();
    if k < t_len + 11 {
        return None;
    }
    let mut em = vec![0xffu8; k];
    em[0] = 0;
    em[1] = 1;
    em[k - t_len - 1] = 0;
    em[k - t_len..k - 32].copy_from_slice(&SHA256_PREFIX);
    em[k - 32..].copy_from_slice(digest);
    Some(em)
}

fn left_pad(bytes: &[u8], k: usize) -> Vec<u8> {
    let trimmed: &[u8] = if bytes.len() > k {
        &bytes[bytes.len() - k..]
    } else {
        bytes
    };
    let mut out = vec![0u8; k - trimmed.len()];
    out.extend_from_slice(trimmed);
    out
}

/// Verifies a PKCS#1 v1.5 SHA-256 signature over a pre-computed digest.
pub fn verify_sha256(key: &PublicKey, digest: &[u8; 32], sig: &[u8]) -> bool {
    let k = key.size();
    if sig.len() != k {
        return false;
    }
    let Some(expected) = encode(digest, k) else {
        return false;
    };
    let n = key.n();
    let Ok(s) = BoxedUint::from_be_slice(sig, key.n_bits_precision()) else {
        return false;
    };
    if s >= *n.as_ref() {
        return false;
    }
    let Some(n_odd) = n.as_ref().to_odd().into_option() else {
        return false;
    };
    let m = s.pow_mod(key.e(), &n_odd);
    let em = left_pad(&m.to_be_bytes(), k);
    // Constant-time comparison of public data is not required, but cheap.
    em.len() == expected.len()
        && em
            .iter()
            .zip(&expected)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Signs a SHA-256 digest with PKCS#1 v1.5.
pub fn sign_sha256(key: &PrivateKey, digest: &[u8; 32]) -> Option<Vec<u8>> {
    let k = key.size();
    let em = encode(digest, k)?;
    let m = BoxedUint::from_be_slice(&em, key.n_bits_precision()).ok()?;
    let n_odd = key.n().as_ref().to_odd().into_option()?;
    let s = m.pow_mod(key.d(), &n_odd);
    Some(left_pad(&s.to_be_bytes(), k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn sign_verify_round_trip_and_tamper() {
        let (sk, pk) = crate::test_support::test_key(0);
        let d: [u8; 32] = Sha256::digest(b"hello").into();
        let sig = sign_sha256(&sk, &d).expect("sign");
        assert_eq!(sig.len(), 256);
        assert!(verify_sha256(&pk, &d, &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify_sha256(&pk, &d, &bad));
        let other: [u8; 32] = Sha256::digest(b"other").into();
        assert!(!verify_sha256(&pk, &other, &sig));
        assert!(!verify_sha256(&pk, &d, &sig[1..]));
        // A signature >= n is rejected.
        assert!(!verify_sha256(&pk, &d, &[0xff; 256]));
    }

    #[test]
    fn encoding_layout() {
        let em = encode(&[7; 32], 64).expect("em");
        assert_eq!(&em[..2], &[0, 1]);
        assert_eq!(em[64 - 51 - 1], 0);
        assert_eq!(&em[64 - 32..], &[7; 32]);
        assert!(encode(&[0; 32], 40).is_none());
        assert_eq!(left_pad(&[1, 2], 4), vec![0, 0, 1, 2]);
        assert_eq!(left_pad(&[9, 1, 2], 2), vec![1, 2]);
    }
}
