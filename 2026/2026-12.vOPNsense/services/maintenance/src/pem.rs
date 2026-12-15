//! Requirements: CERT-005, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42da86af-ec74-4c2d-9751-6cda4bee683e
//! Minimal PEM certificate decoding to compute the SHA-256 fingerprint of
//! the inspection CA from the certificate bytes themselves (never from a
//! caller- or manifest-supplied value). Only the first
//! `CERTIFICATE` block is used; the fingerprint is SHA-256 over the DER.

use sha2::{Digest, Sha256};

use crate::error::{MaintenanceError, MaintenanceResult};

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

fn b64_value(c: u8) -> Option<u32> {
    Some(u32::from(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    }))
}

/// Decodes standard base64 (RFC 4648 alphabet, padding optional, ASCII
/// whitespace ignored). Rejects any other character and impossible
/// lengths.
pub fn decode_base64(text: &str) -> MaintenanceResult<Vec<u8>> {
    let err = |d: &str| MaintenanceError::invalid("base64", d);
    let body: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let trimmed = body
        .strip_suffix(b"==")
        .or_else(|| body.strip_suffix(b"="))
        .unwrap_or(&body);
    if trimmed.contains(&b'=') {
        return Err(err("padding inside the data"));
    }
    if trimmed.len() % 4 == 1 {
        return Err(err("truncated data"));
    }
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    for chunk in trimmed.chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let v = b64_value(*c).ok_or_else(|| err("invalid character"))?;
            acc |= v << (18 - 6 * i);
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Ok(out)
}

/// DER bytes of the first `CERTIFICATE` block of `pem`.
pub fn certificate_der(pem: &[u8]) -> MaintenanceResult<Vec<u8>> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| MaintenanceError::invalid("certificate", "not UTF-8 PEM"))?;
    let start = text
        .find(BEGIN)
        .ok_or_else(|| MaintenanceError::invalid("certificate", "no CERTIFICATE block"))?
        + BEGIN.len();
    let len = text[start..].find(END).ok_or_else(|| {
        MaintenanceError::invalid("certificate", "unterminated CERTIFICATE block")
    })?;
    let der = decode_base64(&text[start..start + len])?;
    if der.is_empty() {
        return Err(MaintenanceError::invalid(
            "certificate",
            "empty CERTIFICATE block",
        ));
    }
    Ok(der)
}

/// SHA-256 fingerprint (lowercase hex, no separators) of the first
/// certificate in `pem`.
pub fn certificate_fingerprint(pem: &[u8]) -> MaintenanceResult<String> {
    Ok(hex::encode(Sha256::digest(certificate_der(pem)?)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Encodes base64 (test helper for building PEM fixtures).
    pub(crate) fn encode_base64(data: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in data.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    s.push('=');
                }
            }
        }
        s
    }

    /// A PEM "certificate" wrapping arbitrary DER bytes.
    pub(crate) fn pem_of(der: &[u8]) -> Vec<u8> {
        let b = encode_base64(der);
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(line).unwrap());
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
        s.into_bytes()
    }

    #[test]
    fn base64_round_trip_and_errors() {
        for n in 0..70u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37).wrapping_add(n)).collect();
            assert_eq!(
                decode_base64(&encode_base64(&data)).unwrap(),
                data,
                "len {n}"
            );
        }
        assert_eq!(decode_base64("aGVs\nbG8").unwrap(), b"hello");
        assert!(decode_base64("a").is_err());
        assert!(decode_base64("ab=c").is_err());
        assert!(decode_base64("ab$c").is_err());
    }

    #[test]
    fn fingerprint_from_pem() {
        let der = b"\x30\x82\x01\x0aDER bytes of a test certificate";
        let pem = pem_of(der);
        assert_eq!(certificate_der(&pem).unwrap(), der);
        assert_eq!(
            certificate_fingerprint(&pem).unwrap(),
            hex::encode(Sha256::digest(der))
        );
        let mut with_text = b"subject=CN=x\n".to_vec();
        with_text.extend_from_slice(&pem);
        with_text.extend_from_slice(&pem_of(b"second"));
        assert_eq!(
            certificate_fingerprint(&with_text).unwrap(),
            hex::encode(Sha256::digest(der))
        );
        assert!(certificate_fingerprint(b"CERT").is_err());
        assert!(certificate_fingerprint(b"-----BEGIN CERTIFICATE-----\nAAAA").is_err());
        assert!(
            certificate_fingerprint(b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----")
                .is_err()
        );
        assert!(certificate_fingerprint(b"\xff\xfe").is_err());
    }
}
