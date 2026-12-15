//! Requirements: PRE-003, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422bad30-9570-4f76-b5a7-7a99541ee83e
//!
//! Minimal self-signed X.509 v3 certificate generation for the one-shot
//! bundle server (design 11.2 step 3b). The certificate is never trusted
//! through a CA: the first-boot script pins it (SPKI SHA-256 for `curl
//! --pinnedpubkey`, certificate SHA-256 for the record). It carries an IP
//! SAN for the mgmt host address, `CA:FALSE` and `serverAuth`.
//!
//! The DER encoder here only covers the handful of ASN.1 types the
//! certificate needs.

use base64::Engine;
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use time::OffsetDateTime;
use vop_domain::Secret;

/// RSA key size of generated certificates.
pub const KEY_BITS: usize = 2048;

/// Certificate generation errors.
#[derive(Debug, thiserror::Error)]
pub enum X509Error {
    /// Key generation or encoding failed.
    #[error("key: {0}")]
    Key(String),
    /// Signing failed.
    #[error("sign: {0}")]
    Sign(String),
}

/// A generated self-signed certificate and its key.
#[derive(Clone)]
pub struct SelfSigned {
    cert_der: Vec<u8>,
    key_pkcs8_der: Secret<Vec<u8>>,
    spki_der: Vec<u8>,
}

impl std::fmt::Debug for SelfSigned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelfSigned")
            .field("cert_sha256", &hex::encode(self.cert_sha256()))
            .field("key", &"***")
            .finish()
    }
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

/// Encodes one TLV.
pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

const OID_SHA256_RSA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
];
const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
const OID_EKU: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn der_time(t: OffsetDateTime) -> Vec<u8> {
    let (y, mo, d, h, mi, s) = (
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
    );
    if (1950..2050).contains(&y) {
        tlv(
            0x17,
            format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes(),
        )
    } else {
        tlv(
            0x18,
            format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes(),
        )
    }
}

fn name(cn: &str) -> Vec<u8> {
    let atv = seq(&[OID_CN, &tlv(0x0c, cn.as_bytes())]);
    seq(&[&tlv(0x31, &atv)])
}

impl SelfSigned {
    /// Generates a fresh RSA key and a certificate for `ip` valid from one
    /// hour before `now` for `days` days.
    pub fn generate(ip: IpAddr, now: OffsetDateTime, days: u32) -> Result<SelfSigned, X509Error> {
        let key = RsaPrivateKey::new(&mut rand::rng(), KEY_BITS)
            .map_err(|e| X509Error::Key(e.to_string()))?;
        Self::with_key(&key, ip, now, days)
    }

    /// Builds the certificate with an existing key.
    pub fn with_key(
        key: &RsaPrivateKey,
        ip: IpAddr,
        now: OffsetDateTime,
        days: u32,
    ) -> Result<SelfSigned, X509Error> {
        let spki = key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| X509Error::Key(e.to_string()))?
            .as_bytes()
            .to_vec();
        let mut serial = [0u8; 16];
        rand::fill(&mut serial);
        serial[0] = (serial[0] & 0x3f) | 0x40;
        let alg = seq(&[OID_SHA256_RSA, &[0x05, 0x00]]);
        let subject = name("vopnsense-bundle");
        let validity = seq(&[
            &der_time(now - time::Duration::hours(1)),
            &der_time(now + time::Duration::days(i64::from(days))),
        ]);
        let ip_bytes = match ip {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        let san = seq(&[OID_SAN, &tlv(0x04, &seq(&[&tlv(0x87, &ip_bytes)]))]);
        let bc = seq(&[
            OID_BASIC_CONSTRAINTS,
            &[0x01, 0x01, 0xff],
            &tlv(0x04, &seq(&[])),
        ]);
        let eku = seq(&[OID_EKU, &tlv(0x04, &seq(&[OID_SERVER_AUTH]))]);
        let exts = tlv(0xa3, &seq(&[&san, &bc, &eku]));
        let tbs = seq(&[
            &[0xa0, 0x03, 0x02, 0x01, 0x02],
            &tlv(0x02, &serial),
            &alg,
            &subject,
            &validity,
            &subject,
            &spki,
            &exts,
        ]);
        let digest: [u8; 32] = Sha256::digest(&tbs).into();
        let sig = crate::rsa_pkcs1::sign_sha256(key, &digest)
            .ok_or_else(|| X509Error::Sign("RSA signing failed".into()))?;
        let mut bits = vec![0u8];
        bits.extend_from_slice(&sig);
        let cert_der = seq(&[&tbs, &alg, &tlv(0x03, &bits)]);
        let key_der = key
            .to_pkcs8_der()
            .map_err(|e| X509Error::Key(e.to_string()))?;
        Ok(SelfSigned {
            cert_der,
            key_pkcs8_der: Secret::new(key_der.as_bytes().to_vec()),
            spki_der: spki,
        })
    }

    /// Test helper with a cached key.
    #[cfg(test)]
    pub fn generate_for_test(ip: IpAddr) -> SelfSigned {
        let (sk, _) = crate::test_support::test_key(9);
        Self::with_key(&sk, ip, OffsetDateTime::now_utc(), 1).expect("cert")
    }

    /// DER certificate.
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// PKCS#8 DER private key.
    pub fn key_der(&self) -> &Secret<Vec<u8>> {
        &self.key_pkcs8_der
    }

    /// SHA-256 of the DER certificate.
    pub fn cert_sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.cert_der).into()
    }

    /// `curl --pinnedpubkey` value: `sha256//<base64 SPKI SHA-256>`.
    pub fn curl_pin(&self) -> String {
        format!(
            "sha256//{}",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&self.spki_der))
        )
    }

    /// PEM certificate.
    pub fn cert_pem(&self) -> String {
        pem::encode(&pem::Pem::new("CERTIFICATE", self.cert_der.clone()))
    }

    /// PEM private key (secret).
    pub fn key_pem(&self) -> Secret<String> {
        Secret::new(pem::encode(&pem::Pem::new(
            "PRIVATE KEY",
            self.key_pkcs8_der.expose().clone(),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_lengths() {
        assert_eq!(tlv(0x04, &[1; 5])[..2], [0x04, 5]);
        assert_eq!(tlv(0x04, &[1; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(tlv(0x04, &[1; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
    }

    #[test]
    fn times() {
        let t = time::macros::datetime!(2026-12-13 10:20:30 UTC);
        assert_eq!(der_time(t), tlv(0x17, b"261213102030Z"));
        let t = time::macros::datetime!(2051-01-02 03:04:05 UTC);
        assert_eq!(der_time(t), tlv(0x18, b"20510102030405Z"));
    }

    #[test]
    fn certificate_structure() {
        let c = SelfSigned::generate_for_test("10.255.253.1".parse().expect("ip"));
        let der = c.cert_der();
        assert_eq!(der[0], 0x30);
        // SAN carries the IP address.
        assert!(der.windows(6).any(|w| w == [0x87, 4, 10, 255, 253, 1]));
        assert!(c.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(c.key_pem().expose().contains("PRIVATE KEY"));
        assert!(c.curl_pin().starts_with("sha256//"));
        assert!(format!("{c:?}").contains("***"));
        assert!(!c.key_der().expose().is_empty());
        let v6 = SelfSigned::generate_for_test("fd00::1".parse().expect("ip"));
        assert!(v6.cert_der().windows(2).any(|w| w == [0x87, 16]));
    }
}
