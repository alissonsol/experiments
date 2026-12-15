//! Requirements: CERT-001, CERT-002, PRX-004, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424540cf-36e2-41ec-8aa6-4f63ea641c02
//!
//! Private key material detection for everything that leaves the appliance
//! as public material: the enrollment package (design 16.2) and the LAN
//! enrollment page content (16.2.1). AT-34 requires that a package
//! containing private key material is never produced.
//!
//! Detectors:
//! 1. the textual markers of `vop_contracts::guest::PRIVATE_KEY_MARKERS`
//!    plus a few more (PGP, PKCS#12 PEM, binary OpenSSH magic);
//! 2. a structural DER scan at every offset for PKCS#8 `PrivateKeyInfo`,
//!    `EncryptedPrivateKeyInfo`, PKCS#1 `RSAPrivateKey`, SEC1
//!    `ECPrivateKey` and PKCS#12 `PFX`;
//! 3. the same DER scan over every long base64 run of a text file (a
//!    header-less base64 key pasted into a script), decoded at each of the
//!    four base64 alignments so that a prose prefix joined to the run
//!    cannot hide the key.
//!
//! A certificate does not match any of the DER patterns, so public
//! certificates (PEM or DER) pass.

use base64::Engine;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use vop_contracts::guest::PRIVATE_KEY_MARKERS;

/// Markers checked in addition to `PRIVATE_KEY_MARKERS`.
pub const EXTRA_MARKERS: [&str; 4] = [
    "PRIVATE KEY BLOCK",
    "BEGIN PKCS12",
    "openssh-key-v1\0",
    "BEGIN ENCRYPTED PRIVATE",
];

/// Minimum length of a base64 run that is decoded and scanned.
const MIN_B64_RUN: usize = 64;

/// What kind of private key material was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMaterialKind {
    /// A textual marker (PEM header and similar).
    Marker(&'static str),
    /// DER PKCS#8 `PrivateKeyInfo` / `OneAsymmetricKey`.
    Pkcs8,
    /// DER PKCS#8 `EncryptedPrivateKeyInfo`.
    EncryptedPkcs8,
    /// DER PKCS#1 `RSAPrivateKey`.
    Pkcs1Rsa,
    /// DER SEC1 `ECPrivateKey`.
    Sec1Ec,
    /// DER PKCS#12 `PFX`.
    Pkcs12,
}

/// A detection: kind, where it was found (`base64` = inside a decoded
/// base64 run) and the byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyMaterialFinding {
    /// Kind.
    pub kind: KeyMaterialKind,
    /// Found inside decoded base64 text.
    pub in_base64: bool,
    /// Offset (in the raw bytes, or in the decoded run).
    pub offset: usize,
}

impl KeyMaterialFinding {
    /// Short description for errors and audit (contains no key bytes).
    pub fn describe(&self) -> String {
        let what = match self.kind {
            KeyMaterialKind::Marker(m) => format!("marker {:?}", m.trim_end_matches('\0')),
            KeyMaterialKind::Pkcs8 => "PKCS#8 private key".to_owned(),
            KeyMaterialKind::EncryptedPkcs8 => "encrypted PKCS#8 private key".to_owned(),
            KeyMaterialKind::Pkcs1Rsa => "PKCS#1 RSA private key".to_owned(),
            KeyMaterialKind::Sec1Ec => "SEC1 EC private key".to_owned(),
            KeyMaterialKind::Pkcs12 => "PKCS#12 container".to_owned(),
        };
        if self.in_base64 {
            format!("{what} in base64 text")
        } else {
            format!("{what} at offset {}", self.offset)
        }
    }
}

/// Returns the first private key material found in `bytes`, if any.
pub fn find_private_key_material(bytes: &[u8]) -> Option<KeyMaterialFinding> {
    for m in PRIVATE_KEY_MARKERS.iter().chain(EXTRA_MARKERS.iter()) {
        if let Some(offset) = find_subslice(bytes, m.as_bytes()) {
            return Some(KeyMaterialFinding {
                kind: KeyMaterialKind::Marker(m),
                in_base64: false,
                offset,
            });
        }
    }
    find_structural_key_material(bytes)
}

/// Structural detectors only (DER scan and base64 runs), without the
/// textual markers. Used to check files that legitimately mention a PEM
/// marker as text (e.g. a validator that refuses such files).
pub fn find_structural_key_material(bytes: &[u8]) -> Option<KeyMaterialFinding> {
    if let Some((offset, kind)) = scan_der(bytes) {
        return Some(KeyMaterialFinding {
            kind,
            in_base64: false,
            offset,
        });
    }
    for run in base64_runs(bytes, false)
        .into_iter()
        .chain(base64_runs(bytes, true))
    {
        // A run may start with unrelated alphanumeric text joined across
        // whitespace (e.g. a comment word before a pasted key), so the key
        // may begin at any of the four base64 quantum alignments.
        for align in 0..4 {
            if let Some(decoded) = run.get(align..).and_then(decode_lenient)
                && let Some((offset, kind)) = scan_der(&decoded)
            {
                return Some(KeyMaterialFinding {
                    kind,
                    in_base64: true,
                    offset,
                });
            }
        }
    }
    None
}

/// True if `bytes` contain private key material.
pub fn contains_private_key_material(bytes: &[u8]) -> bool {
    find_private_key_material(bytes).is_some()
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

// ------------------------------------------------------------------ DER

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;

/// Key algorithm OIDs (DER content bytes) accepted inside PKCS#8.
const KEY_OIDS: [&[u8]; 9] = [
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01], // rsaEncryption
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A], // RSASSA-PSS
    &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01],             // id-ecPublicKey
    &[0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01],             // id-dsa
    &[0x2A, 0x86, 0x48, 0xCE, 0x3E, 0x02, 0x01],             // dhpublicnumber
    &[0x2B, 0x65, 0x6E],                                     // X25519
    &[0x2B, 0x65, 0x6F],                                     // X448
    &[0x2B, 0x65, 0x70],                                     // Ed25519
    &[0x2B, 0x65, 0x71],                                     // Ed448
];
/// PKCS#5 (PBES1/PBES2) OID prefix 1.2.840.113549.1.5.
const PKCS5_PREFIX: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05];
/// PKCS#12 PBE OID prefix 1.2.840.113549.1.12.1.
const PKCS12_PBE_PREFIX: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01];
/// PKCS#7 content types data (.7.1) and signedData (.7.2).
const PKCS7_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const PKCS7_SIGNED: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];

/// Reads one definite-length TLV: `(tag, content, rest)`.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (usize::from(l0), rest)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 3 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, x| (acc << 8) | usize::from(*x));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn small_int(content: &[u8]) -> Option<u8> {
    match content {
        [v] => Some(*v),
        _ => None,
    }
}

/// First OID inside an AlgorithmIdentifier SEQUENCE content.
fn alg_oid(seq_content: &[u8]) -> Option<&[u8]> {
    let (tag, oid, _) = tlv(seq_content)?;
    (tag == TAG_OID).then_some(oid)
}

fn classify_der(b: &[u8]) -> Option<KeyMaterialKind> {
    let (tag, body, _) = tlv(b)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    let (t1, c1, r1) = tlv(body)?;
    if t1 == TAG_SEQUENCE {
        // EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        let oid = alg_oid(c1)?;
        let (t2, c2, _) = tlv(r1)?;
        let pbe = oid.starts_with(PKCS5_PREFIX) || oid.starts_with(PKCS12_PBE_PREFIX);
        return (pbe && t2 == TAG_OCTET_STRING && c2.len() >= 16)
            .then_some(KeyMaterialKind::EncryptedPkcs8);
    }
    if t1 != TAG_INTEGER {
        return None;
    }
    let version = small_int(c1)?;
    let (t2, c2, r2) = tlv(r1)?;
    match (version, t2) {
        (0 | 1, TAG_SEQUENCE) => {
            // PrivateKeyInfo ::= SEQUENCE { version, AlgorithmIdentifier, OCTET STRING, ... }
            let oid = alg_oid(c2)?;
            let (t3, c3, _) = tlv(r2)?;
            (KEY_OIDS.contains(&oid) && t3 == TAG_OCTET_STRING && c3.len() >= 16)
                .then_some(KeyMaterialKind::Pkcs8)
        }
        (0 | 1, TAG_INTEGER) if c2.len() >= 64 => {
            // RSAPrivateKey: version, n, e, d, p, q, dP, dQ, qInv (all INTEGER)
            let mut rest = r2;
            for _ in 0..7 {
                let (t, _, r) = tlv(rest)?;
                if t != TAG_INTEGER {
                    return None;
                }
                rest = r;
            }
            Some(KeyMaterialKind::Pkcs1Rsa)
        }
        (1, TAG_OCTET_STRING) if (20..=72).contains(&c2.len()) => {
            // ECPrivateKey: version 1, privateKey OCTET STRING, [0] params, [1] publicKey
            match tlv(r2) {
                None if r2.is_empty() => Some(KeyMaterialKind::Sec1Ec),
                Some((0xA0 | 0xA1, _, _)) => Some(KeyMaterialKind::Sec1Ec),
                _ => None,
            }
        }
        (3, TAG_SEQUENCE) => {
            // PFX: version 3, ContentInfo { contentType (data|signedData), ... }
            let oid = alg_oid(c2)?;
            (oid == PKCS7_DATA || oid == PKCS7_SIGNED).then_some(KeyMaterialKind::Pkcs12)
        }
        _ => None,
    }
}

/// Scans every offset that starts a SEQUENCE.
fn scan_der(bytes: &[u8]) -> Option<(usize, KeyMaterialKind)> {
    bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == TAG_SEQUENCE)
        .find_map(|(i, _)| classify_der(&bytes[i..]).map(|k| (i, k)))
}

// --------------------------------------------------------------- base64

fn is_b64(b: u8, url_safe: bool) -> bool {
    b.is_ascii_alphanumeric()
        || b == b'='
        || if url_safe {
            matches!(b, b'-' | b'_')
        } else {
            matches!(b, b'+' | b'/')
        }
}

/// Maximal runs of base64 characters, allowing line breaks and PowerShell
/// string concatenation whitespace inside a run; whitespace is removed.
/// `url_safe` selects the alphabet (`-_` instead of `+/`).
fn base64_runs(bytes: &[u8], url_safe: bool) -> Vec<Vec<u8>> {
    let mut runs = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if is_b64(b, url_safe) {
            cur.push(b);
        } else if matches!(b, b'\r' | b'\n' | b' ' | b'\t') {
            continue;
        } else {
            if cur.len() >= MIN_B64_RUN {
                runs.push(std::mem::take(&mut cur));
            }
            cur.clear();
        }
    }
    if cur.len() >= MIN_B64_RUN {
        runs.push(cur);
    }
    runs
}

fn decode_lenient(run: &[u8]) -> Option<Vec<u8>> {
    let cfg = GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let std = GeneralPurpose::new(&base64::alphabet::STANDARD, cfg);
    let url = GeneralPurpose::new(&base64::alphabet::URL_SAFE, cfg);
    // A run holds one alphabet only; trying both keeps this independent of
    // the pass that produced it.
    let mut s: Vec<u8> = run.iter().copied().filter(|b| *b != b'=').collect();
    if s.len() % 4 == 1 {
        s.pop();
    }
    std.decode(&s).ok().or_else(|| url.decode(&s).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issue::self_signed_ca;
    use crate::keys::{KeyGenerator, cert_to_pem, key_to_pem, test_support::fixture_generator};
    use time::OffsetDateTime;
    use vop_domain::config::CaAlgorithm;

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        let n = content.len();
        if n < 0x80 {
            v.push(n as u8);
        } else if n < 0x100 {
            v.extend([0x81, n as u8]);
        } else {
            v.extend([0x82, (n >> 8) as u8, n as u8]);
        }
        v.extend_from_slice(content);
        v
    }

    fn cat(parts: &[Vec<u8>]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn certificates_pass() {
        for alg in [
            CaAlgorithm::Rsa3072,
            CaAlgorithm::EcdsaP256,
            CaAlgorithm::EcdsaP384,
        ] {
            let ca = self_signed_ca(
                &fixture_generator(),
                alg,
                "CA",
                "O",
                100,
                OffsetDateTime::now_utc(),
            )
            .expect("ca");
            assert_eq!(find_private_key_material(&ca.cert_der), None);
            assert_eq!(
                find_private_key_material(cert_to_pem(&ca.cert_der).as_bytes()),
                None
            );
        }
        assert_eq!(
            find_private_key_material(b"plain text, nothing to see"),
            None
        );
        assert_eq!(find_private_key_material(b""), None);
    }

    #[test]
    fn pkcs8_keys_are_found_in_every_encoding() {
        for alg in [
            CaAlgorithm::Rsa2048,
            CaAlgorithm::EcdsaP256,
            CaAlgorithm::EcdsaP384,
        ] {
            let key = fixture_generator().generate(alg).expect("key");
            let f = find_private_key_material(key.expose()).expect("der");
            assert_eq!(f.kind, KeyMaterialKind::Pkcs8);
            // embedded in other data
            let mut wrapped = b"prefix".to_vec();
            wrapped.extend_from_slice(key.expose());
            assert_eq!(
                find_private_key_material(&wrapped).map(|f| (f.kind, f.offset)),
                Some((KeyMaterialKind::Pkcs8, 6))
            );
            // PEM
            let pem = key_to_pem(&key);
            assert!(matches!(
                find_private_key_material(pem.expose().as_bytes()).map(|f| f.kind),
                Some(KeyMaterialKind::Marker(_))
            ));
            // header-less base64 in a script, split over lines
            let b64 = base64::engine::general_purpose::STANDARD.encode(key.expose());
            let split: Vec<String> = b64
                .as_bytes()
                .chunks(50)
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect();
            let script = format!("$k = \"{}\"\nWrite-Host $k\n", split.join("\n"));
            let f = find_private_key_material(script.as_bytes()).expect("b64");
            assert!(f.in_base64 && f.kind == KeyMaterialKind::Pkcs8);
            assert!(f.describe().contains("base64"));
            // URL-safe without padding
            let url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.expose());
            assert!(contains_private_key_material(
                format!("x = '{url}';").as_bytes()
            ));
        }
    }

    #[test]
    fn other_der_key_formats() {
        let int = |v: &[u8]| der(TAG_INTEGER, v);
        let big = vec![0x55u8; 128];
        // PKCS#1
        let mut parts = vec![int(&[0]), int(&big), int(&[1, 0, 1])];
        for _ in 0..6 {
            parts.push(int(&[7; 64]));
        }
        let pkcs1 = der(TAG_SEQUENCE, &cat(&parts));
        assert_eq!(
            find_private_key_material(&pkcs1).map(|f| f.kind),
            Some(KeyMaterialKind::Pkcs1Rsa)
        );
        // truncated PKCS#1 (only 5 integers) is not reported
        let short = der(TAG_SEQUENCE, &cat(&parts[..5]));
        assert_eq!(find_private_key_material(&short), None);
        // non-integer in the PKCS#1 tail
        let mut odd = parts.clone();
        odd[4] = der(TAG_OCTET_STRING, &[1]);
        assert_eq!(
            find_private_key_material(&der(TAG_SEQUENCE, &cat(&odd))),
            None
        );
        // SEC1
        let sec1 = der(
            TAG_SEQUENCE,
            &cat(&[
                int(&[1]),
                der(TAG_OCTET_STRING, &[9; 32]),
                der(
                    0xA0,
                    &der(TAG_OID, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
                ),
            ]),
        );
        assert_eq!(
            find_private_key_material(&sec1).map(|f| f.kind),
            Some(KeyMaterialKind::Sec1Ec)
        );
        let sec1_bare = der(
            TAG_SEQUENCE,
            &cat(&[int(&[1]), der(TAG_OCTET_STRING, &[9; 32])]),
        );
        assert_eq!(
            find_private_key_material(&sec1_bare).map(|f| f.kind),
            Some(KeyMaterialKind::Sec1Ec)
        );
        let sec1_bad = der(
            TAG_SEQUENCE,
            &cat(&[int(&[1]), der(TAG_OCTET_STRING, &[9; 32]), int(&[1])]),
        );
        assert_eq!(find_private_key_material(&sec1_bad), None);
        // Encrypted PKCS#8 (PBES2)
        let alg = der(
            TAG_SEQUENCE,
            &der(
                TAG_OID,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D],
            ),
        );
        let enc = der(
            TAG_SEQUENCE,
            &cat(&[alg.clone(), der(TAG_OCTET_STRING, &[3; 64])]),
        );
        assert_eq!(
            find_private_key_material(&enc).map(|f| f.kind),
            Some(KeyMaterialKind::EncryptedPkcs8)
        );
        // A non-PBE algorithm with an octet string is not reported
        let sha = der(
            TAG_SEQUENCE,
            &der(
                TAG_OID,
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            ),
        );
        assert_eq!(
            find_private_key_material(&der(
                TAG_SEQUENCE,
                &cat(&[sha, der(TAG_OCTET_STRING, &[3; 32])])
            )),
            None
        );
        // PKCS#12
        let ci = der(
            TAG_SEQUENCE,
            &cat(&[
                der(TAG_OID, PKCS7_DATA),
                der(0xA0, &der(TAG_OCTET_STRING, &[1; 8])),
            ]),
        );
        let pfx = der(TAG_SEQUENCE, &cat(&[int(&[3]), ci]));
        let f = find_private_key_material(&pfx).expect("pfx");
        assert_eq!(f.kind, KeyMaterialKind::Pkcs12);
        assert!(f.describe().contains("PKCS#12"));
        // PKCS#8 with an unknown algorithm OID is not reported
        let unknown = der(
            TAG_SEQUENCE,
            &cat(&[
                int(&[0]),
                der(TAG_SEQUENCE, &der(TAG_OID, &[0x2B, 0x06])),
                der(TAG_OCTET_STRING, &[1; 32]),
            ]),
        );
        assert_eq!(find_private_key_material(&unknown), None);
        // long-form lengths with 3 bytes and truncated input
        assert!(tlv(&[0x30, 0x83, 0, 0, 1, 0]).is_some());
        assert!(tlv(&[0x30, 0x84, 0, 0, 0, 1, 0]).is_none());
        assert!(tlv(&[0x30, 0x80]).is_none());
        assert!(tlv(&[0x30, 0x05, 1]).is_none());
        assert!(tlv(&[0x30]).is_none());
    }

    #[test]
    fn markers() {
        for text in [
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "PuTTY-User-Key-File-3: ssh-ed25519",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        ] {
            let f = find_private_key_material(text.as_bytes()).expect(text);
            assert!(matches!(f.kind, KeyMaterialKind::Marker(_)), "{text}");
            assert!(f.describe().starts_with("marker"));
        }
        let mut bin = b"\x00\x01openssh-key-v1\x00rest".to_vec();
        bin.extend([0u8; 4]);
        assert!(contains_private_key_material(&bin));
        assert_eq!(find_subslice(b"ab", b""), None);
        assert_eq!(find_subslice(b"a", b"ab"), None);
    }

    #[test]
    fn ecdsa_only_generator_keys_detected() {
        let k = KeyGenerator::ecdsa_only()
            .generate(CaAlgorithm::EcdsaP256)
            .expect("k");
        assert!(contains_private_key_material(k.expose()));
    }

    #[test]
    fn prose_prefix_does_not_hide_a_base64_key() {
        let key = fixture_generator()
            .generate(CaAlgorithm::EcdsaP256)
            .expect("key");
        let b64 = base64::engine::general_purpose::STANDARD.encode(key.expose());
        // prefixes of length 0, 1, 2 and 3 mod 4 once whitespace is removed
        for prefix in ["# keyfor", "# a", "# key", "# keyfortest", "# key for test"] {
            let script = format!("{prefix}\n{b64}\n");
            let f = find_private_key_material(script.as_bytes())
                .unwrap_or_else(|| panic!("missed with prefix {prefix:?}"));
            assert!(f.in_base64 && f.kind == KeyMaterialKind::Pkcs8, "{prefix}");
        }
    }

    #[test]
    fn short_or_bad_base64_runs_are_ignored() {
        assert!(base64_runs(b"abc def", false).is_empty());
        let long = "A".repeat(70);
        assert_eq!(base64_runs(long.as_bytes(), false).len(), 1);
        assert_eq!(
            base64_runs(format!("{long}!{long}").as_bytes(), true).len(),
            2
        );
        assert_eq!(
            base64_runs(format!("{long}-{long}").as_bytes(), false).len(),
            2
        );
        assert!(decode_lenient(b"A").is_some_and(|v| v.is_empty()));
        assert!(decode_lenient(b"A-_+").is_none());
    }
}
