//! Requirements: CERT-001, CERT-002, CERT-005, PRX-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422a9be9-39d9-4bd0-a7dd-df47e7203c2c
//!
//! Guest trust store of the inspection CA (design 16.1, 16.4):
//! `GET|PUT /v1/trust/inspection-ca`.
//!
//! os-squid reads the signing CA (certificate **and** key) from the
//! OPNsense trust store in `config.xml` (`<ca>` entries at the document
//! root, referenced by `OPNsense/proxy/forward/sslcertificate`). The
//! controller sends the complete desired vOPNsense state in one
//! [`InspectionTrustUpdate`]: every distributed generation's certificate
//! and at most one signing key. `vop-guestd` replaces only the
//! vOPNsense-owned `<ca>` entries (`<descr>` starting with
//! [`INSPECTION_CA_DESCR_PREFIX`]) and keeps every operator CA.
//!
//! An update without a signing key removes the key from the guest
//! (compromise, CERT-005): guestd then also scrubs the key from its
//! `config.xml` backups and deletes Squid's derived CA files, and never
//! rolls a key back in when a reload fails. [`InspectionTrustUpdate::remove_all`]
//! withdraws every vOPNsense CA.
//!
//! Each generation has a deterministic `refid`
//! ([`inspection_ca_refid`]), so the controller can render the proxy
//! model's `sslcertificate` without asking the guest.

use super::{ConfigApplyResult, ConfigctlAction, GuestContractError, PRIVATE_KEY_MARKERS};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Most generations distributed at once (current, next during a rotation,
/// and retired ones inside their overlap).
pub const INSPECTION_CA_MAX: usize = 4;
/// Size limit of one PEM certificate or key.
pub const CA_PEM_MAX_LEN: usize = 16 * 1024;
/// `<descr>` prefix of the vOPNsense-owned `<ca>` entries. Starts with the
/// generic owned-item prefix `vop:`.
pub const INSPECTION_CA_DESCR_PREFIX: &str = "vop:inspection-ca:";
/// `refid` prefix of the vOPNsense-owned `<ca>` entries.
pub const INSPECTION_CA_REFID_PREFIX: &str = "vopica";

/// PEM labels accepted for the signing key (unencrypted: Squid reads it
/// without a passphrase).
pub const KEY_PEM_LABELS: [&str; 3] = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"];

/// The `refid` of generation `generation` in the OPNsense trust store
/// (alphanumeric, as the proxy model requires).
pub fn inspection_ca_refid(generation: u32) -> String {
    format!("{INSPECTION_CA_REFID_PREFIX}{generation}")
}

/// The `<descr>` of generation `generation`.
pub fn inspection_ca_descr(generation: u32) -> String {
    format!("{INSPECTION_CA_DESCR_PREFIX}gen{generation}")
}

/// Generation encoded in a vOPNsense `<descr>`, if it is one.
pub fn generation_of_descr(descr: &str) -> Option<u32> {
    descr
        .strip_prefix(INSPECTION_CA_DESCR_PREFIX)?
        .strip_prefix("gen")?
        .parse()
        .ok()
}

/// Lowercase hex SHA-256 without separators, if `s` is a SHA-256
/// fingerprint (hex, case and `:` separators ignored).
pub fn normalize_fingerprint(s: &str) -> Option<String> {
    let hex: String = s
        .trim()
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

/// Decodes the single PEM block of `text`; returns its label and DER.
/// Text outside the block (other than whitespace) is refused.
pub fn pem_block(text: &str) -> Result<(String, Vec<u8>), String> {
    let t = text.trim();
    let first = t.lines().next().unwrap_or_default().trim();
    let label = first
        .strip_prefix("-----BEGIN ")
        .and_then(|r| r.strip_suffix("-----"))
        .ok_or_else(|| "no PEM BEGIN line".to_owned())?
        .to_owned();
    let end = format!("-----END {label}-----");
    let body_and_end = t[first.len()..].trim_start();
    let body = body_and_end
        .strip_suffix(end.as_str())
        .ok_or_else(|| format!("PEM block {label} has no matching END line or trailing data"))?;
    if body.contains("-----") {
        return Err("more than one PEM block".into());
    }
    let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| format!("PEM body is not base64: {e}"))?;
    if der.is_empty() {
        return Err("empty PEM body".into());
    }
    Ok((label, der))
}

/// `config.xml` form of a PEM text (`<crt>`, `<prv>`): standard base64
/// of the PEM bytes, as OPNsense stores certificates and keys.
pub fn encode_stored_pem(pem: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(pem.as_bytes())
}

/// Inverse of [`encode_stored_pem`] (whitespace ignored); `None` when the
/// value is not base64 of UTF-8 text.
pub fn decode_stored_pem(stored: &str) -> Option<String> {
    let compact: String = stored
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// SHA-256 (lowercase hex) of the certificate stored in a `<crt>` value;
/// `None` when it is not a stored `CERTIFICATE` PEM.
pub fn stored_cert_fingerprint(stored: &str) -> Option<String> {
    let pem = decode_stored_pem(stored)?;
    match pem_block(&pem) {
        Ok((label, der)) if label == "CERTIFICATE" => Some(hex::encode(Sha256::digest(&der))),
        _ => None,
    }
}

fn invalid(msg: impl Into<String>) -> GuestContractError {
    GuestContractError::InvalidTrust(msg.into())
}

/// One distributed CA certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionCaCert {
    /// CA generation.
    pub generation: u32,
    /// Certificate (PEM, one `CERTIFICATE` block).
    pub cert_pem: String,
    /// SHA-256 of the DER certificate (hex; case and colons ignored).
    pub sha256: String,
}

impl InspectionCaCert {
    /// Builds the entry, computing the fingerprint from `cert_pem`.
    pub fn new(generation: u32, cert_pem: impl Into<String>) -> Result<Self, GuestContractError> {
        let cert_pem = cert_pem.into();
        let der = Self::der_of(&cert_pem)?;
        Ok(InspectionCaCert {
            generation,
            sha256: hex::encode(Sha256::digest(&der)),
            cert_pem,
        })
    }

    fn der_of(cert_pem: &str) -> Result<Vec<u8>, GuestContractError> {
        if cert_pem.len() > CA_PEM_MAX_LEN {
            return Err(invalid("certificate PEM too large"));
        }
        if PRIVATE_KEY_MARKERS.iter().any(|m| cert_pem.contains(m)) {
            return Err(invalid("certificate PEM contains private key material"));
        }
        match pem_block(cert_pem) {
            Ok((label, der)) if label == "CERTIFICATE" => Ok(der),
            Ok((label, _)) => Err(invalid(format!(
                "expected a CERTIFICATE PEM block, got {label}"
            ))),
            Err(e) => Err(invalid(format!("certificate: {e}"))),
        }
    }

    /// Normalised fingerprint (lowercase hex).
    pub fn fingerprint(&self) -> Option<String> {
        normalize_fingerprint(&self.sha256)
    }

    /// Checks the PEM and that `sha256` is the certificate's fingerprint.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        let der = Self::der_of(&self.cert_pem)?;
        let want = self
            .fingerprint()
            .ok_or_else(|| invalid("sha256 is not a SHA-256 fingerprint"))?;
        if hex::encode(Sha256::digest(&der)) != want {
            return Err(invalid(format!(
                "generation {}: sha256 does not match the certificate",
                self.generation
            )));
        }
        Ok(())
    }
}

/// The signing CA's private key. Secret: `Debug` never prints it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionCaKey {
    /// Generation whose certificate the key belongs to (must be in
    /// [`InspectionTrustUpdate::trusted`]).
    pub generation: u32,
    /// Unencrypted private key (PEM, one of [`KEY_PEM_LABELS`]).
    pub key_pem: String,
}

impl std::fmt::Debug for InspectionCaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectionCaKey")
            .field("generation", &self.generation)
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

impl InspectionCaKey {
    /// Checks the PEM form.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if self.key_pem.len() > CA_PEM_MAX_LEN {
            return Err(invalid("key PEM too large"));
        }
        match pem_block(&self.key_pem) {
            Ok((label, _)) if KEY_PEM_LABELS.contains(&label.as_str()) => Ok(()),
            // Never echo key text; the label alone is safe to report.
            Ok((label, _)) => Err(invalid(format!("unsupported key PEM label {label}"))),
            Err(_) => Err(invalid("key is not a single PEM block")),
        }
    }
}

/// `PUT /v1/trust/inspection-ca` body: the complete desired set of
/// vOPNsense CA entries in the guest trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionTrustUpdate {
    /// Every distributed generation (≤ [`INSPECTION_CA_MAX`], unique).
    pub trusted: Vec<InspectionCaCert>,
    /// The signing generation's key; `None` removes every vOPNsense CA key
    /// from the guest.
    pub signing: Option<InspectionCaKey>,
    /// configd actions run after the merge (typically `template reload
    /// OPNsense/Proxy` and `proxy restart`), verified like
    /// `POST /v1/config/apply`.
    #[serde(default)]
    pub reloads: Vec<ConfigctlAction>,
}

impl InspectionTrustUpdate {
    /// An update withdrawing every vOPNsense CA and key.
    pub fn remove_all(reloads: Vec<ConfigctlAction>) -> Self {
        InspectionTrustUpdate {
            trusted: Vec::new(),
            signing: None,
            reloads,
        }
    }

    /// Validates every entry, uniqueness, the signing generation and the
    /// reload actions.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if self.trusted.len() > INSPECTION_CA_MAX {
            return Err(invalid(format!(
                "more than {INSPECTION_CA_MAX} CA generations"
            )));
        }
        let mut generations = BTreeSet::new();
        let mut fingerprints = BTreeSet::new();
        for c in &self.trusted {
            c.validate()?;
            if !generations.insert(c.generation) {
                return Err(invalid(format!("generation {} listed twice", c.generation)));
            }
            if !fingerprints.insert(c.fingerprint()) {
                return Err(invalid(format!(
                    "generation {} repeats another certificate",
                    c.generation
                )));
            }
        }
        if let Some(k) = &self.signing {
            k.validate()?;
            if !generations.contains(&k.generation) {
                return Err(invalid(format!(
                    "signing generation {} is not distributed",
                    k.generation
                )));
            }
        }
        for r in &self.reloads {
            r.validate()?;
        }
        Ok(())
    }

    /// `refid` of the signing generation.
    pub fn signing_refid(&self) -> Option<String> {
        self.signing
            .as_ref()
            .map(|k| inspection_ca_refid(k.generation))
    }
}

/// One vOPNsense CA entry found in the guest trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionCaEntry {
    /// Generation.
    pub generation: u32,
    /// `refid` in `config.xml`.
    pub refid: String,
    /// SHA-256 of the certificate (lowercase hex; empty when the stored
    /// certificate cannot be decoded).
    pub sha256: String,
    /// The entry carries a private key.
    pub has_key: bool,
}

/// `GET /v1/trust/inspection-ca` response: the vOPNsense entries
/// currently in `config.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InspectionTrustStatus {
    /// Entries in document order.
    pub entries: Vec<InspectionCaEntry>,
}

impl InspectionTrustStatus {
    /// True when no vOPNsense CA entry holds a key.
    pub fn key_absent(&self) -> bool {
        self.entries.iter().all(|e| !e.has_key)
    }

    /// `refid` of the entry holding a key (the signing CA).
    pub fn signing_refid(&self) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.has_key)
            .map(|e| e.refid.as_str())
    }

    /// True when the guest holds exactly the certificates and key of
    /// `update`.
    pub fn matches(&self, update: &InspectionTrustUpdate) -> bool {
        let have: BTreeSet<(u32, String, bool)> = self
            .entries
            .iter()
            .map(|e| (e.generation, e.sha256.clone(), e.has_key))
            .collect();
        let signing = update.signing.as_ref().map(|k| k.generation);
        let want: BTreeSet<(u32, String, bool)> = update
            .trusted
            .iter()
            .map(|c| {
                (
                    c.generation,
                    c.fingerprint().unwrap_or_default(),
                    Some(c.generation) == signing,
                )
            })
            .collect();
        have.len() == self.entries.len() && have == want
    }
}

/// `PUT /v1/trust/inspection-ca` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionTrustResult {
    /// The trust store after the update (after a rollback: as restored).
    pub status: InspectionTrustStatus,
    /// Merge, backup and reload outcome.
    pub apply: ConfigApplyResult,
    /// `config.xml` backups from which a removed CA key was scrubbed.
    #[serde(default)]
    pub backups_scrubbed: u32,
    /// Derived key files deleted (Squid's generated CA files).
    #[serde(default)]
    pub key_files_removed: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Self-describing fake DER bytes (the contract checks PEM structure
    /// and fingerprints, not X.509 semantics).
    fn pem(label: &str, der: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut s = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(chunk).expect("ascii"));
            s.push('\n');
        }
        s.push_str(&format!("-----END {label}-----\n"));
        s
    }

    fn cert(g: u32) -> InspectionCaCert {
        InspectionCaCert::new(g, pem("CERTIFICATE", format!("cert-{g}").as_bytes())).expect("cert")
    }

    fn key(g: u32) -> InspectionCaKey {
        InspectionCaKey {
            generation: g,
            key_pem: pem("PRIVATE KEY", b"secret-key-bytes"),
        }
    }

    #[test]
    fn names_and_fingerprints() {
        assert_eq!(inspection_ca_refid(3), "vopica3");
        assert!(
            inspection_ca_refid(42)
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
        );
        assert_eq!(inspection_ca_descr(3), "vop:inspection-ca:gen3");
        assert_eq!(generation_of_descr("vop:inspection-ca:gen3"), Some(3));
        assert_eq!(generation_of_descr("vop:inspection-ca:x"), None);
        assert_eq!(generation_of_descr("user CA"), None);
        let fp = "AB:".repeat(31) + "AB";
        assert_eq!(normalize_fingerprint(&fp), Some("ab".repeat(32)));
        assert_eq!(normalize_fingerprint("abc"), None);
        assert_eq!(normalize_fingerprint(&"zz".repeat(32)), None);
    }

    #[test]
    fn stored_pem_codec() {
        let p = pem("CERTIFICATE", b"cert-1");
        let stored = encode_stored_pem(&p);
        assert_eq!(
            decode_stored_pem(&format!(" {stored}\n")).as_deref(),
            Some(p.as_str())
        );
        assert_eq!(stored_cert_fingerprint(&stored), cert(1).fingerprint());
        assert_eq!(
            stored_cert_fingerprint(&encode_stored_pem(&pem("PRIVATE KEY", b"k"))),
            None
        );
        assert_eq!(decode_stored_pem("!!"), None);
        assert_eq!(
            decode_stored_pem(&base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe])),
            None
        );
    }

    #[test]
    fn pem_parsing() {
        let (label, der) = pem_block(&pem("CERTIFICATE", b"abc")).expect("pem");
        assert_eq!(
            (label.as_str(), der.as_slice()),
            ("CERTIFICATE", &b"abc"[..])
        );
        assert!(pem_block("nothing").is_err());
        assert!(pem_block("-----BEGIN X-----\nYWJj\n-----END Y-----").is_err());
        assert!(pem_block("-----BEGIN X-----\n!!\n-----END X-----").is_err());
        assert!(pem_block("-----BEGIN X-----\n\n-----END X-----").is_err());
        let two = pem("CERTIFICATE", b"a") + &pem("CERTIFICATE", b"b");
        assert!(pem_block(&two).is_err());
        assert!(pem_block(&(pem("CERTIFICATE", b"a") + "trailing")).is_err());
    }

    #[test]
    fn certificate_validation() {
        let c = cert(1);
        c.validate().expect("valid");
        assert_eq!(
            c.fingerprint().expect("fp"),
            hex::encode(Sha256::digest(b"cert-1"))
        );
        let upper = InspectionCaCert {
            sha256: c.sha256.to_ascii_uppercase(),
            ..c.clone()
        };
        upper.validate().expect("case-insensitive");
        let wrong = InspectionCaCert {
            sha256: "00".repeat(32),
            ..c.clone()
        };
        assert!(wrong.validate().is_err());
        let bad_fp = InspectionCaCert {
            sha256: "x".into(),
            ..c.clone()
        };
        assert!(bad_fp.validate().is_err());
        assert!(InspectionCaCert::new(1, pem("PUBLIC KEY", b"k")).is_err());
        assert!(InspectionCaCert::new(1, "garbage").is_err());
        assert!(
            InspectionCaCert::new(1, pem("CERTIFICATE", b"a") + &pem("PRIVATE KEY", b"k")).is_err()
        );
        assert!(InspectionCaCert::new(1, "a".repeat(CA_PEM_MAX_LEN + 1)).is_err());
    }

    #[test]
    fn key_validation_and_redaction() {
        key(1).validate().expect("pkcs8");
        for l in KEY_PEM_LABELS {
            InspectionCaKey {
                generation: 1,
                key_pem: pem(l, b"k"),
            }
            .validate()
            .expect(l);
        }
        let enc = InspectionCaKey {
            generation: 1,
            key_pem: pem("ENCRYPTED PRIVATE KEY", b"k"),
        };
        assert!(enc.validate().is_err());
        assert!(
            InspectionCaKey {
                generation: 1,
                key_pem: "x".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            InspectionCaKey {
                generation: 1,
                key_pem: "x".repeat(CA_PEM_MAX_LEN + 1)
            }
            .validate()
            .is_err()
        );
        let dbg = format!("{:?}", key(1));
        assert!(dbg.contains("redacted") && !dbg.contains("BEGIN"), "{dbg}");
        let upd = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: Some(key(1)),
            reloads: vec![],
        };
        assert!(!format!("{upd:?}").contains("BEGIN PRIVATE"));
    }

    #[test]
    fn update_validation() {
        let ok = InspectionTrustUpdate {
            trusted: vec![cert(1), cert(2)],
            signing: Some(key(1)),
            reloads: vec![ConfigctlAction::new("proxy", "reconfigure", &[])],
        };
        ok.validate().expect("valid");
        assert_eq!(ok.signing_refid().as_deref(), Some("vopica1"));
        let json = serde_json::to_string(&ok).expect("json");
        let back: InspectionTrustUpdate = serde_json::from_str(&json).expect("back");
        assert_eq!(back, ok);
        let no_reloads: InspectionTrustUpdate =
            serde_json::from_str(r#"{"trusted":[],"signing":null}"#).expect("default reloads");
        assert_eq!(no_reloads, InspectionTrustUpdate::remove_all(vec![]));
        no_reloads.validate().expect("removal is valid");
        assert_eq!(no_reloads.signing_refid(), None);

        let dup = InspectionTrustUpdate {
            trusted: vec![cert(1), cert(1)],
            signing: None,
            reloads: vec![],
        };
        assert!(dup.validate().is_err());
        let same_cert = InspectionTrustUpdate {
            trusted: vec![
                cert(1),
                InspectionCaCert {
                    generation: 2,
                    ..cert(1)
                },
            ],
            signing: None,
            reloads: vec![],
        };
        assert!(same_cert.validate().is_err());
        let foreign = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: Some(key(2)),
            reloads: vec![],
        };
        assert!(foreign.validate().is_err());
        let many = InspectionTrustUpdate {
            trusted: (1..=5).map(cert).collect(),
            signing: None,
            reloads: vec![],
        };
        assert!(many.validate().is_err());
        let bad_reload = InspectionTrustUpdate {
            trusted: vec![],
            signing: None,
            reloads: vec![ConfigctlAction::new("proxy", "re;boot", &[])],
        };
        assert!(bad_reload.validate().is_err());
        let bad_key = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: Some(InspectionCaKey {
                generation: 1,
                key_pem: "x".into(),
            }),
            reloads: vec![],
        };
        assert!(bad_key.validate().is_err());
    }

    #[test]
    fn status_matching() {
        let upd = InspectionTrustUpdate {
            trusted: vec![cert(1), cert(2)],
            signing: Some(key(2)),
            reloads: vec![],
        };
        let entry = |g: u32, has_key: bool| InspectionCaEntry {
            generation: g,
            refid: inspection_ca_refid(g),
            sha256: cert(g).fingerprint().expect("fp"),
            has_key,
        };
        let st = InspectionTrustStatus {
            entries: vec![entry(1, false), entry(2, true)],
        };
        assert!(st.matches(&upd));
        assert!(!st.key_absent());
        assert_eq!(st.signing_refid(), Some("vopica2"));
        let st2 = InspectionTrustStatus {
            entries: vec![entry(1, false), entry(2, false)],
        };
        assert!(!st2.matches(&upd));
        assert!(st2.key_absent());
        assert_eq!(st2.signing_refid(), None);
        let dup = InspectionTrustStatus {
            entries: vec![entry(1, false), entry(1, false), entry(2, true)],
        };
        assert!(!dup.matches(&upd));
        assert!(
            InspectionTrustStatus::default().matches(&InspectionTrustUpdate::remove_all(vec![]))
        );
        let res = InspectionTrustResult {
            status: st,
            apply: ConfigApplyResult {
                applied: true,
                backup: "/conf/backup/x.xml".into(),
                reloads: vec![],
                rolled_back: false,
            },
            backups_scrubbed: 0,
            key_files_removed: vec![],
        };
        let back: InspectionTrustResult =
            serde_json::from_str(&serde_json::to_string(&res).expect("s")).expect("d");
        assert_eq!(back, res);
    }
}
