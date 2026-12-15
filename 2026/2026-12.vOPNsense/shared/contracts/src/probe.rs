//! Requirements: CERT-004, PRX-003, PRX-007, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f8d264-b8c2-4b9c-8096-63949b5f1555
//!
//! Enrollment trust probe protocol shared by the controller, `vop-guestd`,
//! `vop-icapd` and the client utility (design 15.5, 16.3, operator decision
//! D14), and the typed envelope of `vop-icapd` stream lines.
//!
//! Flow:
//! 1. The controller generates a 128-bit **arm nonce** and sends
//!    [`crate::guest::ProbeArm`] to `vop-guestd`, which narrows interception
//!    to the probe address for the listed client addresses only.
//! 2. The client utility requests `GET /probe?nonce=<client nonce>` from the
//!    probe host with certificate validation ON.
//! 3. `vop-icapd` answers the request itself with a [`ProbeResponse`] and the
//!    [`PROBE_HEADER`] header carrying [`probe_mac`] in hex, and emits an
//!    [`IcapdEvent::ProbeCompleted`] stream line.
//! 4. The client prints [`verification_code`] (first 8 hex characters of the
//!    MAC, formatted `XXXX-XXXX`); the operator types it into the GUI.
//! 5. The controller recomputes the MAC from its arm nonce, the completed
//!    record's client address and client nonce and the active CA
//!    fingerprint, and activates the client only when the code matches and
//!    the address belongs to the client being enrolled.
//!
//! [`ArmState`] is the arm state file shared by `vop-guestd` (writer) and
//! `vop-icapd` (reader).
//!
//! The MAC key is the HKDF subkey with label [`PROBE_KEY_LABEL`]; it is known
//! only to the controller and `vop-icapd`, so neither a direct (uninspected)
//! origin connection nor a forged page can produce a valid code.

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::IpAddr;
use ts_rs::TS;
use vop_domain::cache::QuarantineItem;
use vop_domain::events::ProxyTransaction;
use vop_domain::security::{InspectionOutcome, SecurityEvent};
use vop_domain::units::{Bytes, UtcTimestamp};

/// HKDF label of the probe MAC key (see `vop-storage` secrets).
pub const PROBE_KEY_LABEL: &str = "probe";
/// Response header carrying the probe MAC (lowercase hex).
pub const PROBE_HEADER: &str = "X-Vop-Probe";
/// Path answered by the probe responder.
pub const PROBE_PATH: &str = "/probe";
/// Minimum key length in bytes.
pub const PROBE_KEY_MIN_LEN: usize = 32;

/// Errors of the probe protocol.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// Key shorter than [`PROBE_KEY_MIN_LEN`].
    #[error("probe key too short")]
    KeyTooShort,
    /// Nonce is not 32 lowercase hex characters.
    #[error("invalid nonce")]
    InvalidNonce,
    /// Fingerprint is not 64 hex characters (colons allowed).
    #[error("invalid fingerprint")]
    InvalidFingerprint,
    /// Code is not `XXXX-XXXX` hex.
    #[error("invalid verification code format")]
    InvalidCode,
}

/// Validates a 128-bit nonce in 32 lowercase hex characters.
pub fn validate_nonce(nonce: &str) -> Result<(), ProbeError> {
    if nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(ProbeError::InvalidNonce)
    }
}

/// Normalizes a SHA-256 fingerprint to 64 lowercase hex characters.
pub fn normalize_fp(fp: &str) -> Result<String, ProbeError> {
    let hex: String = fp
        .chars()
        .filter(|c| *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hex)
    } else {
        Err(ProbeError::InvalidFingerprint)
    }
}

/// Computes the probe MAC over a length-prefixed encoding of
/// `arm_nonce ‖ client_ip ‖ ca_fp ‖ client_nonce`.
pub fn probe_mac(
    key: &[u8],
    arm_nonce: &str,
    client_ip: IpAddr,
    ca_fp: &str,
    client_nonce: &str,
) -> Result<[u8; 32], ProbeError> {
    if key.len() < PROBE_KEY_MIN_LEN {
        return Err(ProbeError::KeyTooShort);
    }
    validate_nonce(arm_nonce)?;
    validate_nonce(client_nonce)?;
    let fp = normalize_fp(ca_fp)?;
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| ProbeError::KeyTooShort)?;
    for part in [
        "vopnsense-probe-v1",
        arm_nonce,
        &client_ip.to_string(),
        &fp,
        client_nonce,
    ] {
        mac.update(&(part.len() as u32).to_be_bytes());
        mac.update(part.as_bytes());
    }
    Ok(mac.finalize().into_bytes().into())
}

/// The operator-facing code: first 8 hex characters of the MAC as `XXXX-XXXX`
/// (uppercase).
pub fn verification_code(mac: &[u8; 32]) -> String {
    let h = hex::encode_upper(&mac[..4]);
    format!("{}-{}", &h[..4], &h[4..])
}

/// Normalizes an operator-typed code (case, spaces and dash insensitive).
pub fn normalize_code(code: &str) -> Result<String, ProbeError> {
    let c: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if c.len() == 8 && c.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(format!("{}-{}", &c[..4], &c[4..]))
    } else {
        Err(ProbeError::InvalidCode)
    }
}

/// Constant-time comparison of an operator-typed code with the expected MAC.
pub fn code_matches(mac: &[u8; 32], typed: &str) -> bool {
    let Ok(norm) = normalize_code(typed) else {
        return false;
    };
    let expected = verification_code(mac);
    expected
        .as_bytes()
        .iter()
        .zip(norm.as_bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
        && expected.len() == norm.len()
}

/// JSON body returned by the probe responder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ProbeResponse {
    /// Always 1.
    pub vop_probe: u8,
    /// Echo of the client nonce.
    pub nonce: String,
    /// Inspection CA fingerprint (64 lowercase hex) used for the probe leaf.
    pub ca_fp: String,
    /// Always true: the response was produced behind TLS interception.
    pub inspected: bool,
    /// Client address as seen by the appliance.
    pub client: IpAddr,
}

/// Record emitted by `vop-icapd` when it answered a probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ProbeCompleted {
    /// When answered.
    pub ts: UtcTimestamp,
    /// Client address.
    pub client_ip: IpAddr,
    /// Client nonce from the request.
    pub client_nonce: String,
    /// Arm nonce of the active arming for this client.
    pub arm_nonce: String,
    /// CA fingerprint used.
    pub ca_fp: String,
    /// Code shown to the client (`XXXX-XXXX`).
    pub code: String,
}

/// Inspection verdict bound to an object representation and the policy,
/// rule and signature versions (AV-006, design 14.3 step 5, 17.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ObjectVerdict {
    /// Cache key hash (sha256 of Squid store key).
    pub key_hash: String,
    /// Sanitized URL (display only).
    pub sanitized_url: String,
    /// Origin host.
    pub origin_host: String,
    /// Filename (Content-Disposition or last path segment).
    pub filename: String,
    /// Body size.
    pub size: Bytes,
    /// SHA-256 of the body.
    pub body_sha256: String,
    /// Strong validator, if any.
    pub etag: Option<String>,
    /// ClamAV signature version.
    pub av_sig_version: String,
    /// Payload rule inventory version.
    pub payload_rules_version: String,
    /// Inspection policy version.
    pub policy_version: String,
    /// Outcome.
    pub outcome: InspectionOutcome,
    /// Verdict time.
    pub ts: UtcTimestamp,
}

/// One line on the `icapd` stream source (JSON, tagged by `event`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "event", rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum IcapdEvent {
    /// A security event (payload IDS/IPS, malware, uninspectable, oversize).
    Security(SecurityEvent),
    /// A completed proxy transaction as seen by icapd.
    Transaction(ProxyTransaction),
    /// A verdict bound to an object representation.
    Verdict(ObjectVerdict),
    /// A quarantine entry was created or changed.
    Quarantine(QuarantineItem),
    /// An enrollment probe was answered.
    ProbeCompleted(ProbeCompleted),
}

impl IcapdEvent {
    /// Parses one stream line.
    pub fn parse_line(line: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(line)
    }

    /// Serializes to one stream line (no trailing newline).
    pub fn to_line(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

// ------------------------------------------------------------ arm state

/// Version of the arm state file format.
pub const ARM_FILE_VERSION: u32 = 1;

/// One active probe arm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmEntry {
    /// Controller arm nonce (32 lowercase hex).
    pub nonce: String,
    /// Client addresses.
    pub client_addrs: Vec<IpAddr>,
    /// Arm time (absent in files written by older guests).
    #[serde(default)]
    pub armed_at: UtcTimestamp,
    /// Expiry.
    pub expires_at: UtcTimestamp,
    /// CA generation for the probe leaf (`None` = active).
    #[serde(default)]
    pub ca_generation: Option<u32>,
}

/// Arm state file ([`crate::names::PROBE_ARM_STATE_PATH`]): written by
/// `vop-guestd` on every arm and expiry, read by `vop-icapd` to answer
/// probes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ArmState {
    /// Format version ([`ARM_FILE_VERSION`]).
    #[serde(default)]
    pub version: u32,
    /// Active arms.
    #[serde(default)]
    pub arms: Vec<ArmEntry>,
}

impl ArmState {
    /// Adds an arm for a validated request; addresses already armed move to
    /// the new arm, and an arm with the same nonce is replaced.
    pub fn arm(&mut self, req: &crate::guest::ProbeArm, now: UtcTimestamp) -> ArmEntry {
        self.version = ARM_FILE_VERSION;
        for a in &mut self.arms {
            a.client_addrs.retain(|ip| !req.client_addrs.contains(ip));
        }
        self.arms
            .retain(|a| !a.client_addrs.is_empty() && a.nonce != req.nonce);
        let mut addrs = req.client_addrs.clone();
        addrs.sort();
        addrs.dedup();
        let entry = ArmEntry {
            nonce: req.nonce.clone(),
            client_addrs: addrs,
            armed_at: now,
            expires_at: now.plus_secs(i64::from(req.ttl_secs)),
            ca_generation: req.ca_generation,
        };
        self.arms.push(entry.clone());
        entry
    }

    /// Drops expired arms; returns true if anything changed.
    pub fn expire(&mut self, now: UtcTimestamp) -> bool {
        let before = self.arms.len();
        self.arms.retain(|a| a.expires_at > now);
        before != self.arms.len()
    }

    /// Sorted, deduplicated entries for the `vop_probe_clients` table.
    pub fn table_entries(&self) -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = self
            .arms
            .iter()
            .flat_map(|a| a.client_addrs.iter().copied())
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// The unexpired arm for a client address.
    pub fn active_for(&self, ip: IpAddr, now: UtcTimestamp) -> Option<&ArmEntry> {
        self.arms
            .iter()
            .find(|a| a.expires_at > now && a.client_addrs.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const KEY: [u8; 32] = [7u8; 32];
    const ARM: &str = "0123456789abcdef0123456789abcdef";
    const CLI: &str = "fedcba9876543210fedcba9876543210";
    const FP: &str = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))
    }

    #[test]
    fn mac_is_deterministic_and_bound_to_every_input() {
        let m = probe_mac(&KEY, ARM, ip(), FP, CLI).unwrap();
        assert_eq!(
            m,
            probe_mac(&KEY, ARM, ip(), &FP.to_lowercase(), CLI).unwrap()
        );
        assert_ne!(m, probe_mac(&[8u8; 32], ARM, ip(), FP, CLI).unwrap());
        assert_ne!(m, probe_mac(&KEY, CLI, ip(), FP, CLI).unwrap());
        assert_ne!(
            m,
            probe_mac(
                &KEY,
                ARM,
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21)),
                FP,
                CLI
            )
            .unwrap()
        );
        assert_ne!(
            m,
            probe_mac(&KEY, ARM, ip(), &"00".repeat(32), CLI).unwrap()
        );
        assert_ne!(m, probe_mac(&KEY, ARM, ip(), FP, ARM).unwrap());
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        assert_eq!(
            probe_mac(&[1u8; 8], ARM, ip(), FP, CLI),
            Err(ProbeError::KeyTooShort)
        );
        assert_eq!(
            probe_mac(&KEY, "xyz", ip(), FP, CLI),
            Err(ProbeError::InvalidNonce)
        );
        assert_eq!(
            probe_mac(&KEY, ARM, ip(), FP, &ARM.to_uppercase()),
            Err(ProbeError::InvalidNonce)
        );
        assert_eq!(
            probe_mac(&KEY, ARM, ip(), "abc", CLI),
            Err(ProbeError::InvalidFingerprint)
        );
        assert_eq!(
            normalize_fp(&"zz".repeat(32)),
            Err(ProbeError::InvalidFingerprint)
        );
    }

    #[test]
    fn code_format_and_matching() {
        let m = probe_mac(&KEY, ARM, ip(), FP, CLI).unwrap();
        let code = verification_code(&m);
        assert_eq!(code.len(), 9);
        assert_eq!(&code[4..5], "-");
        assert!(code_matches(&m, &code));
        assert!(code_matches(&m, &code.to_lowercase().replace('-', " ")));
        assert!(!code_matches(&m, "0000-0000") || code == "0000-0000");
        assert!(!code_matches(&m, "garbage"));
        assert_eq!(normalize_code("ab12 cd34").unwrap(), "AB12-CD34");
        assert_eq!(normalize_code("ab12cd3"), Err(ProbeError::InvalidCode));
        assert_eq!(normalize_code("gh12cd34"), Err(ProbeError::InvalidCode));
    }

    #[test]
    fn icapd_event_lines_round_trip() {
        let ev = IcapdEvent::ProbeCompleted(ProbeCompleted {
            ts: UtcTimestamp(1),
            client_ip: ip(),
            client_nonce: CLI.into(),
            arm_nonce: ARM.into(),
            ca_fp: normalize_fp(FP).unwrap(),
            code: "AB12-CD34".into(),
        });
        let line = ev.to_line().unwrap();
        assert!(line.contains("\"event\":\"probe_completed\""));
        assert_eq!(IcapdEvent::parse_line(&line).unwrap(), ev);
        let v = IcapdEvent::Verdict(ObjectVerdict {
            key_hash: "k".into(),
            sanitized_url: "http://x/a".into(),
            origin_host: "x".into(),
            filename: "a".into(),
            size: Bytes(3),
            body_sha256: "00".into(),
            etag: None,
            av_sig_version: "1".into(),
            payload_rules_version: "2".into(),
            policy_version: "3".into(),
            outcome: InspectionOutcome::Clean,
            ts: UtcTimestamp(2),
        });
        assert_eq!(IcapdEvent::parse_line(&v.to_line().unwrap()).unwrap(), v);
        assert!(IcapdEvent::parse_line("{\"event\":\"nope\"}").is_err());
        let r = ProbeResponse {
            vop_probe: 1,
            nonce: CLI.into(),
            ca_fp: "a".into(),
            inspected: true,
            client: ip(),
        };
        let back: ProbeResponse =
            serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
    }
}

#[cfg(test)]
mod arm_tests {
    use super::*;
    use crate::guest::ProbeArm;

    fn req(nonce: &str, addrs: &[&str], ttl: u32) -> ProbeArm {
        ProbeArm {
            client_addrs: addrs.iter().map(|a| a.parse().expect("a")).collect(),
            nonce: nonce.into(),
            ttl_secs: ttl,
            ca_generation: Some(2),
        }
    }

    #[test]
    fn arm_expire_and_lookup() {
        let n1 = "0".repeat(32);
        let n2 = "1".repeat(32);
        let mut s = ArmState::default();
        let e = s.arm(
            &req(&n1, &["192.168.1.20", "192.168.1.20", "fd00::20"], 60),
            UtcTimestamp(1_000),
        );
        assert_eq!(s.version, ARM_FILE_VERSION);
        assert_eq!(e.client_addrs.len(), 2);
        assert_eq!(e.expires_at, UtcTimestamp(61_000));
        // Re-arming one address moves it to the new arm.
        s.arm(&req(&n2, &["192.168.1.20"], 120), UtcTimestamp(2_000));
        assert_eq!(s.arms.len(), 2);
        let ip: IpAddr = "192.168.1.20".parse().expect("a");
        assert_eq!(
            s.active_for(ip, UtcTimestamp(3_000))
                .map(|a| a.nonce.as_str()),
            Some(n2.as_str())
        );
        assert_eq!(s.table_entries().len(), 2);
        // Re-arming every address of an arm removes it; same nonce replaces.
        s.arm(&req(&n1, &["fd00::20"], 10), UtcTimestamp(3_000));
        assert_eq!(s.arms.len(), 2);
        assert!(!s.expire(UtcTimestamp(4_000)));
        assert!(s.expire(UtcTimestamp(13_000)));
        assert_eq!(s.arms.len(), 1);
        assert!(s.active_for(ip, UtcTimestamp(200_000)).is_none());
        assert!(
            s.active_for("10.0.0.1".parse().expect("a"), UtcTimestamp(3_000))
                .is_none()
        );
        let back: ArmState =
            serde_json::from_str(&serde_json::to_string(&s).expect("s")).expect("d");
        assert_eq!(back, s);
    }

    #[test]
    fn tolerant_file_parsing() {
        // The icapd reader accepts files without version, armed_at or
        // ca_generation.
        let s: ArmState = serde_json::from_str(
            r#"{"arms":[{"nonce":"ab","client_addrs":["10.0.0.1"],"expires_at":5}]}"#,
        )
        .expect("d");
        assert_eq!(s.version, 0);
        assert_eq!(s.arms[0].armed_at, UtcTimestamp::default());
        assert_eq!(s.arms[0].ca_generation, None);
        assert_eq!(
            serde_json::from_str::<ArmState>("{}").expect("d"),
            ArmState::default()
        );
    }
}
