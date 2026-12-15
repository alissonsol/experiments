//! Requirements: CERT-004, PRX-003, PRX-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c6c8d8-082a-45a6-9cf0-d7868d8ba020
//!
//! Controlled trust probe, controller side (design 15.5, D14):
//!
//! 1. [`arm`] generates a 128-bit arm nonce ([`NonceSource`]) and builds the
//!    `POST /v1/probe/arm` body ([`ProbeArm`]) for one client in
//!    `authorized_unverified`; only that client's addresses enter
//!    `vop_probe_clients` (narrow rdr to the probe address).
//! 2. `vop-icapd` answers the probe and emits a [`ProbeCompleted`] record.
//! 3. [`verify`] checks the operator-typed code against that record with
//!    `vop_contracts::probe::{probe_mac, code_matches}`, the arm nonce, the
//!    client's addresses, the active CA fingerprint and the expiry.

use crate::error::{ProbeRejection, ProxyError};
use crate::interception::PROBE_CLIENTS;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use vop_contracts::api::ProbeArmed;
use vop_contracts::guest::{AliasUpdate, ProbeArm};
use vop_contracts::probe::{PROBE_PATH, ProbeCompleted, code_matches, normalize_fp, probe_mac};
use vop_domain::config::EnrollmentCfg;
use vop_domain::enrollment::{ClientStatus, ProbeResult};
use vop_domain::ids::ClientId;
use vop_domain::{Secret, UtcTimestamp};

use crate::enrollment::EnrollmentEvent;

/// Source of nonce randomness (OS CSPRNG in production, see
/// `sys::random::SystemRandom`).
pub trait NonceSource {
    /// Fills `buf` with cryptographically secure random bytes.
    fn fill(&mut self, buf: &mut [u8; 16]) -> Result<(), ProxyError>;
}

/// Generates a 128-bit arm nonce as 32 lowercase hex characters.
pub fn generate_arm_nonce(src: &mut dyn NonceSource) -> Result<String, ProxyError> {
    let mut b = [0u8; 16];
    src.fill(&mut b)?;
    if b == [0u8; 16] {
        return Err(ProxyError::InvalidValue {
            field: "nonce",
            reason: "random source returned zeros".into(),
        });
    }
    Ok(hex::encode(b))
}

/// An armed probe, kept by the controller until verified or expired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmedProbe {
    /// Client being enrolled.
    pub client_id: ClientId,
    /// Arm nonce (not secret on its own; the MAC key is).
    pub arm_nonce: String,
    /// Client addresses allowed to complete the probe.
    pub client_addrs: Vec<IpAddr>,
    /// CA generation of the probe leaf (`None` = active).
    pub ca_generation: Option<u32>,
    /// Arm time.
    pub armed_at: UtcTimestamp,
    /// Expiry.
    pub expires_at: UtcTimestamp,
}

impl ArmedProbe {
    /// True once expired.
    pub fn is_expired(&self, now: UtcTimestamp) -> bool {
        now > self.expires_at
    }

    /// Probe URL opened by the client utility (it appends `?nonce=`).
    pub fn url(probe_host: &str) -> String {
        format!("https://{probe_host}{PROBE_PATH}")
    }

    /// API view (`POST /clients/{id}/probe-arm` result).
    pub fn to_api(&self, probe_host: &str) -> ProbeArmed {
        ProbeArmed {
            client_id: self.client_id,
            url: Self::url(probe_host),
            expires_at: self.expires_at,
        }
    }
}

/// Arms the probe for one client. The client must be
/// `authorized_unverified` (CERT-004: the probe is operator-authorized and
/// narrowly scoped) and have at least one usable address.
pub fn arm(
    client_id: ClientId,
    status: ClientStatus,
    client_addrs: &[IpAddr],
    ca_generation: Option<u32>,
    cfg: &EnrollmentCfg,
    now: UtcTimestamp,
    src: &mut dyn NonceSource,
) -> Result<(ArmedProbe, ProbeArm), ProxyError> {
    if status != ClientStatus::AuthorizedUnverified {
        return Err(ProxyError::InvalidTransition {
            from: format!("{status:?}"),
            event: "probe_arm".into(),
        });
    }
    let addrs: Vec<IpAddr> = client_addrs
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let nonce = generate_arm_nonce(src)?;
    let body = ProbeArm {
        client_addrs: addrs.clone(),
        nonce: nonce.clone(),
        ttl_secs: cfg.probe_ttl_secs,
        ca_generation,
    };
    body.validate()?;
    let armed = ArmedProbe {
        client_id,
        arm_nonce: nonce,
        client_addrs: addrs,
        ca_generation,
        armed_at: now,
        expires_at: now.plus_secs(i64::from(cfg.probe_ttl_secs)),
    };
    Ok((armed, body))
}

/// Desired content of `vop_probe_clients` from the unexpired armings.
pub fn probe_table(armed: &[ArmedProbe], now: UtcTimestamp) -> AliasUpdate {
    let set: BTreeSet<IpAddr> = armed
        .iter()
        .filter(|a| !a.is_expired(now))
        .flat_map(|a| a.client_addrs.iter().copied())
        .collect();
    AliasUpdate {
        name: PROBE_CLIENTS.into(),
        entries: set.into_iter().map(IpNet::from).collect(),
        persist: false,
        kill_removed_states: true,
    }
}

/// The latest completed record belonging to an arming.
pub fn find_completed<'a>(
    records: &'a [ProbeCompleted],
    armed: &ArmedProbe,
) -> Option<&'a ProbeCompleted> {
    records
        .iter()
        .filter(|r| r.arm_nonce == armed.arm_nonce && armed.client_addrs.contains(&r.client_ip))
        .max_by_key(|r| r.ts)
}

/// A successful verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeVerification {
    /// Client.
    pub client_id: ClientId,
    /// Address the probe came from.
    pub client_ip: IpAddr,
    /// Normalized CA fingerprint.
    pub ca_fp: String,
    /// Verification time.
    pub verified_at: UtcTimestamp,
}

impl ProbeVerification {
    /// The enrollment event to apply.
    pub fn event(&self, ca_generation: u32) -> EnrollmentEvent {
        EnrollmentEvent::ProbeVerified {
            ca_generation,
            ca_fp: self.ca_fp.clone(),
        }
    }
}

impl ProbeRejection {
    /// Probe result recorded on the client.
    pub fn probe_result(self) -> ProbeResult {
        match self {
            ProbeRejection::Expired => ProbeResult::Expired,
            _ => ProbeResult::CodeMismatch,
        }
    }
}

/// Verifies an operator-typed code (constant-time comparison).
pub fn verify(
    armed: &ArmedProbe,
    completed: &ProbeCompleted,
    key: &Secret<Vec<u8>>,
    expected_ca_fp: &str,
    typed_code: &str,
    now: UtcTimestamp,
) -> Result<ProbeVerification, ProxyError> {
    let reject = |r| Err(ProxyError::ProbeRejected(r));
    if armed.is_expired(now) {
        return reject(ProbeRejection::Expired);
    }
    if completed.arm_nonce != armed.arm_nonce {
        return reject(ProbeRejection::WrongArming);
    }
    if !armed.client_addrs.contains(&completed.client_ip) {
        return reject(ProbeRejection::ForeignAddress);
    }
    if completed.ts < armed.armed_at || completed.ts > armed.expires_at {
        return reject(ProbeRejection::Stale);
    }
    let expected = normalize_fp(expected_ca_fp)?;
    if normalize_fp(&completed.ca_fp).ok().as_deref() != Some(expected.as_str()) {
        return reject(ProbeRejection::CaMismatch);
    }
    let mac = probe_mac(
        key.expose(),
        &armed.arm_nonce,
        completed.client_ip,
        &expected,
        &completed.client_nonce,
    )?;
    if !code_matches(&mac, typed_code) {
        return reject(ProbeRejection::CodeMismatch);
    }
    Ok(ProbeVerification {
        client_id: armed.client_id,
        client_ip: completed.client_ip,
        ca_fp: expected,
        verified_at: now,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use vop_contracts::probe::verification_code;

    /// Deterministic counter source for tests.
    pub struct Counter(pub u8);
    impl NonceSource for Counter {
        fn fill(&mut self, buf: &mut [u8; 16]) -> Result<(), ProxyError> {
            self.0 = self.0.wrapping_add(1);
            *buf = [self.0; 16];
            Ok(())
        }
    }
    struct Zeros;
    impl NonceSource for Zeros {
        fn fill(&mut self, buf: &mut [u8; 16]) -> Result<(), ProxyError> {
            *buf = [0; 16];
            Ok(())
        }
    }

    const FP: &str = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
    const CLI: &str = "fedcba9876543210fedcba9876543210";

    fn key() -> Secret<Vec<u8>> {
        Secret::from(vec![7u8; 32])
    }

    fn setup() -> (ArmedProbe, ProbeCompleted, String) {
        let ip: IpAddr = "192.168.1.20".parse().expect("a");
        let (armed, body) = arm(
            ClientId::new(),
            ClientStatus::AuthorizedUnverified,
            &[ip, ip, "fd00::20".parse().expect("a")],
            None,
            &EnrollmentCfg::default(),
            UtcTimestamp(1_000),
            &mut Counter(0),
        )
        .expect("arm");
        assert_eq!(body.client_addrs.len(), 2);
        assert_eq!(body.ttl_secs, 900);
        assert_eq!(armed.expires_at, UtcTimestamp(901_000));
        let mac = probe_mac(&[7u8; 32], &armed.arm_nonce, ip, FP, CLI).expect("mac");
        let rec = ProbeCompleted {
            ts: UtcTimestamp(2_000),
            client_ip: ip,
            client_nonce: CLI.into(),
            arm_nonce: armed.arm_nonce.clone(),
            ca_fp: normalize_fp(FP).expect("fp"),
            code: verification_code(&mac),
        };
        (armed, rec, verification_code(&mac))
    }

    #[test]
    fn nonce_generation() {
        let n = generate_arm_nonce(&mut Counter(0)).expect("n");
        assert_eq!(n, "01".repeat(16));
        vop_contracts::probe::validate_nonce(&n).expect("valid");
        assert!(generate_arm_nonce(&mut Zeros).is_err());
    }

    #[test]
    fn arm_requires_authorized_client_and_addresses() {
        let cfg = EnrollmentCfg::default();
        let ip: IpAddr = "192.168.1.20".parse().expect("a");
        assert!(matches!(
            arm(
                ClientId::new(),
                ClientStatus::Pending,
                &[ip],
                None,
                &cfg,
                UtcTimestamp(0),
                &mut Counter(0)
            ),
            Err(ProxyError::InvalidTransition { .. })
        ));
        assert!(matches!(
            arm(
                ClientId::new(),
                ClientStatus::AuthorizedUnverified,
                &[],
                None,
                &cfg,
                UtcTimestamp(0),
                &mut Counter(0)
            ),
            Err(ProxyError::Guest(_))
        ));
        let lo: IpAddr = "127.0.0.1".parse().expect("a");
        assert!(
            arm(
                ClientId::new(),
                ClientStatus::AuthorizedUnverified,
                &[lo],
                None,
                &cfg,
                UtcTimestamp(0),
                &mut Counter(0)
            )
            .is_err()
        );
    }

    #[test]
    fn verification_succeeds_with_typed_code() {
        let (armed, rec, code) = setup();
        let v = verify(
            &armed,
            &rec,
            &key(),
            FP,
            &code.to_lowercase(),
            UtcTimestamp(3_000),
        )
        .expect("ok");
        assert_eq!(v.client_id, armed.client_id);
        assert_eq!(v.ca_fp, normalize_fp(FP).expect("fp"));
        assert!(matches!(
            v.event(3),
            EnrollmentEvent::ProbeVerified {
                ca_generation: 3,
                ..
            }
        ));
        assert_eq!(
            find_completed(std::slice::from_ref(&rec), &armed),
            Some(&rec)
        );
        let api = armed.to_api("enroll-probe.vopnsense.internal");
        assert_eq!(api.url, "https://enroll-probe.vopnsense.internal/probe");
    }

    #[test]
    fn verification_rejections() {
        let (armed, rec, code) = setup();
        let rej = |r: Result<ProbeVerification, ProxyError>| match r {
            Err(ProxyError::ProbeRejected(x)) => Some(x),
            _ => None,
        };
        assert_eq!(
            rej(verify(
                &armed,
                &rec,
                &key(),
                FP,
                &code,
                UtcTimestamp(901_001)
            )),
            Some(ProbeRejection::Expired)
        );
        let mut r = rec.clone();
        r.arm_nonce = "0".repeat(32);
        assert_eq!(
            rej(verify(&armed, &r, &key(), FP, &code, UtcTimestamp(3_000))),
            Some(ProbeRejection::WrongArming)
        );
        let mut r = rec.clone();
        r.client_ip = "192.168.1.99".parse().expect("a");
        assert_eq!(
            rej(verify(&armed, &r, &key(), FP, &code, UtcTimestamp(3_000))),
            Some(ProbeRejection::ForeignAddress)
        );
        let mut r = rec.clone();
        r.ts = UtcTimestamp(500);
        assert_eq!(
            rej(verify(&armed, &r, &key(), FP, &code, UtcTimestamp(3_000))),
            Some(ProbeRejection::Stale)
        );
        let other_fp = "11".repeat(32);
        assert_eq!(
            rej(verify(
                &armed,
                &rec,
                &key(),
                &other_fp,
                &code,
                UtcTimestamp(3_000)
            )),
            Some(ProbeRejection::CaMismatch)
        );
        assert_eq!(
            rej(verify(
                &armed,
                &rec,
                &key(),
                FP,
                "0000-0000",
                UtcTimestamp(3_000)
            )),
            Some(ProbeRejection::CodeMismatch)
        );
        let wrong_key = Secret::from(vec![8u8; 32]);
        assert_eq!(
            rej(verify(
                &armed,
                &rec,
                &wrong_key,
                FP,
                &code,
                UtcTimestamp(3_000)
            )),
            Some(ProbeRejection::CodeMismatch)
        );
        assert!(matches!(
            verify(&armed, &rec, &key(), "bad", &code, UtcTimestamp(3_000)),
            Err(ProxyError::Probe(_))
        ));
        assert!(matches!(
            verify(
                &armed,
                &rec,
                &Secret::from(vec![1u8; 4]),
                FP,
                &code,
                UtcTimestamp(3_000)
            ),
            Err(ProxyError::Probe(_))
        ));
        assert_eq!(ProbeRejection::Expired.probe_result(), ProbeResult::Expired);
        assert_eq!(
            ProbeRejection::ForeignAddress.probe_result(),
            ProbeResult::CodeMismatch
        );
        // Error messages never echo the code.
        let msg = verify(&armed, &rec, &key(), FP, "0000-0000", UtcTimestamp(3_000))
            .expect_err("e")
            .to_string();
        assert!(!msg.contains(&code) && !msg.contains("0000"));
    }

    #[test]
    fn probe_table_content() {
        let (armed, _, _) = setup();
        let t = probe_table(std::slice::from_ref(&armed), UtcTimestamp(3_000));
        assert_eq!(t.name, "vop_probe_clients");
        assert_eq!(t.entries.len(), 2);
        assert!(
            probe_table(&[armed], UtcTimestamp(902_000))
                .entries
                .is_empty()
        );
    }
}
