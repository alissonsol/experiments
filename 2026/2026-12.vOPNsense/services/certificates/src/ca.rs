//! Requirements: CERT-001, CERT-002, CERT-005, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42de02e7-9596-4c2b-84e1-724f012da4a7
//!
//! The inspection CA (design 16.1): generation with the mandated profile,
//! `validate_pair()` (key matches certificate, constraints, validity window,
//! fingerprint equals the stored one), generation records persisted through
//! the [`CaStore`] trait that the controller implements, and the
//! **never-regenerate** rule as an explicit API:
//!
//! * [`startup_check`] validates the active generation and never generates
//!   anything; a failure yields `CaIdentity=Failed` facts for the caller.
//! * [`provision_initial`] creates generation 1 only when no generation was
//!   ever recorded (first provisioning).
//! * [`regenerate`] replaces the CA only with an [`OperatorApproval`] **and**
//!   zero enrolled clients; otherwise it is refused (CERT-001, AT-34).

use crate::certinfo::{CertInfo, info_of, parse_x509};
use crate::error::CertError;
use crate::fingerprint::Fingerprint;
use crate::issue::{CertAndKey, self_signed_ca};
use crate::keys::{KeyGenerator, KeyKind, PrivateKeyDer, key_kind, signing_key};
use rcgen::PublicKeyData;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use time::OffsetDateTime;
use vop_contracts::api::{CaGenerationState, CaGenerationView};
use vop_domain::config::{CaAlgorithm, CaCfg};
use vop_domain::{ApprovalId, UtcTimestamp};

/// Common-name prefix of every inspection CA (the client utility's
/// `Status` action looks for it).
pub const INSPECTION_CA_CN_PREFIX: &str = "vOPNsense Inspection CA";
/// Minimum CA validity in days (CERT-001 via `vop_domain` validation).
pub const MIN_VALIDITY_DAYS: u32 = 31;
/// Maximum CA validity in days (10 years).
pub const MAX_VALIDITY_DAYS: u32 = 3650;

/// Appliance identity shown in the inspection CA subject (CERT-001 unique
/// appliance identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplianceIdentity {
    /// Short appliance identifier (`[A-Za-z0-9-]{1,16}`).
    pub short_id: String,
    /// Prefix of the runtime-root UUID (`[A-Za-z0-9-]{1,16}`).
    pub root_uuid_prefix: String,
}

/// Parameters of an inspection CA generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionCaParams {
    /// Generation number (1, 2, ...).
    pub generation: u32,
    /// Key algorithm (D15 default RSA 3072).
    pub algorithm: CaAlgorithm,
    /// Validity in days (31-3650, default 1825).
    pub validity_days: u32,
    /// Short appliance identifier shown in the CN (`[A-Za-z0-9-]{1,16}`).
    pub appliance_short_id: String,
    /// Prefix of the runtime-root UUID shown in the O (`[A-Za-z0-9-]{1,16}`).
    pub root_uuid_prefix: String,
}

impl InspectionCaParams {
    /// Parameters from the configured [`CaCfg`].
    pub fn from_config(
        cfg: &CaCfg,
        generation: u32,
        appliance_short_id: &str,
        root_uuid_prefix: &str,
    ) -> Self {
        InspectionCaParams {
            generation,
            algorithm: cfg.algorithm,
            validity_days: cfg.validity_days,
            appliance_short_id: appliance_short_id.to_owned(),
            root_uuid_prefix: root_uuid_prefix.to_owned(),
        }
    }

    /// Parameters from the configuration and the appliance identity.
    pub fn for_identity(cfg: &CaCfg, generation: u32, identity: &ApplianceIdentity) -> Self {
        Self::from_config(
            cfg,
            generation,
            &identity.short_id,
            &identity.root_uuid_prefix,
        )
    }

    /// Checks ranges and identifier syntax.
    pub fn validate(&self) -> Result<(), CertError> {
        if self.generation == 0 {
            return Err(CertError::param("generation", "generations start at 1"));
        }
        if !(MIN_VALIDITY_DAYS..=MAX_VALIDITY_DAYS).contains(&self.validity_days) {
            return Err(CertError::param("validity_days", "must be 31-3650 days"));
        }
        for (field, v) in [
            ("appliance_short_id", &self.appliance_short_id),
            ("root_uuid_prefix", &self.root_uuid_prefix),
        ] {
            if v.is_empty()
                || v.len() > 16
                || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(CertError::param(field, "must be 1-16 of [A-Za-z0-9-]"));
            }
        }
        Ok(())
    }

    /// `(CN, O)` of the subject (design 16.1).
    pub fn subject(&self) -> (String, String) {
        (
            format!(
                "{INSPECTION_CA_CN_PREFIX} {} ({})",
                self.generation, self.appliance_short_id
            ),
            format!("vOPNsense appliance {}", self.root_uuid_prefix),
        )
    }
}

/// A freshly generated inspection CA.
#[derive(Debug, Clone)]
pub struct InspectionCa {
    /// Generation number.
    pub generation: u32,
    /// Key algorithm.
    pub algorithm: CaAlgorithm,
    /// Certificate and (secret) key.
    pub material: CertAndKey,
    /// Public facts.
    pub info: CertInfo,
}

impl InspectionCa {
    /// The SHA-256 fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of_der(&self.material.cert_der)
    }

    /// The generation record for this CA in `state`.
    pub fn record(&self, state: CaGenerationState, created_at: UtcTimestamp) -> GenerationRecord {
        GenerationRecord {
            generation: self.generation,
            state,
            subject: self.info.subject.clone(),
            serial_hex: self.info.serial_hex.clone(),
            not_before: self.info.not_before,
            not_after: self.info.not_after,
            fp_sha256: self.info.fp_sha256.clone(),
            algorithm: self.algorithm,
            created_at,
        }
    }
}

/// Generates an inspection CA (pure apart from key randomness).
pub fn generate_inspection_ca(
    params: &InspectionCaParams,
    keygen: &KeyGenerator,
    now: OffsetDateTime,
) -> Result<InspectionCa, CertError> {
    params.validate()?;
    let (cn, o) = params.subject();
    let material = self_signed_ca(keygen, params.algorithm, &cn, &o, params.validity_days, now)?;
    let info = material.info()?;
    Ok(InspectionCa {
        generation: params.generation,
        algorithm: params.algorithm,
        material,
        info,
    })
}

// ------------------------------------------------------------ validation

/// Why a CA certificate/key pair is not usable (CERT-001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum PairError {
    /// No active generation is recorded although generations exist.
    #[error("no active CA generation")]
    NoActiveGeneration,
    /// The certificate file is missing.
    #[error("CA certificate missing")]
    CertificateMissing,
    /// The certificate does not parse.
    #[error("CA certificate malformed: {0}")]
    CertificateMalformed(String),
    /// The stored fingerprint differs from the certificate's.
    #[error("fingerprint mismatch: expected {expected}, found {actual}")]
    FingerprintMismatch {
        /// Stored (expected) fingerprint.
        expected: String,
        /// Fingerprint of the certificate on disk.
        actual: String,
    },
    /// Subject differs from issuer.
    #[error("CA certificate is not self-signed")]
    NotSelfSigned,
    /// The self-signature does not verify.
    #[error("CA self-signature does not verify")]
    BadSelfSignature,
    /// basicConstraints CA flag is missing or false.
    #[error("certificate is not a CA")]
    NotCa,
    /// basicConstraints is not critical.
    #[error("basicConstraints is not critical")]
    BasicConstraintsNotCritical,
    /// pathLenConstraint is not 0.
    #[error("pathLenConstraint must be 0")]
    PathLenNotZero,
    /// keyUsage is missing, not critical or lacks keyCertSign/cRLSign.
    #[error("keyUsage must be critical keyCertSign, cRLSign")]
    BadKeyUsage,
    /// An extendedKeyUsage extension is present.
    #[error("a CA must not carry extendedKeyUsage")]
    HasExtendedKeyUsage,
    /// The key is weaker than RSA 2048 or of an unsupported kind.
    #[error("unsupported or weak key: {0}")]
    WeakKey(String),
    /// The private key is missing.
    #[error("CA private key missing")]
    KeyMissing,
    /// The private key does not parse.
    #[error("CA private key malformed")]
    KeyMalformed,
    /// The private key does not belong to the certificate.
    #[error("CA private key does not match the certificate")]
    KeyMismatch,
    /// Current time is before notBefore.
    #[error("CA not yet valid")]
    NotYetValid,
    /// Current time is at or after notAfter.
    #[error("CA expired")]
    Expired,
}

/// Expiry level of a certificate (CERT-005 alarms).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryLevel {
    /// More than the warning period left.
    Ok,
    /// Within the warning period (alarm).
    Warning,
    /// Expired (critical).
    Expired,
}

/// Expiry facts of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiryStatus {
    /// Level.
    pub level: ExpiryLevel,
    /// Whole days until `notAfter` (negative once expired).
    pub days_left: i64,
}

/// Classifies the expiry of `not_after` at `now` with a warning period.
pub fn expiry_status(
    not_after: OffsetDateTime,
    now: OffsetDateTime,
    warning_days: u32,
) -> ExpiryStatus {
    let left = not_after - now;
    let days_left = left.whole_days();
    let level = if left <= time::Duration::ZERO {
        ExpiryLevel::Expired
    } else if left <= time::Duration::days(i64::from(warning_days)) {
        ExpiryLevel::Warning
    } else {
        ExpiryLevel::Ok
    };
    ExpiryStatus { level, days_left }
}

/// Result of a successful [`validate_pair`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairReport {
    /// Public facts.
    pub info: CertInfo,
    /// Configured algorithm the key corresponds to.
    pub algorithm: CaAlgorithm,
    /// Expiry (never `Expired` here: that is an error).
    pub expiry: ExpiryStatus,
}

/// Validates a CA certificate without its key: fingerprint, self-signature,
/// constraints and validity window. Used for restores and for public
/// material received from elsewhere.
pub fn validate_ca_certificate(
    cert_der: &[u8],
    expected_fp: &str,
    now: OffsetDateTime,
    warning_days: u32,
) -> Result<(CertInfo, ExpiryStatus), PairError> {
    let cert = parse_x509(cert_der).map_err(|e| PairError::CertificateMalformed(e.to_string()))?;
    let info =
        info_of(&cert, cert_der).map_err(|e| PairError::CertificateMalformed(e.to_string()))?;
    let actual = Fingerprint::of_der(cert_der);
    if !actual.matches_text(expected_fp) {
        return Err(PairError::FingerprintMismatch {
            expected: expected_fp.to_owned(),
            actual: actual.hex(),
        });
    }
    if !info.self_issued {
        return Err(PairError::NotSelfSigned);
    }
    if cert.verify_signature(None).is_err() {
        return Err(PairError::BadSelfSignature);
    }
    if !info.is_ca {
        return Err(PairError::NotCa);
    }
    if !info.basic_constraints_critical {
        return Err(PairError::BasicConstraintsNotCritical);
    }
    if info.path_len != Some(0) {
        return Err(PairError::PathLenNotZero);
    }
    if !(info.key_usage_critical && info.key_cert_sign && info.crl_sign) {
        return Err(PairError::BadKeyUsage);
    }
    if info.has_eku {
        return Err(PairError::HasExtendedKeyUsage);
    }
    let nb = info
        .not_before_dt()
        .map_err(|e| PairError::CertificateMalformed(e.to_string()))?;
    let na = info
        .not_after_dt()
        .map_err(|e| PairError::CertificateMalformed(e.to_string()))?;
    if now < nb {
        return Err(PairError::NotYetValid);
    }
    let expiry = expiry_status(na, now, warning_days);
    if expiry.level == ExpiryLevel::Expired {
        return Err(PairError::Expired);
    }
    Ok((info, expiry))
}

/// Validates a CA certificate/key pair before use (design 16.1): the
/// certificate checks of [`validate_ca_certificate`], plus the key is
/// present, supported (RSA >= 2048 or ECDSA P-256/P-384) and matches the
/// certificate's public key.
pub fn validate_pair(
    cert_der: &[u8],
    key: Option<&PrivateKeyDer>,
    expected_fp: &str,
    now: OffsetDateTime,
    warning_days: u32,
) -> Result<PairReport, PairError> {
    let (info, expiry) = validate_ca_certificate(cert_der, expected_fp, now, warning_days)?;
    let key = key.ok_or(PairError::KeyMissing)?;
    let kind = key_kind(key.expose()).map_err(|_| PairError::KeyMalformed)?;
    let algorithm = match kind {
        KeyKind::Rsa(bits) if bits < 2048 => return Err(PairError::WeakKey(kind.label())),
        other => other
            .as_ca_algorithm()
            .ok_or_else(|| PairError::WeakKey(other.label()))?,
    };
    let kp = signing_key(key).map_err(|_| PairError::KeyMalformed)?;
    let cert = parse_x509(cert_der).map_err(|e| PairError::CertificateMalformed(e.to_string()))?;
    if cert.public_key().subject_public_key.data.as_ref() != kp.der_bytes() {
        return Err(PairError::KeyMismatch);
    }
    Ok(PairReport {
        info,
        algorithm,
        expiry,
    })
}

// ------------------------------------------------------- generation store

/// One CA generation as persisted in the `ca_generation` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationRecord {
    /// Generation number.
    pub generation: u32,
    /// State.
    pub state: CaGenerationState,
    /// Subject.
    pub subject: String,
    /// Serial (hex).
    pub serial_hex: String,
    /// Not before.
    pub not_before: UtcTimestamp,
    /// Not after.
    pub not_after: UtcTimestamp,
    /// SHA-256 fingerprint (64 lowercase hex).
    pub fp_sha256: String,
    /// Key algorithm.
    pub algorithm: CaAlgorithm,
    /// Creation time.
    pub created_at: UtcTimestamp,
}

impl GenerationRecord {
    /// API view with the number of clients trusting this generation.
    pub fn to_view(&self, clients: u32) -> CaGenerationView {
        CaGenerationView {
            generation: self.generation,
            state: self.state,
            subject: self.subject.clone(),
            serial_hex: self.serial_hex.clone(),
            fp_sha256: self.fp_sha256.clone(),
            not_before: self.not_before,
            not_after: self.not_after,
            clients,
        }
    }
}

/// Certificate and key of a stored generation. The key is `None` when the
/// key file is missing.
#[derive(Debug, Clone)]
pub struct StoredCa {
    /// DER certificate (`None` when missing).
    pub cert_der: Option<Vec<u8>>,
    /// PKCS#8 key (decrypted by the store implementation).
    pub key: Option<PrivateKeyDer>,
}

/// Persistence of CA generations, implemented by the controller on top of
/// the `ca_generation` table, `ca/inspection/gen-<n>/ca.crt` and the
/// AEAD-encrypted `ca.key.enc` (design 5.2, 5.3, 16.1).
pub trait CaStore {
    /// All generation records.
    fn records(&self) -> Result<Vec<GenerationRecord>, CertError>;
    /// Persists a new generation (record, certificate and encrypted key).
    fn insert(
        &mut self,
        record: &GenerationRecord,
        cert_der: &[u8],
        key: &PrivateKeyDer,
    ) -> Result<(), CertError>;
    /// Changes the state of a generation.
    fn set_state(&mut self, generation: u32, state: CaGenerationState) -> Result<(), CertError>;
    /// Loads the certificate and key of a generation (`None` if unknown).
    fn load(&self, generation: u32) -> Result<Option<StoredCa>, CertError>;
}

/// In-memory [`CaStore`] (tests and setup-mode dry runs).
#[derive(Debug, Default, Clone)]
pub struct MemoryCaStore {
    entries: BTreeMap<u32, (GenerationRecord, StoredCa)>,
}

impl MemoryCaStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the stored material of a generation (tamper simulation).
    pub fn replace_material(&mut self, generation: u32, material: StoredCa) {
        if let Some(e) = self.entries.get_mut(&generation) {
            e.1 = material;
        }
    }

    /// Replaces the stored fingerprint of a generation (tamper simulation).
    pub fn replace_fingerprint(&mut self, generation: u32, fp: &str) {
        if let Some(e) = self.entries.get_mut(&generation) {
            e.0.fp_sha256 = fp.to_owned();
        }
    }
}

impl CaStore for MemoryCaStore {
    fn records(&self) -> Result<Vec<GenerationRecord>, CertError> {
        Ok(self.entries.values().map(|(r, _)| r.clone()).collect())
    }

    fn insert(
        &mut self,
        record: &GenerationRecord,
        cert_der: &[u8],
        key: &PrivateKeyDer,
    ) -> Result<(), CertError> {
        if self.entries.contains_key(&record.generation) {
            return Err(CertError::Store(format!(
                "generation {} already exists",
                record.generation
            )));
        }
        self.entries.insert(
            record.generation,
            (
                record.clone(),
                StoredCa {
                    cert_der: Some(cert_der.to_vec()),
                    key: Some(key.clone()),
                },
            ),
        );
        Ok(())
    }

    fn set_state(&mut self, generation: u32, state: CaGenerationState) -> Result<(), CertError> {
        let e = self
            .entries
            .get_mut(&generation)
            .ok_or_else(|| CertError::Store(format!("unknown generation {generation}")))?;
        e.0.state = state;
        Ok(())
    }

    fn load(&self, generation: u32) -> Result<Option<StoredCa>, CertError> {
        Ok(self.entries.get(&generation).map(|(_, m)| m.clone()))
    }
}

/// The record in `state`, if exactly one exists.
pub fn find_state(
    records: &[GenerationRecord],
    state: CaGenerationState,
) -> Option<&GenerationRecord> {
    records.iter().find(|r| r.state == state)
}

/// The next unused generation number.
pub fn next_generation_number(records: &[GenerationRecord]) -> u32 {
    records
        .iter()
        .map(|r| r.generation)
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}

/// Loads and validates one generation from the store.
pub fn validate_stored<S: CaStore + ?Sized>(
    store: &S,
    record: &GenerationRecord,
    now: OffsetDateTime,
    warning_days: u32,
) -> Result<PairReport, PairError> {
    let stored = store
        .load(record.generation)
        .map_err(|e| PairError::CertificateMalformed(e.to_string()))?
        .ok_or(PairError::CertificateMissing)?;
    let cert = stored
        .cert_der
        .as_deref()
        .ok_or(PairError::CertificateMissing)?;
    validate_pair(
        cert,
        stored.key.as_ref(),
        &record.fp_sha256,
        now,
        warning_days,
    )
}

// --------------------------------------------------- never-regenerate rule

/// Whether a failed CA may be replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegenerationEligibility {
    /// Clients are enrolled: regeneration is refused; restore the authorized
    /// pair from a backup or rotate with client re-verification.
    RefusedClientsEnrolled,
    /// No enrolled client: regeneration is possible with operator approval.
    RequiresApproval,
}

impl RegenerationEligibility {
    /// Eligibility for `enrolled_clients`.
    pub fn for_clients(enrolled_clients: u32) -> Self {
        if enrolled_clients > 0 {
            Self::RefusedClientsEnrolled
        } else {
            Self::RequiresApproval
        }
    }
}

/// Outcome of the start-up / before-use check. Never generates anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "outcome")]
pub enum StartupOutcome {
    /// No generation was ever recorded: first provisioning must call
    /// [`provision_initial`].
    NeedsInitialGeneration,
    /// The active generation is valid (`CaIdentity=Ok`, or a warning alarm
    /// when `report.expiry.level == Warning`).
    Ready {
        /// Active generation.
        generation: u32,
        /// Validation report.
        report: PairReport,
    },
    /// `CaIdentity=Failed`: critical alarm, interception disabled under the
    /// failure policy, **no regeneration**.
    Failed {
        /// Active generation, if one is recorded.
        generation: Option<u32>,
        /// What failed.
        error: PairError,
        /// Whether a replacement may even be requested.
        regeneration: RegenerationEligibility,
    },
}

/// Validates the active generation (design 16.1 "at every start and before
/// use"). Read-only.
pub fn startup_check<S: CaStore + ?Sized>(
    store: &S,
    now: OffsetDateTime,
    warning_days: u32,
    enrolled_clients: u32,
) -> Result<StartupOutcome, CertError> {
    let records = store.records()?;
    if records.is_empty() {
        return Ok(StartupOutcome::NeedsInitialGeneration);
    }
    let regeneration = RegenerationEligibility::for_clients(enrolled_clients);
    let Some(active) = find_state(&records, CaGenerationState::Active) else {
        return Ok(StartupOutcome::Failed {
            generation: None,
            error: PairError::NoActiveGeneration,
            regeneration,
        });
    };
    Ok(match validate_stored(store, active, now, warning_days) {
        Ok(report) => StartupOutcome::Ready {
            generation: active.generation,
            report,
        },
        Err(error) => StartupOutcome::Failed {
            generation: Some(active.generation),
            error,
            regeneration,
        },
    })
}

/// First provisioning: generates and stores generation 1 as `active`.
/// Refused when any generation was ever recorded.
pub fn provision_initial<S: CaStore + ?Sized>(
    store: &mut S,
    keygen: &KeyGenerator,
    cfg: &CaCfg,
    identity: &ApplianceIdentity,
    now: OffsetDateTime,
) -> Result<InspectionCa, CertError> {
    if !store.records()?.is_empty() {
        return Err(CertError::RegenerationRefused(
            "a CA generation already exists; initial provisioning never replaces it".into(),
        ));
    }
    let params = InspectionCaParams::for_identity(cfg, 1, identity);
    let ca = generate_inspection_ca(&params, keygen, now)?;
    store.insert(
        &ca.record(CaGenerationState::Active, UtcTimestamp::from_datetime(now)),
        &ca.material.cert_der,
        &ca.material.key,
    )?;
    Ok(ca)
}

/// Operator approval for a CA regeneration (CERT-001, AT-34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorApproval {
    /// Approval record.
    pub approval_id: ApprovalId,
    /// Approving operator.
    pub approved_by: String,
}

/// Replaces the CA by a new generation. Requires an operator approval and
/// no enrolled client; the previous `active` generation is set to
/// `retired`. Refused while a rotation is pending (a `next` generation
/// exists): abort or commit the rotation first.
pub fn regenerate<S: CaStore + ?Sized>(
    store: &mut S,
    keygen: &KeyGenerator,
    cfg: &CaCfg,
    identity: &ApplianceIdentity,
    approval: Option<&OperatorApproval>,
    enrolled_clients: u32,
    now: OffsetDateTime,
) -> Result<InspectionCa, CertError> {
    if enrolled_clients > 0 {
        return Err(CertError::RegenerationRefused(format!(
            "{enrolled_clients} enrolled client(s) trust the current CA; restore the authorized pair or rotate instead"
        )));
    }
    if approval.is_none() {
        return Err(CertError::RegenerationRefused(
            "operator approval is required".into(),
        ));
    }
    let records = store.records()?;
    if let Some(next) = find_state(&records, CaGenerationState::Next) {
        return Err(CertError::RegenerationRefused(format!(
            "generation {} is pending as next in a rotation; abort or commit the rotation first",
            next.generation
        )));
    }
    let params = InspectionCaParams::for_identity(cfg, next_generation_number(&records), identity);
    let ca = generate_inspection_ca(&params, keygen, now)?;
    store.insert(
        &ca.record(CaGenerationState::Next, UtcTimestamp::from_datetime(now)),
        &ca.material.cert_der,
        &ca.material.key,
    )?;
    for r in &records {
        if r.state == CaGenerationState::Active {
            store.set_state(r.generation, CaGenerationState::Retired)?;
        }
    }
    store.set_state(ca.generation, CaGenerationState::Active)?;
    Ok(ca)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys::test_support::fixture_generator;
    use time::Duration;

    pub(crate) fn cfg(alg: CaAlgorithm) -> CaCfg {
        CaCfg {
            algorithm: alg,
            ..CaCfg::default()
        }
    }

    pub(crate) fn ident() -> ApplianceIdentity {
        ApplianceIdentity {
            short_id: "abc".into(),
            root_uuid_prefix: "def".into(),
        }
    }

    pub(crate) fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    fn gen_ca(alg: CaAlgorithm, generation: u32, at: OffsetDateTime) -> InspectionCa {
        let p = InspectionCaParams::from_config(&cfg(alg), generation, "a1b2c3", "0f3c9a2e");
        generate_inspection_ca(&p, &fixture_generator(), at).expect("generate")
    }

    #[test]
    fn generate_and_validate_each_algorithm() {
        let t = now();
        for alg in [
            CaAlgorithm::Rsa2048,
            CaAlgorithm::Rsa3072,
            CaAlgorithm::Rsa4096,
            CaAlgorithm::EcdsaP256,
            CaAlgorithm::EcdsaP384,
        ] {
            let ca = gen_ca(alg, 3, t);
            let i = &ca.info;
            assert_eq!(
                i.subject,
                "CN=vOPNsense Inspection CA 3 (a1b2c3), O=vOPNsense appliance 0f3c9a2e"
            );
            assert_eq!(i.issuer, i.subject);
            assert!(i.is_ca && i.basic_constraints_critical && i.path_len == Some(0));
            assert!(
                i.key_usage_critical && i.key_cert_sign && i.crl_sign && !i.has_eku && i.has_ski
            );
            assert_eq!(i.serial_hex.len(), 32);
            let nb = i.not_before_dt().expect("nb");
            let na = i.not_after_dt().expect("na");
            assert_eq!(
                nb.unix_timestamp(),
                (t - Duration::hours(1)).unix_timestamp()
            );
            assert_eq!((na - (t - Duration::hours(1))).whole_days(), 1825);
            let rep = validate_pair(
                &ca.material.cert_der,
                Some(&ca.material.key),
                &ca.fingerprint().grouped(),
                t,
                30,
            )
            .expect("valid");
            assert_eq!(rep.algorithm, alg);
            assert_eq!(rep.expiry.level, ExpiryLevel::Ok);
        }
    }

    #[test]
    fn default_algorithm_is_rsa3072_and_serials_are_unique() {
        let p = InspectionCaParams::from_config(&CaCfg::default(), 1, "x", "y");
        assert_eq!(p.algorithm, CaAlgorithm::Rsa3072);
        assert_eq!(p.validity_days, 1825);
        let a = gen_ca(CaAlgorithm::EcdsaP256, 1, now());
        let b = gen_ca(CaAlgorithm::EcdsaP256, 1, now());
        assert_ne!(a.info.serial_hex, b.info.serial_hex);
        assert_ne!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn params_are_validated() {
        let ok = InspectionCaParams::from_config(&CaCfg::default(), 1, "abc", "def");
        assert!(ok.validate().is_ok());
        let bad = |f: fn(&mut InspectionCaParams)| {
            let mut p = ok.clone();
            f(&mut p);
            p.validate().is_err()
        };
        assert!(bad(|p| p.generation = 0));
        assert!(bad(|p| p.validity_days = 30));
        assert!(bad(|p| p.validity_days = 3651));
        assert!(bad(|p| p.appliance_short_id = String::new()));
        assert!(bad(|p| p.appliance_short_id = "a b".into()));
        assert!(bad(|p| p.root_uuid_prefix = "x".repeat(17)));
        assert!(
            generate_inspection_ca(
                &InspectionCaParams {
                    generation: 0,
                    ..ok
                },
                &fixture_generator(),
                now()
            )
            .is_err()
        );
    }

    #[test]
    fn tamper_detection() {
        let t = now();
        let ca = gen_ca(CaAlgorithm::EcdsaP256, 1, t);
        let other = gen_ca(CaAlgorithm::EcdsaP256, 1, t);
        let fp = ca.fingerprint().hex();
        let der = &ca.material.cert_der;
        // mismatched key
        assert_eq!(
            validate_pair(der, Some(&other.material.key), &fp, t, 30),
            Err(PairError::KeyMismatch)
        );
        // RSA key against an ECDSA cert
        let rsa = gen_ca(CaAlgorithm::Rsa2048, 1, t);
        assert_eq!(
            validate_pair(der, Some(&rsa.material.key), &fp, t, 30),
            Err(PairError::KeyMismatch)
        );
        // missing / garbage key
        assert_eq!(
            validate_pair(der, None, &fp, t, 30),
            Err(PairError::KeyMissing)
        );
        assert_eq!(
            validate_pair(
                der,
                Some(&vop_domain::Secret::new(vec![0x30, 0])),
                &fp,
                t,
                30
            ),
            Err(PairError::KeyMalformed)
        );
        // wrong fingerprint
        assert!(matches!(
            validate_pair(
                der,
                Some(&ca.material.key),
                &other.fingerprint().hex(),
                t,
                30
            ),
            Err(PairError::FingerprintMismatch { .. })
        ));
        // expired and not yet valid
        assert_eq!(
            validate_pair(
                der,
                Some(&ca.material.key),
                &fp,
                t + Duration::days(1826),
                30
            ),
            Err(PairError::Expired)
        );
        assert_eq!(
            validate_pair(der, Some(&ca.material.key), &fp, t - Duration::hours(2), 30),
            Err(PairError::NotYetValid)
        );
        // warning window
        let r = validate_pair(
            der,
            Some(&ca.material.key),
            &fp,
            t + Duration::days(1800),
            30,
        )
        .expect("warn");
        assert_eq!(r.expiry.level, ExpiryLevel::Warning);
        // malformed certificate
        assert!(matches!(
            validate_pair(b"junk", Some(&ca.material.key), &fp, t, 30),
            Err(PairError::CertificateMalformed(_))
        ));
        // modified certificate bytes: signature no longer verifies
        let mut bad = der.clone();
        let n = bad.len();
        bad[n - 5] ^= 0xff;
        let bad_fp = Fingerprint::of_der(&bad).hex();
        assert_eq!(
            validate_pair(&bad, Some(&ca.material.key), &bad_fp, t, 30),
            Err(PairError::BadSelfSignature)
        );
    }

    fn custom_cert(f: impl FnOnce(&mut rcgen::CertificateParams)) -> (Vec<u8>, PrivateKeyDer) {
        let key = KeyGenerator::ecdsa_only()
            .generate(CaAlgorithm::EcdsaP256)
            .expect("key");
        let mut p = crate::issue::ca_params("X", "Y", 100, now()).expect("params");
        f(&mut p);
        let kp = signing_key(&key).expect("kp");
        (p.self_signed(&kp).expect("cert").der().to_vec(), key)
    }

    #[test]
    fn constraint_checks() {
        let t = now();
        let check = |(der, key): (Vec<u8>, PrivateKeyDer)| {
            let fp = Fingerprint::of_der(&der).hex();
            validate_pair(&der, Some(&key), &fp, t, 30)
        };
        assert!(check(custom_cert(|_| {})).is_ok());
        assert_eq!(
            check(custom_cert(|p| p.is_ca = rcgen::IsCa::ExplicitNoCa)),
            Err(PairError::NotCa)
        );
        assert_eq!(
            check(custom_cert(|p| p.is_ca = rcgen::IsCa::NoCa)),
            Err(PairError::NotCa)
        );
        assert_eq!(
            check(custom_cert(
                |p| p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained)
            )),
            Err(PairError::PathLenNotZero)
        );
        assert_eq!(
            check(custom_cert(
                |p| p.key_usages = vec![rcgen::KeyUsagePurpose::CrlSign]
            )),
            Err(PairError::BadKeyUsage)
        );
        assert_eq!(
            check(custom_cert(
                |p| p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth]
            )),
            Err(PairError::HasExtendedKeyUsage)
        );
        // Non-critical basicConstraints via a custom extension replacing the built-in one.
        let (der, key) = custom_cert(|p| {
            p.is_ca = rcgen::IsCa::NoCa;
            // BasicConstraints ::= SEQUENCE { cA TRUE, pathLen 0 }
            let mut ext = rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 19],
                vec![0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00],
            );
            ext.set_criticality(false);
            p.custom_extensions.push(ext);
        });
        assert_eq!(
            check((der, key)),
            Err(PairError::BasicConstraintsNotCritical)
        );
        // Not self-issued: a leaf signed by another CA.
        let ca = gen_ca(CaAlgorithm::EcdsaP256, 1, t);
        let leaf = crate::issue::issue_leaf(
            &ca.material,
            &crate::issue::LeafRequest {
                common_name: "l".into(),
                dns_names: vec!["l.example".into()],
                ip_addresses: vec![],
                purpose: crate::issue::LeafPurpose::Server,
                validity_days: 10,
            },
            t,
        )
        .expect("leaf");
        assert_eq!(
            check((leaf.cert_der, leaf.key)),
            Err(PairError::NotSelfSigned)
        );
    }

    #[test]
    fn expiry_levels() {
        let t = OffsetDateTime::UNIX_EPOCH + Duration::days(1000);
        assert_eq!(
            expiry_status(t + Duration::days(31), t, 30).level,
            ExpiryLevel::Ok
        );
        assert_eq!(
            expiry_status(t + Duration::days(30), t, 30).level,
            ExpiryLevel::Warning
        );
        let e = expiry_status(t - Duration::days(2), t, 30);
        assert_eq!((e.level, e.days_left), (ExpiryLevel::Expired, -2));
    }

    #[test]
    fn never_regenerate_rule() {
        let t = now();
        let g = fixture_generator();
        let c = cfg(CaAlgorithm::EcdsaP256);
        let mut store = MemoryCaStore::new();
        assert_eq!(
            startup_check(&store, t, 30, 0).expect("check"),
            StartupOutcome::NeedsInitialGeneration
        );
        let ca = provision_initial(&mut store, &g, &c, &ident(), t).expect("provision");
        assert_eq!(ca.generation, 1);
        // second initial provisioning is refused
        assert!(matches!(
            provision_initial(&mut store, &g, &c, &ident(), t),
            Err(CertError::RegenerationRefused(_))
        ));
        match startup_check(&store, t, 30, 5).expect("check") {
            StartupOutcome::Ready { generation, report } => {
                assert_eq!(generation, 1);
                assert_eq!(report.info.fp_sha256, ca.fingerprint().hex());
            }
            other => panic!("unexpected {other:?}"),
        }
        // Key replaced: Failed, regeneration refused with enrolled clients, no change to the store.
        let other = gen_ca(CaAlgorithm::EcdsaP256, 1, t);
        store.replace_material(
            1,
            StoredCa {
                cert_der: Some(ca.material.cert_der.clone()),
                key: Some(other.material.key.clone()),
            },
        );
        let out = startup_check(&store, t, 30, 2).expect("check");
        assert_eq!(
            out,
            StartupOutcome::Failed {
                generation: Some(1),
                error: PairError::KeyMismatch,
                regeneration: RegenerationEligibility::RefusedClientsEnrolled
            }
        );
        assert_eq!(store.records().expect("r").len(), 1);
        // Regeneration: refused with clients, refused without approval, allowed with both.
        assert!(
            matches!(regenerate(&mut store, &g, &c, &ident(), None, 2, t), Err(CertError::RegenerationRefused(m)) if m.contains("enrolled"))
        );
        assert!(
            matches!(regenerate(&mut store, &g, &c, &ident(), None, 0, t), Err(CertError::RegenerationRefused(m)) if m.contains("approval"))
        );
        let approval = OperatorApproval {
            approval_id: ApprovalId::new(),
            approved_by: "op".into(),
        };
        let new =
            regenerate(&mut store, &g, &c, &ident(), Some(&approval), 0, t).expect("regenerate");
        assert_eq!(new.generation, 2);
        let recs = store.records().expect("r");
        assert_eq!(
            find_state(&recs, CaGenerationState::Retired).map(|r| r.generation),
            Some(1)
        );
        assert_eq!(
            find_state(&recs, CaGenerationState::Active).map(|r| r.generation),
            Some(2)
        );
        assert!(matches!(
            startup_check(&store, t, 30, 0).expect("c"),
            StartupOutcome::Ready { generation: 2, .. }
        ));
        let view = recs[1].to_view(4);
        assert_eq!(view.clients, 4);
        assert_eq!(view.serial_hex, recs[1].serial_hex, "CERT-002 serial shown");
        assert!(!view.serial_hex.is_empty());
    }

    #[test]
    fn startup_failures() {
        let t = now();
        let mut store = MemoryCaStore::new();
        let ca = provision_initial(
            &mut store,
            &fixture_generator(),
            &cfg(CaAlgorithm::EcdsaP256),
            &ident(),
            t,
        )
        .expect("p");
        store.replace_fingerprint(1, &"00".repeat(32));
        assert!(matches!(
            startup_check(&store, t, 30, 0).expect("c"),
            StartupOutcome::Failed {
                error: PairError::FingerprintMismatch { .. },
                regeneration: RegenerationEligibility::RequiresApproval,
                ..
            }
        ));
        store.replace_fingerprint(1, &ca.fingerprint().hex());
        store.replace_material(
            1,
            StoredCa {
                cert_der: None,
                key: None,
            },
        );
        assert!(matches!(
            startup_check(&store, t, 30, 0).expect("c"),
            StartupOutcome::Failed {
                error: PairError::CertificateMissing,
                ..
            }
        ));
        store.replace_material(
            1,
            StoredCa {
                cert_der: Some(ca.material.cert_der.clone()),
                key: None,
            },
        );
        assert!(matches!(
            startup_check(&store, t, 30, 0).expect("c"),
            StartupOutcome::Failed {
                error: PairError::KeyMissing,
                ..
            }
        ));
        store
            .set_state(1, CaGenerationState::Compromised)
            .expect("s");
        assert!(matches!(
            startup_check(&store, t, 30, 0).expect("c"),
            StartupOutcome::Failed {
                error: PairError::NoActiveGeneration,
                generation: None,
                ..
            }
        ));
        assert!(store.set_state(9, CaGenerationState::Active).is_err());
        assert!(
            store
                .insert(
                    &ca.record(CaGenerationState::Next, UtcTimestamp::EPOCH),
                    &[],
                    &ca.material.key
                )
                .is_err()
        );
        assert!(store.load(9).expect("l").is_none());
        let unknown = GenerationRecord {
            generation: 9,
            ..ca.record(CaGenerationState::Active, UtcTimestamp::EPOCH)
        };
        assert_eq!(
            validate_stored(&store, &unknown, t, 30).err(),
            Some(PairError::CertificateMissing)
        );
        assert_eq!(next_generation_number(&[]), 1);
        let json = serde_json::to_string(&PairError::KeyMismatch).expect("j");
        assert_eq!(json, r#"{"kind":"key_mismatch"}"#);
    }
}
