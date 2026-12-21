//! Requirements: CERT-001, CERT-002, CERT-004, CERT-005, PRX-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f1de79-7222-4bd7-8a94-9611ca0cc7db
//!
//! The inspection CA (design 16): start-up validation and first
//! provisioning (never an implicit regeneration), the client enrollment
//! package (`GET /ca/package`, refused when any file holds private key
//! material), the LAN enrollment download page (16.2.1, served by
//! `vop-guestd` through `PUT /v1/enroll-page`), rotation (start, commit,
//! abort, retirement after the overlap) and compromise handling (16.4).
//!
//! `vop_certs::rotation` decides; this module executes the returned
//! [`RotationAction`]s in order. Pushing CA material into the guest trust
//! store goes through the [`TrustStorePort`] installed by the integrator
//! (the guest contract has no `config.xml` `ca` section); the active
//! fingerprint read by `vop-icapd` is written with `POST /v1/files`.
//!
//! Failure handling:
//!
//! * the stored pair is validated before any use (package build, every
//!   push of key material);
//! * a commit distributes the new trust store first and changes the CA
//!   store only once the guest accepted it (no undo needed);
//! * every other distribution that fails is kept as *pending*: an alarm
//!   is raised (critical while a compromised generation may still be on
//!   the guest) and the background loop retries it;
//! * a compromise always performs its local safety actions (interception
//!   stop, alarms, client instructions, replacement rotation), even when
//!   the guest cannot be reached. The interception stop is held until a
//!   new generation is committed: the `TlsInspection` capability is held
//!   failed, and under fail-open the enrolled tables are emptied (clients
//!   routed directly); under fail-closed they are kept while the guest
//!   holds no signing key, so intercepted connections are refused.

use super::{applied_config, applied_or_default, conflict, invalid_state, step, unavailable};
use crate::api::accepted;
use crate::api::extract::{Json, Operator, Query};
use crate::app::{AppContext, AppState};
use crate::approvals::ApprovalSubject;
use crate::clock::to_odt;
use crate::error::{ApiFailure, ApiResult, internal};
use crate::ops::{OpSpec, StepCx, StepError};
use async_trait::async_trait;
use axum::body::Bytes as BodyBytes;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use vop_certs::Fingerprint;
use vop_certs::ca::{
    ApplianceIdentity, CaStore, GenerationRecord, OperatorApproval, StartupOutcome, StoredCa,
    find_state,
};
use vop_certs::error::CertError;
use vop_certs::export::{ClientScripts, EnrollmentPackage, PackageRequest, build_package};
use vop_certs::keys::{KeyGenerator, PrivateKeyDer, cert_to_pem, key_to_pem};
use vop_certs::rotation::{Rotation, RotationAction, RotationPhase, RotationReason, RotationStart};
use vop_contracts::api::{
    CaGenerationState, CaStatus, CreateDraft, EnrollPageStatus, MarkCompromised, SetEnrollPage,
};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::{
    EnrollPageSetup, EnrollPageUpdate, GuestEnrollPageStatus, GuestFileTarget, GuestFileWrite,
    GuestFileWriteRequest, paths as gpaths,
};
use vop_domain::alarm::AlarmSeverity;
use vop_domain::approval::ApprovalKind;
use vop_domain::capability::{CapStatus, Capability, CapabilityId};
use vop_domain::config::{DesiredConfig, EnrollPageCfg};
use vop_domain::enrollment::ClientStatus;
use vop_domain::ids::ClientId;
use vop_domain::operation::ResourceDomain;
use vop_domain::policy::FailurePolicy;
use vop_domain::security::Component;
use vop_domain::{Secret, UtcTimestamp};
use vop_proxy::topology::{FirewallTopology, ProtectedInterface};

/// Longest automatic switch-off of the download page (7 days).
pub const MAX_PAGE_HOURS: u32 = 168;
/// Fingerprint written for `vop-icapd` while no generation signs: never
/// the fingerprint of a real CA, so probes vouch for no CA.
pub const NO_SIGNING_FP: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Alarm: the guest trust store differs from the CA state (retried).
pub const TRUST_PENDING_ALARM: &str = "ca-trust-distribution-pending";
/// Critical alarm: a compromised generation may still be on the guest.
pub const KEY_ON_GUEST_ALARM: &str = "ca-compromised-key-on-guest";
/// Critical alarm: interception stopped after a compromise.
pub const STOPPED_ALARM: &str = "ca-interception-stopped";

/// The inspection CA backend installed by the lifecycle area.
pub struct CaBackend {
    /// Generation store (`DbCaStore` in production).
    pub store: Box<dyn CaStore + Send>,
    /// Key generator (RSA through `openssl genpkey`, ECDSA in process).
    pub keygen: KeyGenerator,
    /// Appliance identity shown in the CA subject.
    pub identity: ApplianceIdentity,
    /// Client utility scripts packaged with the certificate.
    pub scripts: Option<ClientScripts>,
    /// Where the in-flight rotation is persisted (JSON).
    pub rotation_file: Option<PathBuf>,
}

impl std::fmt::Debug for CaBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaBackend")
            .field("identity", &self.identity)
            .field("scripts", &self.scripts.is_some())
            .field("rotation_file", &self.rotation_file)
            .finish_non_exhaustive()
    }
}

/// A CA certificate distributed to the guest trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustedCa {
    /// Generation.
    pub generation: u32,
    /// Certificate (PEM).
    pub cert_pem: String,
}

/// The signing CA with its key (only the signing generation's key ever
/// reaches the guest; design 16.1).
#[derive(Debug, Clone)]
pub struct SigningCa {
    /// Generation.
    pub generation: u32,
    /// PKCS#8 key (PEM), secret.
    pub key_pem: Secret<String>,
}

/// Complete desired guest trust-store content.
#[derive(Debug, Clone)]
pub struct TrustStoreUpdate {
    /// Distributed generations.
    pub trusted: Vec<TrustedCa>,
    /// Signing generation (`None`: interception has no signing CA and the
    /// guest must hold no inspection key).
    pub signing: Option<SigningCa>,
}

/// Pushes CA material into the guest trust store (os-squid reads it from
/// `config.xml`).
#[async_trait]
pub trait TrustStorePort: Send + Sync {
    /// Replaces the vOPNsense inspection CA entries with `update`.
    async fn apply(&self, update: &TrustStoreUpdate) -> Result<(), String>;
}

#[derive(Default)]
struct CaRuntime {
    rotation: Option<Rotation>,
    packages: BTreeMap<u32, Arc<EnrollmentPackage>>,
    guest_trust: Option<(Vec<u32>, Option<u32>)>,
    instructions: Vec<String>,
    page_enabled: Option<(Vec<String>, UtcTimestamp)>,
    page_pushed: Option<EnrollPageUpdate>,
    page_checked: Option<UtcTimestamp>,
    page_issue: Option<String>,
    downloads: u32,
    /// Desired guest trust store not distributed yet (retried).
    pending_trust: Option<(Vec<u32>, Option<u32>)>,
    /// Interception stopped by a compromise, under this policy; only a
    /// commit of a new generation clears it.
    stopped: Option<FailurePolicy>,
    /// The start-up check has not completed since the backend was
    /// installed.
    startup_pending: bool,
}

/// CA state of the area.
#[derive(Default)]
pub struct CaState {
    backend: Mutex<Option<CaBackend>>,
    trust: RwLock<Option<Arc<dyn TrustStorePort>>>,
    rt: Mutex<CaRuntime>,
}

impl CaState {
    pub(crate) fn is_installed(&self) -> bool {
        self.backend.lock().is_some()
    }

    pub(crate) fn install(&self, backend: CaBackend) -> Result<(), ApiError> {
        let rotation = match &backend.rotation_file {
            Some(p) if p.exists() => Some(
                vop_storage::atomic::read_json::<Rotation>(p)
                    .map_err(|e| internal(format!("rotation state {}: {e}", p.display())))?,
            ),
            _ => None,
        };
        *self.backend.lock() = Some(backend);
        // A new backend starts from its persisted state: the start-up
        // check re-derives an interception stop, and the guest trust store
        // is unknown until the next distribution.
        let mut rt = self.rt.lock();
        rt.rotation = rotation;
        rt.packages.clear();
        rt.stopped = None;
        rt.guest_trust = None;
        rt.pending_trust = None;
        rt.startup_pending = true;
        Ok(())
    }

    /// The failure policy under which interception is stopped after a
    /// compromise, if it is.
    pub fn interception_stopped(&self) -> Option<FailurePolicy> {
        self.rt.lock().stopped
    }

    /// The guest trust store waiting for distribution: generations and the
    /// signing one.
    pub fn pending_distribution(&self) -> Option<(Vec<u32>, Option<u32>)> {
        self.rt.lock().pending_trust.clone()
    }

    /// True until the start-up check ran after the backend was installed.
    pub fn startup_pending(&self) -> bool {
        self.rt.lock().startup_pending
    }

    pub(crate) fn set_trust_store(&self, port: Arc<dyn TrustStorePort>) {
        *self.trust.write() = Some(port);
    }

    pub(crate) fn record_download(&self) {
        let mut rt = self.rt.lock();
        rt.downloads = rt.downloads.saturating_add(1);
    }

    fn with<R>(&self, f: impl FnOnce(&mut CaBackend) -> R) -> ApiResult<R> {
        let mut g = self.backend.lock();
        let b = g
            .as_mut()
            .ok_or_else(|| unavailable("the inspection CA is not available yet"))?;
        Ok(f(b))
    }

    /// Removal instructions issued so far (old anchors to remove).
    pub fn instructions(&self) -> Vec<String> {
        self.rt.lock().instructions.clone()
    }

    /// The in-flight or last rotation.
    pub fn rotation(&self) -> Option<Rotation> {
        self.rt.lock().rotation.clone()
    }
}

fn cert_failure(e: &CertError) -> ApiFailure {
    match e {
        CertError::Rotation(_) | CertError::RegenerationRefused(_) => invalid_state(e.to_string()),
        CertError::PrivateKeyMaterial { .. } => {
            ApiFailure::new(ApiErrorCode::Internal, e.to_string())
        }
        CertError::InvalidParameter { .. } => {
            ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string())
        }
        other => ApiFailure(internal(other)),
    }
}

fn step_err(e: &CertError) -> StepError {
    StepError::new(e.to_string())
}

fn records(ctx: &AppContext) -> ApiResult<Vec<GenerationRecord>> {
    ctx.areas
        .proxy_ca_cache
        .ca
        .with(|b| b.store.records())?
        .map_err(|e| cert_failure(&e))
}

fn active_clients(ctx: &AppState) -> ApiResult<Vec<(ClientId, Option<u32>)>> {
    Ok(super::store::list(&ctx.db)?
        .into_iter()
        .filter(|(c, _)| c.status == ClientStatus::Active)
        .map(|(c, _)| (c.id, c.ca_generation))
        .collect())
}

/// The generation and fingerprint used for a probe: `generation` (must be
/// `active` or `next`) or, when `None`, the active one.
pub fn generation_fp(ctx: &AppState, generation: Option<u32>) -> ApiResult<(u32, String)> {
    let recs = records(ctx)?;
    let rec = match generation {
        Some(g) => recs.iter().find(|r| {
            r.generation == g
                && matches!(r.state, CaGenerationState::Active | CaGenerationState::Next)
        }),
        None => find_state(&recs, CaGenerationState::Active),
    }
    .ok_or_else(|| invalid_state("no usable inspection CA generation"))?;
    Ok((rec.generation, rec.fp_sha256.clone()))
}

/// The `next` generation while a rotation awaits client verification.
pub fn rotation_target(ctx: &AppState) -> Option<u32> {
    let rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
    rt.rotation
        .as_ref()
        .filter(|r| r.phase == RotationPhase::Verifying)
        .map(|r| r.to_generation)
}

fn persist_rotation(ctx: &AppState) -> Result<(), ApiError> {
    let path = ctx
        .areas
        .proxy_ca_cache
        .ca
        .backend
        .lock()
        .as_ref()
        .and_then(|b| b.rotation_file.clone());
    let Some(path) = path else { return Ok(()) };
    let rotation = ctx.areas.proxy_ca_cache.ca.rotation();
    match rotation {
        Some(r) => vop_storage::atomic::atomic_write_json(&path, &r, 0o640)
            .map_err(|e| internal(format!("persist rotation: {e}"))),
        None => Ok(()),
    }
}

/// Records a verified probe against the rotation's `next` generation.
pub fn record_rotation_probe(ctx: &AppState, client: ClientId, generation: u32, at: UtcTimestamp) {
    let changed = {
        let mut rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
        match rt.rotation.as_mut() {
            Some(r) if r.phase == RotationPhase::Verifying && r.to_generation == generation => {
                r.record_probe(client, generation, at).is_ok()
            }
            _ => false,
        }
    };
    if changed && let Err(e) = persist_rotation(ctx) {
        tracing::warn!(error = %e, "rotation state not persisted");
    }
}

fn ensure_capability(ctx: &AppState, id: CapabilityId) {
    if ctx.state.capability(id).is_none() {
        ctx.state
            .register_capability(Capability::unknown(id, true, true));
    }
}

/// Start-up and before-use check of the inspection CA (design 16.1):
/// first provisioning when no generation was ever recorded, otherwise
/// validation only. A failed pair sets `CaIdentity=Failed` and raises a
/// critical alarm; it is never regenerated here. Runs once the backend is
/// installed (from the background loop when nobody ran it directly) and
/// re-establishes an interception stop left by a compromise that was not
/// followed by a commit yet.
///
/// Before the first configuration is applied nothing is checked or
/// provisioned and the check stays pending: the first generation follows
/// the configuration being activated ([`startup_check_for`] from the
/// activation step), not the defaults.
pub async fn startup_check(ctx: &AppState) -> Result<(), ApiError> {
    match ctx.config_txn.applied()? {
        Some((_, cfg, _)) => startup_check_for(ctx, &cfg).await,
        None => Ok(()),
    }
}

/// [`startup_check`] under `cfg` (activation: the configuration being
/// activated, whose CA algorithm and lifetime the first generation
/// uses, before any revision is applied).
pub async fn startup_check_for(ctx: &AppState, cfg: &DesiredConfig) -> Result<(), ApiError> {
    if !ctx.areas.proxy_ca_cache.ca.is_installed() {
        return Ok(());
    }
    let result = check_identity(ctx, cfg, ctx.areas.proxy_ca_cache.ca.startup_pending()).await;
    if result.is_ok() {
        ctx.areas.proxy_ca_cache.ca.rt.lock().startup_pending = false;
    }
    result
}

async fn check_identity(
    ctx: &AppState,
    cfg: &DesiredConfig,
    provision: bool,
) -> Result<(), ApiError> {
    let enrolled = u32::try_from(active_clients(ctx).map_err(|f| f.0)?.len()).unwrap_or(u32::MAX);
    let now = ctx.clock.now();
    let c2 = ctx.clone();
    let ca_cfg = cfg.ca.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        c2.areas.proxy_ca_cache.ca.with(|b| {
            let out = vop_certs::ca::startup_check(
                &*b.store,
                to_odt(now),
                ca_cfg.expiry_warning_days,
                enrolled,
            )?;
            if provision && out == StartupOutcome::NeedsInitialGeneration {
                vop_certs::ca::provision_initial(
                    &mut *b.store,
                    &b.keygen,
                    &ca_cfg,
                    &b.identity,
                    to_odt(now),
                )?;
                return vop_certs::ca::startup_check(
                    &*b.store,
                    to_odt(now),
                    ca_cfg.expiry_warning_days,
                    enrolled,
                );
            }
            Ok(out)
        })
    })
    .await
    .map_err(internal)?
    .map_err(|f| f.0)?
    .map_err(|e: CertError| cert_failure(&e).0)?;
    ensure_capability(ctx, CapabilityId::CaIdentity);
    match outcome {
        StartupOutcome::Ready { generation, report } => {
            let level = report.expiry.level;
            ctx.state.update_capability(CapabilityId::CaIdentity, |c| {
                c.mark_verified(now, format!("inspection CA generation {generation} valid"));
            });
            ctx.state.clear_alarm("ca-identity-failed");
            match level {
                vop_certs::ca::ExpiryLevel::Ok => {
                    ctx.state.clear_alarm("ca-expiry");
                }
                vop_certs::ca::ExpiryLevel::Warning => {
                    ctx.state.raise_alarm(
                        "ca-expiry",
                        AlarmSeverity::Warning,
                        Component::Certificates,
                        &format!(
                            "inspection CA generation {generation} expires in {} day(s); rotate it",
                            report.expiry.days_left
                        ),
                    );
                }
                vop_certs::ca::ExpiryLevel::Expired => {
                    ctx.state.raise_alarm(
                        "ca-expiry",
                        AlarmSeverity::Critical,
                        Component::Certificates,
                        &format!("inspection CA generation {generation} has expired; interception for enrolled clients fails until it is rotated"),
                    );
                }
            }
        }
        StartupOutcome::Failed { error, .. } => {
            ctx.state.update_capability(CapabilityId::CaIdentity, |c| {
                c.mark(CapStatus::Failed, format!("inspection CA invalid: {error}"));
            });
            ctx.state.raise_alarm(
                "ca-identity-failed",
                AlarmSeverity::Critical,
                Component::Certificates,
                &format!("the inspection CA is not usable ({error}); interception is disabled under the failure policy. It is never regenerated automatically: restore the authorized pair from a backup, or rotate."),
            );
        }
        StartupOutcome::NeedsInitialGeneration => {
            let detail = "inspection CA generation missing after provisioning";
            ctx.state.update_capability(CapabilityId::CaIdentity, |c| {
                c.mark(CapStatus::Failed, detail);
            });
            ctx.state.raise_alarm(
                "ca-identity-failed",
                AlarmSeverity::Critical,
                Component::Certificates,
                detail,
            );
        }
    }
    let recs = records(ctx).map_err(|f| f.0)?;
    let compromised_unreplaced = find_state(&recs, CaGenerationState::Active).is_none()
        && recs
            .iter()
            .any(|r| r.state == CaGenerationState::Compromised);
    if compromised_unreplaced && ctx.areas.proxy_ca_cache.ca.interception_stopped().is_none() {
        stop_interception(ctx, cfg.failure.policy);
    }
    Ok(())
}

/// Stops TLS interception after a compromise of the signing generation
/// (design 16.4) until a new generation is committed: the capability is
/// held failed (health polls cannot restore it), a critical alarm states
/// the effect of the failure policy, and the enrolled tables are
/// recomputed (emptied under fail-open, kept under fail-closed).
pub fn stop_interception(ctx: &AppState, policy: FailurePolicy) {
    let area = &ctx.areas.proxy_ca_cache;
    area.ca.rt.lock().stopped = Some(policy);
    let effect = match policy {
        FailurePolicy::FailClosed => {
            "enrolled clients are blocked (fail-closed): the guest holds no signing key"
        }
        FailurePolicy::FailOpen => {
            "enrolled clients are routed directly without inspection (fail-open)"
        }
    };
    ensure_capability(ctx, CapabilityId::TlsInspection);
    ctx.state.hold_capability(
        CapabilityId::TlsInspection,
        CapStatus::Failed,
        &format!("interception stopped: the signing CA is compromised; {effect}"),
    );
    ctx.state.raise_alarm(
        STOPPED_ALARM,
        AlarmSeverity::Critical,
        Component::Certificates,
        &format!("TLS interception is stopped until a new CA generation is committed: {effect}."),
    );
    area.enroll.lock().tables_dirty = true;
}

/// Ends an interception stop (after a commit).
fn resume_interception(ctx: &AppState) {
    let area = &ctx.areas.proxy_ca_cache;
    let was = area.ca.rt.lock().stopped.take();
    if was.is_some() {
        ctx.state.release_capability(CapabilityId::TlsInspection);
        area.enroll.lock().tables_dirty = true;
    }
    ctx.state.clear_alarm(STOPPED_ALARM);
}

/// True when `fp` (SHA-256 fingerprint text) is a generation marked
/// compromised: such a pair is never installed again (CERT-005).
pub fn is_compromised_fp(ctx: &AppContext, fp: &str) -> bool {
    let Some(fp) = Fingerprint::parse(fp) else {
        return false;
    };
    records(ctx).is_ok_and(|recs| {
        recs.iter()
            .any(|r| r.state == CaGenerationState::Compromised && fp.matches_text(&r.fp_sha256))
    })
}

/// Alarm: a restored CA replaced the active one; clients need the new
/// anchor.
pub const RESTORED_ALARM: &str = "ca-restored";

/// Installs an inspection CA restored from a backup (CERT-005; the
/// restore was approved with the CA identity change). The pair is
/// validated first (constraints, validity, key matching the certificate;
/// nothing changes when it fails). It becomes the active generation; the
/// previous active and `next` generations are retired, an in-flight
/// rotation is dropped, and the new trust store (only the restored
/// generation, signing) is queued for distribution, which the background
/// loop pushes and retries. Returns the generation number (an already
/// active identical certificate is kept as is).
pub fn install_restored(
    ctx: &crate::app::AppContext,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<u32, String> {
    let area = &ctx.areas.proxy_ca_cache;
    let der = vop_certs::keys::cert_der_from_bytes(cert_pem).map_err(|e| e.to_string())?;
    let key_text = std::str::from_utf8(key_pem)
        .map_err(|_| "the restored CA key is not PEM text".to_owned())?;
    let key = vop_certs::keys::key_from_pem(key_text).map_err(|e| e.to_string())?;
    let fp = Fingerprint::of_der(&der).hex();
    let warning_days = ctx.config_txn.applied().ok().flatten().map_or_else(
        || DesiredConfig::default().ca.expiry_warning_days,
        |(_, c, _)| c.ca.expiry_warning_days,
    );
    let now = ctx.clock.now();
    let report = vop_certs::ca::validate_pair(&der, Some(&key), &fp, to_odt(now), warning_days)
        .map_err(|e| format!("the restored inspection CA is not usable: {e}"))?;
    let generation = area
        .ca
        .with(|b| -> Result<u32, String> {
            let store_err = |e: CertError| e.to_string();
            let recs = b.store.records().map_err(store_err)?;
            // A pair marked compromised is never used again (CERT-005),
            // even when a backup from before the compromise is restored.
            if let Some(r) = recs.iter().find(|r| {
                r.state == CaGenerationState::Compromised
                    && Fingerprint::of_der(&der).matches_text(&r.fp_sha256)
            }) {
                return Err(format!(
                    "the restored inspection CA is generation {}, which is marked compromised; it is never used again. Restore without the CA identity change and rotate instead",
                    r.generation
                ));
            }
            if let Some(r) = recs
                .iter()
                .find(|r| r.state == CaGenerationState::Active && Fingerprint::of_der(&der).matches_text(&r.fp_sha256))
            {
                return Ok(r.generation);
            }
            let generation = vop_certs::ca::next_generation_number(&recs);
            let rec = GenerationRecord {
                generation,
                state: CaGenerationState::Active,
                subject: report.info.subject.clone(),
                serial_hex: report.info.serial_hex.clone(),
                not_before: report.info.not_before,
                not_after: report.info.not_after,
                fp_sha256: fp.clone(),
                algorithm: report.algorithm,
                created_at: now,
            };
            b.store.insert(&rec, &der, &key).map_err(store_err)?;
            for r in recs
                .iter()
                .filter(|r| matches!(r.state, CaGenerationState::Active | CaGenerationState::Next))
            {
                b.store
                    .set_state(r.generation, CaGenerationState::Retired)
                    .map_err(store_err)?;
            }
            Ok(generation)
        })
        .map_err(|f| f.0.message)??;
    let rotation_file = area
        .ca
        .backend
        .lock()
        .as_ref()
        .and_then(|b| b.rotation_file.clone());
    let was_stopped = {
        let mut rt = area.ca.rt.lock();
        rt.packages.clear();
        rt.rotation = None;
        rt.page_pushed = None;
        rt.pending_trust = Some((vec![generation], Some(generation)));
        rt.startup_pending = true;
        rt.stopped.take().is_some()
    };
    if let Some(p) = rotation_file
        && let Err(e) = std::fs::remove_file(&p)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(error = %e, "rotation state of the replaced CA not removed");
    }
    if was_stopped {
        ctx.state.release_capability(CapabilityId::TlsInspection);
    }
    ctx.state.clear_alarm(STOPPED_ALARM);
    area.enroll.lock().tables_dirty = true;
    ctx.state.raise_alarm(
        RESTORED_ALARM,
        AlarmSeverity::Warning,
        Component::Certificates,
        &format!(
            "the inspection CA was replaced by generation {generation} from a backup (fingerprint {fp}); enrolled clients must install its enrollment package before interception works for them again"
        ),
    );
    Ok(generation)
}

// ----------------------------------------------------------- GET /ca

/// `GET /ca`.
pub async fn status(State(ctx): State<AppState>) -> ApiResult<axum::Json<CaStatus>> {
    let recs = if ctx.areas.proxy_ca_cache.ca.is_installed() {
        records(&ctx)?
    } else {
        Vec::new()
    };
    let clients = active_clients(&ctx)?;
    let generations = recs
        .iter()
        .map(|r| {
            let n = clients
                .iter()
                .filter(|(_, g)| *g == Some(r.generation))
                .count();
            r.to_view(u32::try_from(n).unwrap_or(u32::MAX))
        })
        .collect();
    let rotation = ctx
        .areas
        .proxy_ca_cache
        .ca
        .rotation()
        .filter(|r| matches!(r.phase, RotationPhase::Verifying | RotationPhase::Overlap))
        .map(|r| r.id);
    // The authenticated local GUI is the independent trust channel for
    // clients downloading the ZIP or a script over plain LAN HTTP.
    let summary = find_state(&recs, CaGenerationState::Active)
        .and_then(|r| package(&ctx, r.generation).ok())
        .map(|pkg| pkg.summary());
    Ok(axum::Json(CaStatus {
        zip_sha256: summary.as_ref().map(|s| s.zip_sha256.clone()),
        install_script_sha256: summary.map(|s| s.install_script_sha256),
        generations,
        rotation,
        enroll_page: page_status(&ctx)?,
    }))
}

// ------------------------------------------------------------ package

/// The enrollment package of `generation` (cached per fingerprint).
pub fn package(ctx: &AppState, generation: u32) -> ApiResult<Arc<EnrollmentPackage>> {
    let recs = records(ctx)?;
    let rec = recs
        .iter()
        .find(|r| r.generation == generation)
        .ok_or_else(|| crate::error::not_found(format!("CA generation {generation}")))?;
    if !matches!(
        rec.state,
        CaGenerationState::Active | CaGenerationState::Next
    ) {
        return Err(invalid_state(format!(
            "generation {generation} is {:?}; only active or next generations are distributed",
            rec.state
        )));
    }
    let area = &ctx.areas.proxy_ca_cache;
    if let Some(p) = area.ca.rt.lock().packages.get(&generation)
        && p.facts.fingerprint.hex() == rec.fp_sha256
    {
        return Ok(p.clone());
    }
    let cfg = applied_or_default(ctx)?;
    let now = to_odt(ctx.clock.now());
    let built = area.ca.with(|b| {
        let scripts = b
            .scripts
            .as_ref()
            .ok_or_else(|| unavailable("the client utility scripts are not installed"))?;
        // Validated before use (design 16.1): fingerprint, CA constraints,
        // validity and the key matching the certificate.
        vop_certs::ca::validate_stored(&*b.store, rec, now, cfg.ca.expiry_warning_days)
            .map_err(|e| invalid_state(format!("CA generation {generation} is not usable: {e}")))?;
        let stored = b
            .store
            .load(generation)
            .map_err(|e| cert_failure(&e))?
            .and_then(|s| s.cert_der)
            .ok_or_else(|| {
                invalid_state(format!("certificate of generation {generation} is missing"))
            })?;
        build_package(
            &PackageRequest {
                generation,
                cert_der: &stored,
                expected_fp: &rec.fp_sha256,
                probe_host: &cfg.enrollment.probe_host,
                proxy: None,
                scripts,
            },
            now,
        )
        .map_err(|e| cert_failure(&e))
    })??;
    let pkg = Arc::new(built);
    area.ca.rt.lock().packages.insert(generation, pkg.clone());
    Ok(pkg)
}

/// `GET /ca/package` query.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PackageQuery {
    /// Generation (default: active).
    pub generation: Option<u32>,
}

/// `GET /ca/package`: the zip, with its SHA-256, the script's SHA-256 and
/// the CA fingerprint in headers (CERT-002: authenticate the download
/// against the GUI before running the script).
pub async fn package_handler(ctx: &AppState, q: PackageQuery) -> ApiResult<Response> {
    let generation = match q.generation {
        Some(g) => g,
        None => generation_fp(ctx, None)?.0,
    };
    let pkg = package(ctx, generation)?;
    let summary = pkg.summary();
    let mut resp = ([(header::CONTENT_TYPE, "application/zip")], pkg.zip.clone()).into_response();
    let h = resp.headers_mut();
    let hv = |s: String| HeaderValue::from_str(&s).map_err(internal);
    h.insert(
        header::CONTENT_DISPOSITION,
        hv(format!("attachment; filename=\"{}\"", summary.file_name))?,
    );
    h.insert("x-vop-zip-sha256", hv(summary.zip_sha256)?);
    h.insert(
        "x-vop-install-script-sha256",
        hv(summary.install_script_sha256)?,
    );
    h.insert("x-vop-ca-fingerprint", hv(summary.fingerprint_grouped)?);
    h.insert("x-vop-ca-phrase", hv(summary.fingerprint_phrase)?);
    Ok(resp)
}

/// Axum handler of `GET /ca/package`.
pub async fn package_route(
    State(ctx): State<AppState>,
    Query(q): Query<PackageQuery>,
) -> ApiResult<Response> {
    package_handler(&ctx, q).await
}

// ------------------------------------------------------ download page

/// The guest firewall topology derived from the configuration (keys and
/// devices from the `vop-opnsense` interface map).
pub fn topology(cfg: &DesiredConfig) -> Result<FirewallTopology, ApiError> {
    // The same addresses the guest is rendered with.
    let resolved = vop_network::lan::resolve_static_tracks(cfg);
    let cfg = resolved.as_ref();
    let map = vop_opnsense::config_xml::InterfaceMap::assign(cfg, None)
        .map_err(|e| ApiError::new(ApiErrorCode::ValidationFailed, e.to_string()))?;
    let mut protected = Vec::new();
    if let Some(net) = &cfg.lan.untagged {
        protected.push(ProtectedInterface::from_net(
            net,
            &map.lan.key,
            &map.lan.device,
            None,
        ));
    }
    for v in &map.vlans {
        if let Some(net) = v.network.as_deref().and_then(|n| cfg.network(n)) {
            protected.push(ProtectedInterface::from_net(
                net,
                &v.iface.key,
                &v.iface.device,
                None,
            ));
        }
    }
    Ok(FirewallTopology {
        wan: map.wan.key,
        mgmt: map.mgmt.key,
        wan_device: map.wan.device,
        mgmt_device: map.mgmt.device,
        protected,
    })
}

fn page_enabled_at(ctx: &AppState, cfg: &EnrollPageCfg, now: UtcTimestamp) -> UtcTimestamp {
    let mut rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
    if !cfg.is_enabled() {
        rt.page_enabled = None;
        return now;
    }
    match &rt.page_enabled {
        Some((nets, at)) if *nets == cfg.enabled_networks => *at,
        _ => {
            rt.page_enabled = Some((cfg.enabled_networks.clone(), now));
            rt.downloads = 0;
            now
        }
    }
}

fn page_status(ctx: &AppState) -> ApiResult<EnrollPageStatus> {
    let (_, cfg, at) = ctx.config_txn.applied()?.unwrap_or_default();
    let now = ctx.clock.now();
    let page = &cfg.enroll_page;
    let enabled_at = page_enabled_at(ctx, page, at.unwrap_or(now));
    let eff = vop_proxy::enroll_page::effective_config(page, enabled_at, now);
    let topo = topology(&cfg).ok();
    let urls = topo
        .as_ref()
        .and_then(|t| vop_proxy::enroll_page::page_urls(t, &eff).ok())
        .unwrap_or_default();
    let networks = topo
        .as_ref()
        .and_then(|t| vop_proxy::enroll_page::guest_networks(t, &eff).ok());
    let connected = ctx.ports.guest.is_connected();
    let rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
    let setup_ready = eff.is_enabled()
        && connected
        && rt
            .page_checked
            .is_some_and(|ts| (0..=45_000).contains(&now.millis_since(ts)))
        && rt.page_pushed.as_ref().is_some_and(|p| {
            p.enabled
                && p.port == page.port
                && p.disable_at == vop_proxy::enroll_page::disable_deadline(page, enabled_at)
                && p.setup.as_ref().is_some_and(|s| {
                    s.probe_host == cfg.enrollment.probe_host
                        && s.explicit_port
                            == cfg
                                .proxy
                                .explicit_enabled
                                .then_some(cfg.proxy.explicit_port)
                })
                && networks.as_ref() == Some(&p.networks)
        });
    let pac_urls = if setup_ready && cfg.proxy.explicit_enabled {
        urls.iter().map(|url| format!("{url}proxy.pac")).collect()
    } else {
        Vec::new()
    };
    Ok(EnrollPageStatus {
        enabled: eff.is_enabled(),
        setup_ready,
        setup_issue: if eff.is_enabled() && !setup_ready {
            rt.page_issue.clone()
        } else {
            None
        },
        pac_urls,
        networks: page.enabled_networks.clone(),
        port: page.port,
        urls,
        disable_at: if eff.is_enabled() {
            vop_proxy::enroll_page::disable_deadline(page, enabled_at)
        } else {
            None
        },
        downloads: rt.downloads,
    })
}

/// `GET /ca/download-page`.
pub async fn get_download_page(
    State(ctx): State<AppState>,
) -> ApiResult<axum::Json<EnrollPageStatus>> {
    Ok(axum::Json(page_status(&ctx)?))
}

/// `PUT /ca/download-page` (202): the page is a configuration change with
/// its own approval (design 16.2.1); the operation records a draft with
/// the new settings, validated, for the operator to plan and apply.
pub async fn put_download_page(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<SetEnrollPage>,
) -> ApiResult<Response> {
    let (base, mut cfg, _) = ctx
        .config_txn
        .applied()?
        .ok_or_else(|| invalid_state("no configuration has been applied yet"))?;
    if req.enabled && req.networks.is_empty() {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "select at least one protected network",
        ));
    }
    for n in &req.networks {
        if cfg.network(n).is_none() {
            return Err(ApiFailure::new(
                ApiErrorCode::ValidationFailed,
                format!(
                    "{n:?} is not a protected network (the page is never served on WAN or management)"
                ),
            ));
        }
    }
    if let Some(h) = req.auto_disable_hours
        && !(1..=MAX_PAGE_HOURS).contains(&h)
    {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!("auto_disable_hours must be 1-{MAX_PAGE_HOURS}"),
        ));
    }
    cfg.enroll_page.enabled_networks = if req.enabled {
        req.networks.clone()
    } else {
        Vec::new()
    };
    cfg.enroll_page.auto_disable_after_hours = req.auto_disable_hours;
    let topo = topology(&cfg)?;
    vop_proxy::enroll_page::validate(&topo, &cfg.enroll_page)
        .map_err(|e| ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string()))?;
    let c2 = ctx.clone();
    let actor = op.actor.clone();
    let spec = OpSpec::new("ca.download_page", ResourceDomain::Independent)
        .step(step(
            "Record the enrollment page change as a configuration draft",
            move |cx| {
                let ctx = c2.clone();
                let cfg = cfg.clone();
                let actor = actor.clone();
                async move {
                    let d = ctx.config_txn.create_draft(
                        &actor,
                        CreateDraft {
                            base: Some(base),
                            config: Some(cfg),
                            secrets: BTreeMap::new(),
                        },
                    )?;
                    let report = ctx.config_txn.validate(d.id)?;
                    cx.report(format!(
                    "draft {} created ({} issue(s)); plan, approve and apply it in Configuration",
                    d.id,
                    report.issues.len()
                ));
                    Ok(())
                }
            },
        ))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

fn matches_page(status: &GuestEnrollPageStatus, desired: &EnrollPageUpdate) -> bool {
    status.errors.is_empty()
        && status.enabled == desired.enabled
        && status.disable_at == desired.disable_at
        && status.listening.len() == desired.networks.len()
        && desired.networks.iter().all(|n| {
            status
                .listening
                .contains(&std::net::SocketAddr::new(n.gateway, desired.port).to_string())
        })
        && desired.files.iter().all(|f| status.files.contains(&f.name))
}

/// Brings the guest's enrollment page in line with the applied
/// configuration and verifies the actual listeners before publishing URLs.
pub async fn sync_enroll_page(ctx: &AppState) -> Result<(), ApiError> {
    let result = sync_page(ctx).await;
    if result.is_err() {
        let mut rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
        rt.page_checked = None;
        rt.page_issue = Some(
            "Could not verify the setup page on the VM. Check the guest agent and LAN addresses."
                .into(),
        );
    }
    result
}

async fn sync_page(ctx: &AppState) -> Result<(), ApiError> {
    let Some((_, cfg, at)) = ctx.config_txn.applied()? else {
        return Ok(());
    };
    let now = ctx.clock.now();
    let page = &cfg.enroll_page;
    let enabled_at = page_enabled_at(ctx, page, at.unwrap_or(now));
    let eff = vop_proxy::enroll_page::effective_config(page, enabled_at, now);
    let mut setup = None;
    let files = if eff.is_enabled() {
        let active_generation = generation_fp(ctx, None).map_err(|f| f.0)?.0;
        setup = Some(EnrollPageSetup {
            active_generation,
            probe_host: cfg.enrollment.probe_host.clone(),
            explicit_port: cfg
                .proxy
                .explicit_enabled
                .then_some(cfg.proxy.explicit_port),
        });
        let mut gens = vec![active_generation];
        gens.extend(rotation_target(ctx));
        let mut files = Vec::new();
        for g in gens {
            files.extend(package(ctx, g).map_err(|f| f.0)?.enroll_page_files());
        }
        files.sort_by(|a, b| a.name.cmp(&b.name));
        files.dedup_by(|a, b| a.name == b.name);
        files
    } else {
        Vec::new()
    };
    let topo = topology(&cfg)?;
    let mut plan = vop_proxy::enroll_page::plan(&topo, page, files, enabled_at, now)
        .map_err(|e| ApiError::new(ApiErrorCode::ValidationFailed, e.to_string()))?;
    plan.update.setup = setup;
    let runtime = &ctx.areas.proxy_ca_cache.ca.rt;
    let Ok(guest) = ctx.ports.guest.client() else {
        let mut rt = runtime.lock();
        rt.page_pushed = None;
        rt.page_checked = None;
        return Ok(());
    };
    let unchanged = runtime.lock().page_pushed.as_ref() == Some(&plan.update);
    if unchanged && !plan.update.enabled {
        return Ok(());
    }
    // Recheck without rewriting a working site. Recover from a stopped
    // listener or a guest restart, including a partial bind on boot.
    let observed = if unchanged {
        match guest.enroll_page_status().await {
            Ok(s) if s.setup_ready && matches_page(&s, &plan.update) => Some(s),
            Ok(_) => None,
            // Older agents implemented PUT only. Keep their public downloads
            // running without tearing down the listener on every tick.
            Err(vop_opnsense::guest_client::GuestClientError::Http {
                status: 404 | 405, ..
            }) => {
                let mut rt = runtime.lock();
                rt.page_checked = None;
                rt.page_issue = Some(UPDATE_GUEST_TOOLS.into());
                return Ok(());
            }
            Err(e) => return Err(super::guest_failure(&e)),
        }
    } else {
        None
    };
    let status = match observed {
        Some(status) => status,
        None => guest
            .enroll_page(&plan.update)
            .await
            .map_err(|e| super::guest_failure(&e))?,
    };
    if !ctx.ports.guest.is_current(&guest) || !matches_page(&status, &plan.update) {
        return Err(unavailable("The VM did not confirm all requested setup page listeners.").0);
    }
    let mut rt = runtime.lock();
    rt.page_checked = status.setup_ready.then_some(now);
    rt.page_issue = (status.enabled && !status.setup_ready).then(|| UPDATE_GUEST_TOOLS.into());
    rt.page_pushed = Some(plan.update);
    Ok(())
}

const UPDATE_GUEST_TOOLS: &str =
    "Update the guest tools and restart the VM to enable guided setup.";

/// Periodic CA work: the start-up check once the backend is installed,
/// retirement of the previous generation once the rotation overlap has
/// ended, the retry of a pending trust-store distribution, and the
/// enrollment page sync.
pub async fn periodic(ctx: &AppState) -> Result<(), ApiError> {
    let ca = &ctx.areas.proxy_ca_cache.ca;
    // Revalidate the actual pair during operation. A health tick after
    // provisioning must never create a replacement for a missing generation.
    if ca.is_installed()
        && (ca.startup_pending() || ctx.setup.read().activated || ctx.ports.guest.is_connected())
        && ctx.ops.busy(ResourceDomain::Ca).is_none()
        && let Err(e) = startup_check(ctx).await
    {
        tracing::warn!(error = %e, "inspection CA check failed");
    }
    seed_trust(ctx);
    let (due, pending) = {
        let rt = ca.rt.lock();
        let due = rt.rotation.as_ref().is_some_and(|r| {
            r.phase == RotationPhase::Overlap
                && r.retire_after.is_some_and(|t| ctx.clock.now() >= t)
        });
        (due, rt.pending_trust.is_some())
    };
    let idle = ctx.ops.busy(ResourceDomain::Ca).is_none();
    if due && idle {
        let c2 = ctx.clone();
        let spec = OpSpec::new("ca.rotation.retire", ResourceDomain::Ca).step(step(
            "Retire the previous CA generation",
            move |cx| {
                let ctx = c2.clone();
                async move {
                    let actions = rotation_call(&ctx, |r, store, now| r.retire(store, false, now))?;
                    run_actions(&ctx, &cx, actions, None).await
                }
            },
        ));
        ctx.ops.submit(spec)?;
    } else if pending && idle && (ctx.setup.read().activated || ctx.ports.guest.is_connected()) {
        // Offline recovery retains the applied configuration and CA but
        // deliberately leaves the guest disconnected. Keep delivery pending
        // until it returns. An active appliance still reports link failures.
        let c2 = ctx.clone();
        let spec = OpSpec::new("ca.trust.retry", ResourceDomain::Ca).step(step(
            "Distribute the pending guest trust store",
            move |cx| {
                let ctx = c2.clone();
                async move {
                    let pending = ctx.areas.proxy_ca_cache.ca.pending_distribution();
                    if let Some((trusted, signing)) = pending {
                        cx.report(distribute(&ctx, trusted, signing).await?);
                    }
                    Ok(())
                }
            },
        ));
        ctx.ops.submit(spec)?;
    }
    sync_enroll_page(ctx).await
}

// ----------------------------------------------------------- rotation

fn approve(
    ctx: &AppState,
    op: &Operator,
    what: serde_json::Value,
    summary: &str,
) -> ApiResult<OperatorApproval> {
    let subject = ApprovalSubject::Other {
        kind: ApprovalKind::CaRotation,
        value: what,
    };
    let (approval_id, token) = ctx.approvals.authorize_action_with_id(
        &op.actor,
        ApprovalKind::CaRotation,
        &subject,
        summary,
    )?;
    ctx.approvals.verify(&token, &subject)?;
    Ok(OperatorApproval {
        approval_id,
        approved_by: op.actor.user.clone(),
    })
}

fn rotation_call(
    ctx: &AppState,
    f: impl FnOnce(
        &mut Rotation,
        &mut dyn CaStore,
        time::OffsetDateTime,
    ) -> Result<Vec<RotationAction>, CertError>,
) -> Result<Vec<RotationAction>, StepError> {
    let area = &ctx.areas.proxy_ca_cache;
    let now = to_odt(ctx.clock.now());
    let mut rotation = area
        .ca
        .rotation()
        .ok_or_else(|| StepError::new("no rotation is in progress"))?;
    let actions = area
        .ca
        .with(|b| f(&mut rotation, &mut *b.store, now))
        .map_err(|f| StepError::from(f.0))?
        .map_err(|e| step_err(&e))?;
    area.ca.rt.lock().rotation = Some(rotation);
    persist_rotation(ctx)?;
    Ok(actions)
}

fn start_rotation(
    ctx: &AppState,
    reason: RotationReason,
    approval: &OperatorApproval,
) -> Result<Vec<RotationAction>, StepError> {
    let cfg = applied_or_default(ctx).map_err(|f| StepError::from(f.0))?;
    let enrolled: Vec<ClientId> = active_clients(ctx)
        .map_err(|f| StepError::from(f.0))?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let now = to_odt(ctx.clock.now());
    let area = &ctx.areas.proxy_ca_cache;
    let (rotation, _ca, actions) = area
        .ca
        .with(|b| {
            Rotation::start(
                &mut *b.store,
                &b.keygen,
                &RotationStart {
                    cfg: &cfg.ca,
                    identity: &b.identity,
                    approval,
                    enrolled_clients: &enrolled,
                    reason,
                },
                now,
            )
        })
        .map_err(|f| StepError::from(f.0))?
        .map_err(|e| step_err(&e))?;
    area.ca.rt.lock().rotation = Some(rotation);
    persist_rotation(ctx)?;
    Ok(actions)
}

/// A view of the CA store that records state changes instead of applying
/// them, so a commit can be distributed to the guest before anything is
/// persisted.
struct StagedStore<'a> {
    inner: &'a dyn CaStore,
    states: BTreeMap<u32, CaGenerationState>,
}

impl CaStore for StagedStore<'_> {
    fn records(&self) -> Result<Vec<GenerationRecord>, CertError> {
        let mut recs = self.inner.records()?;
        for r in &mut recs {
            if let Some(s) = self.states.get(&r.generation) {
                r.state = *s;
            }
        }
        Ok(recs)
    }

    fn insert(
        &mut self,
        _record: &GenerationRecord,
        _cert_der: &[u8],
        _key: &PrivateKeyDer,
    ) -> Result<(), CertError> {
        Err(CertError::Store(
            "a staged CA change cannot create generations".into(),
        ))
    }

    fn set_state(&mut self, generation: u32, state: CaGenerationState) -> Result<(), CertError> {
        self.states.insert(generation, state);
        Ok(())
    }

    fn load(&self, generation: u32) -> Result<Option<StoredCa>, CertError> {
        self.inner.load(generation)
    }
}

/// Validates the stored signing pair before its key is pushed (design
/// 16.1). An expired certificate is still accepted here (it is checked at
/// its last valid instant): rotating away from an expired generation must
/// remain possible, and the expiry is reported by the start-up check.
fn validate_signing(
    rec: &GenerationRecord,
    stored: &StoredCa,
    now: time::OffsetDateTime,
    warning_days: u32,
) -> Result<(), StepError> {
    let not_after = to_odt(rec.not_after);
    let at = if now >= not_after {
        not_after - time::Duration::seconds(1)
    } else {
        now
    };
    let cert = stored.cert_der.as_deref().ok_or_else(|| {
        StepError::new(format!(
            "certificate of generation {} is missing",
            rec.generation
        ))
    })?;
    vop_certs::ca::validate_pair(cert, stored.key.as_ref(), &rec.fp_sha256, at, warning_days)
        .map(|_| ())
        .map_err(|e| {
            StepError::new(format!(
                "CA generation {} is not usable: {e}",
                rec.generation
            ))
        })
}

/// Builds the full trust-store update for `trusted` / `signing`. Every
/// certificate must match its recorded fingerprint, and the signing pair
/// is validated before its key leaves the controller.
fn trust_update(
    ctx: &AppState,
    trusted: &[u32],
    signing: Option<u32>,
) -> Result<TrustStoreUpdate, StepError> {
    let warning_days = applied_or_default(ctx)
        .map_err(|f| StepError::from(f.0))?
        .ca
        .expiry_warning_days;
    let now = to_odt(ctx.clock.now());
    ctx.areas
        .proxy_ca_cache
        .ca
        .with(|b| {
            let recs = b.store.records().map_err(|e| step_err(&e))?;
            let mut out = TrustStoreUpdate {
                trusted: Vec::new(),
                signing: None,
            };
            for g in trusted {
                let rec = recs
                    .iter()
                    .find(|r| r.generation == *g)
                    .ok_or_else(|| StepError::new(format!("generation {g} is unknown")))?;
                let stored = b
                    .store
                    .load(*g)
                    .map_err(|e| step_err(&e))?
                    .ok_or_else(|| StepError::new(format!("generation {g} is unknown")))?;
                let der = stored.cert_der.clone().ok_or_else(|| {
                    StepError::new(format!("certificate of generation {g} is missing"))
                })?;
                if !Fingerprint::of_der(&der).matches_text(&rec.fp_sha256) {
                    return Err(StepError::new(format!(
                        "the certificate of generation {g} does not match its recorded fingerprint"
                    )));
                }
                if signing == Some(*g) {
                    validate_signing(rec, &stored, now, warning_days)?;
                    let key = stored.key.ok_or_else(|| {
                        StepError::new(format!("the key of generation {g} is missing"))
                    })?;
                    out.signing = Some(SigningCa {
                        generation: *g,
                        key_pem: key_to_pem(&key),
                    });
                }
                out.trusted.push(TrustedCa {
                    generation: *g,
                    cert_pem: cert_to_pem(&der),
                });
            }
            if signing.is_some() && out.signing.is_none() {
                return Err(StepError::new("the signing generation is not distributed"));
            }
            Ok(out)
        })
        .map_err(|f| StepError::from(f.0))?
}

/// Writes the fingerprint `vop-icapd` vouches for in probes.
async fn write_probe_fp(ctx: &AppState, fp: String) -> Result<(), StepError> {
    let req = GuestFileWriteRequest {
        files: vec![GuestFileWrite::new(GuestFileTarget::CaFingerprint, fp)],
        reloads: Vec::new(),
    };
    req.validate().map_err(|e| StepError::new(e.to_string()))?;
    let body = serde_json::to_value(&req).map_err(|e| StepError::new(e.to_string()))?;
    ctx.ports
        .guest
        .call_json(
            reqwest::Method::POST,
            gpaths::FILES.trim_start_matches('/'),
            Some(&body),
        )
        .await
        .map_err(|e| StepError::from(ApiError::from(e)))?;
    Ok(())
}

/// Pushes the trust store and the probe fingerprint to the guest. No
/// bookkeeping of failures (see [`distribute`]).
///
/// Without a signing generation (compromise, abort of the only signer)
/// the probe fingerprint is withdrawn **first** and independently of the
/// trust-store push, so `vop-icapd` stops vouching for a possibly
/// compromised CA even while the trust store cannot be changed. With a
/// signing generation the fingerprint follows the accepted trust store.
async fn push_trust_raw(
    ctx: &AppState,
    trusted: &[u32],
    signing: Option<u32>,
) -> Result<String, StepError> {
    let fp_first = if signing.is_none() {
        Some(write_probe_fp(ctx, NO_SIGNING_FP.to_owned()).await)
    } else {
        None
    };
    let update = trust_update(ctx, trusted, signing)?;
    let port = ctx.areas.proxy_ca_cache.ca.trust.read().clone();
    let port = port.ok_or_else(|| StepError::new("the guest trust-store port is not available"))?;
    port.apply(&update)
        .await
        .map_err(|e| StepError::new(format!("guest trust store: {e}")))?;
    match (fp_first, signing) {
        (Some(r), _) => {
            r.map_err(|e| StepError::new(format!("probe fingerprint withdrawal: {}", e.0)))?
        }
        (None, Some(g)) => {
            let fp = generation_fp(ctx, Some(g))
                .map_err(|f| StepError::from(f.0))?
                .1;
            write_probe_fp(ctx, fp).await?;
        }
        (None, None) => {}
    }
    ctx.areas.proxy_ca_cache.ca.rt.lock().guest_trust = Some((trusted.to_vec(), signing));
    note_signing(ctx, signing);
    Ok(format!(
        "guest trust store: generations {trusted:?}, signing {}",
        signing.map_or_else(|| "none".to_owned(), |g| g.to_string())
    ))
}

/// Records the signing generation the guest now holds: the proxy model
/// references it by its deterministic `refid`, so a change of the signing
/// generation (first distribution, rotation commit, restore, compromise)
/// marks the proxy section for re-delivery.
fn note_signing(ctx: &AppState, signing: Option<u32>) {
    let refid = signing.map(vop_contracts::guest::trust::inspection_ca_refid);
    let area = &ctx.areas.config_security;
    if area.external_facts().ca_refid != refid {
        area.set_ca_refid(refid);
        ctx.wiring.request_proxy_refresh();
    }
}

/// The trust store the CA store implies: the active and next
/// generations, the previous one while a rotation overlap lasts, and the
/// active generation as the signer unless interception is stopped.
/// `None` before the first generation exists.
pub fn trust_from_store(ctx: &AppState) -> Option<(Vec<u32>, Option<u32>)> {
    let recs = records(ctx).ok()?;
    if recs.is_empty() {
        return None;
    }
    let (overlap_from, stopped) = {
        let rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
        let from = rt
            .rotation
            .as_ref()
            .filter(|r| r.phase == RotationPhase::Overlap)
            .map(|r| r.from_generation);
        (from, rt.stopped.is_some())
    };
    let mut trusted: Vec<u32> = recs
        .iter()
        .filter(|r| match r.state {
            CaGenerationState::Active | CaGenerationState::Next => true,
            CaGenerationState::Retired => overlap_from == Some(r.generation),
            CaGenerationState::Compromised => false,
        })
        .map(|r| r.generation)
        .collect();
    trusted.sort_unstable();
    trusted.truncate(vop_contracts::guest::trust::INSPECTION_CA_MAX);
    let signing = if stopped {
        None
    } else {
        find_state(&recs, CaGenerationState::Active).map(|r| r.generation)
    };
    let signing = signing.filter(|g| trusted.contains(g));
    Some((trusted, signing))
}

/// Seeds the pending distribution from the CA store when the guest trust
/// store state is unknown (after start-up or a backend install) and
/// nothing is pending: the guest is brought to the stored state once.
/// Returns true when a distribution was queued.
pub fn seed_trust(ctx: &AppState) -> bool {
    let ca = &ctx.areas.proxy_ca_cache.ca;
    if !ca.is_installed() || ca.startup_pending() || ca.trust.read().is_none() {
        return false;
    }
    {
        let rt = ca.rt.lock();
        if rt.guest_trust.is_some() || rt.pending_trust.is_some() {
            return false;
        }
    }
    let Some(desired) = trust_from_store(ctx) else {
        return false;
    };
    let mut rt = ca.rt.lock();
    if rt.guest_trust.is_some() || rt.pending_trust.is_some() {
        return false;
    }
    rt.pending_trust = Some(desired);
    true
}

/// Distributes the pending (or store-derived) trust store now: used by
/// activation before the first configuration apply (with the configuration
/// being activated as `cfg`), so the proxy model can reference the
/// signing CA. `Ok(None)` when no CA backend or trust
/// port is installed.
pub async fn distribute_now(
    ctx: &AppState,
    cfg: Option<&DesiredConfig>,
) -> Result<Option<String>, StepError> {
    let ca = &ctx.areas.proxy_ca_cache.ca;
    if !ca.is_installed() || ca.trust.read().is_none() {
        return Ok(None);
    }
    if ca.startup_pending() {
        match cfg {
            Some(c) => startup_check_for(ctx, c).await,
            None => startup_check(ctx).await,
        }
        .map_err(StepError::from)?;
    }
    seed_trust(ctx);
    match ca.pending_distribution() {
        Some((trusted, signing)) => distribute(ctx, trusted, signing).await.map(Some),
        None => Ok(Some("the guest trust store is up to date".to_owned())),
    }
}

/// The trust store the guest should hold: the pending one, else the last
/// distributed one.
fn desired_trust(ctx: &AppState) -> Option<(Vec<u32>, Option<u32>)> {
    let rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
    rt.pending_trust.clone().or_else(|| rt.guest_trust.clone())
}

/// Distributes a trust store. On failure it stays pending (retried by the
/// background loop) and an alarm is raised: critical while a compromised
/// generation may still be on the guest.
async fn distribute(
    ctx: &AppState,
    trusted: Vec<u32>,
    signing: Option<u32>,
) -> Result<String, StepError> {
    match push_trust_raw(ctx, &trusted, signing).await {
        Ok(m) => {
            ctx.areas.proxy_ca_cache.ca.rt.lock().pending_trust = None;
            ctx.state.clear_alarm(TRUST_PENDING_ALARM);
            ctx.state.clear_alarm(KEY_ON_GUEST_ALARM);
            Ok(m)
        }
        Err(e) => {
            let last = {
                let mut rt = ctx.areas.proxy_ca_cache.ca.rt.lock();
                rt.pending_trust = Some((trusted, signing));
                rt.guest_trust.clone()
            };
            let compromised: Vec<u32> = records(ctx)
                .map(|recs| {
                    recs.into_iter()
                        .filter(|r| r.state == CaGenerationState::Compromised)
                        .map(|r| r.generation)
                        .collect()
                })
                .unwrap_or_default();
            let at_risk: Vec<u32> = compromised
                .into_iter()
                .filter(|g| {
                    last.as_ref()
                        .is_none_or(|(t, s)| t.contains(g) || *s == Some(*g))
                })
                .collect();
            if at_risk.is_empty() {
                ctx.state.raise_alarm(
                    TRUST_PENDING_ALARM,
                    AlarmSeverity::Warning,
                    Component::Certificates,
                    &format!(
                        "the guest trust store does not match the inspection CA state yet ({}); the distribution is retried every {} s",
                        e.0,
                        super::TICK.as_secs()
                    ),
                );
            } else {
                ctx.state.raise_alarm(
                    KEY_ON_GUEST_ALARM,
                    AlarmSeverity::Critical,
                    Component::Certificates,
                    &format!(
                        "the compromised inspection CA generation(s) {at_risk:?} may still be on the guest (key and trust store): the removal failed ({}) and is retried every {} s",
                        e.0,
                        super::TICK.as_secs()
                    ),
                );
            }
            Err(e)
        }
    }
}

fn alarm_code(message: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "ca-critical-{}",
        &hex::encode(Sha256::digest(message.as_bytes()))[..8]
    )
}

/// Executes rotation actions in order (design 16.4). `approval` allows a
/// compromise to start its replacement rotation in the same operation.
///
/// A failed guest distribution does not stop the sequence: it stays
/// pending (retried, alarmed) and the remaining actions, in particular
/// the local safety actions of a compromise, still run. The step fails
/// at the end with every failure listed.
pub async fn run_actions(
    ctx: &AppState,
    cx: &StepCx,
    actions: Vec<RotationAction>,
    approval: Option<&OperatorApproval>,
) -> Result<(), StepError> {
    let mut queue: VecDeque<RotationAction> = actions.into();
    let mut failures: Vec<String> = Vec::new();
    while let Some(a) = queue.pop_front() {
        match a {
            RotationAction::ExportPackage { generation } => match package(ctx, generation) {
                Ok(p) => cx.report(format!(
                    "enrollment package {} (SHA-256 {})",
                    p.file_name, p.zip_sha256
                )),
                Err(e) => {
                    ctx.state.raise_alarm(
                        "ca-package-unavailable",
                        AlarmSeverity::Warning,
                        Component::Certificates,
                        &format!("the enrollment package of generation {generation} could not be built: {}", e.0.message),
                    );
                }
            },
            RotationAction::PushGuestTrustStore { trusted, signing } => {
                match distribute(ctx, trusted, signing).await {
                    Ok(m) => cx.report(m),
                    Err(e) => failures.push(e.0),
                }
            }
            RotationAction::SwitchSigning { generation } => {
                cx.report(format!("Squid now signs with generation {generation}"));
            }
            RotationAction::NotifyUnverifiedClients {
                generation,
                clients,
            } => super::clients::raise_unverified_alarm(ctx, clients.len(), generation),
            RotationAction::RemoveFromGuestTrustStore { generation }
            | RotationAction::RemoveCaKeyFromGuest { generation } => {
                let remove_cert = matches!(a, RotationAction::RemoveFromGuestTrustStore { .. });
                let (trusted, signing) = desired_trust(ctx).unwrap_or_default();
                let trusted: Vec<u32> = trusted
                    .into_iter()
                    .filter(|g| !remove_cert || *g != generation)
                    .collect();
                let signing = signing.filter(|g| *g != generation);
                match distribute(ctx, trusted, signing).await {
                    Ok(m) => cx.report(m),
                    Err(e) => failures.push(e.0),
                }
            }
            RotationAction::InstructClientRemoval {
                generation,
                command,
                ..
            } => {
                let text = format!(
                    "Remove the generation {generation} anchor from every client: {command}"
                );
                ctx.areas
                    .proxy_ca_cache
                    .ca
                    .rt
                    .lock()
                    .instructions
                    .push(text.clone());
                ctx.state.raise_alarm(
                    &format!("ca-remove-anchor-{generation}"),
                    AlarmSeverity::Warning,
                    Component::Certificates,
                    &text,
                );
                cx.report(text);
            }
            RotationAction::StopInterception { policy } => {
                stop_interception(ctx, policy);
                match super::clients::refresh_tables(ctx).await {
                    Ok(m) => cx.report(format!("interception stopped ({policy:?}): {m}")),
                    Err(e) => failures.push(e.message),
                }
            }
            RotationAction::RaiseCriticalAlarm { message } => {
                ctx.state.raise_alarm(
                    &alarm_code(&message),
                    AlarmSeverity::Critical,
                    Component::Certificates,
                    &message,
                );
            }
            RotationAction::StartRotation { reason } => {
                let Some(approval) = approval else {
                    cx.report(format!(
                        "a {reason:?} rotation is required; start it from the CA page"
                    ));
                    continue;
                };
                match start_rotation(ctx, reason, approval) {
                    Ok(more) => {
                        for m in more.into_iter().rev() {
                            queue.push_front(m);
                        }
                    }
                    Err(e) => failures.push(e.0),
                }
            }
            RotationAction::ContinueRotation { generation } => cx.report(format!(
                "a rotation to generation {generation} is in progress: verify the clients and commit it"
            )),
            RotationAction::AbortRotation { generation } => {
                if rotation_target(ctx) == Some(generation) {
                    match rotation_call(ctx, |r, store, _| r.abort(store)) {
                        Ok(more) => {
                            for m in more.into_iter().rev() {
                                queue.push_front(m);
                            }
                        }
                        Err(e) => failures.push(e.0),
                    }
                }
            }
        }
    }
    ctx.areas.proxy_ca_cache.ca.rt.lock().page_pushed = None;
    if failures.is_empty() {
        Ok(())
    } else {
        Err(StepError::new(failures.join("; ")))
    }
}

/// `POST /ca/rotate` (202): operator-approved rotation (CERT-005).
pub async fn rotate(State(ctx): State<AppState>, op: Operator) -> ApiResult<Response> {
    let (active, _) = generation_fp(&ctx, None)?;
    if rotation_target(&ctx).is_some() {
        return Err(conflict("a rotation is already in progress"));
    }
    let approval = approve(
        &ctx,
        &op,
        serde_json::json!({"rotate_from": active}),
        &format!("rotate the inspection CA (generation {active})"),
    )?;
    let c2 = ctx.clone();
    let c3 = ctx.clone();
    let pending: Arc<Mutex<Vec<RotationAction>>> = Arc::default();
    let p2 = pending.clone();
    let p3 = pending.clone();
    let spec = OpSpec::new("ca.rotate", ResourceDomain::Ca)
        .step(
            step("Create the next CA generation", move |cx| {
                let ctx = c2.clone();
                let approval = approval.clone();
                let pending = p2.clone();
                async move {
                    let c = ctx.clone();
                    let actions = tokio::task::spawn_blocking(move || {
                        start_rotation(&c, RotationReason::Operator, &approval)
                    })
                    .await
                    .map_err(|e| StepError::new(e.to_string()))??;
                    if let Some(r) = ctx.areas.proxy_ca_cache.ca.rotation() {
                        cx.report(format!("generation {} created as next", r.to_generation));
                    }
                    *pending.lock() = actions;
                    Ok(())
                }
            })
            .with_undo({
                let c = ctx.clone();
                Arc::new(move |cx| {
                    let ctx = c.clone();
                    Box::pin(async move {
                        let actions = rotation_call(&ctx, |r, store, _| r.abort(store))?;
                        run_actions(&ctx, &cx, actions, None).await
                    })
                })
            }),
        )
        .step(step("Distribute the new generation", move |cx| {
            let ctx = c3.clone();
            let pending = p3.clone();
            async move {
                let actions = std::mem::take(&mut *pending.lock());
                run_actions(&ctx, &cx, actions, None).await
            }
        }))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

/// Optional body of `POST /ca/rotation/commit`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CommitRotation {
    /// Number of unverified clients the operator confirmed (defaults to
    /// the current number).
    #[serde(default)]
    pub confirmed_unverified: Option<usize>,
}

/// Restores the trust store the guest held before a failed commit (best
/// effort; on failure it stays pending and is retried).
async fn restore_trust(ctx: &AppState, previous: Option<(Vec<u32>, Option<u32>)>) {
    if let Some((trusted, signing)) = previous
        && let Err(e) = distribute(ctx, trusted, signing).await
    {
        tracing::warn!(error = %e.0, "previous guest trust store not restored yet");
    }
}

/// Commits the rotation: the new trust store is distributed first (the
/// switch of the signing generation), and only once the guest accepted
/// it are the generation states persisted. A failed distribution leaves
/// the CA store and the rotation untouched and restores the previous
/// guest trust store.
async fn commit_rotation(
    ctx: &AppState,
    cx: &StepCx,
    confirmed: usize,
    overlap: u32,
) -> Result<(), StepError> {
    let area = &ctx.areas.proxy_ca_cache;
    let now = to_odt(ctx.clock.now());
    let mut rotation = area
        .ca
        .rotation()
        .ok_or_else(|| StepError::new("no rotation is in progress"))?;
    let (actions, staged) = area
        .ca
        .with(|b| {
            let mut st = StagedStore {
                inner: &*b.store,
                states: BTreeMap::new(),
            };
            let actions = rotation.commit(&mut st, confirmed, overlap, now)?;
            Ok::<_, CertError>((actions, st.states))
        })
        .map_err(|f| StepError::from(f.0))?
        .map_err(|e| step_err(&e))?;
    let previous = desired_trust(ctx);
    let mut rest = Vec::new();
    for a in actions {
        match a {
            RotationAction::PushGuestTrustStore { trusted, signing } => {
                match push_trust_raw(ctx, &trusted, signing).await {
                    Ok(m) => cx.report(m),
                    Err(e) => {
                        restore_trust(ctx, previous).await;
                        return Err(StepError::new(format!(
                            "the new signing generation was not distributed; nothing was committed: {}",
                            e.0
                        )));
                    }
                }
            }
            other => rest.push(other),
        }
    }
    let persisted = area.ca.with(|b| {
        staged
            .iter()
            .try_for_each(|(g, s)| b.store.set_state(*g, *s))
    });
    match persisted {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            restore_trust(ctx, previous).await;
            return Err(step_err(&e));
        }
        Err(f) => {
            restore_trust(ctx, previous).await;
            return Err(StepError::from(f.0));
        }
    }
    {
        let mut rt = area.ca.rt.lock();
        rt.rotation = Some(rotation);
        rt.pending_trust = None;
    }
    ctx.state.clear_alarm(TRUST_PENDING_ALARM);
    ctx.state.clear_alarm(KEY_ON_GUEST_ALARM);
    persist_rotation(ctx)?;
    resume_interception(ctx);
    run_actions(ctx, cx, rest, None).await?;
    match super::clients::refresh_tables(ctx).await {
        Ok(m) => cx.report(m),
        Err(e) => cx.report(format!("interception tables not pushed yet: {}", e.message)),
    }
    Ok(())
}

/// `POST /ca/rotation/commit` (202): switches signing to `next`.
pub async fn rotation_commit(
    State(ctx): State<AppState>,
    op: Operator,
    body: BodyBytes,
) -> ApiResult<Response> {
    let req: CommitRotation = if body.iter().all(u8::is_ascii_whitespace) {
        CommitRotation::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiFailure::new(ApiErrorCode::BadRequest, e.to_string()))?
    };
    let rotation = ctx
        .areas
        .proxy_ca_cache
        .ca
        .rotation()
        .filter(|r| r.phase == RotationPhase::Verifying)
        .ok_or_else(|| invalid_state("no rotation awaits a commit"))?;
    let confirmed = req
        .confirmed_unverified
        .unwrap_or_else(|| rotation.unverified().len());
    approve(
        &ctx,
        &op,
        serde_json::json!({"commit": rotation.to_generation, "unverified": confirmed}),
        &format!(
            "switch signing to CA generation {} ({confirmed} unverified client(s))",
            rotation.to_generation
        ),
    )?;
    let cfg = applied_or_default(&ctx)?;
    let overlap = cfg.ca.rotation_overlap_days;
    let c2 = ctx.clone();
    let spec = OpSpec::new("ca.rotation.commit", ResourceDomain::Ca)
        .step(step("Switch signing to the new generation", move |cx| {
            let ctx = c2.clone();
            async move { commit_rotation(&ctx, &cx, confirmed, overlap).await }
        }))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

/// `POST /ca/rotation/abort` (202). The `next` generation is retired at
/// once (it never signed, so this is the safe direction); its removal
/// from the guest is retried until it succeeds.
pub async fn rotation_abort(State(ctx): State<AppState>, op: Operator) -> ApiResult<Response> {
    let to = rotation_target(&ctx).ok_or_else(|| invalid_state("no rotation can be aborted"))?;
    approve(
        &ctx,
        &op,
        serde_json::json!({"abort": to}),
        &format!("abort the rotation to CA generation {to}"),
    )?;
    let c2 = ctx.clone();
    let spec = OpSpec::new("ca.rotation.abort", ResourceDomain::Ca)
        .step(step("Abort the CA rotation", move |cx| {
            let ctx = c2.clone();
            async move {
                let actions = rotation_call(&ctx, |r, store, _| r.abort(store))?;
                run_actions(&ctx, &cx, actions, None).await
            }
        }))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

/// `POST /ca/compromised` (202): typed confirmation `COMPROMISED`. The
/// generation is marked compromised first (fail-safe direction); every
/// local safety action runs even when the guest cannot be reached.
pub async fn compromised(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<MarkCompromised>,
) -> ApiResult<Response> {
    if !crate::confirm::matches(Some(&req.confirmation), crate::confirm::COMPROMISED) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!("type {} to confirm", crate::confirm::COMPROMISED),
        ));
    }
    let recs = records(&ctx)?;
    let rec = recs
        .iter()
        .find(|r| r.generation == req.generation)
        .ok_or_else(|| crate::error::not_found(format!("CA generation {}", req.generation)))?;
    if rec.state == CaGenerationState::Compromised {
        return Err(conflict("the generation is already marked compromised"));
    }
    let approval = approve(
        &ctx,
        &op,
        serde_json::json!({"compromised": req.generation}),
        &format!("mark CA generation {} compromised", req.generation),
    )?;
    let policy = applied_config(&ctx)
        .map(|c| c.failure.policy)
        .unwrap_or_default();
    let generation = req.generation;
    let c2 = ctx.clone();
    let spec = OpSpec::new("ca.compromised", ResourceDomain::Ca)
        .not_cancellable()
        .step(step("Withdraw the compromised generation", move |cx| {
            let ctx = c2.clone();
            let approval = approval.clone();
            async move {
                let c = ctx.clone();
                let actions = tokio::task::spawn_blocking(move || {
                    c.areas.proxy_ca_cache.ca.with(|b| {
                        vop_certs::rotation::compromise(&mut *b.store, generation, policy)
                    })
                })
                .await
                .map_err(|e| StepError::new(e.to_string()))?
                .map_err(|f| StepError::from(f.0))?
                .map_err(|e| step_err(&e))?;
                ctx.areas
                    .proxy_ca_cache
                    .ca
                    .rt
                    .lock()
                    .packages
                    .remove(&generation);
                run_actions(&ctx, &cx, actions, Some(&approval)).await
            }
        }))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert!(alarm_code("x").starts_with("ca-critical-"));
        assert_ne!(alarm_code("x"), alarm_code("y"));
        assert_eq!(
            cert_failure(&CertError::Rotation("r".into())).code(),
            ApiErrorCode::InvalidState
        );
        assert_eq!(
            cert_failure(&CertError::InvalidParameter {
                field: "f",
                reason: "r".into()
            })
            .code(),
            ApiErrorCode::ValidationFailed
        );
        assert_eq!(
            cert_failure(&CertError::PrivateKeyMaterial {
                file: "f".into(),
                detail: "d".into()
            })
            .code(),
            ApiErrorCode::Internal
        );
        assert_eq!(
            cert_failure(&CertError::Store("s".into())).code(),
            ApiErrorCode::Internal
        );
        let st = CaState::default();
        assert!(!st.is_installed());
        assert!(st.instructions().is_empty());
        assert!(st.rotation().is_none());
        // A network tracking a static routed prefix has known addresses.
        let mut routed = crate::testkit::valid_config();
        routed.wan.v6 = vop_domain::config::Wan6::Static6 {
            addr: "2001:db8:ff::2/64".parse().expect("addr"),
            gw: "2001:db8:ff::1".parse().expect("gw"),
            prefix: Some("2001:db8:100::/56".parse().expect("prefix")),
        };
        if let Some(lan) = routed.lan.untagged.as_mut() {
            lan.v6 = Some(vop_domain::config::V6NetCfg {
                addressing: vop_domain::config::V6Addressing::Track { pd_subnet_id: 1 },
                ra: vop_domain::config::RaMode::Slaac,
                dhcp6_range: None,
            });
        }
        assert_eq!(
            topology(&routed).expect("topo").protected[0].gw6,
            Some("2001:db8:100:1::1".parse().expect("gw6"))
        );
        let t = topology(&crate::testkit::valid_config()).expect("topo");
        assert_eq!(t.protected.len(), 2);
        assert!(t.validate().is_ok());
    }
}
