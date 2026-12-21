//! Requirements: AV-002, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425ebfd5-989a-4761-8983-d630a5b5b889
//!
//! AV limits (design 17.2): the configured limits (operator-approved, or
//! the derivation proposal before approval), the resource budget, and
//! the effective limits verified by the guest's fixture probe
//! (`GET /v1/limits`). A mismatch between configured and observed limits,
//! or between the controller's configuration and the limits the guest
//! reports as configured, is reported and raises an alarm.
//!
//! A verification counts only for the limits it was run against: once the
//! configured limits change it is ignored (reinspection is refused and
//! `GET /av/limits` reports no verification) until it is run again. It is
//! kept in memory, so after a restart reinspection fails closed until the
//! next verification.

use super::{applied_or_default, step};
use crate::api::accepted;
use crate::api::extract::{Operator, Query};
use crate::app::AppState;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::{OpSpec, StepError};
use axum::extract::State;
use axum::response::Response;
use vop_contracts::api::{AvLimitsQuery, AvLimitsReport};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::{EffectiveLimits, LimitMismatch};
use vop_domain::Bytes;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::{CapStatus, Capability, CapabilityId};
use vop_domain::config::{AvLimits, DesiredConfig};
use vop_domain::operation::ResourceDomain;
use vop_domain::security::Component;
use vop_malware::limits::{ComponentMaxima, ResourceInputs, derive_limits};

/// Alarm raised when the verified limits do not match the configuration.
pub const MISMATCH_ALARM: &str = "av-limits-mismatch";

/// AV state of the area.
#[derive(Debug, Default)]
pub struct AvState {
    /// Last verification and the configured limits it was run against.
    verified: Option<(AvLimits, EffectiveLimits)>,
}

impl AvState {
    /// The last verification result, whatever it was run against.
    pub fn verified(&self) -> Option<EffectiveLimits> {
        self.verified.as_ref().map(|(_, v)| v.clone())
    }

    /// The last verification result, only when it was run against
    /// `expected` (the currently configured limits).
    pub fn verified_for(&self, expected: &AvLimits) -> Option<EffectiveLimits> {
        self.verified
            .as_ref()
            .filter(|(e, _)| e == expected)
            .map(|(_, v)| v.clone())
    }

    /// Records a verification result run against `expected`.
    pub fn set_verified(&mut self, expected: AvLimits, limits: EffectiveLimits) {
        self.verified = Some((expected, limits));
    }
}

/// The verification that applies to the configuration `cfg` (none when
/// the configured limits changed since it ran).
pub fn current_verification(
    ctx: &AppState,
    cfg: &DesiredConfig,
) -> Result<Option<EffectiveLimits>, ApiError> {
    let (limits, _) = configured(cfg)?;
    Ok(ctx.areas.proxy_ca_cache.av.lock().verified_for(&limits))
}

/// What the scanner can support with this configuration's VM memory.
fn proposal(cfg: &DesiredConfig) -> Result<(AvLimits, Bytes), ApiError> {
    let children = vop_malware::cicap_conf::CicapSettings::default().icap_children();
    let d = derive_limits(
        &ResourceInputs::from_config(cfg, children),
        &ComponentMaxima::stock(),
    )
    .map_err(|e| ApiError::new(ApiErrorCode::ValidationFailed, e.to_string()))?;
    Ok((d.proposal, d.budget))
}

/// The configured limits and the resource budget.
pub fn configured(cfg: &DesiredConfig) -> Result<(AvLimits, Bytes), ApiError> {
    let (suggested, budget) = proposal(cfg)?;
    Ok((cfg.av.approved_limits.clone().unwrap_or(suggested), budget))
}

/// Adds a mismatch when the guest runs with other configured limits than
/// the controller's configuration.
pub fn check_configured(expected: &AvLimits, mut got: EffectiveLimits) -> EffectiveLimits {
    if got.configured != *expected {
        got.mismatches.push(LimitMismatch {
            field: "configured".into(),
            configured: format!("{expected:?}"),
            observed: format!("{:?}", got.configured),
        });
    }
    got
}

/// `GET /av/limits` reports current settings. A proposal carries no
/// verification, even if it happens to match previously verified limits.
pub async fn limits(
    State(ctx): State<AppState>,
    Query(q): Query<AvLimitsQuery>,
) -> ApiResult<axum::Json<AvLimitsReport>> {
    let preview = match (q.draft, q.setup.unwrap_or(false)) {
        (Some(_), true) => {
            return Err(ApiFailure::new(
                ApiErrorCode::BadRequest,
                "choose either draft or setup for an antivirus limits preview",
            ));
        }
        (Some(id), false) => Some(ctx.config_txn.draft(id)?.config),
        (None, true) => Some(ctx.config_txn.view()?.config),
        (None, false) => None,
    };
    if let Some(cfg) = preview {
        let (suggested, budget) = proposal(&cfg)?;
        let mut report = vop_malware::limits::limits_report(&suggested, None, budget);
        report.proposal_memory = Some(cfg.resources.memory);
        return Ok(axum::Json(report));
    }
    let cfg = applied_or_default(&ctx)?;
    let (limits, budget) = configured(&cfg).map_err(ApiFailure)?;
    let verified = ctx.areas.proxy_ca_cache.av.lock().verified_for(&limits);
    Ok(axum::Json(vop_malware::limits::limits_report(
        &limits,
        verified.as_ref(),
        budget,
    )))
}

/// Records a verification result: capability, alarm and stored limits.
pub fn record(ctx: &AppState, expected: &AvLimits, got: EffectiveLimits) -> EffectiveLimits {
    let got = check_configured(expected, got);
    if ctx.state.capability(CapabilityId::Antivirus).is_none() {
        ctx.state
            .register_capability(Capability::unknown(CapabilityId::Antivirus, true, true));
    }
    if got.verified() {
        ctx.state.clear_alarm(MISMATCH_ALARM);
        ctx.state.update_capability(CapabilityId::Antivirus, |c| {
            c.mark_verified(got.verified_at, "effective AV limits verified");
        });
    } else {
        let list: Vec<String> = got
            .mismatches
            .iter()
            .map(|m| {
                format!(
                    "{} (configured {}, observed {})",
                    m.field, m.configured, m.observed
                )
            })
            .collect();
        let text = if list.is_empty() {
            "observed limits differ from the configured limits".to_owned()
        } else {
            list.join("; ")
        };
        ctx.state.raise_alarm(
            MISMATCH_ALARM,
            AlarmSeverity::Critical,
            Component::Antivirus,
            &format!("effective AV limits do not match the configuration: {text}"),
        );
        ctx.state.update_capability(CapabilityId::Antivirus, |c| {
            c.mark(CapStatus::Degraded, format!("AV limit mismatch: {text}"));
        });
    }
    ctx.areas
        .proxy_ca_cache
        .av
        .lock()
        .set_verified(expected.clone(), got.clone());
    got
}

/// `POST /av/limits/verify` (202): runs the guest limits probe.
pub async fn verify(State(ctx): State<AppState>, op: Operator) -> ApiResult<Response> {
    let cfg = applied_or_default(&ctx)?;
    let (expected, _) = configured(&cfg).map_err(ApiFailure)?;
    let c2 = ctx.clone();
    let spec = OpSpec::new("av.limits.verify", ResourceDomain::Independent)
        .step(step("Probe the effective AV limits", move |cx| {
            let ctx = c2.clone();
            let expected = expected.clone();
            async move {
                let guest = ctx.ports.guest.client().map_err(ApiError::from)?;
                let got = guest.limits().await.map_err(|e| super::guest_failure(&e))?;
                let got = record(&ctx, &expected, got);
                if got.verified() {
                    cx.report("effective AV limits match the configuration");
                    Ok(())
                } else {
                    Err(StepError::new(format!(
                        "{} AV limit mismatch(es) reported",
                        got.mismatches.len().max(1)
                    )))
                }
            }
        }))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}
