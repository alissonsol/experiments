//! Requirements: APP-006, PRE-001, PRE-004, REQ-005, UPD-001, CERT-001, AV-002, NET-002, FAIL-001, QUAL-001, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bdbb75-34ab-4801-b005-8c56ccfbbef6
//!
//! API-only observations through the controller contracts in
//! `vop-contracts`: state, capabilities, alarms, prerequisites, inventory,
//! versions, advisories, updates, failure policy, CA identity, scanner
//! limits, operations, attention and configuration validation. Every check
//! keeps the raw response bodies as evidence.
//!
//! Error mapping: an unreachable socket, HTTP 401/403 (the harness user
//! lacks access) or 409/423/429 (a concurrent operation holds the resource)
//! is `Blocked`, because nothing was observed about the behavior under
//! test; any other non-2xx status (including 5xx) or a body that does
//! not match the `vop-contracts` schema is an observed defect and `Fail`.

use crate::model::ApiCheck;
use crate::results::StepOutcome;
use crate::uds::{ApiTransport, HttpResponse};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use vop_contracts::api::{
    API_PREFIX, AdvisoryList, AlarmList, AttentionList, AvLimitsReport, CaGenerationState,
    CaStatus, CapabilityList, ConfigView, CreateDraft, DraftView, FailureStatus, HostInventory,
    OperationList, PrerequisiteReport, UpdatesReport, ValidationReport, VersionsReport, paths,
};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::CapStatus;
use vop_domain::state::{AppState, StateSnapshot};
use vop_domain::versions::{Advisory, AdvisorySeverity, Applicability, RemediationStatus};

/// State carried between the steps of one test.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestCtx {
    /// Origin log marks.
    pub marks: BTreeMap<String, u64>,
    /// CA fingerprint recorded by `CaIdentityRecorded`.
    pub ca_fingerprint: Option<String>,
}

/// Result of one executed step.
#[derive(Debug, Clone, PartialEq)]
pub struct StepRun {
    /// Outcome.
    pub outcome: StepOutcome,
    /// Observed result in words.
    pub observed: String,
    /// Raw measurements.
    pub raw: Value,
    /// Optional log content.
    pub log: Option<Vec<u8>>,
}

impl StepRun {
    fn new(outcome: StepOutcome, observed: impl Into<String>, raw: Value) -> Self {
        StepRun {
            outcome,
            observed: observed.into(),
            raw,
            log: None,
        }
    }

    fn pass(observed: impl Into<String>, raw: Value) -> Self {
        StepRun::new(StepOutcome::Pass, observed, raw)
    }

    fn fail(observed: impl Into<String>, raw: Value) -> Self {
        let observed = observed.into();
        StepRun::new(StepOutcome::fail(observed.clone()), observed, raw)
    }

    fn blocked(observed: impl Into<String>, raw: Value) -> Self {
        let observed = observed.into();
        StepRun::new(StepOutcome::blocked(observed.clone()), observed, raw)
    }
}

/// Why an API call did not yield a typed body.
#[derive(Debug)]
enum CallError {
    /// The socket could not be reached or the exchange failed: nothing was
    /// observed about the appliance.
    Unreachable { message: String, raw: Value },
    /// The controller answered with a non-2xx status.
    Status {
        status: u16,
        message: String,
        raw: Value,
    },
    /// The body does not match the `vop-contracts` schema.
    Contract { message: String, raw: Value },
}

impl CallError {
    fn message(&self) -> &str {
        match self {
            CallError::Unreachable { message, .. }
            | CallError::Status { message, .. }
            | CallError::Contract { message, .. } => message,
        }
    }

    /// An unreachable controller or a denied socket is an evidence gap
    /// (`Blocked`); any other error status or a contract violation is an
    /// observed defect of the appliance (`Fail`, raw body kept).
    fn into_run(self) -> StepRun {
        match self {
            CallError::Unreachable { message, raw } => {
                StepRun::blocked(format!("controller API unavailable: {message}"), raw)
            }
            CallError::Status {
                status: status @ (401 | 403),
                message,
                raw,
            } => StepRun::blocked(
                format!(
                    "access denied (HTTP {status}): the harness user is not authorized on the controller socket (membership in vopnsense-admin required): {message}"
                ),
                raw,
            ),
            CallError::Status {
                status: status @ (409 | 423 | 429),
                message,
                raw,
            } => StepRun::blocked(
                format!(
                    "the controller refused the request because of concurrent activity (HTTP {status}); nothing was observed: {message}"
                ),
                raw,
            ),
            CallError::Status { message, raw, .. } => {
                StepRun::fail(format!("controller error: {message}"), raw)
            }
            CallError::Contract { message, raw } => {
                StepRun::fail(format!("contract violation: {message}"), raw)
            }
        }
    }
}

fn body_value(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&resp.body).into_owned()))
}

async fn call<T: DeserializeOwned>(
    api: &dyn ApiTransport,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(T, Value), CallError> {
    let full = format!("{API_PREFIX}{path}");
    let bytes = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
    let resp = api
        .request(method, &full, bytes.as_deref())
        .await
        .map_err(|e| CallError::Unreachable {
            message: e.to_string(),
            raw: json!({ "request": format!("{method} {full}") }),
        })?;
    let raw = json!({ "request": format!("{method} {full}"), "status": resp.status, "body": body_value(&resp) });
    if !resp.is_success() {
        return Err(CallError::Status {
            status: resp.status,
            message: format!("{method} {full} returned HTTP {}", resp.status),
            raw,
        });
    }
    let typed = serde_json::from_slice::<T>(&resp.body).map_err(|e| CallError::Contract {
        message: format!("{method} {full}: response does not match the contract: {e}"),
        raw: raw.clone(),
    })?;
    Ok((typed, raw))
}

async fn get<T: DeserializeOwned>(
    api: &dyn ApiTransport,
    path: &str,
) -> Result<(T, Value), CallError> {
    call(api, "GET", path, None).await
}

fn state_name(s: AppState) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// A stricter qualification-blocking rule than `Advisory::blocks_qualification`:
/// an applicable, unresolved advisory whose severity is unknown and has no
/// score also blocks, because its criticality cannot be excluded.
pub fn advisory_blocks(a: &Advisory) -> bool {
    let unresolved = !matches!(
        a.remediation,
        RemediationStatus::Resolved | RemediationStatus::Mitigated
    );
    a.blocks_qualification()
        || (a.severity == AdvisorySeverity::Unknown
            && a.cvss.is_none()
            && a.applicable == Applicability::Applicable
            && unresolved)
}

/// Executes one API check.
pub async fn run(
    api: &dyn ApiTransport,
    check: &ApiCheck,
    ctx: &mut TestCtx,
    poll: Duration,
) -> StepRun {
    match run_inner(api, check, ctx, poll).await {
        Ok(r) => r,
        Err(e) => e.into_run(),
    }
}

async fn run_inner(
    api: &dyn ApiTransport,
    check: &ApiCheck,
    ctx: &mut TestCtx,
    poll: Duration,
) -> Result<StepRun, CallError> {
    Ok(match check {
        ApiCheck::StateReadable => {
            let (s, raw) = get::<StateSnapshot>(api, paths::STATE).await?;
            StepRun::pass(format!("state {} ({})", state_name(s.state), s.reason), raw)
        }
        ApiCheck::StateIn { states } => {
            let (s, raw) = get::<StateSnapshot>(api, paths::STATE).await?;
            let observed = format!("state {} ({})", state_name(s.state), s.reason);
            if states.contains(&s.state) {
                StepRun::pass(observed, raw)
            } else {
                StepRun::fail(observed, raw)
            }
        }
        ApiCheck::WaitForState {
            states,
            within_secs,
        } => wait_for_state(api, states, *within_secs, poll).await,
        ApiCheck::CapabilitiesVerified { ids } => {
            let (list, raw) = get::<CapabilityList>(api, paths::CAPABILITIES).await?;
            let mut bad = Vec::new();
            for id in *ids {
                match list.capabilities.iter().find(|c| c.id == *id) {
                    Some(c) if c.enabled && c.status == CapStatus::Verified => {}
                    Some(c) => bad.push(format!(
                        "{} is {} (enabled={})",
                        id.as_str(),
                        serde_json::to_value(c.status)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                        c.enabled
                    )),
                    None => bad.push(format!("{} not reported", id.as_str())),
                }
            }
            if bad.is_empty() {
                StepRun::pass(format!("{} capabilities verified", ids.len()), raw)
            } else {
                StepRun::fail(bad.join("; "), raw)
            }
        }
        ApiCheck::NoActiveCriticalAlarm => {
            let (list, raw) = get::<AlarmList>(api, paths::ALARMS).await?;
            let critical: Vec<String> = list
                .alarms
                .iter()
                .filter(|a| a.cleared_at.is_none() && a.severity == AlarmSeverity::Critical)
                .map(|a| a.code.clone())
                .collect();
            if critical.is_empty() {
                StepRun::pass("no active critical alarm", raw)
            } else {
                StepRun::fail(
                    format!("active critical alarms: {}", critical.join(", ")),
                    raw,
                )
            }
        }
        ApiCheck::AlarmPresent { code_prefix } => {
            let (list, raw) = get::<AlarmList>(api, paths::ALARMS).await?;
            match list.alarms.iter().find(|a| {
                a.cleared_at.is_none()
                    && a.severity >= AlarmSeverity::Warning
                    && a.code.starts_with(code_prefix)
            }) {
                Some(a) => StepRun::pass(
                    format!("alarm {} ({:?}): {}", a.code, a.severity, a.message),
                    raw,
                ),
                None => StepRun::fail(format!("no active alarm with code {code_prefix}*"), raw),
            }
        }
        ApiCheck::PrerequisitesSatisfied => {
            let (r, raw) = get::<PrerequisiteReport>(api, paths::HOST_PREREQUISITES).await?;
            if r.satisfied() {
                StepRun::pass(format!("{} prerequisites satisfied", r.items.len()), raw)
            } else {
                StepRun::fail(
                    format!(
                        "missing packages: [{}]; unmet conditions: [{}]",
                        r.missing().join(", "),
                        r.conditions.join(", ")
                    ),
                    raw,
                )
            }
        }
        ApiCheck::HostInventoryRecorded => {
            let (inv, raw) = get::<HostInventory>(api, paths::HOST_INVENTORY).await?;
            // The fingerprint identifies the qualified hardware and host
            // settings (QUAL-001); the raw JSON keeps the profile items and
            // the inventory advisories.
            let fingerprint = if inv.qualification_fingerprint.is_empty() {
                "no qualification fingerprint".to_owned()
            } else {
                format!(
                    "qualification fingerprint {} ({} profile items)",
                    inv.qualification_fingerprint,
                    inv.qualification_profile.len()
                )
            };
            let observed = format!(
                "{} / {}, {} CPUs, {} NICs, kvm={}, {fingerprint}",
                inv.os,
                inv.kernel,
                inv.cpus,
                inv.nics.len(),
                inv.kvm
            );
            if inv.kvm && !inv.nics.is_empty() {
                StepRun::pass(observed, raw)
            } else {
                StepRun::fail(observed, raw)
            }
        }
        ApiCheck::VersionsCompatible => {
            let (v, raw) = get::<VersionsReport>(api, paths::VERSIONS).await?;
            if v.inventory.is_empty() {
                return Ok(StepRun::fail("version inventory is empty", raw));
            }
            let bad: Vec<String> = v
                .inventory
                .iter()
                .filter(|e| e.compatible != Some(true))
                .map(|e| {
                    format!(
                        "{} {} (compatible={:?})",
                        e.component,
                        e.installed.as_deref().unwrap_or("?"),
                        e.compatible
                    )
                })
                .collect();
            if bad.is_empty() {
                StepRun::pass(format!("{} components compatible", v.inventory.len()), raw)
            } else {
                StepRun::fail(
                    format!("not established compatible: {}", bad.join("; ")),
                    raw,
                )
            }
        }
        ApiCheck::AdvisoriesClear => {
            let (list, raw) = get::<AdvisoryList>(api, paths::ADVISORIES).await?;
            if list.fetched_at.is_none() {
                return Ok(StepRun::blocked(
                    "advisories were never fetched; no assessment evidence",
                    raw,
                ));
            }
            let blocking: Vec<&str> = list
                .advisories
                .iter()
                .filter(|a| advisory_blocks(a))
                .map(|a| a.id.as_str())
                .collect();
            if blocking.is_empty() {
                StepRun::pass(
                    format!("{} advisories, none blocking", list.advisories.len()),
                    raw,
                )
            } else {
                StepRun::fail(format!("blocking advisories: {}", blocking.join(", ")), raw)
            }
        }
        ApiCheck::UpdatesCheckedWithin { hours } => {
            let (u, raw) = get::<UpdatesReport>(api, paths::UPDATES).await?;
            let now = UtcTimestamp::now();
            match u.checked_at {
                None => StepRun::fail("updates were never checked", raw),
                Some(t) => {
                    let age_ms = now.as_millis().saturating_sub(t.as_millis());
                    let limit_ms = i64::try_from(*hours)
                        .unwrap_or(i64::MAX / 3_600_000)
                        .saturating_mul(3_600_000);
                    let observed = format!("last check {} s ago", age_ms / 1000);
                    if age_ms <= limit_ms {
                        StepRun::pass(observed, raw)
                    } else {
                        StepRun::fail(observed, raw)
                    }
                }
            }
        }
        ApiCheck::FailurePolicyRecorded => {
            let (f, raw) = get::<FailureStatus>(api, paths::FAILURE).await?;
            StepRun::pass(
                format!(
                    "failure policy {}; active failure: {}",
                    serde_json::to_value(f.policy)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    f.active.is_some()
                ),
                raw,
            )
        }
        ApiCheck::CaIdentityRecorded => {
            let (ca, raw) = get::<CaStatus>(api, paths::CA).await?;
            match active_fingerprint(&ca) {
                Ok(fp) => {
                    ctx.ca_fingerprint = Some(fp.clone());
                    StepRun::pass(format!("active CA SHA-256 {fp}"), raw)
                }
                Err(e) => StepRun::fail(e, raw),
            }
        }
        ApiCheck::CaFingerprintUnchanged => {
            let Some(before) = ctx.ca_fingerprint.clone() else {
                return Ok(StepRun::blocked(
                    "no fingerprint was recorded earlier in this test",
                    Value::Null,
                ));
            };
            let (ca, raw) = get::<CaStatus>(api, paths::CA).await?;
            match active_fingerprint(&ca) {
                Ok(fp) if fp == before => {
                    StepRun::pass(format!("fingerprint unchanged: {fp}"), raw)
                }
                Ok(fp) => StepRun::fail(format!("fingerprint changed from {before} to {fp}"), raw),
                Err(e) => StepRun::fail(e, raw),
            }
        }
        ApiCheck::AvLimitsVerified => {
            let (l, raw) = get::<AvLimitsReport>(api, paths::AV_LIMITS).await?;
            match (&l.effective, l.verified_at) {
                (Some(eff), Some(_)) if l.mismatches.is_empty() && *eff == l.configured => {
                    StepRun::pass(
                        "effective scanner limits verified and equal to configured",
                        raw,
                    )
                }
                (None, _) | (_, None) => {
                    StepRun::fail("effective scanner limits not verified", raw)
                }
                _ => StepRun::fail(
                    format!("limit mismatches: {}", l.mismatches.join("; ")),
                    raw,
                ),
            }
        }
        ApiCheck::OperationsRecorded => {
            let (ops, raw) = get::<OperationList>(api, paths::OPERATIONS).await?;
            let failed = ops
                .operations
                .iter()
                .filter(|o| o.state.is_failure())
                .count();
            let running = ops
                .operations
                .iter()
                .filter(|o| !o.state.is_terminal())
                .count();
            StepRun::pass(
                format!(
                    "{} operations ({running} active, {failed} failed)",
                    ops.operations.len()
                ),
                raw,
            )
        }
        ApiCheck::AttentionRecorded => {
            let (a, raw) = get::<AttentionList>(api, paths::ATTENTION).await?;
            StepRun::pass(
                format!("{} unacknowledged attention items", a.items.len()),
                raw,
            )
        }
        ApiCheck::DraftRejectsDuplicateWanLan => draft_rejects_duplicate(api).await?,
    })
}

fn active_fingerprint(ca: &CaStatus) -> Result<String, String> {
    let active: Vec<_> = ca
        .generations
        .iter()
        .filter(|g| g.state == CaGenerationState::Active)
        .collect();
    match active.as_slice() {
        [g] if g.fp_sha256.len() >= 64 => Ok(g.fp_sha256.clone()),
        [g] => Err(format!(
            "active CA fingerprint {:?} is not a SHA-256 fingerprint",
            g.fp_sha256
        )),
        [] => Err("no active CA generation".into()),
        many => Err(format!("{} active CA generations", many.len())),
    }
}

async fn wait_for_state(
    api: &dyn ApiTransport,
    states: &[AppState],
    within_secs: u64,
    poll: Duration,
) -> StepRun {
    let start = Instant::now();
    let deadline = Duration::from_secs(within_secs);
    let mut samples = Vec::new();
    loop {
        let elapsed = start.elapsed();
        match get::<StateSnapshot>(api, paths::STATE).await {
            Ok((s, _)) => {
                samples.push(
                    json!({ "t_ms": elapsed.as_millis() as u64, "state": state_name(s.state) }),
                );
                if states.contains(&s.state) {
                    return StepRun::pass(
                        format!(
                            "state {} reached after {:.1} s",
                            state_name(s.state),
                            elapsed.as_secs_f64()
                        ),
                        json!({ "samples": samples }),
                    );
                }
            }
            Err(e) => {
                samples.push(json!({ "t_ms": elapsed.as_millis() as u64, "error": e.message() }))
            }
        }
        if start.elapsed() >= deadline {
            let wanted: Vec<String> = states.iter().map(|s| state_name(*s)).collect();
            return StepRun::fail(
                format!(
                    "state {} not reached within {within_secs} s",
                    wanted.join("|")
                ),
                json!({ "samples": samples }),
            );
        }
        tokio::time::sleep(poll).await;
    }
}

async fn draft_rejects_duplicate(api: &dyn ApiTransport) -> Result<StepRun, CallError> {
    let (view, cfg_raw) = get::<ConfigView>(api, paths::CONFIG).await?;
    let Some(wan) = view.config.interfaces.wan.clone() else {
        return Ok(StepRun::blocked(
            "the applied configuration has no WAN interface assigned",
            json!({ "config": cfg_raw }),
        ));
    };
    let mut config = view.config.clone();
    config.interfaces.lan = Some(wan);
    let create = CreateDraft {
        base: view.revision,
        config: Some(config),
        secrets: BTreeMap::new(),
    };
    let create_body = serde_json::to_value(&create).unwrap_or(Value::Null);
    let (draft, draft_raw) =
        match call::<DraftView>(api, "POST", paths::CONFIG_DRAFTS, Some(&create_body)).await {
            Ok(d) => d,
            // A validation rejection already at draft creation is the expected
            // observation (the controller refuses the duplicate assignment).
            Err(CallError::Status {
                status: 400 | 422,
                raw,
                ..
            }) => {
                return Ok(StepRun::pass(
                    "the draft was rejected at creation",
                    json!({ "draft": raw }),
                ));
            }
            Err(e) => return Err(e),
        };
    let id = serde_json::to_value(draft.id)
        .map(|v| v.to_string())
        .unwrap_or_default();
    let validate_path = paths::CONFIG_DRAFT_VALIDATE.replace("{id}", &id);
    let validation = call::<ValidationReport>(api, "POST", &validate_path, None).await;
    let discard_path = paths::CONFIG_DRAFT_DISCARD.replace("{id}", &id);
    let discard = api
        .request("POST", &format!("{API_PREFIX}{discard_path}"), None)
        .await;
    let discard_raw = match &discard {
        Ok(r) => json!({ "status": r.status }),
        Err(e) => json!({ "error": e.to_string() }),
    };
    let (report, report_raw) = match validation {
        Ok(v) => v,
        Err(e) => {
            let mut run = e.into_run();
            run.raw = json!({ "draft": draft_raw, "validate": run.raw, "discard": discard_raw });
            return Ok(run);
        }
    };
    let raw = json!({ "draft": draft_raw, "validate": report_raw, "discard": discard_raw });
    if !report.valid && !report.issues.is_empty() {
        Ok(StepRun::pass(
            format!("draft rejected with {} issue(s)", report.issues.len()),
            raw,
        ))
    } else {
        Ok(StepRun::fail(
            "a draft assigning the WAN NIC to the LAN role was accepted as valid",
            raw,
        ))
    }
}
