//! Requirements: PRX-003, PRX-006, PRX-007, PRX-008, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f0f801-18be-46e8-809e-4a53cd274d1b
//!
//! Clients, enrollment and the controlled trust probe (design 15.3-15.5):
//!
//! * `POST /clients` authorizes a binding (reserved IPv4 + MAC on a
//!   network, optional DUID); an enrolling client becomes
//!   `authorized_unverified`, a non-enrolling one `direct`;
//! * `probe-arm` arms the probe for that client only (128-bit nonce,
//!   `vop_probe_clients` narrowed to its addresses); `verify-code` checks
//!   the operator-typed code against the completed probe record and sets
//!   the client `active` (D14);
//! * `de-enroll` / `disable` remove the client from interception at once
//!   and kill the states of its addresses; `enable` re-authorizes it. A
//!   de-enrolled client is always kept, as `direct` with its reason and
//!   binding (design 15.4), whatever `keep_as_direct` says;
//! * the classification tables `vop_enrolled4/6` are recomputed from the
//!   bindings and the guest's leases and NDP entries and pushed with
//!   `kill_removed_states`. While recovery owns the tables (an active
//!   failure policy or a recovery in progress) pushes are held back and
//!   resumed once recovery hands them back. While interception is stopped
//!   after a CA compromise under fail-open, the tables are pushed empty
//!   (enrolled clients routed directly);
//! * TLS trust failures of enrolled clients (PRX-007) arrive as access-log
//!   transactions with `ERR_SECURE_ACCEPT_FAIL` on the event bus, or as
//!   observations queued by stream ingestion (access log and `cache.log`),
//!   and flag the client `trust_failed` with an alarm after the threshold.

use super::{
    applied_config, applied_or_default, conflict, invalid_state, step, store, unavailable,
};
use crate::api::{
    accepted,
    extract::Operator,
    extract::{Json, Path},
};
use crate::app::AppState;
use crate::error::{ApiFailure, ApiResult, bad_request, not_found};
use crate::ops::{OpSpec, StepError};
use axum::extract::State;
use axum::response::Response;
use ipnet::IpNet;
use reqwest::Method;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use vop_contracts::api::{
    AuthorizeClientRequest, ClientList, ClientView, DeEnrollRequest, VerifyCodeRequest,
};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::guest::{Leases, PfKillStates, PfKillStatesResult, paths as gpaths};
use vop_contracts::probe::ProbeCompleted;
use vop_domain::UtcTimestamp;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::config::DesiredConfig;
use vop_domain::enrollment::{
    Client, ClientBinding, ClientKind, ClientStatus, DirectReason, TableMembership,
};
use vop_domain::events::{ChangeKind, ClientEvent, DomainEvent};
use vop_domain::ids::ClientId;
use vop_domain::operation::ResourceDomain;
use vop_domain::policy::FailurePolicy;
use vop_domain::security::Component;
use vop_proxy::ProxyError;
use vop_proxy::classification::{Classifier, managed_networks, newly_enrolled};
use vop_proxy::enrollment::{
    EnrollmentAction, EnrollmentEvent, TrustFailureDetector, TrustFailureObservation, transition,
};
use vop_proxy::probe::{ArmedProbe, find_completed, probe_table};
use vop_proxy::sys::random::SystemRandom;
use vop_recovery::EnrolledSet;

/// Completed probe records kept for verification.
pub const COMPLETED_KEPT: usize = 1024;
/// Queued trust-failure observations (oldest dropped beyond this).
pub const TRUST_QUEUE_MAX: usize = 4096;
/// Squid error code of a failed client-side TLS accept.
pub const SECURE_ACCEPT_FAIL: &str = "ERR_SECURE_ACCEPT_FAIL";
/// Longest display name.
pub const MAX_NAME_LEN: usize = 64;

/// Enrollment runtime state.
#[derive(Debug, Default)]
pub struct EnrollState {
    /// Armed probes by client.
    pub armed: BTreeMap<ClientId, ArmedProbe>,
    /// Completed probe records (newest last).
    pub completed: Vec<ProbeCompleted>,
    /// Address observations.
    pub classifier: Classifier,
    /// Last computed membership.
    pub membership: TableMembership,
    /// Entries of `vop_enrolled4/6` last pushed to the guest.
    pub pushed: Option<(Vec<IpNet>, Vec<IpNet>)>,
    /// The enrolled tables must be pushed again.
    pub tables_dirty: bool,
    /// Pushes are held back because recovery owns the tables.
    pub held_back: bool,
    /// `vop_probe_clients` must be pushed again.
    pub probe_table_dirty: bool,
    /// PRX-007 trust failure counting.
    pub trust: TrustFailureDetector,
    /// Trust failures queued by stream ingestion, processed by the
    /// background loop.
    pub trust_queue: Vec<TrustFailureObservation>,
    /// Link-layer classification push state (design 15.3).
    pub link_layer: super::link_layer::LinkLayerSync,
    /// The classifier holds guest observations of this process (leases
    /// read or NDP entries ingested): only then is the enrolled set
    /// forwarded to recovery. A classification without observations is
    /// empty and would replace the set recovery got from the previous
    /// controller run (the guest's persisted tables) with nothing.
    pub grounded: bool,
}

impl EnrollState {
    /// Records a completed probe (bounded history).
    pub fn record_completed(&mut self, p: ProbeCompleted) {
        self.completed.push(p);
        if self.completed.len() > COMPLETED_KEPT {
            let excess = self.completed.len() - COMPLETED_KEPT;
            self.completed.drain(..excess);
        }
    }

    /// Queues a trust failure (bounded).
    pub fn queue_trust_failure(&mut self, obs: TrustFailureObservation) {
        self.trust_queue.push(obs);
        if self.trust_queue.len() > TRUST_QUEUE_MAX {
            let excess = self.trust_queue.len() - TRUST_QUEUE_MAX;
            self.trust_queue.drain(..excess);
        }
    }
}

/// The trust failure carried by a proxy transaction: an access-log record
/// whose error code is `ERR_SECURE_ACCEPT_FAIL`.
pub fn trust_failure_of(
    tx: &vop_domain::events::ProxyTransaction,
) -> Option<TrustFailureObservation> {
    let failed = tx
        .reason
        .as_deref()
        .is_some_and(|r| r.contains(SECURE_ACCEPT_FAIL));
    match (failed, tx.client_addr) {
        (true, Some(client)) => Some(TrustFailureObservation { client, at: tx.ts }),
        _ => None,
    }
}

fn parse_id(id: &str) -> ApiResult<ClientId> {
    id.parse()
        .map_err(|_| bad_request(format!("{id:?} is not a client identifier")))
}

fn load(ctx: &AppState, id: ClientId) -> ApiResult<store::Record> {
    store::get(&ctx.db, id)?.ok_or_else(|| not_found(format!("client {id}")))
}

fn proxy_failure(e: &ProxyError) -> ApiFailure {
    match e {
        ProxyError::InvalidTransition { .. } => invalid_state(e.to_string()),
        ProxyError::InvalidValue { .. } => {
            ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string())
        }
        ProxyError::ProbeRejected(_) => {
            ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string())
        }
        other => ApiFailure(crate::error::internal(other)),
    }
}

/// Addresses currently attributed to a client: table members it owns plus
/// fresh observations of its bound MAC on its bound network, plus the
/// configured reservations.
fn addresses_of(st: &EnrollState, client: &Client, binding: Option<&ClientBinding>) -> Vec<IpAddr> {
    let mut out: BTreeSet<IpAddr> = st
        .membership
        .owners
        .iter()
        .filter(|(_, c)| **c == client.id)
        .map(|(a, _)| *a)
        .collect();
    if let Some(b) = binding {
        out.extend(
            st.classifier
                .observations()
                .iter()
                .filter(|o| o.mac == b.mac && o.network_id == b.network_id)
                .map(|o| o.address),
        );
        out.extend(b.dhcp4_reservation.map(IpAddr::V4));
        out.extend(b.ipv6_static.map(IpAddr::V6));
    }
    out.into_iter().collect()
}

fn view(ctx: &AppState, (client, binding): store::Record) -> ClientView {
    let addresses = addresses_of(
        &ctx.areas.proxy_ca_cache.enroll.lock(),
        &client,
        binding.as_ref(),
    );
    ClientView {
        client,
        binding,
        addresses,
    }
}

fn publish(ctx: &AppState, change: ChangeKind, client: &Client) {
    ctx.bus.publish(DomainEvent::Client(ClientEvent {
        change,
        client: client.clone(),
    }));
}

/// `GET /clients`.
pub async fn list(State(ctx): State<AppState>) -> ApiResult<axum::Json<ClientList>> {
    let clients = store::list(&ctx.db)?
        .into_iter()
        .map(|r| view(&ctx, r))
        .collect();
    Ok(axum::Json(ClientList { clients }))
}

fn validate_name(name: &str) -> ApiResult<()> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > MAX_NAME_LEN || n.chars().any(char::is_control) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!("display_name must be 1-{MAX_NAME_LEN} printable characters"),
        ));
    }
    Ok(())
}

pub(super) fn validation(message: impl Into<String>) -> ApiFailure {
    ApiFailure::new(ApiErrorCode::ValidationFailed, message)
}

/// `POST /clients`: authorizes a binding (202).
pub async fn authorize(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<AuthorizeClientRequest>,
) -> ApiResult<Response> {
    let cfg = applied_config(&ctx)?;
    let row = authorized_binding(&cfg, req, ctx.clock.now())?;
    authorize_all(&ctx, op, &[row], None)
}

/// Manual and DHCP enrollment share all validation and trust transitions.
pub(super) fn authorized_binding(
    cfg: &DesiredConfig,
    req: AuthorizeClientRequest,
    now: UtcTimestamp,
) -> ApiResult<(Client, ClientBinding)> {
    validate_name(&req.display_name)?;
    let net = cfg
        .network(&req.network)
        .ok_or_else(|| validation(format!("{:?} is not a protected network", req.network)))?;
    if !req.mac.is_valid_unicast() {
        return Err(validation("the MAC must be a unicast address"));
    }
    if let Some(a) = req.dhcp4_reservation {
        let inside = net.v4.is_some_and(|n| n.contains(&a));
        if !inside || net.gw4 == Some(a) {
            return Err(validation(format!(
                "{a} is not a client address of network {}",
                net.name
            )));
        }
    } else if net.v4.is_some() && !net.managed_network {
        return Err(validation(
            "a reserved IPv4 address is required outside managed networks (design 15.3)",
        ));
    }
    if req.kind == ClientKind::ManagedNetworkMember && !net.managed_network {
        return Err(validation(format!("{} is not a managed network", net.name)));
    }
    if let Some(d) = &req.duid {
        let hex: String = d.chars().filter(|c| *c != ':').collect();
        if hex.len() < 4 || hex.len() > 260 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(validation("the DUID must be hex (colons allowed)"));
        }
    }
    let vlan_id = cfg
        .vlans
        .iter()
        .find(|v| v.net.name == req.network)
        .map(|v| v.id);
    let pending = Client {
        id: ClientId::new(),
        display_name: req.display_name.trim().to_owned(),
        kind: req.kind,
        status: ClientStatus::Pending,
        reason: Some(DirectReason::Pending),
        policy_id: None,
        ca_generation: None,
        ca_fp_sha256: None,
        last_probe_at: None,
        last_probe_result: None,
        trust_failed: false,
        created_at: now,
        updated_at: now,
    };
    let event = if req.enroll {
        EnrollmentEvent::Authorize
    } else {
        EnrollmentEvent::DeEnroll {
            reason: DirectReason::Configured {
                note: "authorized as a direct (not proxied) client".into(),
            },
        }
    };
    let t = transition(&pending, &event, now).map_err(|e| proxy_failure(&e))?;
    let binding = ClientBinding {
        client_id: pending.id,
        mac: req.mac,
        dhcp4_reservation: req.dhcp4_reservation,
        duid: req.duid,
        ipv6_static: None,
        vlan_id,
        network_id: req.network,
        verified_at: None,
        conflict: false,
    };
    Ok((t.client, binding))
}

/// Commit all bindings before publishing and schedule a single table refresh.
pub(super) fn authorize_all(
    ctx: &AppState,
    op: Operator,
    rows: &[(Client, ClientBinding)],
    leases: Option<&Leases>,
) -> ApiResult<Response> {
    store::insert_batch(&ctx.db, rows.iter().map(|(c, b)| (c, b)))?;
    if let Some(leases) = leases {
        // Newly authorized DHCPv4 clients have no DUID. Record their IPv4
        // observations now so a managed client can immediately arm a probe.
        let mut st = ctx.areas.proxy_ca_cache.enroll.lock();
        st.classifier.ingest_leases(leases, &[]);
        st.grounded = true;
    }
    for (client, _) in rows {
        publish(ctx, ChangeKind::Added, client);
    }
    let c2 = ctx.clone();
    let spec = OpSpec::new("clients.authorize", ResourceDomain::Independent)
        .step(step("Recompute the interception tables", move |cx| {
            let ctx = c2.clone();
            async move {
                let m = refresh_tables(&ctx).await?;
                cx.report(m);
                Ok(())
            }
        }))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

/// The status passed to the probe arming: a client in
/// `authorized_unverified`, or an `active` client re-verifying against
/// the `next` CA generation during a rotation (design 16.4 step 4).
fn arming_status(client: &Client, rotating_to: Option<u32>) -> ClientStatus {
    match (client.status, rotating_to) {
        (ClientStatus::Active, Some(_)) => ClientStatus::AuthorizedUnverified,
        (s, _) => s,
    }
}

/// `POST /clients/{id}/probe-arm` (202).
pub async fn probe_arm(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = parse_id(&id)?;
    let (client, binding) = load(&ctx, id)?;
    let binding = binding.ok_or_else(|| invalid_state("the client has no identity binding"))?;
    let cfg = applied_or_default(&ctx)?;
    let rotating_to = super::ca::rotation_target(&ctx);
    // The CA that will sign the probe leaf must exist.
    super::ca::generation_fp(&ctx, rotating_to)?;
    let area = &ctx.areas.proxy_ca_cache;
    let addrs = addresses_of(&area.enroll.lock(), &client, Some(&binding));
    if addrs.is_empty() {
        return Err(invalid_state(
            "no address of this client is known yet; let it obtain its lease first",
        ));
    }
    let now = ctx.clock.now();
    let (armed, body) = vop_proxy::probe::arm(
        id,
        arming_status(&client, rotating_to),
        &addrs,
        rotating_to,
        &cfg.enrollment,
        now,
        &mut SystemRandom,
    )
    .map_err(|e| proxy_failure(&e))?;
    let nonce = armed.arm_nonce.clone();
    area.enroll.lock().armed.insert(id, armed);
    let c2 = ctx.clone();
    let spec = OpSpec::new("clients.probe_arm", ResourceDomain::Independent)
        .step(step("Arm the trust probe in the guest", move |cx| {
            let ctx = c2.clone();
            let body = body.clone();
            let nonce = nonce.clone();
            async move {
                let res = async {
                    let g = ctx.ports.guest.client().map_err(ApiError::from)?;
                    g.probe_arm(&body)
                        .await
                        .map_err(|e| super::guest_failure(&e))
                }
                .await;
                if let Err(e) = res {
                    let mut st = ctx.areas.proxy_ca_cache.enroll.lock();
                    if st.armed.get(&id).is_some_and(|a| a.arm_nonce == nonce) {
                        st.armed.remove(&id);
                    }
                    return Err(StepError::from(e));
                }
                cx.report(format!(
                    "Probe armed for {} address(es). Run the browser check or desktop utility on that device.",
                    body.client_addrs.len()
                ));
                Ok(())
            }
        }))
        .by(Some(op.actor), op.origin);
    Ok(accepted(ctx.ops.submit(spec)?))
}

/// `POST /clients/{id}/verify-code`: checks the operator-typed code
/// against the completed probe (constant-time) and activates the client.
pub async fn verify_code(
    State(ctx): State<AppState>,
    _op: Operator,
    Path(id): Path<String>,
    Json(req): Json<VerifyCodeRequest>,
) -> ApiResult<axum::Json<ClientView>> {
    let id = parse_id(&id)?;
    let (client, binding) = load(&ctx, id)?;
    let area = &ctx.areas.proxy_ca_cache;
    let (armed, completed) = {
        let st = area.enroll.lock();
        let armed = st
            .armed
            .get(&id)
            .cloned()
            .ok_or_else(|| invalid_state("no probe is armed for this client"))?;
        let completed = find_completed(&st.completed, &armed).cloned();
        (armed, completed)
    };
    let now = ctx.clock.now();
    let key = area
        .probe_key()
        .ok_or_else(|| unavailable("the probe key is not available"))?;
    let (generation, fp) = super::ca::generation_fp(&ctx, armed.ca_generation)?;
    let outcome = match completed {
        Some(c) => vop_proxy::probe::verify(&armed, &c, &key, &fp, &req.code, now),
        None if armed.is_expired(now) => Err(ProxyError::ProbeRejected(
            vop_proxy::ProbeRejection::Expired,
        )),
        None => {
            return Err(conflict(
                "Waiting for the probe result. Retry the code in a few seconds. If there is no code, run the browser check or desktop utility on the device.",
            ));
        }
    };
    let (event, rejection) = match outcome {
        Ok(v) => (v.event(generation), None),
        Err(ProxyError::ProbeRejected(r)) => (
            EnrollmentEvent::ProbeFailed {
                result: r.probe_result(),
            },
            Some(r),
        ),
        Err(e) => return Err(proxy_failure(&e)),
    };
    // A re-verification during a rotation leaves an active client active.
    let t = match (&event, client.status) {
        (EnrollmentEvent::ProbeFailed { .. }, ClientStatus::Active) => {
            vop_proxy::enrollment::Transition {
                client: client.clone(),
                actions: vec![EnrollmentAction::DisarmProbe],
            }
        }
        _ => transition(&client, &event, now).map_err(|e| proxy_failure(&e))?,
    };
    store::update(&ctx.db, &t.client)?;
    publish(&ctx, ChangeKind::Updated, &t.client);
    {
        let mut st = area.enroll.lock();
        st.armed.remove(&id);
        st.probe_table_dirty = true;
        if rejection.is_none() {
            st.trust.reset(id);
        }
    }
    if let Some(r) = rejection {
        spawn_refresh(&ctx);
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!("probe verification failed: {r}; arm the probe again"),
        ));
    }
    super::ca::record_rotation_probe(&ctx, id, generation, now);
    if t.actions.contains(&EnrollmentAction::RefreshTables) || client.status != ClientStatus::Active
    {
        spawn_refresh(&ctx);
    }
    Ok(axum::Json(view(&ctx, (t.client, binding))))
}

/// Recomputes and pushes the tables in the background (system operation).
fn spawn_refresh(ctx: &AppState) {
    let c2 = ctx.clone();
    let spec = OpSpec::new("clients.refresh_tables", ResourceDomain::Independent).step(step(
        "Push the interception and probe tables",
        move |cx| {
            let ctx = c2.clone();
            async move {
                let m = refresh_tables(&ctx).await?;
                push_probe_table(&ctx).await?;
                cx.report(m);
                Ok(())
            }
        },
    ));
    if let Err(e) = ctx.ops.submit(spec) {
        tracing::warn!(error = %e, "table refresh not scheduled");
        ctx.areas.proxy_ca_cache.enroll.lock().tables_dirty = true;
    }
}

fn direct_reason(text: &str) -> DirectReason {
    match text
        .trim()
        .to_ascii_lowercase()
        .replace([' ', '-'], "_")
        .as_str()
    {
        "opted_out" | "optedout" => DirectReason::OptedOut,
        "incompatible" => DirectReason::Incompatible,
        _ => DirectReason::Configured {
            note: text.trim().to_owned(),
        },
    }
}

/// Applies a teardown or re-authorization event and submits its side
/// effects as an operation.
fn change_status(
    ctx: &AppState,
    op: Operator,
    id: ClientId,
    event: EnrollmentEvent,
    kind: &str,
) -> ApiResult<Response> {
    let (client, binding) = load(ctx, id)?;
    let now = ctx.clock.now();
    let t = transition(&client, &event, now).map_err(|e| proxy_failure(&e))?;
    let addrs = addresses_of(
        &ctx.areas.proxy_ca_cache.enroll.lock(),
        &client,
        binding.as_ref(),
    );
    store::update(&ctx.db, &t.client)?;
    publish(ctx, ChangeKind::Updated, &t.client);
    let mut spec = OpSpec::new(kind, ResourceDomain::Independent).by(Some(op.actor), op.origin);
    let c2 = ctx.clone();
    spec = spec.step(step(
        "Recompute and push the interception tables",
        move |cx| {
            let ctx = c2.clone();
            async move {
                let m = refresh_tables(&ctx).await?;
                cx.report(m);
                Ok(())
            }
        },
    ));
    if t.actions.contains(&EnrollmentAction::DisarmProbe) {
        ctx.areas.proxy_ca_cache.enroll.lock().armed.remove(&id);
        let c2 = ctx.clone();
        spec = spec.step(step("Disarm the trust probe", move |_cx| {
            let ctx = c2.clone();
            async move { push_probe_table(&ctx).await.map_err(StepError::from) }
        }));
    }
    if t.actions.contains(&EnrollmentAction::KillSessions) {
        let c2 = ctx.clone();
        spec = spec.step(step(
            "Kill the client's proxy sessions and states",
            move |cx| {
                let ctx = c2.clone();
                let addrs = addrs.clone();
                async move {
                    let m = kill_states(&ctx, &addrs).await?;
                    cx.report(m);
                    Ok(())
                }
            },
        ));
    }
    for a in &t.actions {
        if let EnrollmentAction::Note { text } = a {
            tracing::info!(client = %id, note = %text, "client status changed");
        }
    }
    ctx.areas.proxy_ca_cache.enroll.lock().trust.reset(id);
    Ok(accepted(ctx.ops.submit(spec)?))
}

/// `POST /clients/{id}/de-enroll` (202).
pub async fn de_enroll(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<String>,
    Json(req): Json<DeEnrollRequest>,
) -> ApiResult<Response> {
    let id = parse_id(&id)?;
    if req.reason.trim().is_empty() || req.reason.chars().any(char::is_control) {
        return Err(validation("a de-enrollment reason is required"));
    }
    let event = EnrollmentEvent::DeEnroll {
        reason: direct_reason(&req.reason),
    };
    if !req.keep_as_direct {
        // The record is kept anyway: its reason and history stay visible
        // and the reservation remains a known direct client.
        tracing::info!(client = %id, "de-enrolled; the record is kept as direct");
    }
    change_status(&ctx, op, id, event, "clients.de_enroll")
}

/// `POST /clients/{id}/disable` (202).
pub async fn disable(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = parse_id(&id)?;
    let event = EnrollmentEvent::Disable {
        reason: Some(DirectReason::Configured {
            note: "disabled by the operator".into(),
        }),
    };
    change_status(&ctx, op, id, event, "clients.disable")
}

/// `POST /clients/{id}/enable` (202): re-authorizes a disabled or direct
/// client; it must pass the trust probe again.
pub async fn enable(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let id = parse_id(&id)?;
    change_status(&ctx, op, id, EnrollmentEvent::Authorize, "clients.enable")
}

/// True while recovery owns `vop_enrolled4/6` (fail-open clears them,
/// fail-closed relies on them): recovery's own ownership flag (set
/// synchronously by its guest port before it writes a table, see
/// [`crate::areas::lifecycle::Lifecycle::claim_enrolled_tables`]), an
/// active failure policy or a recovery in progress.
pub fn recovery_owns_tables(ctx: &AppState) -> bool {
    if ctx.areas.lifecycle.owns_enrolled_tables() {
        return true;
    }
    let i = ctx.state.inputs();
    i.failure.is_some() || i.recovering.is_some()
}

/// The recovery view of the enrolled tables `enrolled4` / `enrolled6`
/// (what the proxy area would push: recovery restores exactly these
/// when an inspection outage ends).
pub fn enrolled_set(
    enrolled4: &vop_contracts::guest::AliasUpdate,
    enrolled6: &vop_contracts::guest::AliasUpdate,
) -> EnrolledSet {
    let v4 = enrolled4
        .entries
        .iter()
        .chain(&enrolled6.entries)
        .filter_map(|n| match n {
            IpNet::V4(n) => Some(*n),
            IpNet::V6(_) => None,
        })
        .collect();
    let v6 = enrolled4
        .entries
        .iter()
        .chain(&enrolled6.entries)
        .filter_map(|n| match n {
            IpNet::V6(n) => Some(*n),
            IpNet::V4(_) => None,
        })
        .collect();
    EnrolledSet { v4, v6 }
}

/// Recomputes the classification and pushes `vop_enrolled4/6` when they
/// changed (or a previous push is outstanding), with the link-layer
/// classification of the enrolled MACs (removals before, additions after
/// the tables; [`super::link_layer`]). A required withdrawal that does not
/// reach the guest is retried once; the table push then waits for it
/// (next refresh), at most [`super::link_layer::WITHDRAWAL_HOLD_LIMIT`]
/// times in a row, so a client being withdrawn keeps its addresses in the
/// tables while its MAC may still be tagged. Returns a status line.
///
/// The whole refresh (both link-layer pushes and the address tables) runs
/// under [`crate::areas::lifecycle::Lifecycle::enrolled_tables_writer`],
/// which recovery's guest port holds while it claims and writes a
/// recovery table: a full link-layer policy computed before recovery
/// claimed the tables never reaches the guest after recovery's fail-open
/// withdrawal (FAIL-004).
pub async fn refresh_tables(ctx: &AppState) -> Result<String, ApiError> {
    use super::link_layer::{Phase, hold_tables, sync};
    let writer = ctx.areas.lifecycle.enrolled_tables_writer().await;
    let mut before = sync(ctx, Phase::BeforeTables).await?;
    if before.withdrawal_pending() {
        before = sync(ctx, Phase::BeforeTables).await?;
    }
    if hold_tables(ctx, before.withdrawal_pending()) {
        ctx.areas.proxy_ca_cache.enroll.lock().tables_dirty = true;
        return Ok(format!(
            "interception tables held back until the guest applies the link-layer withdrawal; {}",
            before.line
        ));
    }
    let tables = refresh_address_tables(ctx, &writer).await?;
    let after = sync(ctx, Phase::AfterTables).await?;
    drop(writer);
    let ll = if after.line.ends_with("unchanged") {
        before.line
    } else {
        after.line
    };
    Ok(format!("{tables}; {ll}"))
}

/// The current classification as table updates.
struct Classified {
    enrolled4: vop_contracts::guest::AliasUpdate,
    enrolled6: vop_contracts::guest::AliasUpdate,
    /// Interception is stopped under fail-open: the tables are empty.
    direct_routed: bool,
    /// The set is known: the classifier holds guest observations
    /// ([`EnrollState::grounded`]), or no client is eligible for the
    /// tables at all.
    known: bool,
}

/// Classifies the bound clients against the observations (raising the
/// classification alarms and updating the binding flags).
fn classify_tables(ctx: &AppState) -> Result<Classified, ApiError> {
    let cfg = applied_or_default(ctx).map_err(|f| f.0)?;
    let records = store::list(&ctx.db)?;
    let pairs: Vec<(Client, ClientBinding)> = records
        .into_iter()
        .filter_map(|(c, b)| b.map(|b| (c, b)))
        .collect();
    let managed = managed_networks(&cfg);
    let now = ctx.clock.now();
    let area = &ctx.areas.proxy_ca_cache;
    let (classification, grounded) = {
        let mut st = area.enroll.lock();
        let c = st
            .classifier
            .classify(&pairs, &managed, &cfg.enrollment, now);
        st.membership = c.membership.clone();
        (c, st.grounded)
    };
    let known = grounded || !pairs.iter().any(|(c, _)| c.is_table_eligible());
    for a in &classification.alarms {
        let alarm = a.to_alarm(now);
        let msg = match &alarm.remediation {
            Some(r) => format!("{} {r}", alarm.message),
            None => alarm.message.clone(),
        };
        ctx.state
            .raise_alarm(&alarm.code, alarm.severity, alarm.component, &msg);
    }
    update_binding_flags(ctx, &pairs, &classification.membership, now)?;
    let mut enrolled4 = classification.enrolled4;
    let mut enrolled6 = classification.enrolled6;
    let direct_routed = area.ca.interception_stopped() == Some(FailurePolicy::FailOpen);
    if direct_routed {
        enrolled4.entries.clear();
        enrolled6.entries.clear();
    }
    Ok(Classified {
        enrolled4,
        enrolled6,
        direct_routed,
        known,
    })
}

/// Bound of the one-shot lease read of [`enrolled_now`].
pub const LEASES_AT_START: std::time::Duration = std::time::Duration::from_secs(5);

/// The enrolled set of the current classification, for a recovery runtime
/// that starts before the proxy area forwarded a set (and none was
/// persisted by a previous controller run): reads the guest's leases once
/// (bounded by [`LEASES_AT_START`]) and classifies. `None` while the set
/// is not known (clients eligible for the tables, but no guest
/// observations: guest not reachable).
pub async fn enrolled_now(ctx: &AppState) -> Option<EnrolledSet> {
    if tokio::time::timeout(LEASES_AT_START, ingest_guest_leases(ctx))
        .await
        .is_err()
    {
        tracing::debug!("guest leases not read in time at recovery start");
    }
    match classify_tables(ctx) {
        Ok(c) if c.known => Some(enrolled_set(&c.enrolled4, &c.enrolled6)),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "enrolled set not classified at recovery start");
            None
        }
    }
}

/// Reads the guest's leases into the classifier (grounds it, see
/// [`EnrollState::grounded`]); an unreachable guest is logged only.
async fn ingest_guest_leases(ctx: &AppState) {
    let Ok(guest) = ctx.ports.guest.client() else {
        return;
    };
    match guest.leases().await {
        Ok(leases) => {
            let bindings: Vec<ClientBinding> = match store::list(&ctx.db) {
                Ok(v) => v.into_iter().filter_map(|(_, b)| b).collect(),
                Err(e) => {
                    tracing::debug!(error = %e, "bindings not read for the leases");
                    return;
                }
            };
            let mut st = ctx.areas.proxy_ca_cache.enroll.lock();
            st.classifier.ingest_leases(&leases, &bindings);
            st.grounded = true;
        }
        Err(e) => tracing::debug!(error = %e, "guest leases unavailable"),
    }
}

/// Recomputes and pushes `vop_enrolled4/6` (see [`refresh_tables`]; the
/// caller holds the tables writer guard).
async fn refresh_address_tables(
    ctx: &AppState,
    _writer: &tokio::sync::MutexGuard<'_, ()>,
) -> Result<String, ApiError> {
    let area = &ctx.areas.proxy_ca_cache;
    let Classified {
        enrolled4,
        enrolled6,
        direct_routed,
        known,
    } = classify_tables(ctx)?;
    let desired = (enrolled4.entries.clone(), enrolled6.entries.clone());
    // Recovery always gets the current set (while it owns the tables
    // included) once it is known: an inspection outage blocks
    // (fail-closed) or routes (fail-open) exactly these clients and
    // restores them on exit (FAIL-003/004/005).
    if known {
        let set = enrolled_set(&enrolled4, &enrolled6);
        ctx.areas.lifecycle.enrolled_changed(ctx, set).await;
    }
    // Ownership check and push under the writer guard recovery's guest
    // port also holds, so its table writes cannot be overwritten.
    if recovery_owns_tables(ctx) {
        let mut st = area.enroll.lock();
        st.tables_dirty = true;
        st.held_back = true;
        return Ok("held back: recovery owns the enrolled tables".into());
    }
    if !known {
        // Same for the guest: its persisted tables hold the previous run's
        // membership, which an empty classification would wipe (every
        // enrolled client routed directly until the next lease read).
        area.enroll.lock().tables_dirty = true;
        return Ok(
            "deferred: no guest lease or NDP observation in this run yet (the guest keeps its tables)"
                .into(),
        );
    }
    {
        let st = area.enroll.lock();
        if !st.tables_dirty && st.pushed.as_ref() == Some(&desired) {
            return Ok("interception tables unchanged".into());
        }
    }
    let guest = match ctx.ports.guest.client() {
        Ok(g) => g,
        Err(_) => {
            area.enroll.lock().tables_dirty = true;
            return Ok("deferred: the guest is not connected".into());
        }
    };
    for u in [&enrolled4, &enrolled6] {
        if let Err(e) = guest.put_alias(u).await {
            area.enroll.lock().tables_dirty = true;
            return Err(super::guest_failure(&e));
        }
    }
    let added = {
        let mut st = area.enroll.lock();
        let added = newly_enrolled(st.pushed.as_ref(), &enrolled4, &enrolled6);
        st.pushed = Some(desired);
        st.tables_dirty = false;
        st.held_back = false;
        added
    };
    if direct_routed {
        return Ok("interception tables emptied: interception is stopped (fail-open, enrolled clients routed directly)".into());
    }
    // Connections a client opened from a not yet learned address were
    // routed directly; kill their states so the client reconnects through
    // the proxy (PRX-003, PRX-007).
    let killed = if added.is_empty() {
        String::new()
    } else {
        match kill_states(ctx, &added).await {
            Ok(m) => format!("; newly enrolled addresses: {m}"),
            Err(e) => {
                tracing::warn!(error = %e, "states of newly enrolled addresses not killed");
                format!(
                    "; states of {} newly enrolled address(es) not killed",
                    added.len()
                )
            }
        }
    };
    Ok(format!(
        "interception tables pushed ({} IPv4, {} IPv6){killed}",
        enrolled4.entries.len(),
        enrolled6.entries.len()
    ))
}

fn update_binding_flags(
    ctx: &AppState,
    pairs: &[(Client, ClientBinding)],
    m: &TableMembership,
    now: UtcTimestamp,
) -> Result<(), ApiError> {
    for (c, b) in pairs {
        let conflict = b
            .dhcp4_reservation
            .is_some_and(|a| m.conflicts.contains(&IpAddr::V4(a)));
        let owns = m.owners.values().any(|o| *o == c.id);
        let verified = if owns {
            b.verified_at.or(Some(now))
        } else {
            b.verified_at
        };
        if conflict != b.conflict || verified != b.verified_at {
            store::update_binding_flags(&ctx.db, c.id, verified, conflict)?;
        }
    }
    Ok(())
}

/// Pushes `vop_probe_clients` from the unexpired armings.
pub async fn push_probe_table(ctx: &AppState) -> Result<(), ApiError> {
    let area = &ctx.areas.proxy_ca_cache;
    let update = {
        let st = area.enroll.lock();
        let armed: Vec<ArmedProbe> = st.armed.values().cloned().collect();
        probe_table(&armed, ctx.clock.now())
    };
    let Ok(guest) = ctx.ports.guest.client() else {
        area.enroll.lock().probe_table_dirty = true;
        return Ok(());
    };
    match guest.put_alias(&update).await {
        Ok(()) => {
            area.enroll.lock().probe_table_dirty = false;
            Ok(())
        }
        Err(e) => {
            area.enroll.lock().probe_table_dirty = true;
            Err(super::guest_failure(&e))
        }
    }
}

/// Kills the pf states (and with them the intercepted Squid sessions) of
/// `addrs` through `POST /v1/pf/kill-states` (PRX-007).
pub async fn kill_states(ctx: &AppState, addrs: &[IpAddr]) -> Result<String, ApiError> {
    let set: BTreeSet<IpNet> = addrs
        .iter()
        .filter(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_multicast())
        .map(|a| IpNet::from(*a))
        .collect();
    if set.is_empty() {
        return Ok("no client address to kill states for".into());
    }
    let body = PfKillStates {
        addrs: set.into_iter().collect(),
    };
    body.validate()
        .map_err(|e| ApiError::new(ApiErrorCode::BadRequest, e.to_string()))?;
    let value = serde_json::to_value(&body).map_err(crate::error::internal)?;
    match ctx
        .ports
        .guest
        .call_json(
            Method::POST,
            gpaths::PF_KILL_STATES.trim_start_matches('/'),
            Some(&value),
        )
        .await
    {
        Ok(v) => {
            let killed = serde_json::from_value::<PfKillStatesResult>(v)
                .map(|r| r.killed)
                .unwrap_or(0);
            Ok(format!(
                "{killed} state(s) killed for {} address(es)",
                body.addrs.len()
            ))
        }
        Err(crate::guest::GuestError::NotConnected) => {
            Ok("the guest is not connected: no intercepted state exists".into())
        }
        Err(e) => Err(ApiError::from(e)),
    }
}

/// Records a TLS trust failure of an enrolled client (PRX-007): after the
/// configured threshold the client is flagged `trust_failed` (it stays
/// intercepted) and an alarm with the corrective steps is raised.
pub fn record_trust_failure(ctx: &AppState, obs: TrustFailureObservation) -> ApiResult<()> {
    let cfg = applied_or_default(ctx)?;
    let hit = {
        let mut st = ctx.areas.proxy_ca_cache.enroll.lock();
        let owners = st.membership.owners.clone();
        st.trust.record(obs, &owners, &cfg.enrollment)
    };
    let Some(id) = hit else { return Ok(()) };
    let (client, _) = load(ctx, id)?;
    let t = transition(&client, &EnrollmentEvent::TrustFailure, ctx.clock.now())
        .map_err(|e| proxy_failure(&e))?;
    store::update(&ctx.db, &t.client)?;
    publish(ctx, ChangeKind::Updated, &t.client);
    for a in t.actions {
        if let EnrollmentAction::RaiseAlarm { alarm } = a {
            let msg = match &alarm.remediation {
                Some(r) => format!("{} {r}", alarm.message),
                None => alarm.message.clone(),
            };
            ctx.state
                .raise_alarm(&alarm.code, alarm.severity, alarm.component, &msg);
        }
    }
    Ok(())
}

/// Background work: expires armed probes, ingests the guest leases,
/// recomputes and pushes the tables.
pub async fn periodic(ctx: &AppState) -> Result<(), ApiError> {
    let now = ctx.clock.now();
    let area = &ctx.areas.proxy_ca_cache;
    let expired: Vec<ClientId> = {
        let mut st = area.enroll.lock();
        let ids: Vec<ClientId> = st
            .armed
            .iter()
            .filter(|(_, a)| a.is_expired(now))
            .map(|(id, _)| *id)
            .collect();
        for id in &ids {
            st.armed.remove(id);
        }
        if !ids.is_empty() {
            st.probe_table_dirty = true;
        }
        ids
    };
    for id in expired {
        if let Some((c, _)) = store::get(&ctx.db, id)?
            && c.status == ClientStatus::AuthorizedUnverified
        {
            let t = transition(
                &c,
                &EnrollmentEvent::ProbeFailed {
                    result: vop_domain::enrollment::ProbeResult::Expired,
                },
                now,
            )
            .map_err(|e| proxy_failure(&e).0)?;
            store::update(&ctx.db, &t.client)?;
            publish(ctx, ChangeKind::Updated, &t.client);
        }
    }
    ingest_guest_leases(ctx).await;
    refresh_tables(ctx).await?;
    let queued = std::mem::take(&mut area.enroll.lock().trust_queue);
    for obs in queued {
        if let Err(e) = record_trust_failure(ctx, obs) {
            tracing::debug!(error = %e, "trust failure not recorded");
        }
    }
    if area.enroll.lock().probe_table_dirty {
        push_probe_table(ctx).await?;
    }
    Ok(())
}

/// Raises the alarm for a client whose re-verification failed during a
/// rotation (unused by the state machine; kept for operator visibility).
pub fn raise_unverified_alarm(ctx: &AppState, count: usize, generation: u32) {
    if count == 0 {
        return;
    }
    ctx.state.raise_alarm(
        "ca-rotation-unverified-clients",
        AlarmSeverity::Warning,
        Component::Enrollment,
        &format!(
            "{count} enrolled client(s) were not verified against CA generation {generation}; their intercepted connections fail until they install it (Install-vOPNsenseCA.ps1 -Action Install, then -Action Verify)"
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_and_names() {
        assert_eq!(direct_reason("opted out"), DirectReason::OptedOut);
        assert_eq!(direct_reason("Opted-Out"), DirectReason::OptedOut);
        assert_eq!(direct_reason("incompatible"), DirectReason::Incompatible);
        assert_eq!(
            direct_reason(" guest laptop "),
            DirectReason::Configured {
                note: "guest laptop".into()
            }
        );
        assert!(validate_name("ok").is_ok());
        assert!(validate_name(" ").is_err());
        assert!(validate_name("a\u{7}").is_err());
        assert!(validate_name(&"x".repeat(65)).is_err());
        assert!(parse_id("nope").is_err());
        let e = proxy_failure(&ProxyError::Template("t".into()));
        assert_eq!(e.code(), ApiErrorCode::Internal);
        let e = proxy_failure(&ProxyError::InvalidValue {
            field: "f",
            reason: "r".into(),
        });
        assert_eq!(e.code(), ApiErrorCode::ValidationFailed);
    }

    #[test]
    fn completed_history_is_bounded() {
        let mut st = EnrollState::default();
        for i in 0..(COMPLETED_KEPT + 5) {
            st.record_completed(ProbeCompleted {
                ts: UtcTimestamp(i64::try_from(i).unwrap_or(0)),
                client_ip: "192.168.1.10".parse().expect("ip"),
                client_nonce: "a".repeat(32),
                arm_nonce: "b".repeat(32),
                ca_fp: "c".repeat(64),
                code: "AAAA-BBBB".into(),
            });
        }
        assert_eq!(st.completed.len(), COMPLETED_KEPT);
        assert_eq!(st.completed[0].ts, UtcTimestamp(5));
    }

    #[tokio::test]
    async fn refresh_kills_the_direct_states_of_newly_enrolled_addresses() {
        use vop_contracts::guest::NdpObservation;
        use vop_domain::enrollment::{ClientKind, ProbeResult};
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let guest = crate::areas::lifecycle::fakes::FakeGuest::start()
            .await
            .expect("guest");
        ctx.ports.guest.set(
            reqwest::Url::parse(&guest.url()).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
        let now = ctx.clock.now();
        let c = Client {
            id: ClientId::new(),
            display_name: "laptop".into(),
            kind: ClientKind::Device,
            status: ClientStatus::Active,
            reason: None,
            policy_id: None,
            ca_generation: Some(1),
            ca_fp_sha256: None,
            last_probe_at: Some(now),
            last_probe_result: Some(ProbeResult::Verified),
            trust_failed: false,
            created_at: now,
            updated_at: now,
        };
        let mac: vop_domain::network::MacAddr = "02:00:00:00:00:01".parse().expect("mac");
        let b = ClientBinding {
            client_id: c.id,
            mac,
            dhcp4_reservation: Some("192.168.1.10".parse().expect("ip")),
            duid: None,
            ipv6_static: None,
            vlan_id: None,
            network_id: "LAN".into(),
            verified_at: Some(now),
            conflict: false,
        };
        store::insert(&ctx.db, &c, &b).expect("insert");
        let ndp = |a: &str| NdpObservation {
            network: "LAN".into(),
            address: a.parse().expect("a"),
            mac,
            seen_at: ctx.clock.now(),
        };
        ctx.areas.proxy_ca_cache.ingest_ndp(&[ndp("fd00::abcd")]);
        let m = refresh_tables(ctx).await.expect("first push");
        assert!(m.contains("pushed (0 IPv4, 1 IPv6)"), "{m}");
        // the first push of a run kills nothing
        assert!(guest.killed().is_empty());
        // a new temporary address appears: pushed, and its direct states
        // (opened before it was learned) are killed
        ctx.areas
            .proxy_ca_cache
            .ingest_ndp(&[ndp("fd00::7e3a:1:2:3")]);
        let m = refresh_tables(ctx).await.expect("second push");
        assert!(m.contains("newly enrolled addresses"), "{m}");
        let killed = guest.killed();
        assert_eq!(killed.len(), 1);
        assert_eq!(
            killed[0].addrs,
            vec!["fd00::7e3a:1:2:3/128".parse::<IpNet>().expect("net")]
        );
        assert!(guest.aliases().last().is_some_and(|a| a.entries.len() == 2));
        // Every recomputation reaches recovery (not running here: kept
        // for the next runtime).
        let fwd = ctx.areas.lifecycle.last_enrolled().expect("forwarded");
        assert!(fwd.v4.is_empty());
        assert_eq!(fwd.v6.len(), 2);
        // Recovery's guest port claimed the tables (its status not seen
        // yet): the push is held back, the set still forwarded.
        ctx.areas.lifecycle.claim_enrolled_tables();
        assert!(recovery_owns_tables(ctx));
        ctx.areas.proxy_ca_cache.ingest_ndp(&[ndp("fd00::99")]);
        let pushes = guest.aliases().len();
        let m = refresh_tables(ctx).await.expect("held back");
        assert!(m.contains("held back"), "{m}");
        assert_eq!(guest.aliases().len(), pushes);
        let fwd = ctx.areas.lifecycle.last_enrolled().expect("forwarded");
        assert_eq!(fwd.v6.len(), 3);
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().held_back);
    }

    #[tokio::test]
    async fn the_enrolled_set_is_forwarded_once_known_and_refreshes_wait_for_recovery_writes() {
        use vop_domain::enrollment::{ClientKind, ProbeResult};
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        // No client eligible for the tables: the (empty) set is known
        // without any observation.
        assert_eq!(enrolled_now(ctx).await, Some(EnrolledSet::default()));
        let now = ctx.clock.now();
        let c = Client {
            id: ClientId::new(),
            display_name: "laptop".into(),
            kind: ClientKind::Device,
            status: ClientStatus::Active,
            reason: None,
            policy_id: None,
            ca_generation: Some(1),
            ca_fp_sha256: None,
            last_probe_at: Some(now),
            last_probe_result: Some(ProbeResult::Verified),
            trust_failed: false,
            created_at: now,
            updated_at: now,
        };
        let mac: vop_domain::network::MacAddr = "02:00:00:00:00:01".parse().expect("mac");
        let ip: std::net::Ipv4Addr = "192.168.1.10".parse().expect("ip");
        let b = ClientBinding {
            client_id: c.id,
            mac,
            dhcp4_reservation: Some(ip),
            duid: None,
            ipv6_static: None,
            vlan_id: None,
            network_id: "LAN".into(),
            verified_at: Some(now),
            conflict: false,
        };
        store::insert(&ctx.db, &c, &b).expect("insert");
        // An eligible client but no guest observation (guest not
        // connected, as at a controller start into a booting VM): the
        // empty classification is not forwarded (it would replace the
        // persisted set recovery holds) and not offered at start either.
        assert_eq!(enrolled_now(ctx).await, None);
        let m = refresh_tables(ctx).await.expect("refresh");
        assert!(m.contains("deferred"), "{m}");
        assert!(
            ctx.areas.lifecycle.last_enrolled().is_none(),
            "not forwarded"
        );

        // The guest answers with the client's lease: grounded, known.
        let guest = crate::areas::lifecycle::fakes::FakeGuest::start()
            .await
            .expect("guest");
        ctx.ports.guest.set(
            reqwest::Url::parse(&guest.url()).expect("url"),
            reqwest::Client::builder().no_proxy().build().expect("http"),
        );
        guest.set_leases(vop_contracts::guest::Leases {
            collected_at: now,
            dhcp4: vec![vop_contracts::guest::Lease4 {
                network: "LAN".into(),
                mac,
                ip,
                hostname: None,
                client_id: None,
                expires_at: UtcTimestamp(now.0 + 3_600_000),
            }],
            ..vop_contracts::guest::Leases::default()
        });
        let v4: IpNet = "192.168.1.10/32".parse().expect("net");
        let set = enrolled_now(ctx).await.expect("known");
        assert_eq!(set.all(), vec![v4]);
        assert!(ctx.areas.proxy_ca_cache.enroll.lock().grounded);

        // A refresh waits for a recovery table write in progress (writer
        // guard held, tables claimed meanwhile): it then sees the claim,
        // forwards the set and neither pushes the tables nor a full
        // link-layer policy.
        let ll = guest.link_layer().len();
        let aliases = guest.aliases().len();
        let writer = ctx.areas.lifecycle.enrolled_tables_writer().await;
        let task = {
            let ctx = ctx.clone();
            tokio::spawn(async move { refresh_tables(&ctx).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!task.is_finished(), "the refresh waits for the guard");
        ctx.areas.lifecycle.claim_enrolled_tables();
        drop(writer);
        let m = task.await.expect("join").expect("refresh");
        assert!(m.contains("held back"), "{m}");
        assert_eq!(guest.aliases().len(), aliases);
        assert_eq!(guest.link_layer().len(), ll, "{:?}", guest.link_layer());
        assert_eq!(
            ctx.areas.lifecycle.last_enrolled().map(|s| s.all()),
            Some(vec![v4])
        );
        assert_eq!(
            ctx.areas
                .lifecycle
                .store(ctx)
                .load()
                .expect("load")
                .enrolled,
            Some(set),
            "persisted for the next controller start"
        );
    }

    #[test]
    fn enrolled_set_splits_the_families() {
        let t = |name: &str, e: &[&str]| vop_contracts::guest::AliasUpdate {
            name: name.into(),
            entries: e.iter().map(|x| x.parse().expect("net")).collect(),
            persist: false,
            kill_removed_states: true,
        };
        let s = enrolled_set(
            &t("vop_enrolled4", &["192.168.1.10/32", "fd00::2/128"]),
            &t("vop_enrolled6", &["fd00::1/128", "192.168.1.11/32"]),
        );
        assert_eq!(s.v4.len(), 2);
        assert_eq!(s.v6.len(), 2);
        assert_eq!(s.v4[0].to_string(), "192.168.1.10/32");
        assert_eq!(s.v6[1].to_string(), "fd00::1/128");
        let empty = enrolled_set(&t("vop_enrolled4", &[]), &t("vop_enrolled6", &[]));
        assert_eq!(empty, EnrolledSet::default());
    }
}
