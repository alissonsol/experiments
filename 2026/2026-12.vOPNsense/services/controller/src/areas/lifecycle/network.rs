//! Requirements: NET-001, NET-002, NET-009, NET-010, DEV-006, FAIL-004, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ac1564-2562-471f-a4fe-e812e46766e3
//!
//! Host network endpoints (design 12): `GET /network/interfaces`,
//! `GET /network/mgmt-proposal`, `GET /network/host-captures` and
//! `POST /network/deactivate-restore`, plus the host capture taken before
//! activation and before every host network change.
//!
//! Deactivate-and-restore (typed phrase `DEACTIVATE`) is an operation:
//! stop the VM, deactivate the fallback (idempotent), then the
//! restore plan of `vop-network` (vOPNsense nft tables removed, captured
//! configuration restored, sysctls restored, autostart disabled), each
//! privileged step authorized by the requesting operator. The VM, its
//! disks, the cache, telemetry and the revisions are kept.

use super::support::{self, invalid_state, step};
use super::{recovery, vm};
use crate::api::{self, extract::Json as JsonBody, extract::Operator};
use crate::app::AppState;
use crate::confirm;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::{OpSpec, StepError};
use axum::Json;
use axum::extract::State;
use axum::response::Response;
use std::collections::BTreeMap;
use std::time::Duration;
use vop_contracts::api::{
    DeactivateRestoreRequest, HostCapture, HostCaptureList, InterfaceList, InterfaceStatus,
    MgmtProposal,
};
use vop_contracts::errors::ApiErrorCode;
use vop_contracts::privileged::{PrivOp, PrivOutput};
use vop_domain::approval::ApprovalKind;
use vop_domain::config::DesiredConfig;
use vop_domain::ids::Actor;
use vop_domain::operation::ResourceDomain;
use vop_domain::{BitsPerSecond, Bytes};

/// Maximum age of a host NIC counter sample shown by
/// `GET /network/interfaces`; older samples are reported unavailable.
const NIC_SAMPLE_MAX_AGE: Duration = Duration::from_secs(15);

/// Host NIC metrics written by the host sampler (`vop-telemetry`) that
/// the interface list reports (MON-001).
const NIC_METRICS: [&str; 7] = [
    "nic.rx.bytes",
    "nic.tx.bytes",
    "nic.rx.packets",
    "nic.tx.packets",
    "nic.rx.rate",
    "nic.tx.rate",
    "nic.errors",
];

/// Latest host NIC counters per interface name and metric, read from the
/// telemetry store the host sampler publishes into. An unavailable store
/// or metric leaves the counters unavailable, never fails the request.
fn nic_counters(ctx: &AppState) -> BTreeMap<String, BTreeMap<&'static str, f64>> {
    let mut out: BTreeMap<String, BTreeMap<&'static str, f64>> = BTreeMap::new();
    let Ok(store) = ctx.areas.maintenance.telemetry_store(ctx) else {
        return out;
    };
    let now = ctx.clock.now();
    for name in NIC_METRICS {
        let Ok(samples) = vop_telemetry::metrics::latest(&store, name, now, NIC_SAMPLE_MAX_AGE)
        else {
            continue;
        };
        for s in samples {
            if let (Some(iface), Some(v)) = (s.labels.get("iface"), s.value) {
                out.entry(iface.clone()).or_default().insert(name, v);
            }
        }
    }
    out
}

/// A non-negative finite metric value as an integer counter.
fn counter(values: Option<&BTreeMap<&'static str, f64>>, name: &str) -> Option<u64> {
    let v = *values?.get(name)?;
    // Counters and rates are non-negative; the saturating float-to-int
    // conversion is intended.
    (v.is_finite() && v >= 0.0).then(|| v.round() as u64)
}

/// `GET /network/interfaces`: the host NICs with their roles and the
/// latest byte/packet counters, rates and errors (MON-001).
pub async fn interfaces(State(ctx): State<AppState>) -> ApiResult<Json<InterfaceList>> {
    let inv = super::host::collect_inventory(&ctx).await;
    let cfg = support::current_config(&ctx);
    let counters = nic_counters(&ctx);
    let interfaces = inv
        .nics
        .iter()
        .map(|n| {
            let c = counters.get(&n.identity.name);
            InterfaceStatus {
                name: n.identity.name.clone(),
                role: n.role.clone().unwrap_or_else(|| "unassigned".to_owned()),
                link: n.carrier,
                speed_mbps: n.speed_mbps,
                rx_bytes: counter(c, "nic.rx.bytes").map(Bytes),
                tx_bytes: counter(c, "nic.tx.bytes").map(Bytes),
                rx_packets: counter(c, "nic.rx.packets"),
                tx_packets: counter(c, "nic.tx.packets"),
                rx_rate: counter(c, "nic.rx.rate").map(BitsPerSecond),
                tx_rate: counter(c, "nic.tx.rate").map(BitsPerSecond),
                errors: counter(c, "nic.errors"),
                collected_at: inv.collected_at,
            }
        })
        .collect();
    Ok(Json(InterfaceList {
        interfaces,
        roles: cfg.map(|c| c.interfaces),
    }))
}

/// `GET /network/mgmt-proposal`: a management subnet that collides with
/// nothing on the host (NET-009).
pub async fn mgmt_proposal(State(ctx): State<AppState>) -> ApiResult<Json<MgmtProposal>> {
    let ports = ctx.areas.lifecycle.ports(&ctx);
    let discovery = ports.host.mgmt_discovery().await;
    let cfg = support::current_config(&ctx).unwrap_or_default();
    let seed = ctx
        .runtime_root()
        .map_or_else(|| b"vopnsense".to_vec(), |r| r.uuid().as_bytes().to_vec());
    Ok(Json(vop_network::mgmt::propose(&cfg, &discovery, &seed)))
}

/// `GET /network/host-captures`.
pub async fn host_captures(State(ctx): State<AppState>) -> ApiResult<Json<HostCaptureList>> {
    let p = ctx.areas.lifecycle.store(&ctx).load()?;
    Ok(Json(HostCaptureList {
        captures: p.captures,
    }))
}

/// Captures the host network configuration (approval-exempt) and records
/// it; `pre_activation` marks the capture deactivate-and-restore returns
/// to.
pub async fn capture(
    ctx: &AppState,
    reason: &str,
    pre_activation: bool,
) -> Result<HostCapture, String> {
    let root = ctx.runtime_root().ok_or("no runtime root")?;
    let now = ctx.clock.now();
    let mut summary = vop_network::capture::capture_plan(root.path(), now, reason).summary(now);
    if let PrivOutput::Captured { capture_id, .. } =
        support::priv_call(ctx, PrivOp::CaptureHostNetwork).await?
    {
        summary.id = capture_id;
    }
    ctx.areas
        .lifecycle
        .store(ctx)
        .add_capture(summary.clone(), pre_activation)
        .map_err(|e| e.message)?;
    Ok(summary)
}

/// Sysctl values recorded by a capture (empty when unreadable).
fn captured_sysctls(ctx: &AppState, capture_id: &str) -> BTreeMap<String, String> {
    let Some(root) = ctx.runtime_root() else {
        return BTreeMap::new();
    };
    let path = root
        .path()
        .join("host-capture")
        .join(capture_id)
        .join("sysctl.json");
    vop_storage::atomic::read_json(&path)
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// The restore operations of `capture_id`, in order.
pub async fn restore_ops(
    ctx: &AppState,
    cfg: &DesiredConfig,
    capture_id: &str,
) -> Result<Vec<PrivOp>, String> {
    let nics = support::host_nics(ctx, cfg).await?;
    let topo = vop_network::HostTopology::from_config(cfg, &nics)
        .and_then(|t| t.render())
        .map_err(|e| e.to_string())?;
    let plan = vop_network::capture::restore_plan(
        capture_id,
        &topo,
        &nics,
        &captured_sysctls(ctx, capture_id),
        true,
    )
    .map_err(|e| e.to_string())?;
    Ok(plan.priv_ops())
}

fn resolve_capture(ctx: &AppState, requested: Option<String>) -> Result<String, ApiFailure> {
    let p = ctx.areas.lifecycle.store(ctx).load()?;
    match requested {
        Some(id) if p.captures.iter().any(|c| c.id == id) => Ok(id),
        Some(id) => Err(crate::error::not_found(format!("capture {id}"))),
        None => p
            .activation_capture
            .or_else(|| p.captures.first().map(|c| c.id.clone()))
            .ok_or_else(|| invalid_state("no host network capture exists")),
    }
}

async fn run_restore(
    ctx: &AppState,
    actor: &Actor,
    cfg: &DesiredConfig,
    capture_id: &str,
) -> Result<(), String> {
    recovery::stop(ctx);
    // `FallbackDeactivate` is always sent: the helper answers "not active"
    // idempotently, and the recovery status cannot be trusted here because
    // stopping the VM already stopped the recovery runtime (which may have
    // been forwarding fail-open while restarting the VM).
    for op in restore_ops(ctx, cfg, capture_id).await? {
        let summary = format!("deactivate and restore: {}", op.name());
        support::priv_run(
            ctx,
            Some(actor),
            ApprovalKind::DeactivateRestore,
            op,
            &summary,
        )
        .await?;
    }
    Ok(())
}

/// `POST /network/deactivate-restore`.
pub async fn deactivate_restore(
    State(ctx): State<AppState>,
    op: Operator,
    JsonBody(req): JsonBody<DeactivateRestoreRequest>,
) -> ApiResult<Response> {
    if !confirm::matches(Some(&req.confirmation), confirm::DEACTIVATE) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!(
                "type {} to deactivate vOPNsense and restore the host network",
                confirm::DEACTIVATE
            ),
        ));
    }
    let cfg = support::applied(&ctx)
        .map(|(_, c)| c)
        .ok_or_else(|| invalid_state("vOPNsense has not been activated"))?;
    let capture_id = resolve_capture(&ctx, req.capture_id)?;
    let c = ctx.clone();
    let c2 = ctx.clone();
    let spec = OpSpec::new("network.deactivate-restore", ResourceDomain::Network)
        .by(Some(op.actor.clone()), op.origin)
        .not_cancellable()
        .step(step("stop VM", move |_| {
            let c = c.clone();
            async move {
                if let Some(uuid) = support::vm_uuid(&c)
                    && c.ports
                        .hypervisor
                        .domain_state(uuid)
                        .await
                        .is_ok_and(|s| s.is_active())
                {
                    vm::stop_vm(&c, uuid).await.map_err(StepError::new)?;
                }
                Ok(())
            }
        }))
        .step(step("restore host network", move |cx| {
            let c = c2.clone();
            let cfg = cfg.clone();
            let capture_id = capture_id.clone();
            async move {
                let actor = support::actor_of(&cx)?;
                run_restore(&c, &actor, &cfg, &capture_id)
                    .await
                    .map_err(StepError::new)?;
                c.areas
                    .lifecycle
                    .store(&c)
                    .update(|p| p.activated = false)
                    .map_err(|e| StepError::new(e.message))?;
                c.setup.write().activated = false;
                c.state.set_operator_stopped(Some(
                    "vOPNsense was deactivated and the host network restored".into(),
                ));
                cx.report(format!("restored capture {capture_id}"));
                Ok(())
            }
        }));
    Ok(api::accepted(ctx.ops.submit(spec)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes;

    #[tokio::test]
    async fn read_endpoints() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let _f = fakes::install(&ctx).await.expect("fakes");
        let Json(l) = interfaces(State(ctx.clone())).await.expect("ifaces");
        assert_eq!(l.interfaces.len(), 2);
        assert!(l.roles.is_none());
        assert!(l.interfaces.iter().all(|i| i.rx_packets.is_none()));
        let Json(p) = mgmt_proposal(State(ctx.clone())).await.expect("mgmt");
        assert!(p.proposal.is_some(), "{p:?}");
        let Json(c) = host_captures(State(ctx.clone())).await.expect("captures");
        assert!(c.captures.is_empty());
        assert!(
            capture(&ctx, "test", true).await.is_err(),
            "no runtime root"
        );
        assert!(resolve_capture(&ctx, None).is_err());
        assert!(resolve_capture(&ctx, Some("cap-x".into())).is_err());
        assert!(captured_sysctls(&ctx, "cap-x").is_empty());
        let op = Operator {
            actor: crate::testkit::operator(),
            via: crate::auth::Via::Socket,
            origin: crate::ops::Origin::Gui,
        };
        let bad = DeactivateRestoreRequest {
            capture_id: None,
            confirmation: "deactivate".into(),
        };
        assert!(
            deactivate_restore(State(ctx.clone()), op.clone(), JsonBody(bad))
                .await
                .is_err()
        );
        let ok = DeactivateRestoreRequest {
            capture_id: None,
            confirmation: "DEACTIVATE".into(),
        };
        assert!(
            deactivate_restore(State(ctx.clone()), op, JsonBody(ok))
                .await
                .is_err(),
            "not activated"
        );
    }

    #[tokio::test]
    async fn interfaces_report_latest_host_counters() {
        use vop_domain::events::{MetricSample, MetricUnit};
        use vop_telemetry::{IngestRecord, TelemetryRecord};
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let _f = fakes::install(&ctx).await.expect("fakes");
        let now = ctx.clock.now();
        let name = fakes::inventory_nics()[0].identity.name.clone();
        let rec = |metric: &str, value: Option<f64>| {
            let mut labels = BTreeMap::from([("host".to_owned(), "host".to_owned())]);
            labels.insert("iface".into(), name.clone());
            IngestRecord {
                record: TelemetryRecord::Metric(MetricSample {
                    name: metric.into(),
                    ts: now,
                    value,
                    unit: MetricUnit::Count,
                    interval_ms: 1000,
                    labels,
                }),
                ingest_ts: now,
            }
        };
        let store = ctx.areas.maintenance.telemetry_store(&ctx).expect("store");
        store
            .write_batch(&[
                rec("nic.rx.bytes", Some(1000.0)),
                rec("nic.tx.bytes", Some(2000.0)),
                rec("nic.rx.packets", Some(10.0)),
                rec("nic.tx.packets", Some(20.0)),
                rec("nic.rx.rate", Some(8000.4)),
                rec("nic.tx.rate", Some(-1.0)),
                rec("nic.errors", None),
            ])
            .expect("write");
        let Json(l) = interfaces(State(ctx.clone())).await.expect("ifaces");
        let i = l.interfaces.iter().find(|i| i.name == name).expect("nic");
        assert_eq!(i.rx_bytes, Some(Bytes(1000)));
        assert_eq!(i.tx_bytes, Some(Bytes(2000)));
        assert_eq!(i.rx_packets, Some(10));
        assert_eq!(i.tx_packets, Some(20));
        assert_eq!(i.rx_rate, Some(BitsPerSecond(8000)));
        assert_eq!(i.tx_rate, None, "negative values are unavailable");
        assert_eq!(i.errors, None, "unavailable sample");
        let other = l
            .interfaces
            .iter()
            .find(|i| i.name != name)
            .expect("second nic");
        assert_eq!(other.rx_packets, None);
    }
}
