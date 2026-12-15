//! Requirements: UPD-004, IMG-003, VM-005, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424c8f86-ee77-417c-9da4-28ec88e74736
//!
//! Guest firmware snapshot commit and revert, coordinated with the VM
//! lifecycle (design 22; review findings snapshot-1 and snapshot-2).
//!
//! * The domain is never started, paused or stopped behind recovery's
//!   back. libvirt commits the overlay only while the domain runs
//!   (`blockcommit --active --pivot`, host-7: the overlay is root-owned
//!   0600 while the domain is off, the controller user never touches it),
//!   so a domain the update left shut off is started through the normal
//!   lifecycle start path ([`vm::bring_up`]: boot guard, links down,
//!   recovery in boot mode, which expects that start) before the commit.
//! * The revert announces its stop (recovery stopped, the stop expected)
//!   and starts the VM again through the same lifecycle start path, so no
//!   VM failure is recorded and no automatic restart races the `define` /
//!   overlay removal.
//! * The slot tracks how far the commit got. Once `blockcommit` was issued
//!   the base image may be partly merged: the snapshot step's undo then
//!   refuses to revert (discarding the overlay would boot a mix of old and
//!   new clusters), a critical alarm asks for intervention and the overlay
//!   and saved XML are kept. After a successful pivot a cleanup failure is
//!   a warning of a committed update, not a step failure.

use crate::app::AppState;
use crate::areas::lifecycle::{recovery, support, vm};
use crate::ops::StepError;
use parking_lot::Mutex;
use std::sync::Arc;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::security::Component;
use vop_maintenance::snapshot::{self, CommitState, SnapshotPlan};
use vop_maintenance::sys::CommandRunner;

/// Alarm raised when a commit stopped after it had started.
pub const INTERVENTION_ALARM: &str = "vm-snapshot-intervention";

/// Where the guest firmware snapshot of an apply operation is.
#[derive(Debug, Clone, Default)]
pub enum SlotState {
    /// No snapshot was taken (or it is committed / reverted).
    #[default]
    Empty,
    /// Taken; the base image is the pre-update image: the undo reverts.
    Taken(SnapshotPlan),
    /// `blockcommit` was issued and did not succeed: the base may be
    /// partly merged, the undo must not revert.
    Committing(SnapshotPlan),
}

/// Shared between the snapshot step, its undo and the commit step.
pub type SnapshotSlot = Arc<Mutex<SlotState>>;

/// A new, empty slot.
pub fn new_slot() -> SnapshotSlot {
    Arc::new(Mutex::new(SlotState::Empty))
}

/// Starts the managed VM through the lifecycle start path (adopts it when
/// it already runs; recovery is (re)started either way).
async fn start_managed_vm(ctx: &AppState) -> Result<(), String> {
    let (_, cfg) = support::applied(ctx).ok_or("no configuration has been applied")?;
    vm::bring_up(ctx, &cfg).await
}

fn intervention(plan: &SnapshotPlan, e: &dyn std::fmt::Display) -> String {
    format!(
        "the commit of snapshot {name} into the base image stopped after it had started ({e}); \
         the base image may be partly merged, so the snapshot is not reverted (discarding the \
         overlay would corrupt the system disk). The VM uses the overlay chain {overlay}. \
         Intervention required: with the VM running, finish the commit with `virsh -c {uri} \
         blockcommit {domain} {disk} --active --pivot --wait`, then remove {overlay} and {xml}",
        name = plan.name,
        overlay = plan.overlay.display(),
        uri = snapshot::LIBVIRT_URI,
        domain = plan.domain,
        disk = plan.disk,
        xml = plan.saved_domain_xml.display(),
    )
}

/// Commits the snapshot held by `slot` (the "Commit the VM snapshot"
/// step); returns the progress notes. A shut-off domain is started through
/// the lifecycle first. Errors leave the slot so that the undo reverts only
/// while the base image is untouched.
pub async fn commit(
    ctx: &AppState,
    slot: &SnapshotSlot,
    runner: &dyn CommandRunner,
) -> Result<Vec<String>, StepError> {
    let plan = match &*slot.lock() {
        SlotState::Taken(p) => p.clone(),
        SlotState::Empty | SlotState::Committing(_) => return Ok(Vec::new()),
    };
    let mut notes = Vec::new();
    let active = snapshot::domain_is_active(runner, &plan.domain)
        .await
        .map_err(|e| {
            StepError::new(format!(
                "snapshot {} not committed, the VM state is unknown: {e}",
                plan.name
            ))
        })?;
    if !active {
        start_managed_vm(ctx).await.map_err(|e| {
            StepError::new(format!(
                "the VM is shut off after the update and could not be started to commit \
                 snapshot {}: {e}; nothing was committed",
                plan.name
            ))
        })?;
        notes.push(format!(
            "the VM was shut off after the update; started it through the lifecycle to commit \
             snapshot {}",
            plan.name
        ));
    }
    *slot.lock() = SlotState::Committing(plan.clone());
    match snapshot::execute(runner, &plan.commit).await {
        Ok(_) => {
            *slot.lock() = SlotState::Empty;
            notes.push(format!("snapshot {} committed", plan.name));
            Ok(notes)
        }
        Err(failure) => {
            let (rep, e) = *failure;
            match rep.commit {
                CommitState::NotStarted => {
                    *slot.lock() = SlotState::Taken(plan);
                    Err(StepError::new(e.to_string()))
                }
                CommitState::Attempted => {
                    let msg = intervention(&plan, &e);
                    ctx.state.raise_alarm(
                        INTERVENTION_ALARM,
                        AlarmSeverity::Critical,
                        Component::Maintenance,
                        &msg,
                    );
                    Err(StepError::new(msg))
                }
                CommitState::Committed => {
                    *slot.lock() = SlotState::Empty;
                    notes.push(format!(
                        "snapshot {} committed (the update is in the base image), but the cleanup \
                     failed: {e}; remove {} and {} by hand",
                        plan.name,
                        plan.overlay.display(),
                        plan.saved_domain_xml.display()
                    ));
                    Ok(notes)
                }
            }
        }
    }
}

/// Reverts the snapshot held by `slot` (undo of the snapshot step); returns
/// the progress notes. Refused once a commit had started.
pub async fn revert(
    ctx: &AppState,
    slot: &SnapshotSlot,
    runner: &dyn CommandRunner,
) -> Result<Vec<String>, StepError> {
    let plan = {
        let mut g = slot.lock();
        match std::mem::take(&mut *g) {
            SlotState::Empty => return Ok(Vec::new()),
            SlotState::Committing(p) => {
                let msg = format!(
                    "snapshot {} not reverted: its commit into the base image had started, the \
                     overlay {} and {} are kept for the operator",
                    p.name,
                    p.overlay.display(),
                    p.saved_domain_xml.display()
                );
                *g = SlotState::Committing(p);
                return Err(StepError::new(msg));
            }
            SlotState::Taken(p) => p,
        }
    };
    // The revert stops the domain: recovery must neither record it as a
    // failure nor restart the VM while the saved XML is defined and the
    // overlay removed. Recovery comes back with the lifecycle start below.
    recovery::stop(ctx);
    if snapshot::domain_is_active(runner, &plan.domain)
        .await
        .unwrap_or(true)
    {
        ctx.areas.lifecycle.expect_stop();
    }
    let reverted = snapshot::execute(runner, &plan.rollback).await;
    // Started even after a failed revert, so that recovery runs again; a
    // domain still defined on the overlay chain boots consistently.
    let started = start_managed_vm(ctx).await;
    match (reverted, started) {
        (Ok(rep), Ok(())) => Ok(rep
            .guest_config_restores
            .iter()
            .map(|p| {
                // The reverted system disk holds the previous config.xml;
                // the separate backup stays available to the operator.
                format!("guest config.xml backup kept at {}", p.display())
            })
            .collect()),
        (Ok(_), Err(e)) => Err(StepError::new(format!(
            "snapshot {} reverted, but the VM could not be started: {e}",
            plan.name
        ))),
        (Err(failure), started) => Err(StepError::new(format!(
            "snapshot revert failed: {}{}",
            failure.1,
            started
                .err()
                .map(|s| format!("; the VM could not be started either: {s}"))
                .unwrap_or_default()
        ))),
    }
}

#[cfg(test)]
mod tests;
