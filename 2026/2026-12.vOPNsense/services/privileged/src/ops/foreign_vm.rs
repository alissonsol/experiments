//! Requirements: VM-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4247129f-fa62-4cf6-8f8b-77f7695f8e8c
//!
//! `ShutdownForeignVm` (design 8, 10.4): graceful shutdown only, per
//! hypervisor kind (`virsh shutdown`, `VBoxManage controlvm acpipowerbutton`,
//! `vmrun stop soft`, `lxc|incus stop [--project <p>]` without `--force`,
//! `multipass stop`). Per-user
//! hypervisors run as the owning user through `runuser`. Definitions, disks
//! and snapshots are never touched; the argv guard refuses forced or
//! destructive arguments.

use super::{OpContext, done};
use crate::commands;
use crate::error::OpError;
use vop_contracts::privileged::{ForeignVmKind, PrivOutput};

pub(super) async fn shutdown(
    ctx: &OpContext,
    kind: ForeignVmKind,
    id: &str,
    uri: Option<&str>,
    owner: Option<&str>,
    project: Option<&str>,
) -> Result<PrivOutput, OpError> {
    let session = kind == ForeignVmKind::Libvirt && uri == Some("qemu:///session");
    if session && owner.is_none() {
        return Err(OpError::Invalid(
            "a qemu:///session VM requires its owner".into(),
        ));
    }
    let owner = match owner {
        Some(user) => {
            let uid = ctx
                .accounts
                .uid_of(user)
                .ok_or_else(|| OpError::Invalid(format!("unknown user {user:?}")))?;
            if uid == 0 { None } else { Some((user, uid)) }
        }
        None => None,
    };
    ctx.run(
        commands::shutdown_foreign_vm(kind, id, uri, owner, project),
        &[],
    )
    .await?;
    let scope = project
        .map(|p| format!(" in project {p}"))
        .unwrap_or_default();
    Ok(done(format!(
        "graceful shutdown requested for {kind:?} VM {id}{scope}"
    )))
}
