//! Requirements: DAT-001, APP-002
//!
//! `CreateRuntimeRoot` (design 5.1, 8): `mkdir -p -m 0750`, `chown
//! vopnsense:vopnsense`, `chmod 0750`. An existing directory is accepted
//! only when it is empty or already carries the `.vopnsense-root` marker; a
//! symlink or a non-directory is refused. The marker itself is never
//! created here (the controller writes it).

use super::{OpContext, done};
use crate::commands;
use crate::config::ROOT_MARKER;
use crate::error::OpError;
use crate::fsutil::exists_no_follow;
use std::path::Path;
use vop_contracts::privileged::PrivOutput;

pub(super) async fn create(ctx: &OpContext, logical: &Path) -> Result<PrivOutput, OpError> {
    let path = ctx.cfg.paths.host_path(logical);
    let existed = match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(OpError::Refused(format!(
                "{} is a symlink",
                logical.display()
            )));
        }
        Ok(m) if !m.is_dir() => {
            return Err(OpError::Refused(format!(
                "{} exists and is not a directory",
                logical.display()
            )));
        }
        Ok(_) => {
            let non_empty = std::fs::read_dir(&path)
                .map_err(|e| OpError::io(&path, e))?
                .next()
                .is_some();
            if non_empty && !exists_no_follow(&path.join(ROOT_MARKER)) {
                return Err(OpError::Refused(format!(
                    "{} is not empty and has no {ROOT_MARKER} marker",
                    logical.display()
                )));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(OpError::io(&path, e)),
    };
    if !existed {
        ctx.run(commands::mkdir_runtime_root(&path), &[]).await?;
    }
    ctx.run(
        commands::chown(&ctx.cfg.controller_user, &ctx.cfg.controller_group, &path),
        &[],
    )
    .await?;
    ctx.run(commands::chmod_0750(&path), &[]).await?;
    Ok(done(if existed {
        format!("runtime root {} adopted", logical.display())
    } else {
        format!("runtime root {} created", logical.display())
    }))
}
