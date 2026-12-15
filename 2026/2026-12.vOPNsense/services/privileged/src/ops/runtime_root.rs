//! Requirements: DAT-001, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42399255-1321-44ef-92f2-f3ccf101b363
//!
//! `CreateRuntimeRoot` (design 5.1, 8). The path is resolved one component
//! at a time from the sysroot with `openat(O_DIRECTORY | O_NOFOLLOW)`
//! ([`DirHandle`]); no path-based `mkdir`/`chown`/`chmod` is ever run, so
//! a symlink planted in any component (by the controller, which owns its
//! runtime root and the release staging directory) cannot redirect the
//! root helper:
//!
//! * every existing ancestor must be a real directory owned by root (or the
//!   helper user) and not writable by group or others unless sticky
//!   ([`DirHandle::check_trusted`], the rule of
//!   [`check_private_tree`](crate::safedir::check_private_tree)); missing
//!   ancestors are created root-owned `0755` with `mkdirat`;
//! * the final component is created with `mkdirat` (`0750`) or, when it
//!   already exists, opened without following symlinks and accepted only
//!   when it is empty or carries the `.vopnsense-root` marker (listed
//!   through the pinned descriptor);
//! * owner `vopnsense:vopnsense` and mode `0750` are set with
//!   `fchown`/`fchmod` on the descriptor, so the checked directory is the
//!   one that is handed over.
//!
//! The marker itself is never created here (the controller writes it).

use super::{OpContext, done};
use crate::config::ROOT_MARKER;
use crate::error::OpError;
use crate::safedir::DirHandle;
use std::io;
use std::path::{Component, Path};
use vop_contracts::privileged::PrivOutput;

/// Mode of the runtime root.
const ROOT_MODE: u32 = 0o750;
/// Mode of ancestors the helper creates.
const PARENT_MODE: u32 = 0o755;

fn refused_kind(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
}

fn open_error(logical: &Path, what: &str, e: io::Error) -> OpError {
    if refused_kind(&e) {
        OpError::Refused(format!(
            "{what} of {} is a symlink or not a directory",
            logical.display()
        ))
    } else if e.kind() == io::ErrorKind::PermissionDenied {
        OpError::Refused(format!("{}: {e}", logical.display()))
    } else {
        OpError::io(logical, e)
    }
}

pub(super) async fn create(ctx: &OpContext, logical: &Path) -> Result<PrivOutput, OpError> {
    let uid = ctx.cfg.controller_uid;
    let gid = ctx.cfg.controller_gid.ok_or_else(|| {
        OpError::Refused(format!(
            "group {} is unknown; cannot hand over the runtime root",
            ctx.cfg.controller_group
        ))
    })?;
    let mut names = Vec::new();
    for c in logical.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => {
                names.push(n.to_str().ok_or_else(|| {
                    OpError::Invalid(format!("{} is not UTF-8", logical.display()))
                })?)
            }
            _ => {
                return Err(OpError::Invalid(format!(
                    "{} is not a normalized absolute path",
                    logical.display()
                )));
            }
        }
    }
    let Some((leaf, parents)) = names.split_last() else {
        return Err(OpError::Invalid("the runtime root cannot be /".into()));
    };
    let mut dir = DirHandle::open(&ctx.cfg.paths.sysroot)
        .map_err(|e| open_error(logical, "the system root", e))?;
    dir.check_trusted()
        .map_err(|e| open_error(logical, "the system root", e))?;
    for name in parents {
        dir = dir
            .ensure_dir(name, PARENT_MODE)
            .map_err(|e| open_error(logical, &format!("ancestor {name:?}"), e))?;
        dir.check_trusted()
            .map_err(|e| open_error(logical, &format!("ancestor {name:?}"), e))?;
    }
    let (root, existed) = match dir.open_dir(leaf) {
        Ok(d) => (d, true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (
            dir.create_dir(leaf, ROOT_MODE)
                .map_err(|e| open_error(logical, "the runtime root", e))?,
            false,
        ),
        Err(e) => return Err(open_error(logical, "the runtime root", e)),
    };
    if existed {
        let entries = root.entry_names().map_err(|e| OpError::io(logical, e))?;
        if !entries.is_empty() && !root.exists(ROOT_MARKER) {
            return Err(OpError::Refused(format!(
                "{} is not empty and has no {ROOT_MARKER} marker",
                logical.display()
            )));
        }
    }
    root.set_owner_mode(uid, gid, ROOT_MODE)
        .map_err(|e| OpError::io(logical, e))?;
    Ok(done(if existed {
        format!("runtime root {} adopted", logical.display())
    } else {
        format!("runtime root {} created", logical.display())
    }))
}
