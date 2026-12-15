//! Requirements: UPD-002, APP-005, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42583817-6f10-4cfa-9d03-a342f1fbafd2
//!
//! `InstallRelease` and `UninstallService` (design 8, 22).
//!
//! Install (activation only): the helper never copies code the controller
//! wrote. The controller holds the approval key, so an approval token
//! cannot prove that an administrator approved a release; code that later
//! runs as root (`vopnsense-privileged`, the unit files) is therefore only
//! ever written by `vopnsense-install` under fresh polkit administrator
//! authentication (`com.vopnsense.install`, `auth_admin`; design 0.3
//! "Release installation"). `InstallRelease` activates a release that is
//! already in `/opt/vopnsense/releases/<release_id>`: the directory must
//! be a real directory owned by root and not writable by group or others,
//! with root-owned ancestors ([`check_private_tree`]); every file is
//! re-hashed against its `SHA256SUMS` manifest (`sha256sum` format;
//! unlisted files, symlinks and mismatches are refused). The helper then
//! re-points the `current` symlink atomically, installs the release's unit
//! files (`packaging/systemd/vopnsense*.{service,socket,timer}`) and runs
//! `systemctl daemon-reload`. A release that is only staged by the
//! controller is refused with a pointer to the installer. Data (runtime
//! root, state) is never touched.
//!
//! Uninstall (always `keep_data`): `disable --now vopnsensed.service`,
//! `disable vopnsense-privileged.socket`, removes the vOPNsense unit files
//! and the `current` symlink, `daemon-reload`. Releases, the runtime root
//! and `/var/lib/vopnsense` are kept.

use super::{OpContext, Warnings, done};
use crate::allowlist::is_release_unit_file;
use crate::commands;
use crate::error::OpError;
use crate::fsutil::{EntryKind, list_dir, read_no_follow, read_text_no_follow};
use crate::safedir::check_private_tree;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use vop_contracts::privileged::PrivOutput;

/// Manifest file name inside a release.
pub const MANIFEST: &str = "SHA256SUMS";
/// Maximum size of one release file.
const MAX_FILE: u64 = 512 * 1024 * 1024;
/// Maximum number of files in a release.
const MAX_FILES: usize = 20_000;

/// Parses a `sha256sum` manifest into `relative path → lowercase hex`.
pub(crate) fn parse_manifest(text: &str) -> Result<BTreeMap<PathBuf, String>, OpError> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let bad = || OpError::Invalid(format!("{MANIFEST} line {} is malformed", n + 1));
        let (hash, rest) = line.split_once(' ').ok_or_else(bad)?;
        let rel = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .ok_or_else(bad)?;
        let rel = rel.strip_prefix("./").unwrap_or(rel);
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let p = PathBuf::from(rel);
        if rel.is_empty()
            || rel.chars().any(char::is_control)
            || !p.components().all(|c| matches!(c, Component::Normal(_)))
            || rel == MANIFEST
        {
            return Err(OpError::Invalid(format!(
                "{MANIFEST} line {}: unsafe path {rel:?}",
                n + 1
            )));
        }
        if out.insert(p, hash.to_ascii_lowercase()).is_some() {
            return Err(OpError::Invalid(format!(
                "{MANIFEST}: duplicate entry {rel:?}"
            )));
        }
        if out.len() > MAX_FILES {
            return Err(OpError::Invalid(format!("{MANIFEST}: too many files")));
        }
    }
    if out.is_empty() {
        return Err(OpError::Invalid(format!("{MANIFEST} is empty")));
    }
    Ok(out)
}

/// Lists all regular files under `dir` (relative); symlinks and special
/// files are errors.
fn walk(dir: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<(), OpError> {
    for (name, path, kind) in list_dir(&dir.join(rel)).map_err(|e| OpError::io(dir, e))? {
        let r = rel.join(&name);
        match kind {
            EntryKind::File => out.push(r),
            EntryKind::Dir => walk(dir, &r, out)?,
            _ => {
                return Err(OpError::Invalid(format!(
                    "release contains a symlink or special file: {}",
                    path.display()
                )));
            }
        }
        if out.len() > MAX_FILES {
            return Err(OpError::Invalid("release has too many files".into()));
        }
    }
    Ok(())
}

/// Verifies that `dir` holds exactly the files of `manifest` (plus the
/// manifest itself) with matching SHA-256.
fn verify_tree(dir: &Path, manifest: &BTreeMap<PathBuf, String>) -> Result<(), OpError> {
    let mut present = Vec::new();
    walk(dir, Path::new(""), &mut present)?;
    for rel in &present {
        if rel != Path::new(MANIFEST) && !manifest.contains_key(rel) {
            return Err(OpError::Invalid(format!(
                "{} is not listed in {MANIFEST}",
                rel.display()
            )));
        }
    }
    for (rel, expected) in manifest {
        let path = dir.join(rel);
        let bytes = read_no_follow(&path, MAX_FILE).map_err(|e| OpError::io(&path, e))?;
        if &hex::encode(Sha256::digest(&bytes)) != expected {
            return Err(OpError::Invalid(format!(
                "SHA-256 mismatch for {}",
                rel.display()
            )));
        }
    }
    Ok(())
}

/// Points `<opt>/current` at `releases/<id>` atomically.
fn repoint_current(ctx: &OpContext, release_id: &str) -> Result<(), OpError> {
    let opt = &ctx.cfg.paths.opt_dir;
    let tmp = opt.join(format!(".current.tmp-{}", uuid::Uuid::new_v4().simple()));
    ctx.cfg.paths.write_roots().check(&tmp)?;
    std::os::unix::fs::symlink(Path::new("releases").join(release_id), &tmp)
        .map_err(|e| OpError::io(&tmp, e))?;
    let current = opt.join("current");
    std::fs::rename(&tmp, &current).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        OpError::io(&current, e)
    })
}

pub(super) async fn install(ctx: &OpContext, release_id: &str) -> Result<PrivOutput, OpError> {
    let paths = &ctx.cfg.paths;
    let dest = paths.opt_dir.join("releases").join(release_id);
    match std::fs::symlink_metadata(&dest) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(OpError::Refused(format!(
                "installed release {release_id} is not a directory"
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(OpError::Refused(format!(
                "release {release_id} is not installed; new releases are installed only with \
                 administrator authentication: scripts/host/install-service.sh \
                 (pkexec vopnsense-install)"
            )));
        }
        Err(e) => return Err(OpError::io(&dest, e)),
    }
    check_private_tree(&dest).map_err(|e| OpError::Refused(e.to_string()))?;
    let mpath = dest.join(MANIFEST);
    let manifest = parse_manifest(
        &read_text_no_follow(&mpath, 16 * 1024 * 1024).map_err(|e| OpError::io(&mpath, e))?,
    )?;
    verify_tree(&dest, &manifest)?;
    repoint_current(ctx, release_id)?;
    let unit_src = dest.join("packaging/systemd");
    let mut units = Vec::new();
    for (name, path, kind) in list_dir(&unit_src).map_err(|e| OpError::io(&unit_src, e))? {
        if kind == EntryKind::File && is_release_unit_file(&name) {
            let bytes = read_no_follow(&path, 1024 * 1024).map_err(|e| OpError::io(&path, e))?;
            ctx.write_file(&paths.unit_dir.join(&name), &bytes, 0o644)?;
            units.push(name);
        }
    }
    ctx.run(commands::systemctl_daemon_reload(), &[]).await?;
    Ok(done(format!(
        "release {release_id} activated ({} files verified, units: {})",
        manifest.len(),
        if units.is_empty() {
            "none".to_owned()
        } else {
            units.join(", ")
        }
    )))
}

pub(super) async fn uninstall(ctx: &OpContext, keep_data: bool) -> Result<PrivOutput, OpError> {
    if !keep_data {
        return Err(OpError::Invalid("uninstall must keep data".into()));
    }
    let paths = &ctx.cfg.paths;
    let mut w = Warnings::default();
    ctx.run_tolerant(
        commands::systemctl_disable_now("vopnsensed.service"),
        &[],
        &mut w,
    )
    .await;
    ctx.run_tolerant(
        commands::systemctl_action(
            vop_contracts::privileged::ServiceAction::Disable,
            "vopnsense-privileged.socket",
        ),
        &[],
        &mut w,
    )
    .await;
    let mut removed = Vec::new();
    for (name, path, kind) in
        list_dir(&paths.unit_dir).map_err(|e| OpError::io(&paths.unit_dir, e))?
    {
        if kind == EntryKind::File && is_release_unit_file(&name) {
            ctx.remove_file(&path)?;
            removed.push(name);
        }
    }
    ctx.remove_file(&paths.opt_dir.join("current"))?;
    ctx.run(commands::systemctl_daemon_reload(), &[]).await?;
    Ok(done(format!(
        "service uninstalled; data kept; removed units: {}{}",
        if removed.is_empty() {
            "none".to_owned()
        } else {
            removed.join(", ")
        },
        w.suffix()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_parsing() {
        let h = "a".repeat(64);
        let m = parse_manifest(&format!("{h}  bin/x\n{h} *./lib/y\n\n")).expect("ok");
        assert_eq!(m.len(), 2);
        assert!(m.contains_key(Path::new("lib/y")));
        assert!(parse_manifest("").is_err());
        assert!(parse_manifest(&format!("{h}  ../etc/shadow")).is_err());
        assert!(parse_manifest(&format!("{h}  /etc/shadow")).is_err());
        assert!(parse_manifest(&format!("{h}  {MANIFEST}")).is_err());
        assert!(parse_manifest(&format!("{h}  a\n{h}  a")).is_err());
        assert!(parse_manifest("zz  a").is_err());
        assert!(parse_manifest(&format!("{h}a")).is_err());
        assert!(parse_manifest(&format!("{h} xa")).is_err());
    }
}
