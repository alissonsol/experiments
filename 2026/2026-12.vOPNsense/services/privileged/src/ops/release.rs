//! Requirements: UPD-002, APP-005, DAT-001
//!
//! `InstallRelease` and `UninstallService` (design 8, 22).
//!
//! Install: the controller stages a verified release in
//! `<release_staging_dir>/<release_id>/` with a `SHA256SUMS` manifest
//! (`sha256sum` format). The helper copies every listed file into a
//! temporary directory under `/opt/vopnsense/releases/`, hashing the bytes
//! it actually copied, refuses unlisted files, symlinks and mismatches,
//! then renames it to `releases/<release_id>`, re-points the `current`
//! symlink atomically, installs the release's unit files
//! (`packaging/systemd/vopnsense*.{service,socket,timer}`) and runs
//! `systemctl daemon-reload`. Data (runtime root, state) is never touched.
//!
//! Uninstall (always `keep_data`): `disable --now vopnsensed.service`,
//! `disable vopnsense-privileged.socket`, removes the vOPNsense unit files
//! and the `current` symlink, `daemon-reload`. Releases, the runtime root
//! and `/var/lib/vopnsense` are kept.

use super::{OpContext, Warnings, done};
use crate::allowlist::is_release_unit_file;
use crate::commands;
use crate::error::OpError;
use crate::fsutil::{EntryKind, atomic_write, list_dir, read_no_follow, read_text_no_follow};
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

fn file_mode(rel: &Path) -> u32 {
    match rel.components().next() {
        Some(Component::Normal(first)) if first == "bin" || first == "libexec" => 0o755,
        _ => 0o644,
    }
}

/// Copies and verifies the staged release into `dest` (which must not
/// exist).
fn copy_verified(
    src: &Path,
    dest: &Path,
    manifest: &BTreeMap<PathBuf, String>,
) -> Result<(), OpError> {
    let mut present = Vec::new();
    walk(src, Path::new(""), &mut present)?;
    for rel in &present {
        if rel != Path::new(MANIFEST) && !manifest.contains_key(rel) {
            return Err(OpError::Invalid(format!(
                "{} is not listed in {MANIFEST}",
                rel.display()
            )));
        }
    }
    std::fs::create_dir(dest).map_err(|e| OpError::io(dest, e))?;
    for (rel, expected) in manifest {
        let from = src.join(rel);
        let bytes = read_no_follow(&from, MAX_FILE).map_err(|e| OpError::io(&from, e))?;
        let got = hex::encode(Sha256::digest(&bytes));
        if &got != expected {
            return Err(OpError::Invalid(format!(
                "SHA-256 mismatch for {}",
                rel.display()
            )));
        }
        let to = dest.join(rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| OpError::io(parent, e))?;
        }
        atomic_write(&to, &bytes, file_mode(rel)).map_err(|e| OpError::io(&to, e))?;
    }
    let mf = src.join(MANIFEST);
    let text = read_no_follow(&mf, MAX_FILE).map_err(|e| OpError::io(&mf, e))?;
    atomic_write(&dest.join(MANIFEST), &text, 0o644).map_err(|e| OpError::io(dest, e))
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
    let src = paths.release_staging_dir.join(release_id);
    match std::fs::symlink_metadata(&src) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(OpError::Invalid(format!(
                "staged release {release_id} is not a directory"
            )));
        }
        Err(e) => return Err(OpError::io(&src, e)),
    }
    let mpath = src.join(MANIFEST);
    let manifest = parse_manifest(
        &read_text_no_follow(&mpath, 16 * 1024 * 1024).map_err(|e| OpError::io(&mpath, e))?,
    )?;
    let releases = paths.opt_dir.join("releases");
    ctx.cfg.paths.write_roots().check(&releases)?;
    std::fs::create_dir_all(&releases).map_err(|e| OpError::io(&releases, e))?;
    let dest = releases.join(release_id);
    let already = if std::fs::symlink_metadata(&dest).is_ok() {
        let installed = read_text_no_follow(&dest.join(MANIFEST), 16 * 1024 * 1024)
            .ok()
            .map(|t| parse_manifest(&t));
        match installed {
            Some(Ok(m)) if m == manifest => true,
            _ => {
                return Err(OpError::Refused(format!(
                    "release {release_id} is already installed with different content"
                )));
            }
        }
    } else {
        let tmp = releases.join(format!(
            ".{release_id}.tmp-{}",
            uuid::Uuid::new_v4().simple()
        ));
        if let Err(e) = copy_verified(&src, &tmp, &manifest) {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, &dest).map_err(|e| OpError::io(&dest, e))?;
        false
    };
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
        "release {release_id} {} ({} files, units: {})",
        if already { "re-activated" } else { "installed" },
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
        assert_eq!(file_mode(Path::new("bin/x")), 0o755);
        assert_eq!(file_mode(Path::new("share/x")), 0o644);
    }
}
