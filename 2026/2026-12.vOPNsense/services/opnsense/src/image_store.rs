//! Requirements: IMG-002, CACHE-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427345c0-8bf6-438a-ad63-d6a86234e293
//!
//! Applies image retention to `<root>/images/` (design 11.1 "Retention").
//!
//! Each verified image `<dir>/<name>` has a manifest `<dir>/<name>.json`
//! (a [`StoredImage`], written by [`crate::download::acquire`]).
//!
//! * [`load`] reads the manifests whose image still exists;
//! * [`mark_provisioned_ok`] records that a provisioning from an image
//!   succeeded (the image becomes "known good");
//! * [`storage_allows_previous`] is the storage-safety rule: the previous
//!   known-good image is only kept while the runtime filesystem still has
//!   the CACHE-005 reserve free;
//! * [`apply`] computes [`retention_plan`], deletes the released images
//!   and their manifests (only files directly inside the directory) and
//!   records the plan with its limitations in `<dir>/retention.json`
//!   ([`load_report`]) for the Components/Versions view.

use crate::images::{RetentionPlan, StoredImage, retention_plan};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use vop_domain::Bytes;
use vop_domain::cache::compute_reserve;

/// File name of the recorded retention report.
pub const REPORT_FILE: &str = "retention.json";

/// Image store errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// I/O failure.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// A manifest could not be written.
    #[error("manifest {path}: {msg}")]
    Manifest {
        /// Path.
        path: PathBuf,
        /// Cause.
        msg: String,
    },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Manifest path of an image (`<image>.json`).
pub fn manifest_path(image: &Path) -> PathBuf {
    let mut s: OsString = image.as_os_str().to_owned();
    s.push(".json");
    PathBuf::from(s)
}

/// The manifest's image lies directly inside `dir` (a tampered manifest
/// can never make retention delete anything else).
fn inside(dir: &Path, image: &Path) -> bool {
    image.parent() == Some(dir)
        && image
            .file_name()
            .is_some_and(|n| n.to_str().is_some_and(|n| !n.starts_with('.')))
}

/// Verified images with a readable manifest whose image file exists,
/// directly inside `dir`. Unreadable or foreign manifests are skipped
/// (reported by name in the second list).
pub fn load(dir: &Path) -> Result<(Vec<StoredImage>, Vec<String>), StoreError> {
    let mut images = Vec::new();
    let mut skipped = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((images, skipped)),
        Err(e) => return Err(io_err(dir)(e)),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().is_some_and(|n| n != REPORT_FILE)
        })
        .collect();
    paths.sort();
    for p in paths {
        let parsed = std::fs::read(&p)
            .ok()
            .and_then(|b| serde_json::from_slice::<StoredImage>(&b).ok());
        match parsed {
            Some(img)
                if inside(dir, &img.path)
                    && manifest_path(&img.path) == p
                    && img.path.is_file() =>
            {
                images.push(img)
            }
            _ => skipped.push(p.display().to_string()),
        }
    }
    Ok((images, skipped))
}

/// Marks `image` as known good. Returns false when it has no manifest in
/// `dir` (nothing recorded).
pub fn mark_provisioned_ok(dir: &Path, image: &Path) -> Result<bool, StoreError> {
    let (images, _) = load(dir)?;
    let Some(mut img) = images.into_iter().find(|i| i.path == image) else {
        return Ok(false);
    };
    if img.provisioned_ok {
        return Ok(true);
    }
    img.provisioned_ok = true;
    let path = manifest_path(&img.path);
    let json = serde_json::to_vec_pretty(&img).map_err(|e| StoreError::Manifest {
        path: path.clone(),
        msg: e.to_string(),
    })?;
    vop_storage::atomic::atomic_write_mode(&path, &json, 0o644).map_err(|e| {
        StoreError::Manifest {
            path: path.clone(),
            msg: e.to_string(),
        }
    })?;
    Ok(true)
}

/// Storage safety for the previous known-good image: keep it only while
/// the filesystem holding the images has at least the CACHE-005 reserve
/// (`max(20 GiB, 10 % of total, operator override)`) free.
pub fn storage_allows_previous(
    fs_total: Bytes,
    fs_free: Bytes,
    reserve_override: Option<Bytes>,
) -> bool {
    fs_free >= compute_reserve(fs_total, reserve_override).0
}

fn remove_if_exists(p: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io_err(p)(e)),
        _ => Ok(()),
    }
}

/// Applies retention to `dir`: keeps the latest verified image, the
/// previous known-good one (when `storage_allows_previous`) and every image
/// in `in_use`; deletes the rest with their manifests and records the
/// plan in `<dir>/retention.json`. Deletion failures become limitations.
pub fn apply(
    dir: &Path,
    in_use: &[PathBuf],
    storage_allows_previous: bool,
) -> Result<RetentionPlan, StoreError> {
    let (images, skipped) = load(dir)?;
    let mut plan = retention_plan(&images, in_use, storage_allows_previous);
    for s in skipped {
        plan.limitations
            .push(format!("unreadable image manifest {s} ignored"));
    }
    let mut deleted = Vec::with_capacity(plan.delete.len());
    for img in std::mem::take(&mut plan.delete) {
        let res = remove_if_exists(&img).and_then(|()| remove_if_exists(&manifest_path(&img)));
        match res {
            Ok(()) => {
                tracing::info!(image = %img.display(), "released OPNsense image (IMG-002)");
                deleted.push(img);
            }
            Err(e) => plan
                .limitations
                .push(format!("cannot delete {}: {e}", img.display())),
        }
    }
    plan.delete = deleted;
    let report = dir.join(REPORT_FILE);
    if dir.is_dir() {
        let json = serde_json::to_vec_pretty(&plan).map_err(|e| StoreError::Manifest {
            path: report.clone(),
            msg: e.to_string(),
        })?;
        vop_storage::atomic::atomic_write_mode(&report, &json, 0o644).map_err(|e| {
            StoreError::Manifest {
                path: report.clone(),
                msg: e.to_string(),
            }
        })?;
    }
    Ok(plan)
}

/// The last recorded retention plan, if any.
pub fn load_report(dir: &Path) -> Option<RetentionPlan> {
    let b = std::fs::read(dir.join(REPORT_FILE)).ok()?;
    serde_json::from_slice(&b).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::images::{ImageKind, ReleaseVersion};
    use vop_domain::UtcTimestamp;

    fn put(dir: &Path, ver: &str, at: i64, ok: bool) -> PathBuf {
        let version = ReleaseVersion::parse_stable(ver).expect("v");
        let path = dir.join(ImageKind::Nano.image_name(&version));
        std::fs::write(&path, b"img").expect("img");
        let img = StoredImage {
            version,
            kind: ImageKind::Nano,
            path: path.clone(),
            verified_at: UtcTimestamp(at),
            sha256: "0".repeat(64),
            key_fingerprint: "fp".into(),
            provisioned_ok: ok,
        };
        std::fs::write(
            manifest_path(&path),
            serde_json::to_vec(&img).expect("json"),
        )
        .expect("manifest");
        path
    }

    #[test]
    fn retention_is_applied_to_the_directory() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path().join("images");
        // Missing directory: nothing stored, nothing recorded.
        let plan = apply(&dir, &[], true).expect("empty");
        assert!(plan.keep.is_empty() && plan.limitations[0].contains("no verified image"));
        assert!(load_report(&dir).is_none());
        std::fs::create_dir(&dir).expect("mkdir");

        let old = put(&dir, "25.7", 1, true);
        let prev = put(&dir, "26.1", 2, false);
        let latest = put(&dir, "26.7", 3, false);
        // Foreign / broken manifests are ignored and reported.
        std::fs::write(dir.join("junk.json"), "{").expect("w");
        let mut foreign: StoredImage =
            serde_json::from_slice(&std::fs::read(manifest_path(&old)).expect("r")).expect("j");
        foreign.path = tmp.path().join("outside.img");
        std::fs::write(tmp.path().join("outside.img"), "x").expect("w");
        std::fs::write(
            dir.join("outside.img.json"),
            serde_json::to_vec(&foreign).expect("j"),
        )
        .expect("w");

        // 26.1 is not known good: the 25.7 image is the previous known good.
        let plan = apply(&dir, &[], true).expect("apply");
        assert_eq!(plan.latest_verified.as_ref(), Some(&latest));
        assert_eq!(plan.previous_known_good.as_ref(), Some(&old));
        assert_eq!(plan.delete, vec![prev.clone()]);
        assert!(!prev.exists() && !manifest_path(&prev).exists());
        assert!(tmp.path().join("outside.img").exists(), "never outside dir");
        assert_eq!(
            plan.limitations
                .iter()
                .filter(|l| l.contains("unreadable image manifest"))
                .count(),
            2
        );
        assert_eq!(load_report(&dir), Some(plan));

        // Provisioning from 26.7 succeeds: it becomes known good.
        assert!(mark_provisioned_ok(&dir, &latest).expect("mark"));
        assert!(mark_provisioned_ok(&dir, &latest).expect("idempotent"));
        assert!(!mark_provisioned_ok(&dir, &prev).expect("gone"));
        let (imgs, _) = load(&dir).expect("load");
        assert!(imgs.iter().any(|i| i.path == latest && i.provisioned_ok));

        // A newer image arrives while storage is tight: the previous
        // known-good image is released unless in use, and that is reported.
        let newer = put(&dir, "26.7.1", 4, false);
        let plan = apply(&dir, std::slice::from_ref(&old), false).expect("tight");
        assert_eq!(plan.latest_verified.as_ref(), Some(&newer));
        assert!(plan.previous_known_good.is_none());
        assert!(plan.keep.contains(&old), "in use is kept");
        assert_eq!(plan.delete, vec![latest.clone()]);
        assert!(plan.limitations[0].contains("storage safety"));
        let plan = apply(&dir, &[], true).expect("relaxed");
        assert_eq!(plan.previous_known_good.as_ref(), Some(&old));
        assert!(plan.delete.is_empty());
    }

    #[test]
    fn storage_safety_uses_the_cache_reserve() {
        let gib = |n: u64| Bytes(n << 30);
        // 100 GiB filesystem: reserve is 20 GiB.
        assert!(storage_allows_previous(gib(100), gib(20), None));
        assert!(!storage_allows_previous(gib(100), gib(19), None));
        // 1 TiB: 10 % = 102.4 GiB.
        assert!(!storage_allows_previous(gib(1024), gib(100), None));
        // Operator override raises it.
        assert!(!storage_allows_previous(gib(100), gib(25), Some(gib(30))));
    }

    #[test]
    fn deletion_failures_and_unreadable_dirs_are_reported() {
        let tmp = tempfile::tempdir().expect("tmp");
        let dir = tmp.path();
        let a = put(dir, "26.1", 1, false);
        let _b = put(dir, "26.7", 2, false);
        // Replace the image with a non-empty directory: remove_file fails.
        std::fs::remove_file(&a).expect("rm");
        std::fs::create_dir(&a).expect("mkdir");
        std::fs::write(a.join("x"), "x").expect("w");
        // A directory is not an image file: its manifest is skipped.
        let plan = apply(dir, &[], true).expect("apply");
        assert!(plan.delete.is_empty());
        assert!(
            plan.limitations
                .iter()
                .any(|l| l.contains("unreadable image manifest"))
        );
        // Reading a file as the image directory fails.
        assert!(load(&a.join("x")).is_err());
        assert!(matches!(remove_if_exists(&a), Err(StoreError::Io { .. })));
        assert!(remove_if_exists(&dir.join("missing")).is_ok());
    }
}
