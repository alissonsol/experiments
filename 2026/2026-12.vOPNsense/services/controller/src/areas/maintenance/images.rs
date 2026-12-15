//! Requirements: IMG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421cd841-d70f-4d68-acf8-5b478e923ccd
//!
//! `GET /images`: the OPNsense image retention for the operator (design
//! 11.1 "Retention"). The verified images are read from their manifests in
//! `<root>/images/` (`vop_opnsense::image_store::load`) and classified by
//! the plan the last retention run recorded in `images/retention.json`
//! (`image_store::load_report`): the latest verified installer, the
//! previous known-good image, images kept because an operation uses them.
//! The run's limitations (no previous known-good image, storage safety,
//! deletion failures, unreadable manifests) and the images it released are
//! reported as recorded. Reading never changes the store.

use crate::app::{AppContext, AppState};
use crate::error::{ApiFailure, ApiResult, internal};
use axum::extract::State;
use std::path::Path;
use vop_contracts::api::{ImageRetentionReport, RetainedImage, RetainedImageRole};
use vop_domain::UtcTimestamp;
use vop_opnsense::image_store;
use vop_opnsense::images::{ImageKind, RetentionPlan, StoredImage};
use vop_storage::Subdir;

fn kind_name(k: ImageKind) -> &'static str {
    match k {
        ImageKind::Nano => "nano",
        ImageKind::Dvd => "dvd",
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map_or_else(
        || p.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

fn role_of(img: &StoredImage, plan: Option<&RetentionPlan>) -> RetainedImageRole {
    let Some(plan) = plan else {
        return RetainedImageRole::Stored;
    };
    if plan.latest_verified.as_ref() == Some(&img.path) {
        RetainedImageRole::LatestVerified
    } else if plan.previous_known_good.as_ref() == Some(&img.path) {
        RetainedImageRole::PreviousKnownGood
    } else if plan.keep.contains(&img.path) {
        RetainedImageRole::InUse
    } else {
        RetainedImageRole::Stored
    }
}

/// The retention report of the image directory `dir`.
pub fn retention_report(dir: &Path) -> ImageRetentionReport {
    let mut limitations = Vec::new();
    let mut images = match image_store::load(dir) {
        Ok((images, skipped)) => {
            limitations.extend(
                skipped
                    .into_iter()
                    .map(|s| format!("unreadable image manifest {s} ignored")),
            );
            images
        }
        Err(e) => {
            limitations.push(format!("the image directory cannot be read: {e}"));
            Vec::new()
        }
    };
    images.sort_by_key(|i| std::cmp::Reverse((i.version, i.verified_at)));
    let plan = image_store::load_report(dir);
    let recorded_at = std::fs::metadata(dir.join(image_store::REPORT_FILE))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| UtcTimestamp::from_millis(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)));
    match &plan {
        Some(p) => {
            for l in &p.limitations {
                if !limitations.contains(l) {
                    limitations.push(l.clone());
                }
            }
        }
        None if images.is_empty() => limitations.push("no verified image is stored".to_owned()),
        None => limitations.push(
            "image retention has not run yet; it runs after a download or a successful provisioning"
                .to_owned(),
        ),
    }
    ImageRetentionReport {
        available: true,
        images: images
            .iter()
            .map(|i| RetainedImage {
                file: file_name(&i.path),
                version: i.version.to_string(),
                kind: kind_name(i.kind).to_owned(),
                verified_at: i.verified_at,
                provisioned_ok: i.provisioned_ok,
                role: role_of(i, plan.as_ref()),
            })
            .collect(),
        released: plan
            .as_ref()
            .map(|p| p.delete.iter().map(|d| file_name(d)).collect())
            .unwrap_or_default(),
        limitations,
        recorded_at,
    }
}

/// The report for the controller's runtime root (`available: false`
/// before setup created one).
pub fn report(ctx: &AppContext) -> ImageRetentionReport {
    match ctx.runtime_root() {
        Some(root) => retention_report(&root.dir(Subdir::Images)),
        None => ImageRetentionReport {
            limitations: vec![
                "no runtime root yet: images are downloaded during activation".to_owned(),
            ],
            ..ImageRetentionReport::default()
        },
    }
}

/// `GET /images`.
pub async fn get_images(
    State(ctx): State<AppState>,
) -> ApiResult<axum::Json<ImageRetentionReport>> {
    let c = ctx.clone();
    let r = tokio::task::spawn_blocking(move || report(&c))
        .await
        .map_err(|e| ApiFailure(internal(e)))?;
    Ok(axum::Json(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use vop_opnsense::images::ReleaseVersion;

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
            image_store::manifest_path(&path),
            serde_json::to_vec(&img).expect("json"),
        )
        .expect("manifest");
        path
    }

    #[test]
    fn empty_and_missing_directories() {
        let d = tempfile::tempdir().expect("dir");
        let r = retention_report(&d.path().join("missing"));
        assert!(r.available);
        assert!(r.images.is_empty());
        assert_eq!(r.limitations, vec!["no verified image is stored"]);
        assert_eq!(r.recorded_at, None);
        // a file where the directory should be: unreadable
        let f = d.path().join("file");
        std::fs::write(&f, b"x").expect("file");
        let r = retention_report(&f);
        assert!(r.limitations[0].contains("cannot be read"), "{r:?}");
    }

    #[test]
    fn unclassified_images_before_the_first_run() {
        let d = tempfile::tempdir().expect("dir");
        put(d.path(), "26.1", 1, true);
        std::fs::write(d.path().join("broken.img.json"), b"{").expect("bad manifest");
        let r = retention_report(d.path());
        assert_eq!(r.images.len(), 1);
        assert_eq!(r.images[0].role, RetainedImageRole::Stored);
        assert_eq!(r.images[0].kind, "nano");
        assert_eq!(r.images[0].version, "26.1");
        assert!(r.images[0].provisioned_ok);
        assert!(
            r.limitations.iter().any(|l| l.contains("broken.img.json")),
            "{r:?}"
        );
        assert!(
            r.limitations.iter().any(|l| l.contains("has not run yet")),
            "{r:?}"
        );
    }

    #[test]
    fn roles_released_files_and_limitations_from_the_last_run() {
        let d = tempfile::tempdir().expect("dir");
        put(d.path(), "25.7", 1, true);
        let prev = put(d.path(), "26.1", 2, true);
        let pinned = put(d.path(), "26.4", 3, false);
        let latest = put(d.path(), "26.7", 4, false);
        // storage safety: the previous known-good image is released
        let plan =
            image_store::apply(d.path(), std::slice::from_ref(&pinned), false).expect("apply");
        assert_eq!(plan.latest_verified.as_ref(), Some(&latest));
        let r = retention_report(d.path());
        let roles: Vec<(String, RetainedImageRole)> = r
            .images
            .iter()
            .map(|i| (i.version.clone(), i.role))
            .collect();
        assert_eq!(
            roles,
            vec![
                ("26.7".to_owned(), RetainedImageRole::LatestVerified),
                ("26.4".to_owned(), RetainedImageRole::InUse),
            ]
        );
        assert_eq!(r.released.len(), 2, "{r:?}");
        assert!(r.released.iter().any(|f| f.contains("26.1")));
        assert!(
            r.limitations
                .iter()
                .any(|l| l.contains("storage safety") && l.contains(&file_name(&prev))),
            "{r:?}"
        );
        assert!(r.recorded_at.is_some());

        // room again: the next run keeps a previous known-good image
        put(d.path(), "26.1", 2, true);
        image_store::apply(d.path(), &[], true).expect("apply");
        let r = retention_report(d.path());
        assert!(
            r.images
                .iter()
                .any(|i| i.version == "26.1" && i.role == RetainedImageRole::PreviousKnownGood),
            "{r:?}"
        );
        assert!(r.limitations.is_empty(), "{r:?}");
    }

    #[tokio::test]
    async fn served_for_the_runtime_root() {
        let d = tempfile::tempdir().expect("dir");
        let app = crate::app::AppContext::fake(&d.path().join("app")).expect("fake");
        let ctx = app.ctx.clone();
        let r = get_images(State(ctx.clone())).await.expect("ok").0;
        assert!(!r.available);
        assert!(r.limitations[0].contains("no runtime root"), "{r:?}");
        let probe = std::sync::Arc::new(vop_storage::fsprobe::FakeFsProbe::ext4(
            d.path(),
            u64::MAX / 4,
        ));
        let policy = vop_storage::runtime_root::RootPolicy::new(None, None, 0);
        let root = vop_storage::runtime_root::RuntimeRoot::initialize_new_with(
            d.path().join("root"),
            probe,
            policy,
        )
        .expect("root");
        ctx.set_runtime_root(root.clone());
        put(&root.dir(Subdir::Images), "26.7", 1, false);
        let r = get_images(State(ctx)).await.expect("ok").0;
        assert!(r.available);
        assert_eq!(r.images.len(), 1, "{r:?}");
        assert_eq!(r.images[0].file, "OPNsense-26.7-nano-amd64.img");
    }
}
