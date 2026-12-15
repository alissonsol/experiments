//! Requirements: IMG-001, IMG-002, PRE-003, PRE-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c77d1e-7181-4033-b223-5f909ec180b3
//!
//! Official image discovery and retention (design 11.1).
//!
//! * [`parse_release_listing`] reads the mirror's `releases/` directory
//!   listing and keeps only stable versions: anything with `-r`, `-b`,
//!   `.rc`, `rc`, `beta` or `devel` markers is rejected (IMG-001);
//! * [`parse_release_dir`] finds which image kinds a release directory
//!   offers (nano preferred, DVD as the FG-01 fallback);
//! * [`discover_latest`] combines both through an [`HttpFetch`];
//!   [`discover_qualified`] reports the newest stable release separately
//!   from the newest *qualified* one (a series in [`crate::compat`]), which
//!   is the only one that may be provisioned (IMG-001, PRE-005);
//! * [`retention_plan`] keeps the latest verified image and the previous
//!   known-good one, never deleting an image in use (IMG-002);
//!   [`crate::image_store`] applies it to `<root>/images/`.

use crate::sys::{FetchError, HttpFetch};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;
use std::path::PathBuf;
use url::Url;
use vop_domain::UtcTimestamp;

/// Default official mirror.
pub const DEFAULT_MIRROR: &str = "https://pkg.opnsense.org/";
/// Architecture suffix of the images vOPNsense uses.
pub const ARCH: &str = "amd64";
/// Maximum size of a listing page or small metadata file.
pub const MAX_METADATA_BYTES: usize = 4 << 20;

/// Image discovery errors.
#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    /// Fetch failure.
    #[error("fetch {url}: {source}")]
    Fetch {
        /// URL.
        url: String,
        /// Cause.
        source: FetchError,
    },
    /// No stable release with a usable image was found.
    #[error("no stable release with a nano or DVD image found on {0}")]
    NoRelease(String),
    /// Stable releases exist, but none of a qualified series has a usable
    /// image (IMG-001: an unqualified release is never provisioned).
    #[error(
        "no qualified OPNsense release found on {mirror} (newest available: {newest}, qualified series: {qualified})"
    )]
    NoQualifiedRelease {
        /// Mirror.
        mirror: String,
        /// Newest stable release on the mirror.
        newest: String,
        /// Qualified series.
        qualified: String,
    },
    /// A URL could not be built.
    #[error("invalid URL: {0}")]
    Url(#[from] url::ParseError),
}

/// A stable OPNsense release version (`26.7`, `26.7.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ReleaseVersion {
    /// Year part (`26`).
    pub major: u16,
    /// Month part (`7`).
    pub minor: u16,
    /// Optional patch part.
    pub patch: Option<u16>,
}

impl ReleaseVersion {
    /// Parses a strictly stable version: 2–3 dot-separated decimal parts,
    /// nothing else. Development, beta and release-candidate markers fail.
    pub fn parse_stable(s: &str) -> Option<ReleaseVersion> {
        let parts: Vec<&str> = s.split('.').collect();
        if !(2..=3).contains(&parts.len()) {
            return None;
        }
        let num = |p: &str| -> Option<u16> {
            if p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                p.parse().ok()
            }
        };
        Some(ReleaseVersion {
            major: num(parts[0])?,
            minor: num(parts[1])?,
            patch: match parts.get(2) {
                Some(p) => Some(num(p)?),
                None => None,
            },
        })
    }

    /// Release series (`26.7`), the directory name on the mirror.
    pub fn series(&self) -> String {
        format!("{}.{}", self.major, self.minor)
    }
}

impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.patch {
            Some(p) => write!(f, "{}.{}.{}", self.major, self.minor, p),
            None => write!(f, "{}.{}", self.major, self.minor),
        }
    }
}

impl PartialOrd for ReleaseVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReleaseVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch.unwrap_or(0)).cmp(&(
            other.major,
            other.minor,
            other.patch.unwrap_or(0),
        ))
    }
}

/// Installation image kind (design 11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageKind {
    /// Preinstalled bootable disk image (default, unattended).
    Nano,
    /// Installer ISO, driven by the scripted serial-console installer.
    Dvd,
}

impl ImageKind {
    /// The image boots into an installed system that the console automaton
    /// can provision directly. A DVD boots the live/installer environment
    /// (whose memory disk loses `/conf/config.xml` on reboot) and needs the
    /// scripted serial installer, which [`crate::bootstrap`] does not
    /// implement yet: it refuses this kind (fail closed, FG-01).
    pub fn unattended(self) -> bool {
        matches!(self, ImageKind::Nano)
    }

    /// Compressed file name on the mirror.
    pub fn compressed_name(self, v: &ReleaseVersion) -> String {
        format!("{}.bz2", self.image_name(v))
    }

    /// Decompressed file name (the signature covers this file).
    pub fn image_name(self, v: &ReleaseVersion) -> String {
        match self {
            ImageKind::Nano => format!("OPNsense-{v}-nano-{ARCH}.img"),
            ImageKind::Dvd => format!("OPNsense-{v}-dvd-{ARCH}.iso"),
        }
    }

    /// Signature file name.
    pub fn signature_name(self, v: &ReleaseVersion) -> String {
        format!("{}.sig", self.image_name(v))
    }
}

/// Checksum file name of a release.
pub fn checksums_name(v: &ReleaseVersion) -> String {
    format!("OPNsense-{v}-checksums-{ARCH}.sha256")
}

/// Release public key file name.
pub fn pubkey_name(v: &ReleaseVersion) -> String {
    format!("OPNsense-{v}.pub")
}

/// Result of scanning a listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListingScan {
    /// Stable versions, newest first.
    pub stable: Vec<ReleaseVersion>,
    /// Directory entries rejected as non-stable (for the report).
    pub rejected: Vec<String>,
}

/// Extracts `href` targets from an HTML directory listing.
pub fn hrefs(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = html.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(i) = lower[pos..].find("href=") {
        let start = pos + i + 5;
        let rest = &html[start..];
        let (quote, body) = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => (Some(q), &rest[1..]),
            _ => (None, rest),
        };
        let end = match quote {
            Some(q) => body.find(q),
            None => body.find(|c: char| c.is_whitespace() || c == '>'),
        }
        .unwrap_or(body.len());
        out.push(body[..end].to_owned());
        pos = start + 1;
    }
    out
}

/// Parses the `releases/` listing (hrefs like `26.7/`). Only stable
/// versions are kept; anything that looks like a version but carries a
/// development/beta/rc marker is reported in `rejected`.
pub fn parse_release_listing(html: &str) -> ListingScan {
    let mut scan = ListingScan::default();
    for h in hrefs(html) {
        let name = h.trim_start_matches("./").trim_end_matches('/');
        if name.is_empty()
            || name.contains('/')
            || name.contains('?')
            || !name.starts_with(|c: char| c.is_ascii_digit())
        {
            continue;
        }
        match ReleaseVersion::parse_stable(name) {
            Some(v) if !scan.stable.contains(&v) => scan.stable.push(v),
            Some(_) => {}
            None => scan.rejected.push(name.to_owned()),
        }
    }
    scan.stable.sort_by(|a, b| b.cmp(a));
    scan
}

/// Files of one release directory relevant to vOPNsense.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReleaseDir {
    /// Image kinds whose compressed image and signature are both present.
    pub kinds: Vec<ImageKind>,
    /// The checksum file is present.
    pub checksums: bool,
    /// The release public key is present.
    pub pubkey: bool,
    /// The release public key signature is present.
    pub pubkey_sig: bool,
}

impl ReleaseDir {
    /// Preferred kind: nano, else DVD (FG-01 fallback).
    pub fn preferred_kind(&self) -> Option<ImageKind> {
        [ImageKind::Nano, ImageKind::Dvd]
            .into_iter()
            .find(|k| self.kinds.contains(k))
    }
}

/// Parses a `releases/<ver>/` listing.
pub fn parse_release_dir(html: &str, v: &ReleaseVersion) -> ReleaseDir {
    let names: Vec<String> = hrefs(html)
        .into_iter()
        .map(|h| h.rsplit('/').next().unwrap_or_default().to_owned())
        .collect();
    let has = |n: &str| names.iter().any(|x| x == n);
    let kinds = [ImageKind::Nano, ImageKind::Dvd]
        .into_iter()
        .filter(|k| has(&k.compressed_name(v)) && has(&k.signature_name(v)))
        .collect();
    ReleaseDir {
        kinds,
        checksums: has(&checksums_name(v)),
        pubkey: has(&pubkey_name(v)),
        pubkey_sig: has(&format!("{}.sig", pubkey_name(v))),
    }
}

/// URLs of one release image and its verification material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseFiles {
    /// Version.
    pub version: ReleaseVersion,
    /// Image kind.
    pub kind: ImageKind,
    /// Compressed image.
    pub image: Url,
    /// Signature over the decompressed image.
    pub signature: Url,
    /// Checksum file.
    pub checksums: Url,
    /// Release public key.
    pub pubkey: Url,
    /// Release public key signature.
    pub pubkey_sig: Url,
}

/// Mirror `releases/` directory URL.
pub fn releases_url(mirror: &Url) -> Result<Url, url::ParseError> {
    let mut base = mirror.clone();
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    base.join("releases/")
}

impl ReleaseFiles {
    /// Builds the URLs under `<mirror>/releases/<series>/`.
    pub fn new(
        mirror: &Url,
        version: ReleaseVersion,
        kind: ImageKind,
    ) -> Result<ReleaseFiles, url::ParseError> {
        let dir = releases_url(mirror)?.join(&format!("{}/", version.series()))?;
        Ok(ReleaseFiles {
            version,
            kind,
            image: dir.join(&kind.compressed_name(&version))?,
            signature: dir.join(&kind.signature_name(&version))?,
            checksums: dir.join(&checksums_name(&version))?,
            pubkey: dir.join(&pubkey_name(&version))?,
            pubkey_sig: dir.join(&format!("{}.sig", pubkey_name(&version)))?,
        })
    }
}

/// Discovered latest stable release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredRelease {
    /// Files to download.
    pub files: ReleaseFiles,
    /// Release directory content.
    pub dir: ReleaseDir,
    /// Non-stable entries that were ignored.
    pub rejected: Vec<String>,
    /// The chosen image needs the interactive installer (no nano image was
    /// published). Provisioning such a release is refused by
    /// [`crate::bootstrap::Automaton::new`]; report it to the operator
    /// (FG-01) instead of downloading.
    pub requires_installer: bool,
}

/// Discovers the latest stable release with a usable image on `mirror`.
/// Releases whose directory lacks an image+signature or the checksum file
/// are skipped (the next older stable release is tried).
pub async fn discover_latest(
    fetch: &dyn HttpFetch,
    mirror: &Url,
) -> Result<DiscoveredRelease, ImageError> {
    let list_url = releases_url(mirror)?;
    let html = get_text(fetch, &list_url).await?;
    let scan = parse_release_listing(&html);
    first_usable(fetch, mirror, &scan, &scan.stable)
        .await?
        .ok_or_else(|| ImageError::NoRelease(mirror.to_string()))
}

/// Result of [`discover_qualified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSelection {
    /// The release to provision: the newest qualified stable release with a
    /// usable image.
    pub qualified: DiscoveredRelease,
    /// Newest stable release on the mirror (may be unqualified).
    pub latest_available: ReleaseVersion,
    /// Stable releases newer than [`ReleaseSelection::qualified`] whose
    /// series is not qualified ("available, not qualified"; REQ-005).
    pub newer_unqualified: Vec<ReleaseVersion>,
}

/// Discovers the newest stable release (`latest_available`) and, separately,
/// the newest one whose series passes `qualified` and has a usable image
/// (IMG-001). Unqualified releases are never chosen and their directories
/// are not even fetched.
pub async fn discover_qualified(
    fetch: &dyn HttpFetch,
    mirror: &Url,
    qualified: &(dyn Fn(&ReleaseVersion) -> bool + Send + Sync),
) -> Result<ReleaseSelection, ImageError> {
    let list_url = releases_url(mirror)?;
    let html = get_text(fetch, &list_url).await?;
    let scan = parse_release_listing(&html);
    let Some(latest_available) = scan.stable.first().copied() else {
        return Err(ImageError::NoRelease(mirror.to_string()));
    };
    let candidates: Vec<ReleaseVersion> = scan
        .stable
        .iter()
        .copied()
        .filter(|v| qualified(v))
        .collect();
    let Some(chosen) = first_usable(fetch, mirror, &scan, &candidates).await? else {
        let series: Vec<String> = scan
            .stable
            .iter()
            .filter(|v| qualified(v))
            .map(ReleaseVersion::series)
            .collect();
        return Err(ImageError::NoQualifiedRelease {
            mirror: mirror.to_string(),
            newest: latest_available.to_string(),
            qualified: if series.is_empty() {
                "none on this mirror".to_owned()
            } else {
                series.join(", ")
            },
        });
    };
    let newer_unqualified = scan
        .stable
        .iter()
        .copied()
        .filter(|v| *v > chosen.files.version && !qualified(v))
        .collect();
    Ok(ReleaseSelection {
        qualified: chosen,
        latest_available,
        newer_unqualified,
    })
}

/// The first of `versions` (newest first) whose directory has a usable
/// image and the checksum file.
async fn first_usable(
    fetch: &dyn HttpFetch,
    mirror: &Url,
    scan: &ListingScan,
    versions: &[ReleaseVersion],
) -> Result<Option<DiscoveredRelease>, ImageError> {
    let list_url = releases_url(mirror)?;
    for v in versions {
        let dir_url = list_url.join(&format!("{}/", v.series()))?;
        let dir_html = match get_text(fetch, &dir_url).await {
            Ok(h) => h,
            Err(ImageError::Fetch {
                source: FetchError::Status(404),
                ..
            }) => continue,
            Err(e) => return Err(e),
        };
        let dir = parse_release_dir(&dir_html, v);
        if let (Some(kind), true) = (dir.preferred_kind(), dir.checksums) {
            return Ok(Some(DiscoveredRelease {
                files: ReleaseFiles::new(mirror, *v, kind)?,
                dir,
                rejected: scan.rejected.clone(),
                requires_installer: !kind.unattended(),
            }));
        }
    }
    Ok(None)
}

async fn get_text(fetch: &dyn HttpFetch, url: &Url) -> Result<String, ImageError> {
    let bytes = fetch
        .get_bytes(url, MAX_METADATA_BYTES)
        .await
        .map_err(|source| ImageError::Fetch {
            url: url.to_string(),
            source,
        })?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// A verified image stored under `<root>/images/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredImage {
    /// Version.
    pub version: ReleaseVersion,
    /// Kind.
    pub kind: ImageKind,
    /// Path of the decompressed, verified image.
    pub path: PathBuf,
    /// Verification time.
    pub verified_at: UtcTimestamp,
    /// Lowercase hex SHA-256 of the decompressed image.
    pub sha256: String,
    /// Fingerprint of the release key that verified the signature.
    pub key_fingerprint: String,
    /// A provisioning from this image succeeded (known good).
    pub provisioned_ok: bool,
}

/// Retention decision (IMG-002).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RetentionPlan {
    /// Images to keep.
    pub keep: Vec<PathBuf>,
    /// Images that may be deleted.
    pub delete: Vec<PathBuf>,
    /// The latest verified image.
    pub latest_verified: Option<PathBuf>,
    /// The previous known-good image.
    pub previous_known_good: Option<PathBuf>,
    /// Retention limitations to report.
    pub limitations: Vec<String>,
}

/// Computes which images to keep: the latest verified image, one previous
/// image known to provision successfully, and every image referenced by an
/// active operation (`in_use`). When `storage_allows_previous` is false the
/// previous known-good image is released (unless in use) and the
/// limitation is reported.
pub fn retention_plan(
    images: &[StoredImage],
    in_use: &[PathBuf],
    storage_allows_previous: bool,
) -> RetentionPlan {
    let mut sorted: Vec<&StoredImage> = images.iter().collect();
    sorted.sort_by_key(|i| std::cmp::Reverse((i.version, i.verified_at)));
    let mut plan = RetentionPlan::default();
    let latest = sorted.first().copied();
    plan.latest_verified = latest.map(|i| i.path.clone());
    let previous = sorted
        .iter()
        .skip(1)
        .find(|i| i.provisioned_ok && Some(&i.path) != plan.latest_verified.as_ref())
        .copied();
    match (previous, storage_allows_previous) {
        (Some(p), true) => plan.previous_known_good = Some(p.path.clone()),
        (Some(p), false) => plan.limitations.push(format!(
            "storage safety prevents keeping the previous known-good image {}",
            p.path.display()
        )),
        (None, _) if latest.is_some() => plan
            .limitations
            .push("no previous image known to provision successfully is available".into()),
        (None, _) => plan.limitations.push("no verified image is stored".into()),
    }
    for img in sorted {
        let keep = Some(&img.path) == plan.latest_verified.as_ref()
            || Some(&img.path) == plan.previous_known_good.as_ref()
            || in_use.contains(&img.path);
        if keep {
            plan.keep.push(img.path.clone());
        } else {
            plan.delete.push(img.path.clone());
        }
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::FakeFetch;

    const LISTING: &str = r#"<html><body><h1>Index of /releases/</h1>
<a href="../">../</a>
<a href="24.7/">24.7/</a>
<a href="25.1/">25.1/</a>
<a href='26.1/'>26.1/</a>
<a href="26.7/">26.7/</a>
<a href="27.1.r1/">27.1.r1/</a>
<a href="27.1-b/">27.1-b/</a>
<a href="26.10-devel/">26.10-devel/</a>
<a href="mirror/">mirror/</a>
<a href=26.7/>dup</a>
</body></html>"#;

    fn v(s: &str) -> ReleaseVersion {
        ReleaseVersion::parse_stable(s).expect("version")
    }

    #[test]
    fn version_parsing_rejects_non_stable() {
        assert_eq!(
            v("26.7"),
            ReleaseVersion {
                major: 26,
                minor: 7,
                patch: None
            }
        );
        assert_eq!(v("26.7.2").to_string(), "26.7.2");
        assert_eq!(v("26.7.2").series(), "26.7");
        for bad in [
            "26", "26.7.r1", "26.7-b", "26.1.rc1", "devel", "26.7.1.1", "a.b", "26..7", "26.7_1",
            "26.99999",
        ] {
            assert!(ReleaseVersion::parse_stable(bad).is_none(), "{bad}");
        }
        assert!(v("26.7") < v("26.7.1"));
        assert!(v("26.1.9") < v("26.7"));
        assert_eq!(v("26.7").cmp(&v("26.7.0")), Ordering::Equal);
    }

    #[test]
    fn listing_scan() {
        let scan = parse_release_listing(LISTING);
        assert_eq!(
            scan.stable,
            vec![v("26.7"), v("26.1"), v("25.1"), v("24.7")]
        );
        assert_eq!(scan.rejected, vec!["27.1.r1", "27.1-b", "26.10-devel"]);
    }

    fn dir_listing(ver: &str, nano: bool, sums: bool) -> String {
        let mut s = String::from("<html>");
        let files = [
            (format!("OPNsense-{ver}-dvd-amd64.iso.bz2"), true),
            (format!("OPNsense-{ver}-dvd-amd64.iso.sig"), true),
            (format!("OPNsense-{ver}-nano-amd64.img.bz2"), nano),
            (format!("OPNsense-{ver}-nano-amd64.img.sig"), nano),
            (format!("OPNsense-{ver}-serial-amd64.img.bz2"), true),
            (format!("OPNsense-{ver}-checksums-amd64.sha256"), sums),
            (format!("OPNsense-{ver}.pub"), true),
            (format!("OPNsense-{ver}.pub.sig"), true),
        ];
        for (f, present) in files {
            if present {
                s.push_str(&format!("<a href=\"{f}\">{f}</a>\n"));
            }
        }
        s
    }

    #[test]
    fn release_dir_parsing() {
        let d = parse_release_dir(&dir_listing("26.7", true, true), &v("26.7"));
        assert_eq!(d.kinds, vec![ImageKind::Nano, ImageKind::Dvd]);
        assert!(d.checksums && d.pubkey && d.pubkey_sig);
        assert_eq!(d.preferred_kind(), Some(ImageKind::Nano));
        let d = parse_release_dir(&dir_listing("26.7", false, true), &v("26.7"));
        assert_eq!(d.preferred_kind(), Some(ImageKind::Dvd));
        assert_eq!(ReleaseDir::default().preferred_kind(), None);
        assert_eq!(
            ImageKind::Dvd.signature_name(&v("26.7")),
            "OPNsense-26.7-dvd-amd64.iso.sig"
        );
    }

    #[test]
    fn release_urls() {
        let m = Url::parse("https://pkg.opnsense.org").expect("url");
        let f = ReleaseFiles::new(&m, v("26.7"), ImageKind::Nano).expect("files");
        assert_eq!(
            f.image.as_str(),
            "https://pkg.opnsense.org/releases/26.7/OPNsense-26.7-nano-amd64.img.bz2"
        );
        assert_eq!(
            f.signature.as_str(),
            "https://pkg.opnsense.org/releases/26.7/OPNsense-26.7-nano-amd64.img.sig"
        );
        assert_eq!(
            f.checksums.as_str(),
            "https://pkg.opnsense.org/releases/26.7/OPNsense-26.7-checksums-amd64.sha256"
        );
        assert_eq!(
            f.pubkey.as_str(),
            "https://pkg.opnsense.org/releases/26.7/OPNsense-26.7.pub"
        );
        assert_eq!(
            f.pubkey_sig.as_str(),
            "https://pkg.opnsense.org/releases/26.7/OPNsense-26.7.pub.sig"
        );
        let m2 = Url::parse("https://mirror.example/opnsense").expect("url");
        assert_eq!(
            releases_url(&m2).expect("u").as_str(),
            "https://mirror.example/opnsense/releases/"
        );
        // Patch versions live in the series directory.
        let f = ReleaseFiles::new(&m, v("26.7.1"), ImageKind::Dvd).expect("files");
        assert_eq!(
            f.image.as_str(),
            "https://pkg.opnsense.org/releases/26.7/OPNsense-26.7.1-dvd-amd64.iso.bz2"
        );
    }

    #[tokio::test]
    async fn discovery_picks_latest_usable_stable() {
        let mut f = FakeFetch::default();
        f.add("https://m.example/releases/", LISTING.as_bytes());
        // 26.7 lacks checksums -> skipped; 26.1 has only DVD.
        f.add(
            "https://m.example/releases/26.7/",
            dir_listing("26.7", true, false).as_bytes(),
        );
        f.add(
            "https://m.example/releases/26.1/",
            dir_listing("26.1", false, true).as_bytes(),
        );
        let m = Url::parse("https://m.example/").expect("url");
        let d = discover_latest(&f, &m).await.expect("discover");
        assert_eq!(d.files.version, v("26.1"));
        assert_eq!(d.files.kind, ImageKind::Dvd);
        assert!(d.requires_installer);
        assert_eq!(d.rejected.len(), 3);

        f.add(
            "https://m.example/releases/26.7/",
            dir_listing("26.7", true, true).as_bytes(),
        );
        let d = discover_latest(&f, &m).await.expect("discover");
        assert_eq!(
            (d.files.version, d.files.kind),
            (v("26.7"), ImageKind::Nano)
        );
        assert!(!d.requires_installer);
        assert!(ImageKind::Nano.unattended() && !ImageKind::Dvd.unattended());
    }

    #[tokio::test]
    async fn discovery_errors() {
        let m = Url::parse("https://m.example/").expect("url");
        let f = FakeFetch::default();
        assert!(matches!(
            discover_latest(&f, &m).await,
            Err(ImageError::Fetch { .. })
        ));
        let mut f = FakeFetch::default();
        f.add("https://m.example/releases/", LISTING.as_bytes());
        // Every directory 404s.
        assert!(matches!(
            discover_latest(&f, &m).await,
            Err(ImageError::NoRelease(_))
        ));
        f.fail(
            "https://m.example/releases/26.7/",
            FetchError::Transport("reset".into()),
        );
        assert!(matches!(
            discover_latest(&f, &m).await,
            Err(ImageError::Fetch { .. })
        ));
    }

    #[tokio::test]
    async fn qualified_discovery_skips_newer_unqualified_releases() {
        let mut f = FakeFetch::default();
        f.add(
            "https://m.example/releases/",
            br#"<a href="27.1/">27.1/</a> <a href="26.7/">26.7/</a> <a href="26.1/">26.1/</a>"#,
        );
        // 27.1 is never fetched (no listing registered: a fetch would fail).
        f.add(
            "https://m.example/releases/26.7/",
            dir_listing("26.7", true, true).as_bytes(),
        );
        let m = Url::parse("https://m.example/").expect("url");
        let only_26_7 = |r: &ReleaseVersion| r.series() == "26.7";
        let sel = discover_qualified(&f, &m, &only_26_7)
            .await
            .expect("discover");
        assert_eq!(sel.qualified.files.version, v("26.7"));
        assert_eq!(sel.latest_available, v("27.1"));
        assert_eq!(sel.newer_unqualified, vec![v("27.1")]);
        // Everything qualified: the newest usable one wins.
        f.add(
            "https://m.example/releases/27.1/",
            dir_listing("27.1", true, true).as_bytes(),
        );
        let sel = discover_qualified(&f, &m, &|_| true).await.expect("all");
        assert_eq!(sel.qualified.files.version, v("27.1"));
        assert!(sel.newer_unqualified.is_empty());
        // Nothing qualified: an explicit error naming the newest release.
        let e = discover_qualified(&f, &m, &|_| false)
            .await
            .expect_err("none");
        assert!(matches!(e, ImageError::NoQualifiedRelease { .. }), "{e}");
        assert!(e.to_string().contains("27.1"), "{e}");
        assert!(e.to_string().contains("none on this mirror"), "{e}");
        // A qualified series without a usable image is named.
        let only_26_1 = |r: &ReleaseVersion| r.series() == "26.1";
        let e = discover_qualified(&f, &m, &only_26_1)
            .await
            .expect_err("no image");
        assert!(e.to_string().contains("qualified series: 26.1"), "{e}");
        // Empty listing.
        let mut empty = FakeFetch::default();
        empty.add("https://m.example/releases/", b"<html></html>");
        assert!(matches!(
            discover_qualified(&empty, &m, &|_| true).await,
            Err(ImageError::NoRelease(_))
        ));
    }

    fn img(ver: &str, at: i64, ok: bool) -> StoredImage {
        StoredImage {
            version: v(ver),
            kind: ImageKind::Nano,
            path: PathBuf::from(format!("/r/images/{ver}-{at}.img")),
            verified_at: UtcTimestamp(at),
            sha256: "00".repeat(32),
            key_fingerprint: "ff".repeat(32),
            provisioned_ok: ok,
        }
    }

    #[test]
    fn retention_keeps_latest_and_previous_known_good() {
        let images = vec![
            img("25.1", 1, true),
            img("26.1", 2, true),
            img("26.7", 3, false),
            img("24.7", 0, true),
        ];
        let p = retention_plan(&images, &[], true);
        assert_eq!(p.latest_verified, Some(images[2].path.clone()));
        assert_eq!(p.previous_known_good, Some(images[1].path.clone()));
        assert_eq!(p.keep, vec![images[2].path.clone(), images[1].path.clone()]);
        assert_eq!(
            p.delete,
            vec![images[0].path.clone(), images[3].path.clone()]
        );
        assert!(p.limitations.is_empty());

        // In-use images are never deleted.
        let p = retention_plan(&images, &[images[3].path.clone()], true);
        assert!(p.keep.contains(&images[3].path));
        assert_eq!(p.delete, vec![images[0].path.clone()]);

        // Storage safety: previous is released and the limitation reported.
        let p = retention_plan(&images, &[], false);
        assert_eq!(p.previous_known_good, None);
        assert_eq!(p.keep, vec![images[2].path.clone()]);
        assert_eq!(p.limitations.len(), 1);

        // Latest known good: previous is the next older known good.
        let images = vec![
            img("26.7", 3, true),
            img("26.7", 1, false),
            img("26.1", 2, true),
        ];
        let p = retention_plan(&images, &[], true);
        assert_eq!(p.previous_known_good, Some(images[2].path.clone()));
        assert_eq!(p.delete, vec![images[1].path.clone()]);

        let p = retention_plan(&[img("26.7", 3, false)], &[], true);
        assert!(p.limitations[0].contains("no previous"));
        let p = retention_plan(&[], &[], true);
        assert!(p.limitations[0].contains("no verified"));
        assert!(p.keep.is_empty());
    }
}
