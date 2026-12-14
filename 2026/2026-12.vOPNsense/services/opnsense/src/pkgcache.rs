//! Requirements: PRE-003
//!
//! Provisioning package-cache preflight (design 11.2, "Before replacing the
//! existing router"): the required plugin packages and their dependency
//! closure are downloaded through the host's current uplink into
//! `<root>/guest/pkgcache/` and served on the mgmt network to the guest's
//! `pkg` with a repository override during provisioning, so provisioning
//! does not depend on Internet access while cables are moved.
//!
//! [`parse_packagesite`] reads the repository catalogue
//! (`packagesite.yaml`, one JSON manifest per line, extracted from
//! `packagesite.pkg` by the caller), [`resolve`] computes the dependency
//! closure, and [`plan`] lists every file to fetch with its expected
//! SHA-256.
//!
//! Layout and serving: the cache mirrors the official repository path
//! `<cache>/<pkg ABI>/<series>/latest/` (e.g.
//! `<cache>/FreeBSD:15:amd64/26.7/latest/meta.conf`), because OPNsense
//! appends `/${ABI}/<series>/latest` to the configured firmware mirror.
//! [`crate::repo_server`] serves `<cache>` under `/pkgcache` on the mgmt
//! address to the guest only, and the initial `config.xml` sets
//! `system/firmware/mirror` to [`PkgCachePlan::firmware_mirror_url`]. The
//! repository metadata is mirrored unchanged, so the guest's `pkg` still
//! verifies the official catalogue signature (fingerprints) and every
//! package's SHA-256 from that signed catalogue; this is why plain HTTP on
//! the isolated host-only mgmt link is sufficient and no TLS trust has to
//! be installed on the guest. After the plugins are installed the
//! controller resets the mirror to the official default
//! ([`crate::api::OpnApiClient::firmware_reset_mirror`]) and stops the
//! server.

use crate::compat::ReleaseCapabilities;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use url::Url;

/// Repository metadata files that must be mirrored.
pub const REQUIRED_META: [&str; 2] = ["meta.conf", "packagesite.pkg"];
/// Metadata files mirrored when present.
pub const OPTIONAL_META: [&str; 4] = ["meta", "data.pkg", "packagesite.tzst", "data.tzst"];

/// Package cache errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PkgCacheError {
    /// A catalogue line could not be parsed.
    #[error("packagesite line {line}: {reason}")]
    Parse {
        /// 1-based line.
        line: usize,
        /// Reason.
        reason: String,
    },
    /// A package (or dependency) is not in the catalogue.
    #[error("package {name} (required by {required_by}) is not in the repository")]
    Missing {
        /// Name.
        name: String,
        /// Requiring package or `plan`.
        required_by: String,
    },
    /// A manifest path escapes the repository.
    #[error("unsafe repository path {0:?}")]
    UnsafePath(String),
    /// URL construction failed.
    #[error("url: {0}")]
    Url(String),
}

/// Dependency reference in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepRef {
    /// Origin.
    #[serde(default)]
    pub origin: String,
    /// Version.
    #[serde(default)]
    pub version: String,
}

/// One package manifest of `packagesite.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgManifest {
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Repository-relative path (`All/os-squid-1.0.pkg`).
    #[serde(alias = "repopath")]
    pub path: String,
    /// SHA-256 of the package file.
    pub sum: String,
    /// Package file size.
    #[serde(default)]
    pub pkgsize: u64,
    /// Dependencies by name.
    #[serde(default)]
    pub deps: BTreeMap<String, DepRef>,
}

/// Parses `packagesite.yaml` (NDJSON). Blank lines are skipped.
pub fn parse_packagesite(text: &str) -> Result<BTreeMap<String, PkgManifest>, PkgCacheError> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let m: PkgManifest = serde_json::from_str(line).map_err(|e| PkgCacheError::Parse {
            line: i + 1,
            reason: e.to_string(),
        })?;
        if m.path.starts_with('/') || m.path.split('/').any(|c| c == ".." || c.is_empty()) {
            return Err(PkgCacheError::UnsafePath(m.path));
        }
        if m.sum.len() != 64 || !m.sum.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PkgCacheError::Parse {
                line: i + 1,
                reason: format!("bad sum for {}", m.name),
            });
        }
        out.insert(m.name.clone(), m);
    }
    Ok(out)
}

/// URL path prefix under which [`crate::repo_server`] serves the cache.
pub const SERVE_PREFIX: &str = "/pkgcache";

/// Dependency closure of `roots`.
///
/// `preinstalled` maps the packages of the guest image to their installed
/// version (`pkg query '%n %v'` on the image). A package is part of the
/// result unless it is installed at exactly the repository version: plugin
/// packages are routinely built against newer shared dependencies
/// (openssl, php, ...) than the image carries, and `pkg install` then
/// upgrades them, so they must be in the offline cache. Dependencies of
/// up-to-date packages are still traversed. A dependency missing from the
/// catalogue is an error unless it is installed. Sorted by name.
pub fn resolve<'a>(
    index: &'a BTreeMap<String, PkgManifest>,
    roots: &[&str],
    preinstalled: &BTreeMap<String, String>,
) -> Result<Vec<&'a PkgManifest>, PkgCacheError> {
    let mut seen = BTreeSet::new();
    let mut stack: Vec<(String, String)> = roots
        .iter()
        .map(|r| ((*r).to_owned(), "plan".to_owned()))
        .collect();
    let mut out = Vec::new();
    while let Some((name, by)) = stack.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(m) = index.get(&name) else {
            if preinstalled.contains_key(&name) {
                continue;
            }
            return Err(PkgCacheError::Missing {
                name,
                required_by: by,
            });
        };
        for dep in m.deps.keys() {
            stack.push((dep.clone(), name.clone()));
        }
        if preinstalled.get(&name) != Some(&m.version) {
            out.push(m);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// One file to fetch into the cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgFetch {
    /// Source URL.
    pub url: String,
    /// Destination path.
    pub dest: PathBuf,
    /// Expected SHA-256 (`None` for metadata, which `pkg` verifies by
    /// signature).
    pub sha256: Option<String>,
    /// Size if known.
    pub size: Option<u64>,
    /// The file must exist on the mirror.
    pub required: bool,
}

/// Preflight plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgCachePlan {
    /// Upstream repository URL (`.../FreeBSD:15:amd64/26.7/latest/`).
    pub repo_url: String,
    /// Cache root served by [`crate::repo_server`] (`<root>/guest/pkgcache`).
    pub cache_dir: PathBuf,
    /// Repository directory inside the cache
    /// (`<cache_dir>/<pkg ABI>/<series>/latest`).
    pub repo_dir: PathBuf,
    /// Base URL of the served cache (`http://<mgmt host>:<port>/pkgcache`);
    /// see [`Self::firmware_mirror_url`].
    pub serve_base: String,
    /// Repository URL as the guest's `pkg` sees it
    /// (`<serve_base>/<pkg ABI>/<series>/latest/`).
    pub serve_url: String,
    /// Files to fetch.
    pub fetches: Vec<PkgFetch>,
    /// Packages in the closure (`name-version`).
    pub packages: Vec<String>,
    /// Total package bytes.
    pub total_bytes: u64,
}

impl PkgCachePlan {
    /// Value for `system/firmware/mirror` during provisioning
    /// ([`crate::config_xml::document::BootstrapIdentity::pkg_mirror`]).
    /// OPNsense appends `/<ABI>/<series>/latest` to it, which lands in
    /// [`Self::repo_dir`].
    pub fn firmware_mirror_url(&self) -> &str {
        &self.serve_base
    }

    /// Guest-visible URL of a repository-relative file (`meta.conf`,
    /// `All/os-squid-1.7.pkg`).
    pub fn guest_url(&self, rel: &str) -> String {
        format!("{}{rel}", self.serve_url)
    }
}

/// Upstream repository URL for a release.
pub fn repo_url(mirror: &Url, caps: &ReleaseCapabilities) -> Result<Url, PkgCacheError> {
    let mut base = mirror.clone();
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    base.join(&format!("./{}/{}/latest/", caps.pkg_abi, caps.series))
        .map_err(|e| PkgCacheError::Url(e.to_string()))
}

/// Repository directory of a release inside the cache.
pub fn repo_dir(cache_dir: &Path, caps: &ReleaseCapabilities) -> PathBuf {
    cache_dir
        .join(caps.pkg_abi)
        .join(caps.series)
        .join("latest")
}

/// Builds the preflight plan. `serve_host`/`serve_port` are the host mgmt
/// address and port [`crate::repo_server::start`] will bind.
pub fn plan(
    mirror: &Url,
    caps: &ReleaseCapabilities,
    index: &BTreeMap<String, PkgManifest>,
    preinstalled: &BTreeMap<String, String>,
    cache_dir: &Path,
    serve_host: Ipv4Addr,
    serve_port: u16,
) -> Result<PkgCachePlan, PkgCacheError> {
    let repo = repo_url(mirror, caps)?;
    let dir = repo_dir(cache_dir, caps);
    let join = |p: &str| {
        repo.join(p)
            .map(|u| u.to_string())
            .map_err(|e| PkgCacheError::Url(e.to_string()))
    };
    let mut fetches = Vec::new();
    for (names, required) in [(&REQUIRED_META[..], true), (&OPTIONAL_META[..], false)] {
        for m in names {
            fetches.push(PkgFetch {
                url: join(m)?,
                dest: dir.join(m),
                sha256: None,
                size: None,
                required,
            });
        }
    }
    let closure = resolve(index, &crate::compat::REQUIRED_PLUGINS, preinstalled)?;
    let mut total = 0;
    for m in &closure {
        total += m.pkgsize;
        fetches.push(PkgFetch {
            url: join(&m.path)?,
            dest: dir.join(&m.path),
            sha256: Some(m.sum.to_ascii_lowercase()),
            size: Some(m.pkgsize),
            required: true,
        });
    }
    let serve_base = format!("http://{serve_host}:{serve_port}{SERVE_PREFIX}");
    let serve_url = format!("{serve_base}/{}/{}/latest/", caps.pkg_abi, caps.series);
    Ok(PkgCachePlan {
        repo_url: repo.to_string(),
        cache_dir: cache_dir.to_owned(),
        repo_dir: dir,
        serve_base,
        serve_url,
        packages: closure
            .iter()
            .map(|m| format!("{}-{}", m.name, m.version))
            .collect(),
        total_bytes: total,
        fetches,
    })
}

/// Checks a fetched file against the plan.
pub fn verify_fetched(fetch: &PkgFetch, actual_sha256: &str) -> bool {
    fetch
        .sha256
        .as_deref()
        .is_none_or(|e| e.eq_ignore_ascii_case(actual_sha256))
}

/// Human-readable summary of a plan for the preflight report.
pub fn summary(plan: &PkgCachePlan) -> String {
    let mut s = format!(
        "{} packages, {} bytes from {}\n",
        plan.packages.len(),
        plan.total_bytes,
        plan.repo_url
    );
    for p in &plan.packages {
        let _ = writeln!(s, "  {p}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line_v(name: &str, version: &str, deps: &[&str]) -> String {
        let d: BTreeMap<String, DepRef> = deps
            .iter()
            .map(|x| {
                (
                    (*x).to_owned(),
                    DepRef {
                        origin: format!("x/{x}"),
                        version: "1".into(),
                    },
                )
            })
            .collect();
        serde_json::to_string(&PkgManifest {
            name: name.into(),
            version: version.into(),
            path: format!("All/{name}-{version}.pkg"),
            sum: "ab".repeat(32),
            pkgsize: 100,
            deps: d,
        })
        .expect("json")
    }

    fn line(name: &str, deps: &[&str]) -> String {
        line_v(name, "1.0", deps)
    }

    fn site() -> String {
        [
            line("os-squid", &["squid", "php"]),
            line("squid", &["openssl", "libltdl"]),
            line("os-c-icap", &["c-icap"]),
            line("c-icap", &["libltdl"]),
            line("os-clamav", &["clamav"]),
            line("clamav", &["openssl"]),
            line("libltdl", &[]),
            line_v("openssl", "3.5.2", &[]),
            line("php", &[]),
            String::new(),
        ]
        .join("\n")
    }

    fn installed(items: &[(&str, &str)]) -> BTreeMap<String, String> {
        items
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn parse_and_resolve() {
        let idx = parse_packagesite(&site()).expect("parse");
        assert_eq!(idx.len(), 9);
        let pre = installed(&[("php", "1.0"), ("openssl", "3.5.2")]);
        let c = resolve(&idx, &crate::compat::REQUIRED_PLUGINS, &pre).expect("resolve");
        let names: Vec<_> = c.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "c-icap",
                "clamav",
                "libltdl",
                "os-c-icap",
                "os-clamav",
                "os-squid",
                "squid"
            ]
        );
        let mut broken = idx.clone();
        broken.remove("libltdl");
        assert_eq!(
            resolve(&broken, &["os-squid"], &pre),
            Err(PkgCacheError::Missing {
                name: "libltdl".into(),
                required_by: "squid".into()
            })
        );
        // A dependency that is only installed (not in the catalogue) is fine.
        broken.remove("php");
        assert!(
            resolve(
                &broken,
                &["os-squid"],
                &installed(&[("php", "1.0"), ("libltdl", "1.0")])
            )
            .is_ok()
        );
    }

    #[test]
    fn outdated_preinstalled_dependency_is_fetched() {
        let idx = parse_packagesite(&site()).expect("parse");
        // The image ships openssl 3.5.1; the plugins need the repository's 3.5.2.
        let pre = installed(&[("php", "1.0"), ("openssl", "3.5.1")]);
        let c = resolve(&idx, &crate::compat::REQUIRED_PLUGINS, &pre).expect("resolve");
        assert!(
            c.iter()
                .any(|m| m.name == "openssl" && m.version == "3.5.2")
        );
        assert!(!c.iter().any(|m| m.name == "php"));
    }

    #[test]
    fn parse_errors() {
        assert!(matches!(
            parse_packagesite("{"),
            Err(PkgCacheError::Parse { line: 1, .. })
        ));
        let bad_path = line("x", &[]).replace("All/x-1.0.pkg", "../etc/passwd");
        assert!(matches!(
            parse_packagesite(&bad_path),
            Err(PkgCacheError::UnsafePath(_))
        ));
        let bad_sum = line("x", &[]).replace(&"ab".repeat(32), "zz");
        assert!(matches!(
            parse_packagesite(&bad_sum),
            Err(PkgCacheError::Parse { .. })
        ));
    }

    #[test]
    fn plan_lists_metadata_and_closure() {
        let idx = parse_packagesite(&site()).expect("parse");
        let caps = crate::compat::lookup("26.7").expect("caps");
        let m = Url::parse("https://pkg.opnsense.org").expect("u");
        let p = plan(
            &m,
            caps,
            &idx,
            &BTreeMap::new(),
            Path::new("/srv/v/guest/pkgcache"),
            "10.255.253.1".parse().expect("ip"),
            8444,
        )
        .expect("plan");
        assert_eq!(
            p.repo_url,
            "https://pkg.opnsense.org/FreeBSD:15:amd64/26.7/latest/"
        );
        assert_eq!(p.firmware_mirror_url(), "http://10.255.253.1:8444/pkgcache");
        assert_eq!(
            p.serve_url,
            "http://10.255.253.1:8444/pkgcache/FreeBSD:15:amd64/26.7/latest/"
        );
        assert_eq!(
            p.repo_dir,
            Path::new("/srv/v/guest/pkgcache/FreeBSD:15:amd64/26.7/latest")
        );
        assert_eq!(p.packages.len(), 9);
        assert_eq!(p.total_bytes, 900);
        assert_eq!(p.fetches.len(), 6 + 9);
        assert!(p.fetches[0].required && p.fetches[0].url.ends_with("/latest/meta.conf"));
        assert!(!p.fetches[2].required);
        let squid = p
            .fetches
            .iter()
            .find(|f| f.url.ends_with("All/squid-1.0.pkg"))
            .expect("squid");
        assert_eq!(
            squid.dest,
            Path::new("/srv/v/guest/pkgcache/FreeBSD:15:amd64/26.7/latest/All/squid-1.0.pkg")
        );
        assert!(verify_fetched(squid, &"AB".repeat(32)));
        assert!(!verify_fetched(squid, &"00".repeat(32)));
        assert!(verify_fetched(&p.fetches[0], "anything"));
        assert!(summary(&p).contains("os-squid-1.0"));
        let m2 = Url::parse("https://mirror.example/opnsense").expect("u");
        assert_eq!(
            repo_url(&m2, caps).expect("u").as_str(),
            "https://mirror.example/opnsense/FreeBSD:15:amd64/26.7/latest/"
        );
        let mut idx2 = idx.clone();
        idx2.remove("os-clamav");
        assert!(
            plan(
                &m,
                caps,
                &idx2,
                &BTreeMap::new(),
                Path::new("/c"),
                "10.0.0.1".parse().expect("ip"),
                1
            )
            .is_err()
        );
    }

    #[test]
    fn guest_mirror_path_lands_in_the_plan() {
        // OPNsense builds the repository URL as
        // `<firmware mirror>/${ABI}/<series>/latest`; every file pkg asks
        // for must resolve to a planned destination through the server.
        let idx = parse_packagesite(&site()).expect("parse");
        let caps = crate::compat::lookup("26.7").expect("caps");
        let m = Url::parse("https://pkg.opnsense.org").expect("u");
        let p = plan(
            &m,
            caps,
            &idx,
            &BTreeMap::new(),
            Path::new("/srv/v/guest/pkgcache"),
            "10.255.253.1".parse().expect("ip"),
            8444,
        )
        .expect("plan");
        let opnsense_repo = format!(
            "{}/{}/{}/latest",
            p.firmware_mirror_url(),
            caps.pkg_abi,
            caps.series
        );
        for rel in ["meta.conf", "packagesite.pkg", "All/os-squid-1.0.pkg"] {
            let url = Url::parse(&format!("{opnsense_repo}/{rel}")).expect("url");
            assert_eq!(url.as_str(), p.guest_url(rel));
            let local = crate::repo_server::resolve_request_path(&p.cache_dir, url.path())
                .expect("served path");
            assert!(
                p.fetches.iter().any(|f| f.dest == local),
                "{rel} -> {} not planned",
                local.display()
            );
        }
    }
}
