//! Requirements: PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429c8704-1975-4823-930c-eb5dde0c4572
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
use crate::pkgsum::{PkgSum, SumHasher};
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
    pub path: String,
    /// Checksum of the package file in the catalogue form
    /// ([`crate::pkgsum::PkgSum`]: BLAKE2b-512 `2$<base32>` in pkg 2.x
    /// repositories, SHA-256 hex in older ones).
    pub sum: String,
    /// Package file size.
    #[serde(default)]
    pub pkgsize: u64,
    /// Dependencies by name.
    #[serde(default)]
    pub deps: BTreeMap<String, DepRef>,
    /// Shared libraries the package links against.
    #[serde(default)]
    pub shlibs_required: Vec<String>,
    /// Shared libraries the package provides.
    #[serde(default)]
    pub shlibs_provided: Vec<String>,
}

/// A catalogue line as `pkg` writes it: pkg 2.x repositories carry both
/// `path` and `repopath` (live 26.7 finding), older ones one of them.
#[derive(Deserialize)]
struct RawManifest {
    name: String,
    version: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    repopath: Option<String>,
    sum: String,
    #[serde(default)]
    pkgsize: u64,
    #[serde(default)]
    deps: BTreeMap<String, DepRef>,
    #[serde(default)]
    shlibs_required: Vec<String>,
    #[serde(default)]
    shlibs_provided: Vec<String>,
}

/// Parses `packagesite.yaml` (NDJSON). Blank lines are skipped.
pub fn parse_packagesite(text: &str) -> Result<BTreeMap<String, PkgManifest>, PkgCacheError> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parse = |reason: String| PkgCacheError::Parse {
            line: i + 1,
            reason,
        };
        let raw: RawManifest = serde_json::from_str(line).map_err(|e| parse(e.to_string()))?;
        let path = match (raw.path, raw.repopath) {
            (Some(p), Some(r)) if p != r => {
                return Err(parse(format!(
                    "path {p:?} and repopath {r:?} of {} differ",
                    raw.name
                )));
            }
            (Some(p), _) | (None, Some(p)) => p,
            (None, None) => return Err(parse(format!("no path for {}", raw.name))),
        };
        if path.starts_with('/') || path.split('/').any(|c| c == ".." || c.is_empty()) {
            return Err(PkgCacheError::UnsafePath(path));
        }
        if PkgSum::parse(&raw.sum).is_none() {
            return Err(parse(format!("bad sum for {}", raw.name)));
        }
        let m = PkgManifest {
            name: raw.name,
            version: raw.version,
            path,
            sum: raw.sum,
            pkgsize: raw.pkgsize,
            deps: raw.deps,
            shlibs_required: raw.shlibs_required,
            shlibs_provided: raw.shlibs_provided,
        };
        out.insert(m.name.clone(), m);
    }
    Ok(out)
}

/// URL path prefix under which [`crate::repo_server`] serves the cache.
pub const SERVE_PREFIX: &str = "/pkgcache";

/// The package manager itself. `pkg install` first upgrades `pkg` when the
/// repository carries a newer one ("New version of pkg detected; it needs
/// to be installed first", live 26.7 finding), so it is a closure root
/// whenever the catalogue lists it.
pub const PKG_SELF: &str = "pkg";

/// The OPNsense core package. OPNsense installs plugins only on a core
/// that matches the repository (`install.sh`: "Installation out of date",
/// live 26.7 finding: the 26.7 image against the 26.7.11 `latest`
/// catalogue), so provisioning updates the core first
/// (`/api/core/firmware/update`, i.e. `pkg upgrade`). Its closure, with
/// the shared-library providers, covers every package that update
/// replaces.
pub const CORE_PACKAGE: &str = "opnsense";

/// Dependency closure of `roots`.
///
/// `preinstalled` maps the packages of the guest image to their installed
/// version (`pkg query '%n %v'` on the image). A package is part of the
/// result unless it is installed at exactly the repository version: plugin
/// packages are routinely built against newer shared dependencies
/// (openssl, php, ...) than the image carries, and `pkg install` then
/// upgrades them, so they must be in the offline cache. Dependencies of
/// up-to-date packages are still traversed. A dependency missing from the
/// catalogue is an error unless it is installed.
///
/// Shared libraries count as dependencies too: `pkg` satisfies a required
/// library with the installed provider and upgrades that provider when
/// the repository has a newer one, even if the dependency by name is
/// another package (live 26.7 finding: squid depends on `openssl` but the
/// image's `openssl35` provides `libssl.so.17` and is upgraded). Every
/// catalogue provider of a library required by the closure is therefore
/// part of it; libraries without a catalogue provider belong to the base
/// system. Sorted by name.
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
    let mut providers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for m in index.values() {
        for lib in &m.shlibs_provided {
            providers.entry(lib).or_default().push(&m.name);
        }
    }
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
        for lib in &m.shlibs_required {
            for p in providers.get(lib.as_str()).into_iter().flatten() {
                stack.push(((*p).to_owned(), name.clone()));
            }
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
    /// Expected catalogue checksum ([`PkgSum`] form; `None` for metadata,
    /// which `pkg` verifies by signature).
    pub sum: Option<String>,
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
                sum: None,
                size: None,
                required,
            });
        }
    }
    let mut roots: Vec<&str> = crate::compat::REQUIRED_PLUGINS.to_vec();
    for extra in [PKG_SELF, CORE_PACKAGE] {
        if index.contains_key(extra) {
            roots.push(extra);
        }
    }
    let closure = resolve(index, &roots, preinstalled)?;
    let mut total = 0;
    for m in &closure {
        total += m.pkgsize;
        fetches.push(PkgFetch {
            url: join(&m.path)?,
            dest: dir.join(&m.path),
            sum: Some(m.sum.clone()),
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

impl PkgFetch {
    /// A streaming verifier of the fetched bytes (`None`: the file has no
    /// catalogue checksum; metadata is verified by `pkg`'s signature
    /// check). A malformed checksum yields a verifier that never matches.
    pub fn hasher(&self) -> Option<SumHasher> {
        let sum = self.sum.as_deref()?;
        Some(
            PkgSum::parse(sum)
                .unwrap_or_else(|| PkgSum::Blake2bBase32(String::new()))
                .hasher(),
        )
    }
}

/// Checks fetched bytes against the plan.
pub fn verify_fetched(fetch: &PkgFetch, data: &[u8]) -> bool {
    fetch.hasher().is_none_or(|mut h| {
        h.update(data);
        h.matches()
    })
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
            sum: PkgSum::blake2b_of(name.as_bytes()),
            pkgsize: 100,
            deps: d,
            shlibs_required: Vec::new(),
            shlibs_provided: Vec::new(),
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

    /// Live 26.7 finding: pkg 2.x catalogue lines carry `path` and
    /// `repopath` and a BLAKE2b `2$` checksum.
    #[test]
    fn pkg2_catalogue_lines_parse() {
        let sum = "2$xdged1i5p6dho84zgctgpca57ia7giypac4pprums67emrd3zyo9rbxoxfj89h7thb9kpt63zfqsgwtkscu5ig773xbeasf3g5imq4d";
        let line = format!(
            r#"{{"name":"zip","origin":"archivers/zip","version":"3.0_7","abi":"FreeBSD:15:amd64","sum":"{sum}","flatsize":472817,"path":"All/zip-3.0_7.pkg","repopath":"All/zip-3.0_7.pkg","pkgsize":157303,"annotations":{{"FreeBSD_version":"1501000"}}}}"#
        );
        let idx = parse_packagesite(&line).expect("parse");
        assert_eq!(idx["zip"].path, "All/zip-3.0_7.pkg");
        assert_eq!(idx["zip"].sum, sum);
        let only_repopath = line.replace(r#""path":"All/zip-3.0_7.pkg","#, "");
        assert_eq!(
            parse_packagesite(&only_repopath).expect("parse")["zip"].path,
            "All/zip-3.0_7.pkg"
        );
        let differ = line.replace(
            r#""repopath":"All/zip-3.0_7.pkg""#,
            r#""repopath":"All/x.pkg""#,
        );
        assert!(matches!(
            parse_packagesite(&differ),
            Err(PkgCacheError::Parse { .. })
        ));
        let none = only_repopath.replace(r#""repopath":"All/zip-3.0_7.pkg","#, "");
        assert!(matches!(
            parse_packagesite(&none),
            Err(PkgCacheError::Parse { .. })
        ));
        let legacy = line.replace(sum, &"AB".repeat(32));
        assert!(parse_packagesite(&legacy).is_ok());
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
        let bad_sum = line("x", &[]).replace(&PkgSum::blake2b_of(b"x"), "zz");
        assert!(matches!(
            parse_packagesite(&bad_sum),
            Err(PkgCacheError::Parse { .. })
        ));
    }

    /// Live 26.7 finding: squid depends on `openssl` by name, but `pkg`
    /// keeps the image's `openssl35` (same `libssl.so.17`) and upgrades it.
    #[test]
    fn providers_of_required_shared_libraries_join_the_closure() {
        let lib = |name: &str, req: &[&str], prov: &[&str]| {
            let mut v: serde_json::Value = serde_json::from_str(&line(name, &[])).expect("json");
            v["shlibs_required"] = serde_json::json!(req);
            v["shlibs_provided"] = serde_json::json!(prov);
            v.to_string()
        };
        let text = [
            lib("os-squid", &[], &[]),
            lib("os-c-icap", &[], &[]),
            lib("os-clamav", &[], &[]),
            lib("squid", &["libssl.so.17", "libc.so.7"], &[]),
            lib("openssl", &[], &["libssl.so.17"]),
            lib("openssl35", &[], &["libssl.so.17"]),
            lib("unrelated", &[], &["libfoo.so.1"]),
        ]
        .join("\n");
        let mut idx = parse_packagesite(&text).expect("parse");
        idx.get_mut("os-squid").expect("os-squid").deps.insert(
            "squid".into(),
            DepRef {
                origin: "www/squid".into(),
                version: "1".into(),
            },
        );
        let c = resolve(&idx, &crate::compat::REQUIRED_PLUGINS, &BTreeMap::new()).expect("resolve");
        let names: Vec<_> = c.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "openssl",
                "openssl35",
                "os-c-icap",
                "os-clamav",
                "os-squid",
                "squid"
            ]
        );
        assert_eq!(
            idx["squid"].shlibs_required,
            vec!["libssl.so.17", "libc.so.7"]
        );
    }

    #[test]
    fn a_newer_pkg_in_the_catalogue_is_cached_for_its_self_upgrade() {
        let mut text = site();
        text.push_str(&line_v("pkg", "2.8.4_2,1", &[]));
        text.push('\n');
        let idx = parse_packagesite(&text).expect("parse");
        let caps = crate::compat::lookup("26.7").expect("caps");
        let m = Url::parse("https://pkg.opnsense.org").expect("u");
        let at = |pre: &BTreeMap<String, String>| {
            plan(
                &m,
                caps,
                &idx,
                pre,
                Path::new("/c"),
                "10.0.0.1".parse().expect("ip"),
                1,
            )
            .expect("plan")
            .packages
        };
        assert!(at(&installed(&[("pkg", "2.3.1_1")])).contains(&"pkg-2.8.4_2,1".to_owned()));
        assert!(
            !at(&installed(&[("pkg", "2.8.4_2,1")]))
                .iter()
                .any(|p| p.starts_with("pkg-"))
        );

        // The core and its dependencies are cached for the core update.
        let mut text = site();
        text.push_str(&line_v("opnsense", "26.7.11p1", &["lighttpd"]));
        text.push('\n');
        text.push_str(&line_v("lighttpd", "1.4.85_1", &[]));
        text.push('\n');
        let idx = parse_packagesite(&text).expect("parse");
        let p = plan(
            &m,
            caps,
            &idx,
            &BTreeMap::new(),
            Path::new("/c"),
            "10.0.0.1".parse().expect("ip"),
            1,
        )
        .expect("plan");
        assert!(p.packages.contains(&"opnsense-26.7.11p1".to_owned()));
        assert!(p.packages.contains(&"lighttpd-1.4.85_1".to_owned()));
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
        assert!(verify_fetched(squid, b"squid"));
        assert!(!verify_fetched(squid, b"tampered"));
        assert!(verify_fetched(&p.fetches[0], b"anything"));
        let mut broken = squid.clone();
        broken.sum = Some("not a sum".into());
        assert!(!verify_fetched(&broken, b"squid"));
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
