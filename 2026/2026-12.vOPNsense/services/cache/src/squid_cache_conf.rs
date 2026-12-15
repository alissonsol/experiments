//! Requirements: CACHE-001, CACHE-002, CACHE-003, CACHE-004, CACHE-005, CACHE-006, CACHE-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4213067f-1d62-4fbb-baa1-d08a857e9de7
//!
//! Renders `/usr/local/etc/squid/vop_cache.conf` (design 18.2) from the
//! template `packaging/opnsense/templates/squid-cache/vop_cache.conf.tera`.
//!
//! Profiles:
//! * [`CacheProfile::Normal`] — `cache_dir` sized by the capacity plan;
//! * [`CacheProfile::SmallQuota`] — AT-20 test profile, `cache_dir ... 256`;
//!
//! and the disabled variant (`enabled = false`): `cache deny all`,
//! `store_miss deny all`, `send_hit deny all`, with the `cache_dir` kept so
//! objects persist (CACHE-007) while the proxy keeps running (CACHE-008).
//!
//! The maximum object size is always rendered exactly in bytes. A ceiling
//! larger than the store is reported as a warning, never silently
//! truncated (CACHE-002).
//!
//! Location and load order: the file has one canonical location,
//! [`CONF_PATH`], outside the `pre-auth/` and `post-auth/` directories that
//! os-squid includes by glob ([`SQUID_GLOB_DIRS`]). Its only loader is the
//! last line of the proxy include `pre-auth/50-vopnsense.conf`
//! (`vop_proxy::squid_conf::CACHE_INCLUDE_PATH`), so it is loaded once and
//! after the `vop_enrolled` helper and the localhost-only PURGE / cache
//! manager rules it relies on (the `vop_purge` ACL is defined there, not
//! here). The OPNsense proxy model renders no `cache_dir`; its
//! `cache_store_log` line (rendered after the includes) carries the same
//! [`STORE_LOG`] value as this file.
//! [`check_effective_config`] verifies that on the running guest.

use crate::capacity::{SQUID_MB, SwapWatermarks};
use crate::error::CacheError;
use crate::signed_url::SIGNED_URL_FILE_PATH;
use serde::{Deserialize, Serialize};
use vop_contracts::guest::{GuestFileTarget, GuestFileWrite};
use vop_domain::config::DEFAULT_CACHE_MAX_OBJECT;
use vop_domain::units::Bytes;

/// The template source.
pub const TEMPLATE: &str =
    include_str!("../../../packaging/opnsense/templates/squid-cache/vop_cache.conf.tera");
/// Guest path of the rendered file (its single canonical location,
/// [`GuestFileTarget::SquidCacheInclude`]).
pub const CONF_PATH: &str = "/usr/local/etc/squid/vop_cache.conf";
/// Directories whose `*.conf` files os-squid includes by glob; the cache
/// include must never be placed in one of them (it would load twice).
pub const SQUID_GLOB_DIRS: [&str; 2] = [
    "/usr/local/etc/squid/pre-auth/",
    "/usr/local/etc/squid/post-auth/",
];
/// `cache_store_log` destination (guestd tails `/var/log/squid/store.log`).
/// It is exactly the line os-squid renders with `storeLog = 1`: os-squid
/// writes `cache_store_log` after the pre-auth includes whenever its model
/// has the field (always, on 26.7), so the last line wins. With `storeLog
/// = 0` it renders `cache_store_log none` and the store log was lost (live
/// 26.7 VM: guestd's effective-config check refused the proxy restart).
pub const STORE_LOG: &str = "stdio:/var/log/squid/store.log";
/// Mount point of the dedicated cache disk (`vdb`, UFS) in the guest
/// (design 18.1). Never a `cache_dir` itself and never deleted: every
/// `cache_dir` generation is a subdirectory of it, so the store always
/// lives on the cache disk and never shares a path with the `cache_dir`
/// OPNsense's own template would emit for its local cache.
pub const CACHE_MOUNT: &str = "/var/squid/cache";
/// Parent of every `cache_dir` generation (purge swaps directories).
pub const CACHE_DIR_PARENT: &str = "/var/squid/cache/";
/// Default `cache_dir` path (generation 0).
pub const DEFAULT_CACHE_DIR: &str = "/var/squid/cache/g0";
/// guestd binary that also serves as the Squid external ACL helper.
pub const GUESTD_PATH: &str = "/usr/local/vopnsense/bin/vop-guestd";
/// Helper name passed to `vop-guestd aclhelper <name>` for admission. It
/// must be accepted by guestd's `helper_tables` (a valid `vop_*` alias
/// name; guestd answers from its `vop_admission` snapshot table).
pub const ADMISSION_HELPER: &str = "vop_admission";
/// `concurrency=` of the external ACL helpers (guestd's documented
/// protocol: `[channel-id] %SRC` per line).
pub const HELPER_CONCURRENCY: u32 = 50;
/// `cache_dir` size of the AT-20 small-quota test profile, in Squid MB.
pub const SMALL_QUOTA_MB: u64 = 256;
/// Squid `aufs` L1 directories.
pub const AUFS_L1: u32 = 64;
/// Squid `aufs` L2 directories.
pub const AUFS_L2: u32 = 256;

/// Rendering profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheProfile {
    /// Production sizing.
    Normal,
    /// AT-20 eviction-order test (`cache_dir` 256 MB).
    SmallQuota,
}

impl CacheProfile {
    fn name(self) -> &'static str {
        match self {
            CacheProfile::Normal => "normal",
            CacheProfile::SmallQuota => "small_quota_test",
        }
    }
}

/// Inputs of the renderer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfInput {
    /// Caching enabled.
    pub enabled: bool,
    /// Profile.
    pub profile: CacheProfile,
    /// `cache_dir` path (a subdirectory of [`CACHE_MOUNT`]).
    pub cache_dir_path: String,
    /// `cache_dir` size in Squid MB (ignored by [`CacheProfile::SmallQuota`]).
    pub cache_dir_mb: u64,
    /// Maximum complete object size, inclusive.
    pub max_object: Bytes,
    /// Swap watermarks (reclamation tuning).
    pub watermarks: SwapWatermarks,
}

impl CacheConfInput {
    /// Production defaults for a given store size: enabled, default path,
    /// 32 GiB maximum, Squid default watermarks.
    pub fn normal(cache_dir_mb: u64) -> Self {
        CacheConfInput {
            enabled: true,
            profile: CacheProfile::Normal,
            cache_dir_path: DEFAULT_CACHE_DIR.to_owned(),
            cache_dir_mb,
            max_object: DEFAULT_CACHE_MAX_OBJECT,
            watermarks: SwapWatermarks::default(),
        }
    }

    /// Effective `cache_dir` size in MB for the profile.
    pub fn effective_cache_dir_mb(&self) -> u64 {
        match self.profile {
            CacheProfile::Normal => self.cache_dir_mb,
            CacheProfile::SmallQuota => SMALL_QUOTA_MB,
        }
    }
}

/// Non-fatal findings reported with the rendered file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfWarning {
    /// The configured maximum object exceeds the store size; such objects
    /// cannot be admitted (reported, not truncated).
    MaxObjectExceedsStore {
        /// Configured maximum.
        max_object: Bytes,
        /// Store size.
        store: Bytes,
    },
}

/// Rendered file plus warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedCacheConf {
    /// File content.
    pub content: String,
    /// Warnings.
    pub warnings: Vec<ConfWarning>,
}

/// Validates a `cache_dir` path: `/var/squid/cache/<name>` (one level
/// below [`CACHE_MOUNT`], on the cache disk) with `[A-Za-z0-9._-]`. The
/// mount point itself is rejected.
pub fn validate_cache_dir_path(path: &str) -> Result<(), CacheError> {
    let name = path.strip_prefix(CACHE_DIR_PARENT).ok_or_else(|| {
        CacheError::InvalidConfig(format!("cache_dir must be under {CACHE_DIR_PARENT}"))
    })?;
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(CacheError::InvalidConfig(format!(
            "invalid cache_dir path {path:?}"
        )))
    }
}

/// Renders `vop_cache.conf`.
pub fn render(input: &CacheConfInput) -> Result<RenderedCacheConf, CacheError> {
    validate_cache_dir_path(&input.cache_dir_path)?;
    let mb = input.effective_cache_dir_mb();
    if mb == 0 {
        return Err(CacheError::InvalidConfig(
            "cache_dir size is 0 MB; no capacity for a cache store".into(),
        ));
    }
    if input.max_object == Bytes::ZERO {
        return Err(CacheError::InvalidConfig(
            "maximum object size must be at least 1 byte".into(),
        ));
    }
    let w = input.watermarks;
    if !(w.low < w.high && w.high <= 100 && w.low > 0) {
        return Err(CacheError::InvalidConfig(format!(
            "invalid swap watermarks {}/{}",
            w.low, w.high
        )));
    }
    let store = Bytes(mb.saturating_mul(SQUID_MB));
    let mut warnings = Vec::new();
    if input.max_object > store {
        warnings.push(ConfWarning::MaxObjectExceedsStore {
            max_object: input.max_object,
            store,
        });
    }

    let mut ctx = tera::Context::new();
    ctx.insert("profile", input.profile.name());
    ctx.insert("enabled", &input.enabled);
    ctx.insert("cache_dir_path", input.cache_dir_path.as_str());
    ctx.insert("cache_dir_mb", &mb.to_string());
    ctx.insert("swap_low", &w.low.to_string());
    ctx.insert("swap_high", &w.high.to_string());
    ctx.insert("max_object_bytes", &input.max_object.get().to_string());
    ctx.insert("max_object_exact", &input.max_object.exact());
    ctx.insert("signed_url_file", SIGNED_URL_FILE_PATH);
    ctx.insert("admission_helper", ADMISSION_HELPER);
    ctx.insert("helper_concurrency", &HELPER_CONCURRENCY.to_string());
    ctx.insert("guestd_path", GUESTD_PATH);
    ctx.insert("store_log", STORE_LOG);

    let mut t = tera::Tera::new();
    t.autoescape_on(Vec::<&str>::new());
    t.add_raw_template("vop_cache.conf", TEMPLATE)
        .map_err(|e| CacheError::Template(e.to_string()))?;
    let content = t
        .render("vop_cache.conf", &ctx)
        .map_err(|e| CacheError::Template(e.to_string()))?;
    Ok(RenderedCacheConf { content, warnings })
}

/// Renders `vop_cache.conf` as a ready, validated guest file write for
/// [`GuestFileTarget::SquidCacheInclude`] ([`CONF_PATH`]), with the
/// renderer warnings.
pub fn conf_file(input: &CacheConfInput) -> Result<(GuestFileWrite, Vec<ConfWarning>), CacheError> {
    let r = render(input)?;
    let f = GuestFileWrite::new(GuestFileTarget::SquidCacheInclude, r.content);
    f.validate()
        .map_err(|e| CacheError::InvalidConfig(e.to_string()))?;
    Ok((f, r.warnings))
}

/// A parsed directive line (`name args...`), comments and blanks removed.
/// Used by tests and by guestd to check a deployed file.
pub fn directives(conf: &str) -> Vec<(String, Vec<String>)> {
    conf.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            it.next()
                .map(|n| (n.to_owned(), it.map(str::to_owned).collect()))
        })
        .collect()
}

/// A conflict between `vop_cache.conf` and the rest of the effective Squid
/// configuration (OPNsense's own template, other includes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectiveConfIssue {
    /// The rendered `cache_dir` is absent from the effective configuration
    /// (include missing or not reached).
    CacheDirMissing {
        /// Expected path.
        path: String,
    },
    /// More than one `cache_dir` uses the same path (Squid refuses or
    /// corrupts the store).
    DuplicateCacheDirPath {
        /// The path.
        path: String,
        /// Occurrences.
        count: usize,
    },
    /// A `cache_dir` other than the rendered one is configured (e.g.
    /// OPNsense's local cache on disk): vOPNsense owns the single store.
    ForeignCacheDir {
        /// Its path.
        path: String,
    },
    /// `maximum_object_size` takes a value other than the rendered one at
    /// the end of the configuration: a later directive overrides the
    /// configured maximum (CACHE-002 forbids silent truncation).
    MaximumObjectSizeOverridden {
        /// Effective value as written (e.g. `4 MB`).
        effective: String,
        /// Rendered value.
        expected: String,
    },
    /// The effective `cache_store_log` is not [`STORE_LOG`] (e.g. a later
    /// `cache_store_log none`): the inventory gets no SWAPOUT/RELEASE
    /// events.
    StoreLogOverridden {
        /// Effective value (`none` when never set: Squid's default).
        effective: String,
    },
    /// The first rule of an access list this file owns (`cache`,
    /// `store_miss`, `send_hit`) comes from elsewhere and precedes ours
    /// (first match wins), e.g. a `cache deny all` of the OPNsense
    /// template rendered before the include.
    ForeignRuleFirst {
        /// Directive name.
        directive: String,
        /// The foreign rule's arguments.
        rule: String,
    },
}

impl EffectiveConfIssue {
    /// One-line operator text (cache configuration fault).
    pub fn describe(&self) -> String {
        match self {
            EffectiveConfIssue::CacheDirMissing { path } => {
                format!("cache_dir {path} is not in the effective configuration")
            }
            EffectiveConfIssue::DuplicateCacheDirPath { path, count } => {
                format!("cache_dir {path} is configured {count} times")
            }
            EffectiveConfIssue::ForeignCacheDir { path } => {
                format!("foreign cache_dir {path}")
            }
            EffectiveConfIssue::MaximumObjectSizeOverridden {
                effective,
                expected,
            } => format!("maximum_object_size is {effective}, expected {expected}"),
            EffectiveConfIssue::StoreLogOverridden { effective } => {
                format!("cache_store_log is {effective}, expected {STORE_LOG}")
            }
            EffectiveConfIssue::ForeignRuleFirst { directive, rule } => {
                format!("a foreign `{directive} {rule}` precedes the vOPNsense rules")
            }
        }
    }
}

/// Extracts the directive text of one effective-configuration line. Accepts
/// plain configuration lines and `squid -k parse` diagnostics of the form
/// `2026/12/14 10:00:00| Processing: cache_dir aufs ...`.
fn effective_directive(line: &str) -> Option<&str> {
    let l = match line.find("Processing: ") {
        Some(i) => &line[i + "Processing: ".len()..],
        None => line,
    };
    let l = l.trim();
    (!l.is_empty() && !l.starts_with('#')).then_some(l)
}

/// Checks the effective Squid configuration — `squid -k parse` output, or
/// `squid.conf` with every include expanded in order — against the
/// rendered input. guestd runs this after `configctl proxy reload`
/// and reports any issue as a cache configuration fault (the proxy keeps
/// running). An empty result means no conflict was found.
pub fn check_effective_config(effective: &str, input: &CacheConfInput) -> Vec<EffectiveConfIssue> {
    // The first rendered rule of each owned list (when rendering fails no
    // ordering check is possible; the other checks still run).
    let rendered = render(input)
        .map(|r| directives(&r.content))
        .unwrap_or_default();
    check_effective(
        effective,
        &input.cache_dir_path,
        &format!("{} bytes", input.max_object.get()),
        &rendered,
    )
}

/// [`check_effective_config`] against the `vop_cache.conf` text found on
/// the guest instead of the render input: the expected `cache_dir` path,
/// `maximum_object_size` and first rules come from the include itself
/// (guestd does not know the controller's [`CacheConfInput`]). An include
/// without a `cache_dir` expects none (`CacheDirMissing` is not reported
/// then; foreign stores still are).
pub fn check_effective_include(effective: &str, include: &str) -> Vec<EffectiveConfIssue> {
    let rendered = directives(include);
    let arg = |name: &str, idx: usize| {
        rendered
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, a)| a.get(idx).cloned())
    };
    let path = arg("cache_dir", 1).unwrap_or_default();
    let max = rendered
        .iter()
        .rfind(|(n, _)| n == "maximum_object_size")
        .map(|(_, a)| a.join(" "))
        .unwrap_or_else(|| "(Squid default)".to_owned());
    let mut issues = check_effective(effective, path.trim_end_matches('/'), &max, &rendered);
    if path.is_empty() {
        issues.retain(|i| !matches!(i, EffectiveConfIssue::CacheDirMissing { .. }));
    }
    issues
}

/// The checks of [`check_effective_config`] with explicit expectations:
/// `cache_dir_path` (our store), `expected_max` (`maximum_object_size`
/// arguments) and the rendered directives (first rule of each owned list).
fn check_effective(
    effective: &str,
    cache_dir_path: &str,
    expected_max: &str,
    rendered: &[(String, Vec<String>)],
) -> Vec<EffectiveConfIssue> {
    const OWNED_LISTS: [&str; 3] = ["cache", "store_miss", "send_hit"];
    let mut issues = Vec::new();
    let mut ours = 0usize;
    let mut foreign: Vec<String> = Vec::new();
    let mut last_max: Option<String> = None;
    let mut store_log: Option<String> = None;
    let mut first_rule: Vec<(String, String)> = Vec::new();
    let expected_first = |name: &str| {
        rendered
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, a)| a.join(" "))
    };
    for line in effective.lines().filter_map(effective_directive) {
        let mut it = line.split_whitespace();
        let name = it.clone().next().unwrap_or_default();
        if OWNED_LISTS.contains(&name) && !first_rule.iter().any(|(n, _)| n == name) {
            first_rule.push((
                name.to_owned(),
                it.clone().skip(1).collect::<Vec<_>>().join(" "),
            ));
        }
        match it.next() {
            Some("cache_store_log") => store_log = Some(it.collect::<Vec<_>>().join(" ")),
            Some("cache_dir") => {
                let _type = it.next();
                let Some(path) = it.next() else { continue };
                if path.trim_end_matches('/') == cache_dir_path {
                    ours += 1;
                } else {
                    foreign.push(path.to_owned());
                }
            }
            Some("maximum_object_size") => last_max = Some(it.collect::<Vec<_>>().join(" ")),
            _ => {}
        }
    }
    match ours {
        0 => issues.push(EffectiveConfIssue::CacheDirMissing {
            path: cache_dir_path.to_owned(),
        }),
        1 => {}
        n => issues.push(EffectiveConfIssue::DuplicateCacheDirPath {
            path: cache_dir_path.to_owned(),
            count: n,
        }),
    }
    foreign.sort();
    foreign.dedup();
    issues.extend(
        foreign
            .into_iter()
            .map(|path| EffectiveConfIssue::ForeignCacheDir { path }),
    );
    let effective_max = last_max.unwrap_or_else(|| "(Squid default)".to_owned());
    if effective_max != expected_max {
        issues.push(EffectiveConfIssue::MaximumObjectSizeOverridden {
            effective: effective_max,
            expected: expected_max.to_owned(),
        });
    }
    let store_log = store_log.unwrap_or_else(|| "none".to_owned());
    if store_log != STORE_LOG {
        issues.push(EffectiveConfIssue::StoreLogOverridden {
            effective: store_log,
        });
    }
    for (directive, rule) in first_rule {
        if expected_first(&directive).is_some_and(|e| e != rule) {
            issues.push(EffectiveConfIssue::ForeignRuleFirst { directive, rule });
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn golden(name: &str, actual: &str) {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(name);
        if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, actual).expect("write golden");
        }
        let expected =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(
            actual, expected,
            "golden mismatch for {name}; set VOP_UPDATE_GOLDEN=1 to regenerate"
        );
    }

    fn lines_of(d: &[(String, Vec<String>)], name: &str) -> Vec<String> {
        d.iter()
            .filter(|(n, _)| n == name)
            .map(|(_, a)| a.join(" "))
            .collect()
    }

    #[test]
    fn default_golden_and_semantics() {
        let r = render(&CacheConfInput::normal(756_000)).expect("render");
        assert!(r.warnings.is_empty());
        golden("vop_cache.default.conf", &r.content);
        let d = directives(&r.content);
        assert_eq!(
            lines_of(&d, "cache_dir"),
            vec!["aufs /var/squid/cache/g0 756000 64 256"]
        );
        assert_eq!(
            lines_of(&d, "maximum_object_size"),
            vec!["34359738368 bytes"]
        );
        assert_eq!(lines_of(&d, "minimum_object_size"), vec!["0 bytes"]);
        assert_eq!(lines_of(&d, "cache_replacement_policy"), vec!["lru"]);
        assert_eq!(lines_of(&d, "memory_replacement_policy"), vec!["lru"]);
        assert_eq!(lines_of(&d, "quick_abort_min"), vec!["0 KB"]);
        assert_eq!(lines_of(&d, "quick_abort_max"), vec!["0 KB"]);
        assert_eq!(lines_of(&d, "range_offset_limit"), vec!["0"]);
        assert!(
            r.content.lines().any(|l| l == "range_offset_limit 0"),
            "explicit 0, never `none`"
        );
        assert_eq!(
            lines_of(&d, "cache"),
            vec![
                "deny vop_cred",
                "deny vop_proxycred",
                "deny vop_cookie",
                "deny vop_signed",
                "allow all"
            ]
        );
        assert_eq!(lines_of(&d, "cache_store_log"), vec![STORE_LOG]);
        let pos = |n: &str| d.iter().position(|(x, _)| x == n).expect(n);
        assert!(
            pos("maximum_object_size") < pos("cache_dir"),
            "global maximum precedes the store"
        );
        // PURGE/manager rules and the vop_purge ACL live in the proxy include.
        assert!(!r.content.contains("vop_purge"));
        assert_eq!(
            lines_of(&d, "store_miss"),
            vec![
                "deny vop_setcookie",
                "deny vop_cred",
                "deny vop_proxycred",
                "deny vop_cookie",
                "deny vop_signed",
                "deny !vop_admission"
            ]
        );
        assert_eq!(lines_of(&d, "send_hit"), vec!["deny !vop_enrolled_only"]);
        assert!(
            lines_of(&d, "refresh_pattern").is_empty(),
            "no refresh_pattern overrides (CACHE-003)"
        );
        for banned in [
            "override-expire",
            "ignore-no-store",
            "ignore-private",
            "ignore-reload",
            "override-lastmod",
        ] {
            assert!(
                !d.iter().any(|(_, a)| a.iter().any(|x| x == banned)),
                "{banned}"
            );
        }
        let acls = lines_of(&d, "acl");
        // Live 26.7 (Squid 7.7): a header ACL keeps the header name of its
        // first declaration ("Attempt to change the value of the
        // header-name argument in a subsequent acl declaration").
        let mut header_of: std::collections::BTreeMap<&str, &str> = Default::default();
        for a in &acls {
            let w: Vec<&str> = a.split_whitespace().collect();
            if w.len() >= 3 && w[1].ends_with("_header") {
                let first = *header_of.entry(w[0]).or_insert(w[2]);
                assert_eq!(first, w[2], "header ACL {} names two headers", w[0]);
            }
        }
        for needed in [
            "vop_cred req_header Authorization .",
            "vop_proxycred req_header Proxy-Authorization .",
            "vop_cookie req_header Cookie .",
            "vop_setcookie rep_header Set-Cookie .",
            "vop_signed url_regex -i \"/usr/local/etc/squid/vop_signed_url.txt\"",
            "vop_enrolled_only external vop_enrolled",
            "vop_admission external vop_admission",
        ] {
            assert!(acls.iter().any(|a| a == needed), "missing acl {needed}");
        }
        let ext = lines_of(&d, "external_acl_type");
        assert_eq!(ext.len(), 1);
        let ext: Vec<&str> = ext[0].split_whitespace().collect();
        assert_eq!(ext[0], "vop_admission");
        assert!(ext.contains(&"concurrency=50"));
        assert_eq!(
            &ext[ext.len() - 4..],
            ["%SRC", GUESTD_PATH, "aclhelper", ADMISSION_HELPER]
        );
        // Every ACL used by an access rule is defined in this file or is a
        // Squid built-in / defined by the proxy include.
        let defined: Vec<&str> = acls
            .iter()
            .filter_map(|a| a.split_whitespace().next())
            .collect();
        for (n, args) in &d {
            if matches!(
                n.as_str(),
                "cache" | "store_miss" | "send_hit" | "http_access"
            ) {
                for a in &args[1..] {
                    let name = a.trim_start_matches('!');
                    assert!(
                        defined.contains(&name) || ["all", "localhost"].contains(&name),
                        "undefined acl {name}"
                    );
                }
            }
        }
        assert_eq!(lines_of(&d, "cache_swap_low"), vec!["90"]);
        assert_eq!(lines_of(&d, "cache_swap_high"), vec!["95"]);
        assert!(r.content.contains("34,359,738,368 bytes inclusive"));
    }

    #[test]
    fn disabled_golden_keeps_store_and_denies_all() {
        let mut i = CacheConfInput::normal(756_000);
        i.enabled = false;
        let r = render(&i).expect("render");
        golden("vop_cache.disabled.conf", &r.content);
        let d = directives(&r.content);
        assert_eq!(lines_of(&d, "cache"), vec!["deny all"]);
        assert_eq!(lines_of(&d, "store_miss"), vec!["deny all"]);
        assert_eq!(lines_of(&d, "send_hit"), vec!["deny all"]);
        assert_eq!(
            lines_of(&d, "cache_dir").len(),
            1,
            "store kept for persistence"
        );
    }

    #[test]
    fn small_quota_golden() {
        let mut i = CacheConfInput::normal(999_999);
        i.profile = CacheProfile::SmallQuota;
        i.max_object = Bytes::from_mib(64);
        i.watermarks = SwapWatermarks { low: 80, high: 85 };
        let r = render(&i).expect("render");
        golden("vop_cache.small_quota.conf", &r.content);
        let d = directives(&r.content);
        assert_eq!(
            lines_of(&d, "cache_dir"),
            vec!["aufs /var/squid/cache/g0 256 64 256"]
        );
        assert_eq!(lines_of(&d, "maximum_object_size"), vec!["67108864 bytes"]);
        assert_eq!(lines_of(&d, "cache_swap_low"), vec!["80"]);
        assert!(r.content.contains("# profile: small_quota_test"));
    }

    #[test]
    fn custom_maximum_rendered_exactly_and_oversize_reported() {
        let mut i = CacheConfInput::normal(1024);
        i.max_object = Bytes(1_073_741_825);
        i.cache_dir_path = "/var/squid/cache/g2".into();
        let r = render(&i).expect("render");
        assert!(r.content.contains("maximum_object_size 1073741825 bytes\n"));
        assert!(
            r.content
                .contains("cache_dir aufs /var/squid/cache/g2 1024 64 256\n")
        );
        assert_eq!(
            r.warnings,
            vec![ConfWarning::MaxObjectExceedsStore {
                max_object: Bytes(1_073_741_825),
                store: Bytes::from_gib(1)
            }]
        );
        // One byte is a valid maximum (no minimum size, CACHE-002).
        i.max_object = Bytes(1);
        assert!(
            render(&i)
                .expect("r")
                .content
                .contains("maximum_object_size 1 bytes\n")
        );
    }

    /// The helper argument must be a name guestd's `helper_tables` accepts:
    /// `vop_enrolled` or a valid `vop_*` alias name (here checked with the
    /// same shared validator guestd uses).
    #[test]
    fn admission_helper_name_is_accepted_by_guestd() {
        assert_eq!(ADMISSION_HELPER, "vop_admission");
        assert!(vop_contracts::guest::validate_alias_name(ADMISSION_HELPER).is_ok());
        assert!(
            vop_contracts::guest::validate_alias_name("admission").is_err(),
            "the old, broken argument"
        );
        let r = render(&CacheConfInput::normal(10)).expect("render");
        assert!(r.content.contains(" aclhelper vop_admission\n"));
        assert!(!r.content.contains(" aclhelper admission"));
    }

    #[test]
    fn cache_dir_generations_stay_on_the_cache_mount() {
        assert!(DEFAULT_CACHE_DIR.starts_with(CACHE_DIR_PARENT));
        assert_ne!(DEFAULT_CACHE_DIR, CACHE_MOUNT);
        assert_eq!(CACHE_DIR_PARENT, format!("{CACHE_MOUNT}/"));
        assert!(validate_cache_dir_path(DEFAULT_CACHE_DIR).is_ok());
        assert!(validate_cache_dir_path(CACHE_MOUNT).is_err());
    }

    fn effective_with(extra_before: &str, extra_after: &str) -> (String, CacheConfInput) {
        let input = CacheConfInput::normal(2048);
        let conf = render(&input).expect("render").content;
        (
            format!("http_port 3128\n{extra_before}\n{conf}\n{extra_after}\n"),
            input,
        )
    }

    #[test]
    fn effective_config_clean() {
        let (eff, input) = effective_with("maximum_object_size 4 MB", "");
        assert_eq!(check_effective_config(&eff, &input), vec![]);
        // `squid -k parse` diagnostics form.
        let parse_out: String = eff
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| format!("2026/12/14 10:00:00| Processing: {l}\n"))
            .collect();
        assert_eq!(check_effective_config(&parse_out, &input), vec![]);
    }

    #[test]
    fn effective_config_conflicts_detected() {
        // OPNsense local cache on disk emitted after the include.
        let (eff, input) = effective_with(
            "",
            "cache_dir ufs /var/squid/cache 100 16 256\nmaximum_object_size 4 MB",
        );
        assert_eq!(
            check_effective_config(&eff, &input),
            vec![
                EffectiveConfIssue::ForeignCacheDir {
                    path: "/var/squid/cache".into()
                },
                EffectiveConfIssue::MaximumObjectSizeOverridden {
                    effective: "4 MB".into(),
                    expected: "34359738368 bytes".into()
                },
            ]
        );
        // Same path twice.
        let (eff, input) = effective_with("cache_dir aufs /var/squid/cache/g0/ 100 16 256", "");
        assert_eq!(
            check_effective_config(&eff, &input),
            vec![EffectiveConfIssue::DuplicateCacheDirPath {
                path: DEFAULT_CACHE_DIR.into(),
                count: 2
            }]
        );
        // Include not reached at all.
        let input = CacheConfInput::normal(2048);
        let issues = check_effective_config("http_port 3128\ncache_dir\n", &input);
        assert_eq!(
            issues,
            vec![
                EffectiveConfIssue::CacheDirMissing {
                    path: DEFAULT_CACHE_DIR.into()
                },
                EffectiveConfIssue::MaximumObjectSizeOverridden {
                    effective: "(Squid default)".into(),
                    expected: "34359738368 bytes".into()
                },
                EffectiveConfIssue::StoreLogOverridden {
                    effective: "none".into()
                },
            ]
        );
        let j = serde_json::to_string(&issues[0]).expect("json");
        assert!(j.contains("\"kind\":\"cache_dir_missing\""), "{j}");
    }

    #[test]
    fn invalid_inputs() {
        let mut i = CacheConfInput::normal(0);
        assert!(matches!(render(&i), Err(CacheError::InvalidConfig(_))));
        i.cache_dir_mb = 10;
        i.max_object = Bytes::ZERO;
        assert!(render(&i).is_err());
        i.max_object = Bytes(5);
        i.watermarks = SwapWatermarks { low: 95, high: 90 };
        assert!(render(&i).is_err());
        i.watermarks = SwapWatermarks { low: 0, high: 90 };
        assert!(render(&i).is_err());
        i.watermarks = SwapWatermarks::default();
        for bad in [
            "/tmp/cache",
            "/var/squid/",
            "/var/squid/cache",
            "/var/squid/cache/",
            "/var/squid/cache-g1",
            "/var/squid/g1",
            "/var/squid/cache/../etc",
            "/var/squid/cache/..",
            "/var/squid/cache/a b",
            "/var/squid/cache/.hidden",
            "/var/squid/cache/a/b",
        ] {
            i.cache_dir_path = bad.into();
            assert!(render(&i).is_err(), "{bad}");
        }
        i.cache_dir_path = "/var/squid/cache/cache.g3_x-1".into();
        assert!(render(&i).is_ok());
        assert_eq!(
            directives("# c\n\n  a b  c\n"),
            vec![("a".to_owned(), vec!["b".to_owned(), "c".to_owned()])]
        );
    }

    /// guestd checks against the include text on the guest.
    #[test]
    fn effective_config_against_the_include_text() {
        let (eff, input) = effective_with("maximum_object_size 4 MB", "");
        let conf = render(&input).expect("render").content;
        assert_eq!(check_effective_include(&eff, &conf), vec![]);
        let (eff, _) = effective_with(
            "cache deny all",
            "cache_dir ufs /var/squid/cache 100 16 256\nmaximum_object_size 4 MB\ncache_store_log none",
        );
        let issues = check_effective_include(&eff, &conf);
        assert_eq!(
            issues,
            vec![
                EffectiveConfIssue::ForeignCacheDir {
                    path: "/var/squid/cache".into()
                },
                EffectiveConfIssue::MaximumObjectSizeOverridden {
                    effective: "4 MB".into(),
                    expected: "34359738368 bytes".into()
                },
                EffectiveConfIssue::StoreLogOverridden {
                    effective: "none".into()
                },
                EffectiveConfIssue::ForeignRuleFirst {
                    directive: "cache".into(),
                    rule: "deny all".into()
                },
            ]
        );
        let texts: Vec<String> = issues.iter().map(EffectiveConfIssue::describe).collect();
        assert!(texts[0].contains("foreign cache_dir"));
        assert!(texts[1].contains("4 MB"));
        assert!(texts[2].contains("cache_store_log is none"));
        assert!(texts[3].contains("cache deny all"));
        assert!(
            EffectiveConfIssue::CacheDirMissing { path: "/x".into() }
                .describe()
                .contains("/x")
        );
        assert!(
            EffectiveConfIssue::DuplicateCacheDirPath {
                path: "/x".into(),
                count: 2
            }
            .describe()
            .contains("2 times")
        );
        // Include on disk but not loaded.
        assert!(check_effective_include("http_port 3128\n", &conf).contains(
            &EffectiveConfIssue::CacheDirMissing {
                path: DEFAULT_CACHE_DIR.into()
            }
        ));
        // An include without a store expects none.
        assert_eq!(
            check_effective_include(&format!("cache_store_log {STORE_LOG}\n"), "# empty\n"),
            vec![]
        );
    }

    #[test]
    fn effective_config_store_log_and_rule_order() {
        // A later `cache_store_log none` (e.g. OPNsense's storeLog off).
        let (eff, input) = effective_with("", "cache_store_log none");
        assert_eq!(
            check_effective_config(&eff, &input),
            vec![EffectiveConfIssue::StoreLogOverridden {
                effective: "none".into()
            }]
        );
        // A foreign `cache deny all` before the include wins (first match).
        let (eff, input) = effective_with("cache deny all", "");
        assert_eq!(
            check_effective_config(&eff, &input),
            vec![EffectiveConfIssue::ForeignRuleFirst {
                directive: "cache".into(),
                rule: "deny all".into()
            }]
        );
        // After the include it never applies: our list ends with `allow all`.
        let (eff, input) = effective_with("", "cache deny all\nsend_hit deny all");
        assert_eq!(check_effective_config(&eff, &input), vec![]);
        // Disabled caching renders its own `cache deny all` first: clean.
        let mut off = CacheConfInput::normal(2048);
        off.enabled = false;
        let conf = render(&off).expect("r").content;
        assert_eq!(check_effective_config(&conf, &off), vec![]);
        // Unrenderable input: ordering not checked, other checks still run.
        let mut bad = CacheConfInput::normal(2048);
        bad.cache_dir_path = "/tmp/x".into();
        let issues = check_effective_config("cache deny all\n", &bad);
        assert!(
            issues
                .iter()
                .all(|i| !matches!(i, EffectiveConfIssue::ForeignRuleFirst { .. }))
        );
    }

    #[test]
    fn canonical_location_and_file_write() {
        for d in SQUID_GLOB_DIRS {
            assert!(
                !CONF_PATH.starts_with(d),
                "a glob-included copy would load twice"
            );
        }
        let input = CacheConfInput::normal(1024);
        let (f, w) = conf_file(&input).expect("file");
        assert_eq!(f.target, GuestFileTarget::SquidCacheInclude);
        assert_eq!(f.path(), CONF_PATH);
        assert_eq!(CONF_PATH, GuestFileTarget::SquidCacheInclude.path());
        f.validate().expect("valid contract file write");
        assert_eq!(f.content, render(&input).expect("r").content.into_bytes());
        assert_eq!(
            w,
            render(&input).expect("r").warnings,
            "32 GiB maximum > 1 GiB store is reported"
        );
        assert!(conf_file(&CacheConfInput::normal(0)).is_err());
        // Loaded twice: the store appears twice in the effective config.
        let text = String::from_utf8(f.content).expect("utf-8");
        let twice = format!("{text}{text}");
        assert!(check_effective_config(&twice, &input).contains(
            &EffectiveConfIssue::DuplicateCacheDirPath {
                path: DEFAULT_CACHE_DIR.into(),
                count: 2
            }
        ));
    }

    /// The proxy include (vop-proxy's template) is the single loader of
    /// this file and provides what it relies on.
    #[test]
    fn proxy_include_provides_the_prerequisites() {
        const PROXY: &str =
            include_str!("../../../packaging/opnsense/templates/squid/50-vopnsense.conf.tera");
        let lines: Vec<&str> = PROXY.lines().filter(|l| !l.starts_with('#')).collect();
        // Loads this file exactly once, as its last directive.
        let includes: Vec<&&str> = lines.iter().filter(|l| l.starts_with("include ")).collect();
        assert_eq!(includes, vec![&"include {{ cache_include }}"]);
        assert!(PROXY.contains("\ninclude {{ cache_include }}\n{% endif -%}\n"));
        // Defines the vop_enrolled helper (same concurrency as ours) and the
        // localhost-only PURGE / manager access before the identity guard.
        let helper = lines
            .iter()
            .find(|l| l.starts_with("external_acl_type vop_enrolled "))
            .expect("helper");
        assert!(helper.contains(" concurrency={{ helper_concurrency }} "));
        assert!(helper.ends_with(" aclhelper vop_enrolled"));
        let at = |d: &str| {
            lines
                .iter()
                .position(|l| *l == d)
                .unwrap_or_else(|| panic!("missing {d}"))
        };
        assert!(at("acl vop_purge method PURGE") < at("http_access allow localhost vop_purge"));
        assert!(at("http_access allow localhost manager") < at("http_access deny !vop_enrolled"));
        assert!(at("http_access allow localhost vop_purge") < at("http_access deny !vop_enrolled"));
        assert!(at("http_access deny vop_purge") < at("http_access deny !vop_enrolled"));
        assert!(lines.contains(&"http_port 127.0.0.1:{{ manager_port }}"));
        // Same logformat as the access-log parser, in both txid variants
        // (the default MasterXaction one first).
        let lf = lines
            .iter()
            .find(|l| l.starts_with("logformat vop "))
            .expect("logformat");
        for code in [
            crate::access_log::TXID_CODE_MASTER_XACTION,
            crate::access_log::TXID_CODE_REQUEST_HEADER,
        ] {
            assert_eq!(
                lf.replace("{{ txid_log_code }}", code),
                crate::access_log::logformat_vop(code)
            );
        }
    }
}
