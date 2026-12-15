//! Requirements: UPD-001, UPD-003, IMG-003, PRE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42acfc19-75fa-4d61-9860-767cf5c228e5
//! Version comparison (FreeBSD/OPNsense `pkg`, Debian/Ubuntu and semver
//! schemes) and the version inventory records shown on the Components page:
//! installed, available, compatible, incompatible and qualified versions,
//! plus `check_failed` bookkeeping that keeps the last successful check.
//!
//! Everything here is pure; the controller persists the produced
//! [`VersionInventoryEntry`] rows into `version_inventory`.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    CheckStatus, QualificationRecord, QualificationStatus, VersionInventoryEntry,
};

use crate::advisories::GateResult;
use crate::error::{MaintenanceError, MaintenanceResult};

/// Version numbering scheme of a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionScheme {
    /// FreeBSD `pkg` / OPNsense (`26.7.1`, `26.7_2`, `1.2.3_1,1`).
    Pkg,
    /// Debian/Ubuntu (`1:2.3-1ubuntu2.1`, `~` sorts first).
    Debian,
    /// Semantic versioning (Rust crates, npm packages, vOPNsense).
    Semver,
}

/// Compares two versions under `scheme`.
///
/// `Pkg` and `Debian` comparisons are total; `Semver` fails on a string
/// that is not a valid semantic version.
pub fn compare(scheme: VersionScheme, a: &str, b: &str) -> MaintenanceResult<Ordering> {
    match scheme {
        VersionScheme::Pkg => Ok(compare_pkg(a, b)),
        VersionScheme::Debian => Ok(compare_debian(a, b)),
        VersionScheme::Semver => {
            let pa = semver::Version::parse(a.trim_start_matches('v'))
                .map_err(|e| MaintenanceError::parse("semver version", format!("{a}: {e}")))?;
            let pb = semver::Version::parse(b.trim_start_matches('v'))
                .map_err(|e| MaintenanceError::parse("semver version", format!("{b}: {e}")))?;
            Ok(pa.cmp(&pb))
        }
    }
}

/// A parsed FreeBSD `pkg` version: `<version>[_<portrevision>][,<epoch>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgVersion {
    /// Upstream version text (e.g. `26.7.1`).
    pub version: String,
    /// Port revision (`_N`), 0 when absent.
    pub revision: u64,
    /// Port epoch (`,N`), 0 when absent.
    pub epoch: u64,
}

impl PkgVersion {
    /// Parses a pkg version string. Unparsable revision/epoch suffixes are
    /// kept in the version text so that the comparison stays total.
    pub fn parse(s: &str) -> Self {
        let s = s.trim();
        let (rest, epoch) = match s.rsplit_once(',') {
            Some((r, e)) => match e.parse::<u64>() {
                Ok(n) => (r, n),
                Err(_) => (s, 0),
            },
            None => (s, 0),
        };
        let (version, revision) = match rest.rsplit_once('_') {
            Some((v, r)) => match r.parse::<u64>() {
                Ok(n) => (v, n),
                Err(_) => (rest, 0),
            },
            None => (rest, 0),
        };
        Self {
            version: version.to_owned(),
            revision,
            epoch,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Token<'a> {
    Num(u64),
    /// Letters; `true` when glued to a preceding digit (`1.0a`).
    Alpha(&'a str, bool),
}

fn tokenize(s: &str) -> Vec<Token<'_>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        if bytes[i].is_ascii_digit() {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            // Saturate absurdly long digit runs instead of failing.
            out.push(Token::Num(s[start..i].parse().unwrap_or(u64::MAX)));
        } else if bytes[i].is_ascii_alphabetic() {
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            let attached = start > 0 && bytes[start - 1].is_ascii_digit();
            out.push(Token::Alpha(&s[start..i], attached));
        } else {
            i += 1;
        }
    }
    out
}

fn is_prerelease_word(w: &str) -> bool {
    let w = w.to_ascii_lowercase();
    matches!(
        w.as_str(),
        "a" | "alpha" | "b" | "beta" | "pre" | "rc" | "r" | "devel"
    )
}

/// Compares two FreeBSD `pkg`/OPNsense versions: epoch, then the version
/// components (numbers numerically; `alpha`/`beta`/`pre`/`rc` before the
/// release), then the port revision. `26.7_2 < 26.7.1 < 26.7.1_1`.
pub fn compare_pkg(a: &str, b: &str) -> Ordering {
    let pa = PkgVersion::parse(a);
    let pb = PkgVersion::parse(b);
    pa.epoch
        .cmp(&pb.epoch)
        .then_with(|| compare_pkg_core(&pa.version, &pb.version))
        .then_with(|| pa.revision.cmp(&pb.revision))
}

fn compare_pkg_core(a: &str, b: &str) -> Ordering {
    let ta = tokenize(a);
    let tb = tokenize(b);
    let mut i = 0;
    loop {
        match (ta.get(i), tb.get(i)) {
            (None, None) => return Ordering::Equal,
            (Some(x), None) => return tail_order(x),
            (None, Some(y)) => return tail_order(y).reverse(),
            (Some(Token::Num(x)), Some(Token::Num(y))) => {
                if x != y {
                    return x.cmp(y);
                }
            }
            (Some(Token::Alpha(x, _)), Some(Token::Alpha(y, _))) => {
                let o = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
                if o != Ordering::Equal {
                    return o;
                }
            }
            (Some(Token::Num(_)), Some(Token::Alpha(..))) => return Ordering::Greater,
            (Some(Token::Alpha(..)), Some(Token::Num(_))) => return Ordering::Less,
        }
        i += 1;
    }
}

/// Ordering of a version that has an extra token `t` relative to one that
/// ended: an extra number or a letter glued to a number (`1.0a`) is newer,
/// a separate pre-release word (`26.7.r1`, `1.0.beta`) is older.
fn tail_order(t: &Token<'_>) -> Ordering {
    match t {
        Token::Num(_) => Ordering::Greater,
        Token::Alpha(w, false) if is_prerelease_word(w) => Ordering::Less,
        Token::Alpha(..) => Ordering::Greater,
    }
}

/// Compares two Debian/Ubuntu package versions exactly like `dpkg
/// --compare-versions` (epoch, upstream, revision; `~` sorts before
/// everything, letters before non-letters).
pub fn compare_debian(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = split_debian(a);
    let (eb, ub, rb) = split_debian(b);
    ea.cmp(&eb)
        .then_with(|| verrevcmp(ua, ub))
        .then_with(|| verrevcmp(ra, rb))
}

fn split_debian(v: &str) -> (u64, &str, &str) {
    let v = v.trim();
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit()) => {
            (e.parse().unwrap_or(u64::MAX), r)
        }
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((u, r)) => (epoch, u, r),
        None => (epoch, rest, ""),
    }
}

fn dpkg_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0i32;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = dpkg_order(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let bc = dpkg_order(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = i32::from(a[i]) - i32::from(b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

/// OPNsense release series `(year, month)` of a version (`26.7.1_2` →
/// `(26, 7)`); `None` if the text is not an OPNsense version.
pub fn opnsense_series(version: &str) -> Option<(u32, u32)> {
    let core = PkgVersion::parse(version).version;
    let mut it = core.split('.');
    let y = it.next()?.parse().ok()?;
    let m = it.next()?.parse().ok()?;
    Some((y, m))
}

/// The UI-facing state of a component version (IMG-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionState {
    /// Installed and part of the qualified combination.
    Qualified,
    /// An update is available and compatible with the qualification matrix.
    UpdateCompatible,
    /// An update is available but incompatible (never substituted, UPD-003).
    UpdateIncompatible,
    /// An update is available; compatibility is not known yet.
    UpdateUnchecked,
    /// Installed and current, not (yet) qualified.
    Installed,
    /// Not installed.
    NotInstalled,
    /// The last check failed (operation unaffected).
    CheckFailed,
}

/// Derives the display state of an inventory entry.
pub fn version_state(e: &VersionInventoryEntry) -> VersionState {
    if matches!(e.status, CheckStatus::CheckFailed { .. }) {
        return VersionState::CheckFailed;
    }
    if e.installed.is_none() {
        return VersionState::NotInstalled;
    }
    if e.update_available() {
        return match e.compatible {
            Some(true) => VersionState::UpdateCompatible,
            Some(false) => VersionState::UpdateIncompatible,
            None => VersionState::UpdateUnchecked,
        };
    }
    if e.qualified {
        VersionState::Qualified
    } else {
        VersionState::Installed
    }
}

/// How compatibility of a component is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatPolicy {
    /// Any version inside the pinned Ubuntu release is permitted (PRE-002).
    WithinRelease,
    /// Looked up in the qualification matrix (design 11.3).
    Matrix,
    /// Not tracked by compatibility rules.
    Untracked,
}

/// Matrix field names that [`matrix_field`] understands.
pub const MATRIX_COMPONENTS: [&str; 7] = [
    "opnsense",
    "freebsd",
    "squid",
    "suricata",
    "clamav",
    "c_icap",
    "guest_bundle",
];

/// Returns the version of `component` in a matrix record.
pub fn matrix_field<'a>(r: &'a QualificationRecord, component: &str) -> Option<&'a str> {
    Some(match component {
        "opnsense" => &r.opnsense,
        "freebsd" => &r.freebsd,
        "squid" => &r.squid,
        "suricata" => &r.suricata,
        "clamav" => &r.clamav,
        "c_icap" => &r.c_icap,
        "guest_bundle" => &r.guest_bundle,
        _ => return None,
    })
}

/// An OPNsense core version: `(major, minor, patch, revision, pre)`,
/// `<major>.<minor>[.<patch>][_<N>|p<N>][-<pre>]` (see
/// [`opnsense_version_matches`]).
type OpnsenseCore = (u32, u32, Option<u32>, u32, Option<String>);

fn decimal(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_opnsense(version: &str) -> Option<OpnsenseCore> {
    let v = version.trim().to_ascii_lowercase();
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            (c, Some(p.to_owned()))
        }
        Some(_) => return None,
        None => (v.as_str(), None),
    };
    let (numbers, revision) = match core.split_once('_') {
        Some((n, r)) => (n, decimal(r)?),
        None => match core.split_once('p') {
            Some((n, r)) => (n, decimal(r)?),
            None => (core, 0),
        },
    };
    let mut it = numbers.split('.');
    let major = decimal(it.next()?)?;
    let minor = decimal(it.next()?)?;
    let patch = match it.next() {
        Some(p) => Some(decimal(p)?),
        None => None,
    };
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch, revision, pre))
}

/// True when a qualification record's OPNsense version (`record`) covers
/// an installed or offered OPNsense version (`reported`). The same rule as
/// `vop_opnsense::compat::opnsense_version_matches` (this crate does not
/// depend on vop-opnsense; a controller test keeps the two in agreement):
///
/// * a bare series record (`26.7`) covers every release version of the
///   series, never a pre-release (`26.7-rc1`) or a development build
///   (`26.7.r1`): those need their own record;
/// * any other record matches only the same patch level, whichever
///   spelling either side uses: the core package form `26.7.11_1` and the
///   `opnsense-version -v` form `26.7.11p1` are the same patch level, a
///   revision of 0 equals none, and the pre-release tag (`-RC1`) is
///   compared case-insensitively;
/// * text outside the version grammar matches only the identical string;
///   an empty side never matches.
pub fn opnsense_version_matches(record: &str, reported: &str) -> bool {
    let (record, reported) = (record.trim(), reported.trim());
    if record.is_empty() || reported.is_empty() {
        return false;
    }
    match (parse_opnsense(record), parse_opnsense(reported)) {
        (Some(r), Some(v)) if is_series(&r) => (r.0, r.1) == (v.0, v.1) && v.4.is_none(),
        (Some(r), Some(v)) => r == v,
        _ => record == reported,
    }
}

fn is_series(r: &OpnsenseCore) -> bool {
    r.2.is_none() && r.3 == 0 && r.4.is_none()
}

/// True when a record's OPNsense version is a bare series (`26.7`), the
/// least specific key: a record keyed by a patch level (`26.7.12_1`, or
/// text outside the grammar, which matches only itself) is more specific
/// ([`most_specific_opnsense`]).
pub fn opnsense_record_is_series(record: &str) -> bool {
    parse_opnsense(record).is_some_and(|r| is_series(&r))
}

/// The records that decide for one OPNsense version, out of `matching`
/// (records whose `opnsense` already covers that version): the records
/// keyed by its patch level when there are any, otherwise all of them
/// (series records). The most specific record wins: with `[26.7
/// qualified, 26.7.12_1 incompatible]`, `26.7.12_1` (or `26.7.12p1`) is
/// decided by the incompatible record alone, while `26.7.11_1` stays
/// under the series record (UPD-003, design 22: an incompatible candidate
/// gets status incompatible). Records of the same specificity are all
/// kept; the caller narrows them by the combination fields it knows.
pub fn most_specific_opnsense<'a>(
    matching: impl IntoIterator<Item = &'a QualificationRecord>,
) -> Vec<&'a QualificationRecord> {
    let all: Vec<&QualificationRecord> = matching.into_iter().collect();
    if all.iter().any(|r| !opnsense_record_is_series(&r.opnsense)) {
        all.into_iter()
            .filter(|r| !opnsense_record_is_series(&r.opnsense))
            .collect()
    } else {
        all
    }
}

/// The package spelling of an OPNsense core version (`26.7.11p1` gives
/// `26.7.11_1`), the form `pkg audit` and VuXML ranges compare
/// ([`compare_pkg`] reads `p1` as letters, so `26.7.11p1` would sort after
/// `26.7.11_2`); text outside the core grammar is returned trimmed.
pub fn opnsense_package_version(version: &str) -> String {
    match parse_opnsense(version) {
        Some((major, minor, patch, revision, pre)) => {
            let mut s = format!("{major}.{minor}");
            if let Some(p) = patch {
                s.push_str(&format!(".{p}"));
            }
            if revision > 0 {
                s.push_str(&format!("_{revision}"));
            }
            if let Some(pre) = pre {
                s.push('-');
                s.push_str(&pre);
            }
            s
        }
        None => version.trim().to_owned(),
    }
}

/// True when the matrix version `record` of `component` covers the
/// observed `version`: [`opnsense_version_matches`] for `opnsense`, string
/// equality for every other component. [`matrix_compatible`] and
/// [`inventory_entry`] compare through this function only.
pub fn matrix_version_matches(component: &str, record: &str, version: &str) -> bool {
    if component == "opnsense" {
        opnsense_version_matches(record, version)
    } else {
        record == version
    }
}

/// Compatibility of `version` of `component` against the matrix: `Some(true)`
/// if some non-incompatible record among the deciding ones covers that
/// version, `Some(false)` if only incompatible records do or the component
/// is in the matrix but the version is unknown, `None` for components
/// outside the matrix. Versions compare with [`matrix_version_matches`]
/// (an OPNsense series record covers every release patch level of its
/// series, and both OPNsense spellings of a patch level match); for
/// OPNsense the most specific matching records decide
/// ([`most_specific_opnsense`]): a patch-level `incompatible` record
/// overrides a series record that also covers the version, unless another
/// record keyed by the same patch level is not incompatible. This answer
/// is per component (the other combination fields are unknown here), so a
/// patch-level `incompatible` record refuses that patch level whatever
/// its other fields (fail-closed, UPD-003).
pub fn matrix_compatible(
    matrix: &[QualificationRecord],
    component: &str,
    version: &str,
) -> Option<bool> {
    if !MATRIX_COMPONENTS.contains(&component) {
        return None;
    }
    let matching = matrix.iter().filter(|r| {
        matrix_field(r, component).is_some_and(|v| matrix_version_matches(component, v, version))
    });
    let deciding = if component == "opnsense" {
        most_specific_opnsense(matching)
    } else {
        matching.collect()
    };
    Some(
        deciding
            .iter()
            .any(|r| r.status != QualificationStatus::Incompatible),
    )
}

/// One observation from a discovery source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Component name (`opnsense`, `ubuntu:libvirt0`, ...).
    pub component: String,
    /// Installed version.
    pub installed: Option<String>,
    /// Available version (`None` = none offered).
    pub available: Option<String>,
    /// Source label (`apt`, `opnsense-firmware`, ...).
    pub source: String,
    /// Compatibility rule.
    pub policy: CompatPolicy,
    /// Matrix field when `policy == Matrix` and the name differs.
    pub matrix_component: Option<String>,
}

/// Builds an inventory entry for a successful check. `qualified_installed`
/// is the record of the running qualified combination, if any. Versions
/// are compared with [`matrix_version_matches`] (never as plain strings for
/// OPNsense): a `26.7` record qualifies an installed `26.7.11p1` and admits
/// the in-series update `26.7.12`, unless a more specific record refuses
/// it ([`matrix_compatible`]). `qualified_installed` must be chosen with
/// the same most-specific rule ([`most_specific_opnsense`]; the
/// controller's `sources::running_record`), so a series record is never
/// passed for a patch level a patch-level record marks incompatible.
pub fn inventory_entry(
    obs: &Observation,
    matrix: &[QualificationRecord],
    qualified_installed: Option<&QualificationRecord>,
    now: UtcTimestamp,
) -> VersionInventoryEntry {
    let field = obs.matrix_component.as_deref().unwrap_or(&obs.component);
    let compatible = match obs.policy {
        CompatPolicy::WithinRelease => Some(true),
        CompatPolicy::Untracked => None,
        CompatPolicy::Matrix => obs
            .available
            .as_deref()
            .or(obs.installed.as_deref())
            .and_then(|v| matrix_compatible(matrix, field, v)),
    };
    let qualified = match (qualified_installed, obs.installed.as_deref()) {
        (Some(q), Some(installed)) => {
            q.status == QualificationStatus::Qualified
                && matrix_field(q, field)
                    .is_some_and(|v| matrix_version_matches(field, v, installed))
        }
        _ => false,
    };
    VersionInventoryEntry {
        component: obs.component.clone(),
        installed: obs.installed.clone(),
        available: obs.available.clone(),
        compatible,
        qualified,
        checked_at: now,
        source: obs.source.clone(),
        status: CheckStatus::Ok,
    }
}

/// Builds the entry recorded when a check fails: the previous versions are
/// kept, the status becomes `check_failed` with the last success time
/// (UPD-001: unavailability is reported, operation continues).
pub fn record_check_failure(
    previous: Option<&VersionInventoryEntry>,
    component: &str,
    source: &str,
    error: &str,
    now: UtcTimestamp,
) -> VersionInventoryEntry {
    let last_success = previous.and_then(|p| match &p.status {
        CheckStatus::Ok => Some(p.checked_at),
        CheckStatus::CheckFailed { last_success, .. } => *last_success,
    });
    VersionInventoryEntry {
        component: component.to_owned(),
        installed: previous.and_then(|p| p.installed.clone()),
        available: previous.and_then(|p| p.available.clone()),
        compatible: previous.and_then(|p| p.compatible),
        qualified: previous.is_some_and(|p| p.qualified),
        checked_at: now,
        source: source.to_owned(),
        status: CheckStatus::CheckFailed {
            error: error.to_owned(),
            last_success,
        },
    }
}

/// Qualification status of the running combination after advisories:
/// the matrix status capped at `functionally_verified` whenever the
/// qualification gate ([`crate::advisories::qualification_gate`]) does not
/// pass (PRE-004). A thin wrapper: for the advisories the gate applies
/// exactly the shared domain rule (`Advisory::blocks_qualification_at`),
/// so with fresh component evidence the result equals
/// `vop_domain::versions::effective_qualification_at` for the same
/// advisories and is never above `effective_qualification`; the gate only
/// adds the per-component source-check evidence (missing or stale checks),
/// for which the domain rule has no input.
pub fn running_qualification(
    record: Option<&QualificationRecord>,
    gate: &GateResult,
) -> QualificationStatus {
    match record {
        Some(r) if !gate.passes() => r.status.min(QualificationStatus::FunctionallyVerified),
        Some(r) => r.status,
        None => QualificationStatus::Candidate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn pkg_ordering() {
        assert_eq!(compare_pkg("26.7.1", "26.7_2"), Greater);
        assert_eq!(compare_pkg("26.7_2", "26.7"), Greater);
        assert_eq!(compare_pkg("26.7", "26.7.1"), Less);
        assert_eq!(compare_pkg("26.7.1_1", "26.7.1"), Greater);
        assert_eq!(compare_pkg("26.7.10", "26.7.9"), Greater);
        assert_eq!(compare_pkg("1.0,1", "2.0"), Greater);
        assert_eq!(compare_pkg("26.7.r1", "26.7"), Less);
        assert_eq!(compare_pkg("26.7", "26.7.r1"), Greater);
        assert_eq!(compare_pkg("1.0a", "1.0"), Greater);
        assert_eq!(compare_pkg("1.0", "1.0a"), Less);
        assert_eq!(compare_pkg("1.0b", "1.0a"), Greater);
        assert_eq!(compare_pkg("1.0.1", "1.0.a"), Greater);
        assert_eq!(compare_pkg("1.0.a", "1.0.1"), Less);
        assert_eq!(compare_pkg("6.13", "6.13"), Equal);
        assert_eq!(compare_pkg("26.1.b", "26.1"), Less);
        assert_eq!(compare_pkg("1.0.x", "1.0"), Greater);
        assert_eq!(compare_pkg("x_y", "x_y"), Equal);
        assert_eq!(compare_pkg("1,x", "1,x"), Equal);
        let p = PkgVersion::parse("8.3.10_1,2");
        assert_eq!((p.version.as_str(), p.revision, p.epoch), ("8.3.10", 1, 2));
    }

    #[test]
    fn debian_ordering() {
        assert_eq!(compare_debian("1.0~rc1", "1.0"), Less);
        assert_eq!(compare_debian("1:1.0", "2.0"), Greater);
        assert_eq!(
            compare_debian("12.0.0-1ubuntu2.1", "12.0.0-1ubuntu2"),
            Greater
        );
        assert_eq!(compare_debian("3.5.0-1ubuntu2", "3.5.0-1ubuntu10"), Less);
        assert_eq!(compare_debian("1.0a", "1.0+"), Less);
        assert_eq!(compare_debian("1.00", "1.0"), Equal);
        assert_eq!(compare_debian("7.0.0-14.14", "7.0.0-14.14"), Equal);
        assert_eq!(compare_debian("2.0", "10.0"), Less);
        assert_eq!(compare_debian("1.0.1", "1.0"), Greater);
        assert_eq!(compare_debian("1.0", "1.0.1"), Less);
    }

    #[test]
    fn semver_and_dispatch() {
        assert_eq!(
            compare(VersionScheme::Semver, "v1.2.3", "1.10.0").unwrap(),
            Less
        );
        assert!(compare(VersionScheme::Semver, "1.2", "1.0.0").is_err());
        assert!(compare(VersionScheme::Semver, "1.2.0", "x").is_err());
        assert_eq!(
            compare(VersionScheme::Pkg, "26.7.1", "26.7_2").unwrap(),
            Greater
        );
        assert_eq!(compare(VersionScheme::Debian, "1", "1").unwrap(), Equal);
        assert_eq!(opnsense_series("26.7.1_2"), Some((26, 7)));
        assert_eq!(opnsense_series("27.1"), Some((27, 1)));
        assert_eq!(opnsense_series("abc"), None);
    }

    fn record(opn: &str, status: QualificationStatus) -> QualificationRecord {
        QualificationRecord {
            opnsense: opn.into(),
            freebsd: "15.0".into(),
            squid: "7.1".into(),
            suricata: "8.0.2".into(),
            clamav: "1.5.1".into(),
            c_icap: "0.6.3".into(),
            guest_bundle: "0.1.0".into(),
            status,
        }
    }

    fn obs(
        component: &str,
        installed: &str,
        available: Option<&str>,
        policy: CompatPolicy,
    ) -> Observation {
        Observation {
            component: component.into(),
            installed: Some(installed.into()),
            available: available.map(Into::into),
            source: "test".into(),
            policy,
            matrix_component: None,
        }
    }

    #[test]
    fn inventory_entries_and_states() {
        let matrix = vec![
            record("26.7.1", QualificationStatus::Qualified),
            record("26.7.2", QualificationStatus::Candidate),
            record("26.7.3", QualificationStatus::Incompatible),
        ];
        let now = UtcTimestamp(1000);
        let e = inventory_entry(
            &obs("opnsense", "26.7.1", Some("26.7.2"), CompatPolicy::Matrix),
            &matrix,
            Some(&matrix[0]),
            now,
        );
        assert_eq!(e.compatible, Some(true));
        assert!(e.qualified);
        assert_eq!(version_state(&e), VersionState::UpdateCompatible);
        let e = inventory_entry(
            &obs("opnsense", "26.7.1", Some("26.7.3"), CompatPolicy::Matrix),
            &matrix,
            Some(&matrix[0]),
            now,
        );
        assert_eq!(e.compatible, Some(false));
        assert_eq!(version_state(&e), VersionState::UpdateIncompatible);
        let e = inventory_entry(
            &obs("opnsense", "26.7.1", None, CompatPolicy::Matrix),
            &matrix,
            Some(&matrix[0]),
            now,
        );
        assert_eq!(version_state(&e), VersionState::Qualified);
        let e = inventory_entry(
            &obs(
                "ubuntu:libvirt0",
                "12.0",
                Some("12.1"),
                CompatPolicy::WithinRelease,
            ),
            &matrix,
            None,
            now,
        );
        assert_eq!(e.compatible, Some(true));
        assert!(!e.qualified);
        let e = inventory_entry(
            &obs("npm:x", "1.0.0", Some("1.1.0"), CompatPolicy::Untracked),
            &matrix,
            None,
            now,
        );
        assert_eq!(version_state(&e), VersionState::UpdateUnchecked);
        let e = inventory_entry(
            &obs("npm:x", "1.0.0", None, CompatPolicy::Untracked),
            &matrix,
            None,
            now,
        );
        assert_eq!(version_state(&e), VersionState::Installed);
        let mut o = obs("os-squid", "7.1", Some("7.1"), CompatPolicy::Matrix);
        o.matrix_component = Some("squid".into());
        let e = inventory_entry(&o, &matrix, Some(&matrix[0]), now);
        assert!(e.qualified);
        assert_eq!(e.compatible, Some(true));
        let mut o = obs("x", "1", None, CompatPolicy::Untracked);
        o.installed = None;
        assert_eq!(
            version_state(&inventory_entry(&o, &matrix, None, now)),
            VersionState::NotInstalled
        );
        assert_eq!(matrix_compatible(&matrix, "nope", "1"), None);
        assert_eq!(matrix_compatible(&matrix, "freebsd", "14.3"), Some(false));
        assert_eq!(matrix_field(&matrix[0], "nope"), None);
        for c in MATRIX_COMPONENTS {
            assert!(matrix_field(&matrix[0], c).is_some());
        }
    }

    #[test]
    fn opnsense_matching_every_spelling() {
        let same_level = [
            ("26.7.11_1", "26.7.11_1"),
            ("26.7.11_1", "26.7.11p1"),
            ("26.7.11p1", "26.7.11_1"),
            ("26.7.11p1", "26.7.11p1"),
            ("26.7.11P1", " 26.7.11_1 "),
            ("26.7.11", "26.7.11_0"),
            ("26.7.11p0", "26.7.11"),
            ("26.7_2", "26.7p2"),
            ("26.1-RC1", "26.1-rc1"),
            ("26.1.r1", "26.1.r1"),
        ];
        for (record, reported) in same_level {
            assert!(
                opnsense_version_matches(record, reported),
                "{record} vs {reported}"
            );
        }
        let different = [
            ("26.7.11_1", "26.7.11p2"),
            ("26.7.11p1", "26.7.11_2"),
            ("26.7.11_1", "26.7.11"),
            ("26.7.11", "26.7.11p1"),
            ("26.7.11p1", "26.7.12p1"),
            ("26.7.11_1", "26.1.11_1"),
            ("26.7.11p1", "27.7.11p1"),
            ("26.7_1", "26.7.1"),
            ("26.7.0", "26.7"),
            ("26.1-rc1", "26.1"),
            ("26.1.r1", "26.1.r2"),
            ("26.7.11_x", "26.7.11_1"),
            ("26.7", ""),
            ("", ""),
        ];
        for (record, reported) in different {
            assert!(
                !opnsense_version_matches(record, reported),
                "{record} vs {reported}"
            );
        }
        for reported in [
            "26.7",
            "26.7_1",
            "26.7p1",
            "26.7.11",
            "26.7.11_1",
            "26.7.11p1",
        ] {
            assert!(opnsense_version_matches(" 26.7 ", reported), "{reported}");
            assert!(!opnsense_version_matches("26.1", reported), "{reported}");
        }
        // A series record never covers a pre-release or a development
        // build of its series: those need their own record.
        for reported in [
            "26.10.1p1",
            "26.1.r1",
            "x",
            "26",
            "26._1",
            "26.7-rc1",
            "26.7.11-rc1",
            "26.7.r1",
        ] {
            assert!(!opnsense_version_matches("26.7", reported), "{reported}");
        }
        assert!(opnsense_version_matches("26.7-rc1", "26.7-RC1"));
        assert!(opnsense_version_matches("26.7.r1", "26.7.r1"));
        assert!(opnsense_record_is_series(" 26.7 "));
        for specific in [
            "26.7_1",
            "26.7p1",
            "26.7.0",
            "26.7.12_1",
            "26.7-rc1",
            "26.7.r1",
            "",
        ] {
            assert!(!opnsense_record_is_series(specific), "{specific}");
        }
        for bad in [
            "26.7.1.2", "26.x", "26.7_", "26.7p", "26.7-", "26.7-r.1", "a.7",
        ] {
            assert!(parse_opnsense(bad).is_none(), "{bad}");
        }
        for (input, form) in [
            ("26.7.11p1", "26.7.11_1"),
            ("26.7.11_1", "26.7.11_1"),
            ("26.7.11_0", "26.7.11"),
            ("26.7p2", "26.7_2"),
            ("26.7", "26.7"),
            ("26.1-RC1", "26.1-rc1"),
            (" 26.1.r1 ", "26.1.r1"),
        ] {
            assert_eq!(opnsense_package_version(input), form, "{input}");
        }
        // Other matrix components compare as strings.
        assert!(matrix_version_matches("squid", "7.1", "7.1"));
        assert!(!matrix_version_matches("squid", "7.1", "7.1_1"));
        assert!(matrix_version_matches("opnsense", "26.7", "26.7.11p1"));
    }

    #[test]
    fn vuxml_ranges_need_the_package_spelling() {
        // `pkg` reads `p1` as letters, not as the revision: a VuXML range
        // fixed in `26.7.11_2` would miss a guest reporting `26.7.11p1`.
        use crate::advisories::vuxml::in_range;
        assert!(!in_range("26.7.11p1", "< 26.7.11_2"));
        let pkg = opnsense_package_version("26.7.11p1");
        assert!(in_range(&pkg, "< 26.7.11_2"));
        assert!(in_range(&pkg, "<= 26.7.11_1"));
        assert!(!in_range(&pkg, "< 26.7.11_1"));
    }

    #[test]
    fn opnsense_series_records_cover_installed_and_offered_patch_levels() {
        let matrix = vec![
            record("26.7", QualificationStatus::Qualified),
            record("26.1", QualificationStatus::Incompatible),
            record("27.1.2_1", QualificationStatus::Candidate),
        ];
        let now = UtcTimestamp(1000);
        // The guest's `opnsense-version -v` spelling is qualified by the
        // series record, and the in-series update is compatible.
        let e = inventory_entry(
            &obs(
                "opnsense",
                "26.7.11p1",
                Some("26.7.12"),
                CompatPolicy::Matrix,
            ),
            &matrix,
            Some(&matrix[0]),
            now,
        );
        assert!(e.qualified);
        assert_eq!(e.compatible, Some(true));
        assert_eq!(
            matrix_compatible(&matrix, "opnsense", "26.7.11_1"),
            Some(true)
        );
        // An incompatible series stays incompatible for its patch levels.
        assert_eq!(
            matrix_compatible(&matrix, "opnsense", "26.1.4"),
            Some(false)
        );
        // A patch-level record matches both spellings of that level only.
        assert_eq!(
            matrix_compatible(&matrix, "opnsense", "27.1.2p1"),
            Some(true)
        );
        assert_eq!(
            matrix_compatible(&matrix, "opnsense", "27.1.2p2"),
            Some(false)
        );
        assert_eq!(matrix_compatible(&matrix, "opnsense", "27.1"), Some(false));
        let e = inventory_entry(
            &obs("opnsense", "27.1.2p1", None, CompatPolicy::Matrix),
            &matrix,
            Some(&matrix[2]),
            now,
        );
        // A candidate record never qualifies, whatever the spelling.
        assert!(!e.qualified);
        let q = record("27.1.2_1", QualificationStatus::Qualified);
        let e = inventory_entry(
            &obs("opnsense", "27.1.2p1", None, CompatPolicy::Matrix),
            &matrix,
            Some(&q),
            now,
        );
        assert!(e.qualified);
        let e = inventory_entry(
            &obs("opnsense", "27.1.2p2", None, CompatPolicy::Matrix),
            &matrix,
            Some(&q),
            now,
        );
        assert!(!e.qualified);
        // A running record of another series does not qualify the version.
        let e = inventory_entry(
            &obs("opnsense", "26.1.4", None, CompatPolicy::Matrix),
            &matrix,
            Some(&matrix[0]),
            now,
        );
        assert!(!e.qualified);
    }

    /// A patch-level record is more specific than a series record that
    /// also covers the version: `[26.7 qualified, 26.7.12_1 incompatible]`
    /// refuses `26.7.12_1` in both spellings and keeps `26.7.11_1`
    /// compatible.
    #[test]
    fn the_most_specific_opnsense_record_decides() {
        let matrix = vec![
            record("26.7", QualificationStatus::Qualified),
            record("26.7.12_1", QualificationStatus::Incompatible),
        ];
        for v in ["26.7.12_1", "26.7.12p1", " 26.7.12P1 "] {
            assert_eq!(
                matrix_compatible(&matrix, "opnsense", v),
                Some(false),
                "{v}"
            );
        }
        for v in ["26.7.11_1", "26.7.11p1", "26.7.12", "26.7.12_2", "26.7"] {
            assert_eq!(matrix_compatible(&matrix, "opnsense", v), Some(true), "{v}");
        }
        // The offered version decides the row's compatibility.
        let now = UtcTimestamp(1);
        let e = inventory_entry(
            &obs(
                "opnsense",
                "26.7.11p1",
                Some("26.7.12_1"),
                CompatPolicy::Matrix,
            ),
            &matrix,
            Some(&matrix[0]),
            now,
        );
        assert_eq!(e.compatible, Some(false));
        assert_eq!(version_state(&e), VersionState::UpdateIncompatible);
        let e = inventory_entry(
            &obs(
                "opnsense",
                "26.7.11p1",
                Some("26.7.12_2"),
                CompatPolicy::Matrix,
            ),
            &matrix,
            Some(&matrix[0]),
            now,
        );
        assert_eq!(e.compatible, Some(true));
        assert!(e.qualified);
        // Another record keyed by the same patch level that is not
        // incompatible (a different combination) admits it again.
        let mut both = matrix.clone();
        let mut other = record("26.7.12p1", QualificationStatus::Candidate);
        other.guest_bundle = "0.4.0".into();
        both.push(other);
        assert_eq!(
            matrix_compatible(&both, "opnsense", "26.7.12_1"),
            Some(true)
        );
        // Only series records match: they all decide, as before.
        let series = vec![
            record("26.7", QualificationStatus::Incompatible),
            record("26.7", QualificationStatus::Qualified),
        ];
        assert_eq!(matrix_compatible(&series, "opnsense", "26.7.3"), Some(true));
        assert_eq!(most_specific_opnsense(&series).len(), 2);
        assert_eq!(most_specific_opnsense(&matrix).len(), 1);
        assert!(most_specific_opnsense(&[]).is_empty());
        // Other components keep plain equality, all records deciding.
        let mut squid = record("26.7", QualificationStatus::Incompatible);
        squid.squid = "7.1".into();
        assert_eq!(
            matrix_compatible(&[squid.clone(), matrix[0].clone()], "squid", "7.1"),
            Some(true)
        );
        assert_eq!(matrix_compatible(&[squid], "squid", "7.1"), Some(false));
    }

    #[test]
    fn check_failure_keeps_last_success() {
        let ok = VersionInventoryEntry {
            component: "opnsense".into(),
            installed: Some("26.7.1".into()),
            available: Some("26.7.2".into()),
            compatible: Some(true),
            qualified: true,
            checked_at: UtcTimestamp(10),
            source: "fw".into(),
            status: CheckStatus::Ok,
        };
        let f1 = record_check_failure(Some(&ok), "opnsense", "fw", "timeout", UtcTimestamp(20));
        assert_eq!(f1.installed.as_deref(), Some("26.7.1"));
        assert!(f1.qualified);
        assert_eq!(version_state(&f1), VersionState::CheckFailed);
        let f2 = record_check_failure(Some(&f1), "opnsense", "fw", "dns", UtcTimestamp(30));
        assert_eq!(
            f2.status,
            CheckStatus::CheckFailed {
                error: "dns".into(),
                last_success: Some(UtcTimestamp(10))
            }
        );
        let f3 = record_check_failure(None, "x", "s", "e", UtcTimestamp(1));
        assert_eq!(f3.installed, None);
        assert!(!f3.qualified);
    }

    #[test]
    fn running_qualification_rules() {
        let r = record("26.7.1", QualificationStatus::Qualified);
        let pass = GateResult {
            blocking: vec![],
            non_blocking: vec![],
        };
        assert_eq!(
            running_qualification(Some(&r), &pass),
            QualificationStatus::Qualified
        );
        assert_eq!(
            running_qualification(None, &pass),
            QualificationStatus::Candidate
        );
        let low = record("26.7.1", QualificationStatus::Candidate);
        let fail = GateResult {
            blocking: vec![crate::advisories::BlockingFinding {
                component: "guest:none".into(),
                advisory_id: None,
                reason: crate::advisories::BlockingReason::NoEvidence,
                remediation: None,
            }],
            non_blocking: vec![],
        };
        assert_eq!(
            running_qualification(Some(&r), &fail),
            QualificationStatus::FunctionallyVerified
        );
        assert_eq!(
            running_qualification(Some(&low), &fail),
            QualificationStatus::Candidate
        );
    }

    #[test]
    fn vuxml_unknown_finding_caps_badge() {
        use crate::advisories::{ComponentEvidence, qualification_gate};
        use vop_domain::versions::{
            Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
        };
        let now = UtcTimestamp(86_400_000);
        let a = Advisory {
            id: "vuxml-0001".into(),
            source: AdvisorySource::Vuxml,
            component: "guest:squid".into(),
            severity: AdvisorySeverity::Unknown,
            cvss: None,
            applicable: Applicability::Applicable,
            affected_versions: "< 7.1_1".into(),
            remediation: RemediationStatus::UpdateAvailable,
            assessed_at: Some(now),
        };
        let comps = [ComponentEvidence {
            component: "guest:squid".into(),
            version: "7.1".into(),
            checked: vec![(AdvisorySource::Vuxml, now)],
        }];
        let gate = qualification_gate(
            &comps,
            std::slice::from_ref(&a),
            now,
            crate::advisories::DEFAULT_MAX_EVIDENCE_AGE_MS,
        );
        // The gate blocks it and the badge follows the gate.
        assert!(!gate.passes());
        let r = record("26.7.1", QualificationStatus::Qualified);
        assert_ne!(
            running_qualification(Some(&r), &gate),
            QualificationStatus::Qualified
        );
    }

    mod domain_rule {
        use super::super::*;
        use super::record;
        use crate::advisories::{
            ComponentEvidence, DEFAULT_MAX_EVIDENCE_AGE_MS, qualification_gate,
        };
        use proptest::prelude::*;
        use vop_domain::versions::{
            Advisory, AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
            effective_qualification, effective_qualification_at,
        };

        fn advisory() -> impl Strategy<Value = Advisory> {
            let sev = prop_oneof![
                Just(AdvisorySeverity::Unknown),
                Just(AdvisorySeverity::Low),
                Just(AdvisorySeverity::Medium),
                Just(AdvisorySeverity::High),
                Just(AdvisorySeverity::Critical),
            ];
            let app = prop_oneof![
                Just(Applicability::Applicable),
                Just(Applicability::NotApplicable),
                Just(Applicability::Unassessed)
            ];
            let rem = prop_oneof![
                Just(RemediationStatus::Unresolved),
                Just(RemediationStatus::UpdateAvailable),
                Just(RemediationStatus::Mitigated),
                Just(RemediationStatus::Resolved),
            ];
            (
                sev,
                proptest::option::of(0.0f32..10.0),
                app,
                rem,
                any::<bool>(),
            )
                .prop_map(|(severity, cvss, applicable, remediation, assessed)| {
                    Advisory {
                        id: "CVE-2026-0001".into(),
                        source: AdvisorySource::Osv,
                        component: "squid".into(),
                        severity,
                        cvss,
                        applicable,
                        affected_versions: "< 7.1".into(),
                        remediation,
                        assessed_at: assessed.then_some(UtcTimestamp(1)),
                    }
                })
        }

        proptest! {
            /// With fresh component evidence the badge is the shared domain
            /// rule (no divergence), and never above the clock-less rule.
            #[test]
            fn badge_is_domain_rule(advs in proptest::collection::vec(advisory(), 0..4), late in any::<bool>()) {
                // `late`: the assessments (at 1 ms) are past the evidence
                // window, the component check is fresh.
                let now = if late { UtcTimestamp(2 + DEFAULT_MAX_EVIDENCE_AGE_MS) } else { UtcTimestamp(1) };
                let comps = [ComponentEvidence {
                    component: "squid".into(),
                    version: "7.0".into(),
                    checked: vec![(AdvisorySource::Osv, now)],
                }];
                let gate = qualification_gate(&comps, &advs, now, DEFAULT_MAX_EVIDENCE_AGE_MS);
                let r = record("26.7.1", QualificationStatus::Qualified);
                let badge = running_qualification(Some(&r), &gate);
                prop_assert_eq!(badge, effective_qualification_at(QualificationStatus::Qualified, &advs, now, DEFAULT_MAX_EVIDENCE_AGE_MS));
                prop_assert!(badge <= effective_qualification(QualificationStatus::Qualified, &advs));
                for a in &advs {
                    prop_assert_eq!(
                        a.blocks_qualification_at(now, DEFAULT_MAX_EVIDENCE_AGE_MS),
                        crate::advisories::blocking_reason(a, now, DEFAULT_MAX_EVIDENCE_AGE_MS).is_some()
                    );
                }
            }
        }

        #[test]
        fn resolved_unassessed_unknown_blocks_like_domain() {
            let a = Advisory {
                id: "X-1".into(),
                source: AdvisorySource::Osv,
                component: "squid".into(),
                severity: AdvisorySeverity::Unknown,
                cvss: None,
                applicable: Applicability::Unassessed,
                affected_versions: String::new(),
                remediation: RemediationStatus::Resolved,
                assessed_at: None,
            };
            let now = UtcTimestamp(1);
            assert!(a.blocks_qualification());
            assert_eq!(
                crate::advisories::blocking_reason(&a, now, DEFAULT_MAX_EVIDENCE_AGE_MS),
                Some(crate::advisories::BlockingReason::Unassessed)
            );
            // An unresolved critical one is named as such.
            let c = Advisory {
                severity: AdvisorySeverity::Critical,
                remediation: RemediationStatus::Unresolved,
                ..a
            };
            assert_eq!(
                crate::advisories::blocking_reason(&c, now, DEFAULT_MAX_EVIDENCE_AGE_MS),
                Some(crate::advisories::BlockingReason::UnresolvedCritical)
            );
        }
    }
}
