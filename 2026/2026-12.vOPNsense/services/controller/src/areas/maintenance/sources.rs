//! Requirements: UPD-001, UPD-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425a68e6-112e-46b0-9ad1-c161ae803fe3
//!
//! Update sources that are derived rather than queried (design 22), kept
//! free of side effects other than reading the release directory so they
//! are tested here and only wired in `sys/`:
//!
//! * the guest bundle shipped with the running vOPNsense release
//!   (`<release>/share/guest/vop-guest-<version>-freebsd<major>-amd64.tar.zst`)
//!   is the available guest bundle;
//! * a newer release installed next to the running one
//!   (`<releases>/<UTC-timestamp>-<gitsha>/` with `BUILD_OK` or
//!   `SHA256SUMS`) is the available vOPNsense release;
//! * IDS rules and ClamAV signatures are automatic (UPD-002): their status
//!   comes from the Suricata service state (OPNsense API) and the freshclam
//!   service state (guest agent health). A stopped service is reported as
//!   `check_failed`.

use super::backend::{ComponentReport, ComponentVersions, GuestVersions};
use std::path::Path;
use vop_contracts::guest::{GuestContentVersions, GuestHealth, GuestServiceName};
use vop_domain::versions::{QualificationRecord, QualificationStatus};
use vop_maintenance::updates::UpdateKind;
use vop_maintenance::updates::opnsense::FirmwareStatus;
use vop_maintenance::versions::{
    MATRIX_COMPONENTS, matrix_field, most_specific_opnsense, opnsense_record_is_series,
};
use vop_opnsense::compat::{opnsense_version_matches, package_version};

/// Prefix of the guest bundle file name.
pub const BUNDLE_PREFIX: &str = "vop-guest-";
/// Suffix of the guest bundle file name.
pub const BUNDLE_SUFFIX: &str = "-amd64.tar.zst";
/// Markers of a complete release directory.
pub const RELEASE_MARKERS: [&str; 2] = ["BUILD_OK", "SHA256SUMS"];
/// Installed status text of the automatic components.
pub const AUTOMATIC: &str = "automatic";

/// The version in a guest bundle file name
/// (`vop-guest-0.3.1-freebsd15-amd64.tar.zst` -> `0.3.1`).
pub fn bundle_version_from_name(name: &str) -> Option<String> {
    let mid = name
        .strip_prefix(BUNDLE_PREFIX)?
        .strip_suffix(BUNDLE_SUFFIX)?;
    let (version, freebsd) = mid.rsplit_once("-freebsd")?;
    (!version.is_empty() && !freebsd.is_empty() && freebsd.chars().all(|c| c.is_ascii_digit()))
        .then(|| version.to_owned())
}

/// The guest bundle version shipped in `release` (the newest when several
/// are present).
pub fn shipped_bundle_version(release: &Path) -> Option<String> {
    let rd = std::fs::read_dir(release.join("share").join("guest")).ok()?;
    rd.filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|n| bundle_version_from_name(&n))
        .max()
}

/// The newest complete release directory next to `current` whose id sorts
/// after the current one (release ids start with a UTC timestamp).
pub fn newer_release(current: &Path) -> Option<String> {
    let current_id = current.file_name()?.to_str()?.to_owned();
    let parent = current.parent()?;
    std::fs::read_dir(parent)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter(|e| RELEASE_MARKERS.iter().any(|m| e.path().join(m).is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|id| *id > current_id)
        .max()
}

/// Compatibility of guest bundle `available` with the running OPNsense
/// version per the qualification matrix (`None`: no matrix). The running
/// version is the full core version the guest reports (`26.7.11p1`, or the
/// package form `26.7.11_1`); a record keyed by its series (`26.7`) covers
/// it ([`vop_opnsense::compat::opnsense_version_matches`]) unless a record
/// for the same bundle keyed by that patch level exists: the most specific
/// records decide ([`most_specific_opnsense`]).
pub fn bundle_compatibility(
    matrix: &[QualificationRecord],
    opnsense: Option<&str>,
    available: &str,
) -> Option<bool> {
    if matrix.is_empty() {
        return None;
    }
    let matching = matrix.iter().filter(|r| r.guest_bundle == available);
    let deciding = match opnsense {
        Some(o) => {
            most_specific_opnsense(matching.filter(|r| opnsense_version_matches(&r.opnsense, o)))
        }
        None => matching.collect(),
    };
    Some(
        deciding
            .iter()
            .any(|r| r.status != QualificationStatus::Incompatible),
    )
}

/// The qualification record of the running combination: among the records
/// covering the installed OPNsense version (`opnsense`, either spelling,
/// matched against a series or a patch-level record) and, when known, the
/// installed guest bundle, the most specific ones decide
/// ([`most_specific_opnsense`]: records keyed by the patch level override
/// series records); the best non-incompatible one of those is the running
/// record. `None` when only incompatible records decide: with `[26.7
/// qualified, 26.7.12_1 incompatible]` an installed `26.7.12_1` (or
/// `26.7.12p1`) has no running record, so it is never shown qualified
/// (UPD-003). A patch-level record for another guest bundle is a different
/// combination and does not override a series record for the installed
/// bundle; with the bundle unknown every bundle's records count.
pub fn running_record(
    matrix: &[QualificationRecord],
    opnsense: &str,
    bundle: Option<&str>,
) -> Option<QualificationRecord> {
    most_specific_opnsense(matrix.iter().filter(|r| {
        opnsense_version_matches(&r.opnsense, opnsense)
            && bundle.is_none_or(|b| b == r.guest_bundle)
    }))
    .into_iter()
    .filter(|r| r.status != QualificationStatus::Incompatible)
    .max_by_key(|r| r.status)
    .cloned()
}

/// The matrix with its OPNsense series records resolved for `versions`:
/// when only series records decide for a version (no record is keyed by
/// its patch level, [`most_specific_opnsense`]), every record whose
/// `opnsense` covers it without being equal to it (a bare series such as
/// `26.7` for `26.7.11_1`, see [`opnsense_version_matches`]) is added again
/// with `opnsense` set to that version. A series record is never resolved
/// for a patch level that has its own record: the copy would be as
/// specific as that record and could admit a patch level the matrix marks
/// incompatible. vop-maintenance's `inventory_entry` and
/// `matrix_compatible` apply the same rule themselves
/// (`vop_maintenance::versions::matrix_version_matches` and
/// `most_specific_opnsense`), so the resolution does not change their
/// answers; it is kept so the resolved matrix and running record name the
/// versions actually compared. Every original record is kept, empty and
/// repeated versions are ignored.
pub fn resolve_opnsense_series<'a>(
    matrix: &[QualificationRecord],
    versions: impl IntoIterator<Item = &'a str>,
) -> Vec<QualificationRecord> {
    let mut out = matrix.to_vec();
    let mut seen: Vec<&str> = Vec::new();
    for v in versions {
        if v.is_empty() || seen.contains(&v) {
            continue;
        }
        seen.push(v);
        let deciding = most_specific_opnsense(
            matrix
                .iter()
                .filter(|r| opnsense_version_matches(&r.opnsense, v)),
        );
        out.extend(
            deciding
                .into_iter()
                .filter(|r| r.opnsense != v && opnsense_record_is_series(&r.opnsense))
                .map(|r| QualificationRecord {
                    opnsense: v.to_owned(),
                    ..r.clone()
                }),
        );
    }
    out
}

/// True when the matrix explicitly refuses OPNsense `version` for guest
/// `bundle`: records cover it and the most specific of them
/// ([`most_specific_opnsense`]) are all incompatible.
fn refused(matrix: &[QualificationRecord], version: &str, bundle: &str) -> bool {
    let deciding =
        most_specific_opnsense(matrix.iter().filter(|r| {
            r.guest_bundle == bundle && opnsense_version_matches(&r.opnsense, version)
        }));
    !deciding.is_empty()
        && deciding
            .iter()
            .all(|r| r.status == QualificationStatus::Incompatible)
}

/// The matrix and running record as the firmware check compares them:
/// series records resolved for the installed, the offered in-series and
/// the offered major version ([`resolve_opnsense_series`]), and the running
/// record for the version the firmware API reports installed:
///
/// * the backend's record (`running`), with `opnsense` set to the installed
///   version when the record covers it (`inventory_entry` reports a
///   qualified series as qualified with or without this step); none when
///   the matrix refuses the installed version for the record's bundle (a
///   patch-level `incompatible` record, for example right after an update
///   installed it while the backend's record still names the previous
///   check's version);
/// * with no backend record ([`current_running_record`] had no OPNsense
///   version yet: the first check after a fresh install reads the firmware
///   before the guest versions are known, or the inventory named another
///   version), the record covering the installed version
///   ([`running_record`]) with the guest bundle of `installed` (the
///   version inventory's `(component, installed)` pairs), any bundle when
///   it names none. The badge and the gate re-derive the record from the
///   saved inventory, so this only keeps the `opnsense` row's `qualified`
///   flag right on that check.
pub fn resolve_for_firmware(
    matrix: &[QualificationRecord],
    running: Option<&QualificationRecord>,
    installed: &[(String, String)],
    status: &FirmwareStatus,
) -> (Vec<QualificationRecord>, Option<QualificationRecord>) {
    let current = status
        .product_version
        .as_deref()
        .filter(|v| !v.trim().is_empty());
    let versions = [
        current,
        status.target_version(),
        status.major_upgrade.as_deref(),
    ];
    let resolved = resolve_opnsense_series(matrix, versions.into_iter().flatten());
    let running = match (running, current) {
        (Some(r), Some(v)) if opnsense_version_matches(&r.opnsense, v) => {
            (!refused(matrix, v, &r.guest_bundle)).then(|| r.clone())
        }
        (Some(r), _) => Some(r.clone()),
        (None, Some(v)) => running_record(matrix, v, installed_version(installed, "guest_bundle")),
        (None, None) => None,
    };
    let running = running.map(|r| match current {
        Some(v) if opnsense_version_matches(&r.opnsense, v) => QualificationRecord {
            opnsense: v.to_owned(),
            ..r
        },
        _ => r,
    });
    (resolved, running)
}

/// The installed version of `component` in `(component, installed)` pairs
/// (the version inventory), empty versions ignored.
pub fn installed_version<'a>(
    installed: &'a [(String, String)],
    component: &str,
) -> Option<&'a str> {
    installed
        .iter()
        .find(|(c, v)| c == component && !v.trim().is_empty())
        .map(|(_, v)| v.as_str())
}

/// `(component, installed)` pairs of a version inventory.
pub fn installed_pairs(
    inventory: &[vop_domain::versions::VersionInventoryEntry],
) -> Vec<(String, String)> {
    inventory
        .iter()
        .filter_map(|e| e.installed.clone().map(|v| (e.component.clone(), v)))
        .collect()
}

/// The qualification record of the running combination ([`running_record`])
/// for the installed OPNsense version and guest bundle: taken from the
/// version inventory (`installed`, the last completed check's
/// `(component, installed)` pairs, persisted across restarts), and for a
/// component the inventory does not name yet (the first check after a
/// fresh install, or a check whose firmware source failed before any
/// success) from `guest`, the versions the guest agent reported most
/// recently. The guest's OPNsense spelling (`26.7.11p1`) and the firmware
/// API's (`26.7.11_1`) both match ([`opnsense_version_matches`]).
pub fn current_running_record(
    matrix: &[QualificationRecord],
    installed: &[(String, String)],
    guest: Option<&GuestVersions>,
) -> Option<QualificationRecord> {
    fn reported(v: Option<&String>) -> Option<&str> {
        v.map(String::as_str).filter(|v| !v.trim().is_empty())
    }
    let opnsense = installed_version(installed, "opnsense")
        .or_else(|| guest.and_then(|g| reported(g.opnsense.as_ref())))?;
    let bundle = installed_version(installed, "guest_bundle")
        .or_else(|| guest.and_then(|g| reported(g.bundle.as_ref())));
    running_record(matrix, opnsense, bundle)
}

/// The `(component, version)` pairs the advisory evidence of the running
/// combination is recorded and looked up under (the VuXML check records
/// them, the qualification gate reads them, so both must call this with
/// the same inventory): every matrix component with the record's version,
/// except OPNsense when the inventory's installed version
/// (`installed_opnsense`) is covered by the record. It is then the
/// installed patch level in package spelling (`26.7.11p1` or `26.7.11_1`
/// under a `26.7` record gives `26.7.11_1`, the form `pkg audit` compares
/// VuXML ranges against), so evidence gathered for one patch level is
/// never counted for another.
pub fn evidence_components(
    running: &QualificationRecord,
    installed_opnsense: Option<&str>,
) -> Vec<(String, String)> {
    MATRIX_COMPONENTS
        .iter()
        .filter_map(|c| {
            let version = match (*c, installed_opnsense) {
                ("opnsense", Some(v)) if opnsense_version_matches(&running.opnsense, v) => {
                    package_version(v)
                }
                _ => matrix_field(running, c)?.to_owned(),
            };
            Some(((*c).to_owned(), version))
        })
        .collect()
}

/// The advisory evidence `(component, version)` pairs of the running
/// combination: [`evidence_components`] of `running` with the installed
/// OPNsense version named by `installed` (a version inventory's
/// `(component, installed)` pairs, [`installed_pairs`]); empty without a
/// running record. The one derivation shared by the VuXML check, which
/// records evidence under these pairs (`SystemBackend::advisories`, with
/// the check's inventory and its running record), and the qualification
/// gate, which looks evidence up under them (`versions::gate`, with the
/// same inventory once saved and the backend's running record for it).
pub fn running_evidence(
    running: Option<&QualificationRecord>,
    installed: &[(String, String)],
) -> Vec<(String, String)> {
    running
        .map(|r| evidence_components(r, installed_version(installed, "opnsense")))
        .unwrap_or_default()
}

/// True when the OPNsense version found after a major upgrade (`found`,
/// e.g. `27.1.2_1`) is the requested target (`target`, the series offered
/// by the firmware status such as `27.1`, or an exact version).
pub fn major_upgrade_reached(target: &str, found: &str) -> bool {
    opnsense_version_matches(target, found)
}

/// The guest bundle report: installed from the guest agent, available
/// from the running release.
pub fn guest_bundle_report(
    installed: Result<Option<String>, String>,
    shipped: Option<String>,
    matrix: &[QualificationRecord],
    opnsense: Option<&str>,
) -> ComponentReport {
    let result = installed.map(|installed| {
        let available = shipped.filter(|s| installed.as_deref() != Some(s.as_str()));
        let compatible = available
            .as_deref()
            .and_then(|a| bundle_compatibility(matrix, opnsense, a));
        ComponentVersions {
            installed,
            available,
            compatible,
        }
    });
    ComponentReport {
        kind: UpdateKind::GuestBundle,
        result,
    }
}

/// The vOPNsense release report (`current`: running release id, or the
/// package version without an installed release).
pub fn release_report(current: String, newer: Option<String>) -> ComponentReport {
    ComponentReport {
        kind: UpdateKind::VopnsenseRelease,
        result: Ok(ComponentVersions {
            installed: Some(current),
            available: newer,
            compatible: Some(true),
        }),
    }
}

/// IDS rules: updated automatically by the OPNsense schedule while
/// Suricata runs.
pub fn ids_rules_report(running: Result<bool, String>) -> ComponentReport {
    let result = match running {
        Ok(true) => Ok(automatic(
            "Suricata running; rules follow the OPNsense update schedule",
        )),
        Ok(false) => Err("Suricata is not running; IDS rule updates are not applied".to_owned()),
        Err(e) => Err(format!("IDS status unavailable: {e}")),
    };
    ComponentReport {
        kind: UpdateKind::IdsRules,
        result,
    }
}

/// ClamAV signatures: updated automatically while freshclam runs.
pub fn av_signatures_report(health: Result<&GuestHealth, String>) -> ComponentReport {
    let result = match health {
        Ok(h) => match h
            .services
            .iter()
            .find(|s| s.name == GuestServiceName::Freshclam)
        {
            Some(s) if s.running => Ok(automatic("freshclam running")),
            Some(s) => Err(format!("freshclam is not running: {}", s.detail)),
            None => Err("the guest agent does not report freshclam".to_owned()),
        },
        Err(e) => Err(format!("freshclam status unavailable: {e}")),
    };
    ComponentReport {
        kind: UpdateKind::AvSignatures,
        result,
    }
}

/// IDS rules with the ruleset version the guest reports
/// (`GET /v1/versions`); without it, the service state
/// ([`ids_rules_report`]).
pub fn ids_rules_version_report(
    versions: Result<&GuestContentVersions, String>,
    running: Result<bool, String>,
) -> ComponentReport {
    match versions.ok().and_then(|v| v.ids_rules.as_ref()) {
        Some(v) => ComponentReport {
            kind: UpdateKind::IdsRules,
            result: Ok(ComponentVersions {
                installed: Some(v.label()),
                available: None,
                compatible: None,
            }),
        },
        None => ids_rules_report(running),
    }
}

/// ClamAV signatures with the engine and signature versions the guest
/// reports (`GET /v1/versions`); without them, the freshclam state
/// ([`av_signatures_report`]).
pub fn av_signatures_version_report(
    versions: Result<&GuestContentVersions, String>,
    health: Result<&GuestHealth, String>,
) -> ComponentReport {
    match versions.ok().and_then(|v| v.av_signatures.as_ref()) {
        Some(a) => ComponentReport {
            kind: UpdateKind::AvSignatures,
            result: Ok(ComponentVersions {
                installed: Some(match &a.signature_version {
                    Some(sig) => format!("{sig} (ClamAV {})", a.engine_version),
                    None => format!("ClamAV {}", a.engine_version),
                }),
                available: None,
                compatible: None,
            }),
        },
        None => av_signatures_report(health),
    }
}

fn automatic(detail: &str) -> ComponentVersions {
    ComponentVersions {
        installed: Some(format!("{AUTOMATIC} ({detail})")),
        available: None,
        compatible: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_versions_name_rules_and_signatures() {
        use vop_contracts::guest::{AvSignatureVersion, IdsRulesetVersion};
        let mut v = GuestContentVersions {
            collected_at: vop_domain::UtcTimestamp::from_millis(0),
            ids_rules: Some(IdsRulesetVersion {
                version: Some("10915".into()),
                digest: "ab".repeat(32),
                updated_at: None,
                files: 3,
            }),
            av_signatures: AvSignatureVersion::parse("ClamAV 1.4.1/27500/Mon Dec 14 09:00:00 2026"),
            errors: Vec::new(),
        };
        let r = ids_rules_version_report(Ok(&v), Ok(true));
        assert_eq!(r.result.expect("ok").installed.as_deref(), Some("10915"));
        let r = av_signatures_version_report(Ok(&v), Err("x".into()));
        assert_eq!(
            r.result.expect("ok").installed.as_deref(),
            Some("27500 (ClamAV 1.4.1)")
        );
        if let Some(a) = v.av_signatures.as_mut() {
            a.signature_version = None;
        }
        let r = av_signatures_version_report(Ok(&v), Err("x".into()));
        assert_eq!(
            r.result.expect("ok").installed.as_deref(),
            Some("ClamAV 1.4.1")
        );
        v.ids_rules = None;
        v.av_signatures = None;
        assert!(
            ids_rules_version_report(Ok(&v), Err("api".into()))
                .result
                .is_err()
        );
        assert!(
            av_signatures_version_report(Err("no guest".into()), Err("no guest".into()))
                .result
                .is_err()
        );
    }
    use crate::areas::maintenance::testing::record;
    use vop_contracts::guest::ServiceHealth;
    use vop_domain::UtcTimestamp;

    #[test]
    fn bundle_names() {
        assert_eq!(
            bundle_version_from_name("vop-guest-0.3.1-freebsd15-amd64.tar.zst").as_deref(),
            Some("0.3.1")
        );
        assert_eq!(
            bundle_version_from_name("vop-guest-1.0.0-rc-1-freebsd15-amd64.tar.zst").as_deref(),
            Some("1.0.0-rc-1")
        );
        for bad in [
            "vop-guest--freebsd15-amd64.tar.zst",
            "vop-guest-1.0-freebsdX-amd64.tar.zst",
            "vop-guest-1.0-amd64.tar.zst",
            "other-1.0-freebsd15-amd64.tar.zst",
            "vop-guest-1.0-freebsd15-amd64.tar",
        ] {
            assert!(bundle_version_from_name(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn shipped_bundle_and_newer_release() {
        let dir = tempfile::tempdir().expect("tmp");
        let releases = dir.path().join("releases");
        let current = releases.join("20261201T000000Z-aaaa");
        assert!(shipped_bundle_version(&current).is_none());
        std::fs::create_dir_all(current.join("share/guest")).expect("dir");
        for n in [
            "vop-guest-0.1.0-freebsd15-amd64.tar.zst",
            "vop-guest-0.2.0-freebsd15-amd64.tar.zst",
            "README.md",
        ] {
            std::fs::write(current.join("share/guest").join(n), b"x").expect("write");
        }
        assert_eq!(shipped_bundle_version(&current).as_deref(), Some("0.2.0"));
        assert!(newer_release(&current).is_none());
        // Older, incomplete and newer complete releases.
        let older = releases.join("20261101T000000Z-bbbb");
        let incomplete = releases.join("20261210T000000Z-cccc");
        let newer = releases.join("20261205T000000Z-dddd");
        for d in [&older, &incomplete, &newer] {
            std::fs::create_dir_all(d).expect("dir");
        }
        std::fs::write(older.join("BUILD_OK"), b"").expect("write");
        std::fs::write(newer.join("SHA256SUMS"), b"").expect("write");
        std::fs::write(releases.join("20271231T000000Z-file"), b"").expect("write");
        assert_eq!(
            newer_release(&current).as_deref(),
            Some("20261205T000000Z-dddd")
        );
        assert!(newer_release(Path::new("/")).is_none());
    }

    #[test]
    fn bundle_report_and_compatibility() {
        let matrix = vec![
            record("26.7.2", QualificationStatus::Qualified),
            QualificationRecord {
                guest_bundle: "0.2.0".into(),
                ..record("26.7.2", QualificationStatus::Qualified)
            },
            QualificationRecord {
                guest_bundle: "0.3.0".into(),
                ..record("26.7.2", QualificationStatus::Incompatible)
            },
        ];
        assert_eq!(bundle_compatibility(&[], Some("26.7.2"), "0.2.0"), None);
        assert_eq!(
            bundle_compatibility(&matrix, Some("26.7.2"), "0.2.0"),
            Some(true)
        );
        assert_eq!(
            bundle_compatibility(&matrix, Some("26.7.2"), "0.3.0"),
            Some(false)
        );
        assert_eq!(
            bundle_compatibility(&matrix, Some("26.1"), "0.2.0"),
            Some(false)
        );
        assert_eq!(bundle_compatibility(&matrix, None, "0.2.0"), Some(true));
        let r = guest_bundle_report(
            Ok(Some("0.1.0".into())),
            Some("0.2.0".into()),
            &matrix,
            Some("26.7.2"),
        );
        assert_eq!(r.kind, UpdateKind::GuestBundle);
        let v = r.result.expect("ok");
        assert_eq!(v.available.as_deref(), Some("0.2.0"));
        assert_eq!(v.compatible, Some(true));
        // The shipped bundle is the installed one: nothing offered.
        let v = guest_bundle_report(
            Ok(Some("0.2.0".into())),
            Some("0.2.0".into()),
            &matrix,
            None,
        )
        .result
        .expect("ok");
        assert!(v.available.is_none() && v.compatible.is_none());
        assert!(
            guest_bundle_report(Err("down".into()), None, &matrix, None)
                .result
                .is_err()
        );
        let r = release_report("a".into(), Some("b".into()));
        assert_eq!(r.kind, UpdateKind::VopnsenseRelease);
        assert_eq!(r.result.expect("ok").available.as_deref(), Some("b"));
    }

    #[test]
    fn series_records_cover_the_full_reported_version() {
        // Records keyed by a bare series cover the full core package
        // version the guest reports; another series never does.
        let series = QualificationRecord {
            guest_bundle: "0.2.0".into(),
            ..record("26.7", QualificationStatus::Qualified)
        };
        let matrix = vec![series.clone()];
        assert_eq!(
            bundle_compatibility(&matrix, Some("26.7.11_1"), "0.2.0"),
            Some(true)
        );
        assert_eq!(
            bundle_compatibility(&matrix, Some("26.7"), "0.2.0"),
            Some(true)
        );
        let other = vec![QualificationRecord {
            opnsense: "26.1".into(),
            ..series.clone()
        }];
        assert_eq!(
            bundle_compatibility(&other, Some("26.7.11_1"), "0.2.0"),
            Some(false)
        );
        // An exact (non-series) record matches only that exact version.
        let exact = vec![QualificationRecord {
            opnsense: "26.7.2".into(),
            ..series
        }];
        assert_eq!(
            bundle_compatibility(&exact, Some("26.7.11_1"), "0.2.0"),
            Some(false)
        );
    }

    #[test]
    fn running_record_matches_series_and_bundle() {
        let matrix = vec![
            QualificationRecord {
                guest_bundle: "0.2.0".into(),
                ..record("26.7", QualificationStatus::FunctionallyVerified)
            },
            QualificationRecord {
                guest_bundle: "0.2.0".into(),
                ..record("26.7", QualificationStatus::Qualified)
            },
            QualificationRecord {
                guest_bundle: "0.3.0".into(),
                ..record("26.7", QualificationStatus::Incompatible)
            },
            QualificationRecord {
                guest_bundle: "0.2.0".into(),
                ..record("26.1", QualificationStatus::Qualified)
            },
        ];
        let r = running_record(&matrix, "26.7.11_1", Some("0.2.0")).expect("record");
        assert_eq!(r.opnsense, "26.7");
        assert_eq!(r.status, QualificationStatus::Qualified);
        // Without a known bundle the best record of the series wins.
        let r = running_record(&matrix, "26.7.11_1", None).expect("record");
        assert_eq!(r.status, QualificationStatus::Qualified);
        // Incompatible records never count.
        assert!(running_record(&matrix, "26.7.11_1", Some("0.3.0")).is_none());
        // Another series is not covered.
        assert!(running_record(&matrix, "27.1.2", Some("0.2.0")).is_none());
        assert!(running_record(&[], "26.7.11_1", None).is_none());
    }

    /// The controller's matcher (`vop_opnsense::compat`) and the one
    /// vop-maintenance's `inventory_entry`/`matrix_compatible` use agree on
    /// every pair of spellings, and so do the package spellings.
    #[test]
    fn opnsense_matchers_of_both_crates_agree() {
        let versions = [
            "",
            " ",
            "26.7",
            " 26.7 ",
            "26.7_1",
            "26.7p1",
            "26.7_0",
            "26.7.0",
            "26.7.11",
            "26.7.11_0",
            "26.7.11_1",
            "26.7.11p1",
            "26.7.11P1",
            "26.7.11_2",
            "26.7.11p2",
            "26.7.12",
            "26.7.12_1",
            "26.1",
            "26.1.11_1",
            "26.1.11p1",
            "26.1-RC1",
            "26.1-rc1",
            "26.1.r1",
            "26.7-rc1",
            "26.7.11-rc1",
            "26.7.r1",
            "27.1",
            "27.1.2p1",
            "26.10",
            "26.7.11_x",
            "26.7.1.2",
            "26.x",
            "26.7-r.1",
            "x",
        ];
        for record in versions {
            for reported in versions {
                assert_eq!(
                    opnsense_version_matches(record, reported),
                    vop_maintenance::versions::opnsense_version_matches(record, reported),
                    "{record:?} vs {reported:?}"
                );
            }
            assert_eq!(
                package_version(record),
                vop_maintenance::versions::opnsense_package_version(record),
                "{record:?}"
            );
        }
    }

    #[test]
    fn running_record_takes_the_guest_report_until_the_inventory_names_it() {
        let matrix = vec![
            QualificationRecord {
                guest_bundle: "0.2.0".into(),
                ..record("26.7", QualificationStatus::Qualified)
            },
            QualificationRecord {
                guest_bundle: "0.3.0".into(),
                ..record("26.7.11_1", QualificationStatus::FunctionallyVerified)
            },
        ];
        let guest = GuestVersions {
            opnsense: Some("26.7.11p1".into()),
            freebsd: Some("15.1-RELEASE-p1".into()),
            bundle: Some("0.3.0".into()),
        };
        // First check after a fresh install: no inventory, the guest's
        // `opnsense-version -v` spelling matches the package-form record.
        let r = current_running_record(&matrix, &[], Some(&guest)).expect("record");
        assert_eq!(r.opnsense, "26.7.11_1");
        assert_eq!(r.guest_bundle, "0.3.0");
        // Neither source: no running record.
        assert!(current_running_record(&matrix, &[], None).is_none());
        let empty = GuestVersions {
            opnsense: Some(" ".into()),
            ..GuestVersions::default()
        };
        assert!(current_running_record(&matrix, &[], Some(&empty)).is_none());
        // The inventory wins once it names a component; the guest fills
        // in the one it does not name yet.
        let inv = vec![
            ("opnsense".to_owned(), "26.7.11_1".to_owned()),
            ("ubuntu:libvirt0".to_owned(), "12.0".to_owned()),
        ];
        let r = current_running_record(&matrix, &inv, Some(&guest)).expect("record");
        assert_eq!(r.guest_bundle, "0.3.0");
        let inv = vec![
            ("guest_bundle".to_owned(), "0.2.0".to_owned()),
            ("opnsense".to_owned(), "26.7.12".to_owned()),
        ];
        let r = current_running_record(&matrix, &inv, Some(&guest)).expect("record");
        assert_eq!(
            (r.opnsense.as_str(), r.status),
            ("26.7", QualificationStatus::Qualified)
        );
        let r = current_running_record(&matrix, &inv, None).expect("record");
        assert_eq!(r.opnsense, "26.7");
        // An empty inventory version does not hide the guest report.
        let inv = vec![("opnsense".to_owned(), String::new())];
        assert!(current_running_record(&matrix, &inv, Some(&guest)).is_some());
        assert_eq!(installed_version(&inv, "opnsense"), None);
        // `installed_pairs` keeps the installed versions of an inventory.
        let entry = |c: &str, v: Option<&str>| vop_domain::versions::VersionInventoryEntry {
            component: c.into(),
            installed: v.map(Into::into),
            available: None,
            compatible: None,
            qualified: false,
            checked_at: vop_domain::UtcTimestamp(1),
            source: "t".into(),
            status: vop_domain::versions::CheckStatus::Ok,
        };
        assert_eq!(
            installed_pairs(&[entry("opnsense", Some("26.7.11_1")), entry("x", None)]),
            vec![("opnsense".to_owned(), "26.7.11_1".to_owned())]
        );
    }

    #[test]
    fn evidence_names_the_installed_patch_level() {
        let series = record("26.7", QualificationStatus::Qualified);
        let ev = |installed: Option<&str>| {
            evidence_components(&series, installed)
                .into_iter()
                .find(|(c, _)| c == "opnsense")
                .map(|(_, v)| v)
        };
        // Both spellings give the package spelling VuXML ranges compare.
        assert_eq!(ev(Some("26.7.11p1")).as_deref(), Some("26.7.11_1"));
        assert_eq!(ev(Some("26.7.11_1")).as_deref(), Some("26.7.11_1"));
        // Unknown or not covered: the record's own version.
        assert_eq!(ev(None).as_deref(), Some("26.7"));
        assert_eq!(ev(Some("27.1.2")).as_deref(), Some("26.7"));
        // Every other matrix component is the record's version.
        let all = evidence_components(&series, Some("26.7.11p1"));
        assert_eq!(all.len(), MATRIX_COMPONENTS.len());
        for (c, v) in &all {
            if c != "opnsense" {
                assert_eq!(matrix_field(&series, c), Some(v.as_str()), "{c}");
            }
        }
    }

    #[test]
    fn series_records_resolve_for_reported_versions() {
        let series = record("26.7", QualificationStatus::Qualified);
        let exact = record("26.7.2", QualificationStatus::Candidate);
        let bad = record("26.1", QualificationStatus::Incompatible);
        let matrix = vec![series.clone(), exact.clone(), bad.clone()];
        let resolved =
            resolve_opnsense_series(&matrix, ["26.7.11_1", "", "26.7.11_1", "26.7", "26.1.4"]);
        let names: Vec<(&str, QualificationStatus)> = resolved
            .iter()
            .map(|r| (r.opnsense.as_str(), r.status))
            .collect();
        assert_eq!(
            names,
            vec![
                ("26.7", QualificationStatus::Qualified),
                ("26.7.2", QualificationStatus::Candidate),
                ("26.1", QualificationStatus::Incompatible),
                // Only the series record covers the patch level, once.
                ("26.7.11_1", QualificationStatus::Qualified),
                // An incompatible series stays incompatible for its versions.
                ("26.1.4", QualificationStatus::Incompatible),
            ]
        );
        // Everything but `opnsense` is the record's own.
        assert_eq!(
            resolved[3],
            QualificationRecord {
                opnsense: "26.7.11_1".into(),
                ..series
            }
        );
        assert!(resolve_opnsense_series(&[], ["26.7.11_1"]).is_empty());
        assert_eq!(resolve_opnsense_series(&matrix, []), matrix);
    }

    #[test]
    fn firmware_resolution_covers_installed_target_and_major() {
        let series = record("26.7", QualificationStatus::Qualified);
        let major = record("27.1", QualificationStatus::FunctionallyVerified);
        let matrix = vec![series.clone(), major];
        let mut st = crate::areas::maintenance::testing::firmware("26.7.11_1", Some("26.7.12"));
        st.major_upgrade = Some("27.1.1".into());
        let (resolved, running) = resolve_for_firmware(&matrix, Some(&series), &[], &st);
        let versions: Vec<&str> = resolved.iter().map(|r| r.opnsense.as_str()).collect();
        assert_eq!(
            versions,
            vec!["26.7", "27.1", "26.7.11_1", "26.7.12", "27.1.1"]
        );
        let running = running.expect("running");
        assert_eq!(running.opnsense, "26.7.11_1");
        assert_eq!(running.status, QualificationStatus::Qualified);
        // A running record of another series keeps its own version.
        let other = record("26.1", QualificationStatus::Qualified);
        let (_, running) = resolve_for_firmware(&matrix, Some(&other), &[], &st);
        assert_eq!(running.expect("running").opnsense, "26.1");
        // No installed version: nothing to resolve the running record to.
        st.product_version = None;
        let (resolved, running) = resolve_for_firmware(&matrix, Some(&series), &[], &st);
        assert_eq!(running.expect("running").opnsense, "26.7");
        assert_eq!(resolved.len(), 4);
        assert!(resolve_for_firmware(&matrix, None, &[], &st).1.is_none());
        st.product_version = Some(" ".into());
        assert!(resolve_for_firmware(&matrix, None, &[], &st).1.is_none());
    }

    /// The first check after a fresh install reads the firmware before the
    /// guest versions are known: the backend has no running record, so the
    /// firmware's installed version selects it.
    #[test]
    fn firmware_check_derives_the_running_record_it_lacks() {
        let series = QualificationRecord {
            guest_bundle: "0.2.0".into(),
            ..record("26.7", QualificationStatus::Qualified)
        };
        let other_bundle = QualificationRecord {
            guest_bundle: "0.3.0".into(),
            ..record("26.7.11_1", QualificationStatus::Candidate)
        };
        let matrix = vec![series.clone(), other_bundle];
        let st = crate::areas::maintenance::testing::firmware("26.7.11p1", None);
        // No inventory: any bundle; the patch-level record is more specific.
        let (_, running) = resolve_for_firmware(&matrix, None, &[], &st);
        let running = running.expect("running");
        assert_eq!(
            (running.opnsense.as_str(), running.status),
            ("26.7.11p1", QualificationStatus::Candidate)
        );
        assert_eq!(running.guest_bundle, "0.3.0");
        // The inventory's bundle narrows it to the bundle's combination.
        let inv = vec![("guest_bundle".to_owned(), "0.2.0".to_owned())];
        let (_, running) = resolve_for_firmware(&matrix, None, &inv, &st);
        let running = running.expect("running");
        assert_eq!(
            (running.opnsense.as_str(), running.status),
            ("26.7.11p1", QualificationStatus::Qualified)
        );
        // Nothing covers another series.
        let st = crate::areas::maintenance::testing::firmware("27.1.1", None);
        assert!(resolve_for_firmware(&matrix, None, &inv, &st).1.is_none());
    }

    /// A backend record that still names the previous check's version
    /// (an update just installed `26.7.12_1`) is dropped when the matrix
    /// refuses the installed patch level for its bundle.
    #[test]
    fn firmware_check_drops_a_running_record_the_matrix_refuses() {
        let series = record("26.7", QualificationStatus::Qualified);
        let bad = record("26.7.12_1", QualificationStatus::Incompatible);
        let matrix = vec![series.clone(), bad];
        for installed in ["26.7.12_1", "26.7.12p1"] {
            let st = crate::areas::maintenance::testing::firmware(installed, None);
            let (resolved, running) = resolve_for_firmware(&matrix, Some(&series), &[], &st);
            assert!(running.is_none(), "{installed}");
            // The series is not resolved for the refused patch level.
            assert!(
                resolved
                    .iter()
                    .filter(|r| r.status != QualificationStatus::Incompatible)
                    .all(|r| r.opnsense == "26.7"),
                "{installed}: {resolved:?}"
            );
        }
        // The refusal is per combination: another bundle keeps its record.
        let other = QualificationRecord {
            guest_bundle: "0.9.0".into(),
            ..series.clone()
        };
        let st = crate::areas::maintenance::testing::firmware("26.7.12_1", None);
        let (_, running) = resolve_for_firmware(&matrix, Some(&other), &[], &st);
        assert_eq!(running.expect("running").opnsense, "26.7.12_1");
        // Other patch levels stay under the series record.
        let st = crate::areas::maintenance::testing::firmware("26.7.11_1", None);
        let (_, running) = resolve_for_firmware(&matrix, Some(&series), &[], &st);
        assert_eq!(
            running.expect("running").status,
            QualificationStatus::Qualified
        );
    }

    /// `[26.7 qualified, 26.7.12_1 incompatible]`: the patch-level record
    /// decides for `26.7.12_1` in both spellings, the series record for
    /// every other patch level.
    #[test]
    fn a_patch_level_incompatible_record_overrides_the_series() {
        let series = record("26.7", QualificationStatus::Qualified);
        let bad = record("26.7.12_1", QualificationStatus::Incompatible);
        let matrix = vec![series.clone(), bad.clone()];
        for v in ["26.7.12_1", "26.7.12p1"] {
            assert!(running_record(&matrix, v, None).is_none(), "{v}");
            assert!(running_record(&matrix, v, Some("0.1.0")).is_none(), "{v}");
            assert!(
                current_running_record(&matrix, &[("opnsense".to_owned(), v.to_owned())], None)
                    .is_none(),
                "{v}"
            );
            assert_eq!(bundle_compatibility(&matrix, Some(v), "0.1.0"), Some(false));
            assert_eq!(
                vop_maintenance::versions::matrix_compatible(&matrix, "opnsense", v),
                Some(false)
            );
        }
        for v in ["26.7.11_1", "26.7.11p1", "26.7.12"] {
            let r = running_record(&matrix, v, Some("0.1.0")).expect("record");
            assert_eq!(
                (r.opnsense.as_str(), r.status),
                ("26.7", QualificationStatus::Qualified)
            );
            assert_eq!(bundle_compatibility(&matrix, Some(v), "0.1.0"), Some(true));
        }
        // A patch-level record for another bundle is another combination:
        // the installed bundle stays under the series record, an unknown
        // bundle is refused.
        let matrix = vec![
            series.clone(),
            QualificationRecord {
                guest_bundle: "0.2.0".into(),
                ..bad
            },
        ];
        let r = running_record(&matrix, "26.7.12p1", Some("0.1.0")).expect("record");
        assert_eq!(r.opnsense, "26.7");
        assert!(running_record(&matrix, "26.7.12p1", None).is_none());
        assert_eq!(
            bundle_compatibility(&matrix, Some("26.7.12p1"), "0.1.0"),
            Some(true)
        );
        assert_eq!(
            bundle_compatibility(&matrix, Some("26.7.12p1"), "0.2.0"),
            Some(false)
        );
        // A more specific record decides even when it is not incompatible.
        let matrix = vec![series, record("26.7.12_1", QualificationStatus::Candidate)];
        let r = running_record(&matrix, "26.7.12p1", None).expect("record");
        assert_eq!(
            (r.opnsense.as_str(), r.status),
            ("26.7.12_1", QualificationStatus::Candidate)
        );
    }

    /// The evidence the VuXML check records and the gate looks up come from
    /// one derivation of the running record and the inventory.
    #[test]
    fn running_evidence_names_the_installed_patch_level() {
        let matrix = vec![QualificationRecord {
            guest_bundle: "0.2.0".into(),
            ..record("26.7", QualificationStatus::Qualified)
        }];
        let opnsense = |ev: &[(String, String)]| {
            ev.iter()
                .find(|(c, _)| c == "opnsense")
                .map(|(_, v)| v.clone())
        };
        for spelling in ["26.7.11p1", "26.7.11_1"] {
            let inv = vec![
                ("guest_bundle".to_owned(), "0.2.0".to_owned()),
                ("opnsense".to_owned(), spelling.to_owned()),
            ];
            let running = current_running_record(&matrix, &inv, None);
            let ev = running_evidence(running.as_ref(), &inv);
            assert_eq!(ev.len(), MATRIX_COMPONENTS.len(), "{spelling}");
            assert_eq!(opnsense(&ev).as_deref(), Some("26.7.11_1"), "{spelling}");
            assert!(ev.contains(&("guest_bundle".to_owned(), "0.2.0".to_owned())));
        }
        // Guest-only (first check, nothing in the inventory): a running
        // record, but no inventory patch level, so the record's own version.
        let guest = GuestVersions {
            opnsense: Some("26.7.11p1".into()),
            freebsd: None,
            bundle: Some("0.2.0".into()),
        };
        let running = current_running_record(&matrix, &[], Some(&guest));
        assert!(running.is_some());
        assert_eq!(
            opnsense(&running_evidence(running.as_ref(), &[])).as_deref(),
            Some("26.7")
        );
        // Once the check's inventory names the version, the same running
        // record gives the patch level.
        let inv = vec![("opnsense".to_owned(), "26.7.11p1".to_owned())];
        assert_eq!(
            opnsense(&running_evidence(running.as_ref(), &inv)).as_deref(),
            Some("26.7.11_1")
        );
        assert!(running_evidence(None, &inv).is_empty());
    }

    #[test]
    fn major_upgrade_target_matches_the_series() {
        assert!(major_upgrade_reached("27.1", "27.1"));
        assert!(major_upgrade_reached("27.1", "27.1_2"));
        assert!(major_upgrade_reached("27.1", "27.1.3_1"));
        assert!(!major_upgrade_reached("27.1", "26.7.11_1"));
        assert!(major_upgrade_reached("27.1.2", "27.1.2"));
        assert!(!major_upgrade_reached("27.1.2", "27.1.3"));
        assert!(!major_upgrade_reached("27.1", ""));
    }

    fn health(freshclam: Option<bool>) -> GuestHealth {
        GuestHealth {
            collected_at: UtcTimestamp(0),
            services: freshclam
                .map(|running| ServiceHealth {
                    name: GuestServiceName::Freshclam,
                    running,
                    detail: if running { "pid 7" } else { "not running" }.into(),
                })
                .into_iter()
                .collect(),
            pf_enabled: true,
            pf_states: 0,
            interfaces: Vec::new(),
            disks: Vec::new(),
            bundle_version: "0.1.0".into(),
            freebsd_version: "15.0".into(),
            opnsense_version: "26.7.2".into(),
        }
    }

    #[test]
    fn automatic_component_status() {
        let ok = ids_rules_report(Ok(true));
        assert_eq!(ok.kind, UpdateKind::IdsRules);
        assert!(
            ok.result
                .expect("ok")
                .installed
                .expect("status")
                .starts_with(AUTOMATIC)
        );
        assert!(
            ids_rules_report(Ok(false))
                .result
                .expect_err("stopped")
                .contains("not running")
        );
        assert!(
            ids_rules_report(Err("api".into()))
                .result
                .expect_err("err")
                .contains("api")
        );
        let h = health(Some(true));
        let r = av_signatures_report(Ok(&h));
        assert_eq!(r.kind, UpdateKind::AvSignatures);
        assert!(r.result.is_ok());
        let h = health(Some(false));
        assert!(
            av_signatures_report(Ok(&h))
                .result
                .expect_err("stopped")
                .contains("not running")
        );
        let h = health(None);
        assert!(av_signatures_report(Ok(&h)).result.is_err());
        assert!(av_signatures_report(Err("guest".into())).result.is_err());
    }
}
