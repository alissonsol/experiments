//! Requirements: UPD-001, UPD-002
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

use super::backend::{ComponentReport, ComponentVersions};
use std::path::Path;
use vop_contracts::guest::{GuestContentVersions, GuestHealth, GuestServiceName};
use vop_domain::versions::{QualificationRecord, QualificationStatus};
use vop_maintenance::updates::UpdateKind;
use vop_maintenance::updates::opnsense::FirmwareStatus;
use vop_opnsense::compat::opnsense_version_matches;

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
/// version is the full core package version the guest reports
/// (`26.7.11_1`); a record keyed by its series (`26.7`) covers it
/// ([`vop_opnsense::compat::opnsense_version_matches`]).
pub fn bundle_compatibility(
    matrix: &[QualificationRecord],
    opnsense: Option<&str>,
    available: &str,
) -> Option<bool> {
    if matrix.is_empty() {
        return None;
    }
    Some(matrix.iter().any(|r| {
        r.guest_bundle == available
            && r.status != QualificationStatus::Incompatible
            && opnsense.is_none_or(|o| opnsense_version_matches(&r.opnsense, o))
    }))
}

/// The qualification record of the running combination: the best
/// non-incompatible record covering the installed OPNsense version
/// (`opnsense`, the full version such as `26.7.11_1`, matched against a
/// series or an exact record) and, when known, the installed guest bundle.
pub fn running_record(
    matrix: &[QualificationRecord],
    opnsense: &str,
    bundle: Option<&str>,
) -> Option<QualificationRecord> {
    matrix
        .iter()
        .filter(|r| r.status != QualificationStatus::Incompatible)
        .filter(|r| {
            opnsense_version_matches(&r.opnsense, opnsense)
                && bundle.is_none_or(|b| b == r.guest_bundle)
        })
        .max_by_key(|r| r.status)
        .cloned()
}

/// The matrix with its OPNsense series records resolved for `versions`:
/// every record whose `opnsense` covers one of the versions without being
/// equal to it (a bare series such as `26.7` for `26.7.11_1`, see
/// [`opnsense_version_matches`]) is added again with `opnsense` set to that
/// version. vop-maintenance's `inventory_entry` and `matrix_compatible`
/// compare versions exactly, so this is how a series record qualifies the
/// installed patch level and admits an in-series update. Every original
/// record is kept, empty and repeated versions are ignored.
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
        out.extend(
            matrix
                .iter()
                .filter(|r| r.opnsense != v && opnsense_version_matches(&r.opnsense, v))
                .map(|r| QualificationRecord {
                    opnsense: v.to_owned(),
                    ..r.clone()
                }),
        );
    }
    out
}

/// The matrix and running record as the firmware check compares them:
/// series records resolved for the installed, the offered in-series and
/// the offered major version ([`resolve_opnsense_series`]), and the running
/// record's `opnsense` set to the installed version when the record covers
/// it (so `inventory_entry` reports a qualified series as qualified).
pub fn resolve_for_firmware(
    matrix: &[QualificationRecord],
    running: Option<&QualificationRecord>,
    status: &FirmwareStatus,
) -> (Vec<QualificationRecord>, Option<QualificationRecord>) {
    let installed = status.product_version.as_deref();
    let versions = [
        installed,
        status.target_version(),
        status.major_upgrade.as_deref(),
    ];
    let resolved = resolve_opnsense_series(matrix, versions.into_iter().flatten());
    let running = running.map(|r| match installed {
        Some(v) if opnsense_version_matches(&r.opnsense, v) => QualificationRecord {
            opnsense: v.to_owned(),
            ..r.clone()
        },
        _ => r.clone(),
    });
    (resolved, running)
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
        let (resolved, running) = resolve_for_firmware(&matrix, Some(&series), &st);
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
        let (_, running) = resolve_for_firmware(&matrix, Some(&other), &st);
        assert_eq!(running.expect("running").opnsense, "26.1");
        // No installed version: nothing to resolve the running record to.
        st.product_version = None;
        let (resolved, running) = resolve_for_firmware(&matrix, Some(&series), &st);
        assert_eq!(running.expect("running").opnsense, "26.7");
        assert_eq!(resolved.len(), 4);
        assert!(resolve_for_firmware(&matrix, None, &st).1.is_none());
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
