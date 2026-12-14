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
/// version per the qualification matrix (`None`: no matrix).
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
            && opnsense.is_none_or(|o| o == r.opnsense)
    }))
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
