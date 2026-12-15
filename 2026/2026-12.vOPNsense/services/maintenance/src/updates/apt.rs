//! Requirements: UPD-001, UPD-002, PRE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cf5b8d-5082-4fe6-ad1e-82204ca548b1
//! Parsers for `apt list --upgradable` and `apt-get -s upgrade` output, and
//! the release guard: any candidate that comes from another Ubuntu release
//! (codename or version) is rejected, so no plan can turn into a
//! distribution upgrade (PRE-002: "no distribution upgrade").

use serde::{Deserialize, Serialize};

use crate::error::{MaintenanceError, MaintenanceResult};

/// The pinned Ubuntu release of the appliance host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuRelease {
    /// Release codename (`resolute` for 26.04).
    pub codename: String,
    /// Release version (`26.04`).
    pub version: String,
}

/// The release the appliance targets (Ubuntu 26.04 `resolute`), for tests
/// only. Production code always builds the value from the discovered host
/// `os-release` ([`crate::sys::host_ubuntu_release`],
/// [`UbuntuRelease::from_os_release`] or [`UbuntuRelease::from_fields`]),
/// so there is no hard-coded default outside tests.
#[cfg(test)]
impl Default for UbuntuRelease {
    fn default() -> Self {
        Self {
            codename: "resolute".to_owned(),
            version: "26.04".to_owned(),
        }
    }
}

/// Pocket suffixes of an Ubuntu archive suite.
const POCKETS: [&str; 4] = ["-updates", "-security", "-backports", "-proposed"];

/// Ubuntu codenames known at build time; an unknown future codename is
/// still caught through its pocket suffix or the `Ubuntu:<version>` label.
const KNOWN_UBUNTU_CODENAMES: [&str; 11] = [
    "focal", "jammy", "kinetic", "lunar", "mantic", "noble", "oracular", "plucky", "questing",
    "resolute", "devel",
];

/// Classification of a suite relative to the pinned release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiteClass {
    /// A pocket of the pinned release.
    PinnedRelease,
    /// A pocket of another Ubuntu release (must be rejected).
    OtherRelease,
    /// A third-party repository suite (e.g. `stable`).
    ThirdParty,
}

impl UbuntuRelease {
    /// Builds the pinned release from `os-release` text (`/etc/os-release`,
    /// discovered on the host): `ID` must be `ubuntu`, the codename comes
    /// from `VERSION_CODENAME` (or `UBUNTU_CODENAME`) and the version from
    /// `VERSION_ID`. Values may be quoted (`"..."` or `'...'`).
    pub fn from_os_release(text: &str) -> MaintenanceResult<Self> {
        let parse_err = |detail: String| MaintenanceError::Parse {
            what: "os-release",
            detail,
        };
        let mut fields: std::collections::BTreeMap<&str, String> =
            std::collections::BTreeMap::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(parse_err(format!("line without '=': {line:?}")));
            };
            let v = v.trim();
            let unquoted = ['"', '\'']
                .iter()
                .find_map(|q| v.strip_prefix(*q).and_then(|x| x.strip_suffix(*q)))
                .unwrap_or(v);
            fields.insert(k.trim(), unquoted.to_owned());
        }
        let codename = fields
            .get("VERSION_CODENAME")
            .filter(|c| !c.is_empty())
            .or_else(|| fields.get("UBUNTU_CODENAME"))
            .map(String::as_str);
        Self::from_fields(
            fields.get("ID").map_or("", String::as_str),
            codename,
            fields.get("VERSION_ID").map(String::as_str),
        )
    }

    /// Builds the pinned release from already parsed `os-release` fields,
    /// e.g. `vop_host::os::OsRelease { id, codename, version_id, .. }` as
    /// discovered by `vop-host` (`HostDiscovery::os_release`), so the host
    /// file is read once. Same checks as [`UbuntuRelease::from_os_release`]:
    /// `id` must be `ubuntu`, the codename lowercase ASCII letters and the
    /// version `<digits>.<digits>`.
    pub fn from_fields(
        id: &str,
        codename: Option<&str>,
        version_id: Option<&str>,
    ) -> MaintenanceResult<Self> {
        let parse_err = |detail: String| MaintenanceError::Parse {
            what: "os-release",
            detail,
        };
        if id != "ubuntu" {
            return Err(parse_err(format!("ID is {id:?}, expected \"ubuntu\"")));
        }
        let codename = codename
            .filter(|c| !c.is_empty())
            .ok_or_else(|| parse_err("VERSION_CODENAME missing".into()))?;
        if !codename.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(parse_err(format!("invalid codename {codename:?}")));
        }
        let version = version_id.ok_or_else(|| parse_err("VERSION_ID missing".into()))?;
        let valid_version = version.split_once('.').is_some_and(|(a, b)| {
            !a.is_empty() && !b.is_empty() && a.bytes().chain(b.bytes()).all(|c| c.is_ascii_digit())
        });
        if !valid_version {
            return Err(parse_err(format!("invalid VERSION_ID {version:?}")));
        }
        Ok(Self {
            codename: codename.to_owned(),
            version: version.to_owned(),
        })
    }

    /// Classifies an archive suite such as `resolute-security`.
    pub fn classify_suite(&self, suite: &str) -> SuiteClass {
        let base = POCKETS
            .iter()
            .find_map(|p| suite.strip_suffix(p))
            .unwrap_or(suite);
        if base == self.codename {
            SuiteClass::PinnedRelease
        } else if base != suite || KNOWN_UBUNTU_CODENAMES.contains(&base) {
            SuiteClass::OtherRelease
        } else {
            SuiteClass::ThirdParty
        }
    }
}

/// One line of `apt list --upgradable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradablePackage {
    /// Package name.
    pub name: String,
    /// Suites offering the candidate.
    pub suites: Vec<String>,
    /// Candidate version.
    pub candidate: String,
    /// Architecture.
    pub arch: String,
    /// Installed version.
    pub installed: String,
}

/// Parses `apt list --upgradable` (stdout; the `Listing...` header and the
/// CLI stability warning are skipped).
pub fn parse_apt_list_upgradable(text: &str) -> MaintenanceResult<Vec<UpgradablePackage>> {
    const WHAT: &str = "apt list --upgradable";
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("Listing...")
            || line.starts_with("WARNING:")
            || line.starts_with("N: ")
        {
            continue;
        }
        let err = |d: &str| MaintenanceError::parse(WHAT, format!("line {}: {d}", n + 1));
        let (head, from) = line
            .split_once(" [upgradable from: ")
            .ok_or_else(|| err("missing '[upgradable from:'"))?;
        let installed = from
            .strip_suffix(']')
            .ok_or_else(|| err("unterminated '[upgradable from:'"))?
            .trim();
        let mut parts = head.split_whitespace();
        let name_suites = parts.next().ok_or_else(|| err("missing package"))?;
        let candidate = parts
            .next()
            .ok_or_else(|| err("missing candidate version"))?;
        let arch = parts.next().ok_or_else(|| err("missing architecture"))?;
        let (name, suites) = name_suites
            .split_once('/')
            .ok_or_else(|| err("missing '/suite'"))?;
        if name.is_empty() || installed.is_empty() {
            return Err(err("empty package name or version"));
        }
        out.push(UpgradablePackage {
            name: name.to_owned(),
            suites: suites
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            candidate: candidate.to_owned(),
            arch: arch.to_owned(),
            installed: installed.to_owned(),
        });
    }
    Ok(out)
}

/// A release entry of a simulated install (`Label:Version/Archive`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRef {
    /// Label (`Ubuntu`), if present.
    pub label: Option<String>,
    /// Release version (`26.04`), if present.
    pub version: Option<String>,
    /// Archive/suite (`resolute-updates`).
    pub archive: String,
}

impl ReleaseRef {
    fn parse(s: &str) -> Self {
        let s = s.trim();
        let (label, rest) = match s.split_once(':') {
            Some((l, r)) => (Some(l.trim().to_owned()), r),
            None => (None, s),
        };
        let (version, archive) = match rest.split_once('/') {
            Some((v, a)) => (Some(v.to_owned()), a.to_owned()),
            None => (None, rest.to_owned()),
        };
        Self {
            label,
            version,
            archive,
        }
    }
}

/// Action of one simulated step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimAction {
    /// Upgrade of an installed package.
    Upgrade,
    /// New installation.
    Install,
    /// Removal.
    Remove,
}

/// One `Inst`/`Remv` line of `apt-get -s upgrade`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimStep {
    /// Action.
    pub action: SimAction,
    /// Package.
    pub name: String,
    /// Currently installed version.
    pub from: Option<String>,
    /// Candidate version (none for removals).
    pub to: Option<String>,
    /// Releases providing the candidate.
    pub releases: Vec<ReleaseRef>,
}

/// Parsed `apt-get -s upgrade` output.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AptSimulation {
    /// Steps in execution order.
    pub steps: Vec<SimStep>,
    /// Packages kept back.
    pub kept_back: Vec<String>,
    /// Upgrades deferred by phasing.
    pub phased_deferred: Vec<String>,
    /// Summary counts `(upgraded, newly_installed, removed, not_upgraded)`.
    pub summary: Option<(u32, u32, u32, u32)>,
}

impl AptSimulation {
    /// Packages that would be upgraded or installed.
    pub fn changed_packages(&self) -> Vec<&str> {
        self.steps
            .iter()
            .filter(|s| s.action != SimAction::Remove)
            .map(|s| s.name.as_str())
            .collect()
    }

    /// Packages that would be removed.
    pub fn removed_packages(&self) -> Vec<&str> {
        self.steps
            .iter()
            .filter(|s| s.action == SimAction::Remove)
            .map(|s| s.name.as_str())
            .collect()
    }
}

#[derive(Clone, Copy)]
enum ListSection {
    None,
    Kept,
    Phased,
}

/// Parses `apt-get -s upgrade` (or `-s dist-upgrade`) output.
pub fn parse_apt_simulation(text: &str) -> MaintenanceResult<AptSimulation> {
    const WHAT: &str = "apt-get -s upgrade";
    let mut sim = AptSimulation::default();
    let mut section = ListSection::None;
    for (n, raw) in text.lines().enumerate() {
        let err = |d: &str| MaintenanceError::parse(WHAT, format!("line {}: {d}", n + 1));
        if raw.starts_with("  ") && !raw.trim().is_empty() {
            let names = raw.split_whitespace().map(str::to_owned);
            match section {
                ListSection::Kept => sim.kept_back.extend(names),
                ListSection::Phased => sim.phased_deferred.extend(names),
                ListSection::None => {}
            }
            continue;
        }
        section = ListSection::None;
        let line = raw.trim();
        if line.starts_with("The following packages have been kept back") {
            section = ListSection::Kept;
        } else if line.starts_with("The following upgrades have been deferred due to phasing") {
            section = ListSection::Phased;
        } else if line == "Inst" || line == "Remv" {
            return Err(err("step without package"));
        } else if let Some(rest) = line.strip_prefix("Inst ") {
            sim.steps
                .push(parse_inst(rest).ok_or_else(|| err("malformed Inst line"))?);
        } else if let Some(rest) = line.strip_prefix("Remv ") {
            let mut it = rest.splitn(2, ' ');
            let name = it.next().unwrap_or_default();
            if name.is_empty() {
                return Err(err("malformed Remv line"));
            }
            let from = it
                .next()
                .and_then(|r| r.trim().strip_prefix('['))
                .and_then(|r| r.split_once(']'))
                .map(|(v, _)| v.to_owned());
            sim.steps.push(SimStep {
                action: SimAction::Remove,
                name: name.to_owned(),
                from,
                to: None,
                releases: Vec::new(),
            });
        } else if line.contains(" upgraded, ") && line.contains(" not upgraded") {
            sim.summary = Some(parse_summary(line).ok_or_else(|| err("malformed summary"))?);
        }
    }
    Ok(sim)
}

fn parse_inst(rest: &str) -> Option<SimStep> {
    let (name, mut tail) = rest.split_once(' ')?;
    let mut from = None;
    tail = tail.trim_start();
    if let Some(r) = tail.strip_prefix('[') {
        let (v, after) = r.split_once(']')?;
        from = Some(v.to_owned());
        tail = after.trim_start();
    }
    let inner = tail.strip_prefix('(')?;
    let close = inner.rfind(')')?;
    let inner = &inner[..close];
    let (to, rel) = inner.split_once(' ')?;
    let rel = match rel.rfind(" [") {
        Some(i) => &rel[..i],
        None => rel,
    };
    let releases = rel
        .split(", ")
        .filter(|s| !s.trim().is_empty())
        .map(ReleaseRef::parse)
        .collect();
    Some(SimStep {
        action: if from.is_some() {
            SimAction::Upgrade
        } else {
            SimAction::Install
        },
        name: name.to_owned(),
        from,
        to: Some(to.to_owned()),
        releases,
    })
}

fn parse_summary(line: &str) -> Option<(u32, u32, u32, u32)> {
    let nums: Vec<u32> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();
    match nums.as_slice() {
        [a, b, c, d, ..] => Some((*a, *b, *c, *d)),
        _ => None,
    }
}

/// Rejects upgradable entries that come from another Ubuntu release.
pub fn check_upgradable_release(
    release: &UbuntuRelease,
    pkgs: &[UpgradablePackage],
) -> MaintenanceResult<()> {
    for p in pkgs {
        if let Some(s) = p
            .suites
            .iter()
            .find(|s| release.classify_suite(s) == SuiteClass::OtherRelease)
        {
            return Err(MaintenanceError::ReleaseUpgrade(format!(
                "{} is offered from suite {s}, outside the pinned release {}",
                p.name, release.codename
            )));
        }
    }
    Ok(())
}

/// Rejects a simulated plan that installs anything from another Ubuntu
/// release (by `Ubuntu:<version>` label or by suite codename).
pub fn check_simulation_release(
    release: &UbuntuRelease,
    sim: &AptSimulation,
) -> MaintenanceResult<()> {
    for step in &sim.steps {
        for r in &step.releases {
            let ubuntu_label = r.label.as_deref() == Some("Ubuntu");
            let wrong_version =
                ubuntu_label && r.version.as_deref().is_some_and(|v| v != release.version);
            let wrong_suite = release.classify_suite(&r.archive) == SuiteClass::OtherRelease
                || (ubuntu_label
                    && release.classify_suite(&r.archive) != SuiteClass::PinnedRelease);
            if wrong_version || wrong_suite {
                return Err(MaintenanceError::ReleaseUpgrade(format!(
                    "{} would come from {}{}{}, outside Ubuntu {} ({})",
                    step.name,
                    r.label
                        .as_deref()
                        .map(|l| format!("{l}:"))
                        .unwrap_or_default(),
                    r.version
                        .as_deref()
                        .map(|v| format!("{v}/"))
                        .unwrap_or_default(),
                    r.archive,
                    release.version,
                    release.codename
                )));
            }
        }
    }
    Ok(())
}

/// Commands that perform a release upgrade; never run (PRE-002).
pub const FORBIDDEN_PROGRAMS: [&str; 2] = ["do-release-upgrade", "ubuntu-release-upgrader"];

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = include_str!("../testdata/apt_list_upgradable.txt");
    const SIM: &str = include_str!("../testdata/apt_simulate_upgrade.txt");
    const SIM_RELEASE: &str = include_str!("../testdata/apt_simulate_release_upgrade.txt");

    #[test]
    fn parses_apt_list() {
        let pkgs = parse_apt_list_upgradable(LIST).unwrap();
        assert_eq!(pkgs.len(), 7);
        let k = pkgs
            .iter()
            .find(|p| p.name == "linux-image-generic")
            .unwrap();
        assert_eq!(k.suites, vec!["resolute-updates", "resolute-security"]);
        assert_eq!(k.candidate, "7.0.0.48.50");
        assert_eq!(k.installed, "7.0.0.47.49");
        let q = pkgs.iter().find(|p| p.name == "qemu-system-x86").unwrap();
        assert_eq!(q.candidate, "1:10.1.0+ds-5ubuntu2.3");
        assert_eq!(q.arch, "amd64");
        let r = UbuntuRelease::default();
        check_upgradable_release(&r, &pkgs).unwrap();
        assert_eq!(r.classify_suite("stable"), SuiteClass::ThirdParty);
        assert_eq!(r.classify_suite("resolute"), SuiteClass::PinnedRelease);
        assert_eq!(r.classify_suite("noble-updates"), SuiteClass::OtherRelease);
        assert_eq!(r.classify_suite("zesty-security"), SuiteClass::OtherRelease);
        assert_eq!(r.classify_suite("questing"), SuiteClass::OtherRelease);
    }

    #[test]
    fn release_from_os_release() {
        let text = "PRETTY_NAME=\"Ubuntu 26.04 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nVERSION=\"26.04 LTS (Resolute Raccoon)\"\nVERSION_CODENAME=resolute\nID=ubuntu\nID_LIKE=debian\nUBUNTU_CODENAME=resolute\n# comment\n\n";
        let r = UbuntuRelease::from_os_release(text).unwrap();
        assert_eq!(
            r,
            UbuntuRelease {
                codename: "resolute".into(),
                version: "26.04".into()
            }
        );
        assert_eq!(
            r,
            UbuntuRelease::default(),
            "the test default is the discovered 26.04 host"
        );
        // Parsed fields (as vop-host discovers them) give the same value.
        assert_eq!(
            UbuntuRelease::from_fields("ubuntu", Some("resolute"), Some("26.04")).unwrap(),
            r
        );
        for (id, c, v) in [
            ("debian", Some("trixie"), Some("13.0")),
            ("ubuntu", None, Some("26.04")),
            ("ubuntu", Some("resolute"), None),
        ] {
            assert!(
                UbuntuRelease::from_fields(id, c, v).is_err(),
                "{id} {c:?} {v:?}"
            );
        }
        // An empty VERSION_CODENAME falls back to UBUNTU_CODENAME.
        let r2 = UbuntuRelease::from_os_release(
            "ID=ubuntu\nVERSION_CODENAME=\nUBUNTU_CODENAME=resolute\nVERSION_ID=26.04\n",
        )
        .unwrap();
        assert_eq!(r2.codename, "resolute");
        let r = UbuntuRelease::from_os_release(
            "ID='ubuntu'\nUBUNTU_CODENAME=noble\nVERSION_ID='24.04'\n",
        )
        .unwrap();
        assert_eq!(
            (r.codename.as_str(), r.version.as_str()),
            ("noble", "24.04")
        );
        assert_eq!(
            r.classify_suite("noble-security"),
            SuiteClass::PinnedRelease
        );
        assert_eq!(r.classify_suite("resolute"), SuiteClass::OtherRelease);
        for bad in [
            "ID=debian\nVERSION_CODENAME=trixie\nVERSION_ID=13.0\n",
            "ID=ubuntu\nVERSION_ID=26.04\n",
            "ID=ubuntu\nVERSION_CODENAME=\nVERSION_ID=26.04\n",
            "VERSION_CODENAME=resolute\nVERSION_ID=26.04\n",
            "ID=ubuntu\nVERSION_CODENAME=Res0lute\nVERSION_ID=26.04\n",
            "ID=ubuntu\nVERSION_CODENAME=resolute\n",
            "ID=ubuntu\nVERSION_CODENAME=resolute\nVERSION_ID=26\n",
            "ID=ubuntu\nVERSION_CODENAME=resolute\nVERSION_ID=26.x4\n",
            "ID=ubuntu\ngarbage\n",
        ] {
            let e = UbuntuRelease::from_os_release(bad).unwrap_err();
            assert!(
                matches!(
                    e,
                    MaintenanceError::Parse {
                        what: "os-release",
                        ..
                    }
                ),
                "{bad:?}: {e}"
            );
        }
    }

    #[test]
    fn apt_list_rejects_other_release_and_garbage() {
        let r = UbuntuRelease::default();
        let pkgs = parse_apt_list_upgradable(
            "Listing...\nbase-files/stonking-updates 15ubuntu1 amd64 [upgradable from: 14ubuntu1]\n",
        )
        .unwrap();
        let e = check_upgradable_release(&r, &pkgs).unwrap_err();
        assert!(matches!(e, MaintenanceError::ReleaseUpgrade(_)), "{e}");
        for bad in [
            "foo 1.0 amd64",
            "foo/resolute 1.0 amd64 [upgradable from: 0.9",
            "foo/resolute [upgradable from: 0.9]",
            "foo/resolute 1.0 [upgradable from: 0.9]",
            "foo 1.0 amd64 [upgradable from: 0.9]",
            "/resolute 1.0 amd64 [upgradable from: 0.9]",
            "",
        ] {
            if bad.is_empty() {
                assert!(parse_apt_list_upgradable(bad).unwrap().is_empty());
            } else {
                assert!(parse_apt_list_upgradable(bad).is_err(), "{bad}");
            }
        }
    }

    #[test]
    fn parses_simulation() {
        let sim = parse_apt_simulation(SIM).unwrap();
        assert_eq!(sim.kept_back, vec!["linux-image-generic"]);
        assert_eq!(sim.phased_deferred, vec!["tzdata"]);
        assert_eq!(sim.summary, Some((5, 1, 1, 2)));
        assert_eq!(sim.removed_packages(), vec!["libfoo1"]);
        assert_eq!(
            sim.changed_packages(),
            vec![
                "libvirt0",
                "libvirt-daemon-system",
                "openssl",
                "qemu-system-x86",
                "libnew2",
                "code"
            ]
        );
        let ssl = sim.steps.iter().find(|s| s.name == "openssl").unwrap();
        assert_eq!(ssl.releases.len(), 2);
        assert_eq!(ssl.releases[1].archive, "resolute-security");
        assert_eq!(ssl.releases[1].version.as_deref(), Some("26.04"));
        let new = sim.steps.iter().find(|s| s.name == "libnew2").unwrap();
        assert_eq!(new.action, SimAction::Install);
        assert_eq!(new.from, None);
        let rm = &sim.steps[0];
        assert_eq!(
            (rm.action, rm.from.as_deref()),
            (SimAction::Remove, Some("2.1-3"))
        );
        let code = sim.steps.iter().find(|s| s.name == "code").unwrap();
        assert_eq!(code.releases[0].label.as_deref(), Some("code"));
        assert_eq!(code.releases[0].archive, "stable");
        check_simulation_release(&UbuntuRelease::default(), &sim).unwrap();
    }

    #[test]
    fn simulation_release_upgrade_is_rejected() {
        let sim = parse_apt_simulation(SIM_RELEASE).unwrap();
        let e = check_simulation_release(&UbuntuRelease::default(), &sim).unwrap_err();
        assert!(e.to_string().contains("Ubuntu:26.10/stonking"), "{e}");
        // Same codename but different version label is still rejected.
        let sim = parse_apt_simulation("Inst x [1] (2 Ubuntu:26.10/resolute [amd64])\n").unwrap();
        assert!(check_simulation_release(&UbuntuRelease::default(), &sim).is_err());
        // An Ubuntu label with a third-party-looking archive is rejected.
        let sim = parse_apt_simulation("Inst x [1] (2 Ubuntu:26.04/weird [amd64])\n").unwrap();
        assert!(check_simulation_release(&UbuntuRelease::default(), &sim).is_err());
        // Plain archive with no label.
        let sim = parse_apt_simulation("Inst x [1] (2 noble [amd64])\n").unwrap();
        assert_eq!(sim.steps[0].releases[0].label, None);
        assert!(check_simulation_release(&UbuntuRelease::default(), &sim).is_err());
    }

    #[test]
    fn simulation_parse_errors() {
        assert!(parse_apt_simulation("Inst x\n").is_err());
        assert!(parse_apt_simulation("Inst foo bar\n").is_err());
        assert!(parse_apt_simulation("Inst foo [1 (2)\n").is_err());
        assert!(parse_apt_simulation("Remv \n").is_err());
        assert!(parse_apt_simulation("Inst\n").is_err());
        assert!(parse_apt_simulation("Remv  x\n").is_err());
        assert!(parse_apt_simulation("x upgraded, y not upgraded\n").is_err());
        let s = parse_apt_simulation("Remv foo\n  stray indented line\n").unwrap();
        assert_eq!(s.steps[0].from, None);
        assert!(s.kept_back.is_empty());
        let s = parse_apt_simulation("Inst foo (1.0 Ubuntu:26.04/resolute)\n").unwrap();
        assert_eq!(s.steps[0].releases[0].archive, "resolute");
        assert!(FORBIDDEN_PROGRAMS.contains(&"do-release-upgrade"));
    }
}
