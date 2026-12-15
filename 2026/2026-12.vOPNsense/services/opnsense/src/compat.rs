//! Requirements: PRE-004, PRE-005, UPD-003, IMG-003, REQ-005
//!
//! Component compatibility (design 11.3, 22).
//!
//! * [`ReleaseCapabilities`]: what a given OPNsense release series offers
//!   (FreeBSD major, default DHCP backend and compatible variants, resolver
//!   model, nano image, `configctl` actions vOPNsense expects, required
//!   plugin availability). [`lookup`] reads the static table [`RELEASES`].
//! * [`assess_candidate`]: compatibility of a candidate release against the
//!   table, the observed plugin catalog, the observed `configctl` actions
//!   and the guest bundle's FreeBSD major (FG-08).
//! * [`QualificationMatrix`]: per-combination records with the status
//!   transitions `candidate → functionally_verified → security_assessed →
//!   qualified` (or `incompatible`), and [`QualificationMatrix::decide_upgrade`],
//!   which never lets an incompatible or unqualified candidate replace the
//!   current combination (UPD-003).

use serde::{Deserialize, Serialize};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{
    Advisory, QualificationRecord, QualificationStatus, effective_qualification,
};

/// DHCP backend of a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DhcpBackend {
    /// dnsmasq: DHCPv4, DHCPv6 and router advertisements (26.x default).
    Dnsmasq,
    /// ISC dhcpd/dhcpd6 with radvd (legacy compat).
    Isc,
    /// Kea DHCPv4 with radvd for RA (compat).
    Kea,
}

/// Unbound configuration model of a release.
///
/// Every release in [`RELEASES`] (24.7 and later) configures Unbound
/// through the MVC model `OPNsense/unboundplus`; the pre-MVC `<unbound>`
/// layout is not supported. The enum is kept so a future model change is
/// a table edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolverModel {
    /// MVC model at `OPNsense/unboundplus`.
    UnboundPlus,
}

/// A `configctl` action vOPNsense relies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpectedAction {
    /// Service (`filter`, `interface`, ...).
    pub service: &'static str,
    /// Action (`reload`, `reconfigure`, ...).
    pub action: &'static str,
    /// Provided by a plugin (absent until the plugin is installed).
    pub plugin: Option<&'static str>,
}

const fn act(
    service: &'static str,
    action: &'static str,
    plugin: Option<&'static str>,
) -> ExpectedAction {
    ExpectedAction {
        service,
        action,
        plugin,
    }
}

/// Capability table entry of one release series.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCapabilities {
    /// Series (`26.7`).
    pub series: &'static str,
    /// FreeBSD major version.
    pub freebsd_major: u32,
    /// pkg ABI string.
    pub pkg_abi: &'static str,
    /// Default DHCP backend.
    pub dhcp_default: DhcpBackend,
    /// Backends that may be selected instead (compat variants). Only
    /// backends shipped in core are listed: on 26.x ISC DHCP is the
    /// separate `os-isc-dhcp` plugin, which PRE-005 does not allow, so it
    /// is not selectable there.
    pub dhcp_supported: &'static [DhcpBackend],
    /// Resolver model.
    pub resolver: ResolverModel,
    /// A nano image is published.
    pub nano_image: bool,
    /// Required plugins are offered by the official catalog.
    pub plugins_available: &'static [&'static str],
    /// `configctl` actions vOPNsense uses.
    pub configctl: &'static [ExpectedAction],
    /// Entry confirmed against the official mirror/catalog (not inferred).
    pub confirmed: bool,
}

impl ReleaseCapabilities {
    /// The DHCP backend to render: `preferred` when supported, else the
    /// release default.
    pub fn dhcp_backend(&self, preferred: Option<DhcpBackend>) -> DhcpBackend {
        match preferred {
            Some(p) if self.dhcp_supported.contains(&p) => p,
            _ => self.dhcp_default,
        }
    }

    /// The configctl action that restarts the DHCP backend.
    pub fn dhcp_restart_action(&self, backend: DhcpBackend) -> (&'static str, &'static str) {
        match backend {
            DhcpBackend::Dnsmasq => ("dnsmasq", "restart"),
            DhcpBackend::Isc => ("dhcpd", "restart"),
            DhcpBackend::Kea => ("kea", "restart"),
        }
    }
}

const ACTIONS: &[ExpectedAction] = &[
    act("interface", "reconfigure", None),
    act("filter", "reload", None),
    act("dnsmasq", "restart", None),
    act("unbound", "restart", None),
    act("ids", "restart", None),
    act("webgui", "restart", None),
    act("template", "reload", None),
    act("proxy", "restart", Some("os-squid")),
    act("proxy", "reload", Some("os-squid")),
    act("cicap", "restart", Some("os-c-icap")),
    act("clamav", "restart", Some("os-clamav")),
];

const ACTIONS_ISC: &[ExpectedAction] = &[
    act("interface", "reconfigure", None),
    act("filter", "reload", None),
    act("dhcpd", "restart", None),
    act("unbound", "restart", None),
    act("ids", "restart", None),
    act("webgui", "restart", None),
    act("template", "reload", None),
    act("proxy", "restart", Some("os-squid")),
    act("proxy", "reload", Some("os-squid")),
    act("cicap", "restart", Some("os-c-icap")),
    act("clamav", "restart", Some("os-clamav")),
];

/// Template directory of the Squid model (os-squid).
pub const PROXY_TEMPLATE: &str = "OPNsense/Proxy";
/// Template directory of the ClamAV model (os-clamav).
pub const CLAMAV_TEMPLATE: &str = "OPNsense/ClamAV";
/// Template directory of the c-icap model (os-c-icap).
pub const CICAP_TEMPLATE: &str = "OPNsense/CICAP";
/// Template directory of the IDS model (core).
pub const IDS_TEMPLATE: &str = "OPNsense/IDS";

/// `configctl template reload <template>`: renders a model's
/// configuration files from `config.xml`.
pub fn template_reload(template: &str) -> vop_contracts::guest::ConfigctlAction {
    vop_contracts::guest::ConfigctlAction::new("template", "reload", &[template])
}

/// The `configctl` steps that apply a changed model to its service, as
/// OPNsense's own `reconfigure` API does: render the templates, then
/// `<service> <action>`. Live 26.7 finding (FG-08): the service actions of
/// os-squid, os-clamav, os-c-icap and IDS do not render templates, and
/// os-squid has no `proxy reconfigure` (its actions are start, stop,
/// restart, reset, reload, status and the ACL/error-page actions).
pub fn model_apply(
    template: &str,
    service: &str,
    action: &str,
) -> [vop_contracts::guest::ConfigctlAction; 2] {
    [
        template_reload(template),
        vop_contracts::guest::ConfigctlAction::new(service, action, &[]),
    ]
}

/// Applies the Squid model: templates, then `proxy restart` (starts a
/// stopped proxy, unlike `proxy reload`).
pub fn proxy_apply() -> [vop_contracts::guest::ConfigctlAction; 2] {
    model_apply(PROXY_TEMPLATE, "proxy", "restart")
}

/// Re-reads the Squid configuration of a running proxy without stopping
/// it (`squid -k reconfigure` through `proxy reload`), after the
/// templates are rendered again.
pub fn proxy_reload() -> [vop_contracts::guest::ConfigctlAction; 2] {
    model_apply(PROXY_TEMPLATE, "proxy", "reload")
}

/// The plugins vOPNsense requires (PRE-005).
pub const REQUIRED_PLUGINS: [&str; 3] = ["os-squid", "os-c-icap", "os-clamav"];

/// Release capability table.
///
/// `confirmed` on 26.7 covers what was checked against the official mirror
/// on December 13, 2026: the release directory and nano image, FreeBSD 15
/// and the `FreeBSD:15:amd64/26.7` package repository. The DHCP backends,
/// the resolver model and the `configctl` action names are taken from the
/// OPNsense release notes and documentation and are still verified at
/// runtime (`assess_candidate` with the observed `actions.d`, FG-08).
/// Older entries are compat variants kept for rendering and must be
/// confirmed before qualification.
pub const RELEASES: &[ReleaseCapabilities] = &[
    ReleaseCapabilities {
        series: "26.7",
        freebsd_major: 15,
        pkg_abi: "FreeBSD:15:amd64",
        dhcp_default: DhcpBackend::Dnsmasq,
        dhcp_supported: &[DhcpBackend::Dnsmasq, DhcpBackend::Kea],
        resolver: ResolverModel::UnboundPlus,
        nano_image: true,
        plugins_available: &REQUIRED_PLUGINS,
        configctl: ACTIONS,
        confirmed: true,
    },
    ReleaseCapabilities {
        series: "26.1",
        freebsd_major: 14,
        pkg_abi: "FreeBSD:14:amd64",
        dhcp_default: DhcpBackend::Dnsmasq,
        dhcp_supported: &[DhcpBackend::Dnsmasq, DhcpBackend::Kea],
        resolver: ResolverModel::UnboundPlus,
        nano_image: true,
        plugins_available: &REQUIRED_PLUGINS,
        configctl: ACTIONS,
        confirmed: false,
    },
    ReleaseCapabilities {
        series: "24.7",
        freebsd_major: 14,
        pkg_abi: "FreeBSD:14:amd64",
        dhcp_default: DhcpBackend::Isc,
        dhcp_supported: &[DhcpBackend::Isc, DhcpBackend::Kea],
        resolver: ResolverModel::UnboundPlus,
        nano_image: true,
        plugins_available: &REQUIRED_PLUGINS,
        configctl: ACTIONS_ISC,
        confirmed: false,
    },
];

/// The release series of a version (`26.7` of `26.7`, `26.7.11_1`,
/// `26.7_2`): the first two dot components, a `_N`/`-x` suffix removed.
pub fn series(version: &str) -> Option<String> {
    let mut it = version.trim().split('.');
    let major = it.next().filter(|m| !m.is_empty())?;
    let minor = it
        .next()?
        .split(['_', '-'])
        .next()
        .filter(|m| !m.is_empty())?;
    Some(format!("{major}.{minor}"))
}

/// True when a qualification record's OPNsense version (`record`) covers
/// the version a guest reports (`reported`, the full core version as
/// `opnsense-version -v` prints it, such as `26.7.11p1` on the live 26.7
/// guest): the same string, or a record keyed by a bare series (`26.7`)
/// and a reported version of that series.
///
/// Versions are compared as strings: a patch-level record must use the
/// reported form, so `26.7.11_1` (the core *package* version) does not
/// cover a guest reporting `26.7.11p1`. Series records cover both forms.
pub fn opnsense_version_matches(record: &str, reported: &str) -> bool {
    let (record, reported) = (record.trim(), reported.trim());
    if record == reported {
        return true;
    }
    let bare_series = record.split('.').count() == 2 && !record.contains(['_', '-']);
    bare_series && series(reported).is_some_and(|s| s == record)
}

/// Looks up a series (`26.7`, or a full version such as `26.7.1`).
pub fn lookup(version: &str) -> Option<&'static ReleaseCapabilities> {
    let series = series(version)?;
    RELEASES.iter().find(|r| r.series == series)
}

/// Compatibility report of a candidate release (REQ-005 conflicts).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CompatibilityReport {
    /// No conflict found.
    pub compatible: bool,
    /// Conflicts, each a human-readable statement.
    pub conflicts: Vec<String>,
    /// Facts that are not conflicts but need confirmation.
    pub warnings: Vec<String>,
}

/// Observations about a candidate used by [`assess_candidate`].
#[derive(Debug, Clone, Default)]
pub struct CandidateObservation<'a> {
    /// Candidate version (`26.7`, `26.7.1`).
    pub version: &'a str,
    /// Plugins offered by the official catalog for the candidate, if known.
    pub catalog_plugins: Option<&'a [String]>,
    /// `configctl` actions observed in `actions.d` as `(service, action)`,
    /// if known.
    pub configctl_actions: Option<&'a [(String, String)]>,
    /// FreeBSD major the guest bundle was built for.
    pub bundle_freebsd_major: u32,
    /// The plugins are installed (plugin-provided actions are expected).
    pub plugins_installed: bool,
}

/// Assesses a candidate release.
pub fn assess_candidate(obs: &CandidateObservation<'_>) -> CompatibilityReport {
    let mut r = CompatibilityReport::default();
    let Some(caps) = lookup(obs.version) else {
        r.conflicts.push(format!(
            "OPNsense {} is not in the release capability table",
            obs.version
        ));
        return r;
    };
    if !caps.confirmed {
        r.warnings.push(format!(
            "capabilities of {} are not confirmed against the official mirror",
            caps.series
        ));
    }
    if caps.freebsd_major != obs.bundle_freebsd_major {
        r.conflicts.push(format!(
            "guest bundle built for FreeBSD {} but OPNsense {} is FreeBSD {}",
            obs.bundle_freebsd_major, caps.series, caps.freebsd_major
        ));
    }
    for p in REQUIRED_PLUGINS {
        let in_table = caps.plugins_available.contains(&p);
        let in_catalog = obs.catalog_plugins.is_none_or(|c| c.iter().any(|x| x == p));
        if !in_table || !in_catalog {
            r.conflicts.push(format!(
                "required plugin {p} is not offered for {}",
                caps.series
            ));
        }
    }
    if let Some(actions) = obs.configctl_actions {
        for a in caps.configctl {
            if a.plugin.is_some() && !obs.plugins_installed {
                continue;
            }
            if !actions.iter().any(|(s, x)| s == a.service && x == a.action) {
                r.conflicts.push(format!(
                    "configctl action `{} {}` is missing",
                    a.service, a.action
                ));
            }
        }
    } else {
        r.warnings
            .push("configctl actions not yet observed (read from actions.d at runtime)".into());
    }
    r.compatible = r.conflicts.is_empty();
    r
}

/// Matrix errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompatError {
    /// Unknown record.
    #[error("unknown combination {0}")]
    Unknown(String),
    /// Duplicate record.
    #[error("combination {0} already recorded")]
    Duplicate(String),
    /// A record field is malformed.
    #[error("invalid qualification record: {0}")]
    InvalidRecord(String),
    /// Transition not allowed.
    #[error("transition {from:?} -> {to:?} is not allowed")]
    Transition {
        /// From.
        from: QualificationStatus,
        /// To.
        to: QualificationStatus,
    },
    /// A forward transition needs evidence.
    #[error("transition to {0:?} needs evidence")]
    NoEvidence(QualificationStatus),
    /// An advisory blocks the transition.
    #[error("unresolved critical or unassessed finding blocks {0:?}")]
    Blocked(QualificationStatus),
}

/// Stable identifier of a combination.
pub fn record_id(r: &QualificationRecord) -> String {
    format!(
        "opnsense={};freebsd={};squid={};suricata={};clamav={};c_icap={};bundle={}",
        r.opnsense, r.freebsd, r.squid, r.suricata, r.clamav, r.c_icap, r.guest_bundle
    )
}

/// Checks a record: every version non-empty and free of the ID separators,
/// and the guest bundle version is a vOPNsense release (semver).
pub fn validate_record(r: &QualificationRecord) -> Result<(), CompatError> {
    let fields = [
        ("opnsense", &r.opnsense),
        ("freebsd", &r.freebsd),
        ("squid", &r.squid),
        ("suricata", &r.suricata),
        ("clamav", &r.clamav),
        ("c_icap", &r.c_icap),
        ("guest_bundle", &r.guest_bundle),
    ];
    for (name, v) in fields {
        if v.is_empty()
            || v.len() > 64
            || v.chars()
                .any(|c| c == ';' || c == '=' || c.is_whitespace() || c.is_control())
        {
            return Err(CompatError::InvalidRecord(format!("{name} {v:?}")));
        }
    }
    semver::Version::parse(&r.guest_bundle).map_err(|e| {
        CompatError::InvalidRecord(format!("guest_bundle {:?}: {e}", r.guest_bundle))
    })?;
    Ok(())
}

/// One matrix entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixEntry {
    /// The record.
    pub record: QualificationRecord,
    /// Evidence references (test IDs, evidence paths), appended per step.
    pub evidence: Vec<String>,
    /// Last change.
    pub updated_at: UtcTimestamp,
    /// Compatibility conflicts that made it incompatible.
    pub conflicts: Vec<String>,
}

/// Decision for a candidate combination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeDecision {
    /// The candidate may replace the current combination (approval still
    /// required).
    Eligible {
        /// Candidate ID.
        candidate: String,
    },
    /// Keep the current combination; nothing is substituted.
    KeepCurrent {
        /// Reason.
        reason: String,
    },
}

/// The qualification matrix (design 11.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualificationMatrix {
    /// Entries.
    pub entries: Vec<MatrixEntry>,
}

impl QualificationMatrix {
    /// Adds a new combination as `candidate`.
    pub fn add_candidate(
        &mut self,
        mut record: QualificationRecord,
        now: UtcTimestamp,
    ) -> Result<String, CompatError> {
        record.status = QualificationStatus::Candidate;
        validate_record(&record)?;
        let id = record_id(&record);
        if self.get(&id).is_some() {
            return Err(CompatError::Duplicate(id));
        }
        self.entries.push(MatrixEntry {
            record,
            evidence: Vec::new(),
            updated_at: now,
            conflicts: Vec::new(),
        });
        Ok(id)
    }

    /// Looks up an entry.
    pub fn get(&self, id: &str) -> Option<&MatrixEntry> {
        self.entries.iter().find(|e| record_id(&e.record) == id)
    }

    fn get_mut(&mut self, id: &str) -> Result<&mut MatrixEntry, CompatError> {
        self.entries
            .iter_mut()
            .find(|e| record_id(&e.record) == id)
            .ok_or_else(|| CompatError::Unknown(id.to_owned()))
    }

    /// Advances an entry one step (`candidate → functionally_verified →
    /// security_assessed → qualified`) with evidence. Security assessment
    /// and qualification are refused while an advisory blocks.
    pub fn advance(
        &mut self,
        id: &str,
        to: QualificationStatus,
        evidence: &str,
        advisories: &[Advisory],
        now: UtcTimestamp,
    ) -> Result<(), CompatError> {
        use QualificationStatus as S;
        let e = self.get_mut(id)?;
        let from = e.record.status;
        let allowed = matches!(
            (from, to),
            (S::Candidate, S::FunctionallyVerified)
                | (S::FunctionallyVerified, S::SecurityAssessed)
                | (S::SecurityAssessed, S::Qualified)
        );
        if !allowed {
            return Err(CompatError::Transition { from, to });
        }
        if evidence.trim().is_empty() {
            return Err(CompatError::NoEvidence(to));
        }
        if to >= S::SecurityAssessed && effective_qualification(to, advisories) != to {
            return Err(CompatError::Blocked(to));
        }
        e.record.status = to;
        e.evidence.push(evidence.to_owned());
        e.updated_at = now;
        Ok(())
    }

    /// Marks an entry incompatible (terminal).
    pub fn mark_incompatible(
        &mut self,
        id: &str,
        conflicts: Vec<String>,
        now: UtcTimestamp,
    ) -> Result<(), CompatError> {
        let e = self.get_mut(id)?;
        e.record.status = QualificationStatus::Incompatible;
        e.conflicts = conflicts;
        e.updated_at = now;
        Ok(())
    }

    /// Effective status of an entry after advisories (a blocking finding
    /// removes the `qualified` badge, PRE-004).
    pub fn effective_status(
        &self,
        id: &str,
        advisories: &[Advisory],
    ) -> Option<QualificationStatus> {
        self.get(id).map(|e| match e.record.status {
            QualificationStatus::Incompatible => QualificationStatus::Incompatible,
            s => effective_qualification(s, advisories),
        })
    }

    /// The qualified entries.
    pub fn qualified(&self) -> impl Iterator<Item = &MatrixEntry> {
        self.entries
            .iter()
            .filter(|e| e.record.status == QualificationStatus::Qualified)
    }

    /// Decides whether `candidate` may replace `current` (UPD-003): only an
    /// effectively qualified candidate is eligible; anything else keeps the
    /// current combination.
    pub fn decide_upgrade(
        &self,
        current: Option<&str>,
        candidate: &str,
        advisories: &[Advisory],
    ) -> UpgradeDecision {
        let keep = |reason: String| UpgradeDecision::KeepCurrent { reason };
        if current == Some(candidate) {
            return keep("candidate is the current combination".into());
        }
        match self.effective_status(candidate, advisories) {
            None => keep(format!(
                "candidate {candidate} is not in the qualification matrix"
            )),
            Some(QualificationStatus::Incompatible) => keep(format!(
                "candidate is incompatible: {}",
                self.get(candidate)
                    .map(|e| e.conflicts.join("; "))
                    .unwrap_or_default()
            )),
            Some(QualificationStatus::Qualified) => UpgradeDecision::Eligible {
                candidate: candidate.to_owned(),
            },
            Some(s) => keep(format!("candidate is {s:?}, not qualified")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::versions::{
        AdvisorySeverity, AdvisorySource, Applicability, RemediationStatus,
    };

    fn rec(opn: &str) -> QualificationRecord {
        QualificationRecord {
            opnsense: opn.into(),
            freebsd: "15.0".into(),
            squid: "7.1".into(),
            suricata: "8.0".into(),
            clamav: "1.5".into(),
            c_icap: "0.6".into(),
            guest_bundle: "0.1.0".into(),
            status: QualificationStatus::Qualified,
        }
    }

    fn critical() -> Advisory {
        Advisory {
            id: "CVE-1".into(),
            source: AdvisorySource::Opnsense,
            component: "squid".into(),
            severity: AdvisorySeverity::Critical,
            cvss: None,
            applicable: Applicability::Applicable,
            affected_versions: "*".into(),
            remediation: RemediationStatus::Unresolved,
            assessed_at: None,
        }
    }

    #[test]
    fn table_lookup() {
        let c = lookup("26.7").expect("26.7");
        assert_eq!(c.freebsd_major, 15);
        assert!(c.confirmed && c.nano_image);
        assert_eq!(c.dhcp_default, DhcpBackend::Dnsmasq);
        assert_eq!(c.resolver, ResolverModel::UnboundPlus);
        assert_eq!(lookup("26.7.3").map(|c| c.series), Some("26.7"));
        assert_eq!(lookup("26.7_4").map(|c| c.series), Some("26.7"));
        assert!(lookup("27.1").is_none());
        assert!(lookup("26").is_none());
        assert_eq!(c.dhcp_backend(Some(DhcpBackend::Kea)), DhcpBackend::Kea);
        assert_eq!(c.dhcp_backend(None), DhcpBackend::Dnsmasq);
        // ISC is a plugin on 26.x (PRE-005): never selected there.
        assert_eq!(c.dhcp_backend(Some(DhcpBackend::Isc)), DhcpBackend::Dnsmasq);
        assert!(
            RELEASES
                .iter()
                .filter(|r| r.series.starts_with("26."))
                .all(|r| !r.dhcp_supported.contains(&DhcpBackend::Isc))
        );
        assert!(
            RELEASES
                .iter()
                .all(|r| r.resolver == ResolverModel::UnboundPlus)
        );
        let old = lookup("24.7").expect("24.7");
        assert_eq!(
            old.dhcp_backend(Some(DhcpBackend::Dnsmasq)),
            DhcpBackend::Isc
        );
        assert_eq!(
            c.dhcp_restart_action(DhcpBackend::Dnsmasq),
            ("dnsmasq", "restart")
        );
        assert_eq!(
            c.dhcp_restart_action(DhcpBackend::Isc),
            ("dhcpd", "restart")
        );
        assert_eq!(c.dhcp_restart_action(DhcpBackend::Kea), ("kea", "restart"));
    }

    #[test]
    fn series_and_version_matching() {
        assert_eq!(series("26.7").as_deref(), Some("26.7"));
        assert_eq!(series("26.7.11_1").as_deref(), Some("26.7"));
        assert_eq!(series("26.7_2").as_deref(), Some("26.7"));
        assert_eq!(series(" 26.1-RC1 ").as_deref(), Some("26.1"));
        assert_eq!(series("26"), None);
        assert_eq!(series(".7"), None);
        assert_eq!(series("26._1"), None);
        assert_eq!(lookup("26.7.11_1").map(|r| r.series), Some("26.7"));
        // A series-keyed record covers every patch level of the series.
        assert!(opnsense_version_matches("26.7", "26.7.11_1"));
        assert!(opnsense_version_matches("26.7", "26.7"));
        // `opnsense-version -v` on the live 26.7 guest (stage 6) prints the
        // core version with OPNsense's patch suffix, not the package's `_1`.
        assert_eq!(series("26.7.11p1").as_deref(), Some("26.7"));
        assert_eq!(lookup("26.7.11p1").map(|r| r.series), Some("26.7"));
        assert!(opnsense_version_matches("26.7", "26.7.11p1"));
        assert!(!opnsense_version_matches("26.7.11_1", "26.7.11p1"));
        assert!(opnsense_version_matches("26.7.11_1", "26.7.11_1"));
        // A patch-level record matches only that patch level.
        assert!(!opnsense_version_matches("26.7.11_1", "26.7.12"));
        assert!(!opnsense_version_matches("26.7.11", "26.7"));
        assert!(!opnsense_version_matches("26.7", "26.1.3"));
        assert!(!opnsense_version_matches("26.7_1", "26.7.2"));
        assert!(!opnsense_version_matches("26.7", ""));
    }

    #[test]
    fn model_changes_render_their_templates_first() {
        let p = proxy_apply();
        assert_eq!(
            p[0].command_line(),
            "configctl template reload OPNsense/Proxy"
        );
        assert_eq!(p[1].command_line(), "configctl proxy restart");
        assert_eq!(proxy_reload()[1].command_line(), "configctl proxy reload");
        for (t, svc) in [
            (CLAMAV_TEMPLATE, "clamav"),
            (CICAP_TEMPLATE, "cicap"),
            (IDS_TEMPLATE, "ids"),
        ] {
            let a = model_apply(t, svc, "restart");
            a.iter().for_each(|x| x.validate().expect("valid"));
            assert_eq!(a[0].args, vec![t.to_owned()]);
        }
        // Every action used is expected on the qualified release.
        let c = lookup("26.7").expect("26.7");
        for a in proxy_apply().iter().chain(proxy_reload().iter()) {
            assert!(
                c.configctl
                    .iter()
                    .any(|e| e.service == a.service && e.action == a.action),
                "{a:?}"
            );
        }
        assert!(
            !c.configctl
                .iter()
                .any(|e| e.action == "reconfigure" && e.service == "proxy")
        );
    }

    #[test]
    fn candidate_assessment() {
        let actions: Vec<(String, String)> = ACTIONS
            .iter()
            .map(|a| (a.service.to_owned(), a.action.to_owned()))
            .collect();
        let catalog: Vec<String> = REQUIRED_PLUGINS.iter().map(|s| (*s).to_owned()).collect();
        let obs = CandidateObservation {
            version: "26.7.1",
            catalog_plugins: Some(&catalog),
            configctl_actions: Some(&actions),
            bundle_freebsd_major: 15,
            plugins_installed: true,
        };
        let r = assess_candidate(&obs);
        assert!(r.compatible, "{r:?}");
        assert!(r.warnings.is_empty());

        // FreeBSD mismatch, missing plugin, missing action.
        let short_catalog = vec!["os-squid".to_owned(), "os-clamav".to_owned()];
        let short_actions: Vec<(String, String)> = actions
            .iter()
            .filter(|(s, _)| s != "filter")
            .cloned()
            .collect();
        let r = assess_candidate(&CandidateObservation {
            catalog_plugins: Some(&short_catalog),
            configctl_actions: Some(&short_actions),
            bundle_freebsd_major: 14,
            ..obs.clone()
        });
        assert!(!r.compatible);
        assert_eq!(r.conflicts.len(), 3, "{:?}", r.conflicts);

        // Plugin actions are not expected before the plugins are installed.
        let base: Vec<(String, String)> = ACTIONS
            .iter()
            .filter(|a| a.plugin.is_none())
            .map(|a| (a.service.to_owned(), a.action.to_owned()))
            .collect();
        let r = assess_candidate(&CandidateObservation {
            configctl_actions: Some(&base),
            plugins_installed: false,
            ..obs.clone()
        });
        assert!(r.compatible);
        let r = assess_candidate(&CandidateObservation {
            configctl_actions: Some(&base),
            ..obs.clone()
        });
        assert!(!r.compatible);

        let r = assess_candidate(&CandidateObservation {
            version: "26.1",
            configctl_actions: None,
            catalog_plugins: None,
            bundle_freebsd_major: 14,
            ..obs.clone()
        });
        assert!(r.compatible);
        assert_eq!(r.warnings.len(), 2);
        let r = assess_candidate(&CandidateObservation {
            version: "99.1",
            ..obs
        });
        assert!(!r.compatible);
    }

    #[test]
    fn matrix_transitions() {
        use QualificationStatus as S;
        let now = UtcTimestamp(1);
        let mut m = QualificationMatrix::default();
        let id = m.add_candidate(rec("26.7"), now).expect("add");
        assert_eq!(m.get(&id).map(|e| e.record.status), Some(S::Candidate));
        assert!(matches!(
            m.add_candidate(rec("26.7"), now),
            Err(CompatError::Duplicate(_))
        ));
        let mut bad = rec("26.8");
        bad.guest_bundle = "not-semver".into();
        assert!(matches!(
            m.add_candidate(bad, now),
            Err(CompatError::InvalidRecord(_))
        ));
        assert!(matches!(
            m.add_candidate(rec("26.8;x=1"), now),
            Err(CompatError::InvalidRecord(_))
        ));
        assert!(matches!(
            m.advance(&id, S::Qualified, "x", &[], now),
            Err(CompatError::Transition { .. })
        ));
        assert!(matches!(
            m.advance(&id, S::FunctionallyVerified, " ", &[], now),
            Err(CompatError::NoEvidence(_))
        ));
        m.advance(&id, S::FunctionallyVerified, "FG-03, AT-06", &[], now)
            .expect("fv");
        assert!(matches!(
            m.advance(&id, S::SecurityAssessed, "assessment", &[critical()], now),
            Err(CompatError::Blocked(_))
        ));
        m.advance(&id, S::SecurityAssessed, "assessment", &[], now)
            .expect("sa");
        m.advance(&id, S::Qualified, "AT-29", &[], now).expect("q");
        assert_eq!(m.qualified().count(), 1);
        assert_eq!(m.get(&id).map(|e| e.evidence.len()), Some(3));
        // A new critical removes the badge.
        assert_eq!(
            m.effective_status(&id, &[critical()]),
            Some(S::FunctionallyVerified)
        );
        assert!(matches!(
            m.advance("nope", S::Qualified, "x", &[], now),
            Err(CompatError::Unknown(_))
        ));
        assert!(m.effective_status("nope", &[]).is_none());
    }

    #[test]
    fn upgrade_decisions_never_substitute() {
        use QualificationStatus as S;
        let now = UtcTimestamp(1);
        let mut m = QualificationMatrix::default();
        let cur = m.add_candidate(rec("26.7"), now).expect("cur");
        for s in [S::FunctionallyVerified, S::SecurityAssessed, S::Qualified] {
            m.advance(&cur, s, "ev", &[], now).expect("adv");
        }
        let cand = m.add_candidate(rec("26.7.1"), now).expect("cand");
        assert!(matches!(
            m.decide_upgrade(Some(&cur), &cand, &[]),
            UpgradeDecision::KeepCurrent { .. }
        ));
        for s in [S::FunctionallyVerified, S::SecurityAssessed, S::Qualified] {
            m.advance(&cand, s, "ev", &[], now).expect("adv");
        }
        assert_eq!(
            m.decide_upgrade(Some(&cur), &cand, &[]),
            UpgradeDecision::Eligible {
                candidate: cand.clone()
            }
        );
        assert!(matches!(
            m.decide_upgrade(Some(&cur), &cand, &[critical()]),
            UpgradeDecision::KeepCurrent { .. }
        ));
        m.mark_incompatible(&cand, vec!["os-squid missing".into()], now)
            .expect("inc");
        match m.decide_upgrade(Some(&cur), &cand, &[]) {
            UpgradeDecision::KeepCurrent { reason } => assert!(reason.contains("os-squid missing")),
            other => panic!("{other:?}"),
        }
        assert_eq!(m.effective_status(&cand, &[]), Some(S::Incompatible));
        assert!(matches!(
            m.decide_upgrade(Some(&cur), &cur, &[]),
            UpgradeDecision::KeepCurrent { .. }
        ));
        assert!(matches!(
            m.decide_upgrade(None, "unknown", &[]),
            UpgradeDecision::KeepCurrent { .. }
        ));
        assert!(m.mark_incompatible("unknown", vec![], now).is_err());
        let back: QualificationMatrix =
            serde_json::from_str(&serde_json::to_string(&m).expect("s")).expect("d");
        assert_eq!(back, m);
    }
}
