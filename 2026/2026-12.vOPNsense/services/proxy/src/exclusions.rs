//! Requirements: PRX-005, PRX-002, PRX-008, SEC-004, SEC-005
//!
//! Sensitive-destination and pinned/mTLS no-interception policy (design
//! 15.6, 15.2):
//!
//! * [`ExclusionCatalogue`] is the versioned default proposal shipped as
//!   `packaging/opnsense/templates/exclusions.default.toml`;
//! * [`ExclusionCatalogue::proposal`] turns it into an unapproved
//!   [`ExclusionPolicy`] that the operator edits and [`approve`]s;
//! * [`ExclusionArtifacts::from_policy`] turns an **approved** policy into
//!   the pf aliases `vop_noinspect_dst4/6` (CIDRs plus the FQDN host alias
//!   `vop_noinspect_fqdn`, refresh 300 s) and the Squid SNI regex list;
//! * [`match_flow`] reports a flow as excluded with the reason
//!   "approved flow exclusion" (PRX-008).

use crate::error::ProxyError;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use vop_contracts::pfrules::{AliasKind, AliasSpec};
use vop_domain::UtcTimestamp;
use vop_domain::config::{ExclusionCategory, ExclusionEntry, ExclusionPolicy, ExclusionTarget};
use vop_domain::enrollment::{DirectReason, FlowTreatment};
use vop_domain::validation::is_valid_hostname;

/// Shipped default catalogue (TOML).
pub const DEFAULT_CATALOGUE_TOML: &str =
    include_str!("../../../packaging/opnsense/templates/exclusions.default.toml");
/// Reason text shown for excluded flows (PRX-008).
pub const APPROVED_FLOW_EXCLUSION: &str = "approved flow exclusion";
/// Refresh interval of the FQDN host alias (design 15.2).
pub const FQDN_REFRESH_SECS: u32 = 300;
/// pf alias with the IPv4 no-inspection destinations.
pub const NOINSPECT_DST4: &str = vop_contracts::names::VOP_NOINSPECT_DST4;
/// pf alias with the IPv6 no-inspection destinations.
pub const NOINSPECT_DST6: &str = vop_contracts::names::VOP_NOINSPECT_DST6;
/// Host alias with the excluded FQDNs (resolved by OPNsense).
pub const NOINSPECT_FQDN: &str = "vop_noinspect_fqdn";

/// One catalogue entry: exactly one of `domain` or `cidr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueEntry {
    /// Domain (matches subdomains).
    #[serde(default)]
    pub domain: Option<String>,
    /// Address range.
    #[serde(default)]
    pub cidr: Option<IpNet>,
    /// Reason shown in reports.
    pub reason: String,
}

/// One category of the catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueCategory {
    /// Category.
    pub category: ExclusionCategory,
    /// Title shown in the GUI.
    pub title: String,
    /// Explanation shown in the GUI.
    pub description: String,
    /// Entries.
    pub entries: Vec<CatalogueEntry>,
}

/// The versioned default exclusion catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionCatalogue {
    /// Catalogue version, copied into the policy.
    pub version: String,
    /// Categories.
    pub categories: Vec<CatalogueCategory>,
}

fn domain_ok(name: &str) -> bool {
    is_valid_hostname(name.trim_start_matches("*.")) && name.contains('.')
}

impl ExclusionCatalogue {
    /// Parses and validates a catalogue.
    pub fn parse(text: &str) -> Result<ExclusionCatalogue, ProxyError> {
        let c: ExclusionCatalogue =
            toml::from_str(text).map_err(|e| ProxyError::Catalogue(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    /// The shipped default catalogue.
    pub fn default_catalogue() -> Result<ExclusionCatalogue, ProxyError> {
        Self::parse(DEFAULT_CATALOGUE_TOML)
    }

    /// Checks version, entry shape, domain syntax and duplicates.
    pub fn validate(&self) -> Result<(), ProxyError> {
        if self.version.trim().is_empty()
            || self
                .version
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ProxyError::Catalogue("invalid version".into()));
        }
        let mut seen = BTreeSet::new();
        for cat in &self.categories {
            for e in &cat.entries {
                let key = match (&e.domain, &e.cidr) {
                    (Some(d), None) if domain_ok(d) => d.to_ascii_lowercase(),
                    (None, Some(n)) => n.trunc().to_string(),
                    _ => {
                        return Err(ProxyError::Catalogue(format!(
                            "invalid entry in {:?}",
                            cat.category
                        )));
                    }
                };
                if e.reason.trim().is_empty() {
                    return Err(ProxyError::Catalogue(format!("entry {key} has no reason")));
                }
                if !seen.insert(key.clone()) {
                    return Err(ProxyError::Catalogue(format!("duplicate entry {key}")));
                }
            }
        }
        Ok(())
    }

    /// The unapproved policy proposal presented to the operator.
    pub fn proposal(&self) -> ExclusionPolicy {
        let entries = self
            .categories
            .iter()
            .flat_map(|cat| {
                cat.entries.iter().filter_map(move |e| {
                    let target = match (&e.domain, &e.cidr) {
                        (Some(d), _) => ExclusionTarget::Domain {
                            name: d.to_ascii_lowercase(),
                        },
                        (None, Some(n)) => ExclusionTarget::Cidr { net: n.trunc() },
                        (None, None) => return None,
                    };
                    Some(ExclusionEntry {
                        category: cat.category,
                        target,
                        reason: e.reason.clone(),
                    })
                })
            })
            .collect();
        ExclusionPolicy {
            version: self.version.clone(),
            entries,
            approved_at: None,
            approved_by: None,
        }
    }
}

/// Validates the policy entries and records the operator approval.
pub fn approve(
    policy: &ExclusionPolicy,
    by: &str,
    at: UtcTimestamp,
) -> Result<ExclusionPolicy, ProxyError> {
    if by.trim().is_empty() || by.chars().any(char::is_control) {
        return Err(ProxyError::InvalidValue {
            field: "approved_by",
            reason: "empty or control characters".into(),
        });
    }
    for e in &policy.entries {
        if let ExclusionTarget::Domain { name } = &e.target
            && !domain_ok(name)
        {
            return Err(ProxyError::InvalidValue {
                field: "exclusions",
                reason: format!("invalid domain {name:?}"),
            });
        }
    }
    Ok(ExclusionPolicy {
        approved_at: Some(at),
        approved_by: Some(by.to_owned()),
        ..policy.clone()
    })
}

/// SNI regex matching a domain and its subdomains, for
/// `ssl::server_name_regex -i`.
pub fn sni_regex(domain: &str) -> String {
    let apex = domain.trim_start_matches("*.").to_ascii_lowercase();
    format!(r"(^|\.){}$", regex::escape(&apex))
}

/// Outputs derived from an approved policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionArtifacts {
    /// Policy version.
    pub policy_version: String,
    /// Host alias with FQDNs (resolved by OPNsense every 300 s).
    pub fqdn_alias: AliasSpec,
    /// `vop_noinspect_dst4`: IPv4 CIDRs plus the FQDN alias.
    pub dst4_alias: AliasSpec,
    /// `vop_noinspect_dst6`: IPv6 CIDRs plus the FQDN alias.
    pub dst6_alias: AliasSpec,
    /// SNI regexes for the Squid splice ACL.
    pub sni_regexes: Vec<String>,
    /// Domains whose address-based exclusion is approximate (shared CDN
    /// addresses; wildcards resolved at the apex only). Disclosed in the GUI.
    pub approximate_domains: Vec<String>,
}

impl ExclusionArtifacts {
    /// Builds the aliases and SNI list. Fails unless the policy is approved
    /// (PRX-005: no broad interception before approval).
    pub fn from_policy(policy: &ExclusionPolicy) -> Result<ExclusionArtifacts, ProxyError> {
        if !policy.is_approved() {
            return Err(ProxyError::ExclusionsNotApproved);
        }
        let mut fqdns = BTreeSet::new();
        let mut v4 = BTreeSet::new();
        let mut v6 = BTreeSet::new();
        for e in &policy.entries {
            match &e.target {
                ExclusionTarget::Domain { name } => {
                    if !domain_ok(name) {
                        return Err(ProxyError::InvalidValue {
                            field: "exclusions",
                            reason: format!("invalid domain {name:?}"),
                        });
                    }
                    fqdns.insert(name.trim_start_matches("*.").to_ascii_lowercase());
                }
                ExclusionTarget::Cidr { net: IpNet::V4(n) } => {
                    v4.insert(n.trunc().to_string());
                }
                ExclusionTarget::Cidr { net: IpNet::V6(n) } => {
                    v6.insert(n.trunc().to_string());
                }
            }
        }
        let version = &policy.version;
        let fqdn_alias = AliasSpec {
            name: NOINSPECT_FQDN.into(),
            kind: AliasKind::Host,
            content: fqdns.iter().cloned().collect(),
            descr: format!("vop:noinspect fqdn (policy {version})"),
            refresh_secs: Some(FQDN_REFRESH_SECS),
        };
        let net_alias = |name: &str, cidrs: BTreeSet<String>| AliasSpec {
            name: name.into(),
            kind: AliasKind::Network,
            content: cidrs
                .into_iter()
                .chain(std::iter::once(NOINSPECT_FQDN.to_owned()))
                .collect(),
            descr: format!("vop:noinspect destinations (policy {version})"),
            refresh_secs: None,
        };
        let out = ExclusionArtifacts {
            policy_version: version.clone(),
            fqdn_alias,
            dst4_alias: net_alias(NOINSPECT_DST4, v4),
            dst6_alias: net_alias(NOINSPECT_DST6, v6),
            sni_regexes: fqdns.iter().map(|d| sni_regex(d)).collect(),
            approximate_domains: fqdns.into_iter().collect(),
        };
        for a in [&out.fqdn_alias, &out.dst4_alias, &out.dst6_alias] {
            a.validate()?;
        }
        Ok(out)
    }

    /// The three aliases in definition order (FQDN alias first, because
    /// the network aliases nest it).
    pub fn aliases(&self) -> Vec<AliasSpec> {
        vec![
            self.fqdn_alias.clone(),
            self.dst4_alias.clone(),
            self.dst6_alias.clone(),
        ]
    }

    /// The SNI list file content.
    pub fn sni_file(&self) -> Result<String, ProxyError> {
        crate::squid_conf::render_noinspect_sni(&self.sni_regexes, &self.policy_version)
    }
}

/// A flow that matched an approved exclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExclusionMatch {
    /// Category.
    pub category: ExclusionCategory,
    /// Entry reason.
    pub entry_reason: String,
    /// Report reason ([`APPROVED_FLOW_EXCLUSION`]).
    pub report_reason: String,
    /// Direct-routing reason.
    pub direct_reason: DirectReason,
    /// Treatment: `ApprovedTunnel` for an explicit-proxy splice,
    /// `DirectRoute` for a transparent (not redirected) flow.
    pub treatment: FlowTreatment,
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let apex = pattern.trim_start_matches("*.").to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == apex || host.ends_with(&format!(".{apex}"))
}

/// Matches a flow (SNI/host and/or destination address) against an
/// approved policy. `explicit_tunnel` is true for an explicit-proxy CONNECT
/// that Squid spliced. Unapproved policies never match.
pub fn match_flow(
    policy: &ExclusionPolicy,
    host: Option<&str>,
    dst: Option<IpAddr>,
    explicit_tunnel: bool,
) -> Option<ExclusionMatch> {
    if !policy.is_approved() {
        return None;
    }
    let e = policy.entries.iter().find(|e| match &e.target {
        ExclusionTarget::Domain { name } => host.is_some_and(|h| host_matches(name, h)),
        ExclusionTarget::Cidr { net } => dst.is_some_and(|a| net.contains(&a)),
    })?;
    Some(ExclusionMatch {
        category: e.category,
        entry_reason: e.reason.clone(),
        report_reason: APPROVED_FLOW_EXCLUSION.into(),
        direct_reason: DirectReason::ApprovedFlowExclusion,
        treatment: if explicit_tunnel {
            FlowTreatment::ApprovedTunnel
        } else {
            FlowTreatment::DirectRoute
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approved() -> ExclusionPolicy {
        let p = ExclusionCatalogue::default_catalogue()
            .expect("cat")
            .proposal();
        approve(&p, "admin", UtcTimestamp(1)).expect("approve")
    }

    #[test]
    fn default_catalogue_is_valid_and_covers_design_categories() {
        let c = ExclusionCatalogue::default_catalogue().expect("parse");
        assert!(!c.version.is_empty());
        let cats: BTreeSet<String> = c
            .categories
            .iter()
            .map(|x| format!("{:?}", x.category))
            .collect();
        for want in [
            "BankingFinance",
            "Healthcare",
            "GovernmentId",
            "PasswordManagers",
            "OsUpdates",
            "PinnedApps",
        ] {
            assert!(cats.contains(want), "{want}");
        }
        let p = c.proposal();
        assert!(!p.is_approved());
        assert_eq!(p.version, c.version);
        let domains: Vec<String> = p
            .entries
            .iter()
            .filter_map(|e| match &e.target {
                ExclusionTarget::Domain { name } => Some(name.clone()),
                ExclusionTarget::Cidr { .. } => None,
            })
            .collect();
        for d in [
            "push.apple.com",
            "manage.microsoft.com",
            "play.googleapis.com",
            "dropbox.com",
            "signal.org",
            "whatsapp.net",
        ] {
            assert!(domains.iter().any(|x| x == d), "{d}");
        }
    }

    #[test]
    fn catalogue_rejections() {
        let base = "version = \"1\"\n[[categories]]\ncategory = \"custom\"\ntitle = \"t\"\ndescription = \"d\"\n";
        let ok = format!("{base}entries = [{{ domain = \"a.example\", reason = \"r\" }}]\n");
        assert!(ExclusionCatalogue::parse(&ok).is_ok());
        for bad in [
            format!(
                "{base}entries = [{{ domain = \"a.example\", cidr = \"10.0.0.0/8\", reason = \"r\" }}]\n"
            ),
            format!("{base}entries = [{{ reason = \"r\" }}]\n"),
            format!("{base}entries = [{{ domain = \"bad domain\", reason = \"r\" }}]\n"),
            format!("{base}entries = [{{ domain = \"a.example\", reason = \" \" }}]\n"),
            format!(
                "{base}entries = [{{ domain = \"a.example\", reason = \"r\" }}, {{ domain = \"A.example\", reason = \"r\" }}]\n"
            ),
            format!("{base}entries = [{{ domain = \"a.example\", reason = \"r\", extra = 1 }}]\n"),
            ok.replace("version = \"1\"", "version = \"\""),
            "garbage".to_owned(),
        ] {
            assert!(
                matches!(
                    ExclusionCatalogue::parse(&bad),
                    Err(ProxyError::Catalogue(_))
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn artifacts_require_approval() {
        let p = ExclusionCatalogue::default_catalogue()
            .expect("c")
            .proposal();
        assert_eq!(
            ExclusionArtifacts::from_policy(&p),
            Err(ProxyError::ExclusionsNotApproved)
        );
        assert!(approve(&p, "", UtcTimestamp(1)).is_err());
        let mut bad = p.clone();
        bad.entries.push(ExclusionEntry {
            category: ExclusionCategory::Custom,
            target: ExclusionTarget::Domain {
                name: "no spaces allowed".into(),
            },
            reason: "x".into(),
        });
        assert!(approve(&bad, "admin", UtcTimestamp(1)).is_err());
        bad.approved_at = Some(UtcTimestamp(1));
        assert!(ExclusionArtifacts::from_policy(&bad).is_err());
    }

    #[test]
    fn artifacts_content() {
        let mut p = approved();
        p.entries.push(ExclusionEntry {
            category: ExclusionCategory::Custom,
            target: ExclusionTarget::Cidr {
                net: "2001:db8::1/32".parse().expect("n"),
            },
            reason: "lab".into(),
        });
        p.entries.push(ExclusionEntry {
            category: ExclusionCategory::Custom,
            target: ExclusionTarget::Domain {
                name: "*.Wild.example".into(),
            },
            reason: "w".into(),
        });
        let a = ExclusionArtifacts::from_policy(&p).expect("a");
        assert_eq!(a.fqdn_alias.kind, AliasKind::Host);
        assert_eq!(a.fqdn_alias.refresh_secs, Some(300));
        assert!(a.fqdn_alias.content.contains(&"wild.example".to_owned()));
        assert!(a.dst4_alias.content.contains(&"17.0.0.0/8".to_owned()));
        assert!(!a.dst4_alias.content.iter().any(|c| c.contains(':')));
        assert!(a.dst6_alias.content.contains(&"2001:db8::/32".to_owned()));
        assert_eq!(
            a.dst4_alias.content.last().map(String::as_str),
            Some(NOINSPECT_FQDN)
        );
        assert!(
            a.sni_regexes
                .contains(&r"(^|\.)push\.apple\.com$".to_owned())
        );
        let re = regex::Regex::new(&sni_regex("push.apple.com")).expect("re");
        assert!(re.is_match("push.apple.com") && re.is_match("1-courier.push.apple.com"));
        assert!(!re.is_match("push.apple.com.evil.example") && !re.is_match("xpush.apple.com"));
        assert_eq!(a.aliases().len(), 3);
        assert!(a.sni_file().expect("f").contains(r"(^|\.)signal\.org$"));
        assert!(a.approximate_domains.contains(&"dropbox.com".to_owned()));
    }

    #[test]
    fn flow_matching_and_reasons() {
        let p = approved();
        let m = match_flow(&p, Some("Client.Dropbox.com."), None, true).expect("match");
        assert_eq!(m.report_reason, APPROVED_FLOW_EXCLUSION);
        assert_eq!(m.treatment, FlowTreatment::ApprovedTunnel);
        assert_eq!(m.direct_reason, DirectReason::ApprovedFlowExclusion);
        let m = match_flow(&p, None, Some("17.1.2.3".parse().expect("a")), false).expect("cidr");
        assert_eq!(m.treatment, FlowTreatment::DirectRoute);
        assert_eq!(m.category, ExclusionCategory::PinnedApps);
        assert!(match_flow(&p, Some("notdropbox.com"), None, false).is_none());
        assert!(
            match_flow(
                &p,
                Some("example.org"),
                Some("8.8.8.8".parse().expect("a")),
                false
            )
            .is_none()
        );
        let unapproved = ExclusionPolicy {
            approved_at: None,
            ..p
        };
        assert!(match_flow(&unapproved, Some("dropbox.com"), None, false).is_none());
    }
}
