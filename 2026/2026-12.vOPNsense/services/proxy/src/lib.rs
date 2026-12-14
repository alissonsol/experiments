//! Requirements: PRX-001, PRX-002, PRX-003, PRX-004, PRX-005, PRX-006, PRX-007, PRX-008, CERT-002, CERT-004, SEC-005
//!
//! `vop-proxy`: Squid integration, transparent and explicit interception
//! policy, client classification and enrollment, trust probe, exclusions
//! and the LAN enrollment page exposure (design 15, 16.2.1).
//!
//! All modules are pure policy/rendering code; the controller performs the
//! side effects (guest configuration apply, pf table updates, state kills)
//! through `vop-guestd`. The only system adapter is the CSPRNG in
//! [`sys::random`]. See the crate README for the integration order.

pub mod classification;
pub mod dns;
pub mod enroll_page;
pub mod enrollment;
pub mod error;
pub mod exclusions;
pub mod guest_files;
pub mod interception;
pub mod pfpreview;
pub mod probe;
pub mod scope;
pub mod squid_conf;
pub mod sys;
pub mod topology;

pub use error::{ProbeRejection, ProxyError};

use serde::{Deserialize, Serialize};
use vop_contracts::pfrules::RuleSet;

/// The complete proxy contribution to the guest firewall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRules {
    /// Interception, QUIC, fail-closed and enrollment page rules with their
    /// aliases (merged, filter rules ordered by group).
    pub rules: RuleSet,
    /// IPv6 route-to rules (only with the route-to capability).
    pub route_to: Vec<interception::RouteToRule>,
}

/// Merges the interception rules (design 15.2) and the enrollment page
/// rules (design 16.2.1) into one validated contribution.
pub fn proxy_rules(
    topo: &topology::FirewallTopology,
    params: &interception::InterceptionParams,
    exclusions: &exclusions::ExclusionArtifacts,
    enroll_page: &vop_domain::config::EnrollPageCfg,
) -> Result<ProxyRules, ProxyError> {
    let i = interception::interception_rules(topo, params, exclusions)?;
    let page = enroll_page::enroll_page_rules(topo, enroll_page)?;
    let rules = RuleSet::merge([i.rules, page]);
    rules.validate()?;
    Ok(ProxyRules {
        rules,
        route_to: i.route_to,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interception::Ipv6InterceptForm;
    use crate::interception::tests::{artifacts, params};
    use crate::topology::tests::topo;
    use vop_contracts::pfrules::RuleGroup;

    #[test]
    fn merged_rules_are_ordered() {
        let page = vop_domain::config::EnrollPageCfg {
            enabled_networks: vec!["LAN".into()],
            ..Default::default()
        };
        let r = proxy_rules(
            &topo(),
            &params(Ipv6InterceptForm::RdrLoopback),
            &artifacts(),
            &page,
        )
        .expect("r");
        assert_eq!(
            r.rules.filter.first().map(|f| f.group),
            Some(RuleGroup::FailurePolicy)
        );
        let groups: Vec<RuleGroup> = r.rules.filter.iter().map(|f| f.group).collect();
        let mut sorted = groups.clone();
        sorted.sort();
        assert_eq!(groups, sorted);
        let mut bad = page.clone();
        bad.enabled_networks = vec!["nope".into()];
        assert!(
            proxy_rules(
                &topo(),
                &params(Ipv6InterceptForm::RdrLoopback),
                &artifacts(),
                &bad
            )
            .is_err()
        );
    }
}
