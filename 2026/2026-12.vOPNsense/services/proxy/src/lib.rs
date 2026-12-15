//! Requirements: PRX-001, PRX-002, PRX-003, PRX-004, PRX-005, PRX-006, PRX-007, PRX-008, CERT-002, CERT-004, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426220f3-6a80-4238-8319-fc02c9252ab1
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
pub mod interception;
pub mod pfpreview;
pub mod probe;
pub mod scope;
pub mod squid_conf;
pub mod sys;
pub mod topology;

pub use error::{ProbeRejection, ProxyError};

use vop_contracts::guest::{GuestFileTarget, GuestFileWrite};

/// A validated guest file write of `content` to the contract target
/// `target` (`POST /v1/files`, design 15.1). The guest path is fixed by the
/// contract ([`GuestFileTarget::path`]).
pub(crate) fn guest_file(
    target: GuestFileTarget,
    content: String,
) -> Result<GuestFileWrite, ProxyError> {
    let f = GuestFileWrite::new(target, content);
    f.validate()?;
    Ok(f)
}

use vop_contracts::pfrules::RuleSet;

/// The complete proxy contribution to the guest firewall: interception,
/// QUIC, fail-closed and enrollment page rules with their aliases (merged,
/// filter rules ordered by group) and, with the IPv6 route-to capability,
/// the shared [`vop_contracts::pfrules::RouteToRule`]s in
/// [`RuleSet::route_to`]. Merges the interception rules (design 15.2) and
/// the enrollment page rules (design 16.2.1) into one validated set.
pub fn proxy_rules(
    topo: &topology::FirewallTopology,
    params: &interception::InterceptionParams,
    exclusions: &exclusions::ExclusionArtifacts,
    enroll_page: &vop_domain::config::EnrollPageCfg,
) -> Result<RuleSet, ProxyError> {
    let i = interception::interception_rules(topo, params, exclusions)?;
    let page = enroll_page::enroll_page_rules(topo, enroll_page)?;
    let rules = RuleSet::merge([i, page]);
    rules.validate()?;
    Ok(rules)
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
            r.filter.first().map(|f| f.group),
            Some(RuleGroup::FailurePolicy)
        );
        let groups: Vec<RuleGroup> = r.filter.iter().map(|f| f.group).collect();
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
