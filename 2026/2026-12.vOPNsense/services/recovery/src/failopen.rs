//! Requirements: FAIL-001, FAIL-004, FAIL-005, PRX-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d2a192-5e4b-47df-b875-19689e7a6396
//!
//! Fail-open behavior (design 13.2, 13.3):
//!
//! * in-guest inspection outage, VM alive: `vop_enrolled4/6` are emptied
//!   (the transparent rdr stops matching, enrolled clients route directly)
//!   and the same clients are listed in `vop_failopen` for reporting. QUIC
//!   blocking stays as configured; explicit-proxy clients may lose access
//!   (Q89-A, disclosed). A network IPS outage in fail-open needs no table
//!   change: it is reported with the absent protection;
//! * VM or guest firewall/routing failure: the pre-rendered host fallback
//!   is activated (`FallbackActivate`) and verified, and the exact absent
//!   protections are disclosed. Exit: wait for independent guest health,
//!   `FallbackDeactivate`, copy leases into the guest, VM links up, verify
//!   routing (target ≤ 120 s from the health verification).
//!
//! The functions here are pure; [`crate::policy`] sequences them.

use crate::events::EnrolledSet;
use crate::policy::Step;
use crate::tables::{TableState, normalized};
use vop_domain::policy::FailureClass;

/// Desired tables for a fail-open inspection outage covering `classes`.
pub fn tables(classes: &[FailureClass], enrolled: &EnrolledSet) -> TableState {
    let mut t = TableState::normal(enrolled);
    if classes.contains(&FailureClass::ProxyInspection) {
        t.enrolled4.clear();
        t.enrolled6.clear();
        t.failopen = normalized(enrolled.all());
    }
    t
}

/// Entry steps for a VM or guest firewall/routing failure. The guest's
/// links are cut first so that it cannot answer for the gateway addresses
/// the host takes over (also for a VM failure: a paused domain that libvirt
/// resumes must not reappear with the same identity; the cut is best effort
/// when the domain is not running, see [`crate::policy`]).
pub fn entry_steps(_class: FailureClass) -> Vec<Step> {
    vec![Step::CutLinks, Step::Activate, Step::VerifyOpen]
}

/// Exit steps once guest health is independently verified (design 13.3).
pub fn exit_steps() -> Vec<Step> {
    vec![
        Step::Deactivate,
        Step::ImportLeases,
        Step::LinksUp,
        Step::VerifyRouting,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrolled() -> EnrolledSet {
        EnrolledSet {
            v4: vec!["10.0.0.9/32".parse().expect("v4")],
            v6: vec!["2001:db8::9/128".parse().expect("v6")],
        }
    }

    #[test]
    fn proxy_outage_routes_enrolled_directly() {
        let t = tables(&[FailureClass::ProxyInspection], &enrolled());
        assert!(t.enrolled4.is_empty() && t.enrolled6.is_empty());
        assert_eq!(t.failopen.len(), 2);
        assert!(t.inspect_down().is_empty());
        assert_eq!(
            tables(&[FailureClass::IdsIps], &enrolled()),
            TableState::normal(&enrolled())
        );
    }

    #[test]
    fn steps() {
        assert_eq!(
            entry_steps(FailureClass::Vm),
            vec![Step::CutLinks, Step::Activate, Step::VerifyOpen]
        );
        assert_eq!(
            entry_steps(FailureClass::FirewallRouting),
            vec![Step::CutLinks, Step::Activate, Step::VerifyOpen]
        );
        assert_eq!(
            exit_steps(),
            vec![
                Step::Deactivate,
                Step::ImportLeases,
                Step::LinksUp,
                Step::VerifyRouting
            ]
        );
    }
}
