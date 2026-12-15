//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004, REL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4201a83d-84d6-40e6-9276-f11b09700d11
//!
//! The registry: every acceptance test AT-01..AT-39 (spec section 19) and
//! every feasibility gate FG-01..FG-08 (spec section 21) as data. Each entry
//! carries the requirement ids it covers, the verbatim expected result from
//! the specification and an executable step list. Steps that need lab
//! hardware, clients, switches or physical actions are `Remote` lab actions
//! that the environment file must declare; without them the test is
//! `Blocked`, never `Pass` (QUAL-003).

mod acceptance;
mod feasibility;
pub(crate) mod spec_text;

use crate::model::{Suite, TestDef};

/// Every registered test, AT-01..AT-39 then FG-01..FG-08.
pub fn all() -> impl Iterator<Item = &'static TestDef> {
    acceptance::TESTS.iter().chain(feasibility::GATES.iter())
}

/// Looks a test up by id (case-insensitive).
pub fn find(id: &str) -> Option<&'static TestDef> {
    all().find(|t| t.id.eq_ignore_ascii_case(id))
}

/// Tests of a suite, in registry order.
pub fn suite(suite: Suite) -> Vec<&'static TestDef> {
    all().filter(|t| t.in_suite(suite)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Step, TestKind};
    use std::collections::BTreeSet;

    fn spec() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/vOPNsense.spec.md");
        std::fs::read_to_string(path).expect("spec readable")
    }

    #[test]
    fn every_at_and_fg_present_once() {
        let ids: Vec<&str> = all().map(|t| t.id).collect();
        let unique: BTreeSet<&str> = ids.iter().copied().collect();
        assert_eq!(ids.len(), unique.len(), "duplicate ids");
        for n in 1..=39 {
            let id = format!("AT-{n:02}");
            let t = find(&id).unwrap_or_else(|| panic!("{id} missing"));
            assert_eq!(t.kind, TestKind::Acceptance);
            assert!(
                t.in_suite(Suite::Acceptance),
                "{id} not in acceptance suite"
            );
        }
        for n in 1..=8 {
            let id = format!("FG-{n:02}");
            let t = find(&id).unwrap_or_else(|| panic!("{id} missing"));
            assert_eq!(t.kind, TestKind::Feasibility);
            assert!(t.in_suite(Suite::Feasibility));
        }
        assert_eq!(ids.len(), 47);
        assert!(find("at-05").is_some());
        assert!(find("AT-40").is_none());
    }

    #[test]
    fn requirement_ids_exist_in_spec() {
        let spec = spec();
        for t in all() {
            assert!(!t.requirements.is_empty(), "{} has no requirements", t.id);
            for r in t.requirements {
                let def = format!("**{r} — ");
                assert!(
                    spec.contains(&def),
                    "{}: requirement {r} not defined in spec",
                    t.id
                );
            }
        }
    }

    #[test]
    fn expected_text_matches_spec_rows() {
        let spec = spec();
        for t in all() {
            let row = format!("| {} | {} |", t.id, t.expected);
            assert!(
                spec.contains(&row),
                "{}: expected text differs from the spec row",
                t.id
            );
        }
    }

    #[test]
    fn every_test_has_steps_and_unique_actions() {
        let mut actions = BTreeSet::new();
        for t in all() {
            assert!(!t.steps.is_empty(), "{} has no steps", t.id);
            assert!(!t.title.is_empty());
            let prefix = t.id.to_ascii_lowercase().replace('-', "");
            for a in t.actions() {
                assert!(
                    a.starts_with(&format!("{prefix}.")),
                    "{}: action {a} not namespaced",
                    t.id
                );
                assert!(actions.insert(a), "action {a} reused");
            }
        }
    }

    #[test]
    fn suites_are_consistent() {
        assert_eq!(suite(Suite::Acceptance).len(), 39);
        assert_eq!(suite(Suite::Feasibility).len(), 8);
        let perf: Vec<&str> = suite(Suite::Performance).iter().map(|t| t.id).collect();
        assert_eq!(perf, vec!["AT-32", "FG-07"]);
        let soak: Vec<&str> = suite(Suite::Soak).iter().map(|t| t.id).collect();
        assert_eq!(soak, vec!["AT-33"]);
        for t in all() {
            let has_loadgen = t.steps.contains(&Step::LoadgenMatrix);
            assert_eq!(has_loadgen, t.in_suite(Suite::Performance), "{}", t.id);
            let has_soak = t.steps.contains(&Step::Soak);
            assert_eq!(has_soak, t.in_suite(Suite::Soak), "{}", t.id);
        }
    }
}
