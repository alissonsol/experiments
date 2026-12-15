//! Requirements: CFG-001, CFG-002, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ad5b9f-807b-4451-8727-d0694f7690c8
//!
//! Typed-confirmation phrases checked by the controller. The source of
//! truth is `vop_contracts::confirm` (exported to the GUIs as
//! `CONFIRMATION_PHRASES`): the phrases the controller checks are spelled
//! out here so the contract's drift test can read them, and a unit test
//! pins every one to the contract constant. Graceful VM stop and restart
//! take no typed phrase (design 10.3); a forced stop takes [`FORCE_STOP`].

pub use vop_contracts::confirm::{ALL, APPLY_DISRUPTIVE_UPDATES, RESTORE_CA_CHANGE, matches};

/// Applying a disruptive configuration plan.
pub const APPLY: &str = "APPLY";
/// Approving a disruptive approval request.
pub const APPROVE: &str = "APPROVE";
/// Activating the appliance from the setup wizard.
pub const ACTIVATE: &str = "ACTIVATE";
/// Purging the whole cache.
pub const PURGE: &str = "PURGE";
/// Forced VM stop.
pub const FORCE_STOP: &str = "FORCE STOP";
/// Restoring a backup.
pub const RESTORE: &str = "RESTORE";
/// Deactivating and restoring the captured host network.
pub const DEACTIVATE: &str = "DEACTIVATE";
/// Marking a CA generation compromised.
pub const COMPROMISED: &str = "COMPROMISED";
/// Applying disruptive updates.
pub const UPDATE: &str = "UPDATE";
/// Switching the failure policy to fail-open.
pub const FAIL_OPEN: &str = "FAIL OPEN";

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::confirm as c;

    #[test]
    fn phrases_are_the_contract_phrases() {
        for (local, contract) in [
            (APPLY, c::APPLY),
            (APPROVE, c::APPROVE),
            (ACTIVATE, c::ACTIVATE),
            (PURGE, c::PURGE),
            (FORCE_STOP, c::FORCE_STOP),
            (RESTORE, c::RESTORE),
            (DEACTIVATE, c::DEACTIVATE),
            (COMPROMISED, c::COMPROMISED),
            (UPDATE, c::UPDATE),
            (FAIL_OPEN, c::FAIL_OPEN),
        ] {
            assert_eq!(local, contract);
        }
        assert!(ALL.iter().any(|(_, p)| *p == RESTORE_CA_CHANGE));
        assert!(ALL.iter().any(|(_, p)| *p == APPLY_DISRUPTIVE_UPDATES));
        assert!(matches(Some(" APPLY "), APPLY));
        assert!(!matches(Some("apply"), APPLY));
        assert!(!matches(None, APPLY));
    }
}
