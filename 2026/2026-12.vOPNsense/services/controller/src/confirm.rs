//! Requirements: CFG-001, CFG-002, GUI-001
//!
//! Typed-confirmation phrases checked by the controller. They must stay
//! identical to `ui/shared/src/confirmations.ts` (`CONFIRM`), which both
//! GUIs send as `confirmation` in API requests.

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

/// True when `typed` (trimmed) equals `phrase`.
pub fn matches(typed: Option<&str>, phrase: &str) -> bool {
    typed.map(str::trim) == Some(phrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrases_match_the_gui_table() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ui/shared/src/confirmations.ts"
        );
        let ts = std::fs::read_to_string(path).unwrap_or_default();
        if ts.is_empty() {
            eprintln!("skipping GUI phrase cross-check: {path} not available");
        }
        for p in [
            APPLY,
            APPROVE,
            ACTIVATE,
            PURGE,
            FORCE_STOP,
            RESTORE,
            DEACTIVATE,
            COMPROMISED,
            UPDATE,
            FAIL_OPEN,
        ] {
            assert!(
                ts.is_empty() || ts.contains(&format!("'{p}'")),
                "{p} missing from confirmations.ts"
            );
        }
        assert!(matches(Some(" APPLY "), APPLY));
        assert!(!matches(Some("apply"), APPLY));
        assert!(!matches(None, APPLY));
    }
}
