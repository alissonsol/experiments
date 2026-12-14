//! Requirements: CFG-001, CFG-002, GUI-001, GUI-002, CERT-005, UPD-004
//!
//! Typed-confirmation phrases (design 7.3, 10.3, 21.1): the exact strings
//! an operator types and the GUIs send as `confirmation` in API requests.
//! The controller (`src/confirm.rs`) and `vop-maintenance` check against
//! these constants; [`crate::ts_export`] writes them to
//! `ui/shared/src/generated/constants.ts` (`CONFIRMATION_PHRASES`), so the
//! GUI table cannot drift. Only phrases a server component enforces are
//! listed (graceful VM stop/restart take no typed phrase); a test checks
//! that every phrase hand-written in the controller, `vop-maintenance` and
//! `ui/shared/src/confirmations.ts` is one of these.

/// Applying a disruptive configuration plan (also a disruptive
/// `PUT /ids/mode`).
pub const APPLY: &str = "APPLY";
/// Approving a disruptive approval request (the impact summary is
/// accepted too).
pub const APPROVE: &str = "APPROVE";
/// Activating the appliance from the setup wizard.
pub const ACTIVATE: &str = "ACTIVATE";
/// Purging the whole cache.
pub const PURGE: &str = "PURGE";
/// Forced VM stop.
pub const FORCE_STOP: &str = "FORCE STOP";
/// Restoring a backup.
pub const RESTORE: &str = "RESTORE";
/// Restoring a backup whose inspection CA differs from the installed one.
pub const RESTORE_CA_CHANGE: &str = "RESTORE AND CHANGE CA IDENTITY";
/// Deactivating and restoring the captured host network.
pub const DEACTIVATE: &str = "DEACTIVATE";
/// Marking a CA generation compromised.
pub const COMPROMISED: &str = "COMPROMISED";
/// Applying disruptive updates (controller check).
pub const UPDATE: &str = "UPDATE";
/// Applying disruptive updates (`vop-maintenance` update plan).
pub const APPLY_DISRUPTIVE_UPDATES: &str = "APPLY DISRUPTIVE UPDATES";
/// Switching the failure policy to fail-open.
pub const FAIL_OPEN: &str = "FAIL OPEN";

/// Every phrase with its key in the generated TypeScript table
/// (`CONFIRMATION_PHRASES.<key>`; the keys of `ui/shared/src/confirmations.ts`).
pub const ALL: [(&str, &str); 12] = [
    ("apply", APPLY),
    ("approve", APPROVE),
    ("activate", ACTIVATE),
    ("purge", PURGE),
    ("forceStop", FORCE_STOP),
    ("restore", RESTORE),
    ("restoreCaChange", RESTORE_CA_CHANGE),
    ("deactivate", DEACTIVATE),
    ("compromised", COMPROMISED),
    ("update", UPDATE),
    ("applyDisruptiveUpdates", APPLY_DISRUPTIVE_UPDATES),
    ("failOpen", FAIL_OPEN),
];

/// True when `typed` (trimmed) equals `phrase` exactly (case-sensitive).
pub fn matches(typed: Option<&str>, phrase: &str) -> bool {
    typed.map(str::trim) == Some(phrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn phrases_are_unique_upper_case_and_keys_unique() {
        let keys: BTreeSet<&str> = ALL.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys.len(), ALL.len());
        let phrases: BTreeSet<&str> = ALL.iter().map(|(_, p)| *p).collect();
        assert_eq!(phrases.len(), ALL.len());
        for (k, p) in ALL {
            assert!(k.bytes().all(|b| b.is_ascii_alphabetic()), "{k}");
            let b = p.as_bytes();
            assert!(
                b.first().is_some_and(u8::is_ascii_uppercase)
                    && b.last().is_some_and(u8::is_ascii_uppercase)
                    && p.bytes().all(|c| c.is_ascii_uppercase() || c == b' '),
                "{p}"
            );
        }
    }

    /// String literals of `pub const NAME: &str = "..."` lines whose name
    /// ends with `suffix` (empty: every name).
    fn rust_consts(src: &str, suffix: &str) -> Vec<String> {
        let re = regex::Regex::new(r#"pub const ([A-Z_]+): &str = "([^"]*)";"#).expect("re");
        re.captures_iter(src)
            .filter(|c| c[1].ends_with(suffix))
            .map(|c| c[2].to_owned())
            .collect()
    }

    fn repo_file(rel: &str) -> Option<String> {
        let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).ok();
        if text.is_none() {
            eprintln!("skipping phrase drift check of {rel}: not available");
        }
        text
    }

    #[test]
    fn hand_written_phrase_tables_do_not_drift() {
        let phrases: BTreeSet<&str> = ALL.iter().map(|(_, p)| *p).collect();
        if let Some(src) = repo_file("services/controller/src/confirm.rs") {
            let found = rust_consts(&src, "");
            assert!(!found.is_empty());
            for p in found {
                assert!(
                    phrases.contains(p.as_str()),
                    "controller phrase {p:?} is not in vop_contracts::confirm::ALL"
                );
            }
        }
        for rel in [
            "services/maintenance/src/restore.rs",
            "services/maintenance/src/updates/mod.rs",
        ] {
            if let Some(src) = repo_file(rel) {
                for p in rust_consts(&src, "_CONFIRMATION") {
                    assert!(
                        phrases.contains(p.as_str()),
                        "{rel} phrase {p:?} is not in vop_contracts::confirm::ALL"
                    );
                }
            }
        }
        if let Some(ts) = repo_file("ui/shared/src/confirmations.ts") {
            let re = regex::Regex::new(r"(?m)^\s*([a-zA-Z]+): '([^']*)',").expect("re");
            let keyed: BTreeSet<(&str, &str)> = ALL.iter().copied().collect();
            let mut n = 0;
            for c in re.captures_iter(&ts) {
                n += 1;
                assert!(
                    keyed.contains(&(&c[1], &c[2])),
                    "GUI phrase {}: {:?} differs from vop_contracts::confirm::ALL",
                    &c[1],
                    &c[2]
                );
            }
            assert!(n > 0, "no phrases parsed from confirmations.ts");
        }
    }

    #[test]
    fn matching_is_exact_after_trimming() {
        assert!(matches(Some(" APPLY "), APPLY));
        assert!(!matches(Some("apply"), APPLY));
        assert!(!matches(None, APPLY));
        assert!(matches(
            Some("RESTORE AND CHANGE CA IDENTITY"),
            RESTORE_CA_CHANGE
        ));
        assert!(!matches(Some("RESTORE"), RESTORE_CA_CHANGE));
    }
}
