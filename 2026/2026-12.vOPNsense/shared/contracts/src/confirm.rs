//! Requirements: CFG-001, CFG-002, GUI-001, GUI-002, CERT-005, UPD-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a22036-87a6-4181-8ef2-44aae259de82
//!
//! Typed-confirmation phrases (design 7.3, 10.3, 21.1): the exact strings
//! an operator types and the GUIs send as `confirmation` in API requests.
//! The controller (`src/confirm.rs`) and `vop-maintenance` check against
//! these constants; [`crate::ts_export`] writes them to
//! `ui/shared/src/generated/constants.ts` (`CONFIRMATION_PHRASES`), so the
//! GUI table cannot drift. Only phrases a server component enforces are
//! listed (graceful VM stop/restart take no typed phrase); a test checks
//! that every phrase hand-written in the controller and `vop-maintenance`
//! is one of these and that the generated table carries every phrase. The
//! GUI side (generated table equals [`ALL`], no hand-kept copy) is checked
//! by `ui/shared/test/contract_drift.test.ts`.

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
/// (`CONFIRMATION_PHRASES.<key>` in `ui/shared/src/generated/constants.ts`).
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

    /// A source file of the repository. Under Cargo the tree is always
    /// there, so a missing file fails the test; only a Bazel test sandbox
    /// (`TEST_SRCDIR` set), which holds just the declared data, skips it,
    /// and says so.
    fn repo_file(rel: &str) -> Option<String> {
        let path = format!("{}/../../{rel}", env!("CARGO_MANIFEST_DIR"));
        match std::fs::read_to_string(&path) {
            Ok(text) => Some(text),
            Err(e) if std::env::var_os("TEST_SRCDIR").is_some() => {
                eprintln!("skipping phrase drift check of {rel} in the Bazel sandbox: {e}");
                None
            }
            Err(e) => panic!("phrase drift check cannot read {path}: {e}"),
        }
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
                let found = rust_consts(&src, "_CONFIRMATION");
                assert!(!found.is_empty(), "no phrases found in {rel}");
                for p in found {
                    assert!(
                        phrases.contains(p.as_str()),
                        "{rel} phrase {p:?} is not in vop_contracts::confirm::ALL"
                    );
                }
            }
        }
    }

    /// The generated GUI table (`CONFIRMATION_PHRASES` in
    /// `ui/shared/src/generated/constants.ts`) holds every key and phrase.
    /// `ts_export::tests::export_typescript_bindings` writes that file from
    /// the same function, and the GUI test `contract_drift.test.ts` checks
    /// the committed file against [`ALL`] and that the GUI uses it.
    #[test]
    fn generated_gui_table_holds_every_phrase() {
        let ts = crate::ts_export::constants_ts();
        let start = ts
            .find("export const CONFIRMATION_PHRASES")
            .expect("CONFIRMATION_PHRASES table");
        let table = &ts[start..];
        let table = &table[..table.find("} as const);").expect("table end")];
        let re = regex::Regex::new(r#"(?m)^\s*([a-zA-Z]+): "([^"]*)",$"#).expect("re");
        let parsed: BTreeSet<(String, String)> = re
            .captures_iter(table)
            .map(|c| (c[1].to_owned(), c[2].to_owned()))
            .collect();
        let expected: BTreeSet<(String, String)> = ALL
            .iter()
            .map(|(k, p)| ((*k).to_owned(), (*p).to_owned()))
            .collect();
        assert_eq!(parsed, expected);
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
