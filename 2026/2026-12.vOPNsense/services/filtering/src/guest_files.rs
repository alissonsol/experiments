//! Requirements: SEC-002, SEC-003, SEC-004, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d821ac-cd39-4116-a2dc-8d6551cf3364
//!
//! Files the controller delivers to the guest for the IDS layers that the
//! OPNsense IDS model cannot carry (design 14.2, 14.3), as contract
//! [`GuestFileWrite`]s for guestd's `POST /v1/files`
//! (`vop_contracts::guest::GuestFileWriteRequest`):
//!
//! * the SEC-004 `threshold.config` for the network instance
//!   ([`GuestFileTarget::SuricataThreshold`]) and the payload instance
//!   ([`GuestFileTarget::PayloadSuricataThreshold`]);
//! * the payload rule file `vop-payload.rules`
//!   ([`GuestFileTarget::PayloadSuricataRules`]);
//! * the payload instance configuration `suricata-payload.yaml`
//!   ([`GuestFileTarget::PayloadSuricataYaml`]).
//!
//! The guest paths are fixed by the contract (a closed set of targets).
//! [`PayloadPaths`] must therefore point the payload configuration at the
//! same threshold and rule files ([`check_payload_paths`]); otherwise the
//! rendered YAML would reference files that are never written. Every file
//! is validated against the contract (size, digest, mode, text, no key
//! material) and the rule file is checked to carry exactly one
//! `vop_source` and one `vop_action` per rule, so a bad render is caught
//! on the host, not on the guest.

use crate::payload_suricata::{PAYLOAD_RULES_FILE, PayloadPaths, PayloadRules};
use crate::rules::parse_rules;
use vop_contracts::guest::{GuestContractError, GuestFileTarget, GuestFileWrite};

/// Network Suricata (OPNsense IDS) threshold file.
pub const NETWORK_THRESHOLD_FILE: &str = "/usr/local/etc/suricata/threshold.config";
/// Payload Suricata configuration, as `vop-guestd` expects it
/// (`paths.payload_suricata_conf` default).
pub const PAYLOAD_CONFIG_FILE: &str = "/usr/local/vopnsense/etc/suricata-payload.yaml";

/// Why the file set cannot be produced.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuestFileError {
    /// A payload path differs from the contract's fixed target path.
    #[error("{field} is {actual:?}, but the guest contract writes {expected:?}")]
    PathMismatch {
        /// [`PayloadPaths`] field.
        field: &'static str,
        /// Configured path.
        actual: String,
        /// Contract path.
        expected: &'static str,
    },
    /// The payload rule file contains a rule whose `vop_source` /
    /// `vop_action` metadata is missing or repeated.
    #[error("payload rule sid {sid}: {key} occurs {count} times (expected exactly once)")]
    Metadata {
        /// Rule SID.
        sid: u32,
        /// Metadata key.
        key: &'static str,
        /// Occurrences.
        count: usize,
    },
    /// The payload rule file contains an active line that does not parse.
    #[error("payload rule file line {line}: {reason}")]
    MalformedRule {
        /// 1-based line number.
        line: usize,
        /// Parser message.
        reason: String,
    },
    /// A file violates the guest contract.
    #[error(transparent)]
    Contract(#[from] GuestContractError),
}

/// Rule file path the payload configuration references.
fn payload_rules_path(paths: &PayloadPaths) -> String {
    format!(
        "{}/{PAYLOAD_RULES_FILE}",
        paths.rule_path.trim_end_matches('/')
    )
}

/// Checks that the payload configuration references the threshold and
/// rule files at the paths the contract writes them to.
pub fn check_payload_paths(paths: &PayloadPaths) -> Result<(), GuestFileError> {
    let checks = [
        (
            "threshold_file",
            paths.threshold_file.clone(),
            GuestFileTarget::PayloadSuricataThreshold,
        ),
        (
            "rule_path",
            payload_rules_path(paths),
            GuestFileTarget::PayloadSuricataRules,
        ),
    ];
    for (field, actual, target) in checks {
        if actual != target.path() {
            return Err(GuestFileError::PathMismatch {
                field,
                actual,
                expected: target.path(),
            });
        }
    }
    Ok(())
}

/// Checks that every rule in a rendered payload rule file carries exactly
/// one `vop_source` and exactly one `vop_action` metadata pair (keys
/// compared case-insensitively, as a forged `VOP_ACTION` must count too)
/// and that no active line is malformed.
pub fn check_payload_rule_metadata(text: &str) -> Result<(), GuestFileError> {
    let parsed = parse_rules(text, PAYLOAD_RULES_FILE);
    if let Some(e) = parsed.errors.first() {
        return Err(GuestFileError::MalformedRule {
            line: e.line,
            reason: e.error.to_string(),
        });
    }
    for (_, rule) in parsed.rules.iter().filter(|(_, r)| r.enabled) {
        for key in ["vop_source", "vop_action"] {
            let count = rule
                .metadata
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(key))
                .count();
            if count != 1 {
                return Err(GuestFileError::Metadata {
                    sid: rule.sid,
                    key,
                    count,
                });
            }
        }
    }
    Ok(())
}

/// The file writes for the IDS layers, in apply order: network and
/// payload `threshold.config`, `vop-payload.rules`, then
/// `suricata-payload.yaml` (rules and thresholds before the configuration
/// that references them). Each write uses the target's default mode and
/// is validated against the contract.
pub fn ids_guest_files(
    paths: &PayloadPaths,
    threshold_config: &str,
    payload_yaml: &str,
    payload_rules: &PayloadRules,
) -> Result<Vec<GuestFileWrite>, GuestFileError> {
    check_payload_paths(paths)?;
    check_payload_rule_metadata(&payload_rules.text)?;
    let files = vec![
        GuestFileWrite::new(GuestFileTarget::SuricataThreshold, threshold_config),
        GuestFileWrite::new(GuestFileTarget::PayloadSuricataThreshold, threshold_config),
        GuestFileWrite::new(
            GuestFileTarget::PayloadSuricataRules,
            payload_rules.text.as_str(),
        ),
        GuestFileWrite::new(GuestFileTarget::PayloadSuricataYaml, payload_yaml),
    ];
    files.iter().try_for_each(GuestFileWrite::validate)?;
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> PayloadRules {
        PayloadRules {
            text: text.into(),
            ..PayloadRules::default()
        }
    }

    const GOOD: &str = "# header\nalert http any any -> any any (msg:\"a\"; content:\"a\"; metadata:vop_action alert, vop_source et_open; sid:1; rev:1;)\n";

    #[test]
    fn contract_paths_match_local_constants_and_defaults() {
        assert_eq!(
            GuestFileTarget::SuricataThreshold.path(),
            NETWORK_THRESHOLD_FILE
        );
        assert_eq!(
            GuestFileTarget::PayloadSuricataYaml.path(),
            PAYLOAD_CONFIG_FILE
        );
        check_payload_paths(&PayloadPaths::default()).expect("defaults match the contract");
    }

    #[test]
    fn produces_four_contract_files_in_order() {
        let p = PayloadPaths::default();
        let f = ids_guest_files(&p, "# thr\n", "%YAML 1.1\n", &rules(GOOD)).expect("files");
        let targets: Vec<_> = f.iter().map(|x| x.target).collect();
        assert_eq!(
            targets,
            vec![
                GuestFileTarget::SuricataThreshold,
                GuestFileTarget::PayloadSuricataThreshold,
                GuestFileTarget::PayloadSuricataRules,
                GuestFileTarget::PayloadSuricataYaml
            ]
        );
        assert_eq!(f[0].path(), NETWORK_THRESHOLD_FILE);
        assert_eq!(f[1].path(), p.threshold_file);
        assert_eq!(
            f[2].path(),
            "/usr/local/etc/vopnsense/payload-suricata/rules/vop-payload.rules"
        );
        assert_eq!(f[3].path(), PAYLOAD_CONFIG_FILE);
        assert_eq!(f[0].content, b"# thr\n");
        assert_eq!(f[1].content, f[0].content);
        assert_eq!(f[2].content, GOOD.as_bytes());
        assert_eq!(f[3].content, b"%YAML 1.1\n");
        assert!(f.iter().all(|x| x.mode == 0o644 && x.validate().is_ok()));
        let req = vop_contracts::guest::GuestFileWriteRequest {
            files: f,
            reloads: vec![],
        };
        req.validate().expect("request valid");
        let json = serde_json::to_value(&req.files[0]).expect("json");
        assert_eq!(json["target"], "suricata_threshold");
    }

    #[test]
    fn rejects_bad_metadata_and_malformed_rules() {
        let p = PayloadPaths::default();
        let missing =
            "alert http any any -> any any (msg:\"a\"; metadata:vop_action alert; sid:7; rev:1;)\n";
        assert_eq!(
            ids_guest_files(&p, "", "", &rules(missing)),
            Err(GuestFileError::Metadata {
                sid: 7,
                key: "vop_source",
                count: 0
            })
        );
        let twice = "alert http any any -> any any (msg:\"a\"; metadata:vop_action alert, vop_source x; metadata:vop_action drop; sid:8; rev:1;)\n";
        let e = check_payload_rule_metadata(twice).expect_err("twice");
        assert_eq!(
            e,
            GuestFileError::Metadata {
                sid: 8,
                key: "vop_action",
                count: 2
            }
        );
        assert!(e.to_string().contains("sid 8"));
        let forged = "alert http any any -> any any (msg:\"a\"; metadata:vop_action alert, vop_source x, VOP_SOURCE y; sid:9; rev:1;)\n";
        assert_eq!(
            check_payload_rule_metadata(forged),
            Err(GuestFileError::Metadata {
                sid: 9,
                key: "vop_source",
                count: 2
            })
        );
        check_payload_rule_metadata("# only comments\n").expect("empty file is fine");
        // A commented-out rule is not loaded by Suricata and is not checked.
        check_payload_rule_metadata("# alert http any any -> any any (msg:\"a\"; sid:3; rev:1;)\n")
            .expect("disabled");
        let broken = "alert http any any -> any any (msg:\"a\"; metadata:vop_action alert, vop_source x; rev:1;)\n";
        let e = check_payload_rule_metadata(broken).expect_err("no sid");
        assert!(
            matches!(e, GuestFileError::MalformedRule { line: 1, .. }),
            "{e:?}"
        );
        assert!(e.to_string().contains("line 1"));
    }

    #[test]
    fn rejects_paths_off_contract_and_contract_violations() {
        let p = PayloadPaths {
            threshold_file: "/tmp/threshold.config".into(),
            ..PayloadPaths::default()
        };
        let e = ids_guest_files(&p, "", "", &rules(GOOD)).expect_err("threshold");
        assert!(matches!(
            e,
            GuestFileError::PathMismatch {
                field: "threshold_file",
                ..
            }
        ));
        assert!(e.to_string().contains("/tmp/threshold.config"));
        let p = PayloadPaths {
            rule_path: "/x/rules".into(),
            ..PayloadPaths::default()
        };
        assert!(matches!(
            ids_guest_files(&p, "", "", &rules(GOOD)),
            Err(GuestFileError::PathMismatch {
                field: "rule_path",
                ..
            })
        ));
        let p = PayloadPaths {
            rule_path: format!("{}/", PayloadPaths::default().rule_path),
            ..PayloadPaths::default()
        };
        ids_guest_files(&p, "", "", &rules(GOOD))
            .expect("trailing slash on the rule directory is trimmed");
        let e =
            ids_guest_files(&PayloadPaths::default(), "a\0b", "", &rules(GOOD)).expect_err("nul");
        assert!(matches!(
            e,
            GuestFileError::Contract(GuestContractError::InvalidFileWrite { .. })
        ));
        let key = concat!("-----BEGIN PRIVATE", " KEY-----");
        assert!(matches!(
            ids_guest_files(&PayloadPaths::default(), "", key, &rules(GOOD)),
            Err(GuestFileError::Contract(_))
        ));
    }
}
