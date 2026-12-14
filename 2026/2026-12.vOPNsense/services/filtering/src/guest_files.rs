//! Requirements: SEC-002, SEC-003, SEC-004, SEC-005
//!
//! Files the controller delivers to the guest for the IDS layers that the
//! OPNsense IDS model cannot carry (design 14.2, 14.3):
//!
//! * the SEC-004 `threshold.config` for the network instance
//!   ([`NETWORK_THRESHOLD_FILE`]) and the payload instance
//!   ([`PayloadPaths::threshold_file`]);
//! * the payload instance configuration [`PAYLOAD_CONFIG_FILE`]
//!   (`suricata-payload.yaml`, read by `vop-guestd`'s payload deploy);
//! * the payload rule file `<rule_path>/vop-payload.rules`.
//!
//! The shared guest contract has no file-delivery type yet, so
//! [`GuestFileWrite`] is defined here with the same fields and serde form
//! as `vop_cache::admin::GuestFileWrite` (`{path, content}`); the
//! controller forwards the values through whichever guestd endpoint the
//! contract extension provides. Every path is absolute and normalised and
//! every file is checked before it is returned, so a bad template or path
//! is caught on the host, not on the guest.

use crate::payload_suricata::{PayloadPaths, PayloadRules, PAYLOAD_RULES_FILE};
use crate::rules::parse_rules;
use serde::{Deserialize, Serialize};

/// Network Suricata (OPNsense IDS) threshold file.
pub const NETWORK_THRESHOLD_FILE: &str = "/usr/local/etc/suricata/threshold.config";
/// Payload Suricata configuration, as `vop-guestd` expects it
/// (`paths.payload_suricata_conf` default).
pub const PAYLOAD_CONFIG_FILE: &str = "/usr/local/vopnsense/etc/suricata-payload.yaml";

/// A file the guest writes atomically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileWrite {
    /// Absolute guest path.
    pub path: String,
    /// Content.
    pub content: String,
}

/// Why the file set cannot be produced.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuestFileError {
    /// A path is not absolute, not normalised or has unsafe characters.
    #[error("invalid guest path {0:?}")]
    Path(String),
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
    /// A file contains a NUL byte.
    #[error("{0}: content contains NUL")]
    Nul(String),
}

fn path_ok(p: &str) -> bool {
    p.starts_with('/')
        && !p.ends_with('/')
        && p.split('/').skip(1).all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
}

/// Checks that every rule in a rendered payload rule file carries exactly
/// one `vop_source` and exactly one `vop_action` metadata pair.
pub fn check_payload_rule_metadata(text: &str) -> Result<(), GuestFileError> {
    let parsed = parse_rules(text, PAYLOAD_RULES_FILE);
    for (_, rule) in &parsed.rules {
        for key in ["vop_source", "vop_action"] {
            let count = rule.metadata.iter().filter(|(k, _)| k == key).count();
            if count != 1 {
                return Err(GuestFileError::Metadata { sid: rule.sid, key, count });
            }
        }
    }
    Ok(())
}

/// The file writes for the IDS layers: network and payload
/// `threshold.config`, `suricata-payload.yaml` and `vop-payload.rules`,
/// in that order (rules and thresholds before the configuration that
/// references them).
pub fn ids_guest_files(
    paths: &PayloadPaths,
    threshold_config: &str,
    payload_yaml: &str,
    payload_rules: &PayloadRules,
) -> Result<Vec<GuestFileWrite>, GuestFileError> {
    check_payload_rule_metadata(&payload_rules.text)?;
    let rules_path = format!("{}/{PAYLOAD_RULES_FILE}", paths.rule_path.trim_end_matches('/'));
    let files = vec![
        GuestFileWrite { path: NETWORK_THRESHOLD_FILE.into(), content: threshold_config.to_owned() },
        GuestFileWrite { path: paths.threshold_file.clone(), content: threshold_config.to_owned() },
        GuestFileWrite { path: rules_path, content: payload_rules.text.clone() },
        GuestFileWrite { path: PAYLOAD_CONFIG_FILE.into(), content: payload_yaml.to_owned() },
    ];
    for f in &files {
        if !path_ok(&f.path) {
            return Err(GuestFileError::Path(f.path.clone()));
        }
        if f.content.contains('\0') {
            return Err(GuestFileError::Nul(f.path.clone()));
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> PayloadRules {
        PayloadRules { text: text.into(), ..PayloadRules::default() }
    }

    const GOOD: &str = "# header\nalert http any any -> any any (msg:\"a\"; content:\"a\"; metadata:vop_action alert, vop_source et_open; sid:1; rev:1;)\n";

    #[test]
    fn produces_four_files_in_order() {
        let p = PayloadPaths::default();
        let f = ids_guest_files(&p, "# thr\n", "%YAML 1.1\n", &rules(GOOD)).expect("files");
        let paths: Vec<_> = f.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                NETWORK_THRESHOLD_FILE,
                "/usr/local/etc/vopnsense/payload-suricata/threshold.config",
                "/usr/local/etc/vopnsense/payload-suricata/rules/vop-payload.rules",
                PAYLOAD_CONFIG_FILE
            ]
        );
        assert_eq!(f[0].content, "# thr\n");
        assert_eq!(f[1].content, f[0].content);
        assert_eq!(f[2].content, GOOD);
        assert_eq!(f[3].content, "%YAML 1.1\n");
        let json = serde_json::to_value(&f[0]).expect("json");
        assert_eq!(json, serde_json::json!({"path": NETWORK_THRESHOLD_FILE, "content": "# thr\n"}));
    }

    #[test]
    fn rejects_bad_metadata() {
        let p = PayloadPaths::default();
        let missing = "alert http any any -> any any (msg:\"a\"; metadata:vop_action alert; sid:7; rev:1;)\n";
        assert_eq!(
            ids_guest_files(&p, "", "", &rules(missing)),
            Err(GuestFileError::Metadata { sid: 7, key: "vop_source", count: 0 })
        );
        let twice = "alert http any any -> any any (msg:\"a\"; metadata:vop_action alert, vop_source x; metadata:vop_action drop; sid:8; rev:1;)\n";
        let e = check_payload_rule_metadata(twice).expect_err("twice");
        assert_eq!(e, GuestFileError::Metadata { sid: 8, key: "vop_action", count: 2 });
        assert!(e.to_string().contains("sid 8"));
        check_payload_rule_metadata("# only comments\n").expect("empty file is fine");
    }

    #[test]
    fn rejects_bad_paths_and_nul() {
        for bad in ["relative/x", "/a/../b", "/a//b", "/a/b/", "/a b", "/a/./b"] {
            let p = PayloadPaths { threshold_file: bad.into(), ..PayloadPaths::default() };
            assert_eq!(ids_guest_files(&p, "", "", &rules(GOOD)), Err(GuestFileError::Path(bad.into())), "{bad}");
        }
        let p = PayloadPaths { rule_path: "/x/rules/".into(), ..PayloadPaths::default() };
        let f = ids_guest_files(&p, "", "", &rules(GOOD)).expect("trailing slash on dir is trimmed");
        assert_eq!(f[2].path, "/x/rules/vop-payload.rules");
        let e = ids_guest_files(&PayloadPaths::default(), "a\0b", "", &rules(GOOD)).expect_err("nul");
        assert!(matches!(e, GuestFileError::Nul(_)));
        assert!(GuestFileError::Path("p".into()).to_string().contains("\"p\""));
    }
}
