//! Requirements: SEC-001, SEC-002, SEC-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a5c185-3ad2-4856-ac3d-7dbd731a5a21
//!
//! Network Suricata policy rendered into the OPNsense IDS model
//! (`config.xml` path `OPNsense/IDS`, design 14.1/14.2) as a
//! [`vop_contracts::guest::XmlSection`]:
//!
//! * interfaces = WAN + LAN parent (the LAN parent carries the tagged
//!   VLANs; promiscuous capture is enabled so VLAN frames are seen);
//! * IPS flag only when the operator selected IPS;
//! * Hyperscan (`hs`) when the CPU supports it, Aho-Corasick otherwise;
//! * `homenet` = every protected subnet (v4 and v6);
//! * rule files of the enabled sources (ET Open, abuse.ch SSLBL, URLhaus,
//!   ThreatFox);
//! * explicit user overrides: `sid -> drop` for the approved drop set,
//!   `sid -> alert` where a source ships a blocking default for a rule
//!   that is not approved, and `enabled = 0` for disabled rules. There is
//!   never an "all drop" policy.

use crate::approvals::{EffectiveAction, PolicyDecisions};
use crate::inventory::Inventory;
use crate::net::Cidr;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use vop_contracts::guest::XmlSection;
use vop_domain::config::{IdsMode, RuleSource};

/// `config.xml` path of the IDS model.
pub const IDS_XPATH: &str = "OPNsense/IDS";

/// OPNsense IDS model version the renderer targets (checked against the
/// release capability table by the controller's compatibility module).
pub const OPNSENSE_IDS_MODEL_VERSION: &str = "1.1.0";

/// Rule files OPNsense downloads for each source (names from the OPNsense
/// rule metadata; ET Open is split into categories).
pub fn source_files(source: RuleSource) -> &'static [&'static str] {
    match source {
        RuleSource::EtOpen => &[
            "emerging-activex.rules",
            "emerging-attack_response.rules",
            "emerging-botcc.rules",
            "emerging-botcc.portgrouped.rules",
            "emerging-chat.rules",
            "emerging-ciarmy.rules",
            "emerging-coinminer.rules",
            "emerging-compromised.rules",
            "emerging-current_events.rules",
            "emerging-dns.rules",
            "emerging-dos.rules",
            "emerging-drop.rules",
            "emerging-dshield.rules",
            "emerging-exploit.rules",
            "emerging-exploit_kit.rules",
            "emerging-ftp.rules",
            "emerging-hunting.rules",
            "emerging-icmp.rules",
            "emerging-icmp_info.rules",
            "emerging-imap.rules",
            "emerging-info.rules",
            "emerging-ja3.rules",
            "emerging-malware.rules",
            "emerging-misc.rules",
            "emerging-mobile_malware.rules",
            "emerging-netbios.rules",
            "emerging-p2p.rules",
            "emerging-phishing.rules",
            "emerging-policy.rules",
            "emerging-pop3.rules",
            "emerging-rpc.rules",
            "emerging-scada.rules",
            "emerging-scan.rules",
            "emerging-shellcode.rules",
            "emerging-smb.rules",
            "emerging-smtp.rules",
            "emerging-snmp.rules",
            "emerging-sql.rules",
            "emerging-telnet.rules",
            "emerging-tftp.rules",
            "emerging-tor.rules",
            "emerging-user_agents.rules",
            "emerging-voip.rules",
            "emerging-web_client.rules",
            "emerging-web_server.rules",
            "emerging-web_specific_apps.rules",
            "emerging-worm.rules",
        ],
        RuleSource::AbuseChSslbl => &[
            "abuse.ch.sslblacklist.rules",
            "abuse.ch.sslipblacklist.rules",
        ],
        RuleSource::AbuseChUrlhaus => &["abuse.ch.urlhaus.rules"],
        RuleSource::AbuseChThreatfox => &["abuse.ch.threatfox.rules"],
    }
}

/// Inputs of the IDS model renderer.
#[derive(Debug, Clone)]
pub struct IdsPolicyInputs<'a> {
    /// Configured mode.
    pub mode: IdsMode,
    /// OPNsense interface identifiers (default `["wan", "lan"]`; `lan` is
    /// the VLAN parent).
    pub interfaces: Vec<String>,
    /// Protected networks.
    pub home_net: Vec<Cidr>,
    /// Hyperscan is supported by the guest CPU.
    pub hyperscan: bool,
    /// Enabled rule sources.
    pub sources: Vec<RuleSource>,
    /// Current inventory.
    pub inventory: &'a Inventory,
    /// Effective decisions for [`crate::approvals::PolicyScope::Network`].
    pub decisions: &'a PolicyDecisions,
    /// Model version attribute.
    pub model_version: String,
}

/// Renderer errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdsPolicyError {
    /// No interface was given or an identifier is invalid.
    #[error("invalid IDS interface list {0:?}")]
    Interfaces(Vec<String>),
    /// `homenet` would be empty.
    #[error("home_net is empty")]
    EmptyHomeNet,
    /// A drop decision reached the renderer in IDS mode.
    #[error("drop decision for sid {0} while the mode is IDS")]
    DropInIdsMode(u32),
}

fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

/// Deterministic UUID (random-variant layout) for a model item, so the
/// rendered section is stable between renders.
pub fn stable_uuid(kind: &str, name: &str) -> String {
    let digest = Sha256::digest(format!("vopnsense:ids:{kind}:{name}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(b).into_uuid().to_string()
}

fn iface_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// One explicit rule override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOverride {
    /// Signature ID.
    pub sid: u32,
    /// `enabled` flag.
    pub enabled: bool,
    /// Action (`alert` or `drop`).
    pub action: &'static str,
}

/// Computes the explicit overrides (sorted by SID).
///
/// * approved drop (IPS) → `enabled=1, action=drop`;
/// * disabled by an exception → `enabled=0`;
/// * alert on a rule whose source ships a blocking action → `action=alert`
///   (an unapproved rule never blocks);
/// * a rule the source ships commented out is enabled (`enabled=1,
///   action=alert`) only when an operator review selected it
///   ([`crate::approvals::Decision::operator_selected`]); the payload
///   renderer applies the same rule.
pub fn overrides(inv: &Inventory, decisions: &PolicyDecisions) -> Vec<RuleOverride> {
    let mut out: Vec<RuleOverride> = Vec::new();
    for r in &inv.rules {
        let decision = decisions.get(&r.key());
        let action = decision.map_or(EffectiveAction::Alert, |d| d.action);
        let o = match action {
            EffectiveAction::Drop => Some(RuleOverride {
                sid: r.sid,
                enabled: true,
                action: "drop",
            }),
            EffectiveAction::Disabled => Some(RuleOverride {
                sid: r.sid,
                enabled: false,
                action: "alert",
            }),
            EffectiveAction::Alert => {
                let operator_enabled =
                    !r.enabled && decision.is_some_and(|d| d.operator_selected());
                (r.default_action.is_blocking() || operator_enabled).then_some(RuleOverride {
                    sid: r.sid,
                    enabled: r.enabled || operator_enabled,
                    action: "alert",
                })
            }
        };
        out.extend(o);
    }
    // A SID shared by several sources keeps the non-drop override.
    out.sort_by_key(|o| (o.sid, o.action == "drop"));
    out.dedup_by_key(|o| o.sid);
    out
}

/// Renders the `OPNsense/IDS` section.
pub fn render_ids_section(i: &IdsPolicyInputs<'_>) -> Result<XmlSection, IdsPolicyError> {
    if i.interfaces.is_empty() || !i.interfaces.iter().all(|s| iface_ok(s)) {
        return Err(IdsPolicyError::Interfaces(i.interfaces.clone()));
    }
    if i.home_net.is_empty() {
        return Err(IdsPolicyError::EmptyHomeNet);
    }
    let ov = overrides(i.inventory, i.decisions);
    if i.mode == IdsMode::Ids
        && let Some(o) = ov.iter().find(|o| o.action == "drop")
    {
        return Err(IdsPolicyError::DropInIdsMode(o.sid));
    }
    let mut x = String::new();
    let _ = writeln!(x, "<IDS version=\"{}\">", xml_escape(&i.model_version));
    if ov.is_empty() {
        x.push_str("  <rules/>\n");
    } else {
        x.push_str("  <rules>\n");
        for o in &ov {
            let _ = writeln!(
                x,
                "    <rule uuid=\"{}\"><sid>{}</sid><enabled>{}</enabled><action>{}</action></rule>",
                stable_uuid("rule", &o.sid.to_string()),
                o.sid,
                u8::from(o.enabled),
                o.action
            );
        }
        x.push_str("  </rules>\n");
    }
    x.push_str("  <policies/>\n  <userDefinedRules/>\n");
    let mut files: Vec<&str> = Vec::new();
    for s in &i.sources {
        for f in source_files(*s) {
            if !files.contains(f) {
                files.push(f);
            }
        }
    }
    if files.is_empty() {
        x.push_str("  <files/>\n");
    } else {
        x.push_str("  <files>\n");
        for f in files {
            let _ = writeln!(
                x,
                "    <file uuid=\"{}\"><filename>{}</filename><enabled>1</enabled></file>",
                stable_uuid("file", f),
                xml_escape(f)
            );
        }
        x.push_str("  </files>\n");
    }
    x.push_str("  <fileTags/>\n  <general>\n");
    let home: Vec<String> = i.home_net.iter().map(ToString::to_string).collect();
    let general: [(&str, String); 14] = [
        ("enabled", "1".into()),
        // 26.7 IDS model: `mode` (pcap = IDS, netmap = inline IPS,
        // design 15.x) replaced the `ips` flag, and files carry no
        // `filter` (live VM: the model dropped both).
        (
            "mode",
            match i.mode {
                IdsMode::Ips => "netmap",
                IdsMode::Ids => "pcap",
            }
            .into(),
        ),
        ("promisc", "1".into()),
        ("interfaces", i.interfaces.join(",")),
        ("homenet", home.join(",")),
        ("defaultPacketSize", String::new()),
        ("UpdateCron", String::new()),
        ("AlertLogrotate", "W0D23".into()),
        ("AlertSaveLogs", "4".into()),
        (
            "MPMAlgo",
            if i.hyperscan {
                "hs".into()
            } else {
                "ac".into()
            },
        ),
        ("syslog", "0".into()),
        ("syslog_eve", "0".into()),
        ("LogPayload", "0".into()),
        ("verbosity", String::new()),
    ];
    for (k, v) in general {
        if v.is_empty() {
            let _ = writeln!(x, "    <{k}/>");
        } else {
            let _ = writeln!(x, "    <{k}>{}</{k}>", xml_escape(&v));
        }
    }
    x.push_str(concat!(
        "    <detect>\n      <Profile>medium</Profile>\n      <toclient_groups/>\n      <toserver_groups/>\n    </detect>\n",
        "    <eveLog>\n",
        "      <http>\n        <enable>1</enable>\n        <extended>1</extended>\n        <dumpAllHeaders/>\n      </http>\n",
        "      <tls>\n        <enable>1</enable>\n        <extended>1</extended>\n        <sessionResumption>0</sessionResumption>\n        <custom/>\n      </tls>\n",
        "    </eveLog>\n",
        "  </general>\n",
        "</IDS>\n"
    ));
    let section = XmlSection {
        xpath: IDS_XPATH.to_owned(),
        xml: x,
    };
    Ok(section)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::{PolicyContext, PolicyScope, decide_all};
    use crate::inventory::{PolicyAction, RulePolicyRecord};
    use crate::rules::{RuleAction, RuleOrigin};
    use crate::test_support::{inv_rule, ts};
    use std::collections::BTreeSet;

    #[test]
    fn errors() {
        let inv = Inventory::build(vec![], ts());
        let d = PolicyDecisions::default();
        let mut i = IdsPolicyInputs {
            mode: IdsMode::Ids,
            interfaces: vec![],
            home_net: vec!["10.0.0.0/8".parse().expect("n")],
            hyperscan: false,
            sources: vec![],
            inventory: &inv,
            decisions: &d,
            model_version: "1".into(),
        };
        assert!(matches!(
            render_ids_section(&i),
            Err(IdsPolicyError::Interfaces(_))
        ));
        i.interfaces = vec!["wan;rm".into()];
        assert!(matches!(
            render_ids_section(&i),
            Err(IdsPolicyError::Interfaces(_))
        ));
        i.interfaces = vec!["wan".into()];
        i.home_net.clear();
        assert_eq!(render_ids_section(&i), Err(IdsPolicyError::EmptyHomeNet));
        i.home_net = vec!["10.0.0.0/8".parse().expect("n")];
        let s = render_ids_section(&i).expect("render");
        assert!(s.xml.contains("<rules/>") && s.xml.contains("<files/>"));
        assert!(s.validate().is_ok());

        let r = inv_rule(RuleOrigin::EtOpen, 5, 1, "x", None);
        let inv2 = Inventory::build(vec![r.clone()], ts());
        let rec = RulePolicyRecord {
            reviewed: true,
            action: PolicyAction::Drop,
            approved_by: Some("op".into()),
            approved_at: Some(ts()),
            scope: Some("all".into()),
            ..RulePolicyRecord::unreviewed(&r)
        };
        let ips = decide_all(
            &inv2,
            &[rec],
            PolicyContext {
                mode: IdsMode::Ips,
                scope: PolicyScope::Network,
            },
            &BTreeSet::new(),
        );
        let bad = IdsPolicyInputs {
            inventory: &inv2,
            decisions: &ips,
            ..i.clone()
        };
        assert_eq!(
            render_ids_section(&bad),
            Err(IdsPolicyError::DropInIdsMode(5))
        );
        assert!(
            IdsPolicyError::EmptyHomeNet
                .to_string()
                .contains("home_net")
        );
    }

    #[test]
    fn overrides_never_drop_unreviewed() {
        let mut shipped_drop = inv_rule(RuleOrigin::AbuseChSslbl, 7, 1, "x", None);
        shipped_drop.default_action = RuleAction::Drop;
        let mut commented = inv_rule(RuleOrigin::EtOpen, 8, 1, "y", None);
        commented.enabled = false;
        let mut commented_drop = inv_rule(RuleOrigin::EtOpen, 9, 1, "z", None);
        commented_drop.enabled = false;
        commented_drop.default_action = RuleAction::Reject;
        let inv = Inventory::build(vec![shipped_drop, commented, commented_drop], ts());
        let d = decide_all(
            &inv,
            &[],
            PolicyContext {
                mode: IdsMode::Ips,
                scope: PolicyScope::Network,
            },
            &BTreeSet::new(),
        );
        let ov = overrides(&inv, &d);
        assert_eq!(
            ov,
            vec![
                RuleOverride {
                    sid: 7,
                    enabled: true,
                    action: "alert"
                },
                RuleOverride {
                    sid: 9,
                    enabled: false,
                    action: "alert"
                },
            ]
        );
        // A commented-out rule the operator reviewed is enabled (alert).
        let reviewed = RulePolicyRecord {
            reviewed: true,
            approved_by: Some("op".into()),
            approved_at: Some(ts()),
            scope: Some("all".into()),
            ..RulePolicyRecord::unreviewed(
                inv.get(&crate::inventory::RuleKey::new(RuleOrigin::EtOpen, 8))
                    .expect("8"),
            )
        };
        let d = decide_all(
            &inv,
            &[reviewed],
            PolicyContext {
                mode: IdsMode::Ips,
                scope: PolicyScope::Network,
            },
            &BTreeSet::new(),
        );
        assert!(overrides(&inv, &d).contains(&RuleOverride {
            sid: 8,
            enabled: true,
            action: "alert"
        }));
        assert_eq!(stable_uuid("rule", "7"), stable_uuid("rule", "7"));
        assert_ne!(stable_uuid("rule", "7"), stable_uuid("rule", "8"));
        assert_eq!(xml_escape("<a&'\">"), "&lt;a&amp;&apos;&quot;&gt;");
    }
}
