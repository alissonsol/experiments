//! Requirements: PRX-003, PRX-006, PRX-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4258c200-388e-4b8f-a49f-56db6931df8d
//!
//! Link-layer classification of enrolled clients (design 15.3, section 0
//! "Enrolled-client classification").
//!
//! The L3 interception rules match enrolled clients by their learned
//! addresses (`vop_enrolled4/6`). A new address of an enrolled client
//! (an RFC 8981 temporary address, a manually set IPv4) is not in those
//! tables until it is learned. Link-layer classification closes that
//! window: pf `ether` rules tag the frames of every enrolled MAC on its
//! bound interface, and L3 rules reject TCP/UDP 80/443 from a *tagged*
//! source whose address is not in the enrolled tables. Such traffic is
//! therefore refused (fail closed, PRX-007), never routed directly; the
//! client retries once the address is learned and is then intercepted as
//! usual. Untagged frames (unknown, pending, direct and disabled clients)
//! never match a rule of this model (PRX-006).
//!
//! The model is a separate document, [`LinkLayerPolicy`], applied by
//! `vop-guestd` (`PUT` [`LINK_LAYER_PATH`]) into one pf anchor,
//! [`LINK_LAYER_ANCHOR`], that holds both the `ether` rules and the L3
//! rules ([`LinkLayerPolicy::anchor_conf`]); OPNsense 26.7's filter has no
//! `ether` rules or `ether anchor` hooks, so guestd keeps the two hook lines
//! ([`ETHER_HOOK`], [`FILTER_HOOK`]) in the main ruleset itself.
//!
//! Hardware VLAN tagging (vtnet) makes the parent interface see the inner
//! ethertype of VLAN frames, and a tag set there survives decapsulation.
//! Every interface with tagged L3 rules therefore ends its `ether` rules
//! with a catch-all that re-tags every other frame ([`NEUTRAL_TAG`]), so
//! a MAC enrolled on the untagged LAN is not treated as enrolled on a VLAN
//! (design 15.3: "a MAC appearing on a different VLAN than bound ⇒ not
//! enrolled there"). [`LinkLayerPolicy::validate`] enforces it.

use super::{IpFamily, RuleAction, RuleEndpoint, RuleError, RuleProto, validate_descr};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use vop_domain::network::MacAddr;

/// The pf anchor that holds the `ether` and the L3 rules.
pub const LINK_LAYER_ANCHOR: &str = "vop_ether";
/// pf tag of frames from an enrolled MAC on its bound interface.
pub const ENROLLED_MAC_TAG: &str = "vop_enrolled_mac";
/// pf tag of every other frame on an interface with link-layer rules.
pub const NEUTRAL_TAG: &str = "vop_l2_other";
/// Main-ruleset hook of the `ether` rules (before normalization).
pub const ETHER_HOOK: &str = "ether anchor \"vop_ether\"";
/// Main-ruleset hook of the L3 rules (before the first filter rule).
pub const FILTER_HOOK: &str = "anchor \"vop_ether\"";
/// Guest agent endpoint (`GET` status, `PUT` [`LinkLayerPolicy`]).
pub const LINK_LAYER_PATH: &str = "/v1/pf/link-layer";
/// Most `ether` rules in one policy.
pub const MAX_ETHER_RULES: usize = 8192;
/// Most L3 rules in one policy.
pub const MAX_TAGGED_RULES: usize = 4096;

/// One `ether pass in quick on <device> [from <mac>] tag <tag>` rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EtherRule {
    /// Description, starting with `vop:` (rendered as a comment).
    pub descr: String,
    /// Guest network device (`vtnet1`, `vtnet1_vlan20`).
    pub device: String,
    /// Source MAC; `None` matches every frame (the catch-all re-tag).
    pub mac: Option<MacAddr>,
    /// Tag set on matching frames.
    pub tag: String,
}

/// One L3 rule that only matches packets carrying `tagged`:
/// `block|block return in quick on <device> <family> proto <proto> from
/// <source> to <destination> port <port> tagged <tag>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaggedRule {
    /// Description, starting with `vop:` (rendered as a comment).
    pub descr: String,
    /// Guest network device.
    pub device: String,
    /// `Block` or `Reject`: the model never passes traffic.
    pub action: RuleAction,
    /// `Inet` or `Inet6`.
    pub family: IpFamily,
    /// `Tcp` or `Udp`.
    pub proto: RuleProto,
    /// Source: `Any`, an alias or a negated alias, a network or address.
    pub source: RuleEndpoint,
    /// Destination (same forms as the source).
    pub destination: RuleEndpoint,
    /// Destination port.
    pub port: u16,
    /// Tag the packet must carry.
    pub tagged: String,
}

/// The link-layer classification document pushed to the guest.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LinkLayerPolicy {
    /// `ether` rules in evaluation order.
    pub ether: Vec<EtherRule>,
    /// L3 rules in evaluation order.
    pub tagged: Vec<TaggedRule>,
}

/// What the guest reports after applying or checking the policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LinkLayerStatus {
    /// `ether` rules of the applied policy.
    pub ether_rules: usize,
    /// L3 rules of the applied policy.
    pub tagged_rules: usize,
    /// The anchor holds exactly the applied rules.
    pub anchor_loaded: bool,
    /// Both hooks are in the main ruleset (always reported, needed only
    /// when the policy has `ether` rules).
    pub hooks_loaded: bool,
    /// The main ruleset was reloaded to restore the hooks during this
    /// call.
    pub hooks_restored: bool,
    /// The classification is effective: the anchor is loaded and, with
    /// `ether` rules, the hooks are too.
    pub effective: bool,
    /// Why it is not effective.
    pub detail: Option<String>,
    /// [`LinkLayerPolicy::digest`] of the policy the guest holds (absent
    /// from agents that predate it): the controller compares it with the
    /// digest of its last push, so a guest holding another policy with the
    /// same rule counts (restored snapshot, swapped MAC) is detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
}

/// A pf tag name: `[a-z0-9_]`, 1-63 characters.
pub fn validate_tag(tag: &str) -> Result<(), RuleError> {
    let ok = (1..=63).contains(&tag.len())
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(RuleError::Descr(format!("invalid pf tag {tag:?}")))
    }
}

/// A guest network device name usable in pf (`[A-Za-z0-9_.]`, 1-15
/// characters, starting with a letter).
pub fn validate_device(dev: &str) -> Result<(), RuleError> {
    let ok = (1..=15).contains(&dev.len())
        && dev.as_bytes()[0].is_ascii_alphabetic()
        && dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(RuleError::Interface(dev.to_owned()))
    }
}

/// pf text of an endpoint allowed in the anchor.
fn endpoint_text(e: &RuleEndpoint) -> Result<String, RuleError> {
    Ok(match e {
        RuleEndpoint::Any => "any".to_owned(),
        RuleEndpoint::Net { net } => net.to_string(),
        RuleEndpoint::Addr { addr } => addr.to_string(),
        RuleEndpoint::Alias { name } => {
            super::validate_alias_name(name)?;
            format!("<{name}>")
        }
        RuleEndpoint::Not { inner } => match inner.as_ref() {
            RuleEndpoint::Not { .. } | RuleEndpoint::Any => {
                return Err(RuleError::Descr(format!("unsupported negation {e:?}")));
            }
            other => format!("! {}", endpoint_text(other)?),
        },
        other => {
            return Err(RuleError::Descr(format!(
                "endpoint {other:?} is not supported in the link-layer anchor"
            )));
        }
    })
}

impl EtherRule {
    /// Validates description, device, tag and MAC (unicast).
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_descr(&self.descr)?;
        validate_device(&self.device)?;
        validate_tag(&self.tag)?;
        if let Some(mac) = &self.mac
            && !mac.is_valid_unicast()
        {
            return Err(RuleError::Descr(format!("{mac} is not a unicast MAC")));
        }
        Ok(())
    }

    /// The pf line.
    pub fn pf_line(&self) -> String {
        match &self.mac {
            Some(mac) => format!(
                "ether pass in quick on {} from {mac} tag {}",
                self.device, self.tag
            ),
            None => format!("ether pass in quick on {} tag {}", self.device, self.tag),
        }
    }
}

impl TaggedRule {
    /// Validates the rule: never `Pass`, single family, TCP or UDP, a
    /// non-zero port and anchor-renderable endpoints of that family.
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_descr(&self.descr)?;
        validate_device(&self.device)?;
        validate_tag(&self.tagged)?;
        if self.action == RuleAction::Pass {
            return Err(RuleError::Descr(
                "link-layer rules only block or reject".into(),
            ));
        }
        if !matches!(self.proto, RuleProto::Tcp | RuleProto::Udp) {
            return Err(RuleError::Port(
                "link-layer rules require tcp or udp".into(),
            ));
        }
        if self.port == 0 {
            return Err(RuleError::Port("port 0".into()));
        }
        if self.family == IpFamily::Inet46 {
            return Err(RuleError::Family("link-layer rules need one family".into()));
        }
        endpoint_text(&self.source)?;
        endpoint_text(&self.destination)?;
        super::check_family(self.family, &[&self.source, &self.destination])
    }

    /// The pf line (rules are validated first by the callers).
    pub fn pf_line(&self) -> Result<String, RuleError> {
        let action = match self.action {
            RuleAction::Reject => "block return",
            _ => "block drop",
        };
        let family = match self.family {
            IpFamily::Inet6 => "inet6",
            _ => "inet",
        };
        let proto = match self.proto {
            RuleProto::Udp => "udp",
            _ => "tcp",
        };
        Ok(format!(
            "{action} in quick on {} {family} proto {proto} from {} to {} port {} tagged {}",
            self.device,
            endpoint_text(&self.source)?,
            endpoint_text(&self.destination)?,
            self.port,
            self.tagged
        ))
    }
}

impl LinkLayerPolicy {
    /// True when the policy has no rule at all.
    pub fn is_empty(&self) -> bool {
        self.ether.is_empty() && self.tagged.is_empty()
    }

    /// Lower-case hex SHA-256 of the policy's JSON form (field and rule
    /// order as held), identifying exactly which policy a guest applied.
    pub fn digest(&self) -> String {
        use sha2::{Digest, Sha256};
        // Plain data with string keys: serialization cannot fail. Should it
        // ever, both sides hash the same empty input and the rule counts
        // still distinguish the policies.
        let json = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(Sha256::digest(&json))
    }

    /// The `(device, MAC)` pairs tagged as enrolled.
    pub fn enrolled_macs(&self) -> BTreeSet<(String, MacAddr)> {
        self.ether
            .iter()
            .filter(|r| r.tag == ENROLLED_MAC_TAG)
            .filter_map(|r| r.mac.map(|m| (r.device.clone(), m)))
            .collect()
    }

    /// The policy without the enrolled-MAC rules whose `(device, MAC)` is
    /// not in `keep`; a device left without any enrolled-MAC rule loses
    /// its catch-all and its L3 rules too (nothing there is tagged). Used
    /// to withdraw removed MACs before the address tables change while
    /// additions wait until after them.
    pub fn restricted_to(&self, keep: &BTreeSet<(String, MacAddr)>) -> LinkLayerPolicy {
        let ether: Vec<EtherRule> = self
            .ether
            .iter()
            .filter(|r| match r.mac {
                Some(m) => r.tag != ENROLLED_MAC_TAG || keep.contains(&(r.device.clone(), m)),
                None => true,
            })
            .cloned()
            .collect();
        let tagged_devices: BTreeSet<&str> = ether
            .iter()
            .filter(|r| r.mac.is_some() && r.tag == ENROLLED_MAC_TAG)
            .map(|r| r.device.as_str())
            .collect();
        LinkLayerPolicy {
            ether: ether
                .iter()
                .filter(|r| tagged_devices.contains(r.device.as_str()))
                .cloned()
                .collect(),
            tagged: self
                .tagged
                .iter()
                .filter(|r| tagged_devices.contains(r.device.as_str()))
                .cloned()
                .collect(),
        }
    }

    /// Validates every rule and the structure:
    ///
    /// * at most [`MAX_ETHER_RULES`] / [`MAX_TAGGED_RULES`] rules;
    /// * no `(device, MAC)` pair twice, at most one catch-all per device,
    ///   and the catch-all after every MAC rule of its device;
    /// * every device with L3 rules ends its `ether` rules with a
    ///   catch-all whose tag differs from the tags its L3 rules match, so
    ///   a tag set on a parent interface never reaches them.
    pub fn validate(&self) -> Result<(), RuleError> {
        if self.ether.len() > MAX_ETHER_RULES || self.tagged.len() > MAX_TAGGED_RULES {
            return Err(RuleError::Descr("too many link-layer rules".into()));
        }
        let mut pairs: BTreeSet<(&str, MacAddr)> = BTreeSet::new();
        let mut catch_all: BTreeMap<&str, &str> = BTreeMap::new();
        for r in &self.ether {
            r.validate()?;
            match r.mac {
                Some(mac) => {
                    if catch_all.contains_key(r.device.as_str()) {
                        return Err(RuleError::Descr(format!(
                            "MAC rule after the catch-all of {}",
                            r.device
                        )));
                    }
                    if !pairs.insert((r.device.as_str(), mac)) {
                        return Err(RuleError::Descr(format!("{mac} twice on {}", r.device)));
                    }
                }
                None => {
                    if catch_all
                        .insert(r.device.as_str(), r.tag.as_str())
                        .is_some()
                    {
                        return Err(RuleError::Descr(format!(
                            "two catch-all rules on {}",
                            r.device
                        )));
                    }
                }
            }
        }
        for r in &self.tagged {
            r.validate()?;
            match catch_all.get(r.device.as_str()) {
                Some(tag) if *tag != r.tagged => {}
                _ => {
                    return Err(RuleError::Descr(format!(
                        "{}: no catch-all re-tag on {} before rules matching {}",
                        r.descr, r.device, r.tagged
                    )));
                }
            }
        }
        Ok(())
    }

    /// The anchor file: the `ether` rules, then the L3 rules, each
    /// preceded by its description as a comment. Validates first.
    pub fn anchor_conf(&self) -> Result<String, RuleError> {
        self.validate()?;
        let mut out = format!(
            "# vOPNsense link-layer classification (anchor {LINK_LAYER_ANCHOR}); generated, do not edit\n"
        );
        for r in &self.ether {
            out.push_str(&format!("# {}\n{}\n", r.descr, r.pf_line()));
        }
        for r in &self.tagged {
            out.push_str(&format!("# {}\n{}\n", r.descr, r.pf_line()?));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> MacAddr {
        s.parse().expect("mac")
    }

    fn ether(dev: &str, m: Option<&str>, tag: &str) -> EtherRule {
        EtherRule {
            descr: format!("vop:l2:{dev}"),
            device: dev.into(),
            mac: m.map(mac),
            tag: tag.into(),
        }
    }

    fn tagged(dev: &str) -> TaggedRule {
        TaggedRule {
            descr: "vop:l2:block".into(),
            device: dev.into(),
            action: RuleAction::Reject,
            family: IpFamily::Inet,
            proto: RuleProto::Tcp,
            source: RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::Alias {
                    name: "vop_enrolled4".into(),
                }),
            },
            destination: RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::Alias {
                    name: "vop_noinspect_dst4".into(),
                }),
            },
            port: 443,
            tagged: ENROLLED_MAC_TAG.into(),
        }
    }

    fn policy() -> LinkLayerPolicy {
        LinkLayerPolicy {
            ether: vec![
                ether("vtnet1", Some("02:00:00:00:00:01"), ENROLLED_MAC_TAG),
                ether("vtnet1", None, NEUTRAL_TAG),
            ],
            tagged: vec![tagged("vtnet1")],
        }
    }

    #[test]
    fn renders_the_anchor() {
        let p = policy();
        assert!(p.validate().is_ok());
        let conf = p.anchor_conf().expect("conf");
        let lines: Vec<&str> = conf.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(
            lines,
            vec![
                "ether pass in quick on vtnet1 from 02:00:00:00:00:01 tag vop_enrolled_mac",
                "ether pass in quick on vtnet1 tag vop_l2_other",
                "block return in quick on vtnet1 inet proto tcp from ! <vop_enrolled4> to ! <vop_noinspect_dst4> port 443 tagged vop_enrolled_mac",
            ]
        );
        assert!(conf.contains("# vop:l2:block\n"));
        assert_eq!(
            p.enrolled_macs(),
            [("vtnet1".to_owned(), mac("02:00:00:00:00:01"))].into()
        );
        assert!(!p.is_empty());
        assert!(LinkLayerPolicy::default().is_empty());
        assert!(
            LinkLayerPolicy::default()
                .anchor_conf()
                .expect("empty")
                .lines()
                .all(|l| l.starts_with('#'))
        );
        let back: LinkLayerPolicy =
            serde_json::from_str(&serde_json::to_string(&p).expect("json")).expect("parse");
        assert_eq!(back, p);
    }

    #[test]
    fn digest_identifies_the_policy() {
        let p = policy();
        let d = p.digest();
        assert_eq!(d.len(), 64);
        assert!(
            d.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(d, policy().digest());
        // same rule counts, another MAC: another digest
        let mut swapped = policy();
        swapped.ether[0].mac = Some(mac("02:00:00:00:00:02"));
        assert_eq!(swapped.ether.len(), p.ether.len());
        assert_ne!(swapped.digest(), d);
        assert_ne!(LinkLayerPolicy::default().digest(), d);
        // the status field is optional on the wire (older agents)
        let st: LinkLayerStatus = serde_json::from_str(
            r#"{"ether_rules":0,"tagged_rules":0,"anchor_loaded":true,"hooks_loaded":false,"hooks_restored":false,"effective":true,"detail":null}"#,
        )
        .expect("old status");
        assert_eq!(st.policy_sha256, None);
        assert!(
            !serde_json::to_string(&st)
                .expect("json")
                .contains("policy_sha256")
        );
        let st = LinkLayerStatus {
            policy_sha256: Some(d.clone()),
            ..st
        };
        let back: LinkLayerStatus =
            serde_json::from_str(&serde_json::to_string(&st).expect("json")).expect("parse");
        assert_eq!(back.policy_sha256, Some(d));
    }

    #[test]
    fn restriction_withdraws_macs_and_empty_devices() {
        let mut p = policy();
        p.ether.insert(
            1,
            ether("vtnet1", Some("02:00:00:00:00:02"), ENROLLED_MAC_TAG),
        );
        p.ether.extend([
            ether("vtnet2", Some("02:00:00:00:00:03"), ENROLLED_MAC_TAG),
            ether("vtnet2", None, NEUTRAL_TAG),
        ]);
        p.tagged.push(tagged("vtnet2"));
        assert!(p.validate().is_ok());
        // everything kept: unchanged
        assert_eq!(p.restricted_to(&p.enrolled_macs()), p);
        // one MAC of vtnet1 withdrawn, vtnet2 emptied entirely
        let keep: BTreeSet<(String, MacAddr)> =
            [("vtnet1".to_owned(), mac("02:00:00:00:00:02"))].into();
        let r = p.restricted_to(&keep);
        assert!(r.validate().is_ok());
        assert_eq!(r.enrolled_macs(), keep);
        assert!(r.ether.iter().all(|e| e.device == "vtnet1"));
        assert_eq!(r.ether.len(), 2);
        assert_eq!(r.tagged.len(), 1);
        // nothing kept: empty
        assert!(p.restricted_to(&BTreeSet::new()).is_empty());
    }

    #[test]
    fn line_forms() {
        let mut r = tagged("vtnet1_vlan20");
        r.action = RuleAction::Block;
        r.family = IpFamily::Inet6;
        r.proto = RuleProto::Udp;
        r.source = RuleEndpoint::Net {
            net: "fd00::/64".parse().expect("net"),
        };
        r.destination = RuleEndpoint::Any;
        assert_eq!(
            r.pf_line().expect("line"),
            "block drop in quick on vtnet1_vlan20 inet6 proto udp from fd00::/64 to any port 443 tagged vop_enrolled_mac"
        );
        r.source = RuleEndpoint::Addr {
            addr: "fd00::1".parse().expect("a"),
        };
        r.destination = RuleEndpoint::Not {
            inner: Box::new(RuleEndpoint::Addr {
                addr: "fd00::2".parse().expect("a"),
            }),
        };
        assert!(r.validate().is_ok());
        assert!(
            r.pf_line()
                .expect("l")
                .contains("from fd00::1 to ! fd00::2")
        );
    }

    #[test]
    fn rule_validation() {
        assert!(validate_tag("vop_x1").is_ok());
        for bad in ["", "Vop", "a b", &"a".repeat(64)] {
            assert!(validate_tag(bad).is_err(), "{bad}");
        }
        assert!(validate_device("vtnet1_vlan20").is_ok());
        assert!(validate_device("vlan0.20").is_ok());
        for bad in ["", "1abc", "vt net", "abcdefghijklmnop"] {
            assert!(validate_device(bad).is_err(), "{bad}");
        }
        let mut e = ether("vtnet1", Some("01:00:5e:00:00:01"), ENROLLED_MAC_TAG);
        assert!(e.validate().is_err(), "multicast MAC");
        e.mac = Some(mac("02:00:00:00:00:01"));
        assert!(e.validate().is_ok());
        e.descr = "x".into();
        assert!(e.validate().is_err());

        let ok = tagged("vtnet1");
        for (r, what) in [
            (
                TaggedRule {
                    action: RuleAction::Pass,
                    ..ok.clone()
                },
                "pass",
            ),
            (
                TaggedRule {
                    proto: RuleProto::Any,
                    ..ok.clone()
                },
                "proto",
            ),
            (
                TaggedRule {
                    port: 0,
                    ..ok.clone()
                },
                "port",
            ),
            (
                TaggedRule {
                    family: IpFamily::Inet46,
                    ..ok.clone()
                },
                "family",
            ),
            (
                TaggedRule {
                    tagged: "Bad".into(),
                    ..ok.clone()
                },
                "tag",
            ),
            (
                TaggedRule {
                    device: "".into(),
                    ..ok.clone()
                },
                "device",
            ),
            (
                TaggedRule {
                    source: RuleEndpoint::SelfAddr,
                    ..ok.clone()
                },
                "self",
            ),
            (
                TaggedRule {
                    source: RuleEndpoint::Not {
                        inner: Box::new(RuleEndpoint::Any),
                    },
                    ..ok.clone()
                },
                "not any",
            ),
            (
                TaggedRule {
                    destination: RuleEndpoint::Alias { name: "x".into() },
                    ..ok.clone()
                },
                "alias name",
            ),
            (
                TaggedRule {
                    destination: RuleEndpoint::Net {
                        net: "fd00::/64".parse().expect("n"),
                    },
                    ..ok.clone()
                },
                "family mismatch",
            ),
        ] {
            assert!(r.validate().is_err(), "{what}");
        }
        assert!(
            TaggedRule {
                source: RuleEndpoint::InterfaceNet {
                    interface: "lan".into()
                },
                ..ok
            }
            .pf_line()
            .is_err()
        );
    }

    #[test]
    fn structure_validation() {
        // no catch-all on a device with L3 rules
        let mut p = policy();
        p.ether.pop();
        assert!(p.validate().is_err());
        assert!(p.anchor_conf().is_err());
        // the catch-all must not set the matched tag
        let mut p = policy();
        p.ether[1].tag = ENROLLED_MAC_TAG.into();
        assert!(p.validate().is_err());
        // MAC rule after the catch-all
        let mut p = policy();
        p.ether
            .push(ether("vtnet1", Some("02:00:00:00:00:02"), ENROLLED_MAC_TAG));
        assert!(p.validate().is_err());
        // duplicate pair, duplicate catch-all
        let mut p = policy();
        p.ether.insert(0, p.ether[0].clone());
        assert!(p.validate().is_err());
        let mut p = policy();
        p.ether.push(ether("vtnet1", None, NEUTRAL_TAG));
        assert!(p.validate().is_err());
        // the same MAC on two devices is fine
        let mut p = policy();
        p.ether.insert(
            1,
            ether("vtnet1_vlan20", Some("02:00:00:00:00:01"), ENROLLED_MAC_TAG),
        );
        assert!(p.validate().is_ok());
        // invalid member rules
        let mut p = policy();
        p.tagged[0].port = 0;
        assert!(p.validate().is_err());
        let mut p = policy();
        p.ether[0].device = "bad dev".into();
        assert!(p.validate().is_err());
        // size limits
        let p = LinkLayerPolicy {
            ether: vec![ether("vtnet1", None, NEUTRAL_TAG); MAX_ETHER_RULES + 1],
            tagged: vec![],
        };
        assert!(p.validate().is_err());
    }
}
