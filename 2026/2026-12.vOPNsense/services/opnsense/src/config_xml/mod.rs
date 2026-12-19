//! Requirements: NET-003, NET-004, NET-005, NET-006, NET-007, NET-008, NET-009, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425ab9c1-2297-474f-88f4-f0f652d3ba46
//!
//! Renderers for the vOPNsense-owned `config.xml` sections (design 11.4,
//! D07) and the full initial document used by the first-boot script.
//!
//! Inputs are the operator-approved [`DesiredConfig`], an [`InterfaceMap`]
//! (stable OPNsense interface keys: `wan` = `vtnet0` or `vtnet0_vlanN`,
//! `lan` = `vtnet1` untagged, `opt1` = `vtnet2` management, `optN` =
//! `vtnet1_vlanN` VLAN children), the release capabilities (DHCP backend,
//! resolver model) and the merged firewall [`RuleSet`].
//!
//! Output is a [`RenderedSections`] whose `owned` entries are
//! [`XmlSection`]s ready for `vop-guestd`'s `POST /v1/config/apply`. The
//! XML body of a section is the element named after the last `xpath`
//! component (`interfaces/opt2` → `<opt2>`), except for the list paths
//! `filter/rule` and `nat/rule`, whose body is the parent element
//! (`<filter>` / `<nat>`) holding the complete ordered set of `vop:` rules.
//! The routing sections `gateways`, `ppps`, `staticroutes` and the Unbound
//! model `OPNsense/unboundplus` are contract-owned
//! (`vop_contracts::guest::OWNED_XPATHS`) and therefore applied at runtime
//! like every other section; `gateways`, `ppps` and `staticroutes` are
//! always rendered (empty when unused) so that removing PPPoE or the last
//! route also clears the guest copy. Sections a release might need on a
//! path the contract does not own (`is_owned_xpath` false; none today) are
//! returned separately in `extra`: they are part of the initial document,
//! and [`RenderedSections::to_config_apply_checked`] refuses a runtime
//! apply that would leave a change to them behind. The classification is
//! made per section against the contract at render time.
//!
//! [`InterfaceMap`] is the public mapping from protected network name to
//! OPNsense interface key and guest device; the controller persists it
//! and passes it to `vop-proxy` (`FirewallTopology`) and `vop-network`.
//!
//! Every renderer is pure; golden files live in `config_xml/testdata/`.

pub mod dhcp;
pub mod dns;
pub mod document;
pub mod firewall;
pub mod interfaces;
pub mod system;
pub mod xml;

use crate::compat::{DhcpBackend, ReleaseCapabilities};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vop_contracts::guest::{ConfigApply, ConfigctlAction, XmlSection, is_owned_xpath};
use vop_contracts::pfrules::RuleSet;
use vop_domain::Secret;
use vop_domain::config::DesiredConfig;
use xml::El;

/// Guest WAN device.
pub const WAN_DEV: &str = "vtnet0";
/// Guest LAN trunk device.
pub const LAN_DEV: &str = "vtnet1";
/// Guest management device.
pub const MGMT_DEV: &str = "vtnet2";
/// OPNsense key of the management interface.
pub const MGMT_KEY: &str = "opt1";

/// Rendering errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    /// Invalid input for rendering.
    #[error("{field}: {reason}")]
    Invalid {
        /// Field path.
        field: String,
        /// Reason.
        reason: String,
    },
    /// A requested option has no OPNsense equivalent (reported, not dropped).
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// A required secret was not supplied.
    #[error("missing secret for {0}")]
    MissingSecret(String),
}

pub(crate) fn invalid(field: &str, reason: impl Into<String>) -> RenderError {
    RenderError::Invalid {
        field: field.to_owned(),
        reason: reason.into(),
    }
}

/// Deterministic UUID for MVC items (stable across renders so the guest
/// replaces items in place).
pub fn stable_uuid(kind: &str, key: &str) -> String {
    let d = Sha256::digest(format!("vopnsense:{kind}:{key}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    uuid::Builder::from_random_bytes(b).into_uuid().to_string()
}

/// One assigned OPNsense interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfAssignment {
    /// OPNsense key (`wan`, `lan`, `opt3`).
    pub key: String,
    /// Device (`vtnet1_vlan20`).
    pub device: String,
}

/// A VLAN interface assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanAssignment {
    /// Interface.
    pub iface: IfAssignment,
    /// Parent device.
    pub parent: String,
    /// Tag.
    pub tag: u16,
    /// Protected network name (`None` for the WAN VLAN).
    pub network: Option<String>,
}

/// Stable mapping from configuration to OPNsense interfaces. Persist it
/// with the applied revision and pass it back as `previous` so keys never
/// move when VLANs are added or removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceMap {
    /// WAN.
    pub wan: IfAssignment,
    /// Untagged LAN (also the VLAN trunk parent).
    pub lan: IfAssignment,
    /// Management.
    pub mgmt: IfAssignment,
    /// LAN VLANs, in configuration order.
    pub vlans: Vec<VlanAssignment>,
    /// WAN VLAN, if tagged.
    pub wan_vlan: Option<VlanAssignment>,
}

/// VLAN child device name.
pub fn vlan_device(parent: &str, tag: u16) -> String {
    format!("{parent}_vlan{tag}")
}

impl InterfaceMap {
    /// Assigns keys. VLANs keep their key from `previous` (matched by tag);
    /// new VLANs take the lowest free `optN` above the management `opt1`.
    pub fn assign(
        cfg: &DesiredConfig,
        previous: Option<&InterfaceMap>,
    ) -> Result<InterfaceMap, RenderError> {
        let wan_vlan = match cfg.wan.vlan {
            Some(t) if (1..=4094).contains(&t) => Some(VlanAssignment {
                iface: IfAssignment {
                    key: "wan".into(),
                    device: vlan_device(WAN_DEV, t),
                },
                parent: WAN_DEV.into(),
                tag: t,
                network: None,
            }),
            Some(t) => return Err(invalid("wan.vlan", format!("VLAN ID {t} outside 1-4094"))),
            None => None,
        };
        let mut used: std::collections::BTreeSet<u32> = [1].into();
        let mut vlans: Vec<VlanAssignment> = Vec::new();
        let mut pending = Vec::new();
        for v in &cfg.vlans {
            if !(1..=4094).contains(&v.id) {
                return Err(invalid("vlans", format!("VLAN ID {} outside 1-4094", v.id)));
            }
            if vlans.iter().any(|x| x.tag == v.id) || pending.iter().any(|(t, _)| *t == v.id) {
                return Err(invalid("vlans", format!("duplicate VLAN ID {}", v.id)));
            }
            let prev_key = previous
                .and_then(|p| p.vlans.iter().find(|x| x.tag == v.id))
                .and_then(|x| {
                    x.iface
                        .key
                        .strip_prefix("opt")
                        .and_then(|n| n.parse::<u32>().ok())
                })
                .filter(|n| *n > 1 && !used.contains(n));
            match prev_key {
                Some(n) => {
                    used.insert(n);
                    vlans.push(VlanAssignment {
                        iface: IfAssignment {
                            key: format!("opt{n}"),
                            device: vlan_device(LAN_DEV, v.id),
                        },
                        parent: LAN_DEV.into(),
                        tag: v.id,
                        network: Some(v.net.name.clone()),
                    });
                }
                None => pending.push((v.id, v.net.name.clone())),
            }
        }
        for (tag, name) in pending {
            let n = (2..).find(|n| !used.contains(n)).unwrap_or(2);
            used.insert(n);
            vlans.push(VlanAssignment {
                iface: IfAssignment {
                    key: format!("opt{n}"),
                    device: vlan_device(LAN_DEV, tag),
                },
                parent: LAN_DEV.into(),
                tag,
                network: Some(name),
            });
        }
        let order: Vec<u16> = cfg.vlans.iter().map(|v| v.id).collect();
        vlans.sort_by_key(|v| order.iter().position(|t| *t == v.tag));
        Ok(InterfaceMap {
            wan: IfAssignment {
                key: "wan".into(),
                device: wan_vlan
                    .as_ref()
                    .map(|v| v.iface.device.clone())
                    .unwrap_or_else(|| WAN_DEV.into()),
            },
            lan: IfAssignment {
                key: "lan".into(),
                device: LAN_DEV.into(),
            },
            mgmt: IfAssignment {
                key: MGMT_KEY.into(),
                device: MGMT_DEV.into(),
            },
            vlans,
            wan_vlan,
        })
    }

    /// OPNsense key of a protected network (`LAN` untagged → `lan`).
    pub fn key_for_network(&self, cfg: &DesiredConfig, name: &str) -> Option<String> {
        self.assignment_for_network(cfg, name)
            .map(|a| a.key.clone())
    }

    /// Interface assignment (key and guest device) of a protected network.
    pub fn assignment_for_network(&self, cfg: &DesiredConfig, name: &str) -> Option<&IfAssignment> {
        if cfg.lan.untagged.as_ref().is_some_and(|n| n.name == name) {
            return Some(&self.lan);
        }
        self.vlans
            .iter()
            .find(|v| v.network.as_deref() == Some(name))
            .map(|v| &v.iface)
    }

    /// Guest device of a protected network (`vtnet1`, `vtnet1_vlan20`).
    pub fn device_for_network(&self, cfg: &DesiredConfig, name: &str) -> Option<String> {
        self.assignment_for_network(cfg, name)
            .map(|a| a.device.clone())
    }

    /// `(network name, assignment)` for every enabled protected network,
    /// LAN first, in configuration order.
    pub fn protected_assignments<'a>(
        &'a self,
        cfg: &DesiredConfig,
    ) -> Vec<(String, &'a IfAssignment)> {
        cfg.protected_networks()
            .iter()
            .filter_map(|n| {
                self.assignment_for_network(cfg, &n.name)
                    .map(|a| (n.name.clone(), a))
            })
            .collect()
    }

    /// Assignment by OPNsense key (`wan`, `lan`, `opt1`, `optN`).
    pub fn by_key(&self, key: &str) -> Option<&IfAssignment> {
        [&self.wan, &self.lan, &self.mgmt]
            .into_iter()
            .chain(self.vlans.iter().map(|v| &v.iface))
            .find(|a| a.key == key)
    }

    /// Protected network name behind an OPNsense key or guest device
    /// (reverse of [`Self::assignment_for_network`]; `None` for WAN,
    /// management and unknown interfaces). Used to attribute guest
    /// records (pf log, eve, leases) that name an interface.
    pub fn network_for_interface(
        &self,
        cfg: &DesiredConfig,
        key_or_device: &str,
    ) -> Option<String> {
        self.protected_assignments(cfg)
            .into_iter()
            .find(|(_, a)| a.key == key_or_device || a.device == key_or_device)
            .map(|(n, _)| n)
    }

    /// Keys of every enabled protected network, LAN first.
    pub fn protected_keys(&self, cfg: &DesiredConfig) -> Vec<String> {
        cfg.protected_networks()
            .iter()
            .filter_map(|n| self.key_for_network(cfg, &n.name))
            .collect()
    }
}

/// Everything a render needs.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext<'a> {
    /// Desired configuration.
    pub cfg: &'a DesiredConfig,
    /// Interface map.
    pub map: &'a InterfaceMap,
    /// Release capabilities.
    pub caps: &'a ReleaseCapabilities,
    /// DHCP backend to render.
    pub dhcp: DhcpBackend,
    /// Merged firewall rules, including the policy-routing rules
    /// (`RuleSet::route_to`, IPv6 `RouteToLoopback` interception form;
    /// empty with the rdr form).
    pub rules: &'a RuleSet,
    /// PPPoE password (required for PPPoE WAN).
    pub pppoe_password: Option<&'a Secret<String>>,
    /// Certificate refid of the web GUI certificate.
    pub webgui_certref: &'a str,
    /// Interface map of the last applied revision (`None` for the initial
    /// document). VLAN interfaces it has and `map` lacks are deleted with
    /// tombstone sections.
    pub previous_map: Option<&'a InterfaceMap>,
}

/// Rendered sections.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RenderedSections {
    /// Sections on contract-owned xpaths, in apply order.
    pub owned: Vec<XmlSection>,
    /// Sections the release needs on paths the guest contract does not own
    /// (`is_owned_xpath` false; empty with the current contract, which owns
    /// `gateways`, `ppps`, `staticroutes` and `OPNsense/unboundplus`). They
    /// are part of the initial document; runtime changes to them are
    /// refused by [`Self::to_config_apply_checked`].
    pub extra: Vec<XmlSection>,
    /// Reload actions for the owned sections.
    pub reloads: Vec<ConfigctlAction>,
}

impl std::fmt::Debug for RenderedSections {
    // Section bodies may carry secrets (PPPoE password): print paths only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedSections")
            .field(
                "owned",
                &self.owned.iter().map(|s| &s.xpath).collect::<Vec<_>>(),
            )
            .field(
                "extra",
                &self.extra.iter().map(|s| &s.xpath).collect::<Vec<_>>(),
            )
            .field(
                "reloads",
                &self
                    .reloads
                    .iter()
                    .map(ConfigctlAction::command_line)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// SHA-256 of every `extra` section body, by xpath. Persist it with the
/// applied revision (it holds no secret) and pass it to
/// [`RenderedSections::unapplied_changes`] / [`RenderedSections::to_config_apply_checked`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExtraFingerprint(pub std::collections::BTreeMap<String, String>);

/// Why a runtime apply cannot be reported as complete.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// The apply body violates the guest contract.
    #[error("guest contract: {0}")]
    Contract(#[from] vop_contracts::guest::GuestContractError),
    /// Sections on paths the guest contract does not own changed since the
    /// last applied revision; applying only the owned sections would leave the
    /// guest inconsistent (e.g. a new VLAN without DNS service).
    #[error("changes to {0:?} cannot be applied through the guest contract yet")]
    Unapplied(Vec<String>),
}

impl RenderedSections {
    /// The `POST /v1/config/apply` body (owned sections only), validated.
    ///
    /// This does **not** check the `extra` sections: use
    /// [`Self::to_config_apply_checked`] for runtime changes.
    pub fn to_config_apply(&self) -> Result<ConfigApply, vop_contracts::guest::GuestContractError> {
        let apply = ConfigApply {
            sections: self.owned.clone(),
            reloads: self.reloads.clone(),
        };
        apply.validate()?;
        Ok(apply)
    }

    /// Fingerprint of the `extra` sections of this render.
    pub fn extra_fingerprint(&self) -> ExtraFingerprint {
        ExtraFingerprint(
            self.extra
                .iter()
                .map(|s| {
                    (
                        s.xpath.clone(),
                        hex::encode(Sha256::digest(s.xml.as_bytes())),
                    )
                })
                .collect(),
        )
    }

    /// Xpaths of `extra` sections that differ from (or were added to or
    /// removed from) the last applied revision. A non-empty result means
    /// the change cannot be completed through `POST /v1/config/apply`
    /// until the guest contract owns those paths. Entries of `applied` on
    /// paths the contract now owns are ignored: those sections are in
    /// `owned` and applied normally.
    pub fn unapplied_changes(&self, applied: &ExtraFingerprint) -> Vec<String> {
        let now = self.extra_fingerprint();
        let mut out: Vec<String> = now
            .0
            .iter()
            .filter(|(k, v)| applied.0.get(*k) != Some(*v))
            .map(|(k, _)| k.clone())
            .collect();
        out.extend(
            applied
                .0
                .keys()
                .filter(|k| !now.0.contains_key(*k) && !is_owned_xpath(k))
                .cloned(),
        );
        out.sort();
        out
    }

    /// Like [`Self::to_config_apply`], but fails with
    /// [`ApplyError::Unapplied`] when an `extra` (not contract-owned)
    /// section changed since the revision described by `applied`, so the
    /// controller blocks (or warns and keeps the change pending) instead of
    /// reporting success. Sections on owned paths, including `gateways`,
    /// `staticroutes`, `ppps` and `OPNsense/unboundplus`, are always part
    /// of the returned body.
    pub fn to_config_apply_checked(
        &self,
        applied: &ExtraFingerprint,
    ) -> Result<ConfigApply, ApplyError> {
        let gaps = self.unapplied_changes(applied);
        if !gaps.is_empty() {
            return Err(ApplyError::Unapplied(gaps));
        }
        Ok(self.to_config_apply()?)
    }

    /// Section by xpath (owned or extra).
    pub fn get(&self, xpath: &str) -> Option<&XmlSection> {
        self.owned
            .iter()
            .chain(self.extra.iter())
            .find(|s| s.xpath == xpath)
    }
}

impl RenderedSections {
    /// Adds a section to `owned` if the guest contract owns its path,
    /// otherwise to `extra`.
    fn push(&mut self, s: XmlSection) {
        if is_owned_xpath(&s.xpath) {
            self.owned.push(s);
        } else {
            self.extra.push(s);
        }
    }
}

pub(crate) fn section(xpath: &str, el: &El) -> XmlSection {
    XmlSection {
        xpath: xpath.to_owned(),
        xml: el.render(),
    }
}

/// Tombstone of a removed interface: `interfaces/<key>` with an empty
/// `<key/>` body, which `vop-guestd` applies as a deletion.
pub fn tombstone(key: &str) -> XmlSection {
    XmlSection {
        xpath: format!("interfaces/{key}"),
        xml: format!("<{key}/>"),
    }
}

/// True if `s` is an interface tombstone produced by [`tombstone`].
pub fn is_tombstone(s: &XmlSection) -> bool {
    s.xpath
        .strip_prefix("interfaces/")
        .is_some_and(|k| s.xml == format!("<{k}/>"))
}

/// Renders every vOPNsense-owned section.
pub fn render_sections(ctx: &RenderContext<'_>) -> Result<RenderedSections, RenderError> {
    ctx.rules
        .validate()
        .map_err(|e| invalid("firewall", e.to_string()))?;
    let mut out = RenderedSections::default();
    let ifs = interfaces::render(ctx)?;
    for (key, el) in &ifs.interfaces {
        out.owned.push(section(&format!("interfaces/{key}"), el));
    }
    for key in &ifs.removed {
        out.owned.push(tombstone(key));
    }
    out.owned.push(section("vlans", &ifs.vlans));
    for (p, el) in &ifs.routing {
        out.push(section(p, el));
    }
    for (path, el) in dhcp::render(ctx)? {
        out.owned.push(section(&path, &el));
    }
    let (path, el) = dns::render(ctx)?;
    out.push(section(&path, &el));
    let fw = firewall::render(ctx)?;
    // The apply section carries only the vOPNsense aliases: guestd merges
    // `<aliases>` items and refuses wrapper settings, and the GeoIP URL is
    // operator data (it is rendered once, in the initial document). Live
    // 26.7 VM finding: the full wrapper failed with "unexpected <geoip>".
    let mut alias_section = fw.aliases.clone();
    alias_section.children.retain(|c| c.name == "aliases");
    out.owned
        .push(section("OPNsense/Firewall/Alias", &alias_section));
    out.owned.push(section("filter/rule", &fw.filter));
    out.owned.push(section("nat/rule", &fw.rdr));
    out.owned.push(section("nat/outbound", &fw.outbound));
    out.owned
        .push(section("system/webgui", &system::webgui(ctx)));
    out.owned.push(section("system/ssh", &system::ssh()));
    out.reloads = reloads(ctx);
    if out
        .owned
        .iter()
        .any(|s| s.xpath == "staticroutes" || s.xpath == "gateways")
    {
        // Gateway, static-route and route-to next-hop changes take effect
        // on a routing reconfigure (rc.routing_configure), before the
        // filter reload that references the gateways.
        let pos = out
            .reloads
            .iter()
            .position(|a| a.service == "filter")
            .unwrap_or(out.reloads.len());
        out.reloads.insert(
            pos,
            ConfigctlAction::new("interface", "routes", &["configure"]),
        );
    }
    Ok(out)
}

/// Creates, changes and destroys the guest's VLAN devices from `<vlans>`
/// (`[vlan.configure]` of OPNsense 26.7's `actions_interface.conf`, no
/// parameters).
pub fn vlan_configure() -> ConfigctlAction {
    ConfigctlAction::new("interface", "vlan", &["configure"])
}

/// Reload actions after an apply, in order.
///
/// `interface reconfigure` configures an assigned device but does not
/// create it, so the VLAN devices come first. The action is always listed
/// (removing the last VLAN destroys its device); the controller runs it
/// only when the `vlans` section changed.
pub fn reloads(ctx: &RenderContext<'_>) -> Vec<ConfigctlAction> {
    let mut r = vec![vlan_configure()];
    let mut keys = vec![
        ctx.map.wan.key.clone(),
        ctx.map.lan.key.clone(),
        ctx.map.mgmt.key.clone(),
    ];
    keys.extend(ctx.map.vlans.iter().map(|v| v.iface.key.clone()));
    for k in &keys {
        r.push(ConfigctlAction::new("interface", "reconfigure", &[k]));
    }
    r.push(ConfigctlAction::new("filter", "reload", &[]));
    let (svc, act) = ctx.caps.dhcp_restart_action(ctx.dhcp);
    r.push(ConfigctlAction::new(svc, act, &[]));
    r.push(ConfigctlAction::new("unbound", "restart", &[]));
    r.push(ConfigctlAction::new("webgui", "restart", &[]));
    r
}

#[cfg(test)]
pub(crate) mod testutil;

#[cfg(test)]
mod tests {
    use super::*;
    use testutil::*;
    use xml::parse;

    #[test]
    fn interface_map_assignment_is_stable() {
        let cfg = realistic_config();
        let m = InterfaceMap::assign(&cfg, None).expect("map");
        assert_eq!(m.wan.device, "vtnet0_vlan7");
        assert_eq!(
            m.mgmt,
            IfAssignment {
                key: "opt1".into(),
                device: "vtnet2".into()
            }
        );
        let keys: Vec<_> = m
            .vlans
            .iter()
            .map(|v| (v.iface.key.as_str(), v.iface.device.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![("opt2", "vtnet1_vlan20"), ("opt3", "vtnet1_vlan30")]
        );
        assert_eq!(m.key_for_network(&cfg, "LAN").as_deref(), Some("lan"));
        assert_eq!(m.key_for_network(&cfg, "Guest").as_deref(), Some("opt3"));
        assert_eq!(m.key_for_network(&cfg, "nope"), None);
        assert_eq!(m.protected_keys(&cfg), vec!["lan", "opt2", "opt3"]);

        // Removing VLAN 20 and adding VLAN 40 keeps opt3 for VLAN 30 and
        // reuses the free opt2.
        let mut c2 = cfg.clone();
        c2.vlans.remove(0);
        let mut v40 = c2.vlans[0].clone();
        v40.id = 40;
        v40.net.name = "Lab".into();
        c2.vlans.insert(0, v40);
        let m2 = InterfaceMap::assign(&c2, Some(&m)).expect("map2");
        let keys: Vec<_> = m2
            .vlans
            .iter()
            .map(|v| (v.tag, v.iface.key.as_str()))
            .collect();
        assert_eq!(keys, vec![(40, "opt2"), (30, "opt3")]);
        let back: InterfaceMap =
            serde_json::from_str(&serde_json::to_string(&m2).expect("s")).expect("d");
        assert_eq!(back, m2);
    }

    #[test]
    fn vlan_devices_are_created_before_the_first_interface_reconfigure() {
        let f = Fixture::new();
        let r = render_sections(&f.ctx()).expect("render");
        let lines: Vec<String> = r
            .reloads
            .iter()
            .map(ConfigctlAction::command_line)
            .collect();
        assert_eq!(lines[0], "configctl interface vlan configure");
        assert!(lines[1].starts_with("configctl interface reconfigure"));
        // Also without VLANs: the last one removed is destroyed.
        let mut f = Fixture::new();
        f.cfg.vlans.clear();
        f.map = InterfaceMap::assign(&f.cfg, None).expect("map");
        assert_eq!(reloads(&f.ctx())[0], vlan_configure());
    }

    #[test]
    fn interface_map_rejects_bad_vlans() {
        let mut cfg = realistic_config();
        cfg.vlans[1].id = 20;
        assert!(InterfaceMap::assign(&cfg, None).is_err());
        let mut cfg = realistic_config();
        cfg.vlans[0].id = 0;
        assert!(InterfaceMap::assign(&cfg, None).is_err());
        let mut cfg = realistic_config();
        cfg.wan.vlan = Some(5000);
        assert!(InterfaceMap::assign(&cfg, None).is_err());
    }

    #[test]
    fn stable_uuids() {
        let a = stable_uuid("alias", "vop_x");
        assert_eq!(a, stable_uuid("alias", "vop_x"));
        assert_ne!(a, stable_uuid("alias", "vop_y"));
        assert_eq!(
            uuid::Uuid::parse_str(&a).expect("uuid").get_version_num(),
            4
        );
    }

    #[test]
    fn full_render_produces_valid_apply() {
        let f = Fixture::new();
        let ctx = f.ctx();
        let r = render_sections(&ctx).expect("render");
        let apply = r.to_config_apply().expect("valid apply");
        let paths: Vec<_> = apply.sections.iter().map(|s| s.xpath.as_str()).collect();
        // Every section, including the routing sections and the Unbound
        // model, is contract-owned and applied, in dependency order.
        let all = [
            "interfaces/wan",
            "interfaces/lan",
            "interfaces/opt1",
            "interfaces/opt2",
            "interfaces/opt3",
            "vlans",
            "gateways",
            "ppps",
            "staticroutes",
            "dnsmasq",
            "OPNsense/unboundplus",
            "OPNsense/Firewall/Alias",
            "filter/rule",
            "nat/rule",
            "nat/outbound",
            "system/webgui",
            "system/ssh",
        ];
        assert_eq!(paths, all);
        assert!(r.extra.is_empty(), "nothing is left outside the contract");
        assert!(r.owned.iter().all(|s| is_owned_xpath(&s.xpath)));
        for s in r.owned.iter().chain(&r.extra) {
            xml::parse(&s.xml, false).unwrap_or_else(|e| panic!("{}: {e}", s.xpath));
        }
        let cmds: Vec<_> = r
            .reloads
            .iter()
            .map(ConfigctlAction::command_line)
            .collect();
        assert!(cmds.contains(&"configctl dnsmasq restart".to_owned()));
        assert!(cmds.contains(&"configctl interface reconfigure opt3".to_owned()));
        assert!(format!("{r:?}").contains("interfaces/wan"));
        assert!(r.get("vlans").is_some() && r.get("nope").is_none());
        // Bad rules are rejected before rendering.
        let mut bad = f.rules.clone();
        bad.filter[0].descr = "no prefix".into();
        assert!(render_sections(&RenderContext { rules: &bad, ..ctx }).is_err());
    }

    /// Cross-component contract: the fixture's rendered apply is the golden
    /// `guestd/src/testdata/rendered_apply.json`, which vop-guestd's
    /// `config_merge` tests merge into a real config.xml and must accept
    /// (live VM finding: guestd refused the Alias section with `<geoip>`).
    /// Regenerate with VOP_UPDATE_GOLDEN=1 and re-run the guestd tests.
    #[test]
    fn rendered_apply_matches_the_guestd_contract_golden() {
        let f = Fixture::new();
        let apply = render_sections(&f.ctx())
            .expect("render")
            .to_config_apply()
            .expect("apply");
        let actual = format!("{}\n", serde_json::to_string_pretty(&apply).expect("json"));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("guestd/src/testdata/rendered_apply.json");
        if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, &actual).expect("write golden");
            return;
        }
        let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "missing {}: {e} (run with VOP_UPDATE_GOLDEN=1)",
                path.display()
            )
        });
        assert_eq!(
            actual, expected,
            "rendered apply changed: regenerate the guestd contract golden (VOP_UPDATE_GOLDEN=1) and re-run the vop-guestd tests"
        );
    }

    #[test]
    fn isc_release_renders_dhcpd() {
        let f = Fixture::new();
        let caps = crate::compat::lookup("24.7").expect("24.7");
        let ctx = RenderContext {
            caps,
            dhcp: caps.dhcp_backend(None),
            ..f.ctx()
        };
        let r = render_sections(&ctx).expect("render");
        let paths: Vec<_> = r.owned.iter().map(|s| s.xpath.as_str()).collect();
        assert!(paths.contains(&"dhcpd") && paths.contains(&"dhcpdv6"));
        assert!(
            r.get("OPNsense/unboundplus")
                .is_some_and(|s| s.xml.contains("<regdhcp>1</regdhcp>"))
        );
        r.to_config_apply().expect("valid");
    }

    #[test]
    fn runtime_vlan_change_applies_dns_and_routing() {
        let f = Fixture::new();
        let applied = render_sections(&f.ctx()).expect("render");
        let fp = applied.extra_fingerprint();
        assert!(applied.unapplied_changes(&fp).is_empty());
        applied.to_config_apply_checked(&fp).expect("no gap");
        let back: ExtraFingerprint =
            serde_json::from_str(&serde_json::to_string(&fp).expect("s")).expect("d");
        assert_eq!(back, fp);

        // Adding a VLAN changes Unbound's active interfaces: the apply is
        // refused instead of silently leaving the resolver behind.
        let mut f2 = Fixture::new();
        let mut lab = f2.cfg.vlans[0].clone();
        lab.id = 40;
        lab.net.name = "Lab".into();
        lab.net.v4 = Some("192.168.40.0/24".parse().expect("n"));
        lab.net.gw4 = Some("192.168.40.1".parse().expect("a"));
        if let Some(d) = lab.net.dhcp4.as_mut() {
            d.pool_start = "192.168.40.100".parse().expect("a");
            d.pool_end = "192.168.40.199".parse().expect("a");
        }
        f2.cfg.vlans.push(lab);
        f2.map = InterfaceMap::assign(&f2.cfg, Some(&f.map)).expect("map");
        let r = render_sections(&RenderContext {
            previous_map: Some(&f.map),
            ..f2.ctx()
        })
        .expect("render");
        // The contract owns the resolver section: the change is applied
        // (Unbound's active interfaces gain the new VLAN key).
        let unbound = "OPNsense/unboundplus";
        assert!(r.unapplied_changes(&fp).is_empty());
        let apply = r.to_config_apply_checked(&fp).expect("applied");
        assert!(
            apply
                .sections
                .iter()
                .any(|s| s.xpath == unbound && s.xml.contains("opt4"))
        );
        // A fingerprint persisted before the contract owned the routing
        // and resolver paths does not block the apply either.
        let mut legacy = ExtraFingerprint::default();
        for p in ["gateways", "staticroutes", "ppps", unbound] {
            legacy.0.insert(p.into(), "00".into());
        }
        assert!(r.unapplied_changes(&legacy).is_empty());
        r.to_config_apply_checked(&legacy)
            .expect("legacy fingerprint");

        // Switching the WAN to PPPoE and back changes `ppps`; both
        // directions are applied, the way back with an empty `<ppps/>`.
        let mut pppoe = Fixture::new();
        pppoe.cfg.wan.mode4 = vop_domain::config::WanMode::Pppoe {
            user: "user@isp".into(),
            secret: vop_domain::SecretRef::new("wan-pppoe"),
            service: None,
        };
        pppoe.cfg.wan.custom_dhcp_options.clear();
        let on = render_sections(&pppoe.ctx())
            .expect("pppoe")
            .to_config_apply_checked(&fp)
            .expect("pppoe applied");
        assert!(
            on.sections
                .iter()
                .any(|s| s.xpath == "ppps" && s.xml.contains("<ppp>"))
        );
        let off = applied
            .to_config_apply_checked(
                &render_sections(&pppoe.ctx())
                    .expect("r")
                    .extra_fingerprint(),
            )
            .expect("off");
        assert!(
            off.sections
                .iter()
                .any(|s| s.xpath == "ppps" && s.xml.trim() == "<ppps/>")
        );
        // An unowned section that disappears also counts; an owned one in an
        // old fingerprint is ignored (it is applied through `owned`).
        let mut gone = fp.clone();
        gone.0.insert("system/notowned".into(), "00".into());
        gone.0.insert("vlans".into(), "00".into());
        assert_eq!(
            applied.unapplied_changes(&gone),
            vec!["system/notowned".to_owned()]
        );
        // A changed unowned section is reported.
        let mut changed = applied.clone();
        changed.extra.push(XmlSection {
            xpath: "system/notowned".into(),
            xml: "<notowned/>".into(),
        });
        assert_eq!(
            changed.unapplied_changes(&fp),
            vec!["system/notowned".to_owned()]
        );
        assert!(matches!(
            changed.to_config_apply_checked(&fp),
            Err(ApplyError::Unapplied(_))
        ));
        // Contract errors are still reported.
        let mut bad = applied.clone();
        bad.owned.push(XmlSection {
            xpath: "system/user".into(),
            xml: "<user/>".into(),
        });
        assert!(matches!(
            bad.to_config_apply_checked(&fp),
            Err(ApplyError::Contract(_))
        ));
    }

    #[test]
    fn alias_apply_section_has_only_the_aliases() {
        // guestd refuses Alias wrapper settings; the GeoIP URL stays operator data.
        let f = Fixture::new();
        let r = render_sections(&f.ctx()).expect("render");
        let alias = r.get("OPNsense/Firewall/Alias").expect("alias section");
        let el = parse(&alias.xml, false).expect("xml");
        assert_eq!(el.name, "Alias");
        assert!(el.path("geoip").is_none(), "{}", alias.xml);
        assert!(el.path("aliases").is_some());
        // The initial document still carries the GeoIP default.
        let fw = firewall::render(&f.ctx()).expect("fw");
        assert!(fw.aliases.children.iter().any(|c| c.name == "geoip"));
    }

    #[test]
    fn removed_vlan_yields_tombstone() {
        let f = Fixture::new();
        let mut f2 = Fixture::new();
        f2.cfg.vlans.remove(0);
        f2.map = InterfaceMap::assign(&f2.cfg, Some(&f.map)).expect("map");
        let r = render_sections(&RenderContext {
            previous_map: Some(&f.map),
            ..f2.ctx()
        })
        .expect("render");
        let t = r.get("interfaces/opt2").expect("tombstone");
        assert_eq!(t.xml, "<opt2/>");
        assert!(is_tombstone(t));
        assert!(!is_tombstone(r.get("interfaces/opt3").expect("opt3")));
        assert!(
            !r.reloads
                .iter()
                .any(|a| a.command_line() == "configctl interface reconfigure opt2")
        );
        let apply = r.to_config_apply().expect("valid");
        assert!(apply.sections.iter().any(is_tombstone));
        assert!(!r.get("vlans").expect("vlans").xml.contains("vtnet1_vlan20"));
    }

    #[test]
    fn push_classifies_by_contract_ownership() {
        let mut r = RenderedSections::default();
        r.push(XmlSection {
            xpath: "vlans".into(),
            xml: "<vlans/>".into(),
        });
        r.push(XmlSection {
            xpath: "system/notowned".into(),
            xml: "<notowned/>".into(),
        });
        assert_eq!(r.owned.len(), 1);
        assert_eq!(r.extra.len(), 1);
    }

    #[test]
    fn routing_reload_follows_owned_routes() {
        let f = Fixture::new();
        let r = render_sections(&f.ctx()).expect("render");
        let cmds: Vec<_> = r
            .reloads
            .iter()
            .map(ConfigctlAction::command_line)
            .collect();
        let routes = "configctl interface routes configure".to_owned();
        let i = cmds
            .iter()
            .position(|c| *c == routes)
            .expect("routing reload");
        assert_eq!(cmds[i + 1], "configctl filter reload");
    }

    #[test]
    fn route_to_adds_unmonitored_gateway() {
        let mut f = Fixture::new();
        let rt = vop_contracts::pfrules::RouteToRule {
            descr: "vop:prx:rt".into(),
            interface: "lan".into(),
            family: vop_contracts::pfrules::IpFamily::Inet6,
            proto: vop_contracts::pfrules::RuleProto::Tcp,
            source: vop_contracts::pfrules::RuleEndpoint::Any,
            destination: vop_contracts::pfrules::RuleEndpoint::Any,
            destination_port: vop_contracts::pfrules::PortSpec::Port { port: 443 },
            gateway_interface: "lo0".into(),
            gateway: "::1".parse().expect("a"),
        };
        let mut other = rt.clone();
        other.descr = "vop:prx:rt2".into();
        f.rules.route_to = vec![rt, other];
        let r = render_sections(&f.ctx()).expect("render");
        let gw = xml::parse(&r.get("gateways").expect("gateways").xml, false).expect("xml");
        let items: Vec<_> = gw
            .all("gateway_item")
            .filter(|g| g.text_at("name") == Some("VOP_RT_LO0_6"))
            .collect();
        assert_eq!(items.len(), 1, "one item per distinct next hop");
        assert_eq!(
            (
                items[0].text_at("interface"),
                items[0].text_at("gateway"),
                items[0].text_at("ipprotocol"),
                items[0].text_at("monitor_disable")
            ),
            (Some("lo0"), Some("::1"), Some("inet6"), Some("1"))
        );
        assert!(items[0].path("defaultgw").is_none());
    }

    #[test]
    fn interface_map_lookup_helpers() {
        let cfg = realistic_config();
        let m = InterfaceMap::assign(&cfg, None).expect("map");
        assert_eq!(m.device_for_network(&cfg, "LAN").as_deref(), Some("vtnet1"));
        assert_eq!(
            m.device_for_network(&cfg, "Guest").as_deref(),
            Some("vtnet1_vlan30")
        );
        assert_eq!(m.device_for_network(&cfg, "nope"), None);
        let pa: Vec<_> = m
            .protected_assignments(&cfg)
            .into_iter()
            .map(|(n, a)| (n, a.key.clone(), a.device.clone()))
            .collect();
        assert_eq!(
            pa[0],
            ("LAN".to_owned(), "lan".to_owned(), "vtnet1".to_owned())
        );
        assert_eq!(pa.len(), 3);
        assert_eq!(
            m.by_key("wan").map(|a| a.device.as_str()),
            Some("vtnet0_vlan7")
        );
        assert_eq!(m.by_key("opt1").map(|a| a.device.as_str()), Some("vtnet2"));
        assert_eq!(
            m.by_key("opt3").map(|a| a.device.as_str()),
            Some("vtnet1_vlan30")
        );
        assert!(m.by_key("opt9").is_none());
        assert_eq!(
            m.network_for_interface(&cfg, "opt3").as_deref(),
            Some("Guest")
        );
        assert_eq!(
            m.network_for_interface(&cfg, "vtnet1").as_deref(),
            Some("LAN")
        );
        assert_eq!(
            m.network_for_interface(&cfg, "vtnet1_vlan30").as_deref(),
            Some("Guest")
        );
        assert_eq!(m.network_for_interface(&cfg, "wan"), None);
        assert_eq!(m.network_for_interface(&cfg, "opt1"), None);
    }
}
