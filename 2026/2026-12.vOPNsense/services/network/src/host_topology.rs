//! Requirements: NET-001, NET-002, NET-008, NET-010, FAIL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4221fe32-7202-48e9-8748-9a492e43d5ad
//!
//! Normal-operation host topology (design 12.1): systemd-networkd files
//! prefixed `90-vopnsense-` for `br-wan` and `br-lan` (VLAN filtering,
//! every VLAN tagged on both trunk ports, PVID 1 untagged only when the
//! untagged LAN is enabled), the physical NIC and VM tap attachments, and
//! the NetworkManager unmanaged drop-in.
//!
//! Every vOPNsense link has `ConfigureWithoutCarrier=yes`,
//! `LinkLocalAddressing=no`, `IPv6AcceptRA=no` and no DHCP: in normal
//! operation the host has no address on the bridges and does not route
//! between them (FAIL-003). The bridge itself is not a member of any VLAN
//! (`DefaultPVID=none`), so the host cannot see LAN traffic.
//!
//! Physical ports are always matched by their stable identity (`Path=`
//! from the PCI path and `PermanentMACAddress=`); rendering without a known
//! identity fails, so a replaced or renamed NIC is never silently attached
//! (NET-002).

use crate::error::{NetworkError, Result};
use crate::files::RenderedFile;
use crate::model::{BR_LAN, BR_WAN, FILE_PREFIX, HostNics, NETWORKD_DIR, TAP_LAN, TAP_WAN};
use crate::networkd::UnitFile;
use crate::nm::render_nm_unmanaged;
use crate::vlan::{add_bridge_vlans, check_vid, vlan_ids};
use std::path::PathBuf;
use vop_contracts::privileged::{HostLanClient, HostTopologySpec};
use vop_domain::config::DesiredConfig;
use vop_domain::network::{MacAddr, NicIdentity, NicKind};

/// How a physical port is matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NicMatch {
    /// Current kernel name.
    pub name: String,
    /// Permanent MAC (stable identity), when known.
    pub perm_mac: Option<MacAddr>,
    /// PCI path `dddd:bb:dd.f`, when known.
    pub pci_path: Option<String>,
}

impl NicMatch {
    fn from_identity(name: &str, id: &NicIdentity) -> Result<Self> {
        if !id.pci_path_well_formed() {
            return Err(NetworkError::invalid(
                "pci_path",
                format!("{:?} is not a PCI path", id.pci_path),
            ));
        }
        Ok(NicMatch {
            name: name.to_owned(),
            perm_mac: Some(id.perm_mac),
            pci_path: Some(id.pci_path.clone()),
        })
    }

    /// The stable identity, when both parts are known (role NICs are
    /// always wired Ethernet, NET-001).
    pub fn identity(&self) -> Option<NicIdentity> {
        Some(NicIdentity {
            pci_path: self.pci_path.clone()?,
            perm_mac: self.perm_mac?,
            name: self.name.clone(),
            kind: NicKind::Ethernet,
        })
    }

    /// `[Match]` by stable identity. A port without a known identity is
    /// refused rather than matched by name (NET-002: no substitution).
    fn add_match(&self, u: &mut UnitFile) -> Result<()> {
        let (Some(mac), Some(pci)) = (&self.perm_mac, &self.pci_path) else {
            return Err(NetworkError::invalid(
                "interfaces",
                format!(
                    "{}: stable identity (PCI path and permanent MAC) unknown; refusing a name-only match",
                    self.name
                ),
            ));
        };
        u.section("Match")
            .set("PermanentMACAddress", mac.to_string())
            .set("Path", format!("pci-{pci}"));
        Ok(())
    }
}

/// The host topology to render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostTopology {
    /// Physical WAN port.
    pub wan: NicMatch,
    /// Physical LAN port (VLAN trunk).
    pub lan: NicMatch,
    /// VLAN IDs tagged on the LAN trunk.
    pub vlan_ids: Vec<u16>,
    /// Untagged LAN enabled (PVID 1 untagged on the trunk ports).
    pub lan_untagged: bool,
    /// Optional runtime-only client managed separately from networkd.
    pub host_client: Option<HostLanClient>,
}

/// The rendered topology files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopologyFiles {
    /// systemd-networkd files (install under `/etc/systemd/network`).
    pub networkd: Vec<RenderedFile>,
    /// NetworkManager drop-in.
    pub nm: RenderedFile,
}

impl TopologyFiles {
    /// Every file (networkd first).
    pub fn all(&self) -> Vec<RenderedFile> {
        let mut v = self.networkd.clone();
        v.push(self.nm.clone());
        v
    }

    /// Install paths of every file (used by restore, NET-010).
    pub fn install_paths(&self) -> Vec<PathBuf> {
        self.all()
            .into_iter()
            .filter_map(|f| f.install_path)
            .collect()
    }
}

/// A networkd file named `90-vopnsense-<stem>` in the `networkd/` bundle
/// directory.
pub(crate) fn networkd_file(stem: &str, unit: &UnitFile) -> Result<RenderedFile> {
    let name = format!("{FILE_PREFIX}{stem}");
    Ok(RenderedFile::new(
        format!("networkd/{name}"),
        Some(PathBuf::from(format!("{NETWORKD_DIR}/{name}"))),
        0o644,
        unit.render()?,
    ))
}

/// `[Network]` settings shared by every vOPNsense link in normal
/// operation: no addresses, no RA, no DHCP, configured without carrier.
fn isolated_network(u: &mut UnitFile, bridge: Option<&str>) {
    u.section("Link").set("RequiredForOnline", "no");
    let s = u.section("Network");
    if let Some(b) = bridge {
        s.set("Bridge", b);
    }
    s.set("DHCP", "no")
        .set("LinkLocalAddressing", "no")
        .set("IPv6AcceptRA", "no")
        .set("IPv6SendRA", "no")
        .set("LLDP", "no")
        .set("EmitLLDP", "no")
        .set("ConfigureWithoutCarrier", "yes");
}

impl HostTopology {
    /// Topology from the privileged contract spec. The spec must carry the
    /// stable identities of both role NICs (`wan_identity`,
    /// `lan_identity`, filled by [`HostTopology::to_spec`]): a
    /// name-matched port file would attach whatever NIC later takes that
    /// name (NET-002, design 12.5), so ports are always matched by PCI path
    /// and permanent MAC.
    pub fn from_spec(spec: &HostTopologySpec) -> Result<Self> {
        if spec.host_client.is_some() {
            vop_contracts::privileged::PrivOp::ApplyHostTopology { spec: spec.clone() }
                .validate()
                .map_err(|e| NetworkError::invalid("lan.host_ipv4", e.to_string()))?;
        }
        let nics = HostNics::new(spec.wan_nic.clone(), spec.lan_nic.clone())?;
        let missing = |role: &str| {
            NetworkError::invalid(
                "interfaces",
                format!(
                    "{role}: the spec carries no stable NIC identity; refusing a name-only match"
                ),
            )
        };
        let wan_id = spec.wan_identity.as_ref().ok_or_else(|| missing("wan"))?;
        let lan_id = spec.lan_identity.as_ref().ok_or_else(|| missing("lan"))?;
        if wan_id.same_device(lan_id) {
            return Err(NetworkError::invalid(
                "interfaces",
                "WAN and LAN identities refer to the same NIC",
            ));
        }
        let mut ids = spec.vlan_ids.clone();
        ids.sort_unstable();
        ids.dedup();
        ids.iter().try_for_each(|v| check_vid(*v))?;
        Ok(HostTopology {
            wan: NicMatch::from_identity(&nics.wan, wan_id)?,
            lan: NicMatch::from_identity(&nics.lan, lan_id)?,
            vlan_ids: ids,
            lan_untagged: spec.lan_untagged,
            host_client: spec.host_client,
        })
    }

    /// Topology from the desired configuration, with the current kernel
    /// names (`nics`, normally from [`crate::validate::resolve_roles`]).
    /// Ports are matched by their persisted stable identity.
    pub fn from_config(cfg: &DesiredConfig, nics: &HostNics) -> Result<Self> {
        let wan = cfg
            .interfaces
            .wan
            .as_ref()
            .ok_or(NetworkError::MissingRole("wan"))?;
        let lan = cfg
            .interfaces
            .lan
            .as_ref()
            .ok_or(NetworkError::MissingRole("lan"))?;
        let ids = vlan_ids(cfg);
        ids.iter().try_for_each(|v| check_vid(*v))?;
        let host_client = if let Some(address) = cfg.lan.host_ipv4 {
            let (net, gateway) = cfg
                .lan
                .untagged
                .as_ref()
                .and_then(|n| n.v4.zip(n.gw4))
                .ok_or_else(|| {
                    NetworkError::invalid(
                        "lan.host_ipv4",
                        "missing untagged LAN IPv4 subnet or gateway",
                    )
                })?;
            vop_domain::validation::validate_host_lan_ipv4(net, address, gateway)
                .map_err(|e| NetworkError::invalid("lan.host_ipv4", e))?;
            Some(HostLanClient {
                address,
                gateway,
                prefix_len: net.prefix_len(),
            })
        } else {
            None
        };
        Ok(HostTopology {
            wan: NicMatch::from_identity(&nics.wan, wan)?,
            lan: NicMatch::from_identity(&nics.lan, lan)?,
            vlan_ids: ids,
            lan_untagged: cfg.lan.untagged.is_some(),
            host_client,
        })
    }

    /// The privileged-operation spec for this topology, with the stable
    /// NIC identities (the helper verifies them against the live NICs and
    /// matches the port files by them).
    pub fn to_spec(&self, wan_mac: Option<MacAddr>) -> HostTopologySpec {
        HostTopologySpec {
            wan_nic: self.wan.name.clone(),
            lan_nic: self.lan.name.clone(),
            vlan_ids: self.vlan_ids.clone(),
            lan_untagged: self.lan_untagged,
            host_client: self.host_client,
            wan_mac,
            wan_identity: self.wan.identity(),
            lan_identity: self.lan.identity(),
        }
    }

    /// Validated host NIC names.
    pub fn nics(&self) -> Result<HostNics> {
        HostNics::new(self.wan.name.clone(), self.lan.name.clone())
    }

    /// Renders the networkd files and the NetworkManager drop-in.
    pub fn render(&self) -> Result<TopologyFiles> {
        let nics = self.nics()?;
        let mut files = Vec::new();

        let mut u = UnitFile::new("WAN bridge: physical WAN NIC <-> VM vtnet0 only (design 12.1).");
        u.section("NetDev")
            .set("Name", BR_WAN)
            .set("Kind", "bridge");
        u.section("Bridge").set("STP", "no");
        files.push(networkd_file("br-wan.netdev", &u)?);

        let mut u = UnitFile::new("WAN bridge: no host address, no RA, no DHCP (FAIL-003).");
        u.section("Match").set("Name", BR_WAN);
        isolated_network(&mut u, None);
        files.push(networkd_file("br-wan.network", &u)?);

        let mut u = UnitFile::new(
            "LAN bridge: VLAN-aware trunk; the bridge itself is in no VLAN (design 12.1).",
        );
        u.section("NetDev")
            .set("Name", BR_LAN)
            .set("Kind", "bridge");
        u.section("Bridge")
            .set("STP", "no")
            .set("VLANFiltering", "yes")
            .set("DefaultPVID", "none");
        files.push(networkd_file("br-lan.netdev", &u)?);

        let mut u = UnitFile::new("LAN bridge: no host address, no RA, no DHCP (FAIL-003).");
        u.section("Match").set("Name", BR_LAN);
        isolated_network(&mut u, None);
        files.push(networkd_file("br-lan.network", &u)?);

        let mut u = UnitFile::new(format!(
            "Physical WAN port ({}) attached to br-wan.",
            self.wan.name
        ));
        self.wan.add_match(&mut u)?;
        isolated_network(&mut u, Some(BR_WAN));
        files.push(networkd_file("wan-port.network", &u)?);

        let mut u = UnitFile::new(format!(
            "Physical LAN port ({}) attached to br-lan as a VLAN trunk.",
            self.lan.name
        ));
        self.lan.add_match(&mut u)?;
        isolated_network(&mut u, Some(BR_LAN));
        add_bridge_vlans(&mut u, &self.vlan_ids, self.lan_untagged)?;
        files.push(networkd_file("lan-port.network", &u)?);

        let mut u = UnitFile::new("VM WAN tap (guest vtnet0) attached to br-wan.");
        u.section("Match").set("Name", TAP_WAN);
        isolated_network(&mut u, Some(BR_WAN));
        files.push(networkd_file("vm-wan.network", &u)?);

        let mut u = UnitFile::new(
            "VM LAN tap (guest vtnet1) attached to br-lan with the same VLANs as the trunk.",
        );
        u.section("Match").set("Name", TAP_LAN);
        isolated_network(&mut u, Some(BR_LAN));
        add_bridge_vlans(&mut u, &self.vlan_ids, self.lan_untagged)?;
        files.push(networkd_file("vm-lan.network", &u)?);

        Ok(TopologyFiles {
            networkd: files,
            nm: render_nm_unmanaged(&nics),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::dual_stack;

    fn parse(files: &TopologyFiles, name: &str) -> UnitFile {
        let f = files
            .networkd
            .iter()
            .find(|f| f.file_name() == name)
            .expect(name);
        UnitFile::parse(&f.content).expect("parse")
    }

    #[test]
    fn ubuntu_lan_client_round_trips_without_persistent_veth_configuration() {
        let mut cfg = dual_stack();
        let nics = HostNics::from_config(&cfg).expect("NICs");
        let original = HostTopology::from_config(&cfg, &nics).expect("original");
        assert!(original.host_client.is_none());
        let address = "192.168.1.2".parse().expect("address");
        cfg.lan.host_ipv4 = Some(address);
        let topo = HostTopology::from_config(&cfg, &nics).expect("topology");
        let mut spec = topo.to_spec(cfg.wan.mac);
        assert_eq!(
            spec.host_client,
            Some(HostLanClient {
                address,
                gateway: "192.168.1.1".parse().expect("gateway"),
                prefix_len: 24,
            })
        );
        assert_eq!(HostTopology::from_spec(&spec).expect("spec"), topo);
        assert_eq!(
            topo.render().expect("render"),
            original.render().expect("render")
        );
        spec.lan_untagged = false;
        assert!(HostTopology::from_spec(&spec).is_err());
        cfg.lan.untagged.as_mut().expect("LAN").gw4 = Some(address);
        assert!(HostTopology::from_config(&cfg, &nics).is_err());
        cfg.lan.untagged = None;
        assert!(HostTopology::from_config(&cfg, &nics).is_err());
    }

    #[test]
    fn semantic_checks() {
        let cfg = dual_stack();
        let nics = HostNics::from_config(&cfg).expect("nics");
        let t = HostTopology::from_config(&cfg, &nics).expect("topology");
        let files = t.render().expect("render");
        assert_eq!(files.networkd.len(), 8);
        for f in &files.networkd {
            assert!(f.file_name().starts_with("90-vopnsense-"), "{}", f.rel_path);
            let u = UnitFile::parse(&f.content).expect("parse");
            if f.file_name().ends_with(".network") {
                assert_eq!(u.get("Network", "LinkLocalAddressing"), Some("no"));
                assert_eq!(u.get("Network", "IPv6AcceptRA"), Some("no"));
                assert_eq!(u.get("Network", "DHCP"), Some("no"));
                assert_eq!(u.get("Network", "ConfigureWithoutCarrier"), Some("yes"));
                assert!(u.get("Network", "Address").is_none());
            }
        }
        let br = parse(&files, "90-vopnsense-br-lan.netdev");
        assert_eq!(br.get("Bridge", "VLANFiltering"), Some("yes"));
        assert_eq!(br.get("Bridge", "DefaultPVID"), Some("none"));
        for port in [
            "90-vopnsense-lan-port.network",
            "90-vopnsense-vm-lan.network",
        ] {
            let u = parse(&files, port);
            assert_eq!(u.get("Network", "Bridge"), Some("br-lan"));
            assert_eq!(u.get_all("BridgeVLAN", "VLAN"), vec!["20", "30", "1"]);
            assert_eq!(u.get("BridgeVLAN", "PVID"), Some("1"));
        }
        let wp = parse(&files, "90-vopnsense-wan-port.network");
        assert_eq!(
            wp.get("Match", "PermanentMACAddress"),
            Some("00:11:22:33:44:01")
        );
        assert_eq!(wp.get("Match", "Path"), Some("pci-0000:01:00.0"));
        assert_eq!(wp.get("Network", "Bridge"), Some("br-wan"));
        assert!(wp.sections_named("BridgeVLAN").is_empty());
        assert!(files.install_paths().iter().all(|p| p.starts_with("/etc")));
        assert_eq!(files.all().len(), 9);
        // Idempotent rendering (NET-010).
        assert_eq!(t.render().expect("again"), files);
    }

    #[test]
    fn untagged_disabled_and_spec() {
        let mut cfg = dual_stack();
        cfg.lan.untagged = None;
        let nics = HostNics::from_config(&cfg).expect("nics");
        let t = HostTopology::from_config(&cfg, &nics).expect("topology");
        let files = t.render().expect("render");
        let u = parse(&files, "90-vopnsense-lan-port.network");
        assert!(u.get("BridgeVLAN", "PVID").is_none());
        let spec = t.to_spec(Some("02:00:00:00:00:01".parse().expect("mac")));
        assert!(!spec.lan_untagged);
        assert_eq!(spec.vlan_ids, vec![20, 30]);
        let (wid, lid) = (
            cfg.interfaces.wan.clone().expect("w"),
            cfg.interfaces.lan.clone().expect("l"),
        );
        assert_eq!(
            spec.wan_identity.as_ref().map(NicIdentity::stable_id),
            Some(wid.stable_id())
        );
        assert_eq!(
            spec.lan_identity
                .as_ref()
                .map(|i| (i.perm_mac, i.name.as_str())),
            Some((lid.perm_mac, nics.lan.as_str()))
        );
        let op = vop_contracts::privileged::PrivOp::ApplyHostTopology { spec: spec.clone() };
        op.validate().expect("the helper accepts the identities");
        let from = HostTopology::from_spec(&spec).expect("from spec");
        assert_eq!(
            from, t,
            "the spec with identities reproduces the config topology"
        );
        let f2 = from.render().expect("render");
        let u = parse(&f2, "90-vopnsense-lan-port.network");
        // Never matched by kernel name alone (NET-002).
        assert_eq!(u.get("Match", "Name"), None);
        assert_eq!(
            u.get("Match", "PermanentMACAddress"),
            Some(lid.perm_mac.to_string().as_str())
        );
        let bad = HostTopologySpec {
            vlan_ids: vec![0],
            ..spec.clone()
        };
        assert!(HostTopology::from_spec(&bad).is_err());
        let same = HostTopologySpec {
            lan_identity: spec.wan_identity.clone(),
            ..spec.clone()
        };
        assert!(HostTopology::from_spec(&same).is_err(), "same device twice");
        let mut bad_id = lid.clone();
        bad_id.pci_path = "nope".into();
        assert!(
            HostTopology::from_spec(&HostTopologySpec {
                lan_identity: Some(bad_id),
                ..spec.clone()
            })
            .is_err()
        );
        assert!(
            HostTopology::from_spec(&HostTopologySpec {
                wan_identity: None,
                ..spec.clone()
            })
            .is_err(),
            "no name-only match"
        );
        assert!(
            HostTopology::from_spec(&HostTopologySpec {
                lan_identity: None,
                ..spec.clone()
            })
            .is_err()
        );
        let bad = HostTopologySpec {
            lan_nic: "enp1s0".into(),
            ..spec
        };
        assert!(HostTopology::from_spec(&bad).is_err());
        // Without a known identity the spec carries none.
        let mut anon = t.clone();
        anon.wan.pci_path = None;
        assert!(anon.to_spec(None).wan_identity.is_none());
    }

    #[test]
    fn errors() {
        let mut cfg = dual_stack();
        let nics = HostNics::from_config(&cfg).expect("nics");
        if let Some(w) = cfg.interfaces.wan.as_mut() {
            w.pci_path = "bogus".into();
        }
        assert!(HostTopology::from_config(&cfg, &nics).is_err());
        cfg.interfaces.wan = None;
        assert!(HostTopology::from_config(&cfg, &nics).is_err());
        let mut cfg = dual_stack();
        cfg.interfaces.lan = None;
        assert!(HostTopology::from_config(&cfg, &nics).is_err());
        let mut cfg = dual_stack();
        cfg.vlans[0].id = 5000;
        assert!(HostTopology::from_config(&cfg, &nics).is_err());
        let mut t = HostTopology::from_config(&dual_stack(), &nics).expect("t");
        t.vlan_ids.push(1);
        assert!(t.render().is_err());
        t.wan.name = "x y".into();
        assert!(t.render().is_err());
        // A port without identity is never rendered as a name match.
        let mut t = HostTopology::from_config(&dual_stack(), &nics).expect("t");
        t.lan.perm_mac = None;
        assert!(t.render().is_err());
    }
}
