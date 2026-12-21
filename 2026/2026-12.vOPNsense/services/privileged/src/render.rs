//! Requirements: NET-001, NET-002, NET-010, FAIL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f3c035-3071-4614-a74d-6ff79fa93328
//!
//! Pure renderers for `ApplyHostTopology` (design 12.1): the
//! systemd-networkd `.netdev`/`.network` files of the bridges prefixed
//! `90-vopnsense-`, the bridge-port files of the two physical NICs
//! prefixed `00-vopnsense-port-`, the files of the two VM taps
//! (`90-vopnsense-vm-{wan,lan}.network`), and the NetworkManager drop-in
//! that marks the selected NICs, the bridges and the taps unmanaged. The bridges carry no host addresses (`LinkLocalAddressing=no`,
//! `IPv6AcceptRA=no`, no DHCP) and come up without carrier; `br-lan` is
//! VLAN-aware with every configured VLAN tagged on the LAN port *and* on the
//! VM LAN tap, and PVID 1 untagged only when the untagged LAN is enabled.
//! libvirt creates the taps and enslaves them without any VLAN: each bridge
//! port needs its own `[BridgeVLAN]` list, or the bridge drops the VLANs
//! between the NIC and the VM.
//!
//! systemd-networkd applies only the *first* `.network` file (sorted by
//! file name across `/etc`, `/run` and `/lib/systemd/network`) whose
//! `[Match]` fits a link. netplan generates
//! `/run/systemd/network/10-netplan-<id>.network` for the NICs it manages,
//! which would win over a `90-` port file and keep the NIC out of the
//! bridge. The port files therefore use the `00-vopnsense-port-` prefix
//! (deviation from the plain `90-vopnsense-` naming of design 12.1, see
//! README), and `ApplyHostTopology` verifies the result with `ip -j link`.
//! The fail-open fallback adds drop-ins to the bridge files
//! ([`bridge_dropin_dir`]) instead of competing `.network` files.

use vop_contracts::names::{HOST_CLIENT, HOST_CLIENT_PEER, TAP_LAN, TAP_WAN};
use vop_contracts::privileged::HostTopologySpec;
use vop_domain::network::NicIdentity;

/// Prefix of the vOPNsense bridge networkd files.
pub const NETWORKD_PREFIX: &str = "90-vopnsense-";
/// Prefix of the bridge-port files of the physical NICs (sorts before
/// netplan's `10-netplan-*`); the contract constant the controller's
/// draft validation compares host files with.
pub const PORT_PREFIX: &str = vop_contracts::privileged::NETWORKD_PORT_PREFIX;
/// Name of the fail-open drop-in inside a bridge drop-in directory.
pub const FALLBACK_DROPIN_NAME: &str = "50-vopnsense-fallback.conf";
/// The two bridges.
pub const BRIDGES: [&str; 2] = ["br-wan", "br-lan"];
/// The forwarding taps of the VM (WAN, LAN), created by libvirt.
pub const VM_TAPS: [&str; 2] = [TAP_WAN, TAP_LAN];

/// Name of the topology `.network` file of `bridge`.
pub fn bridge_network_file(bridge: &str) -> String {
    format!("{NETWORKD_PREFIX}{bridge}.network")
}

/// Name of the drop-in directory of the topology `.network` file of
/// `bridge` (`90-vopnsense-br-wan.network.d`).
pub fn bridge_dropin_dir(bridge: &str) -> String {
    format!("{}.d", bridge_network_file(bridge))
}
/// NetworkManager drop-in owned by vOPNsense.
pub const NM_UNMANAGED_FILE: &str = "90-vopnsense-unmanaged.conf";

/// One rendered file: name (inside its directory) and content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedFile {
    /// File name.
    pub name: String,
    /// Content.
    pub content: String,
}

const HEADER: &str = "# Managed by vOPNsense (vopnsense-privileged). Do not edit.\n";

fn file(name: String, body: String) -> RenderedFile {
    RenderedFile {
        name,
        content: format!("{HEADER}{body}"),
    }
}

const BRIDGE_NETWORK_COMMON: &str = "[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nDHCP=no\nConfigureWithoutCarrier=yes\n\n[Link]\nRequiredForOnline=no\n";

/// `[Match]` of a port file: the kernel name and, when the spec carries the
/// stable identity, also `Path=pci-<path>` and `PermanentMACAddress=`
/// (networkd requires every condition, so a renamed or replaced NIC is
/// never attached, NET-002).
fn port_match(nic: &str, id: Option<&NicIdentity>) -> String {
    let mut m = format!("[Match]\nName={nic}\n");
    if let Some(id) = id {
        m.push_str(&format!(
            "Path=pci-{}\nPermanentMACAddress={}\n",
            id.pci_path, id.perm_mac
        ));
    }
    m
}

/// Settings of a bridge port after its `[Match]` section: enslaved to
/// `bridge`, no host addressing, up without carrier.
fn port_body(bridge: &str) -> String {
    format!(
        "\n[Network]\nBridge={bridge}\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nConfigureWithoutCarrier=yes\n\n[Link]\nRequiredForOnline=no\n"
    )
}

/// The `[BridgeVLAN]` sections of a `br-lan` port: the same for the
/// physical LAN port and the VM LAN tap (design 12.1).
fn lan_port_vlans(spec: &HostTopologySpec) -> String {
    let mut vids = spec.vlan_ids.clone();
    vids.sort_unstable();
    vids.dedup();
    let mut out = String::new();
    for v in vids {
        out.push_str(&format!("\n[BridgeVLAN]\nVLAN={v}\n"));
    }
    if spec.lan_untagged {
        out.push_str("\n[BridgeVLAN]\nPVID=1\nEgressUntagged=1\n");
    }
    out
}

/// Renders the networkd files for `spec`, sorted by name.
pub fn networkd_files(spec: &HostTopologySpec) -> Vec<RenderedFile> {
    let mut out = vec![
        file(
            format!("{NETWORKD_PREFIX}br-wan.netdev"),
            "[NetDev]\nName=br-wan\nKind=bridge\n\n[Bridge]\nSTP=no\n".into(),
        ),
        file(
            format!("{NETWORKD_PREFIX}br-lan.netdev"),
            format!(
                "[NetDev]\nName=br-lan\nKind=bridge\n\n[Bridge]\nSTP=no\nVLANFiltering=yes\nDefaultPVID={}\n",
                if spec.lan_untagged { "1" } else { "none" }
            ),
        ),
        file(
            bridge_network_file("br-wan"),
            format!("[Match]\nName=br-wan\n\n{BRIDGE_NETWORK_COMMON}"),
        ),
        file(
            bridge_network_file("br-lan"),
            format!("[Match]\nName=br-lan\n\n{BRIDGE_NETWORK_COMMON}"),
        ),
        file(
            format!("{PORT_PREFIX}{}.network", spec.wan_nic),
            format!(
                "{}{}",
                port_match(&spec.wan_nic, spec.wan_identity.as_ref()),
                port_body("br-wan")
            ),
        ),
        file(
            format!("{PORT_PREFIX}{}.network", spec.lan_nic),
            format!(
                "{}{}{}",
                port_match(&spec.lan_nic, spec.lan_identity.as_ref()),
                port_body("br-lan"),
                lan_port_vlans(spec)
            ),
        ),
        file(
            format!("{NETWORKD_PREFIX}vm-wan.network"),
            format!("[Match]\nName={TAP_WAN}\n{}", port_body("br-wan")),
        ),
        file(
            format!("{NETWORKD_PREFIX}vm-lan.network"),
            format!(
                "[Match]\nName={TAP_LAN}\n{}{}",
                port_body("br-lan"),
                lan_port_vlans(spec)
            ),
        ),
    ];
    if spec.host_client.is_some() {
        // Created only after guard release. Neither network manager may
        // add addresses, IPv6 routes or DHCP to either end of the pair.
        out.push(file(
            format!("{PORT_PREFIX}host-client.network"),
            format!("[Match]\nName={HOST_CLIENT} {HOST_CLIENT_PEER}\nKind=veth\n\n[Link]\nUnmanaged=yes\n"),
        ));
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Renders the NetworkManager drop-in (selected NICs, bridges and VM taps only).
///
/// The list is *appended* (`unmanaged-devices+=`), as `vop_network::nm`
/// renders it: `/etc/NetworkManager/conf.d` is read after
/// `/usr/lib/NetworkManager/conf.d` and `/run/NetworkManager/conf.d`, so a
/// plain assignment would replace the host's own unmanaged list (Ubuntu's
/// `10-globally-managed-devices.conf`, netplan's
/// `/run/NetworkManager/conf.d/netplan.conf` for networkd-rendered NICs)
/// and could make NetworkManager take over the administration NIC.
pub fn nm_unmanaged(spec: &HostTopologySpec) -> RenderedFile {
    let client = if spec.host_client.is_some() {
        format!(";interface-name:{HOST_CLIENT};interface-name:{HOST_CLIENT_PEER}")
    } else {
        String::new()
    };
    file(
        NM_UNMANAGED_FILE.into(),
        format!(
            "[keyfile]\nunmanaged-devices+=interface-name:{};interface-name:{};interface-name:br-wan;interface-name:br-lan;interface-name:{TAP_WAN};interface-name:{TAP_LAN}{client}\n",
            spec.wan_nic, spec.lan_nic
        ),
    )
}

/// True for a networkd file name owned by vOPNsense (bridge, port or
/// fallback files; not drop-in directories).
pub fn is_vopnsense_networkd_file(name: &str) -> bool {
    (name.starts_with(NETWORKD_PREFIX) || name.starts_with(PORT_PREFIX))
        && (name.ends_with(".network") || name.ends_with(".netdev") || name.ends_with(".link"))
}

/// True for a drop-in directory of a vOPNsense bridge file.
pub fn is_vopnsense_dropin_dir(name: &str) -> bool {
    BRIDGES.iter().any(|b| bridge_dropin_dir(b) == name)
}

/// The `Name=` values of the `[Match]` section of a `.network` file.
pub fn match_names(text: &str) -> Vec<String> {
    parse_ini(text)
        .into_iter()
        .filter(|(s, k, _)| s == "Match" && k == "Name")
        .flat_map(|(_, _, v)| v.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .collect()
}

/// Shell-style glob match (`*`, `?`) as used by networkd `[Match] Name=`.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    fn rec(p: &[u8], n: &[u8]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some(b'*'), _) => rec(&p[1..], n) || (!n.is_empty() && rec(p, &n[1..])),
            (Some(b'?'), Some(_)) => rec(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => rec(&p[1..], &n[1..]),
            _ => false,
        }
    }
    rec(pattern.as_bytes(), name.as_bytes())
}

/// networkd's first-match rule: the name of the first `.network` file of
/// `files` (`(file name, content)`, any order) whose `[Match] Name=`
/// patterns match `link`. Files without `Name=` are ignored (they match
/// by other properties this helper cannot evaluate).
pub fn first_match<'a>(files: &'a [(String, String)], link: &str) -> Option<&'a str> {
    let mut sorted: Vec<&(String, String)> = files
        .iter()
        .filter(|(n, _)| n.ends_with(".network"))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    sorted
        .into_iter()
        .find(|(_, c)| match_names(c).iter().any(|p| glob_match(p, link)))
        .map(|(n, _)| n.as_str())
}

/// For each `.network` file of `candidates`, checks that it is the first
/// match ([`first_match`]) for every link it names when installed next to
/// `existing`; returns `(candidate, link, winner)` for the first conflict.
pub fn shadowed(
    existing: &[(String, String)],
    candidates: &[(String, String)],
) -> Option<(String, String, String)> {
    let mut all: Vec<(String, String)> = existing
        .iter()
        .filter(|(n, _)| !candidates.iter().any(|(c, _)| c == n))
        .cloned()
        .collect();
    all.extend(candidates.iter().cloned());
    for (name, content) in candidates.iter().filter(|(n, _)| n.ends_with(".network")) {
        for link in match_names(content) {
            match first_match(&all, &link) {
                Some(w) if w != name => return Some((name.clone(), link, w.to_owned())),
                _ => {}
            }
        }
    }
    None
}

/// Parses an INI-style systemd/NetworkManager file into
/// `(section, key, value)` triples (comments and blank lines skipped).
/// Used to verify rendered output semantically.
pub fn parse_ini(text: &str) -> Vec<(String, String, String)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_owned();
        } else if let Some((k, v)) = l.split_once('=') {
            out.push((section.clone(), k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> HostTopologySpec {
        HostTopologySpec {
            wan_nic: "enp1s0".into(),
            lan_nic: "enp2s0".into(),
            vlan_ids: vec![30, 20, 20],
            lan_untagged: true,
            host_client: None,
            wan_mac: None,
            wan_identity: None,
            lan_identity: None,
        }
    }

    fn has(f: &RenderedFile, s: &str, k: &str, v: &str) -> bool {
        parse_ini(&f.content)
            .iter()
            .any(|(a, b, c)| a == s && b == k && c == v)
    }

    #[test]
    fn host_client_is_runtime_only_and_wifi_stays_managed() {
        let mut s = spec();
        assert!(!nm_unmanaged(&s).content.contains(HOST_CLIENT));
        s.host_client = Some(vop_contracts::privileged::HostLanClient {
            address: "10.10.10.2".parse().expect("host"),
            gateway: "10.10.10.1".parse().expect("gateway"),
            prefix_len: 24,
        });
        let files = networkd_files(&s);
        assert_eq!(files.len(), 9);
        let f = files
            .iter()
            .find(|f| f.content.contains(HOST_CLIENT))
            .expect("unmanaged pair");
        assert!(has(f, "Match", "Name", "vop-host vop-host-lan"));
        assert!(has(f, "Link", "Unmanaged", "yes"));
        let nm = nm_unmanaged(&s);
        assert!(
            nm.content
                .ends_with("interface-name:vop-host;interface-name:vop-host-lan\n")
        );
        assert!(!nm.content.contains("wifi"));
    }

    #[test]
    fn semantic() {
        let files = networkd_files(&spec());
        assert_eq!(files.len(), 8);
        assert!(files.iter().all(|f| is_vopnsense_networkd_file(&f.name)));
        let get = |n: &str| files.iter().find(|f| f.name == n).cloned().expect("file");
        let brl = get("90-vopnsense-br-lan.netdev");
        assert!(has(&brl, "Bridge", "VLANFiltering", "yes"));
        assert!(has(&brl, "Bridge", "DefaultPVID", "1"));
        for b in ["90-vopnsense-br-wan.network", "90-vopnsense-br-lan.network"] {
            let f = get(b);
            assert!(has(&f, "Network", "LinkLocalAddressing", "no"));
            assert!(has(&f, "Network", "IPv6AcceptRA", "no"));
            assert!(has(&f, "Network", "DHCP", "no"));
            assert!(has(&f, "Network", "ConfigureWithoutCarrier", "yes"));
            assert!(!parse_ini(&f.content).iter().any(|(_, k, _)| k == "Address"));
        }
        let lan = get("00-vopnsense-port-enp2s0.network");
        let vlans: Vec<String> = parse_ini(&lan.content)
            .into_iter()
            .filter(|(s, k, _)| s == "BridgeVLAN" && k == "VLAN")
            .map(|(_, _, v)| v)
            .collect();
        assert_eq!(vlans, vec!["20", "30"]);
        assert!(has(&lan, "BridgeVLAN", "PVID", "1"));
        assert!(has(
            &get("00-vopnsense-port-enp1s0.network"),
            "Network",
            "Bridge",
            "br-wan"
        ));
        let mut s = spec();
        s.lan_untagged = false;
        let files = networkd_files(&s);
        let lan = files
            .iter()
            .find(|f| f.name == "00-vopnsense-port-enp2s0.network")
            .expect("lan");
        assert!(!lan.content.contains("PVID=1"));
        let brl = files
            .iter()
            .find(|f| f.name == "90-vopnsense-br-lan.netdev")
            .expect("brl");
        assert!(has(brl, "Bridge", "DefaultPVID", "none"));
        // with identities every port is also matched by PCI path and
        // permanent MAC
        let mut s = spec();
        s.lan_identity = Some(NicIdentity {
            pci_path: "0000:02:00.0".into(),
            perm_mac: "02:00:00:00:00:12".parse().expect("mac"),
            name: "enp2s0".into(),
            kind: vop_domain::network::NicKind::Ethernet,
        });
        let files = networkd_files(&s);
        let lan = files
            .iter()
            .find(|f| f.name == "00-vopnsense-port-enp2s0.network")
            .expect("lan");
        assert!(has(lan, "Match", "Name", "enp2s0"));
        assert!(has(lan, "Match", "Path", "pci-0000:02:00.0"));
        assert!(has(
            lan,
            "Match",
            "PermanentMACAddress",
            "02:00:00:00:00:12"
        ));
        let wan = files
            .iter()
            .find(|f| f.name == "00-vopnsense-port-enp1s0.network")
            .expect("wan");
        assert!(!wan.content.contains("Path="));
        let nm = nm_unmanaged(&spec());
        assert!(has(
            &nm,
            "keyfile",
            "unmanaged-devices+",
            "interface-name:enp1s0;interface-name:enp2s0;interface-name:br-wan;interface-name:br-lan;interface-name:vop-wan;interface-name:vop-lan"
        ));
        assert!(!is_vopnsense_networkd_file("10-netplan-x.network"));
        assert!(!is_vopnsense_networkd_file("90-vopnsense-x.conf"));
        assert!(is_vopnsense_dropin_dir("90-vopnsense-br-wan.network.d"));
        assert!(!is_vopnsense_dropin_dir("90-vopnsense-br-x.network.d"));
        // every port file sorts before netplan's generated files, and each
        // file matches exactly one link
        for f in &files {
            if f.name.starts_with(PORT_PREFIX) {
                assert!(f.name.as_str() < "10-netplan-a.network");
            }
            if f.name.ends_with(".network") {
                assert_eq!(match_names(&f.content).len(), 1, "{}", f.name);
            }
        }
        assert_eq!(
            match_names("[Match]\nName=a b\n[Network]\nName=c\n"),
            vec!["a", "b"]
        );
        assert_eq!(
            parse_ini("; c\nnoeq\nk=v"),
            vec![(String::new(), "k".into(), "v".into())]
        );
    }

    /// Every bridge port needs its own VLAN list: without one on the tap,
    /// `br-lan` drops the configured VLANs (and, with the untagged LAN off,
    /// everything) between the LAN NIC and the VM.
    #[test]
    fn vm_taps_carry_the_vlans_of_the_lan_port() {
        for (vlan_ids, lan_untagged) in [
            (vec![30, 20, 20], true),
            (vec![30, 20], false),
            (vec![], true),
        ] {
            let mut s = spec();
            s.vlan_ids = vlan_ids;
            s.lan_untagged = lan_untagged;
            let files: Vec<(String, String)> = networkd_files(&s)
                .into_iter()
                .map(|f| (f.name, f.content))
                .collect();
            let of = |link: &str| {
                let name = first_match(&files, link).expect("a file for the link");
                let text = &files.iter().find(|(n, _)| n == name).expect("file").1;
                parse_ini(text)
            };
            let vlans = |link: &str| -> Vec<(String, String)> {
                of(link)
                    .into_iter()
                    .filter(|(s, _, _)| s == "BridgeVLAN")
                    .map(|(_, k, v)| (k, v))
                    .collect()
            };
            assert_eq!(vlans(TAP_LAN), vlans("enp2s0"));
            assert_eq!(
                vlans(TAP_LAN).contains(&("PVID".into(), "1".into())),
                lan_untagged
            );
            for vid in &s.vlan_ids {
                assert!(vlans(TAP_LAN).contains(&("VLAN".into(), vid.to_string())));
            }
            assert!(vlans(TAP_WAN).is_empty());
            for (tap, bridge) in [(TAP_WAN, "br-wan"), (TAP_LAN, "br-lan")] {
                for (k, v) in [
                    ("Bridge", bridge),
                    ("LinkLocalAddressing", "no"),
                    ("IPv6AcceptRA", "no"),
                ] {
                    assert!(
                        of(tap).contains(&("Network".into(), k.into(), v.into())),
                        "{tap}: {k}={v}"
                    );
                }
            }
        }
    }

    #[test]
    fn networkd_first_match() {
        assert!(glob_match("en*", "enp1s0"));
        assert!(glob_match("br-lan.?0", "br-lan.20"));
        assert!(!glob_match("br-lan", "br-lan.20"));
        assert!(!glob_match("en?", "enp1"));
        assert!(glob_match("*", ""));
        let topo: Vec<(String, String)> = networkd_files(&spec())
            .into_iter()
            .map(|f| (f.name, f.content))
            .collect();
        // netplan's generated file loses against the vOPNsense port file
        let mut with_netplan = topo.clone();
        with_netplan.push((
            "10-netplan-enp1s0.network".into(),
            "[Match]\nName=enp1s0\n".into(),
        ));
        assert_eq!(
            first_match(&with_netplan, "enp1s0"),
            Some("00-vopnsense-port-enp1s0.network")
        );
        assert_eq!(
            first_match(&with_netplan, "br-wan"),
            Some("90-vopnsense-br-wan.network")
        );
        assert_eq!(first_match(&with_netplan, "wlan0"), None);
        assert_eq!(
            first_match(&[("a.network".into(), "[Network]\nDHCP=yes\n".into())], "x"),
            None
        );
        // the old fallback layout (a competing br-wan file) is shadowed by the
        // topology file, which sorts first
        let old = vec![(
            "90-vopnsense-fallback-br-wan.network".to_owned(),
            "[Match]\nName=br-wan\n[Network]\nDHCP=ipv4\n".to_owned(),
        )];
        assert_eq!(
            shadowed(&topo, &old),
            Some((
                "90-vopnsense-fallback-br-wan.network".into(),
                "br-wan".into(),
                "90-vopnsense-br-wan.network".into()
            ))
        );
        // VLAN device files match nothing the topology matches
        let vlan = vec![(
            "90-vopnsense-fallback-br-lan.20.network".to_owned(),
            "[Match]\nName=br-lan.20\n".to_owned(),
        )];
        assert_eq!(shadowed(&topo, &vlan), None);
        // an administrator's wildcard file sorting earlier is detected
        let mut wild = topo.clone();
        wild.push(("05-all.network".into(), "[Match]\nName=br-*\n".into()));
        assert!(shadowed(&wild, &vlan).is_some());
    }

    #[test]
    fn nm_unmanaged_appends_to_host_list() {
        // HW-05: append to the host's list, never replace it.
        let nm = nm_unmanaged(&spec());
        let lines: Vec<&str> = nm.content.lines().collect();
        assert!(lines.contains(&"[keyfile]"), "{}", nm.content);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("unmanaged-devices+=interface-name:enp1s0;")),
            "{}",
            nm.content
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("unmanaged-devices=")),
            "{}",
            nm.content
        );
    }

    #[test]
    fn golden() {
        let mut all = String::new();
        for f in networkd_files(&spec())
            .into_iter()
            .chain([nm_unmanaged(&spec())])
        {
            all.push_str(&format!("==> {} <==\n{}", f.name, f.content));
        }
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            let p = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/testdata/host_topology.golden"
            );
            std::fs::write(p, &all).expect("update golden");
        }
        let expected = include_str!("testdata/host_topology.golden");
        assert_eq!(all, expected);
    }
}
