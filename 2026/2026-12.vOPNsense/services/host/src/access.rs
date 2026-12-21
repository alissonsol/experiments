//! Requirements: NET-010, PRE-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42439450-8d3a-4ab4-bc7e-0a0fd5295c68
//!
//! The host administration path (HW-01). Activation takes the WAN and LAN
//! NICs into `br-wan`/`br-lan`, which carry no host address afterwards: an
//! administration session or the host's default route on one of them is
//! lost. Wi-Fi can provide independent recovery access for Ubuntu. A
//! missing wired administration path still requires acknowledgement.
//!
//! Facts, all readable without root:
//!
//! * established TCP sessions to an administration port from
//!   `/proc/net/tcp{,6}` ([`crate::procnet`]): SSH (22 and the ports
//!   `ssh.socket` listens on, or `Port` lines of `/etc/ssh/sshd_config`
//!   when the socket unit is not active), RDP (3389, GNOME Remote
//!   Desktop) and VNC (5900). The session is attributed to the interface
//!   holding its local address, then through the bridge/bond/VLAN lower
//!   links to the physical NIC. A tunnel without lower devices (WireGuard,
//!   tun) is taken to run over the NIC with the default route; a bridge
//!   whose ports are all virtual (virbr0 with VM taps, docker0 with veths)
//!   serves a local VM or container and depends on no NIC. Attribution is
//!   by port and local address only (the owning process is not visible
//!   without root);
//! * out-of-band console evidence: SMBIOS type 38 (IPMI device) or 42
//!   (Redfish host interface) entries in `/sys/firmware/dmi/entries`
//!   (names only), `/dev/ipmi0`, `/sys/class/ipmi`.
//!
//! With roles (a configuration exists), [`advisories`] reports the
//! administration session and the default route on a role NIC and the
//! missing administration path; the session and the missing path need an
//! explicit acknowledgement at activation (`ack_required`). Without roles
//! it reports the candidates as notes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
use vop_domain::network::NicKind;

use crate::advisories::advisory;
use crate::nics::{HostNic, VirtualKind};
use crate::procnet::Socket;
use crate::services::{UnitState, unit};
use crate::source::FileSource;

/// Administration ports always looked at, with their service label.
pub const ADMIN_PORTS: [(u16, &str); 3] = [(22, "ssh"), (3389, "rdp"), (5900, "vnc")];
/// sshd's configuration (0644; its drop-ins are often root only).
pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
/// SMBIOS entries (directory names `<type>-<instance>`).
pub const DMI_ENTRIES: &str = "/sys/firmware/dmi/entries";

const REQ: &str = "NET-010, PRE-001";

/// An established administration session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSession {
    /// `ssh`, `rdp`, `vnc`.
    pub service: String,
    /// Host side.
    pub local: SocketAddr,
    /// Peer.
    pub remote: SocketAddr,
    /// Interface holding the local address.
    pub via: Option<String>,
    /// Physical NICs the session depends on.
    pub nics: Vec<String>,
}

/// Out-of-band console evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OobEvidence {
    /// IPMI (SMBIOS type 38, `/dev/ipmi0`, `/sys/class/ipmi`).
    Ipmi,
    /// Redfish host interface (SMBIOS type 42).
    Redfish,
}

/// Administration path facts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostAccessFacts {
    /// Established administration sessions.
    pub sessions: Vec<AdminSession>,
    /// Ports looked at, with their service.
    pub admin_ports: BTreeMap<u16, String>,
    /// BMC evidence; `None` when the SMBIOS entries could not be listed
    /// and no IPMI device exists (unknown, so no advisory).
    pub oob: Option<Vec<OobEvidence>>,
    /// Limits of the attribution.
    pub notes: Vec<String>,
}

/// Ports of `Listen=` values (`0.0.0.0:22 (Stream)`, `[::]:2222 (Stream)`,
/// `22 (Stream)`). Non-stream and path listeners are skipped.
pub fn parse_listen_ports(listen: &[String]) -> Vec<u16> {
    let mut out: Vec<u16> = listen
        .iter()
        .filter_map(|l| l.strip_suffix(" (Stream)"))
        .filter_map(|a| a.rsplit(':').next().unwrap_or(a).trim().parse().ok())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// `Port` lines of sshd_config before the first `Match` block.
pub fn parse_sshd_config_ports(text: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for l in text.lines().map(str::trim) {
        let mut w = l.split_whitespace();
        match w.next().map(str::to_ascii_lowercase).as_deref() {
            Some("match") => break,
            Some("port") => {
                if let Some(p) = w.next().and_then(|p| p.parse().ok()) {
                    out.push(p);
                }
            }
            _ => {}
        }
    }
    out
}

/// The administration ports: [`ADMIN_PORTS`], the `Listen=` ports of an
/// active `ssh.socket`, else the `Port` lines of sshd_config.
pub fn admin_ports(files: &dyn FileSource, units: &[UnitState]) -> BTreeMap<u16, String> {
    let mut ports: BTreeMap<u16, String> = ADMIN_PORTS
        .iter()
        .map(|(p, s)| (*p, (*s).to_owned()))
        .collect();
    let ssh: Vec<u16> = match unit(units, "ssh.socket").filter(|u| u.active()) {
        Some(u) => parse_listen_ports(&u.listen),
        None => files
            .read_to_string(SSHD_CONFIG)
            .map(|t| parse_sshd_config_ports(&t))
            .unwrap_or_default(),
    };
    for p in ssh {
        ports.insert(p, "ssh".into());
    }
    ports
}

/// Physical NICs under `name`, following the lower links (bridge and bond
/// ports, a VLAN's parent).
fn physical_under(nics: &[HostNic], name: &str, depth: u8, out: &mut BTreeSet<String>) {
    let Some(n) = nics.iter().find(|n| n.name == name) else {
        return;
    };
    if n.is_physical() {
        out.insert(n.name.clone());
        return;
    }
    if depth == 0 {
        return;
    }
    for l in &n.lower {
        physical_under(nics, l, depth - 1, out);
    }
}

/// A virtual interface that is a local segment, not a tunnel: a bridge
/// (with or without ports) or a device with lower devices. When no
/// physical NIC is found under it, its peers are local VMs or containers.
fn is_local_segment(n: &HostNic) -> bool {
    n.virtual_kind == Some(VirtualKind::Bridge) || !n.lower.is_empty()
}

/// Established sessions to `ports` from a non-loopback peer, attributed to
/// interfaces. A session over a tunnel without lower devices is attributed
/// to the NIC with the default route; one over a bridge whose ports are
/// all virtual to no NIC. Returns the sessions and attribution notes.
pub fn sessions_from(
    sockets: &[Socket],
    ports: &BTreeMap<u16, String>,
    nics: &[HostNic],
) -> (Vec<AdminSession>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    for s in sockets
        .iter()
        .filter(|s| s.established() && !s.remote.ip().is_loopback())
    {
        let Some(service) = ports.get(&s.local.port()) else {
            continue;
        };
        let holders: Vec<&HostNic> = nics
            .iter()
            .filter(|n| n.addresses.iter().any(|a| a.address == s.local.ip()))
            .collect();
        let via = holders.first().map(|n| n.name.clone());
        let mut phys = BTreeSet::new();
        for h in &holders {
            physical_under(nics, &h.name, 4, &mut phys);
        }
        if holders.is_empty() {
            notes.push(format!(
                "{service} session {} <- {}: no interface holds {}",
                s.local,
                s.remote,
                s.local.ip()
            ));
        } else if phys.is_empty() && holders.iter().any(|h| is_local_segment(h)) {
            // A bridge, or a device built on other devices, with no
            // physical NIC underneath (virbr0 with VM taps, docker0 or
            // lxdbr0 with veths): the peer is a local VM or container.
            notes.push(format!(
                "{service} session {} <- {} arrives through {}, which has no physical NIC under it (a local VM or container): it does not depend on a WAN or LAN NIC",
                s.local,
                s.remote,
                via.as_deref().unwrap_or_default()
            ));
        } else if phys.is_empty() {
            // A tunnel (WireGuard, tun) without lower links: its underlay
            // follows the default route.
            phys.extend(
                nics.iter()
                    .filter(|n| n.is_physical() && n.default_route)
                    .map(|n| n.name.clone()),
            );
            notes.push(format!(
                "{service} session {} <- {} arrives through {}, which has no lower device; its underlay is taken to be the NIC with the default route",
                s.local,
                s.remote,
                via.as_deref().unwrap_or_default()
            ));
        }
        out.push(AdminSession {
            service: service.clone(),
            local: s.local,
            remote: s.remote,
            via,
            nics: phys.into_iter().collect(),
        });
    }
    (out, notes)
}

/// BMC evidence from the SMBIOS entry names and the IPMI device nodes;
/// `None` when neither could be looked at.
pub fn oob_evidence(files: &dyn FileSource) -> Option<Vec<OobEvidence>> {
    let mut out = BTreeSet::new();
    let entries = files.read_dir(DMI_ENTRIES);
    let smbios_read = entries.is_ok();
    for e in entries.unwrap_or_default() {
        match e.split_once('-').map(|(t, _)| t) {
            Some("38") => {
                out.insert(OobEvidence::Ipmi);
            }
            Some("42") => {
                out.insert(OobEvidence::Redfish);
            }
            _ => {}
        }
    }
    if files.exists("/dev/ipmi0")
        || files.exists("/dev/ipmi/0")
        || files
            .read_dir("/sys/class/ipmi")
            .is_ok_and(|d| !d.is_empty())
    {
        out.insert(OobEvidence::Ipmi);
    }
    (smbios_read || !out.is_empty()).then(|| out.into_iter().collect())
}

/// Collects the facts.
pub fn collect(
    files: &dyn FileSource,
    units: &[UnitState],
    nics: &[HostNic],
    sockets: &[Socket],
) -> HostAccessFacts {
    let admin_ports = admin_ports(files, units);
    let (sessions, notes) = sessions_from(sockets, &admin_ports, nics);
    HostAccessFacts {
        sessions,
        admin_ports,
        oob: oob_evidence(files),
        notes,
    }
}

/// A wired physical NIC with carrier and a global address on itself or on
/// an upper device (bridge, bond, VLAN) built on it.
fn reachable_wired(nics: &[HostNic], nic: &HostNic) -> bool {
    let global = |n: &HostNic| n.addresses.iter().any(|a| a.scope == "global");
    nic.kind == NicKind::Ethernet
        && nic.is_physical()
        && nic.carrier == Some(true)
        && (global(nic)
            || nics
                .iter()
                .filter(|u| !u.is_physical() && global(u))
                .any(|u| {
                    let mut p = BTreeSet::new();
                    physical_under(nics, &u.name, 4, &mut p);
                    p.contains(&nic.name)
                }))
}

fn role_label(role: &str) -> String {
    role.to_ascii_uppercase()
}

/// Appends the administration path advisories. `roles` maps NIC stable IDs
/// to `wan`/`lan`; empty before a configuration exists.
pub fn advisories(
    f: &HostAccessFacts,
    nics: &[HostNic],
    roles: &BTreeMap<String, String>,
    out: &mut Vec<HostAdvisory>,
) {
    use HostAdvisoryLevel::{Note, Warning};
    let role_of = |name: &str| -> Option<&String> {
        nics.iter()
            .find(|n| n.name == name)
            .and_then(|n| n.identity.as_ref())
            .and_then(|i| roles.get(&i.stable_id()))
    };
    let session_text =
        |s: &AdminSession| format!("the {} session {} <- {}", s.service, s.local, s.remote);

    for s in &f.sessions {
        let on_role: Vec<(&String, &String)> = s
            .nics
            .iter()
            .filter_map(|n| role_of(n).map(|r| (n, r)))
            .collect();
        if let Some((nic, role)) = on_role.first() {
            let mut a = advisory(
                "access.role_nic_session",
                Warning,
                REQ,
                Some(nic),
                format!(
                    "{nic} ({}) carries {}. Activation moves {nic} into br-{role} and the session drops",
                    role_label(role),
                    session_text(s)
                ),
                Some(
                    "Before activation, test another wired connection, Ubuntu recovery over Wi-Fi or the local console.".into(),
                ),
            );
            a.ack_required = true;
            out.push(a);
        } else {
            let on = if s.nics.is_empty() {
                s.via
                    .clone()
                    .unwrap_or_else(|| "an unknown interface".into())
            } else {
                s.nics.join(", ")
            };
            let advice = if roles.is_empty() {
                format!(": do not choose {on} as WAN or LAN, or the session drops at activation")
            } else {
                " (outside WAN and LAN)".to_owned()
            };
            out.push(advisory(
                "access.session",
                Note,
                REQ,
                s.nics.first().map(String::as_str).or(s.via.as_deref()),
                format!("{on} carries {}{advice}", session_text(s)),
                None,
            ));
        }
    }

    let physical: Vec<&HostNic> = nics.iter().filter(|n| n.is_physical()).collect();
    if roles.is_empty() {
        let candidates: Vec<&HostNic> = physical
            .iter()
            .copied()
            .filter(|n| reachable_wired(nics, n))
            .collect();
        let names: Vec<String> = candidates
            .iter()
            .map(|n| {
                if n.default_route {
                    format!("{} (default route)", n.name)
                } else {
                    n.name.clone()
                }
            })
            .collect();
        let message = match candidates.len() {
            0 => "No wired NIC has carrier and a global address. Check Ubuntu recovery over Wi-Fi or use the local console.".to_owned(),
            1 => format!(
                "{} is the only wired NIC with carrier and a global address. Choosing it as WAN or LAN removes that wired administration path (HW-01).",
                names[0]
            ),
            _ => format!(
                "Wired NICs with carrier and a global address include {}. Keep one outside WAN and LAN for host administration.",
                names.join(", ")
            ),
        };
        out.push(advisory(
            "access.admin_interfaces",
            Note,
            REQ,
            None,
            message,
            None,
        ));
    } else {
        let role_nics: Vec<&HostNic> = physical
            .iter()
            .copied()
            .filter(|n| role_of(&n.name).is_some())
            .collect();
        let other_default = physical
            .iter()
            .find(|n| role_of(&n.name).is_none() && n.has_ipv4_uplink());
        let route = match other_default {
            Some(n) if n.kind == NicKind::Wireless => format!(
                "Wi-Fi {} has an IPv4 default route for Ubuntu recovery only. This traffic bypasses vOPNsense inspection.",
                n.name
            ),
            Some(n) => format!("{} has an independent IPv4 default route.", n.name),
            None => "No usable independent IPv4 default route was detected on a physical interface. Ubuntu may lose internet access.".into(),
        };
        let free_path = physical
            .iter()
            .any(|n| role_of(&n.name).is_none() && reachable_wired(nics, n));
        for n in role_nics.iter().filter(|n| n.default_route) {
            let role = role_of(&n.name).cloned().unwrap_or_default();
            let mut message = format!(
                "{} ({}) carries a default route. Activation moves it into br-{role} without host addresses.",
                n.name,
                role_label(&role)
            );
            // Otherwise the acknowledgement below includes this information.
            if free_path {
                message.push(' ');
                message.push_str(&route);
            }
            out.push(advisory(
                "access.role_nic_default_route",
                Warning,
                REQ,
                Some(&n.name),
                message,
                Some(
                    "Test Ubuntu connectivity through a separate interface before activation."
                        .into(),
                ),
            ));
        }
        if !free_path {
            let mut a = advisory(
                "access.no_admin_path",
                Warning,
                REQ,
                None,
                format!(
                    "No wired NIC outside WAN and LAN has carrier and a global address. {route}"
                ),
                Some(
                    "Verify an independent administration path or keep the local console available. Wi-Fi recovery still requires acknowledgement.".into(),
                ),
            );
            a.ack_required = true;
            out.push(a);
        } else if other_default.is_none() && !role_nics.iter().any(|n| n.default_route) {
            out.push(advisory(
                "access.no_ipv4_route",
                Warning,
                REQ,
                None,
                route,
                Some("Test IPv4 connectivity outside the WAN and LAN interfaces.".into()),
            ));
        }
    }

    let Some(found) = &f.oob else {
        return;
    };
    let oob = if found.is_empty() {
        "no BMC detected (no IPMI device and no Redfish host interface in the SMBIOS tables): keep a local display and keyboard attached for the first activation (operations guide 3.1)".to_owned()
    } else {
        let kinds: Vec<&str> = found
            .iter()
            .map(|o| match o {
                OobEvidence::Ipmi => "IPMI",
                OobEvidence::Redfish => "Redfish host interface",
            })
            .collect();
        format!(
            "BMC present ({}): check that it does not share the WAN or LAN NIC (NC-SI)",
            kinds.join(", ")
        )
    };
    out.push(advisory("access.oob_console", Note, REQ, None, oob, None));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nics::tests::{appliance_files, appliance_probe};
    use crate::nics::{
        IfAddress, apply_default_routes, apply_ip_addr, parse_ip_addr_json, read_sysfs_nics,
    };
    use crate::procnet::{Proto, parse_proc_net};
    use crate::services::parse_systemctl_show;
    use crate::source::FakeFiles;

    const TCP: &str = include_str!("../tests/fixtures/proc-net-tcp.ms-a2");
    const TCP6: &str = include_str!("../tests/fixtures/proc-net-tcp6.ms-a2");
    const SHOW: &str = include_str!("../tests/fixtures/systemctl-show.txt");
    const ENP4S0: &str = "pci:0000:04:00.0+38:05:25:36:a6:86";
    const ENP3S0: &str = "pci:0000:03:00.0+38:05:25:36:a6:85";

    fn nics() -> Vec<HostNic> {
        let mut n = read_sysfs_nics(&appliance_files(), &appliance_probe()).expect("nics");
        let a = parse_ip_addr_json(include_str!("../tests/fixtures/ip-addr.json")).expect("ip");
        apply_ip_addr(&mut n, &a);
        apply_default_routes(&mut n, &["enp4s0".to_owned()]);
        n
    }

    fn sockets() -> Vec<Socket> {
        let mut s = parse_proc_net(TCP, Proto::Tcp);
        s.extend(parse_proc_net(TCP6, Proto::Tcp));
        s
    }

    fn facts(nics: &[HostNic]) -> HostAccessFacts {
        collect(
            &FakeFiles::new().dir(DMI_ENTRIES),
            &parse_systemctl_show(SHOW),
            nics,
            &sockets(),
        )
    }

    fn roles(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn eval(
        f: &HostAccessFacts,
        nics: &[HostNic],
        r: &BTreeMap<String, String>,
    ) -> Vec<HostAdvisory> {
        let mut out = Vec::new();
        advisories(f, nics, r, &mut out);
        out
    }

    #[test]
    fn ports() {
        assert_eq!(
            parse_listen_ports(&[
                "0.0.0.0:22 (Stream)".into(),
                "[::]:2222 (Stream)".into(),
                "22 (Stream)".into(),
                "/run/x.sock (Stream)".into(),
                "0.0.0.0:53 (Datagram)".into()
            ]),
            vec![22, 2222]
        );
        assert_eq!(
            parse_sshd_config_ports("# Port 1\nPort 2200\nport 2201\nMatch User x\nPort 9\n"),
            vec![2200, 2201]
        );
        // ssh.socket active: its Listen ports; otherwise sshd_config.
        let units = parse_systemctl_show(SHOW);
        let p = admin_ports(&FakeFiles::new(), &units);
        assert_eq!(p.keys().copied().collect::<Vec<_>>(), vec![22, 3389, 5900]);
        let files = FakeFiles::new().file(SSHD_CONFIG, "Port 2222\n");
        let p = admin_ports(&files, &[]);
        assert_eq!(p.get(&2222).map(String::as_str), Some("ssh"));
    }

    #[test]
    fn sessions_are_attributed_to_physical_nics() {
        let n = nics();
        let f = facts(&n);
        // the v4 and the v4-mapped v6 SSH sessions on enp4s0; the HTTPS
        // client connection and loopback ones are not administration.
        assert_eq!(f.sessions.len(), 2, "{:?}", f.sessions);
        assert!(f.sessions.iter().all(|s| s.service == "ssh"
            && s.via.as_deref() == Some("enp4s0")
            && s.nics == vec!["enp4s0"]));
        assert!(f.notes.is_empty(), "{:?}", f.notes);
        assert_eq!(f.oob, Some(vec![]));
    }

    #[test]
    fn bridged_and_tunnel_addresses() {
        let mut n = nics();
        // move enp4s0's address to a bridge br0 with enp4s0 as its port
        let addrs = std::mem::take(
            &mut n
                .iter_mut()
                .find(|x| x.name == "enp4s0")
                .expect("e4")
                .addresses,
        );
        let mut br = n
            .iter()
            .find(|x| x.name == "virbr0")
            .expect("virbr0")
            .clone();
        br.name = "br0".into();
        br.lower = vec!["enp4s0".into()];
        br.addresses = addrs.clone();
        n.push(br);
        let f = facts(&n);
        assert_eq!(f.sessions[0].via.as_deref(), Some("br0"));
        assert_eq!(f.sessions[0].nics, vec!["enp4s0"]);
        // the bridge's address makes its port a reachable wired NIC
        let e4 = n.iter().find(|x| x.name == "enp4s0").expect("e4");
        assert!(reachable_wired(&n, e4));
        // a tunnel without lower devices: the default-route NIC, with a note
        let mut n = nics();
        let addrs = std::mem::take(
            &mut n
                .iter_mut()
                .find(|x| x.name == "enp4s0")
                .expect("e4")
                .addresses,
        );
        n.iter_mut()
            .find(|x| x.name == "veth1")
            .expect("veth1")
            .addresses = addrs;
        let f = facts(&n);
        assert_eq!(f.sessions[0].nics, vec!["enp4s0"]);
        assert!(f.notes[0].contains("no lower device"));
        // unknown local address: each session is still reported, with no
        // NIC, and each gets a note
        let f = collect(&FakeFiles::new(), &[], &[], &sockets());
        assert_eq!(f.sessions.len(), 2, "{:?}", f.sessions);
        assert!(
            f.sessions
                .iter()
                .all(|s| s.nics.is_empty() && s.via.is_none())
        );
        assert_eq!(f.notes.len(), 2, "{:?}", f.notes);
        assert!(f.notes.iter().all(|x| x.contains("no interface holds")));
    }

    #[test]
    fn bridge_with_virtual_ports_is_local_not_the_default_route() {
        // A local VM on libvirt's default network: the address is on
        // virbr0, whose only port is the tap vnet0. enp4s0 keeps the
        // default route but does not carry the session.
        let mut n = nics();
        let addrs = std::mem::take(
            &mut n
                .iter_mut()
                .find(|x| x.name == "enp4s0")
                .expect("e4")
                .addresses,
        );
        let br = n.iter_mut().find(|x| x.name == "virbr0").expect("virbr0");
        assert_eq!(br.lower, vec!["vnet0"]);
        br.addresses = addrs;
        let f = facts(&n);
        assert_eq!(f.sessions.len(), 2);
        assert!(
            f.sessions
                .iter()
                .all(|s| s.via.as_deref() == Some("virbr0") && s.nics.is_empty()),
            "{:?}",
            f.sessions
        );
        assert_eq!(f.notes.len(), 2);
        assert!(
            f.notes
                .iter()
                .all(|x| x.contains("no physical NIC under it")
                    && x.contains("virbr0")
                    && !x.contains("no lower device"))
        );
        // with enp4s0 as WAN: notes about virbr0, no acknowledgement
        let a = eval(&f, &n, &roles(&[(ENP4S0, "wan")]));
        assert!(a.iter().all(|x| x.id != "access.role_nic_session"), "{a:?}");
        let s: Vec<_> = a.iter().filter(|x| x.id == "access.session").collect();
        assert_eq!(s.len(), 2);
        assert!(s.iter().all(|x| x.subject.as_deref() == Some("virbr0")
            && x.message.starts_with("virbr0 carries the ssh session")
            && !x.ack_required));
        // a bridge without any port is a local segment as well
        n.iter_mut()
            .find(|x| x.name == "virbr0")
            .expect("virbr0")
            .lower
            .clear();
        let f = facts(&n);
        assert!(f.sessions.iter().all(|s| s.nics.is_empty()));
        assert!(
            f.notes
                .iter()
                .all(|x| x.contains("no physical NIC under it"))
        );
    }

    #[test]
    fn session_on_role_nic_requires_ack() {
        let n = nics();
        let f = facts(&n);
        let a = eval(&f, &n, &roles(&[(ENP4S0, "wan"), (ENP3S0, "lan")]));
        let ids: Vec<_> = a.iter().map(|x| (x.id.as_str(), x.ack_required)).collect();
        assert_eq!(
            ids,
            vec![
                ("access.role_nic_session", true),
                ("access.role_nic_session", true),
                ("access.role_nic_default_route", false),
                ("access.no_admin_path", true),
                ("access.oob_console", false)
            ]
        );
        assert!(a[0].message.contains(
            "enp4s0 (WAN) carries the ssh session 192.168.7.204:22 <- 192.168.7.10:51515"
        ));
        assert!(a[0].message.contains("br-wan"));
        assert!(
            a[3].message
                .contains("No usable independent IPv4 default route")
        );
        assert!(a[4].message.contains("no BMC detected"));
    }

    #[test]
    fn free_admin_nic_clears_no_admin_path() {
        let mut n = nics();
        // enp3s0 has carrier and a global address and is not a role
        let e3 = n.iter_mut().find(|x| x.name == "enp3s0").expect("e3");
        e3.carrier = Some(true);
        e3.addresses = vec![IfAddress {
            address: "192.168.7.205".parse().expect("ip"),
            prefix_len: 24,
            scope: "global".into(),
            dynamic: true,
        }];
        e3.default_route = true;
        e3.default_ipv4_route = Some(true);
        let f = facts(&n);
        let a = eval(&f, &n, &roles(&[(ENP4S0, "lan")]));
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "access.role_nic_session",
                "access.role_nic_session",
                "access.role_nic_default_route",
                "access.oob_console"
            ]
        );
        assert!(
            a[2].message
                .contains("enp3s0 has an independent IPv4 default route")
        );
        for nic in &mut n {
            nic.default_route = false;
            nic.default_ipv4_route = Some(false);
        }
        let a = eval(&HostAccessFacts::default(), &n, &roles(&[(ENP4S0, "lan")]));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].id, "access.no_ipv4_route");
        assert!(!a[0].ack_required);
    }

    #[test]
    fn no_roles_gives_candidate_notes_only() {
        let n = nics();
        let f = facts(&n);
        let a = eval(&f, &n, &BTreeMap::new());
        assert!(
            a.iter()
                .all(|x| x.level == HostAdvisoryLevel::Note && !x.ack_required)
        );
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "access.session",
                "access.session",
                "access.admin_interfaces",
                "access.oob_console"
            ]
        );
        assert!(a[0].message.contains("do not choose enp4s0 as WAN or LAN"));
        assert!(
            a[2].message
                .contains("enp4s0 (default route) is the only wired NIC")
        );
        // with Wi-Fi carrying the only address and no wired path
        let mut n = nics();
        let addrs = std::mem::take(
            &mut n
                .iter_mut()
                .find(|x| x.name == "enp4s0")
                .expect("e4")
                .addresses,
        );
        n.iter_mut()
            .find(|x| x.name == "wlp6s0")
            .expect("w")
            .addresses = addrs;
        let a = eval(&HostAccessFacts::default(), &n, &roles(&[(ENP4S0, "wan")]));
        let p = a
            .iter()
            .find(|x| x.id == "access.no_admin_path")
            .expect("no path");
        assert!(p.ack_required);
        assert!(
            p.message
                .contains("No usable independent IPv4 default route")
        );
        let a = eval(&HostAccessFacts::default(), &n, &BTreeMap::new());
        assert!(a[0].message.starts_with("No wired NIC has carrier"));
    }

    #[test]
    fn wifi_recovery_needs_an_ipv4_route_and_preserves_the_wired_path_acknowledgement() {
        let mut n = nics();
        let w = n.iter_mut().find(|n| n.name == "wlp6s0").expect("Wi-Fi");
        w.addresses = vec![IfAddress {
            address: "192.168.7.88".parse().expect("address"),
            prefix_len: 24,
            scope: "global".into(),
            dynamic: true,
        }];
        w.default_route = true;
        w.operstate = Some("up".into());
        for (carrier, ipv4, usable) in [
            (true, Some(true), true),
            (false, Some(true), false),
            (true, Some(false), false),
            (true, None, false),
        ] {
            let w = n.iter_mut().find(|n| n.name == "wlp6s0").expect("Wi-Fi");
            w.carrier = Some(carrier);
            w.default_ipv4_route = ipv4;
            let a = eval(&HostAccessFacts::default(), &n, &roles(&[(ENP4S0, "wan")]));
            let warning = a
                .iter()
                .find(|a| a.id == "access.no_admin_path")
                .expect("ack");
            assert!(warning.ack_required);
            assert_eq!(
                warning
                    .message
                    .contains("Wi-Fi wlp6s0 has an IPv4 default route"),
                usable
            );
            assert_eq!(
                warning.message.contains("bypasses vOPNsense inspection"),
                usable
            );
            assert_eq!(
                warning
                    .message
                    .contains("No usable independent IPv4 default route"),
                !usable
            );
        }
    }

    #[test]
    fn oob_evidence_ipmi_and_redfish() {
        let f = FakeFiles::new()
            .dir(&format!("{DMI_ENTRIES}/0-0"))
            .dir(&format!("{DMI_ENTRIES}/38-0"))
            .dir(&format!("{DMI_ENTRIES}/42-0"));
        assert_eq!(
            oob_evidence(&f),
            Some(vec![OobEvidence::Ipmi, OobEvidence::Redfish])
        );
        let f = FakeFiles::new().file("/dev/ipmi0", "");
        assert_eq!(oob_evidence(&f), Some(vec![OobEvidence::Ipmi]));
        let f = FakeFiles::new().dir("/sys/class/ipmi/ipmi0");
        assert_eq!(oob_evidence(&f), Some(vec![OobEvidence::Ipmi]));
        // nothing could be looked at: unknown, no advisory
        assert_eq!(oob_evidence(&FakeFiles::new().dir("/sys/class/ipmi")), None);
        let a = eval(&HostAccessFacts::default(), &[], &BTreeMap::new());
        assert!(a.iter().all(|x| x.id != "access.oob_console"), "{a:?}");
        let facts = HostAccessFacts {
            oob: Some(vec![OobEvidence::Ipmi]),
            ..HostAccessFacts::default()
        };
        let a = eval(&facts, &[], &BTreeMap::new());
        assert!(
            a.last()
                .expect("oob")
                .message
                .contains("BMC present (IPMI)")
        );
    }
}
