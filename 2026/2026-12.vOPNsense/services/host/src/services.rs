//! Requirements: PRE-001, PRE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4254dab8-3aad-476e-b530-8761e3ea0e46
//!
//! systemd unit state from `systemctl show --property=... <unit>...` and
//! the evaluation of the services vOPNsense depends on (libvirt, either the
//! monolithic `libvirtd` or the modular `virtqemud`, and
//! `systemd-networkd`). The same single `systemctl show` call also reads
//! the host services the advisories look at (host firewalls, desktop
//! network services, memory and power daemons, the SSH socket with its
//! `Listen=` addresses).

use serde::{Deserialize, Serialize};

/// Properties requested from `systemctl show`. `Listen` is only reported
/// for socket units (one line per listening address).
pub const SHOW_PROPERTIES: &str =
    "--property=Id,LoadState,ActiveState,SubState,UnitFileState,Listen";

/// Units queried by discovery (one `systemctl show` call). Units that do
/// not exist on the host come back with `LoadState=not-found`.
pub const QUERIED_UNITS: [&str; 19] = [
    // libvirt, networkd and NetworkManager (prerequisites, PRE-002).
    "libvirtd.service",
    "libvirtd.socket",
    "virtqemud.service",
    "virtqemud.socket",
    "systemd-networkd.service",
    "NetworkManager.service",
    // Host firewalls (PRE-001, NET-009).
    "ufw.service",
    "firewalld.service",
    "nftables.service",
    // Memory and power (QUAL-001, HW-06, HW-09).
    "systemd-oomd.service",
    "power-profiles-daemon.service",
    // Desktop network services (QUAL-001, HW-10).
    "cups.service",
    "cups.socket",
    "cups-browsed.service",
    "avahi-daemon.service",
    "avahi-daemon.socket",
    "bluetooth.service",
    "ModemManager.service",
    // Host administration path (HW-01): the SSH listening addresses.
    "ssh.socket",
];

/// State of one unit.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UnitState {
    /// Unit name.
    pub id: String,
    /// `loaded`, `not-found`, `masked`, ...
    pub load_state: String,
    /// `active`, `inactive`, `failed`, ...
    pub active_state: String,
    /// `running`, `listening`, `dead`, ...
    pub sub_state: String,
    /// `enabled`, `disabled`, `static`, empty when not installed.
    pub unit_file_state: String,
    /// `Listen=` values of a socket unit (`0.0.0.0:22 (Stream)`), in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen: Vec<String>,
}

impl UnitState {
    /// Unit file exists.
    pub fn installed(&self) -> bool {
        self.load_state != "not-found" && !self.load_state.is_empty()
    }

    /// Unit is active.
    pub fn active(&self) -> bool {
        self.active_state == "active"
    }

    /// Unit is masked.
    pub fn masked(&self) -> bool {
        self.load_state == "masked"
    }

    /// Enabled to start at boot (`enabled` or `enabled-runtime`).
    pub fn enabled(&self) -> bool {
        self.unit_file_state.starts_with("enabled")
    }
}

/// Looks a unit up by name.
pub fn unit<'a>(units: &'a [UnitState], id: &str) -> Option<&'a UnitState> {
    units.iter().find(|u| u.id == id)
}

/// Parses `systemctl show` output: `Key=Value` blocks separated by blank
/// lines, one block per unit.
pub fn parse_systemctl_show(text: &str) -> Vec<UnitState> {
    let mut out = Vec::new();
    let mut cur = UnitState::default();
    let mut has = false;
    let flush = |cur: &mut UnitState, has: &mut bool, out: &mut Vec<UnitState>| {
        if *has && !cur.id.is_empty() {
            out.push(std::mem::take(cur));
        }
        *cur = UnitState::default();
        *has = false;
    };
    for line in text.lines() {
        if line.trim().is_empty() {
            flush(&mut cur, &mut has, &mut out);
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        has = true;
        let v = v.trim().to_owned();
        match k.trim() {
            "Id" => cur.id = v,
            "LoadState" => cur.load_state = v,
            "ActiveState" => cur.active_state = v,
            "SubState" => cur.sub_state = v,
            "UnitFileState" => cur.unit_file_state = v,
            "Listen" if !v.is_empty() => cur.listen.push(v),
            _ => {}
        }
    }
    flush(&mut cur, &mut has, &mut out);
    out
}

/// Evaluation of the service dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReadiness {
    /// libvirt reachable: one of libvirtd/virtqemud service or socket is
    /// active (socket activation counts).
    pub libvirt_active: bool,
    /// libvirt unit installed at all.
    pub libvirt_installed: bool,
    /// The libvirt unit to enable when inactive (`libvirtd.service` or
    /// `virtqemud.socket`).
    pub libvirt_unit: String,
    /// systemd-networkd active.
    pub networkd_active: bool,
    /// systemd-networkd masked (cannot be enabled by the installer).
    pub networkd_masked: bool,
    /// NetworkManager active (vOPNsense marks only the selected NICs
    /// unmanaged).
    pub network_manager_active: bool,
}

/// Evaluates unit states.
pub fn evaluate_services(units: &[UnitState]) -> ServiceReadiness {
    let get = |id: &str| units.iter().find(|u| u.id == id);
    let libvirt_ids = [
        "libvirtd.service",
        "libvirtd.socket",
        "virtqemud.service",
        "virtqemud.socket",
    ];
    let libvirt_active = libvirt_ids
        .iter()
        .filter_map(|i| get(i))
        .any(UnitState::active);
    let libvirt_installed = libvirt_ids
        .iter()
        .filter_map(|i| get(i))
        .any(UnitState::installed);
    let modular = get("virtqemud.socket").is_some_and(UnitState::installed)
        && !get("libvirtd.service").is_some_and(UnitState::installed);
    let networkd = get("systemd-networkd.service");
    ServiceReadiness {
        libvirt_active,
        libvirt_installed,
        libvirt_unit: if modular {
            "virtqemud.socket"
        } else {
            "libvirtd.service"
        }
        .to_owned(),
        networkd_active: networkd.is_some_and(UnitState::active),
        networkd_masked: networkd.is_some_and(UnitState::masked),
        network_manager_active: get("NetworkManager.service").is_some_and(UnitState::active),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOW: &str = include_str!("../tests/fixtures/systemctl-show.txt");

    #[test]
    fn parses_blocks() {
        let u = parse_systemctl_show(SHOW);
        assert_eq!(u.len(), QUERIED_UNITS.len());
        let ids: Vec<&str> = u.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            QUERIED_UNITS.to_vec(),
            "fixture follows the query order"
        );
        assert_eq!(u[0].id, "libvirtd.service");
        assert!(u[0].active() && u[0].installed() && u[0].enabled());
        assert_eq!(u[1].sub_state, "listening");
        assert!(!u[2].installed());
        assert!(u[4].masked() && !u[4].enabled());
        assert_eq!(u[3].unit_file_state, "");
        assert!(
            u.iter()
                .filter(|x| x.id.ends_with(".service"))
                .all(|x| x.listen.is_empty())
        );
        let cups = unit(&u, "cups.socket").expect("cups.socket");
        assert_eq!(cups.listen, vec!["/run/cups/cups.sock (Stream)"]);
        let ssh = unit(&u, "ssh.socket").expect("ssh.socket");
        assert_eq!(ssh.listen, vec!["0.0.0.0:22 (Stream)", "[::]:22 (Stream)"]);
        let ufw = unit(&u, "ufw.service").expect("ufw");
        assert!(ufw.active() && ufw.sub_state == "exited");
        assert!(
            !unit(&u, "firewalld.service")
                .expect("firewalld")
                .installed()
        );
        assert!(unit(&u, "nope.service").is_none());
        assert!(parse_systemctl_show("\n\nnoequals\nFoo=1\n\n").is_empty());
        // An empty Listen= (socket without addresses) adds nothing.
        let e = parse_systemctl_show("Id=x.socket\nListen=\n");
        assert!(e[0].listen.is_empty());
    }

    #[test]
    fn readiness() {
        let r = evaluate_services(&parse_systemctl_show(SHOW));
        assert!(r.libvirt_active && r.libvirt_installed);
        assert_eq!(r.libvirt_unit, "libvirtd.service");
        assert!(!r.networkd_active && r.networkd_masked);
        assert!(r.network_manager_active);
        let none = evaluate_services(&[]);
        assert!(!none.libvirt_active && !none.libvirt_installed && !none.networkd_masked);
        let modular = evaluate_services(&[
            UnitState {
                id: "virtqemud.socket".into(),
                load_state: "loaded".into(),
                active_state: "inactive".into(),
                ..Default::default()
            },
            UnitState {
                id: "libvirtd.service".into(),
                load_state: "not-found".into(),
                ..Default::default()
            },
        ]);
        assert!(!modular.libvirt_active && modular.libvirt_installed);
        assert_eq!(modular.libvirt_unit, "virtqemud.socket");
    }
}
