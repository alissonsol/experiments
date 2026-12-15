//! Requirements: PRE-001, PRE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4254dab8-3aad-476e-b530-8761e3ea0e46
//!
//! systemd unit state from `systemctl show --property=... <unit>...` and
//! the evaluation of the services vOPNsense depends on (libvirt, either the
//! monolithic `libvirtd` or the modular `virtqemud`, and
//! `systemd-networkd`).

use serde::{Deserialize, Serialize};

/// Properties requested from `systemctl show`.
pub const SHOW_PROPERTIES: &str = "--property=Id,LoadState,ActiveState,SubState,UnitFileState";

/// Units queried by discovery.
pub const QUERIED_UNITS: [&str; 6] = [
    "libvirtd.service",
    "libvirtd.socket",
    "virtqemud.service",
    "virtqemud.socket",
    "systemd-networkd.service",
    "NetworkManager.service",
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
        assert_eq!(u.len(), 6);
        assert_eq!(u[0].id, "libvirtd.service");
        assert!(u[0].active() && u[0].installed());
        assert_eq!(u[1].sub_state, "listening");
        assert!(!u[2].installed());
        assert!(u[4].masked());
        assert_eq!(u[3].unit_file_state, "");
        assert!(parse_systemctl_show("\n\nnoequals\nFoo=1\n\n").is_empty());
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
