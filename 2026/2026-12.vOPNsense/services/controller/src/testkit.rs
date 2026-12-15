//! Requirements: QUAL-001, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42065ec4-6e2a-4057-b306-6d2a4b5ec829
//!
//! Test support shared by the controller's unit tests, the functional
//! areas and the integration crate (`tests/integration`): a complete,
//! valid [`DesiredConfig`] and the fake application builder
//! ([`crate::app::AppContext::fake`]). Nothing here touches the host.

use std::path::PathBuf;
use vop_domain::config::{DesiredConfig, NetCfg, RaMode, V6Addressing, V6NetCfg, VlanCfg};
use vop_domain::ids::Actor;
use vop_domain::network::{NicIdentity, NicKind};

/// A complete configuration that passes `DesiredConfig::validate`
/// (two NICs, untagged LAN, one dual-stack VLAN).
pub fn valid_config() -> DesiredConfig {
    let mut c = DesiredConfig::default();
    c.storage.runtime_root = Some(PathBuf::from("/srv/vopnsense"));
    c.interfaces.wan = nic("0000:01:00.0", "00:11:22:33:44:01", "enp1s0");
    c.interfaces.lan = nic("0000:02:00.0", "00:11:22:33:44:02", "enp2s0");
    let mut iot = NetCfg {
        name: "IoT".into(),
        v4: "192.168.20.0/24".parse().ok(),
        gw4: "192.168.20.1".parse().ok(),
        ..NetCfg::default()
    };
    if let (Some(d), Ok(start), Ok(end)) = (
        iot.dhcp4.as_mut(),
        "192.168.20.100".parse(),
        "192.168.20.199".parse(),
    ) {
        d.pool_start = start;
        d.pool_end = end;
    }
    iot.v6 = Some(V6NetCfg {
        addressing: V6Addressing::Track { pd_subnet_id: 20 },
        ra: RaMode::Slaac,
        dhcp6_range: None,
    });
    c.vlans.push(VlanCfg { id: 20, net: iot });
    c
}

fn nic(pci: &str, mac: &str, name: &str) -> Option<NicIdentity> {
    Some(NicIdentity {
        pci_path: pci.into(),
        perm_mac: mac.parse().ok()?,
        name: name.into(),
        kind: NicKind::Ethernet,
    })
}

/// The operator used by tests (uid 1000).
pub fn operator() -> Actor {
    Actor {
        uid: 1000,
        user: "operator".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::validation::has_errors;

    #[test]
    fn valid_config_validates() {
        let issues = valid_config().validate();
        assert!(!has_errors(&issues), "{issues:?}");
        assert_eq!(operator().uid, 1000);
        assert!(nic("x", "not-a-mac", "n").is_none());
    }
}
