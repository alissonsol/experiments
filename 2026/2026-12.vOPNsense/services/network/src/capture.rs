//! Requirements: NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429cc777-a106-4a6a-bb95-9d4663317b73
//!
//! Capture before change and deactivate-and-restore (design 12.1, NET-010).
//!
//! * [`capture_plan`] lists exactly what `CaptureHostNetwork` copies into
//!   `<root>/host-capture/<id>/`: the netplan, NetworkManager, networkd and
//!   sysctl configuration directories, fixed-argv JSON dumps of links,
//!   addresses, routes, bridge VLANs and the nft ruleset, and the
//!   forwarding/bridge-netfilter sysctls.
//! * [`restore_plan`] is the ordered deactivate-and-restore procedure:
//!   stop the VM (confirmed), deactivate the fallback, remove every
//!   vOPNsense nft table, remove the vOPNsense host files, delete the
//!   bridges (releasing the physical NICs), restore the captured files,
//!   regenerate netplan's networkd/NM output, restore the sysctls, reload
//!   NetworkManager and networkd, reconfigure the released NICs, and
//!   optionally disable autostart. The VM, cache and telemetry are kept,
//!   and the operator is told that cables must be moved back by hand.
//! * [`RestorePlan::priv_ops`] maps the plan to privileged operations.

use crate::error::Result;
use crate::host_topology::TopologyFiles;
use crate::model::{BR_LAN, BR_WAN, HostNics};
use crate::nft::{NftFamily, NftTable, TABLE_BOOT_GUARD, TABLE_BRIDGE, TABLE_FALLBACK};
use crate::sysctl::{BRIDGE_NF_KEYS, IPV4_FORWARD, SysctlSetting};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use vop_contracts::api::HostCapture;
use vop_contracts::privileged::{PrivOp, ServiceAction, validate_ident};
use vop_domain::UtcTimestamp;

/// Directories copied by the capture (missing ones are recorded as absent).
pub const CAPTURE_DIRS: [&str; 6] = [
    "/etc/netplan",
    "/etc/NetworkManager/system-connections",
    "/etc/NetworkManager/conf.d",
    "/etc/systemd/network",
    "/etc/sysctl.d",
    "/etc/ppp/peers",
];

/// One command whose JSON output is stored in the capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCommand {
    /// Output file name inside the capture directory.
    pub output: String,
    /// Fixed argv (no shell).
    pub argv: Vec<String>,
}

/// What to capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturePlan {
    /// Capture identifier (`cap-<UTC timestamp>`).
    pub capture_id: String,
    /// Destination directory.
    pub dest_dir: PathBuf,
    /// Reason (pre-activation, pre-change).
    pub reason: String,
    /// Directories to copy recursively (preserving modes).
    pub dirs: Vec<PathBuf>,
    /// Command outputs.
    pub commands: Vec<CaptureCommand>,
    /// sysctl keys whose values are recorded.
    pub sysctls: Vec<String>,
}

impl CapturePlan {
    /// The capture summary in the API contract.
    pub fn summary(&self, captured_at: UtcTimestamp) -> HostCapture {
        let mut files: Vec<String> = self.dirs.iter().map(|d| d.display().to_string()).collect();
        files.extend(self.commands.iter().map(|c| c.output.clone()));
        files.push("sysctl.json".into());
        HostCapture {
            id: self.capture_id.clone(),
            captured_at,
            reason: self.reason.clone(),
            files,
        }
    }
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

/// Capture identifier for a timestamp: `cap-YYYYMMDDTHHMMSSmmmZ`.
pub fn capture_id(at: UtcTimestamp) -> String {
    let digits: String = at
        .to_rfc3339()
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (date, rest) = digits.split_at(digits.len().min(8));
    format!("cap-{date}T{rest}Z")
}

/// Builds the capture plan for `runtime_root`.
pub fn capture_plan(runtime_root: &Path, at: UtcTimestamp, reason: &str) -> CapturePlan {
    let id = capture_id(at);
    let mut sysctls = vec![
        IPV4_FORWARD.to_owned(),
        "net.ipv6.conf.all.forwarding".to_owned(),
    ];
    sysctls.extend(BRIDGE_NF_KEYS.iter().map(|k| (*k).to_owned()));
    for b in [BR_WAN, BR_LAN] {
        sysctls.push(format!("net.ipv6.conf.{b}.forwarding"));
    }
    CapturePlan {
        dest_dir: runtime_root.join("host-capture").join(&id),
        capture_id: id,
        reason: reason.to_owned(),
        dirs: CAPTURE_DIRS.iter().map(PathBuf::from).collect(),
        commands: vec![
            CaptureCommand {
                output: "ip-link.json".into(),
                argv: argv(&["ip", "-j", "-d", "link", "show"]),
            },
            CaptureCommand {
                output: "ip-addr.json".into(),
                argv: argv(&["ip", "-j", "address", "show"]),
            },
            CaptureCommand {
                output: "ip-route4.json".into(),
                argv: argv(&["ip", "-j", "-4", "route", "show", "table", "all"]),
            },
            CaptureCommand {
                output: "ip-route6.json".into(),
                argv: argv(&["ip", "-j", "-6", "route", "show", "table", "all"]),
            },
            CaptureCommand {
                output: "bridge-vlan.json".into(),
                argv: argv(&["bridge", "-j", "vlan", "show"]),
            },
            CaptureCommand {
                output: "nft-ruleset.json".into(),
                argv: argv(&["nft", "-j", "list", "ruleset"]),
            },
        ],
        sysctls,
    }
}

/// Fixed argv of [`RestoreStep::RegenerateNetplan`].
pub const NETPLAN_GENERATE_ARGV: [&str; 2] = ["netplan", "generate"];

/// One restore step, executed in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum RestoreStep {
    /// Stop the VM gracefully (operator-confirmed; the VM is not deleted).
    StopVm,
    /// Deactivate the fail-open fallback if active.
    FallbackDeactivate,
    /// Remove one vOPNsense nft table.
    RemoveNftTable {
        /// Removal ruleset.
        table: NftTable,
    },
    /// Remove the vOPNsense-owned host files.
    RemoveFiles {
        /// Absolute paths.
        paths: Vec<PathBuf>,
    },
    /// Restore the captured directories (`RestoreHostNetwork`).
    RestoreCapture {
        /// Capture identifier.
        capture_id: String,
    },
    /// Restore captured sysctl values.
    RestoreSysctls {
        /// Settings.
        settings: Vec<SysctlSetting>,
    },
    /// Delete the vOPNsense links (bridges, fallback VLAN devices).
    DeleteLinks {
        /// Interface names.
        names: Vec<String>,
    },
    /// Regenerate netplan's backend configuration from the restored
    /// `/etc/netplan` (the helper runs the fixed argv
    /// [`NETPLAN_GENERATE_ARGV`] when `netplan` is installed), so
    /// `/run/systemd/network` and NetworkManager match the captured state.
    RegenerateNetplan,
    /// Reload NetworkManager and systemd-networkd.
    ReloadNetworkServices,
    /// `networkctl reconfigure <ifaces>`: the physical NICs released from
    /// the deleted bridges pick up their restored configuration.
    Reconfigure {
        /// Interfaces.
        ifaces: Vec<String>,
    },
    /// Disable `vopnsensed` autostart (only if the operator chose it).
    DisableAutostart,
}

/// The deactivate-and-restore procedure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePlan {
    /// Capture restored.
    pub capture_id: String,
    /// Steps.
    pub steps: Vec<RestoreStep>,
    /// What is kept.
    pub kept: Vec<String>,
    /// Statements shown to the operator.
    pub disclosures: Vec<String>,
}

/// Builds the restore plan. `topology` gives the vOPNsense files to
/// remove; `nics` are the physical NICs released from the bridges;
/// `captured_sysctls` are the values recorded by the capture.
///
/// Order: the vOPNsense files go first and the bridges are deleted before
/// the captured configuration returns, so networkd never re-creates the
/// bridges and the NICs are no longer bridge ports when their restored
/// configuration is applied.
pub fn restore_plan(
    capture_id: &str,
    topology: &TopologyFiles,
    nics: &HostNics,
    captured_sysctls: &BTreeMap<String, String>,
    disable_autostart: bool,
) -> Result<RestorePlan> {
    validate_ident("capture_id", capture_id)
        .map_err(|e| crate::error::NetworkError::invalid("capture_id", e.to_string()))?;
    let mut steps = vec![RestoreStep::StopVm, RestoreStep::FallbackDeactivate];
    for (family, name) in [
        (NftFamily::Inet, TABLE_FALLBACK),
        (NftFamily::Bridge, TABLE_BRIDGE),
        (NftFamily::Bridge, TABLE_BOOT_GUARD),
    ] {
        steps.push(RestoreStep::RemoveNftTable {
            table: NftTable::removal(family, name)?,
        });
    }
    steps.push(RestoreStep::RemoveFiles {
        paths: topology.install_paths(),
    });
    steps.push(RestoreStep::DeleteLinks {
        names: vec![BR_WAN.to_owned(), BR_LAN.to_owned()],
    });
    steps.push(RestoreStep::RestoreCapture {
        capture_id: capture_id.to_owned(),
    });
    steps.push(RestoreStep::RegenerateNetplan);
    let mut settings = Vec::new();
    for (k, v) in captured_sysctls {
        // Only allowlisted keys with a 0/1 value can be restored.
        if let Ok(s) = SysctlSetting::new(k.clone(), v.trim()) {
            settings.push(s);
        }
    }
    steps.push(RestoreStep::RestoreSysctls { settings });
    steps.push(RestoreStep::ReloadNetworkServices);
    steps.push(RestoreStep::Reconfigure {
        ifaces: vec![nics.wan.clone(), nics.lan.clone()],
    });
    if disable_autostart {
        steps.push(RestoreStep::DisableAutostart);
    }
    Ok(RestorePlan {
        capture_id: capture_id.to_owned(),
        steps,
        kept: vec![
            "OPNsense VM and its disks".into(),
            "cache".into(),
            "telemetry".into(),
            "configuration revisions".into(),
        ],
        disclosures: vec![
            "Physical cables must be moved back to the previous router by hand.".into(),
            "A removed router cannot be restored by software.".into(),
            "Host connectivity returns only as far as the captured configuration provided it."
                .into(),
        ],
    })
}

impl RestorePlan {
    /// Privileged operations for the host-side steps, in order. `StopVm`,
    /// `RemoveFiles`, `DeleteLinks`, `RegenerateNetplan`,
    /// `ReloadNetworkServices` and `Reconfigure` are part of the helper's
    /// `RestoreHostNetwork` and VM stop paths (executed in the order of
    /// [`RestorePlan::steps`]) and produce no separate operation.
    pub fn priv_ops(&self) -> Vec<PrivOp> {
        let mut ops = Vec::new();
        for s in &self.steps {
            match s {
                RestoreStep::FallbackDeactivate => ops.push(PrivOp::FallbackDeactivate),
                RestoreStep::RemoveNftTable { table } => ops.push(table.priv_op()),
                RestoreStep::RestoreCapture { capture_id } => {
                    ops.push(PrivOp::RestoreHostNetwork {
                        capture_id: capture_id.clone(),
                    })
                }
                RestoreStep::RestoreSysctls { settings } => {
                    ops.extend(settings.iter().map(SysctlSetting::priv_op))
                }
                RestoreStep::DisableAutostart => ops.push(PrivOp::ServiceControl {
                    unit: "vopnsensed.service".into(),
                    action: ServiceAction::Disable,
                }),
                RestoreStep::StopVm
                | RestoreStep::RemoveFiles { .. }
                | RestoreStep::DeleteLinks { .. }
                | RestoreStep::RegenerateNetplan
                | RestoreStep::ReloadNetworkServices
                | RestoreStep::Reconfigure { .. } => {}
            }
        }
        ops
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_topology::HostTopology;
    use crate::model::HostNics;
    use crate::test_fixtures::{NOW, dual_stack};

    #[test]
    fn capture() {
        let p = capture_plan(Path::new("/srv/vopnsense"), NOW, "pre-activation");
        assert_eq!(p.capture_id, "cap-20261213T120000000Z");
        validate_ident("capture_id", &p.capture_id).expect("ident");
        assert!(p.dest_dir.ends_with("host-capture/cap-20261213T120000000Z"));
        assert!(p.dirs.contains(&PathBuf::from("/etc/netplan")));
        assert!(
            p.commands
                .iter()
                .all(|c| !c.argv.iter().any(|a| a.contains(' ')))
        );
        assert!(p.sysctls.contains(&"net.ipv4.ip_forward".to_owned()));
        let s = p.summary(NOW);
        assert_eq!(s.id, p.capture_id);
        assert!(s.files.contains(&"nft-ruleset.json".to_owned()));
    }

    #[test]
    fn restore() {
        let cfg = dual_stack();
        let nics = HostNics::from_config(&cfg).expect("nics");
        let topo = HostTopology::from_config(&cfg, &nics)
            .expect("t")
            .render()
            .expect("r");
        let mut cap = BTreeMap::new();
        cap.insert("net.ipv4.ip_forward".to_owned(), "0\n".to_owned());
        cap.insert("net.ipv6.conf.all.forwarding".to_owned(), "0".to_owned());
        let p = restore_plan("cap-1", &topo, &nics, &cap, true).expect("plan");
        assert_eq!(p.steps[0], RestoreStep::StopVm);
        assert!(matches!(
            p.steps.last(),
            Some(RestoreStep::DisableAutostart)
        ));
        let ops = p.priv_ops();
        assert_eq!(ops[0], PrivOp::FallbackDeactivate);
        assert!(ops.iter().all(|o| o.validate().is_ok()), "{ops:#?}");
        assert!(ops.contains(&PrivOp::RestoreHostNetwork {
            capture_id: "cap-1".into()
        }));
        assert_eq!(
            ops.iter()
                .filter(|o| matches!(o, PrivOp::NftApply { .. }))
                .count(),
            3
        );
        // Both captured keys are on the helper allowlist (`all.forwarding`
        // since the IPv6 fallback routing extension).
        assert_eq!(
            ops.iter()
                .filter(|o| matches!(o, PrivOp::SetSysctl { .. }))
                .count(),
            2
        );
        assert!(p.disclosures[0].contains("cables"));
        let RestoreStep::RemoveFiles { paths } = &p.steps[5] else {
            panic!("remove files")
        };
        assert_eq!(paths.len(), 9);
        // Ordering (NET-010): files removed, bridges deleted, capture
        // restored, netplan regenerated, services reloaded, NICs
        // reconfigured.
        let pos = |f: &dyn Fn(&RestoreStep) -> bool| p.steps.iter().position(f).expect("step");
        let remove = pos(&|s| matches!(s, RestoreStep::RemoveFiles { .. }));
        let delete = pos(&|s| matches!(s, RestoreStep::DeleteLinks { .. }));
        let restore = pos(&|s| matches!(s, RestoreStep::RestoreCapture { .. }));
        let netplan = pos(&|s| matches!(s, RestoreStep::RegenerateNetplan));
        let reload = pos(&|s| matches!(s, RestoreStep::ReloadNetworkServices));
        let reconf = pos(&|s| matches!(s, RestoreStep::Reconfigure { .. }));
        assert!(
            remove < delete
                && delete < restore
                && restore < netplan
                && netplan < reload
                && reload < reconf
        );
        assert_eq!(
            p.steps[reconf],
            RestoreStep::Reconfigure {
                ifaces: vec!["enp1s0".into(), "enp2s0".into()]
            }
        );
        assert_eq!(
            p.steps[delete],
            RestoreStep::DeleteLinks {
                names: vec!["br-wan".into(), "br-lan".into()]
            }
        );
        assert_eq!(NETPLAN_GENERATE_ARGV, ["netplan", "generate"]);
        let p = restore_plan("cap-1", &topo, &nics, &cap, false).expect("plan");
        assert!(!p.steps.contains(&RestoreStep::DisableAutostart));
        assert!(restore_plan("../x", &topo, &nics, &cap, false).is_err());
    }
}
