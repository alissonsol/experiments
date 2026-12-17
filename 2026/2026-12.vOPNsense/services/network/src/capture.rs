//! Requirements: NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429cc777-a106-4a6a-bb95-9d4663317b73
//!
//! Capture before change and deactivate-and-restore (design 12.1, NET-010).
//!
//! * [`capture_plan`] lists exactly what `CaptureHostNetwork` writes into
//!   `<root>/host-capture/<id>/`: the netplan, NetworkManager and networkd
//!   configuration directories, the fixed-argv dumps of addresses, links
//!   and routes (`ip -j`) and of the nft ruleset (`nft list ruleset`,
//!   text), and `manifest.json`, which also holds the forwarding and
//!   bridge-netfilter sysctl values (the names come from
//!   [`vop_contracts::privileged::HOST_NETWORK_CAPTURE_OUTPUTS`] and
//!   [`vop_contracts::privileged::HOST_NETWORK_CAPTURE_MANIFEST`], which
//!   the helper uses as well).
//! * [`restore_plan`] is the ordered deactivate-and-restore procedure:
//!   stop the VM (confirmed), deactivate the fallback, remove the
//!   vOPNsense bridge, fallback and boot guard tables, then the helper's
//!   `RestoreHostNetwork`: remove the vOPNsense host files, delete the
//!   bridges (releasing the physical NICs), restore the captured files,
//!   regenerate netplan's networkd/NM output, reload networkd and
//!   NetworkManager, reconfigure the released NICs, restore the captured
//!   sysctls from its manifest and remove the persisted boot guard. Only
//!   then the route guard (`inet vopnsense_failclosed`, once the bridges
//!   it closes are gone and forwarding is back at its captured value; the
//!   helper deletes its persisted file with it), and optionally disable
//!   autostart. The VM, cache and telemetry are kept, and the operator is
//!   told that cables must be moved back by hand.
//! * [`RestorePlan::priv_ops`] maps the plan to privileged operations.
//!   [`restore_ops`] supplies the same host recovery operations without
//!   requiring an applied revision or a working NIC inventory.

use crate::error::Result;
use crate::host_topology::TopologyFiles;
use crate::model::{BR_LAN, BR_WAN, HostNics};
use crate::nft::{
    NftFamily, NftTable, TABLE_BOOT_GUARD, TABLE_BRIDGE, TABLE_FALLBACK, route_guard_off,
};
use crate::sysctl::{BRIDGE_NF_KEYS, IPV4_FORWARD};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use vop_contracts::api::HostCapture;
use vop_contracts::privileged::{
    HOST_NETWORK_CAPTURE_MANIFEST, HOST_NETWORK_CAPTURE_OUTPUTS, PrivOp, ServiceAction,
    validate_ident,
};
use vop_domain::UtcTimestamp;

/// Directories copied by the capture (missing ones are recorded as absent):
/// the helper's capture sources
/// ([`vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS`]). `/etc/sysctl.d`
/// and `/etc/ppp/peers` are not copied; the forwarding and bridge-netfilter
/// sysctls are recorded as values instead.
pub const CAPTURE_DIRS: [&str; 4] = vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS;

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
    /// sysctl keys whose values are recorded (in the manifest).
    pub sysctls: Vec<String>,
}

impl CapturePlan {
    /// The capture summary in the API contract: the copied directories,
    /// the command outputs and the manifest, which holds the sysctl
    /// values. Exactly the names the helper writes.
    pub fn summary(&self, captured_at: UtcTimestamp) -> HostCapture {
        let mut files: Vec<String> = self.dirs.iter().map(|d| d.display().to_string()).collect();
        files.extend(self.commands.iter().map(|c| c.output.clone()));
        files.push(HOST_NETWORK_CAPTURE_MANIFEST.into());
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
        commands: HOST_NETWORK_CAPTURE_OUTPUTS
            .iter()
            .zip(CAPTURE_ARGV)
            .map(|(output, a)| CaptureCommand {
                output: (*output).to_owned(),
                argv: argv(a),
            })
            .collect(),
        sysctls,
    }
}

/// The helper's capture commands, in the order of
/// [`HOST_NETWORK_CAPTURE_OUTPUTS`] (no `bridge vlan` dump: the topology
/// sets no bridge VLANs on the host side).
const CAPTURE_ARGV: [&[&str]; 5] = [
    &["ip", "-j", "addr", "show"],
    &["ip", "-j", "link", "show"],
    &["ip", "-j", "route", "show", "table", "all"],
    &["ip", "-j", "-6", "route", "show", "table", "all"],
    &["nft", "list", "ruleset"],
];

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
    /// Restore the sysctl values the capture recorded (forwarding, bridge
    /// netfilter). Part of `RestoreHostNetwork`: the values are in the
    /// capture's root-only manifest, which only the helper reads.
    RestoreSysctls,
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
/// remove; `nics` are the physical NICs released from the bridges. The
/// captured sysctl values are restored by the helper from the capture's
/// manifest ([`RestoreStep::RestoreSysctls`]).
///
/// Order: the vOPNsense files go first and the bridges are deleted before
/// the captured configuration returns, so networkd never re-creates the
/// bridges and the NICs are no longer bridge ports when their restored
/// configuration is applied. The steps from [`RestoreStep::RemoveFiles`]
/// to [`RestoreStep::RestoreSysctls`] are the helper's
/// `RestoreHostNetwork`, in the order it runs them; the route guard goes
/// after it.
pub fn restore_plan(
    capture_id: &str,
    topology: &TopologyFiles,
    nics: &HostNics,
    disable_autostart: bool,
) -> Result<RestorePlan> {
    build_plan(capture_id, Some((topology, nics)), disable_autostart)
}

/// Host recovery needs only the capture id. The helper reads its own
/// topology record to release and reconfigure the original ports. The
/// controller can persist deactivation before [`disable_autostart_op`].
pub fn restore_ops(capture_id: &str) -> Result<Vec<PrivOp>> {
    Ok(build_plan(capture_id, None, false)?.priv_ops())
}

/// Disable autostart after the network has been restored.
pub fn disable_autostart_op() -> PrivOp {
    PrivOp::ServiceControl {
        unit: "vopnsensed.service".into(),
        action: ServiceAction::Disable,
    }
}

fn build_plan(
    capture_id: &str,
    details: Option<(&TopologyFiles, &HostNics)>,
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
    if let Some((topology, _)) = details {
        steps.push(RestoreStep::RemoveFiles {
            paths: topology.install_paths(),
        });
    }
    steps.push(RestoreStep::DeleteLinks {
        names: vec![BR_WAN.to_owned(), BR_LAN.to_owned()],
    });
    steps.push(RestoreStep::RestoreCapture {
        capture_id: capture_id.to_owned(),
    });
    steps.push(RestoreStep::RegenerateNetplan);
    steps.push(RestoreStep::ReloadNetworkServices);
    if let Some((_, nics)) = details {
        steps.push(RestoreStep::Reconfigure {
            ifaces: vec![nics.wan.clone(), nics.lan.clone()],
        });
    }
    steps.push(RestoreStep::RestoreSysctls);
    // The route guard closes host routing on br-wan/br-lan whatever the
    // forwarding sysctls say: it goes only after `RestoreHostNetwork`
    // deleted the bridges and put the captured forwarding values back (if
    // that fails, the host stays closed). A deleting script also removes
    // the persisted `/etc/nftables.d/vopnsense_failclosed.nft`.
    steps.push(RestoreStep::RemoveNftTable {
        table: route_guard_off()?,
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
    /// Privileged operations for the host-side steps, in order. `StopVm`
    /// is the VM stop path; `RemoveFiles`, `DeleteLinks`,
    /// `RegenerateNetplan`, `ReloadNetworkServices`, `Reconfigure` and
    /// `RestoreSysctls` are part of the helper's `RestoreHostNetwork`
    /// (mapped from `RestoreCapture`); they produce no separate
    /// operation.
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
                RestoreStep::DisableAutostart => ops.push(disable_autostart_op()),
                RestoreStep::StopVm
                | RestoreStep::RemoveFiles { .. }
                | RestoreStep::DeleteLinks { .. }
                | RestoreStep::RegenerateNetplan
                | RestoreStep::ReloadNetworkServices
                | RestoreStep::Reconfigure { .. }
                | RestoreStep::RestoreSysctls => {}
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
        assert!(s.files.contains(&"nft-ruleset.nft".to_owned()));
    }

    #[test]
    fn capture_summary_names_what_the_helper_writes() {
        // The helper writes the four directories (files/<n>/), the five
        // command outputs and manifest.json (which holds the sysctls);
        // nothing else. No sysctl.json, no bridge-vlan.json, and the nft
        // dump is text (`nft list ruleset`), not JSON.
        let p = capture_plan(Path::new("/srv/vopnsense"), NOW, "pre-activation");
        let s = p.summary(NOW);
        let mut expected: Vec<String> = vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS
            .iter()
            .chain(HOST_NETWORK_CAPTURE_OUTPUTS.iter())
            .map(|f| (*f).to_owned())
            .collect();
        expected.push("manifest.json".into());
        assert_eq!(s.files, expected);
        for gone in ["sysctl.json", "bridge-vlan.json", "nft-ruleset.json"] {
            assert!(!s.files.iter().any(|f| f == gone), "{gone}");
        }
        let argvs: Vec<String> = p.commands.iter().map(|c| c.argv.join(" ")).collect();
        assert_eq!(
            argvs,
            [
                "ip -j addr show",
                "ip -j link show",
                "ip -j route show table all",
                "ip -j -6 route show table all",
                "nft list ruleset",
            ]
        );
    }

    #[test]
    fn capture_dirs_are_what_the_helper_copies() {
        // HW-05 G4b: the recorded summary must not name directories the
        // helper's CaptureHostNetwork does not copy (its production
        // capture sources are built from the same contract list).
        let p = capture_plan(Path::new("/srv/vopnsense"), NOW, "pre-activation");
        let expected: Vec<PathBuf> = vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(p.dirs, expected);
        let s = p.summary(NOW);
        for d in ["/etc/sysctl.d", "/etc/ppp/peers"] {
            assert!(!s.files.iter().any(|f| f == d), "{d} is not copied");
        }
    }

    #[test]
    fn restore() {
        let cfg = dual_stack();
        let nics = HostNics::from_config(&cfg).expect("nics");
        let topo = HostTopology::from_config(&cfg, &nics)
            .expect("t")
            .render()
            .expect("r");
        let p = restore_plan("cap-1", &topo, &nics, true).expect("plan");
        assert_eq!(p.steps[0], RestoreStep::StopVm);
        assert!(matches!(
            p.steps.last(),
            Some(RestoreStep::DisableAutostart)
        ));
        let ops = p.priv_ops();
        let mut recovery = restore_ops("cap-1").expect("recovery without live NICs");
        recovery.push(disable_autostart_op());
        assert_eq!(recovery, ops);
        assert!(restore_ops("../x").is_err());
        assert_eq!(ops[0], PrivOp::FallbackDeactivate);
        assert!(ops.iter().all(|o| o.validate().is_ok()), "{ops:#?}");
        assert!(ops.contains(&PrivOp::RestoreHostNetwork {
            capture_id: "cap-1".into()
        }));
        assert_eq!(
            ops.iter()
                .filter(|o| matches!(o, PrivOp::NftApply { .. }))
                .count(),
            4
        );
        // The route guard is removed only after the restore deleted the
        // bridges it closes.
        let at = |f: &dyn Fn(&PrivOp) -> bool| ops.iter().position(f).expect("op");
        let restored = at(&|o| matches!(o, PrivOp::RestoreHostNetwork { .. }));
        let guard_off = at(&|o| {
            matches!(o, PrivOp::NftApply { table, ruleset }
                if table == "vopnsense_failclosed"
                    && ruleset.ends_with("delete table inet vopnsense_failclosed\n"))
        });
        assert!(restored < guard_off, "{ops:#?}");
        assert!(ops[..restored].iter().all(
            |o| !matches!(o, PrivOp::NftApply { table, .. } if table == "vopnsense_failclosed")
        ));
        // The sysctls come back inside RestoreHostNetwork (from the
        // capture's root-only manifest): no separate SetSysctl operation.
        assert!(
            !ops.iter().any(|o| matches!(o, PrivOp::SetSysctl { .. })),
            "{ops:#?}"
        );
        assert_eq!(ops.len(), 7, "{ops:#?}");
        assert!(p.disclosures[0].contains("cables"));
        let RestoreStep::RemoveFiles { paths } = &p.steps[5] else {
            panic!("remove files")
        };
        assert_eq!(paths.len(), 9);
        // Ordering (NET-010), as the helper runs RestoreHostNetwork: files
        // removed, bridges deleted, capture restored, netplan regenerated,
        // services reloaded, NICs reconfigured, sysctls restored; the
        // route guard only after all of it.
        let pos = |f: &dyn Fn(&RestoreStep) -> bool| p.steps.iter().position(f).expect("step");
        let remove = pos(&|s| matches!(s, RestoreStep::RemoveFiles { .. }));
        let delete = pos(&|s| matches!(s, RestoreStep::DeleteLinks { .. }));
        let restore = pos(&|s| matches!(s, RestoreStep::RestoreCapture { .. }));
        let netplan = pos(&|s| matches!(s, RestoreStep::RegenerateNetplan));
        let reload = pos(&|s| matches!(s, RestoreStep::ReloadNetworkServices));
        let reconf = pos(&|s| matches!(s, RestoreStep::Reconfigure { .. }));
        let sysctls = pos(&|s| matches!(s, RestoreStep::RestoreSysctls));
        let route_guard = pos(
            &|s| matches!(s, RestoreStep::RemoveNftTable { table } if table.name == "vopnsense_failclosed"),
        );
        assert!(
            remove < delete
                && delete < restore
                && restore < netplan
                && netplan < reload
                && reload < reconf
                && reconf < sysctls
                && sysctls < route_guard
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
        let p = restore_plan("cap-1", &topo, &nics, false).expect("plan");
        assert!(!p.steps.contains(&RestoreStep::DisableAutostart));
        assert!(restore_plan("../x", &topo, &nics, false).is_err());
    }
}
