//! Requirements: APP-001, APP-002, NET-001, NET-010, VM-001, D09
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426743ff-9a3b-46e8-b5d3-1d8968e2e852
//!
//! Activation plan with rollback (design 4.3, D09), end to end through the
//! controller API, the real privileged helper on its SEQPACKET socket and
//! the fake guest over mTLS:
//!
//! * the happy path captures the host network, applies the bridge
//!   topology (helper verifies the NIC identities and writes the networkd
//!   files), loads the boot guard, starts the VM with its links down,
//!   bootstraps the guest (mTLS), applies the configuration, raises the
//!   links once the guest is healthy and releases the boot guard; the
//!   route guard `inet vopnsense_failclosed` loaded with the boot guard
//!   stays loaded and persisted;
//! * a failed bootstrap undoes the completed steps in reverse order: the
//!   VM is stopped, the boot guard is removed from the (modelled) kernel,
//!   the host network is restored from the pre-activation capture by the
//!   helper and only then the route guard is removed with its persisted
//!   file; the configuration stays unapplied;
//! * if rollback itself fails, the operator can restore the original
//!   Ubuntu profiles over the local socket before any revision exists.
//!   A damaged backup is rejected before the host changes;
//! * a failing topology step (networkd reload, or NICs that never join
//!   their bridges) cleans up after itself: the helper restores the
//!   pre-activation capture, so no staged vOPNsense networkd file stays
//!   behind for the next reload or reboot.

use vop_domain::operation::{OperationState, RollbackOutcome};
use vop_itest::Itest;
use vopnsensed::testkit::valid_config;

fn pos(ops: &[String], name: &str) -> usize {
    ops.iter()
        .position(|o| o == name)
        .unwrap_or_else(|| panic!("{name} not requested: {ops:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activation_happy_path_through_the_real_helper() {
    let h = Itest::new().await.expect("harness");
    let op = h.activate(valid_config()).await.expect("activate");
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "{op:?} failed={:?}",
        h.privileged.failed()
    );
    let ops = h.priv_ops();
    let capture = pos(&ops, "capture_host_network");
    let topo = pos(&ops, "apply_host_topology");
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let route_guard = pos(&ops, "nft_apply:vopnsense_failclosed");
    assert!(
        capture < topo && topo < guard && guard < route_guard,
        "{ops:?}"
    );
    // HW-04: the route guard stays after activation, persisted for boot
    assert!(
        h.helper.host.table_loaded("inet", "vopnsense_failclosed"),
        "{:?}",
        h.helper.host.tables()
    );
    assert!(
        h.host_path("/etc/nftables.d/vopnsense_failclosed.nft")
            .exists()
    );
    // The helper really did the work: journal, files, kernel model.
    let journal = h.helper.journal_ops();
    assert!(
        journal.iter().any(|j| j == "apply_host_topology:applied"),
        "{journal:?}"
    );
    assert!(
        journal.iter().any(|j| j == "capture_host_network:applied"),
        "{journal:?}"
    );
    let nd = h.host_path("/etc/systemd/network");
    assert!(nd.join("90-vopnsense-br-wan.netdev").exists());
    assert!(nd.join("00-vopnsense-port-enp2s0.network").exists());
    let captures = std::fs::read_dir(h.root_path.join("host-capture"))
        .expect("captures")
        .count();
    assert_eq!(captures, 1);
    assert!(
        h.until(10, |h| h.links_up()).await,
        "links raised once healthy"
    );
    assert!(h.vm_running());
    assert!(
        h.until(10, |h| !h
            .helper
            .host
            .table_loaded("bridge", "vopnsense_boot_guard"))
            .await,
        "boot guard released: {:?}",
        h.helper.host.tables()
    );
    assert!(h.ctx.setup.read().activated);
    assert!(h.ctx.config_txn.applied().expect("applied").is_some());
    // mTLS: every guest connection was mutually authenticated.
    assert!(h.guest.handshakes() > 0);
    assert!(h.guest.health_calls() > 0);
    assert_eq!(h.guest.refused(), 0);
    let (s, vm) = h.json("GET", "/vm", None).await;
    assert_eq!(s, 200);
    assert_eq!(vm["state"], "running");
    // Every privileged request carried a token the helper accepted.
    assert!(
        h.privileged.failed().is_empty(),
        "{:?}",
        h.privileged.failed()
    );
    assert!(
        h.helper
            .journal()
            .iter()
            .all(|e| e.peer_uid == vop_itest::helper::my_uid())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_bootstrap_rolls_back_in_reverse_order() {
    let h = Itest::new().await.expect("harness");
    h.provisioner.fail(Some("bootstrap"));
    let op = h.activate(valid_config()).await.expect("activate");
    // A complete rollback, not a partial one (Failed).
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    assert_eq!(op.rollback, Some(RollbackOutcome::Complete), "{op:?}");
    let ops = h.priv_ops();
    let topo = pos(&ops, "apply_host_topology");
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let route_guard = pos(&ops, "nft_apply:vopnsense_failclosed");
    let route_guard_off = pos(&ops, "nft_apply:vopnsense_failclosed:remove");
    let guard_off = pos(&ops, "nft_apply:vopnsense_boot_guard:remove");
    let restore = pos(&ops, "restore_host_network");
    // the route guard goes with the topology's undo, after the restore
    assert!(
        topo < guard
            && guard < route_guard
            && route_guard < guard_off
            && guard_off < restore
            && restore < route_guard_off,
        "undo in reverse order: {ops:?}"
    );
    assert!(
        !h.helper.host.table_loaded("inet", "vopnsense_failclosed"),
        "{:?}",
        h.helper.host.tables()
    );
    assert!(
        !h.host_path("/etc/nftables.d/vopnsense_failclosed.nft")
            .exists()
    );
    let journal = h.helper.journal_ops();
    assert!(
        journal.iter().any(|j| j == "restore_host_network:applied"),
        "{journal:?}"
    );
    assert!(
        !h.helper.host.table_loaded("bridge", "vopnsense_boot_guard"),
        "{:?}",
        h.helper.host.tables()
    );
    // The helper removed the vOPNsense networkd files again.
    let nd = h.host_path("/etc/systemd/network");
    assert!(!nd.join("90-vopnsense-br-wan.netdev").exists());
    assert!(!h.vm_running(), "VM stopped by the rollback");
    assert!(!h.links_up());
    assert!(!h.ctx.setup.read().activated);
    assert!(
        h.ctx.config_txn.applied().expect("applied").is_none(),
        "configuration not applied"
    );
    assert_eq!(
        h.provisioner.calls(),
        vec!["prepare_image", "prepare_disks", "bootstrap"]
    );
    assert!(!h.ctx.ports.guest.is_connected());
}

async fn restore_original(h: &Itest) -> vop_domain::operation::Operation {
    let (status, body) = h
        .json(
            "POST",
            "/network/deactivate-restore",
            Some(serde_json::json!({"confirmation": "DEACTIVATE"})),
        )
        .await;
    assert_eq!(status, 202, "{body}");
    h.wait_accepted(&body).await.expect("restore finished")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_activation_can_be_recovered_locally_after_a_failed_backup_check() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use vopnsense_privileged::{CommandOutput, commands};

    let h = Itest::new().await.expect("harness");
    let yaml = h.host_path("/etc/netplan/01-desktop.yaml");
    let wired = h.host_path("/etc/NetworkManager/system-connections/wired.nmconnection");
    let uuid = uuid::Uuid::new_v4();
    let netplan = "network:\n  version: 2\n  renderer: NetworkManager\n";
    let profile =
        format!("[connection]\nid=wired\nuuid={uuid}\ntype=ethernet\n[ipv4]\nmethod=auto\n");
    for (file, content) in [(&yaml, netplan), (&wired, profile.as_str())] {
        fs::create_dir_all(file.parent().expect("parent")).expect("directory");
        fs::write(file, content).expect("original file");
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).expect("private");
    }
    // Active at capture, disconnected after takeover. Fail the automatic
    // rollback once, after the helper has installed both network guards.
    h.helper.host.fail(
        &[commands::NMCLI, "-t"],
        CommandOutput::ok(format!("{uuid}:802-3-ethernet:enp1s0\n")),
        Some(1),
    );
    h.helper.host.fail(
        &[commands::NMCLI, "connection", "reload"],
        CommandOutput::fail(1, "NetworkManager could not reload"),
        Some(1),
    );
    h.provisioner.fail(Some("bootstrap"));
    let activation = h.activate(valid_config()).await.expect("activate");
    assert_eq!(activation.state, OperationState::Failed, "{activation:?}");
    assert!(h.ctx.config_txn.applied().expect("revision").is_none());
    assert!(h.helper.host.table_loaded("inet", "vopnsense_failclosed"));
    assert!(h.helper.paths.topology_file().exists());
    assert!(!h.vm_running());

    // A later manual repair modified the live files. Corrupt the saved
    // profile in the second source. Even the first source must be untouched.
    h.host.set_nics(Vec::new());
    h.ctx.areas.lifecycle.store(&h.ctx).invalidate();
    let (status, backups) = h.json("GET", "/network/host-captures", None).await;
    assert_eq!(status, 200);
    let id = backups["captures"][0]["id"].as_str().expect("original id");
    let saved = h
        .root_path
        .join("host-capture")
        .join(id)
        .join("files/1/wired.nmconnection");
    assert_eq!(fs::read_to_string(&saved).expect("backup"), profile);
    fs::write(&saved, "damaged").expect("damage simulated backup");
    fs::write(&yaml, "changed").expect("modify live netplan");
    fs::remove_file(&wired).expect("remove live profile");
    let before = h.priv_ops().len();
    let failed = restore_original(&h).await;
    assert_eq!(failed.state, OperationState::Failed, "{failed:?}");
    assert!(
        failed
            .message
            .as_deref()
            .is_some_and(|s| s.contains("checksum mismatch")),
        "{failed:?}"
    );
    assert_eq!(&h.priv_ops()[before..], ["validate_host_capture"]);
    assert_eq!(fs::read_to_string(&yaml).expect("live netplan"), "changed");
    assert!(!wired.exists());
    assert!(h.helper.host.table_loaded("inet", "vopnsense_failclosed"));

    // Repair the damaged backup using its original bytes. A fresh request
    // rechecks it and reconnects the same wired profile to the released NIC.
    fs::write(&saved, &profile).expect("repair simulated backup");
    let before = h.priv_ops().len();
    let restored = restore_original(&h).await;
    assert_eq!(restored.state, OperationState::Succeeded, "{restored:?}");
    let ops = h.priv_ops().split_off(before);
    let restore = pos(&ops, "restore_host_network");
    assert!(pos(&ops, "validate_host_capture") < restore);
    assert!(restore < pos(&ops, "nft_apply:vopnsense_failclosed:remove"));
    assert_eq!(fs::read_to_string(yaml).expect("restored netplan"), netplan);
    assert_eq!(
        fs::read_to_string(&wired).expect("restored profile"),
        profile
    );
    assert_eq!(
        fs::metadata(wired).expect("mode").permissions().mode() & 0o777,
        0o600
    );
    assert!(
        h.helper
            .host
            .calls()
            .contains(&commands::nmcli_connection_up(uuid, "enp1s0").argv())
    );
    assert!(!h.helper.paths.topology_file().exists());
    assert!(!h.helper.host.table_loaded("inet", "vopnsense_failclosed"));
    assert!(!h.ctx.setup.read().activated);
}

/// The topology step's own failure leaves no staged topology: the
/// pre-activation capture is restored by the helper.
async fn assert_topology_cleaned_up(h: &Itest, op: &vop_domain::operation::Operation, why: &str) {
    assert_ne!(op.state, OperationState::Succeeded, "{op:?}");
    let ops = h.priv_ops();
    assert!(
        !ops.iter().any(|o| o == "nft_apply:vopnsense_boot_guard"),
        "{ops:?}"
    );
    assert!(!h.vm_running());
    let failed = h.privileged.failed();
    assert!(
        failed
            .iter()
            .any(|(op, e)| op == "apply_host_topology" && e.contains(why)),
        "{failed:?}"
    );
    let restore = pos(&ops, "restore_host_network");
    assert!(pos(&ops, "apply_host_topology") < restore, "{ops:?}");
    let journal = h.helper.journal_ops();
    assert!(
        journal.iter().any(|j| j == "restore_host_network:applied"),
        "{journal:?}"
    );
    let nd = h.host_path("/etc/systemd/network");
    assert!(!nd.join("90-vopnsense-br-wan.netdev").exists());
    assert!(!nd.join("00-vopnsense-port-enp1s0.network").exists());
    assert!(
        op.message
            .as_deref()
            .is_some_and(|m| m.contains("restored from the capture")),
        "{op:?}"
    );
    // Every completed step before it was undone as well.
    assert_eq!(op.state, OperationState::RolledBack, "{op:?}");
    assert_eq!(op.rollback, Some(RollbackOutcome::Complete), "{op:?}");
    assert!(!h.ctx.setup.read().activated);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_refusal_of_the_topology_aborts_before_the_vm_starts() {
    let h = Itest::new().await.expect("harness");
    // networkd refuses the reload (once; the restore reloads again): the
    // helper has already written the topology files.
    h.helper.host.fail(
        &[vopnsense_privileged::commands::NETWORKCTL, "reload"],
        vopnsense_privileged::CommandOutput::fail(1, "networkd is not running"),
        Some(1),
    );
    let op = h.activate(valid_config()).await.expect("activate");
    assert_topology_cleaned_up(&h, &op, "networkd").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nics_that_never_join_their_bridges_are_rolled_back() {
    let h = Itest::new().await.expect("harness");
    // The NIC keeps its identity but never becomes a port of br-wan
    // (another configuration still manages it): verify_ports fails after
    // reload and reconfigure ran.
    h.helper.host.fail(
        &[
            vopnsense_privileged::commands::IP,
            "-j",
            "link",
            "show",
            "dev",
            "enp1s0",
        ],
        vopnsense_privileged::CommandOutput::ok(
            r#"[{"ifname":"enp1s0","address":"00:11:22:33:44:01","permaddr":"00:11:22:33:44:01"}]"#,
        ),
        None,
    );
    let op = h.activate(valid_config()).await.expect("activate");
    assert_topology_cleaned_up(&h, &op, "not effective").await;
}
