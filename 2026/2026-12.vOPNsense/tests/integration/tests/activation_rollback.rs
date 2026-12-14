//! Requirements: APP-001, APP-002, NET-001, NET-010, VM-001, D09
//!
//! Activation plan with rollback (design 4.3, D09), end to end through the
//! controller API, the real privileged helper on its SEQPACKET socket and
//! the fake guest over mTLS:
//!
//! * the happy path captures the host network, applies the bridge
//!   topology (helper verifies the NIC identities and writes the networkd
//!   files), loads the boot guard, starts the VM with its links down,
//!   bootstraps the guest (mTLS), applies the configuration, raises the
//!   links once the guest is healthy and releases the boot guard;
//! * a failed bootstrap undoes the completed steps in reverse order: the
//!   VM is stopped, the boot guard is removed from the (modelled) kernel
//!   and the host network is restored from the pre-activation capture by
//!   the helper; the configuration stays unapplied.

use vop_domain::operation::OperationState;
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
    assert!(capture < topo && topo < guard, "{ops:?}");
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
    assert!(
        matches!(
            op.state,
            OperationState::RolledBack | OperationState::Failed
        ),
        "{op:?}"
    );
    let ops = h.priv_ops();
    let topo = pos(&ops, "apply_host_topology");
    let guard = pos(&ops, "nft_apply:vopnsense_boot_guard");
    let guard_off = pos(&ops, "nft_apply:vopnsense_boot_guard:remove");
    let restore = pos(&ops, "restore_host_network");
    assert!(
        topo < guard && guard < guard_off && guard_off < restore,
        "undo in reverse order: {ops:?}"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn helper_refusal_of_the_topology_aborts_before_the_vm_starts() {
    let h = Itest::new().await.expect("harness");
    // networkd refuses the reload: the helper reports ExecutionFailed.
    h.helper.host.fail(
        &[vopnsense_privileged::commands::NETWORKCTL, "reload"],
        vopnsense_privileged::CommandOutput::fail(1, "networkd is not running"),
        None,
    );
    let op = h.activate(valid_config()).await.expect("activate");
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
            .any(|(op, e)| op == "apply_host_topology" && e.contains("networkd")),
        "{failed:?}"
    );
    assert!(!h.ctx.setup.read().activated);
}
