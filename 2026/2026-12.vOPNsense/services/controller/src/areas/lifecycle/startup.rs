//! Requirements: APP-005, APP-006, PRE-003, VM-001, VM-003, VM-005, FAIL-006, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e3a99c-f816-4661-ad92-c4780a089755
//!
//! Startup sequence of the system service (design 4.4):
//!
//! 1. nothing activated (no applied revision, no VM, or the persisted
//!    `activated` flag unset: deactivated or rolled back) →
//!    `ConfigurationRequired`;
//! 2. prerequisites (DEV-001 gate, packages, services) → blocking reasons
//!    keep the controller in `CheckingPrerequisites` with an alarm;
//! 3. the persisted VM identity and the capability set of the applied
//!    configuration; the persisted WAN/LAN identities (NET-002: a missing
//!    NIC fails its capability with a critical alarm and the VM stays
//!    down); a persisted VM-005 limit keeps the VM down (`Error`) until an
//!    operator restart;
//!    the host bridges `br-wan`/`br-lan` with their role NICs (T+3; a
//!    missing piece raises a critical alarm and keeps a stopped VM down).
//!    At boot the service may be faster than the NIC drivers and
//!    systemd-networkd, so a stopped VM first waits up to
//!    [`TOPOLOGY_POLLS`] polls (30 s) for both, without an alarm. The
//!    sequence runs after the service reported itself ready, so the wait
//!    does not count against the unit's start timeout;
//! 4. boot guard → VM started with its links down → guest link →
//!    recovery in boot mode, which raises the links and releases the guard
//!    only once guest health is independently verified (an already running
//!    VM is adopted without interrupting it);
//! 5. supervision: libvirt event pump, heartbeat/health feeder, fallback
//!    profile renderer, VM-003 foreign VM watch.
//!
//! The `Starting` phase ends when recovery leaves boot mode (or when the
//! sequence stops with a reason).

use super::{capabilities, host, recovery, support, vm};
use crate::app::AppState;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use uuid::Uuid;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::CapabilityId;
use vop_domain::config::DesiredConfig;
use vop_domain::security::Component;
use vop_domain::state::LifecyclePhase;
use vop_network::HostNics;

/// Alarm code of unmet prerequisites at startup.
pub const PREREQ_ALARM: &str = "prerequisites";
/// Alarm code of a failed startup.
pub const STARTUP_ALARM: &str = "startup";
/// Alarm code of a configured role NIC missing at startup (NET-002).
pub const NIC_ALARM: &str = "nic-identity";

/// Alarm code of a missing host bridge topology (design 4.4 T+3).
pub const TOPOLOGY_ALARM: &str = "host-bridges";

/// Checks of the NICs and bridges before a stopped VM is given up on, one
/// per `Tuning::poll` (500 ms).
const TOPOLOGY_POLLS: u32 = 60;

/// Verifies the persisted WAN/LAN identities against the inventory
/// (design 12.5, NET-002). A missing identity fails its capability and
/// raises a critical alarm; no other NIC is substituted.
pub async fn verify_nics(ctx: &AppState, cfg: &DesiredConfig) -> Result<HostNics, String> {
    match support::host_nics(ctx, cfg).await {
        Ok(n) => {
            ctx.state.clear_alarm(NIC_ALARM);
            Ok(n)
        }
        Err(why) => {
            let ports = ctx.areas.lifecycle.ports(ctx);
            let inv = ports
                .host
                .inventory(None, support::vm_uuid(ctx), &support::roles(Some(cfg)))
                .await;
            for c in vop_network::validate::resolve_roles(cfg, &inv.nics).failed_capabilities() {
                capabilities::mark(ctx, c, false, "the configured NIC is missing (NET-002)");
            }
            ctx.state
                .raise_alarm(NIC_ALARM, AlarmSeverity::Critical, Component::Host, &why);
            Err(why)
        }
    }
}

/// What is missing of `br-wan` and `br-lan` with their role NICs.
async fn bridge_problems(ctx: &AppState, nics: &HostNics) -> Vec<(CapabilityId, String)> {
    let ports = ctx.areas.lifecycle.ports(ctx);
    let mut problems = Vec::new();
    for (bridge, nic, cap) in [
        ("br-wan", &nics.wan, CapabilityId::Wan),
        ("br-lan", &nics.lan, CapabilityId::Lan),
    ] {
        match ports.host.bridge_members(bridge).await {
            None => problems.push((cap, format!("the host bridge {bridge} does not exist"))),
            Some(m) if !m.iter().any(|x| x == nic) => problems.push((
                cap,
                format!("{nic} is not a port of the host bridge {bridge}"),
            )),
            Some(_) => {}
        }
    }
    problems
}

/// Waits until the role NICs and the bridges are there, at most
/// [`TOPOLOGY_POLLS`] polls. Reports nothing: the checks after it do.
async fn wait_for_topology(ctx: &AppState, cfg: &DesiredConfig) {
    let poll = ctx.areas.lifecycle.tuning().poll;
    for attempt in 0..TOPOLOGY_POLLS {
        let ready = match support::host_nics(ctx, cfg).await {
            Ok(nics) => bridge_problems(ctx, &nics).await.is_empty(),
            Err(_) => false,
        };
        if ready {
            return;
        }
        if attempt == 0 {
            tracing::info!("waiting for the WAN/LAN NICs and the host bridges");
        }
        tokio::time::sleep(poll).await;
    }
}

async fn vm_running(ctx: &AppState) -> bool {
    match support::vm_uuid(ctx) {
        Some(u) => ctx
            .ports
            .hypervisor
            .domain_state(u)
            .await
            .is_ok_and(|s| s.is_active()),
        None => false,
    }
}

/// Verifies the host bridge topology applied at activation (design 4.4
/// T+3): `br-wan` and `br-lan` exist with their role NICs enslaved. A
/// missing piece raises a critical alarm with its remedy instead of
/// surfacing as a generic VM start failure.
pub async fn verify_bridges(ctx: &AppState, nics: &HostNics) -> Result<(), String> {
    let mut problems = Vec::new();
    for (cap, p) in bridge_problems(ctx, nics).await {
        capabilities::mark(ctx, cap, false, &p);
        problems.push(p);
    }
    if problems.is_empty() {
        ctx.state.clear_alarm(TOPOLOGY_ALARM);
        return Ok(());
    }
    let why = format!(
        "{}; re-apply the configuration (an approved configuration apply recreates the host bridges)",
        problems.join("; ")
    );
    ctx.state.raise_alarm(
        TOPOLOGY_ALARM,
        AlarmSeverity::Critical,
        Component::Host,
        &why,
    );
    Err(why)
}

/// Starts the supervision tasks once.
pub fn supervise(ctx: &AppState) {
    let l = &ctx.areas.lifecycle;
    if l.supervising.swap(true, Ordering::SeqCst) {
        return;
    }
    let w = Arc::downgrade(ctx);
    l.spawn_task(tokio::spawn(recovery::libvirt_pump(w.clone())));
    l.spawn_task(tokio::spawn(recovery::health_feeder(w.clone())));
    l.spawn_task(tokio::spawn(recovery::fallback_renderer(w.clone())));
    l.spawn_task(tokio::spawn(vm::foreign_watch(w)));
}

fn stop_with(ctx: &AppState, phase: LifecyclePhase, reason: String) {
    ctx.state.set_phase(phase, Some(reason));
    ctx.state.set_phase(LifecyclePhase::Starting, None);
}

/// Offline recovery stops the controller before restoring Ubuntu. It
/// cannot use the API to clear the persisted activation for that VM.
struct ResetHost<'a> {
    root: &'a Path,
    owner: u32,
    install: Uuid,
}

impl ResetHost<'_> {
    fn restored(&self, lifecycle: &Path) -> std::io::Result<bool> {
        use std::fs;
        use vop_network::model::{BR_LAN, BR_WAN, VM_TAPS};

        let reset = self.root.join("var/lib/vopnsense-net-reset");
        if !reset.try_exists()? {
            return Ok(false);
        }
        let dir = reset.symlink_metadata()?;
        if !dir.is_dir() || dir.uid() != self.owner || dir.mode() & 0o7777 != 0o700 {
            return Ok(false);
        }
        let saved = lifecycle.metadata()?.modified()?;
        let marker = self.root.join("etc/vopnsense/network-restored");
        match marker.symlink_metadata() {
            Ok(m) => {
                if !m.is_file()
                    || m.uid() != self.owner
                    || m.mode() & 0o022 != 0
                    || m.modified()? <= saved
                    || fs::read_to_string(marker)? != format!("{}\n", self.install)
                {
                    return Ok(false);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Legacy net_reset.py removed its work directory after
                // deleting the guard files. Require both directory changes
                // since the last lifecycle write, never just missing NICs.
                let guards = self.root.join("etc/nftables.d").metadata()?;
                if dir.modified()? <= saved || guards.modified()? <= saved {
                    return Ok(false);
                }
            }
            Err(e) => return Err(e),
        }
        // A partial restore or an unreadable path is insufficient evidence.
        for path in [
            "etc/nftables.d",
            "etc/systemd/network",
            "etc/NetworkManager/conf.d",
        ] {
            let dir = self.root.join(path);
            if !dir.try_exists()? {
                continue;
            }
            for entry in fs::read_dir(dir)? {
                if entry?.file_name().to_string_lossy().contains("vopnsense") {
                    return Ok(false);
                }
            }
        }
        let links = self.root.join("sys/class/net");
        if !links.metadata()?.is_dir() {
            return Ok(false);
        }
        use vop_contracts::names::{HOST_CLIENT, HOST_CLIENT_PEER};
        for name in [BR_WAN, BR_LAN, HOST_CLIENT, HOST_CLIENT_PEER]
            .into_iter()
            .chain(VM_TAPS)
        {
            if links.join(name).try_exists()? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The startup sequence.
pub async fn run(ctx: AppState) {
    let host = ctx.settings.install.as_ref().map(|install| ResetHost {
        root: Path::new("/"),
        owner: 0,
        install: install.runtime_root_uuid,
    });
    run_with_host(ctx, host).await;
}

async fn run_with_host(ctx: AppState, host: Option<ResetHost<'_>>) {
    // Read activation state under the same lock that protects restoration.
    let _guard = ctx.ops.network_guard().await;
    let Some((_, cfg)) = support::applied(&ctx) else {
        stop_with(
            &ctx,
            LifecyclePhase::ConfigurationRequired,
            "vOPNsense has not been activated".into(),
        );
        return;
    };
    let store = ctx.areas.lifecycle.store(&ctx);
    let facts = match store.load() {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e.message, "lifecycle state unreadable");
            Default::default()
        }
    };
    let Some(vm) = facts.vm else {
        stop_with(
            &ctx,
            LifecyclePhase::ConfigurationRequired,
            "activation has not completed (no VM)".into(),
        );
        return;
    };
    // The persisted flag is authoritative: activation sets it last, a
    // rollback never sets it and deactivate-and-restore clears it (NET-010,
    // D09). Without it nothing is started, not even the boot guard.
    let mut activated = facts.activated;
    if activated
        && let Some(host) = host
        && host.install == vm.install_id
        && matches!(host.restored(store.path()), Ok(true))
        && matches!(
            ctx.ports.hypervisor.domain_state(vm.uuid).await,
            Ok(vop_virt::DomainState::ShutOff)
        )
    {
        activated = false;
        if let Err(e) = store.update(|p| p.activated = false) {
            ctx.state.raise_alarm(
                STARTUP_ALARM,
                AlarmSeverity::Critical,
                Component::Controller,
                &format!(
                    "Could not save deactivation after offline network recovery: {}",
                    e.message
                ),
            );
        } else {
            tracing::info!("Ubuntu networking restored offline, activation required");
        }
    }
    ctx.setup.write().activated = activated;
    if !activated {
        stop_with(
            &ctx,
            LifecyclePhase::ConfigurationRequired,
            "vOPNsense is deactivated or its activation has not completed; activate it again"
                .into(),
        );
        return;
    }
    ctx.state.set_phase(
        LifecyclePhase::CheckingPrerequisites,
        Some("checking host prerequisites".into()),
    );
    let p = host::evaluate_prerequisites(&ctx).await;
    if p.blocks() {
        let why = p.blocking.join("; ");
        ctx.state
            .raise_alarm(PREREQ_ALARM, AlarmSeverity::Critical, Component::Host, &why);
        stop_with(&ctx, LifecyclePhase::CheckingPrerequisites, why);
        return;
    }
    ctx.state.clear_alarm(PREREQ_ALARM);
    ctx.state
        .set_phase(LifecyclePhase::CheckingPrerequisites, None);
    capabilities::register(&ctx, &cfg);
    ctx.state.set_failure_policy(cfg.failure.policy);
    supervise(&ctx);
    if !vm_running(&ctx).await {
        wait_for_topology(&ctx, &cfg).await;
    }
    let nics = match verify_nics(&ctx, &cfg).await {
        Ok(n) => n,
        Err(why) => {
            // Link-loss class: reported, the VM stays down (nothing to
            // bridge it to), no fallback (design 12.5).
            ctx.state.set_phase(LifecyclePhase::Starting, None);
            tracing::error!(reason = %why, "startup stopped");
            return;
        }
    };
    if let Err(why) = verify_bridges(&ctx, &nics).await {
        // A running VM is still adopted (it keeps whatever forwarding is
        // left); a stopped one stays down until the topology is back.
        if !vm_running(&ctx).await {
            ctx.state.set_phase(LifecyclePhase::Starting, None);
            tracing::error!(reason = %why, "startup stopped");
            return;
        }
    }
    match ctx.areas.lifecycle.limiter(&ctx).requires_intervention() {
        Ok(true) => {
            ctx.areas.lifecycle.set_startup_error(
                &ctx,
                Some(
                    "the VM restart limit was reached; restart the VM to continue (VM-005)".into(),
                ),
            );
            ctx.state.set_phase(LifecyclePhase::Starting, None);
            return;
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "restart history unreadable"),
    }
    match vm::bring_up(&ctx, &cfg).await {
        Ok(()) => {
            ctx.state.clear_alarm(STARTUP_ALARM);
        }
        Err(e) => {
            let why = format!("startup failed: {e}");
            ctx.state.raise_alarm(
                STARTUP_ALARM,
                AlarmSeverity::Critical,
                Component::Controller,
                &why,
            );
            ctx.areas.lifecycle.set_startup_error(&ctx, Some(why));
            ctx.state.set_phase(LifecyclePhase::Starting, None);
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Mode;
    use crate::areas::lifecycle::fakes::{self, Harness};
    use crate::privileged_client::PrivilegedPort;
    use crate::testkit::valid_config;
    use vop_domain::capability::CapStatus;
    use vop_domain::operation::OperationState;
    use vop_recovery::ports::RestartLimiter;

    /// An activated appliance after a controller restart (VM shut off).
    async fn restarted(dir: &std::path::Path) -> Harness {
        let h = Harness::new(dir, Mode::Normal).await.expect("harness");
        let op = h
            .activate(&dir.join("root"), valid_config())
            .await
            .expect("activate");
        assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
        h.ctx().areas.lifecycle.stop();
        let uuid = h.vm().expect("vm");
        h.app
            .hypervisor
            .set_state(uuid, vop_virt::DomainState::ShutOff);
        h
    }

    fn alarmed(h: &Harness, code: &str) -> bool {
        h.ctx().state.alarms().iter().any(|a| a.code == code)
    }

    fn starts(h: &Harness) -> u32 {
        h.vm()
            .and_then(|u| h.app.hypervisor.domain(u))
            .map_or(0, |d| d.starts)
    }

    fn reset_host<'a>(root: &'a Path, h: &Harness) -> ResetHost<'a> {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        let store = h.ctx().areas.lifecycle.store(h.ctx());
        let vm = store.load().expect("facts").vm.expect("VM");
        fs::File::open(store.path())
            .expect("lifecycle")
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .expect("older activation");
        for path in [
            "var/lib/vopnsense-net-reset",
            "etc/vopnsense",
            "etc/nftables.d",
            "etc/systemd/network",
            "etc/NetworkManager/conf.d",
            "sys/class/net",
        ] {
            fs::create_dir_all(root.join(path)).expect("directory");
        }
        let dir = root.join("var/lib/vopnsense-net-reset");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
        ResetHost {
            root,
            owner: dir.metadata().expect("metadata").uid(),
            install: vm.install_id,
        }
    }

    #[tokio::test]
    async fn offline_reset_reconciles_only_activation_before_starting_anything() {
        use std::os::unix::fs::PermissionsExt;
        for legacy in [true, false] {
            let dir = tempfile::tempdir().expect("tmp");
            let h = restarted(dir.path()).await;
            let host = reset_host(dir.path(), &h);
            if !legacy {
                let marker = dir.path().join("etc/vopnsense/network-restored");
                std::fs::write(&marker, format!("{}\n", host.install)).expect("marker");
                std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644))
                    .expect("mode");
            }
            let store = h.ctx().areas.lifecycle.store(h.ctx());
            assert!(
                host.restored(store.path()).expect("probe"),
                "legacy={legacy}"
            );
            let mut expected = store.load().expect("before");
            assert!(expected.activated);
            expected.activated = false;
            let before = (starts(&h), h.priv_ops().len());
            run_with_host(h.ctx().clone(), Some(host)).await;
            assert_eq!(before, (starts(&h), h.priv_ops().len()));
            store.invalidate();
            assert_eq!(store.load().expect("persisted"), expected);
            assert!(!h.ctx().setup.read().activated);
            assert_eq!(
                h.ctx().state.snapshot().state,
                vop_domain::state::AppState::ConfigurationRequired
            );
            h.ctx().areas.lifecycle.stop();
        }
    }

    #[tokio::test]
    async fn a_partial_stale_or_ambiguous_reset_does_not_clear_activation() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        let h = restarted(root).await;
        let host = reset_host(root, &h);
        let store = h.ctx().areas.lifecycle.store(h.ctx());
        for path in [
            "etc/nftables.d/vopnsense_boot_guard.nft",
            "etc/nftables.d/vopnsense_failclosed.nft",
            "etc/systemd/network/00-vopnsense-port-enp1s0.network",
            "etc/NetworkManager/conf.d/90-vopnsense-unmanaged.conf",
            "sys/class/net/br-lan",
            "sys/class/net/br-wan",
            "sys/class/net/vop-mgmt",
            "sys/class/net/vop-lan",
            "sys/class/net/vop-wan",
        ] {
            fs::write(root.join(path), "").expect("artifact");
            assert!(!host.restored(store.path()).expect("probe"), "{path}");
            fs::remove_file(root.join(path)).expect("remove");
        }
        let marker = root.join("etc/vopnsense/network-restored");
        fs::write(&marker, "other installation\n").expect("foreign");
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).expect("mode");
        assert!(!host.restored(store.path()).expect("probe"));
        fs::write(&marker, format!("{}\n", host.install)).expect("marker");
        assert!(host.restored(store.path()).expect("valid"));
        fs::File::open(&marker)
            .expect("marker")
            .set_modified(std::time::UNIX_EPOCH)
            .expect("old");
        assert!(!host.restored(store.path()).expect("stale marker"));
        fs::remove_file(marker).expect("legacy");
        h.fakes.host.set_bridge("br-wan", None);
        h.fakes.host.set_bridge("br-lan", None);
        h.app
            .hypervisor
            .set_state(h.vm().expect("VM"), vop_virt::DomainState::Unknown);
        run_with_host(h.ctx().clone(), Some(host)).await;
        assert!(store.load().expect("still active").activated);
        assert!(alarmed(&h, TOPOLOGY_ALARM));
        h.ctx().areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn startup_waits_for_restore_before_reading_activation_state() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        let before = starts(&h);
        let guard = h.ctx().ops.network_guard().await;
        let mut startup = Box::pin(run(h.ctx().clone()));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut startup)
                .await
                .is_err()
        );
        h.ctx()
            .areas
            .lifecycle
            .store(h.ctx())
            .update(|p| p.activated = false)
            .expect("deactivated");
        drop(guard);
        startup.await;
        assert_eq!(starts(&h), before);
        assert!(!h.ctx().setup.read().activated);
        h.ctx().areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn a_missing_nic_fails_its_capability_and_keeps_the_vm_down() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        let before = starts(&h);
        let lan_only: Vec<_> = fakes::inventory_nics().into_iter().skip(1).collect();
        h.fakes.host.set_nics(lan_only);
        run(h.ctx().clone()).await;
        assert!(alarmed(&h, NIC_ALARM));
        assert_eq!(
            h.ctx()
                .state
                .capability(CapabilityId::Wan)
                .map(|c| c.status),
            Some(CapStatus::Failed)
        );
        assert_eq!(starts(&h), before, "no substitution, VM stays down");
        h.fakes.host.set_nics(fakes::inventory_nics());
        verify_nics(h.ctx(), &valid_config())
            .await
            .expect("found again");
        assert!(!alarmed(&h, NIC_ALARM));
        h.ctx().areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn a_missing_bridge_raises_the_topology_alarm_and_keeps_the_vm_down() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        let before = starts(&h);
        h.fakes.host.set_bridge("br-wan", None);
        h.fakes
            .host
            .set_bridge("br-lan", Some(vec!["vnet1".into()]));
        run(h.ctx().clone()).await;
        let a = h
            .ctx()
            .state
            .alarms()
            .into_iter()
            .find(|a| a.code == TOPOLOGY_ALARM)
            .expect("alarm");
        assert!(
            a.message.contains("br-wan does not exist")
                && a.message.contains("not a port of the host bridge br-lan"),
            "{a:?}"
        );
        assert!(a.message.contains("re-apply"), "remedy given");
        assert_eq!(starts(&h), before, "VM stays down");
        assert!(!alarmed(&h, STARTUP_ALARM), "no generic start failure");
        // A running VM is still adopted.
        let uuid = h.vm().expect("vm");
        h.app
            .hypervisor
            .set_state(uuid, vop_virt::DomainState::Running);
        run(h.ctx().clone()).await;
        assert!(!alarmed(&h, STARTUP_ALARM));
        // Topology back: the alarm clears.
        let nics = support::host_nics(h.ctx(), &valid_config())
            .await
            .expect("nics");
        h.fakes
            .host
            .set_bridge("br-wan", Some(vec![nics.wan.clone(), "vnet0".into()]));
        h.fakes
            .host
            .set_bridge("br-lan", Some(vec![nics.lan.clone()]));
        verify_bridges(h.ctx(), &nics).await.expect("ok");
        assert!(!alarmed(&h, TOPOLOGY_ALARM));
        h.ctx().areas.lifecycle.stop();
    }

    /// Every later forwarding status query answers with these tables (the
    /// harness' own queued answers are used up first).
    async fn script_forwarding(h: &Harness, boot_guard: bool, fallback: bool) {
        use vop_contracts::privileged::{PrivOp, PrivOutput, PrivRequest};
        let p = &h.app.privileged;
        while let Ok(PrivOutput::ForwardingStatus { .. }) = p
            .call(PrivRequest::new(PrivOp::HostForwardingStatus, None))
            .await
        {}
        for _ in 0..1_000 {
            p.script(
                PrivOp::HostForwardingStatus.name(),
                Ok(PrivOutput::ForwardingStatus {
                    status: fakes::forwarding(boot_guard, fallback, true),
                }),
            );
        }
    }

    /// At boot the service can be faster than the NIC drivers and networkd.
    #[tokio::test]
    async fn late_nics_and_bridges_are_waited_for_without_an_alarm() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        let before = starts(&h);
        let nics = support::host_nics(h.ctx(), &valid_config())
            .await
            .expect("nics");
        h.fakes.host.set_nics(Vec::new());
        h.fakes.host.set_bridge("br-wan", None);
        h.fakes.host.set_bridge("br-lan", Some(Vec::new()));
        let late = async {
            let seen = h.fakes.host.inventories();
            let polled = |n: u32| {
                let h = &h;
                async move {
                    while h.fakes.host.inventories() < seen + n {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            };
            polled(2).await;
            assert!(!alarmed(&h, NIC_ALARM) && starts(&h) == before);
            h.fakes.host.set_nics(fakes::inventory_nics());
            polled(4).await;
            assert!(!alarmed(&h, TOPOLOGY_ALARM) && starts(&h) == before);
            h.fakes
                .host
                .set_bridge("br-wan", Some(vec![nics.wan.clone()]));
            h.fakes
                .host
                .set_bridge("br-lan", Some(vec![nics.lan.clone()]));
        };
        tokio::join!(run(h.ctx().clone()), late);
        assert!(!alarmed(&h, NIC_ALARM) && !alarmed(&h, TOPOLOGY_ALARM));
        assert!(!alarmed(&h, STARTUP_ALARM));
        assert_eq!(starts(&h), before + 1, "started once the topology is there");
        h.ctx().areas.lifecycle.stop();
    }

    /// A running VM behind a boot guard that nobody released (a helper
    /// restart, a controller that died while starting) gets its network
    /// back, but only after the guest was verified (FAIL-003).
    #[tokio::test]
    async fn an_adopted_vm_behind_the_boot_guard_is_released_once_healthy() {
        for (boot_guard, fallback, heals) in [
            (true, false, true),
            (false, false, false),
            (true, true, false),
        ] {
            let dir = tempfile::tempdir().expect("tmp");
            let h = restarted(dir.path()).await;
            let uuid = h.vm().expect("vm");
            h.app
                .hypervisor
                .set_state(uuid, vop_virt::DomainState::Running);
            h.fakes.guest.set_health(None);
            script_forwarding(&h, boot_guard, fallback).await;
            let (before, ops) = (starts(&h), h.priv_ops().len());
            run(h.ctx().clone()).await;
            let released = |h: &Harness| {
                h.priv_ops()[ops..]
                    .iter()
                    .any(|o| o == "nft_apply:vopnsense_boot_guard:remove")
            };
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert!(!released(&h), "never before the guest is healthy");
            h.fakes.guest.set_health(Some(fakes::healthy_guest()));
            if heals {
                assert!(h.until(20, released).await, "released");
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                assert!(!released(&h), "guard {boot_guard}, fallback {fallback}");
            }
            assert_eq!(starts(&h), before, "adopted, not restarted");
            h.ctx().areas.lifecycle.stop();
        }
    }

    #[tokio::test]
    async fn missing_prerequisites_stop_the_sequence() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        let before = starts(&h);
        h.fakes.host.missing_package("ovmf");
        run(h.ctx().clone()).await;
        assert!(alarmed(&h, PREREQ_ALARM));
        assert_eq!(starts(&h), before);
        h.fakes.host.satisfy_packages();
        h.ctx().areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn the_restart_limit_keeps_the_vm_down_until_an_operator_restart() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        let before = starts(&h);
        let lim = h.ctx().areas.lifecycle.limiter(h.ctx());
        let now = vop_domain::UtcTimestamp::now();
        for _ in 0..4 {
            lim.try_begin(now, "crash").await.expect("attempt");
        }
        run(h.ctx().clone()).await;
        assert!(
            h.ctx()
                .state
                .inputs()
                .unrecoverable
                .is_some_and(|r| r.contains("VM-005"))
        );
        assert_eq!(starts(&h), before);
        h.ctx().areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn a_failed_bring_up_raises_the_startup_alarm() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        h.app
            .hypervisor
            .fail_next("start", 1, "qemu failed to start");
        run(h.ctx().clone()).await;
        assert!(alarmed(&h, STARTUP_ALARM));
        assert!(
            h.ctx()
                .state
                .inputs()
                .unrecoverable
                .is_some_and(|r| r.contains("startup failed"))
        );
        h.ctx().areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn an_unset_activated_flag_keeps_everything_down() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        // A rolled-back or deactivated appliance: applied revision and VM
        // kept, the flag unset.
        h.ctx()
            .areas
            .lifecycle
            .store(h.ctx())
            .update(|p| p.activated = false)
            .expect("store");
        let before = starts(&h);
        let ops = h.priv_ops().len();
        run(h.ctx().clone()).await;
        assert_eq!(starts(&h), before, "VM not started");
        assert_eq!(h.priv_ops().len(), ops, "no boot guard, no privileged call");
        assert!(!h.ctx().setup.read().activated);
        assert_eq!(
            h.ctx().state.snapshot().state,
            vop_domain::state::AppState::ConfigurationRequired
        );
        h.ctx().areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn a_running_vm_is_adopted_without_a_restart() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = restarted(dir.path()).await;
        let uuid = h.vm().expect("vm");
        h.app
            .hypervisor
            .set_state(uuid, vop_virt::DomainState::Running);
        let before = starts(&h);
        run(h.ctx().clone()).await;
        assert!(!alarmed(&h, STARTUP_ALARM));
        assert_eq!(starts(&h), before, "adopted, not restarted");
        assert!(h.ctx().setup.read().activated);
        h.ctx().areas.lifecycle.stop();
    }
}
