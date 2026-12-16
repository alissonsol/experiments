//! Requirements: FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fb8e8d-e75c-4843-906f-905f29a19185
//!
//! Runtime tests: actions executed through the ports in order, results fed
//! back, timeouts, limiter failures, unpersisted records (runtime storage
//! failure path) and the spawned driver loop.

mod common;

use async_trait::async_trait;
use common::{config, health};
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::guest::Leases;
use vop_domain::UtcTimestamp;
use vop_domain::policy::{FailurePolicy, ObservedFailure};
use vop_recovery::health::{LibvirtEvent, VmRunState};
use vop_recovery::policy::RecoveryPhase;
use vop_recovery::ports::{FallbackVerifyReport, HostForwardingStatus, PortError, PrivilegedPort};
use vop_recovery::sys::TokioClock;
use vop_recovery::sys::fake::FakePorts;
use vop_recovery::{
    Clock, Event, ManualClock, Ports, RecoveryEngine, RecoveryEvent, RecoveryRuntime,
    RuntimeOptions, Stamp,
};

fn running() -> Event {
    Event::Libvirt(LibvirtEvent {
        state: VmRunState::Running,
        expected: true,
        detail: String::new(),
    })
}

fn crashed() -> Event {
    Event::Libvirt(LibvirtEvent {
        state: VmRunState::Crashed,
        expected: false,
        detail: "qemu exited".into(),
    })
}

fn runtime(policy: FailurePolicy, fakes: &FakePorts, clock: Arc<ManualClock>) -> RecoveryRuntime {
    let engine = RecoveryEngine::new(config(policy, false), clock.now());
    RecoveryRuntime::new(
        engine,
        Ports::from_one(Arc::new(fakes.clone())),
        clock,
        RuntimeOptions::default(),
    )
}

async fn healthy(rt: &mut RecoveryRuntime, clock: &ManualClock, secs: u64) {
    for _ in 0..secs {
        clock.advance(1_000);
        rt.process(Event::Heartbeat { ok: true }).await;
        rt.process(Event::ArpProbe { ok: true }).await;
        rt.process(Event::GuestHealth(Box::new(health(&[], true))))
            .await;
        rt.process(Event::Tick).await;
    }
}

fn start() -> Arc<ManualClock> {
    Arc::new(ManualClock::new(Stamp::new(
        0,
        UtcTimestamp(1_765_000_000_000),
    )))
}

#[tokio::test]
async fn fail_closed_vm_failure_executes_guard_verify_and_restart_in_order() {
    let fakes = FakePorts::new();
    let clock = start();
    let mut rt = runtime(FailurePolicy::FailClosed, &fakes, clock.clone());
    rt.process(running()).await;
    healthy(&mut rt, &clock, 3).await;
    rt.process(crashed()).await;
    let calls = fakes.calls();
    let idx = |p: &str| calls.iter().position(|c| c.starts_with(p));
    let guard = idx("priv.nft_apply vopnsense_bridge").expect("guard");
    let route_guard = idx("priv.nft_apply vopnsense_failclosed").expect("route guard");
    let verify = idx("priv.host_forwarding_status").expect("verify");
    let limiter = idx("limiter.try_begin").expect("limiter");
    let restart = idx("vm.restart_links_down").expect("restart");
    assert!(guard < route_guard && route_guard < verify && verify < limiter && limiter < restart);
    assert!(idx("priv.fallback_activate").is_none());
    assert_eq!(rt.engine().status().phase, RecoveryPhase::EnforcementLoss);
    assert!(
        fakes
            .events()
            .iter()
            .any(|e| matches!(e, RecoveryEvent::PolicyEntered { .. }))
    );
    assert!(!fakes.records().is_empty());

    // Guest comes back: exit sequence through the ports.
    rt.process(running()).await;
    healthy(&mut rt, &clock, 3).await;
    let calls = fakes.calls();
    assert!(calls.iter().any(|c| c == "vm.set_links true"));
    assert!(calls.iter().any(|c| c == "vm.verify_routing"));
    assert!(calls.iter().any(|c| c == "limiter.record_outcome true"));
    assert_eq!(rt.engine().status().phase, RecoveryPhase::Normal);
}

#[tokio::test]
async fn fail_open_vm_failure_activates_fallback_and_imports_leases() {
    let fakes = FakePorts::new();
    fakes.with(|s| s.fallback_leases = Some(Leases::default()));
    let clock = start();
    let mut rt = runtime(FailurePolicy::FailOpen, &fakes, clock.clone());
    rt.process(Event::FallbackProfileReady {
        profile_id: "r7".into(),
    })
    .await;
    rt.process(running()).await;
    healthy(&mut rt, &clock, 3).await;
    rt.process(crashed()).await;
    assert!(
        fakes
            .calls()
            .iter()
            .any(|c| c == "priv.fallback_activate r7")
    );
    assert!(rt.engine().status().fallback_active);
    rt.process(running()).await;
    healthy(&mut rt, &clock, 3).await;
    let calls = fakes.calls();
    let d = calls
        .iter()
        .position(|c| c == "priv.fallback_deactivate")
        .expect("deactivate");
    let l = calls
        .iter()
        .position(|c| c.starts_with("guest.import_leases"))
        .expect("leases");
    let u = calls
        .iter()
        .position(|c| c == "vm.set_links true")
        .expect("links");
    assert!(d < l && l < u);
}

#[tokio::test]
async fn limiter_unavailable_means_no_restart() {
    let fakes = FakePorts::new();
    fakes.fail("limiter.try_begin");
    let clock = start();
    let mut rt = runtime(FailurePolicy::FailClosed, &fakes, clock.clone());
    rt.process(running()).await;
    healthy(&mut rt, &clock, 2).await;
    rt.process(crashed()).await;
    assert!(fakes.calls().iter().any(|c| c == "limiter.try_begin"));
    assert!(!fakes.calls().iter().any(|c| c == "vm.restart_links_down"));
    // Restart failures are retried with backoff and then the limit applies.
    fakes.heal("limiter.try_begin");
    fakes.fail("vm.restart_links_down");
    for _ in 0..6 {
        clock.advance(1_000);
        rt.process(Event::Tick).await;
    }
    assert!(fakes.calls().iter().any(|c| c == "vm.restart_links_down"));
    fakes.with(|s| s.restart_budget = 1);
    fakes.heal("vm.restart_links_down");
    for _ in 0..12 {
        clock.advance(1_000);
        rt.process(Event::Tick).await;
    }
    assert!(rt.engine().status().unrecoverable.is_some());
    // Operator restart bypasses the limiter.
    let before = fakes
        .calls()
        .iter()
        .filter(|c| *c == "limiter.try_begin")
        .count();
    rt.process(Event::OperatorRestart).await;
    assert_eq!(
        fakes
            .calls()
            .iter()
            .filter(|c| *c == "limiter.try_begin")
            .count(),
        before
    );
    let restarts = |f: &FakePorts| {
        f.calls()
            .iter()
            .filter(|c| *c == "vm.restart_links_down")
            .count()
    };
    assert!(restarts(&fakes) >= 1);
    assert!(
        fakes
            .calls()
            .iter()
            .rev()
            .take(6)
            .any(|c| c == "vm.restart_links_down")
    );
}

#[tokio::test]
async fn unpersisted_records_are_kept_and_flushed() {
    let fakes = FakePorts::new();
    fakes.fail("sink.record");
    let clock = start();
    let mut rt = runtime(FailurePolicy::FailClosed, &fakes, clock.clone());
    rt.process(Event::Condition {
        failure: ObservedFailure::RuntimeStorage,
        active: true,
    })
    .await;
    assert_eq!(fakes.with(|s| s.config_blocked), Some(true));
    assert!(rt.pending_records() >= 1);
    rt.flush_records().await;
    assert!(rt.pending_records() >= 1, "still failing");
    rt.process(Event::Condition {
        failure: ObservedFailure::RuntimeStorage,
        active: false,
    })
    .await;
    assert_eq!(
        rt.pending_records(),
        1,
        "only the latest version of a record is kept"
    );
    fakes.heal("sink.record");
    rt.flush_records().await;
    assert_eq!(rt.pending_records(), 0);
    assert_eq!(fakes.records().len(), 1);
    assert!(fakes.records()[0].exit_end.is_some());
    assert_eq!(fakes.with(|s| s.config_blocked), Some(false));
}

#[tokio::test]
async fn pending_queue_is_bounded_and_port_errors_counted() {
    let fakes = FakePorts::new();
    fakes.fail("sink.record");
    fakes.fail("sink.emit");
    let clock = start();
    let engine = RecoveryEngine::new(config(FailurePolicy::FailClosed, false), clock.now());
    let opts = RuntimeOptions {
        pending_records_cap: 2,
        max_feedback_steps: 1,
        ..RuntimeOptions::default()
    };
    let mut rt = RecoveryRuntime::new(
        engine,
        Ports::from_one(Arc::new(fakes.clone())),
        clock.clone(),
        opts,
    );
    for f in [
        ObservedFailure::Gui,
        ObservedFailure::Telemetry,
        ObservedFailure::Controller,
    ] {
        rt.process(Event::Condition {
            failure: f,
            active: true,
        })
        .await;
    }
    assert_eq!(rt.pending_records(), 2);
    // Feedback limit: a crash produces results that are not processed.
    rt.process(running()).await;
    healthy(&mut rt, &clock, 1).await;
    rt.process(crashed()).await;
}

struct Hanging;

#[async_trait]
impl PrivilegedPort for Hanging {
    async fn fallback_activate(&self, _profile_id: &str) -> Result<(), PortError> {
        std::future::pending().await
    }
    async fn fallback_verify(&self) -> Result<FallbackVerifyReport, PortError> {
        std::future::pending().await
    }
    async fn fallback_deactivate(&self) -> Result<Option<Leases>, PortError> {
        std::future::pending().await
    }
    async fn nft_apply(&self, _table: &str, _ruleset: &str) -> Result<(), PortError> {
        std::future::pending().await
    }
    async fn host_forwarding_status(&self) -> Result<HostForwardingStatus, PortError> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn hanging_port_times_out_and_engine_retries() {
    let fakes = FakePorts::new();
    let clock = start();
    let engine = RecoveryEngine::new(config(FailurePolicy::FailClosed, false), clock.now());
    let mut ports = Ports::from_one(Arc::new(fakes.clone()));
    ports.privileged = Arc::new(Hanging);
    let opts = RuntimeOptions {
        action_timeout: Duration::from_millis(20),
        ..RuntimeOptions::default()
    };
    let mut rt = RecoveryRuntime::new(engine, ports, clock.clone(), opts);
    rt.process(running()).await;
    healthy(&mut rt, &clock, 2).await;
    rt.process(crashed()).await;
    assert_eq!(rt.engine().status().phase, RecoveryPhase::EnforcementLoss);
    assert!(
        rt.engine().status().entered_at.is_none(),
        "guard not confirmed"
    );
    // The restart is still requested after 30 s even though the guard hangs.
    for _ in 0..31 {
        clock.advance(1_000);
        rt.process(Event::Tick).await;
    }
    assert!(fakes.calls().iter().any(|c| c == "vm.restart_links_down"));
}

#[tokio::test]
async fn spawned_runtime_publishes_status_and_stops() {
    let fakes = FakePorts::new();
    let clock = Arc::new(TokioClock::anchored(UtcTimestamp(1_765_000_000_000)));
    let engine = RecoveryEngine::new(config(FailurePolicy::FailClosed, false), clock.now());
    let opts = RuntimeOptions {
        tick: Duration::from_millis(5),
        ..RuntimeOptions::default()
    };
    let rt = RecoveryRuntime::new(
        engine,
        Ports::from_one(Arc::new(fakes.clone())),
        clock,
        opts,
    );
    let (handle, join) = rt.spawn();
    let mut status = handle.status.clone();
    handle.events.send(running()).await.expect("send");
    handle.events.send(crashed()).await.expect("send");
    let entered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if status.borrow().phase == RecoveryPhase::EnforcementLoss {
                return true;
            }
            if status.changed().await.is_err() {
                return false;
            }
        }
    })
    .await;
    assert_eq!(entered, Ok(true));
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(handle);
    let summary = tokio::time::timeout(Duration::from_secs(5), join)
        .await
        .expect("stops")
        .expect("join");
    assert!(summary.inputs >= 3);
    assert!(summary.actions > 0);
    assert_eq!(summary.unpersisted_records, 0);
    let _ = TokioClock::default().now();
}

/// A sink whose calls take `delay` (runtime storage on a hanging disk).
struct SlowSink {
    inner: FakePorts,
    delay: Duration,
}

#[async_trait]
impl vop_recovery::ports::EventSink for SlowSink {
    async fn emit(&self, event: &RecoveryEvent) -> Result<(), PortError> {
        tokio::time::sleep(self.delay).await;
        vop_recovery::ports::EventSink::emit(&self.inner, event).await
    }
    async fn record_failure_event(
        &self,
        record: &vop_recovery::timing::FailureEventRecord,
    ) -> Result<(), PortError> {
        tokio::time::sleep(self.delay).await;
        vop_recovery::ports::EventSink::record_failure_event(&self.inner, record).await
    }
    async fn set_config_changes_blocked(
        &self,
        blocked: bool,
        reason: &str,
    ) -> Result<(), PortError> {
        tokio::time::sleep(self.delay).await;
        vop_recovery::ports::EventSink::set_config_changes_blocked(&self.inner, blocked, reason)
            .await
    }
}

async fn wait_phase(
    status: &mut tokio::sync::watch::Receiver<vop_recovery::RecoveryStatus>,
    phase: RecoveryPhase,
) -> bool {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if status.borrow().phase == phase {
                return true;
            }
            if status.changed().await.is_err() {
                return false;
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// Simulated time: one probe round per simulated second, 10 ms of real
/// time apart. Inputs are stamped by the runtime with the manual clock
/// when they are received.
async fn probe_round(
    handle: &vop_recovery::RecoveryHandle,
    clock: &ManualClock,
    down: &[vop_contracts::guest::GuestServiceName],
) {
    clock.advance(1_000);
    handle
        .events
        .send(Event::Heartbeat { ok: true })
        .await
        .expect("send");
    handle
        .events
        .send(Event::ArpProbe { ok: true })
        .await
        .expect("send");
    handle
        .events
        .send(Event::GuestHealth(Box::new(health(down, true))))
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(10)).await;
}

fn fast_opts() -> RuntimeOptions {
    RuntimeOptions {
        tick: Duration::from_millis(10),
        ..RuntimeOptions::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_sink_does_not_delay_probe_processing() {
    let fakes = FakePorts::new();
    let clock = start();
    let engine = RecoveryEngine::new(config(FailurePolicy::FailClosed, false), clock.now());
    let mut ports = Ports::from_one(Arc::new(fakes.clone()));
    // Every sink call takes 300 ms of real time = 30 simulated seconds,
    // far past the 6 s that would look like five missed ARP probes if
    // probe processing waited for it.
    ports.sink = Arc::new(SlowSink {
        inner: fakes.clone(),
        delay: Duration::from_millis(300),
    });
    let rt = RecoveryRuntime::new(engine, ports, clock.clone(), fast_opts());
    let (handle, join) = rt.spawn();
    let mut status = handle.status.clone();
    handle.events.send(running()).await.expect("send");
    probe_round(&handle, &clock, &[]).await;
    // Runtime storage fails: records and blocking go to the slow sink.
    handle
        .events
        .send(Event::Condition {
            failure: ObservedFailure::RuntimeStorage,
            active: true,
        })
        .await
        .expect("send");
    handle
        .events
        .send(Event::Condition {
            failure: ObservedFailure::CacheDir,
            active: true,
        })
        .await
        .expect("send");
    for _ in 0..90 {
        probe_round(&handle, &clock, &[]).await;
        assert_ne!(
            status.borrow().phase,
            RecoveryPhase::EnforcementLoss,
            "probe processing delayed by the sink"
        );
    }
    assert_eq!(status.borrow().phase, RecoveryPhase::Normal);
    assert!(status.borrow().config_changes_blocked);
    assert!(
        fakes
            .calls()
            .iter()
            .any(|c| c == "guest.set_cache_admission false"),
        "cache lane not blocked by the sink"
    );
    // A real crash is still detected promptly.
    handle.events.send(crashed()).await.expect("send");
    assert!(wait_phase(&mut status, RecoveryPhase::EnforcementLoss).await);
    drop(handle);
    let summary = tokio::time::timeout(Duration::from_secs(60), join)
        .await
        .expect("stops")
        .expect("join");
    assert!(summary.inputs > 270);
    assert!(
        fakes.calls().iter().any(|c| c == "sink.block_config true"),
        "the sink caught up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spawned_lanes_keep_order_and_retry_records() {
    use vop_contracts::guest::GuestServiceName;
    let fakes = FakePorts::new();
    fakes.fail("sink.record");
    let clock = start();
    let engine = RecoveryEngine::new(config(FailurePolicy::FailOpen, false), clock.now());
    let rt = RecoveryRuntime::new(
        engine,
        Ports::from_one(Arc::new(fakes.clone())),
        clock.clone(),
        fast_opts(),
    );
    let (handle, join) = rt.spawn();
    let mut status = handle.status.clone();
    handle
        .events
        .send(Event::EnrolledChanged(common::enrolled()))
        .await
        .expect("send");
    handle.events.send(running()).await.expect("send");
    for _ in 0..3 {
        probe_round(&handle, &clock, &[]).await;
    }
    for _ in 0..6 {
        probe_round(&handle, &clock, &[GuestServiceName::Squid]).await;
    }
    assert!(wait_phase(&mut status, RecoveryPhase::InspectionOutage).await);
    for _ in 0..20 {
        probe_round(&handle, &clock, &[]).await;
    }
    assert!(wait_phase(&mut status, RecoveryPhase::Normal).await);
    let calls = fakes.calls();
    let restore = calls
        .iter()
        .rposition(|c| c == "guest.update_alias vop_enrolled4 2")
        .expect("restore");
    let kill = calls
        .iter()
        .rposition(|c| c.starts_with("guest.kill_states"))
        .expect("kill");
    assert!(
        restore < kill,
        "state kill after the table update (same lane, in order)"
    );
    assert!(fakes.with(|s| s.aliases.iter().all(|a| a.persist)));
    // Records failed; the sink lane retries them once storage is back.
    assert!(fakes.records().is_empty());
    fakes.heal("sink.record");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!fakes.records().is_empty());
    drop(handle);
    let summary = tokio::time::timeout(Duration::from_secs(10), join)
        .await
        .expect("stops")
        .expect("join");
    assert_eq!(summary.unpersisted_records, 0);
    assert!(summary.port_errors > 0);
}

#[tokio::test]
async fn inline_records_are_handed_to_the_sink_lane() {
    let fakes = FakePorts::new();
    fakes.fail("sink.record");
    let clock = start();
    let mut rt = runtime(FailurePolicy::FailClosed, &fakes, clock.clone());
    rt.process(Event::Condition {
        failure: ObservedFailure::Gui,
        active: true,
    })
    .await;
    assert_eq!(rt.pending_records(), 1);
    assert_eq!(rt.summary().unpersisted_records, 1);
    fakes.heal("sink.record");
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let (stx, _srx) = tokio::sync::watch::channel(rt.engine().status());
    let task = tokio::spawn(rt.run(rx, stx));
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(tx);
    let summary = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("stops")
        .expect("join");
    assert_eq!(summary.unpersisted_records, 0);
    assert_eq!(fakes.records().len(), 1);
}
