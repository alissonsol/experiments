//! Requirements: FAIL-002, FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4213fb6e-182f-46d3-bb55-68a79174de45
//!
//! Async driver: receives probe results and controller notifications over
//! a channel, ticks the engine every second, executes the engine's actions
//! through the ports (each with a timeout) and feeds the results back.
//! The current [`RecoveryStatus`] is published on a `watch` channel.
//!
//! The engine loop never awaits a port: every input is stamped with the
//! clock the moment the loop receives it (the loop only runs the pure
//! engine and hands actions off, so receipt time is arrival time) and
//! actions are dispatched to per-port *lanes*. Each lane is a task that
//! executes its actions strictly in emission order (so the sequences of
//! design 13.3 keep their order, e.g. an alias update before the state
//! kill that depends on it) and sends the results back to the loop as
//! [`Event::Result`]. A slow guestd reconfigure, a hanging privileged call
//! or a runtime-storage sink that times out therefore never delays probe
//! processing, which would otherwise look like missed probes.
//!
//! | Lane | Actions |
//! |---|---|
//! | host | fallback, nft, host forwarding, VM links/restart, limiter, routing verification |
//! | guest | alias updates, state kills, lease import |
//! | cache | cache admission |
//! | sink | events, failure records, configuration-change blocking |
//!
//! Failure records that cannot be persisted (runtime storage failure) are
//! kept in a bounded queue by the sink lane and retried every tick; the
//! engine keeps working regardless.
//!
//! [`RecoveryRuntime::process`] is a synchronous single-input variant
//! (executes the actions inline and feeds the results back until quiet)
//! for deterministic tests and replay; production uses
//! [`RecoveryRuntime::spawn`] / [`RecoveryRuntime::run`].

use crate::clock::Clock;
use crate::events::{Action, ActionResult, Event, RestartOutcome};
use crate::policy::{RecoveryEngine, RecoveryStatus};
use crate::ports::{
    EventSink, GuestPort, PortError, PrivilegedPort, RestartLimiter, RestartPermit, VmPort,
};
use crate::timing::FailureEventRecord;
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// The ports the runtime drives.
#[derive(Clone)]
pub struct Ports {
    /// Privileged helper.
    pub privileged: Arc<dyn PrivilegedPort>,
    /// guestd.
    pub guest: Arc<dyn GuestPort>,
    /// VM lifecycle and links.
    pub vm: Arc<dyn VmPort>,
    /// VM-005 restart limiter.
    pub limiter: Arc<dyn RestartLimiter>,
    /// Event bus / persistence.
    pub sink: Arc<dyn EventSink>,
}

impl Ports {
    /// Every port from one implementation (tests, fakes).
    pub fn from_one<T>(p: Arc<T>) -> Self
    where
        T: PrivilegedPort + GuestPort + VmPort + RestartLimiter + EventSink + 'static,
    {
        Ports {
            privileged: p.clone(),
            guest: p.clone(),
            vm: p.clone(),
            limiter: p.clone(),
            sink: p,
        }
    }
}

/// Runtime tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeOptions {
    /// Engine tick.
    pub tick: Duration,
    /// Timeout for one port call.
    pub action_timeout: Duration,
    /// Unpersisted failure records kept for retry.
    pub pending_records_cap: usize,
    /// Event channel capacity.
    pub channel_capacity: usize,
    /// Engine iterations per input in [`RecoveryRuntime::process`] (guards
    /// against feedback loops).
    pub max_feedback_steps: usize,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        RuntimeOptions {
            tick: Duration::from_secs(1),
            action_timeout: Duration::from_secs(60),
            pending_records_cap: 256,
            channel_capacity: 1024,
            max_feedback_steps: 256,
        }
    }
}

/// Counters returned when the runtime stops.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeSummary {
    /// Inputs processed (including ticks and action results).
    pub inputs: u64,
    /// Actions executed.
    pub actions: u64,
    /// Port calls that failed or timed out.
    pub port_errors: u64,
    /// Failure records still not persisted at shutdown.
    pub unpersisted_records: usize,
    /// Inputs where the feedback loop hit `max_feedback_steps`
    /// ([`RecoveryRuntime::process`] only).
    pub feedback_overflows: u64,
}

impl RuntimeSummary {
    fn absorb(&mut self, lane: &RuntimeSummary) {
        self.actions += lane.actions;
        self.port_errors += lane.port_errors;
        self.unpersisted_records += lane.unpersisted_records;
    }
}

/// Handle used by the controller to feed the runtime and read its status.
#[derive(Debug, Clone)]
pub struct RecoveryHandle {
    /// Input channel. Dropping every sender stops the runtime.
    pub events: mpsc::Sender<Event>,
    /// Latest status.
    pub status: watch::Receiver<RecoveryStatus>,
}

async fn timed<T, F>(limit: Duration, fut: F) -> Result<T, PortError>
where
    F: Future<Output = Result<T, PortError>>,
{
    match tokio::time::timeout(limit, fut).await {
        Ok(r) => r,
        Err(_) => Err(PortError::Timeout),
    }
}

/// Which lane executes an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    Host = 0,
    Guest = 1,
    Cache = 2,
    Sink = 3,
}

const LANES: usize = 4;

fn lane_of(a: &Action) -> Lane {
    match a {
        Action::FallbackActivate { .. }
        | Action::FallbackVerify
        | Action::FallbackDeactivate
        | Action::NftApply { .. }
        | Action::VerifyHostForwarding
        | Action::SetVmLinks { .. }
        | Action::RestartVm { .. }
        | Action::RecordRestartOutcome { .. }
        | Action::VerifyRouting => Lane::Host,
        Action::UpdateAlias(_) | Action::KillStates { .. } | Action::ImportLeases(_) => Lane::Guest,
        Action::SetCacheAdmission { .. } => Lane::Cache,
        Action::BlockConfigChanges { .. } | Action::Emit(_) | Action::RecordFailureEvent(_) => {
            Lane::Sink
        }
    }
}

/// Executes actions against the ports (one per lane, or one inline).
struct Executor {
    ports: Ports,
    clock: Arc<dyn Clock>,
    opts: RuntimeOptions,
    pending_records: VecDeque<FailureEventRecord>,
    summary: RuntimeSummary,
}

impl Executor {
    fn new(ports: Ports, clock: Arc<dyn Clock>, opts: RuntimeOptions) -> Self {
        Executor {
            ports,
            clock,
            opts,
            pending_records: VecDeque::new(),
            summary: RuntimeSummary::default(),
        }
    }

    fn note_err<T>(&mut self, op: &str, r: &Result<T, PortError>) {
        if let Err(e) = r {
            self.summary.port_errors += 1;
            tracing::warn!(op, error = %e, "recovery port call failed");
        }
    }

    async fn execute(&mut self, action: Action) -> Option<ActionResult> {
        self.summary.actions += 1;
        let t = self.opts.action_timeout;
        let p = self.ports.clone();
        match action {
            Action::FallbackActivate { profile_id } => {
                let r = timed(t, p.privileged.fallback_activate(&profile_id)).await;
                self.note_err("fallback_activate", &r);
                Some(ActionResult::FallbackActivated(r))
            }
            Action::FallbackVerify => {
                let r = timed(t, p.privileged.fallback_verify()).await;
                self.note_err("fallback_verify", &r);
                Some(ActionResult::FallbackVerified(r))
            }
            Action::FallbackDeactivate => {
                let r = timed(t, p.privileged.fallback_deactivate()).await;
                self.note_err("fallback_deactivate", &r);
                Some(ActionResult::FallbackDeactivated(r))
            }
            Action::NftApply { purpose, table } => {
                let r = timed(t, p.privileged.nft_apply(&table.table, &table.ruleset)).await;
                self.note_err("nft_apply", &r);
                Some(ActionResult::NftApplied { purpose, result: r })
            }
            Action::VerifyHostForwarding => {
                let r = timed(t, p.privileged.host_forwarding_status()).await;
                self.note_err("host_forwarding_status", &r);
                Some(ActionResult::HostForwarding(r))
            }
            Action::UpdateAlias(u) => {
                let r = match u.validate() {
                    Ok(()) => timed(t, p.guest.update_alias(&u)).await,
                    Err(e) => Err(PortError::Failed(e.to_string())),
                };
                self.note_err("update_alias", &r);
                Some(ActionResult::AliasUpdated {
                    name: u.name,
                    result: r,
                })
            }
            Action::KillStates { sources } => {
                let (requests, rejected) = crate::tables::kill_requests(&sources);
                if !rejected.is_empty() {
                    tracing::warn!(
                        ?rejected,
                        "state kill entries outside the contract limits were not sent"
                    );
                }
                let mut r = Ok(());
                for req in requests {
                    if let Err(e) = timed(t, p.guest.kill_states(&req)).await {
                        r = Err(e);
                        break;
                    }
                }
                self.note_err("kill_states", &r);
                Some(ActionResult::StatesKilled(r))
            }
            Action::ImportLeases(l) => {
                let r = timed(t, p.guest.import_leases(&l)).await;
                self.note_err("import_leases", &r);
                Some(ActionResult::LeasesImported(r))
            }
            Action::SetCacheAdmission { enabled } => {
                let r = timed(t, p.guest.set_cache_admission(enabled)).await;
                self.note_err("set_cache_admission", &r);
                Some(ActionResult::CacheAdmissionSet { enabled, result: r })
            }
            Action::SetVmLinks { up } => {
                let r = timed(t, p.vm.set_links(up)).await;
                self.note_err("set_links", &r);
                Some(ActionResult::LinksSet { up, result: r })
            }
            Action::RestartVm { automatic, reason } => Some(ActionResult::Restart(
                self.restart(automatic, &reason).await,
            )),
            Action::RecordRestartOutcome { success } => {
                let now = self.clock.now().utc;
                let r = timed(t, p.limiter.record_outcome(now, success)).await;
                self.note_err("record_restart_outcome", &r);
                None
            }
            Action::VerifyRouting => {
                let r = timed(t, p.vm.verify_routing()).await;
                self.note_err("verify_routing", &r);
                Some(ActionResult::RoutingVerified(r))
            }
            Action::BlockConfigChanges { blocked, reason } => {
                let r = timed(t, p.sink.set_config_changes_blocked(blocked, &reason)).await;
                self.note_err("set_config_changes_blocked", &r);
                None
            }
            Action::Emit(ev) => {
                let r = timed(t, p.sink.emit(&ev)).await;
                self.note_err("emit", &r);
                None
            }
            Action::RecordFailureEvent(rec) => {
                self.persist(*rec).await;
                None
            }
        }
    }

    async fn restart(&mut self, automatic: bool, reason: &str) -> RestartOutcome {
        let t = self.opts.action_timeout;
        let p = self.ports.clone();
        let attempt = if automatic {
            let now = self.clock.now().utc;
            match timed(t, p.limiter.try_begin(now, reason)).await {
                Ok(RestartPermit::Allowed { attempt }) => attempt,
                Ok(RestartPermit::LimitReached) => return RestartOutcome::LimitReached,
                Err(e) => {
                    // Without the limiter an attempt cannot be counted, so
                    // no restart is performed (VM-005).
                    self.summary.port_errors += 1;
                    return RestartOutcome::Failed {
                        detail: format!("restart limiter unavailable: {e}"),
                    };
                }
            }
        } else {
            0
        };
        let r = timed(t, p.vm.restart_links_down()).await;
        self.note_err("restart_links_down", &r);
        match r {
            Ok(()) => RestartOutcome::Started { attempt },
            Err(e) => RestartOutcome::Failed {
                detail: e.to_string(),
            },
        }
    }

    async fn persist(&mut self, rec: FailureEventRecord) {
        let t = self.opts.action_timeout;
        let sink = self.ports.sink.clone();
        if let Err(e) = timed(t, sink.record_failure_event(&rec)).await {
            self.summary.port_errors += 1;
            tracing::warn!(id = %rec.id, error = %e, "failure record not persisted; kept for retry");
            self.queue_record(rec);
        }
    }

    fn queue_record(&mut self, rec: FailureEventRecord) {
        // Keep only the latest version of a record.
        self.pending_records.retain(|r| r.id != rec.id);
        self.pending_records.push_back(rec);
        while self.pending_records.len() > self.opts.pending_records_cap.max(1) {
            if let Some(dropped) = self.pending_records.pop_front() {
                tracing::error!(id = %dropped.id, "failure record dropped: pending queue full");
            }
        }
    }

    async fn flush_records(&mut self) {
        let t = self.opts.action_timeout;
        let sink = self.ports.sink.clone();
        while let Some(rec) = self.pending_records.pop_front() {
            if timed(t, sink.record_failure_event(&rec)).await.is_err() {
                self.pending_records.push_front(rec);
                break;
            }
        }
    }

    fn finish(mut self) -> RuntimeSummary {
        self.summary.unpersisted_records = self.pending_records.len();
        self.summary
    }
}

/// One lane: executes its actions in order, sends results back; the sink
/// lane also retries unpersisted records every `tick`.
async fn lane_worker(
    mut exec: Executor,
    mut rx: mpsc::UnboundedReceiver<Action>,
    results: mpsc::UnboundedSender<ActionResult>,
    retry_records: bool,
) -> RuntimeSummary {
    let mut tick = tokio::time::interval(exec.opts.tick);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            a = rx.recv() => {
                let Some(a) = a else { break };
                if let Some(r) = exec.execute(a).await {
                    // The loop may already have stopped: nothing to report to.
                    let _ = results.send(r);
                }
            }
            _ = tick.tick(), if retry_records && !exec.pending_records.is_empty() => {
                exec.flush_records().await;
            }
        }
    }
    exec.finish()
}

/// The async driver.
pub struct RecoveryRuntime {
    engine: RecoveryEngine,
    clock: Arc<dyn Clock>,
    opts: RuntimeOptions,
    inline: Executor,
    summary: RuntimeSummary,
}

impl RecoveryRuntime {
    /// Builds a runtime around an engine.
    pub fn new(
        engine: RecoveryEngine,
        ports: Ports,
        clock: Arc<dyn Clock>,
        opts: RuntimeOptions,
    ) -> Self {
        RecoveryRuntime {
            engine,
            inline: Executor::new(ports, clock.clone(), opts),
            clock,
            opts,
            summary: RuntimeSummary::default(),
        }
    }

    /// Spawns the runtime on the current tokio runtime.
    pub fn spawn(self) -> (RecoveryHandle, JoinHandle<RuntimeSummary>) {
        let (tx, rx) = mpsc::channel(self.opts.channel_capacity.max(1));
        let (status_tx, status_rx) = watch::channel(self.engine.status());
        let join = tokio::spawn(self.run(rx, status_tx));
        (
            RecoveryHandle {
                events: tx,
                status: status_rx,
            },
            join,
        )
    }

    /// Runs until every input sender is dropped. The loop only stamps
    /// inputs, runs the engine and dispatches actions to the lanes; it
    /// never awaits a port.
    pub async fn run(
        mut self,
        mut rx: mpsc::Receiver<Event>,
        status: watch::Sender<RecoveryStatus>,
    ) -> RuntimeSummary {
        let (res_tx, mut res_rx) = mpsc::unbounded_channel::<ActionResult>();
        let mut senders = Vec::with_capacity(LANES);
        let mut workers = Vec::with_capacity(LANES);
        for lane in [Lane::Host, Lane::Guest, Lane::Cache, Lane::Sink] {
            let (tx, lane_rx) = mpsc::unbounded_channel();
            let exec = Executor::new(self.inline.ports.clone(), self.clock.clone(), self.opts);
            workers.push(tokio::spawn(lane_worker(
                exec,
                lane_rx,
                res_tx.clone(),
                lane == Lane::Sink,
            )));
            senders.push(tx);
        }
        drop(res_tx);
        // Records queued by earlier inline processing go to the sink lane.
        for rec in std::mem::take(&mut self.inline.pending_records) {
            if let Some(tx) = senders.get(Lane::Sink as usize) {
                let _ = tx.send(Action::RecordFailureEvent(Box::new(rec)));
            }
        }
        let mut tick = tokio::time::interval(self.opts.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let input = tokio::select! {
                biased;
                r = res_rx.recv() => match r {
                    Some(r) => Event::Result(r),
                    None => break,
                },
                ev = rx.recv() => match ev {
                    Some(ev) => ev,
                    None => break,
                },
                _ = tick.tick() => Event::Tick,
            };
            // Stamped on receipt: the loop never blocks on a port.
            let now = self.clock.now();
            self.summary.inputs += 1;
            let actions = self.engine.handle(input, now);
            // Published before the actions are dispatched: a port that
            // acts on a write (the integrator's table ownership claim)
            // never sees an older status than the one that caused it.
            status.send_replace(self.engine.status());
            for a in actions {
                let lane = lane_of(&a) as usize;
                if let Some(tx) = senders.get(lane)
                    && tx.send(a).is_err()
                {
                    tracing::error!(lane, "recovery lane stopped; action dropped");
                }
            }
        }
        drop(senders);
        for w in workers {
            match w.await {
                Ok(lane) => self.summary.absorb(&lane),
                Err(e) => tracing::error!(error = %e, "recovery lane task failed"),
            }
        }
        // Inline (process) counters; its pending records went to the sink lane.
        let inline = self.inline.summary;
        self.summary.absorb(&inline);
        tracing::info!(summary = ?self.summary, "recovery runtime stopped");
        self.summary
    }

    /// The engine (read-only).
    pub fn engine(&self) -> &RecoveryEngine {
        &self.engine
    }

    /// Processes one input and every result it causes, executing the
    /// actions inline (deterministic tests, replay). Each input is stamped
    /// when it is taken from the queue.
    pub async fn process(&mut self, input: Event) {
        let mut queue = VecDeque::from([input]);
        let mut steps = 0usize;
        while let Some(ev) = queue.pop_front() {
            steps += 1;
            if steps > self.opts.max_feedback_steps {
                self.summary.feedback_overflows += 1;
                tracing::warn!(
                    dropped = queue.len() + 1,
                    "recovery feedback loop limit reached"
                );
                break;
            }
            self.summary.inputs += 1;
            let now = self.clock.now();
            let actions = self.engine.handle(ev, now);
            for a in actions {
                if let Some(result) = self.inline.execute(a).await {
                    queue.push_back(Event::Result(result));
                }
            }
        }
    }

    /// Retries unpersisted failure records of [`Self::process`].
    pub async fn flush_records(&mut self) {
        self.inline.flush_records().await;
    }

    /// Records not persisted yet by [`Self::process`].
    pub fn pending_records(&self) -> usize {
        self.inline.pending_records.len()
    }

    /// Counters of [`Self::process`] so far.
    pub fn summary(&self) -> RuntimeSummary {
        let mut s = self.summary;
        s.absorb(&self.inline.summary);
        s.unpersisted_records = self.inline.pending_records.len();
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{NftPurpose, NftTable, RecoveryEvent};
    use vop_contracts::guest::AliasUpdate;

    #[test]
    fn lanes() {
        assert_eq!(lane_of(&Action::FallbackVerify), Lane::Host);
        assert_eq!(
            lane_of(&Action::NftApply {
                purpose: NftPurpose::BootGuard,
                table: NftTable::default()
            }),
            Lane::Host
        );
        assert_eq!(
            lane_of(&Action::RecordRestartOutcome { success: true }),
            Lane::Host
        );
        assert_eq!(
            lane_of(&Action::UpdateAlias(AliasUpdate {
                name: "vop_x".into(),
                entries: vec![],
                persist: true,
                kill_removed_states: false
            })),
            Lane::Guest
        );
        assert_eq!(
            lane_of(&Action::KillStates { sources: vec![] }),
            Lane::Guest
        );
        assert_eq!(lane_of(&Action::ImportLeases(Box::default())), Lane::Guest);
        assert_eq!(
            lane_of(&Action::SetCacheAdmission { enabled: false }),
            Lane::Cache
        );
        assert_eq!(
            lane_of(&Action::Emit(RecoveryEvent::AlarmCleared {
                code: "x".into()
            })),
            Lane::Sink
        );
        assert_eq!(
            lane_of(&Action::BlockConfigChanges {
                blocked: true,
                reason: String::new()
            }),
            Lane::Sink
        );
    }

    #[tokio::test]
    async fn kill_states_sends_only_contract_valid_requests() {
        use crate::sys::fake::FakePorts;
        let fakes = FakePorts::new();
        let clock: Arc<dyn Clock> = Arc::new(crate::clock::ManualClock::default());
        let mut ex = Executor::new(
            Ports::from_one(Arc::new(fakes.clone())),
            clock,
            RuntimeOptions::default(),
        );
        let n = |s: &str| s.parse::<ipnet::IpNet>().expect("net");
        let r = ex
            .execute(Action::KillStates {
                sources: vec![n("::/0"), n("10.0.0.5/32"), n("2001:db8::/48")],
            })
            .await;
        assert_eq!(r, Some(ActionResult::StatesKilled(Ok(()))));
        assert_eq!(
            fakes.with(|s| s.killed.clone()),
            vec![n("10.0.0.5/32"), n("2001:db8::/48")]
        );
        // nothing valid: no request at all
        let r = ex
            .execute(Action::KillStates {
                sources: vec![n("0.0.0.0/0")],
            })
            .await;
        assert_eq!(r, Some(ActionResult::StatesKilled(Ok(()))));
        assert_eq!(
            fakes
                .calls()
                .iter()
                .filter(|c| c.starts_with("guest.kill_states"))
                .count(),
            1
        );
        fakes.fail("guest.kill_states");
        let r = ex
            .execute(Action::KillStates {
                sources: vec![n("10.0.0.6/32")],
            })
            .await;
        assert!(matches!(r, Some(ActionResult::StatesKilled(Err(_)))));
        assert_eq!(ex.summary.port_errors, 1);
    }
}
