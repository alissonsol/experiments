//! Requirements: GUI-002, UPD-004, NET-010, DAT-004, CFG-001, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d63053-de30-43e0-8245-a1509bee8cd6
//!
//! Operation engine (design 7.2). Every long or external action is an
//! [`OpSpec`] of ordered [`OpStep`]s that runs on its own tokio task:
//!
//! * [`OpsEngine::submit`] records the operation and returns its id at once
//!   (the API answers `202 {operation_id}` well within 1 s, GUI-002);
//! * operations serialize per [`ResourceDomain`] (`vm`, `network`,
//!   `guest-config`, `updates`, `ca`) through one `tokio::sync::Mutex` each;
//!   `Independent` operations never wait, and reads are never blocked;
//! * each step may report that the target state is already present
//!   (`satisfied` → `Skipped`, idempotency, UPD-004/AT-31), then runs `run`
//!   and `verify`;
//! * a failed step (or a cancellation) undoes the completed steps in reverse
//!   order; the result is `rolled_back` with `rollback: complete`, or
//!   `failed` with `rollback: partial{details}` when a step cannot be undone
//!   (NET-010, UPD-004). A failed operation is never recorded as succeeded
//!   (DAT-004);
//! * progress is published as `operation` events and persisted in the
//!   `operation` table; the final record keeps the full domain snapshot;
//! * operations started from a GUI or `vopnsensectl` create an attention
//!   item when they end, unless they finished within 5 s (D11);
//! * a panicking step (or finish hook) is contained: it counts as a step
//!   failure, so rollback and the terminal state still happen.

use crate::attention::AttentionService;
use crate::clock::Clock;
use crate::convert::{actor_text, operation_from_storage, ts};
use crate::db::Db;
use crate::error::storage_error;
use crate::events::EventBus;
use async_trait::async_trait;
use futures::FutureExt;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::events::DomainEvent;
use vop_domain::ids::{Actor, ApprovalId, OperationId};
use vop_domain::operation::{
    Operation, OperationState, ResourceDomain, RollbackOutcome, StepState,
};

/// Terminal operations kept in memory (older ones are read from the DB).
pub const KEPT_IN_MEMORY: usize = 500;

/// Restoring Ubuntu networking tears down both the VM and its network.
/// It must never overlap (or be queued behind) a change to either.
pub const RESTORE_NETWORK: &str = "network.deactivate-restore";

fn panic_text(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

/// Runs one step action, turning a panic into a step failure. The panic
/// text is logged, the operator sees a generic message.
async fn guarded<T>(
    step: &str,
    action: &str,
    fut: impl Future<Output = Result<T, StepError>>,
) -> Result<T, StepError> {
    match AssertUnwindSafe(fut).catch_unwind().await {
        Ok(r) => r,
        Err(payload) => {
            tracing::error!(
                step,
                action,
                panic = panic_text(payload.as_ref()),
                "operation step panicked"
            );
            Err(StepError::new(format!(
                "internal error: the {action} of step {step} panicked"
            )))
        }
    }
}

/// Who started an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// A GUI (browser or native).
    Gui,
    /// `vopnsensectl`.
    Ctl,
    /// The controller itself (startup, recovery, schedules).
    System,
}

impl Origin {
    /// Operator-started operations create attention items (D11).
    pub fn is_operator(self) -> bool {
        self != Origin::System
    }
}

/// Failure of a step.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct StepError(pub String);

impl StepError {
    /// A step error with `message` (secret-free; shown to operators).
    pub fn new(message: impl Into<String>) -> Self {
        StepError(message.into())
    }
}

impl From<ApiError> for StepError {
    fn from(e: ApiError) -> Self {
        StepError(e.message)
    }
}

/// Context handed to every step.
#[derive(Clone)]
pub struct StepCx {
    /// Operation being executed.
    pub operation_id: OperationId,
    /// Operator who requested it.
    pub actor: Option<Actor>,
    cancel: CancellationToken,
    report: Arc<dyn Fn(String, Option<ApprovalId>) + Send + Sync>,
    note: Arc<dyn Fn(String) + Send + Sync>,
}

impl std::fmt::Debug for StepCx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepCx")
            .field("operation_id", &self.operation_id)
            .finish_non_exhaustive()
    }
}

impl StepCx {
    /// True once cancellation was requested. Long steps should check it.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Resolves when cancellation is requested.
    pub async fn cancelled(&self) {
        self.cancel.cancelled().await;
    }

    /// Publishes a progress message for the running step.
    pub fn report(&self, message: impl Into<String>) {
        (self.report)(message.into(), None);
    }

    /// Identify the exact decision blocking this operation, even if other
    /// operators or unrelated operations have approvals open.
    pub fn waiting_for_approval(&self, id: ApprovalId, message: impl Into<String>) {
        (self.report)(message.into(), Some(id));
    }

    /// Records a message on the running step and publishes it as progress.
    /// Unlike [`StepCx::report`], which later reports and the operation's
    /// final message replace, the step keeps this message after it ends
    /// (it is in the operation's `steps[].message`).
    pub fn note_step(&self, message: impl Into<String>) {
        (self.note)(message.into());
    }

    /// A context for tests and synchronous helpers (no reporting).
    pub fn detached(operation_id: OperationId) -> Self {
        StepCx {
            operation_id,
            actor: None,
            cancel: CancellationToken::new(),
            report: Arc::new(|_, _| {}),
            note: Arc::new(|_| {}),
        }
    }
}

/// One step of an operation: `satisfied` (idempotent skip), `run`,
/// `verify` and, where possible, `undo`.
#[async_trait]
pub trait OpStep: Send + Sync {
    /// Step name shown in the GUI.
    fn name(&self) -> String;

    /// True when the observed state already equals the target state; the
    /// step is then skipped (UPD-004, AT-31).
    async fn satisfied(&self, _cx: &StepCx) -> Result<bool, StepError> {
        Ok(false)
    }

    /// Performs the step.
    async fn run(&self, cx: &StepCx) -> Result<(), StepError>;

    /// Verifies the effect after `run`.
    async fn verify(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }

    /// Whether [`OpStep::undo`] can revert the step.
    fn undoable(&self) -> bool {
        false
    }

    /// Reverts the step (called in reverse order after a failure).
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Err(StepError::new("this step cannot be undone"))
    }
}

/// Asynchronous step action.
pub type StepFn = Arc<dyn Fn(StepCx) -> BoxFuture<'static, Result<(), StepError>> + Send + Sync>;
/// Asynchronous "already satisfied" check.
pub type CheckFn = Arc<dyn Fn(StepCx) -> BoxFuture<'static, Result<bool, StepError>> + Send + Sync>;

/// A step built from closures.
#[derive(Clone)]
pub struct FnStep {
    name: String,
    run: StepFn,
    verify: Option<StepFn>,
    undo: Option<StepFn>,
    check: Option<CheckFn>,
}

impl FnStep {
    /// A step named `name` running `run`.
    pub fn new(name: impl Into<String>, run: StepFn) -> Self {
        FnStep {
            name: name.into(),
            run,
            verify: None,
            undo: None,
            check: None,
        }
    }

    /// Adds an undo action.
    #[must_use]
    pub fn with_undo(mut self, undo: StepFn) -> Self {
        self.undo = Some(undo);
        self
    }

    /// Adds a verification.
    #[must_use]
    pub fn with_verify(mut self, verify: StepFn) -> Self {
        self.verify = Some(verify);
        self
    }

    /// Adds an "already satisfied" check.
    #[must_use]
    pub fn with_check(mut self, check: CheckFn) -> Self {
        self.check = Some(check);
        self
    }
}

#[async_trait]
impl OpStep for FnStep {
    fn name(&self) -> String {
        self.name.clone()
    }
    async fn satisfied(&self, cx: &StepCx) -> Result<bool, StepError> {
        match &self.check {
            Some(c) => c(cx.clone()).await,
            None => Ok(false),
        }
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        (self.run)(cx.clone()).await
    }
    async fn verify(&self, cx: &StepCx) -> Result<(), StepError> {
        match &self.verify {
            Some(v) => v(cx.clone()).await,
            None => Ok(()),
        }
    }
    fn undoable(&self) -> bool {
        self.undo.is_some()
    }
    async fn undo(&self, cx: &StepCx) -> Result<(), StepError> {
        match &self.undo {
            Some(u) => u(cx.clone()).await,
            None => Err(StepError::new("this step cannot be undone")),
        }
    }
}

/// Hook run once when the operation reaches its terminal state.
pub type FinishHook = Box<dyn FnOnce(&Operation) + Send>;

/// Description of an operation to run.
pub struct OpSpec {
    /// Kind (`vm.restart`, `config.apply`, ...).
    pub kind: String,
    /// Serialization domain.
    pub domain: ResourceDomain,
    /// Steps in order.
    pub steps: Vec<Box<dyn OpStep>>,
    /// Requesting operator.
    pub requested_by: Option<Actor>,
    /// Origin of the request.
    pub origin: Origin,
    /// Whether operators may cancel it.
    pub cancellable: bool,
    /// Terminal-state hook (e.g. mark a revision applied or failed).
    pub on_finish: Option<FinishHook>,
}

impl OpSpec {
    /// An empty, cancellable, system-originated operation.
    pub fn new(kind: impl Into<String>, domain: ResourceDomain) -> Self {
        OpSpec {
            kind: kind.into(),
            domain,
            steps: Vec::new(),
            requested_by: None,
            origin: Origin::System,
            cancellable: true,
            on_finish: None,
        }
    }

    /// Appends a step.
    #[must_use]
    pub fn step(mut self, s: impl OpStep + 'static) -> Self {
        self.steps.push(Box::new(s));
        self
    }

    /// Appends boxed steps.
    #[must_use]
    pub fn steps(mut self, steps: Vec<Box<dyn OpStep>>) -> Self {
        self.steps.extend(steps);
        self
    }

    /// Sets the requesting operator and origin.
    #[must_use]
    pub fn by(mut self, actor: Option<Actor>, origin: Origin) -> Self {
        self.requested_by = actor;
        self.origin = origin;
        self
    }

    /// Marks the operation as not cancellable.
    #[must_use]
    pub fn not_cancellable(mut self) -> Self {
        self.cancellable = false;
        self
    }

    /// Sets the terminal-state hook.
    #[must_use]
    pub fn on_finish(mut self, f: impl FnOnce(&Operation) + Send + 'static) -> Self {
        self.on_finish = Some(Box::new(f));
        self
    }
}

struct Record {
    tx: watch::Sender<Operation>,
    cancel: CancellationToken,
}

/// The operation engine.
pub struct OpsEngine {
    db: Db,
    bus: Arc<EventBus>,
    attention: Arc<AttentionService>,
    clock: Arc<dyn Clock>,
    locks: BTreeMap<ResourceDomain, Arc<tokio::sync::Mutex<()>>>,
    records: Mutex<BTreeMap<OperationId, Record>>,
    finished: Mutex<VecDeque<OperationId>>,
}

impl std::fmt::Debug for OpsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpsEngine")
            .field("in_memory", &self.records.lock().len())
            .finish_non_exhaustive()
    }
}

impl OpsEngine {
    /// Creates the engine.
    pub fn new(
        db: Db,
        bus: Arc<EventBus>,
        attention: Arc<AttentionService>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let locks = [
            ResourceDomain::Vm,
            ResourceDomain::Network,
            ResourceDomain::GuestConfig,
            ResourceDomain::Updates,
            ResourceDomain::Ca,
        ]
        .into_iter()
        .map(|d| (d, Arc::new(tokio::sync::Mutex::new(()))))
        .collect();
        OpsEngine {
            db,
            bus,
            attention,
            clock,
            locks,
            records: Mutex::new(BTreeMap::new()),
            finished: Mutex::new(VecDeque::new()),
        }
    }

    /// Startup can bring up the router outside an operation. Serialize it
    /// with network operations, including deactivate-and-restore.
    pub(crate) async fn network_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.locks[&ResourceDomain::Network].lock().await
    }

    /// Marks operations left non-terminal by a previous controller process
    /// as failed (an incomplete operation is never reported as applied,
    /// DAT-004). Returns how many were closed.
    pub fn recover_interrupted(&self) -> Result<usize, ApiError> {
        let now = ts(self.clock.now());
        let rows = self
            .db
            .with(|d| d.list_operations(10_000))
            .map_err(|e| storage_error(&e))?;
        let mut closed = 0;
        for r in rows.iter().filter(|r| !r.state.is_terminal()) {
            let mut op = operation_from_storage(r);
            op.state = OperationState::Failed;
            op.pending_approval_id = None;
            op.message = Some("interrupted by a controller restart".to_owned());
            op.ended_at = Some(self.clock.now());
            let json = serde_json::to_string(&op).ok();
            self.db
                .with(|d| {
                    d.finish_operation(
                        r.id,
                        vop_storage::db::records::OperationState::Failed,
                        op.message.as_deref(),
                        json.as_deref(),
                        now,
                    )
                })
                .map_err(|e| storage_error(&e))?;
            closed += 1;
        }
        Ok(closed)
    }

    /// Records and starts an operation; returns its id immediately.
    pub fn submit(self: &Arc<Self>, spec: OpSpec) -> Result<OperationId, ApiError> {
        // Check and register atomically. In particular, a second window
        // cannot submit an apply between checking and registering restore.
        let mut records = self.records.lock();
        let affects_host = |d| {
            matches!(
                d,
                ResourceDomain::Vm
                    | ResourceDomain::GuestConfig
                    | ResourceDomain::Network
                    | ResourceDomain::Updates
            )
        };
        if affects_host(spec.domain) {
            for record in records.values() {
                let other = record.tx.borrow();
                if !other.state.is_terminal()
                    && affects_host(other.domain)
                    && (spec.kind == RESTORE_NETWORK || other.kind == RESTORE_NETWORK)
                {
                    return Err(ApiError::busy(other.id));
                }
            }
        }
        let now = self.clock.now();
        let row = self
            .db
            .with(|d| {
                d.insert_operation(&spec.kind, &actor_text(spec.requested_by.as_ref()), ts(now))
            })
            .map_err(|e| storage_error(&e))?;
        let names: Vec<String> = spec.steps.iter().map(|s| s.name()).collect();
        let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut op = Operation::new(spec.kind.clone(), spec.domain, &name_refs, now);
        op.id = OperationId::from_uuid(row.id);
        op.requested_by = spec.requested_by.clone();
        op.cancellable = spec.cancellable;
        let id = op.id;
        let cancel = CancellationToken::new();
        let (tx, _rx) = watch::channel(op.clone());
        records.insert(
            id,
            Record {
                tx,
                cancel: cancel.clone(),
            },
        );
        drop(records);
        self.publish(&op);
        let engine = Arc::clone(self);
        tokio::spawn(async move { engine.execute(id, spec, cancel).await });
        Ok(id)
    }

    fn publish(&self, op: &Operation) {
        self.bus
            .publish(DomainEvent::Operation(op.progress(self.clock.now())));
    }

    /// Applies `f` to the in-memory operation, persists progress and
    /// publishes an `operation` event.
    fn modify(&self, id: OperationId, f: impl FnOnce(&mut Operation)) -> Option<Operation> {
        let op = {
            let records = self.records.lock();
            let rec = records.get(&id)?;
            rec.tx.send_modify(|op| {
                f(op);
                op.progress_pct = if op.state == OperationState::Succeeded {
                    100
                } else {
                    op.computed_progress()
                };
            });
            rec.tx.borrow().clone()
        };
        if !op.state.is_terminal() {
            let msg = op.message.clone();
            if let Err(e) = self.db.with(|d| {
                d.update_operation_progress(*id.as_uuid(), op.progress_pct, msg.as_deref())
            }) {
                tracing::warn!(error = %e, operation = %id, "operation progress not persisted");
            }
        }
        self.publish(&op);
        Some(op)
    }

    fn set_step(&self, id: OperationId, i: usize, state: StepState, message: Option<String>) {
        let now = self.clock.now();
        self.modify(id, |op| {
            if op.pending_approval_id.take().is_some() {
                op.message = None;
            }
            if let Some(s) = op.steps.get_mut(i) {
                if state == StepState::Running {
                    s.started_at = Some(now);
                } else {
                    s.ended_at = Some(now);
                }
                s.state = state;
                if message.is_some() {
                    s.message = message;
                }
            }
        });
    }

    async fn execute(self: Arc<Self>, id: OperationId, spec: OpSpec, cancel: CancellationToken) {
        let OpSpec {
            steps,
            domain,
            requested_by,
            origin,
            on_finish,
            ..
        } = spec;
        let _guard = match self.locks.get(&domain) {
            Some(lock) => {
                tokio::select! {
                    g = Arc::clone(lock).lock_owned() => Some(g),
                    () = cancel.cancelled() => {
                        self.finish(id, OperationState::Cancelled, Some("cancelled while queued".to_owned()), None, origin, on_finish);
                        return;
                    }
                }
            }
            None => None,
        };
        let now = self.clock.now();
        self.modify(id, |op| {
            op.state = OperationState::Running;
            op.started_at = Some(now);
        });
        let engine = Arc::clone(&self);
        let noter = Arc::clone(&self);
        let cx = StepCx {
            operation_id: id,
            actor: requested_by,
            cancel: cancel.clone(),
            report: Arc::new(move |m, approval| {
                engine.modify(id, |op| {
                    op.message = Some(m);
                    op.pending_approval_id = approval;
                });
            }),
            // Steps run one at a time, so the running step is the caller.
            note: Arc::new(move |m| {
                noter.modify(id, |op| {
                    if let Some(s) = op.steps.iter_mut().find(|s| s.state == StepState::Running) {
                        s.message = Some(m.clone());
                    }
                    op.message = Some(m);
                    op.pending_approval_id = None;
                });
            }),
        };
        let mut completed = Vec::new();
        let mut failure: Option<String> = None;
        let mut cancelled = false;
        for (i, step) in steps.iter().enumerate() {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            self.set_step(id, i, StepState::Running, None);
            let name = step.name();
            match guarded(&name, "check", step.satisfied(&cx)).await {
                Ok(true) => {
                    self.set_step(
                        id,
                        i,
                        StepState::Skipped,
                        Some("already in the target state".to_owned()),
                    );
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    self.set_step(id, i, StepState::Failed, Some(e.0.clone()));
                    failure = Some(format!("{}: {e}", step.name()));
                    break;
                }
            }
            let result = match guarded(&name, "run", step.run(&cx)).await {
                Ok(()) => guarded(&name, "verify", step.verify(&cx)).await,
                Err(e) => Err(e),
            };
            match result {
                Ok(()) => {
                    self.set_step(id, i, StepState::Done, None);
                    completed.push(i);
                }
                Err(e) => {
                    self.set_step(id, i, StepState::Failed, Some(e.0.clone()));
                    failure = Some(format!("{}: {e}", step.name()));
                    break;
                }
            }
        }
        // A step that stopped because of the cancellation reports an error;
        // the operation is still "cancelled", not "failed".
        if cancel.is_cancelled() && failure.is_some() {
            cancelled = true;
        }
        let rollback = if (cancelled || failure.is_some()) && !completed.is_empty() {
            Some(self.rollback(id, &steps, &completed).await)
        } else {
            None
        };
        let state = if cancelled {
            OperationState::Cancelled
        } else if failure.is_some() {
            match rollback {
                Some(RollbackOutcome::Complete) => OperationState::RolledBack,
                _ => OperationState::Failed,
            }
        } else {
            OperationState::Succeeded
        };
        let message = if cancelled {
            Some("cancelled by an operator".to_owned())
        } else {
            failure
        };
        self.finish(id, state, message, rollback, origin, on_finish);
    }

    async fn rollback(
        &self,
        id: OperationId,
        steps: &[Box<dyn OpStep>],
        completed: &[usize],
    ) -> RollbackOutcome {
        let cx = StepCx::detached(id);
        let mut problems = Vec::new();
        for &i in completed.iter().rev() {
            let Some(step) = steps.get(i) else { continue };
            if !step.undoable() {
                problems.push(format!("{} cannot be undone", step.name()));
                continue;
            }
            match guarded(&step.name(), "undo", step.undo(&cx)).await {
                Ok(()) => self.set_step(id, i, StepState::Undone, None),
                Err(e) => problems.push(format!("undo of {} failed: {e}", step.name())),
            }
        }
        if problems.is_empty() {
            RollbackOutcome::Complete
        } else {
            RollbackOutcome::Partial {
                details: problems.join("; "),
            }
        }
    }

    fn finish(
        &self,
        id: OperationId,
        state: OperationState,
        message: Option<String>,
        rollback: Option<RollbackOutcome>,
        origin: Origin,
        on_finish: Option<FinishHook>,
    ) {
        let now = self.clock.now();
        let Some(op) = self.modify(id, |op| {
            op.state = state;
            op.pending_approval_id = None;
            op.ended_at = Some(now);
            // A successful operation keeps its last progress report (e.g.
            // the next step for the operator); otherwise the reason.
            op.message = match message {
                None if state == OperationState::Succeeded => op.message.take(),
                m => m,
            };
            op.rollback = rollback;
        }) else {
            return;
        };
        let json = serde_json::to_string(&op).ok();
        let stored = crate::convert::op_state_to_storage(state);
        if let Err(e) = self.db.with(|d| {
            d.finish_operation(
                *id.as_uuid(),
                stored,
                op.message.as_deref(),
                json.as_deref(),
                ts(now),
            )
        }) {
            tracing::error!(error = %e, operation = %id, "terminal operation state not persisted");
        }
        if origin.is_operator()
            && let Err(e) = self.attention.operation_finished(&op)
        {
            tracing::warn!(error = %e, operation = %id, "attention item not recorded");
        }
        if let Some(hook) = on_finish
            && let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| hook(&op)))
        {
            tracing::error!(operation = %id, panic = panic_text(payload.as_ref()), "operation finish hook panicked");
        }
        let mut finished = self.finished.lock();
        finished.push_back(id);
        while finished.len() > KEPT_IN_MEMORY {
            if let Some(old) = finished.pop_front() {
                self.records.lock().remove(&old);
            }
        }
    }

    /// One operation (memory first, then the database).
    pub fn get(&self, id: OperationId) -> Result<Option<Operation>, ApiError> {
        if let Some(r) = self.records.lock().get(&id) {
            return Ok(Some(r.tx.borrow().clone()));
        }
        let row = self
            .db
            .with(|d| d.get_operation(*id.as_uuid()))
            .map_err(|e| storage_error(&e))?;
        Ok(row.as_ref().map(operation_from_storage))
    }

    /// The newest `limit` operations, newest first.
    pub fn list(&self, limit: u32) -> Result<Vec<Operation>, ApiError> {
        let mut out: Vec<Operation> = self
            .records
            .lock()
            .values()
            .map(|r| r.tx.borrow().clone())
            .collect();
        let known: HashSet<OperationId> = out.iter().map(|o| o.id).collect();
        let rows = self
            .db
            .with(|d| d.list_operations(limit))
            .map_err(|e| storage_error(&e))?;
        out.extend(
            rows.iter()
                .map(operation_from_storage)
                .filter(|o| !known.contains(&o.id)),
        );
        out.sort_by_key(|o| std::cmp::Reverse(o.requested_at));
        out.truncate(limit as usize);
        Ok(out)
    }

    /// Requests cancellation of a running or queued operation.
    pub fn cancel(&self, id: OperationId) -> Result<Operation, ApiError> {
        let records = self.records.lock();
        let rec = records.get(&id).ok_or_else(|| {
            ApiError::new(
                ApiErrorCode::NotFound,
                format!("operation {id} not found or no longer running"),
            )
        })?;
        let op = rec.tx.borrow().clone();
        if op.state.is_terminal() {
            return Err(ApiError::new(
                ApiErrorCode::InvalidState,
                format!("operation {id} already ended"),
            ));
        }
        if !op.cancellable {
            return Err(ApiError::new(
                ApiErrorCode::InvalidState,
                format!("operation {id} cannot be cancelled"),
            ));
        }
        rec.cancel.cancel();
        Ok(op)
    }

    /// The running or queued operation of `domain`, if any.
    pub fn busy(&self, domain: ResourceDomain) -> Option<OperationId> {
        self.records
            .lock()
            .values()
            .map(|r| r.tx.borrow().clone())
            .find(|o| o.domain == domain && !o.state.is_terminal())
            .map(|o| o.id)
    }

    /// Waits until the operation is terminal and returns it (`None` if it
    /// is not known in memory).
    pub async fn wait(&self, id: OperationId) -> Option<Operation> {
        let mut rx = self.records.lock().get(&id)?.tx.subscribe();
        let op = rx.wait_for(|o| o.state.is_terminal()).await.ok()?.clone();
        Some(op)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use vop_domain::UtcTimestamp;

    struct Fx {
        _dir: tempfile::TempDir,
        ops: Arc<OpsEngine>,
        clock: Arc<ManualClock>,
        attention: Arc<AttentionService>,
        bus: Arc<EventBus>,
        db: Db,
    }

    fn fx() -> Fx {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("o.db"), dir.path()).expect("db");
        let clock = Arc::new(ManualClock::new(UtcTimestamp::from_millis(
            1_765_000_000_000,
        )));
        let bus = Arc::new(EventBus::new(clock.clone()));
        let attention = Arc::new(AttentionService::new(
            db.clone(),
            bus.clone(),
            clock.clone(),
            None,
        ));
        let ops = Arc::new(OpsEngine::new(
            db.clone(),
            bus.clone(),
            attention.clone(),
            clock.clone(),
        ));
        Fx {
            _dir: dir,
            ops,
            clock,
            attention,
            bus,
            db,
        }
    }

    fn ok_step(name: &str, log: Arc<Mutex<Vec<String>>>, undoable: bool) -> FnStep {
        let n = name.to_owned();
        let l = log.clone();
        let s = FnStep::new(
            name,
            Arc::new(move |_| {
                let l = l.clone();
                let n = n.clone();
                Box::pin(async move {
                    l.lock().push(format!("do {n}"));
                    Ok(())
                })
            }),
        );
        if undoable {
            let n = name.to_owned();
            s.with_undo(Arc::new(move |_| {
                let l = log.clone();
                let n = n.clone();
                Box::pin(async move {
                    l.lock().push(format!("undo {n}"));
                    Ok(())
                })
            }))
        } else {
            s
        }
    }

    fn failing(name: &str) -> FnStep {
        FnStep::new(
            name,
            Arc::new(|_| Box::pin(async { Err(StepError::new("boom")) })),
        )
    }

    fn actor() -> Actor {
        Actor {
            uid: 1000,
            user: "op".into(),
        }
    }

    #[tokio::test]
    async fn network_restore_is_exclusive_across_domains() {
        let f = fx();
        let restore = || OpSpec::new(RESTORE_NETWORK, ResourceDomain::Network);
        let apply = || OpSpec::new("config.apply", ResourceDomain::GuestConfig);
        let id = f.ops.submit(apply()).expect("apply");
        assert_eq!(
            f.ops.submit(restore()).expect_err("busy").operation_id,
            Some(id)
        );
        f.ops.wait(id).await.expect("finished");
        let id = f.ops.submit(restore()).expect("restore");
        for spec in [
            apply(),
            restore(),
            OpSpec::new("vm.start", ResourceDomain::Vm),
        ] {
            assert_eq!(f.ops.submit(spec).expect_err("busy").operation_id, Some(id));
        }
        f.ops.wait(id).await.expect("restored");
    }

    #[tokio::test]
    async fn success_records_progress_and_persists() {
        let f = fx();
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut rx = f.bus.subscribe();
        let id = f
            .ops
            .submit(
                OpSpec::new("t.ok", ResourceDomain::Vm)
                    .step(ok_step("a", log.clone(), true))
                    .step(ok_step("b", log.clone(), true)),
            )
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Succeeded);
        assert_eq!(op.progress_pct, 100);
        assert!(op.steps.iter().all(|s| s.state == StepState::Done));
        assert_eq!(*log.lock(), vec!["do a", "do b"]);
        assert!(matches!(
            rx.try_recv().expect("event").event,
            DomainEvent::Operation(_)
        ));
        let stored =
            f.db.with(|d| d.get_operation(*id.as_uuid()))
                .expect("db")
                .expect("row");
        assert_eq!(
            stored.state,
            vop_storage::db::records::OperationState::Succeeded
        );
        assert_eq!(operation_from_storage(&stored), op);
        assert_eq!(f.ops.get(id).expect("get"), Some(op));
        assert_eq!(f.ops.list(10).expect("list").len(), 1);
        // System-originated operations create no attention item.
        assert!(f.attention.unacknowledged().expect("att").is_empty());
    }

    #[tokio::test]
    async fn failure_rolls_back_completely_in_reverse() {
        let f = fx();
        let log = Arc::new(Mutex::new(Vec::new()));
        let id = f
            .ops
            .submit(
                OpSpec::new("t.rb", ResourceDomain::Network)
                    .step(ok_step("a", log.clone(), true))
                    .step(ok_step("b", log.clone(), true))
                    .step(failing("c")),
            )
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::RolledBack);
        assert_eq!(op.rollback, Some(RollbackOutcome::Complete));
        assert_eq!(*log.lock(), vec!["do a", "do b", "undo b", "undo a"]);
        assert_eq!(op.steps[0].state, StepState::Undone);
        assert_eq!(op.steps[2].state, StepState::Failed);
        assert!(op.message.as_deref().unwrap_or("").contains("c: boom"));
    }

    #[tokio::test]
    async fn partial_rollback_when_a_step_cannot_be_undone() {
        let f = fx();
        let log = Arc::new(Mutex::new(Vec::new()));
        let bad_undo = ok_step("b", log.clone(), false).with_undo(Arc::new(|_| {
            Box::pin(async { Err(StepError::new("stuck")) })
        }));
        let id = f
            .ops
            .submit(
                OpSpec::new("t.partial", ResourceDomain::Updates)
                    .step(ok_step("a", log.clone(), false))
                    .step(bad_undo)
                    .step(failing("c")),
            )
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Failed);
        match op.rollback {
            Some(RollbackOutcome::Partial { details }) => {
                assert!(details.contains("undo of b failed: stuck"), "{details}");
                assert!(details.contains("a cannot be undone"), "{details}");
            }
            other => panic!("unexpected rollback {other:?}"),
        }
        // A failure at the first step needs no rollback.
        let id = f
            .ops
            .submit(OpSpec::new("t.first", ResourceDomain::Independent).step(failing("x")))
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Failed);
        assert_eq!(op.rollback, None);
    }

    #[tokio::test]
    async fn idempotent_steps_are_skipped() {
        let f = fx();
        let runs = Arc::new(AtomicUsize::new(0));
        let r = runs.clone();
        let step = FnStep::new(
            "converge",
            Arc::new(move |_| {
                let r = r.clone();
                Box::pin(async move {
                    r.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            }),
        )
        .with_check(Arc::new(|_| Box::pin(async { Ok(true) })))
        .with_verify(Arc::new(|_| Box::pin(async { Ok(()) })));
        let id = f
            .ops
            .submit(OpSpec::new("t.idem", ResourceDomain::GuestConfig).step(step))
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Succeeded);
        assert_eq!(op.steps[0].state, StepState::Skipped);
        assert_eq!(runs.load(Ordering::SeqCst), 0);
        // A failing check fails the operation; a failing verify too.
        let check_err =
            FnStep::new("c", Arc::new(|_| Box::pin(async { Ok(()) }))).with_check(Arc::new(|_| {
                Box::pin(async { Err(StepError::new("unobservable")) })
            }));
        let id = f
            .ops
            .submit(OpSpec::new("t.check", ResourceDomain::Independent).step(check_err))
            .expect("submit");
        assert_eq!(
            f.ops.wait(id).await.expect("op").state,
            OperationState::Failed
        );
        let verify_err = FnStep::new("v", Arc::new(|_| Box::pin(async { Ok(()) }))).with_verify(
            Arc::new(|_| Box::pin(async { Err(StepError::new("not converged")) })),
        );
        let id = f
            .ops
            .submit(OpSpec::new("t.verify", ResourceDomain::Independent).step(verify_err))
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Failed);
        assert!(op.message.unwrap_or_default().contains("not converged"));
    }

    fn blocking_step(
        name: &str,
        gate: Arc<tokio::sync::Notify>,
        started: Arc<tokio::sync::Notify>,
    ) -> FnStep {
        FnStep::new(
            name,
            Arc::new(move |cx: StepCx| {
                let gate = gate.clone();
                let started = started.clone();
                Box::pin(async move {
                    started.notify_one();
                    cx.report("waiting");
                    tokio::select! {
                        () = gate.notified() => Ok(()),
                        () = cx.cancelled() => Err(StepError::new("cancelled")),
                    }
                })
            }),
        )
    }

    #[tokio::test]
    async fn step_note_outlives_later_reports() {
        let f = fx();
        let log = Arc::new(Mutex::new(Vec::new()));
        let noting = FnStep::new(
            "noting",
            Arc::new(|cx: StepCx| {
                Box::pin(async move {
                    cx.note_step("warnings: a; b");
                    Ok(())
                })
            }),
        );
        let reporting = FnStep::new(
            "reporting",
            Arc::new(|cx: StepCx| {
                Box::pin(async move {
                    cx.report("later progress");
                    Ok(())
                })
            }),
        );
        let id = f
            .ops
            .submit(
                OpSpec::new("t.note", ResourceDomain::Independent)
                    .step(noting)
                    .step(reporting)
                    .step(ok_step("c", log, false)),
            )
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Succeeded);
        assert_eq!(op.steps[0].message.as_deref(), Some("warnings: a; b"));
        assert_eq!(op.steps[1].message, None, "report() leaves steps alone");
        assert_eq!(op.message.as_deref(), Some("later progress"));
        let stored = f.ops.get(id).expect("get").expect("stored");
        assert_eq!(stored.steps[0].message.as_deref(), Some("warnings: a; b"));
        StepCx::detached(id).note_step("ignored");
    }

    #[tokio::test]
    async fn cancellation_undoes_and_reports_cancelled() {
        let f = fx();
        let log = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new(tokio::sync::Notify::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let id = f
            .ops
            .submit(
                OpSpec::new("t.cancel", ResourceDomain::Ca)
                    .by(Some(actor()), Origin::Gui)
                    .step(ok_step("a", log.clone(), true))
                    .step(blocking_step("b", gate, started.clone()))
                    .step(ok_step("c", log.clone(), true)),
            )
            .expect("submit");
        started.notified().await;
        assert_eq!(f.ops.busy(ResourceDomain::Ca), Some(id));
        assert_eq!(
            f.ops.get(id).expect("get").and_then(|o| o.message),
            Some("waiting".to_owned())
        );
        f.ops.cancel(id).expect("cancel");
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Cancelled);
        assert_eq!(*log.lock(), vec!["do a", "undo a"]);
        assert_eq!(
            f.ops.cancel(id).expect_err("ended").code,
            ApiErrorCode::InvalidState
        );
        assert_eq!(
            f.ops.cancel(OperationId::new()).expect_err("unknown").code,
            ApiErrorCode::NotFound
        );
        assert_eq!(f.ops.busy(ResourceDomain::Ca), None);
        // Operator-started but short: no attention item.
        assert!(f.attention.unacknowledged().expect("att").is_empty());
    }

    #[tokio::test]
    async fn same_domain_serializes_and_other_domains_do_not_wait() {
        let f = fx();
        let gate = Arc::new(tokio::sync::Notify::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let first = f
            .ops
            .submit(
                OpSpec::new("t.first", ResourceDomain::Vm).step(blocking_step(
                    "hold",
                    gate.clone(),
                    started.clone(),
                )),
            )
            .expect("submit");
        started.notified().await;
        let second = f
            .ops
            .submit(OpSpec::new("t.second", ResourceDomain::Vm))
            .expect("submit");
        let other = f
            .ops
            .submit(OpSpec::new("t.other", ResourceDomain::Network))
            .expect("submit");
        assert_eq!(
            f.ops.wait(other).await.expect("op").state,
            OperationState::Succeeded
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            f.ops.get(second).expect("get").map(|o| o.state),
            Some(OperationState::Queued)
        );
        // A queued operation can be cancelled before it starts.
        let third = f
            .ops
            .submit(OpSpec::new("t.third", ResourceDomain::Vm))
            .expect("submit");
        f.ops.cancel(third).expect("cancel queued");
        assert_eq!(
            f.ops.wait(third).await.expect("op").state,
            OperationState::Cancelled
        );
        gate.notify_one();
        assert_eq!(
            f.ops.wait(first).await.expect("op").state,
            OperationState::Succeeded
        );
        assert_eq!(
            f.ops.wait(second).await.expect("op").state,
            OperationState::Succeeded
        );
    }

    #[tokio::test]
    async fn submit_acknowledges_within_one_second_and_long_ops_raise_attention() {
        let f = fx();
        let clock = f.clock.clone();
        let slow = FnStep::new(
            "slow",
            Arc::new(move |_| {
                let clock = clock.clone();
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    clock.advance_ms(6_000);
                    Ok(())
                })
            }),
        );
        let t0 = Instant::now();
        let id = f
            .ops
            .submit(
                OpSpec::new("t.slow", ResourceDomain::Independent)
                    .by(Some(actor()), Origin::Ctl)
                    .step(slow),
            )
            .expect("submit");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "GUI-002: acknowledgement within 1 s"
        );
        let op = f.ops.wait(id).await.expect("op");
        assert_eq!(op.state, OperationState::Succeeded);
        assert_eq!(op.requested_by, Some(actor()));
        assert_eq!(f.attention.unacknowledged().expect("att").len(), 1);
    }

    #[tokio::test]
    async fn finish_hook_runs_and_non_cancellable_is_refused() {
        let f = fx();
        let seen = Arc::new(Mutex::new(None));
        let s = seen.clone();
        let gate = Arc::new(tokio::sync::Notify::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let id = f
            .ops
            .submit(
                OpSpec::new("t.hook", ResourceDomain::Independent)
                    .not_cancellable()
                    .step(blocking_step("hold", gate.clone(), started.clone()))
                    .on_finish(move |op| *s.lock() = Some(op.state)),
            )
            .expect("submit");
        started.notified().await;
        assert_eq!(
            f.ops.cancel(id).expect_err("refused").code,
            ApiErrorCode::InvalidState
        );
        gate.notify_one();
        f.ops.wait(id).await.expect("op");
        assert_eq!(*seen.lock(), Some(OperationState::Succeeded));
        assert!(f.ops.wait(OperationId::new()).await.is_none());
        assert!(format!("{:?}", f.ops).contains("OpsEngine"));
        assert!(format!("{:?}", StepCx::detached(id)).contains("StepCx"));
        let e: StepError = ApiError::new(ApiErrorCode::Internal, "x").into();
        assert_eq!(e.to_string(), "x");
    }

    #[tokio::test]
    async fn interrupted_operations_are_closed_as_failed_on_restart() {
        let f = fx();
        let now = ts(f.clock.now());
        let row =
            f.db.with(|d| d.insert_operation("old", "system", now))
                .expect("insert");
        assert_eq!(f.ops.recover_interrupted().expect("recover"), 1);
        let op = f
            .ops
            .get(OperationId::from_uuid(row.id))
            .expect("get")
            .expect("op");
        assert_eq!(op.state, OperationState::Failed);
        assert_eq!(f.ops.recover_interrupted().expect("again"), 0);
        // Memory retention: old terminal operations fall back to the DB.
        for _ in 0..3 {
            let id = f
                .ops
                .submit(OpSpec::new("t.n", ResourceDomain::Independent))
                .expect("submit");
            f.ops.wait(id).await;
        }
        assert!(f.ops.list(2).expect("list").len() == 2);
    }

    #[tokio::test]
    async fn undo_without_action_reports_partial() {
        struct Plain;
        #[async_trait]
        impl OpStep for Plain {
            fn name(&self) -> String {
                "plain".into()
            }
            async fn run(&self, _cx: &StepCx) -> Result<(), StepError> {
                Ok(())
            }
        }
        let p = Plain;
        let cx = StepCx::detached(OperationId::new());
        assert!(!p.undoable());
        assert!(p.undo(&cx).await.is_err());
        assert!(p.verify(&cx).await.is_ok());
        assert!(!p.satisfied(&cx).await.expect("check"));
        let plain_fn = FnStep::new("f", Arc::new(|_| Box::pin(async { Ok(()) })));
        assert!(plain_fn.undo(&cx).await.is_err());
        let f = fx();
        let id = f
            .ops
            .submit(
                OpSpec::new("t.p", ResourceDomain::Independent)
                    .steps(vec![Box::new(Plain), Box::new(failing("x"))]),
            )
            .expect("submit");
        let op = f.ops.wait(id).await.expect("op");
        assert!(matches!(op.rollback, Some(RollbackOutcome::Partial { .. })));
    }

    #[tokio::test]
    async fn panicking_steps_fail_the_operation_and_roll_back() {
        let f = fx();
        let log = Arc::new(Mutex::new(Vec::new()));
        let boom: StepFn = Arc::new(|_| Box::pin(async { panic!("step exploded") }));
        let undo_panics = ok_step("u", log.clone(), false).with_undo(Arc::new(|_| {
            Box::pin(async { std::panic::panic_any(String::from("undo exploded")) })
        }));
        let id = f
            .ops
            .submit(
                OpSpec::new("t.panic", ResourceDomain::Vm)
                    .by(Some(actor()), Origin::Gui)
                    .step(ok_step("a", log.clone(), true))
                    .step(undo_panics)
                    .step(FnStep::new("p", boom))
                    .on_finish(|_| panic!("hook exploded")),
            )
            .expect("submit");
        let op = tokio::time::timeout(std::time::Duration::from_secs(5), f.ops.wait(id))
            .await
            .expect("terminal despite the panic")
            .expect("op");
        assert_eq!(op.state, OperationState::Failed);
        assert!(
            op.message
                .as_deref()
                .is_some_and(|m| m.contains("panicked"))
        );
        assert_eq!(op.steps[2].state, StepState::Failed);
        assert_eq!(op.steps[0].state, StepState::Undone);
        assert!(matches!(
            &op.rollback,
            Some(RollbackOutcome::Partial { details }) if details.contains("undo of u failed")
        ));
        assert_eq!(*log.lock(), vec!["do a", "do u", "undo a"]);
        // The engine keeps working afterwards.
        let next = f
            .ops
            .submit(OpSpec::new("t.after", ResourceDomain::Vm).step(ok_step("b", log, true)))
            .expect("submit");
        assert_eq!(
            f.ops.wait(next).await.expect("op").state,
            OperationState::Succeeded
        );
        assert_eq!(panic_text(&5u8), "non-string panic payload");
    }
}
