//! Requirements: VM-005, FAIL-006, FAIL-003, FAIL-004, APP-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427c49ba-e054-4c17-bccd-26f31c58f3d2
//! VM lifecycle state machine (design 4.4, 10.3, 13.3).
//!
//! [`Lifecycle`] is pure: it consumes [`LifecycleInput`]s (operator commands,
//! hypervisor transitions, guest health, restart-limiter decisions, ticks)
//! and returns the [`LifecycleAction`]s the controller must execute, in
//! order. Rules implemented:
//!
//! * **Links down until healthy**: the domain always starts with its WAN/LAN
//!   links down (rendered in the definition); they are set up only after the
//!   guest is verified healthy, and after the failure policy (fail-open
//!   fallback) has been released.
//! * **Unexpected termination** (stop/crash not initiated by an operation):
//!   apply the failure policy, raise an alarm and ask the restart limiter;
//!   restart with links down, or require operator intervention after the
//!   limit (VM-005, FAIL-006). The selected failure policy is kept.
//! * **Health deadline**: an automatic attempt that is not healthy within
//!   300 s failed; the hung domain is force-stopped under automatic-recovery
//!   authorization and the limiter is consulted again.
//! * **Confirmations**: operator stop, restart and forced stop interrupt
//!   forwarding and need a typed confirmation; a start while the fail-open
//!   fallback forwards also interrupts it briefly.
//! * **No duplicate operations** (APP-004): a command while another
//!   transition is in progress is rejected as busy.

use crate::domain_xml::LinkState;
use crate::events::ObservedTransition;
use crate::hypervisor::{
    ConfirmableAction, GRACEFUL_SHUTDOWN_TIMEOUT, OperatorConfirmation, StopAuthorization,
};
use crate::restart_limiter::{HEALTH_DEADLINE, RestartDecision};
use std::time::Duration;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::policy::FailurePolicy;
use vop_domain::security::Component;
use vop_domain::units::UtcTimestamp;

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// An automatic restart attempt in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAttempt {
    /// Attempt number in the window (1–3).
    pub attempt: u32,
    /// When the start was issued.
    pub started_at: UtcTimestamp,
}

/// Lifecycle phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Shut off, nothing pending.
    Stopped,
    /// `start` issued.
    Starting {
        /// Since.
        since: UtcTimestamp,
        /// Automatic attempt, if this is a recovery start.
        recovery: Option<RecoveryAttempt>,
    },
    /// Running with WAN/LAN links down, waiting for verified guest health.
    Booting {
        /// Since.
        since: UtcTimestamp,
        /// Automatic attempt, if this is a recovery start.
        recovery: Option<RecoveryAttempt>,
    },
    /// Healthy, links up, forwarding.
    Operational {
        /// Since.
        since: UtcTimestamp,
    },
    /// ACPI shutdown in progress.
    Stopping {
        /// Deadline for the graceful shutdown.
        deadline: UtcTimestamp,
        /// Start again once stopped (restart).
        then_start: bool,
    },
    /// The guest ignored the ACPI shutdown; a forced stop may be confirmed.
    StopTimedOut {
        /// Start again once stopped.
        then_start: bool,
    },
    /// Forced stop issued.
    ForceStopping {
        /// Start again once stopped.
        then_start: bool,
    },
    /// Paused by libvirt (e.g. I/O error): not forwarding.
    Paused {
        /// Since.
        since: UtcTimestamp,
    },
    /// Waiting for the restart limiter and/or for the domain to stop.
    RecoveryPending {
        /// Limiter decision, once known.
        decision: Option<RestartDecision>,
        /// The domain is shut off.
        domain_stopped: bool,
    },
    /// Restart limit reached; operator intervention required.
    InterventionRequired {
        /// Since.
        since: UtcTimestamp,
    },
}

impl Phase {
    /// Short name for logs and errors.
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Stopped => "stopped",
            Phase::Starting { .. } => "starting",
            Phase::Booting { .. } => "booting",
            Phase::Operational { .. } => "operational",
            Phase::Stopping { .. } => "stopping",
            Phase::StopTimedOut { .. } => "stop-timed-out",
            Phase::ForceStopping { .. } => "force-stopping",
            Phase::Paused { .. } => "paused",
            Phase::RecoveryPending { .. } => "recovery-pending",
            Phase::InterventionRequired { .. } => "intervention-required",
        }
    }
}

/// Operator commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperatorCommand {
    /// Start the VM.
    Start,
    /// Graceful stop (ACPI, 120 s).
    Stop,
    /// Graceful stop then start.
    Restart,
    /// Forced stop.
    ForceStop,
}

impl OperatorCommand {
    /// Typed confirmation phrase.
    pub fn confirmation_phrase(self) -> &'static str {
        self.action().confirmation_phrase()
    }

    /// The confirmable action; build confirmations with
    /// `OperatorConfirmation::verify(actor, command.action(), typed)`.
    pub fn action(self) -> ConfirmableAction {
        match self {
            OperatorCommand::Start => ConfirmableAction::Start,
            OperatorCommand::Stop => ConfirmableAction::Stop,
            OperatorCommand::Restart => ConfirmableAction::Restart,
            OperatorCommand::ForceStop => ConfirmableAction::ForceStop,
        }
    }
}

/// Disclosure of an expected forwarding interruption (VM-005, FAIL-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterruptionNotice {
    /// Command.
    pub command: OperatorCommand,
    /// Phrase the operator must type.
    pub phrase: &'static str,
    /// Expected effect on connectivity and protection.
    pub effect: String,
}

/// Inputs of the state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleInput {
    /// Operator command with its confirmation (if given).
    Operator {
        /// Command.
        command: OperatorCommand,
        /// Verified typed confirmation.
        confirmation: Option<OperatorConfirmation>,
    },
    /// A hypervisor transition (from the event stream or a state poll).
    Observed(ObservedTransition),
    /// The guest is verified healthy (guestd health, pf enabled, all
    /// mandatory capabilities) over the management network.
    GuestHealthy,
    /// The `StartDomain` action failed.
    StartFailed {
        /// Error text.
        error: String,
    },
    /// The graceful shutdown timed out (`ShutdownOutcome::TimedOut`).
    ShutdownTimedOut,
    /// The restart limiter answered an `EvaluateRestart` action.
    RestartDecided(RestartDecision),
    /// Periodic tick (deadlines).
    Tick,
}

/// An alarm the controller should raise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmAlarm {
    /// Stable code.
    pub code: &'static str,
    /// Severity.
    pub severity: AlarmSeverity,
    /// Message.
    pub message: String,
    /// Suggested remediation.
    pub remediation: Option<String>,
}

impl VmAlarm {
    /// Converts into a domain [`Alarm`] (component `Hypervisor`).
    pub fn to_alarm(&self, at: UtcTimestamp) -> Alarm {
        let mut a = Alarm::raise(
            self.code,
            self.severity,
            Component::Hypervisor,
            self.message.clone(),
            at,
        );
        a.remediation = self.remediation.clone();
        a
    }
}

/// Alarm code: VM failed unexpectedly.
pub const ALARM_VM_FAILED: &str = "vm-failed";
/// Alarm code: restart limit reached (VM-005).
pub const ALARM_RESTART_LIMIT: &str = "restart-limit-reached";
/// Alarm code: guest not healthy within 300 s after an operator start.
pub const ALARM_NOT_HEALTHY: &str = "vm-not-healthy";
/// Alarm code: guest watchdog expired.
pub const ALARM_WATCHDOG: &str = "vm-watchdog";
/// Alarm code: VM paused by the hypervisor.
pub const ALARM_PAUSED: &str = "vm-paused";
/// Alarm code: operator start failed.
pub const ALARM_START_FAILED: &str = "vm-start-failed";
/// Alarm code: guest ignored the ACPI shutdown.
pub const ALARM_STOP_TIMEOUT: &str = "vm-stop-timeout";

/// Actions for the controller, executed in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleAction {
    /// `Hypervisor::start` (links come up down, from the definition).
    StartDomain,
    /// `Hypervisor::shutdown_graceful(timeout)`; feed
    /// [`LifecycleInput::ShutdownTimedOut`] on timeout.
    ShutdownGraceful {
        /// Timeout.
        timeout: Duration,
    },
    /// `Hypervisor::destroy` with this authorization.
    Destroy {
        /// Authorization.
        authorization: StopAuthorization,
    },
    /// `Hypervisor::set_link_state` on the WAN and LAN taps.
    SetForwardingLinks(LinkState),
    /// Verify routing through the probe namespace (design 13.3 step 4).
    VerifyRouting,
    /// Apply the failure policy for a VM failure (recovery crate:
    /// fail-closed or fail-open fallback). The policy is retained until
    /// [`LifecycleAction::ReleaseFailurePolicy`].
    EnterFailurePolicy {
        /// The selected policy (unchanged during recovery).
        policy: FailurePolicy,
        /// Reason.
        reason: String,
    },
    /// The guest is verified healthy: deactivate the fallback (leases back
    /// to the guest) before the VM links go up.
    ReleaseFailurePolicy,
    /// Call `RestartLimiter::on_failure` and feed
    /// [`LifecycleInput::RestartDecided`].
    EvaluateRestart {
        /// Reason recorded with the attempt.
        reason: String,
    },
    /// Raise an alarm.
    RaiseAlarm(VmAlarm),
    /// Clear an alarm by code.
    ClearAlarm(&'static str),
    /// Set `AppState::Error` (restart limit reached).
    SetAppStateError {
        /// Reason.
        reason: String,
    },
    /// Tell the GUI that a forced stop may now be confirmed.
    OfferForceStop,
    /// The guest is verified healthy: call `RestartLimiter::on_healthy`
    /// (ends the unsuccessful-attempt streak).
    RecordHealthy,
    /// The operator started the VM after intervention: call
    /// `RestartLimiter::operator_reset`.
    ResetRestartHistory,
}

/// Rejection of an input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LifecycleError {
    /// Another transition is in progress (APP-004: no duplicate operations).
    #[error("VM operation already in progress ({0})")]
    Busy(&'static str),
    /// The command does not apply in this phase.
    #[error("{command:?} is not possible while the VM is {phase}")]
    InvalidInPhase {
        /// Command.
        command: OperatorCommand,
        /// Phase name.
        phase: &'static str,
    },
    /// A typed confirmation is required.
    #[error("confirmation required: {}", .0.effect)]
    ConfirmationRequired(InterruptionNotice),
}

/// The VM lifecycle state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifecycle {
    phase: Phase,
    policy: FailurePolicy,
    failure_active: bool,
    health_alarm_raised: bool,
}

impl Lifecycle {
    /// Creates the machine in `initial` (derived from the domain state at
    /// controller start: running domains start in `Booting` because health
    /// must be re-verified before links go up).
    pub fn new(initial: Phase, policy: FailurePolicy) -> Self {
        Self::restore(initial, policy, false)
    }

    /// Recreates the machine after a controller restart (APP-005, FAIL-006):
    /// `failure_active` must be true when the failure policy is still applied
    /// (an open `failure_event` row or an active fail-open fallback), so that
    /// the next verified-healthy point emits `ReleaseFailurePolicy` **before**
    /// the WAN/LAN links go up (design 13.3). Use
    /// `Phase::InterventionRequired` when the restart limit was reached
    /// (open `restart-limit-reached` alarm or
    /// `RestartLimiter::requires_intervention`) and the domain is not
    /// running.
    pub fn restore(phase: Phase, policy: FailurePolicy, failure_active: bool) -> Self {
        Lifecycle {
            phase,
            policy,
            failure_active,
            health_alarm_raised: false,
        }
    }

    /// Initial phase for a domain found `running` at controller start.
    pub fn initial_for(running: bool, now: UtcTimestamp) -> Phase {
        if running {
            Phase::Booting {
                since: now,
                recovery: None,
            }
        } else {
            Phase::Stopped
        }
    }

    /// Current phase.
    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    /// Selected failure policy (retained during recovery).
    pub fn policy(&self) -> FailurePolicy {
        self.policy
    }

    /// True between `EnterFailurePolicy` and `ReleaseFailurePolicy`.
    pub fn failure_active(&self) -> bool {
        self.failure_active
    }

    /// Desired WAN/LAN link state: up only when operational.
    pub fn forwarding_links(&self) -> LinkState {
        if matches!(self.phase, Phase::Operational { .. }) {
            LinkState::Up
        } else {
            LinkState::Down
        }
    }

    /// The disclosure required before `command`, if it interrupts
    /// forwarding.
    pub fn confirmation_requirement(&self, command: OperatorCommand) -> Option<InterruptionNotice> {
        let effect = match command {
            OperatorCommand::Start => {
                if self.failure_active && self.policy == FailurePolicy::FailOpen {
                    "The host fail-open fallback keeps forwarding until the guest is verified healthy; \
                     clients see a short interruption when forwarding moves back to vOPNsense."
                        .to_owned()
                } else {
                    return None;
                }
            }
            OperatorCommand::Stop | OperatorCommand::Restart | OperatorCommand::ForceStop => {
                let base = "Routing, firewall, IDS/IPS, proxy, TLS inspection, antivirus and cache in the \
                            vOPNsense VM stop; clients on protected networks lose connectivity through it";
                let tail = match command {
                    OperatorCommand::Restart => {
                        " until the guest has restarted and is verified healthy."
                    }
                    OperatorCommand::ForceStop => {
                        " until it is started again. A forced stop can lose unsaved guest state."
                    }
                    _ => " until it is started again.",
                };
                format!("{base}{tail}")
            }
        };
        Some(InterruptionNotice {
            command,
            phrase: command.confirmation_phrase(),
            effect,
        })
    }

    fn require_confirmation(
        &self,
        command: OperatorCommand,
        confirmation: Option<&OperatorConfirmation>,
    ) -> Result<Option<StopAuthorization>, LifecycleError> {
        match (self.confirmation_requirement(command), confirmation) {
            (None, c) => Ok(c.cloned().map(StopAuthorization::Operator)),
            (Some(_), Some(c)) if c.action() == command.action() => {
                Ok(Some(StopAuthorization::Operator(c.clone())))
            }
            (Some(n), _) => Err(LifecycleError::ConfirmationRequired(n)),
        }
    }

    /// Feeds one input; returns the actions to execute or a rejection (in
    /// which case nothing changed).
    pub fn handle(
        &mut self,
        input: LifecycleInput,
        now: UtcTimestamp,
    ) -> Result<Vec<LifecycleAction>, LifecycleError> {
        match input {
            LifecycleInput::Operator {
                command,
                confirmation,
            } => self.operator(command, confirmation.as_ref(), now),
            LifecycleInput::Observed(t) => Ok(self.observed(t, now)),
            LifecycleInput::GuestHealthy => Ok(self.healthy(now)),
            LifecycleInput::StartFailed { error } => Ok(self.start_failed(&error)),
            LifecycleInput::ShutdownTimedOut => Ok(self.stop_timed_out()),
            LifecycleInput::RestartDecided(d) => Ok(self.decided(d, now)),
            LifecycleInput::Tick => Ok(self.tick(now)),
        }
    }

    fn operator(
        &mut self,
        command: OperatorCommand,
        confirmation: Option<&OperatorConfirmation>,
        now: UtcTimestamp,
    ) -> Result<Vec<LifecycleAction>, LifecycleError> {
        let phase = self.phase.name();
        let invalid = Err(LifecycleError::InvalidInPhase { command, phase });
        let busy = Err(LifecycleError::Busy(phase));
        match (&self.phase, command) {
            (Phase::Starting { .. } | Phase::RecoveryPending { .. }, _) => busy,
            (Phase::ForceStopping { .. }, _) => busy,
            (
                Phase::Stopping { .. },
                OperatorCommand::Stop | OperatorCommand::Restart | OperatorCommand::Start,
            ) => busy,
            (Phase::Stopped | Phase::InterventionRequired { .. }, OperatorCommand::Start) => {
                self.require_confirmation(command, confirmation)?;
                let mut actions = Vec::new();
                if matches!(self.phase, Phase::InterventionRequired { .. }) {
                    actions.push(LifecycleAction::ResetRestartHistory);
                }
                self.phase = Phase::Starting {
                    since: now,
                    recovery: None,
                };
                self.health_alarm_raised = false;
                actions.push(LifecycleAction::StartDomain);
                Ok(actions)
            }
            (Phase::Stopped | Phase::InterventionRequired { .. }, _) => invalid,
            (_, OperatorCommand::Start) => invalid,
            (Phase::StopTimedOut { .. }, OperatorCommand::Stop | OperatorCommand::Restart) => busy,
            (
                Phase::Stopping { then_start, .. } | Phase::StopTimedOut { then_start },
                OperatorCommand::ForceStop,
            ) => {
                let then_start = *then_start;
                let auth = self.force_auth(confirmation)?;
                self.phase = Phase::ForceStopping { then_start };
                Ok(vec![LifecycleAction::Destroy {
                    authorization: auth,
                }])
            }
            (_, OperatorCommand::ForceStop) => {
                let auth = self.force_auth(confirmation)?;
                self.phase = Phase::ForceStopping { then_start: false };
                Ok(vec![
                    LifecycleAction::SetForwardingLinks(LinkState::Down),
                    LifecycleAction::Destroy {
                        authorization: auth,
                    },
                ])
            }
            (_, OperatorCommand::Stop | OperatorCommand::Restart) => {
                self.require_confirmation(command, confirmation)?;
                self.phase = Phase::Stopping {
                    deadline: now.plus_millis(ms(GRACEFUL_SHUTDOWN_TIMEOUT)),
                    then_start: command == OperatorCommand::Restart,
                };
                Ok(vec![LifecycleAction::ShutdownGraceful {
                    timeout: GRACEFUL_SHUTDOWN_TIMEOUT,
                }])
            }
        }
    }

    fn force_auth(
        &self,
        confirmation: Option<&OperatorConfirmation>,
    ) -> Result<StopAuthorization, LifecycleError> {
        self.require_confirmation(OperatorCommand::ForceStop, confirmation)?
            .ok_or_else(|| {
                // Unreachable in practice: force-stop always requires a
                // confirmation, so `require_confirmation` returned an error.
                LifecycleError::InvalidInPhase {
                    command: OperatorCommand::ForceStop,
                    phase: self.phase.name(),
                }
            })
    }

    fn fail(&mut self, reason: String, alarm_code: &'static str) -> Vec<LifecycleAction> {
        let mut actions = Vec::new();
        if !self.failure_active {
            self.failure_active = true;
            actions.push(LifecycleAction::EnterFailurePolicy {
                policy: self.policy,
                reason: reason.clone(),
            });
        }
        actions.push(LifecycleAction::RaiseAlarm(VmAlarm {
            code: alarm_code,
            severity: AlarmSeverity::Critical,
            message: format!("The vOPNsense VM failed: {reason}"),
            remediation: None,
        }));
        actions.push(LifecycleAction::EvaluateRestart { reason });
        actions
    }

    fn observed(&mut self, t: ObservedTransition, now: UtcTimestamp) -> Vec<LifecycleAction> {
        match t {
            ObservedTransition::WatchdogFired => {
                return vec![LifecycleAction::RaiseAlarm(VmAlarm {
                    code: ALARM_WATCHDOG,
                    severity: AlarmSeverity::Warning,
                    message: "The guest watchdog expired (action none); guest health is being re-verified".into(),
                    remediation: None,
                })];
            }
            ObservedTransition::Rebooted => {
                if matches!(self.phase, Phase::Operational { .. }) {
                    self.phase = Phase::Booting {
                        since: now,
                        recovery: None,
                    };
                    self.health_alarm_raised = false;
                    return vec![LifecycleAction::SetForwardingLinks(LinkState::Down)];
                }
                return Vec::new();
            }
            _ => {}
        }
        match (self.phase.clone(), t) {
            (Phase::Stopped | Phase::InterventionRequired { .. }, ObservedTransition::Started) => {
                // Started outside an operation: health must still be verified
                // before links go up.
                self.phase = Phase::Booting {
                    since: now,
                    recovery: None,
                };
                Vec::new()
            }
            (Phase::Starting { recovery, .. }, ObservedTransition::Started) => {
                self.phase = Phase::Booting {
                    since: now,
                    recovery,
                };
                Vec::new()
            }
            (Phase::RecoveryPending { .. }, ObservedTransition::Started) => {
                self.phase = Phase::Booting {
                    since: now,
                    recovery: None,
                };
                Vec::new()
            }
            (
                Phase::Stopping { then_start, .. }
                | Phase::StopTimedOut { then_start }
                | Phase::ForceStopping { then_start },
                ObservedTransition::Stopped { .. },
            ) => {
                if then_start {
                    self.phase = Phase::Starting {
                        since: now,
                        recovery: None,
                    };
                    vec![LifecycleAction::StartDomain]
                } else {
                    self.phase = Phase::Stopped;
                    Vec::new()
                }
            }
            (Phase::RecoveryPending { decision, .. }, ObservedTransition::Stopped { .. }) => {
                self.phase = Phase::RecoveryPending {
                    decision,
                    domain_stopped: true,
                };
                self.maybe_restart(now)
            }
            (
                Phase::Starting { .. }
                | Phase::Booting { .. }
                | Phase::Operational { .. }
                | Phase::Paused { .. },
                ObservedTransition::Stopped { crashed },
            ) => {
                let reason = if crashed {
                    "the VM crashed".to_owned()
                } else {
                    "the VM stopped without a vOPNsense operation".to_owned()
                };
                self.phase = Phase::RecoveryPending {
                    decision: None,
                    domain_stopped: true,
                };
                self.fail(reason, ALARM_VM_FAILED)
            }
            (Phase::Booting { .. } | Phase::Operational { .. }, ObservedTransition::Paused) => {
                self.phase = Phase::Paused { since: now };
                let mut a = vec![LifecycleAction::SetForwardingLinks(LinkState::Down)];
                if !self.failure_active {
                    self.failure_active = true;
                    a.push(LifecycleAction::EnterFailurePolicy {
                        policy: self.policy,
                        reason: "the VM was paused by the hypervisor".into(),
                    });
                }
                a.push(LifecycleAction::RaiseAlarm(VmAlarm {
                    code: ALARM_PAUSED,
                    severity: AlarmSeverity::Critical,
                    message: "The vOPNsense VM was paused by the hypervisor (for example after a disk I/O error)".into(),
                    remediation: Some("Check host storage, then resume or restart the VM.".into()),
                }));
                a
            }
            (Phase::Paused { .. }, ObservedTransition::Resumed) => {
                self.phase = Phase::Booting {
                    since: now,
                    recovery: None,
                };
                self.health_alarm_raised = false;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn healthy(&mut self, now: UtcTimestamp) -> Vec<LifecycleAction> {
        let Phase::Booting { recovery, .. } = self.phase else {
            return Vec::new();
        };
        let mut a = Vec::new();
        if self.failure_active {
            self.failure_active = false;
            a.push(LifecycleAction::ReleaseFailurePolicy);
        }
        a.push(LifecycleAction::SetForwardingLinks(LinkState::Up));
        a.push(LifecycleAction::VerifyRouting);
        a.push(LifecycleAction::RecordHealthy);
        a.push(LifecycleAction::ClearAlarm(ALARM_VM_FAILED));
        a.push(LifecycleAction::ClearAlarm(ALARM_PAUSED));
        if self.health_alarm_raised || recovery.is_some() {
            a.push(LifecycleAction::ClearAlarm(ALARM_NOT_HEALTHY));
        }
        self.health_alarm_raised = false;
        self.phase = Phase::Operational { since: now };
        a
    }

    fn start_failed(&mut self, error: &str) -> Vec<LifecycleAction> {
        match self.phase {
            Phase::Starting {
                recovery: Some(_), ..
            } => {
                self.phase = Phase::RecoveryPending {
                    decision: None,
                    domain_stopped: true,
                };
                vec![LifecycleAction::EvaluateRestart {
                    reason: format!("automatic restart failed: {error}"),
                }]
            }
            Phase::Starting { recovery: None, .. } => {
                self.phase = Phase::Stopped;
                vec![LifecycleAction::RaiseAlarm(VmAlarm {
                    code: ALARM_START_FAILED,
                    severity: AlarmSeverity::Critical,
                    message: format!("Starting the vOPNsense VM failed: {error}"),
                    remediation: Some("See the diagnostics (virsh dominfo, console tail).".into()),
                })]
            }
            _ => Vec::new(),
        }
    }

    fn stop_timed_out(&mut self) -> Vec<LifecycleAction> {
        if let Phase::Stopping { then_start, .. } = self.phase {
            self.phase = Phase::StopTimedOut { then_start };
            vec![
                LifecycleAction::RaiseAlarm(VmAlarm {
                    code: ALARM_STOP_TIMEOUT,
                    severity: AlarmSeverity::Warning,
                    message: "The guest did not shut down within 120 s".into(),
                    remediation: Some("Confirm a forced stop, or wait and retry.".into()),
                }),
                LifecycleAction::OfferForceStop,
            ]
        } else {
            Vec::new()
        }
    }

    fn decided(&mut self, d: RestartDecision, now: UtcTimestamp) -> Vec<LifecycleAction> {
        let Phase::RecoveryPending { domain_stopped, .. } = self.phase else {
            return Vec::new();
        };
        if let RestartDecision::Exhausted {
            attempts_in_window,
            unsuccessful,
        } = d
        {
            self.phase = Phase::InterventionRequired { since: now };
            let reason = format!(
                "the VM failed again after {unsuccessful} consecutive unsuccessful automatic restart attempts \
                 ({attempts_in_window} attempts within the last 10 minutes)"
            );
            return vec![
                LifecycleAction::RaiseAlarm(VmAlarm {
                    code: ALARM_RESTART_LIMIT,
                    severity: AlarmSeverity::Critical,
                    message: format!("Operator intervention required: {reason}. The {:?} policy stays in effect.", self.policy),
                    remediation: Some("Review diagnostics and the console tail, correct the cause, then start the VM.".into()),
                }),
                LifecycleAction::SetAppStateError { reason },
            ];
        }
        self.phase = Phase::RecoveryPending {
            decision: Some(d),
            domain_stopped,
        };
        self.maybe_restart(now)
    }

    fn maybe_restart(&mut self, now: UtcTimestamp) -> Vec<LifecycleAction> {
        if let Phase::RecoveryPending {
            decision: Some(RestartDecision::Restart { attempt }),
            domain_stopped: true,
        } = self.phase
        {
            self.phase = Phase::Starting {
                since: now,
                recovery: Some(RecoveryAttempt {
                    attempt,
                    started_at: now,
                }),
            };
            vec![LifecycleAction::StartDomain]
        } else {
            Vec::new()
        }
    }

    fn tick(&mut self, now: UtcTimestamp) -> Vec<LifecycleAction> {
        match self.phase {
            Phase::Booting { since, recovery } | Phase::Starting { since, recovery } => {
                let started = recovery.map_or(since, |r| r.started_at);
                if now <= started.plus_millis(ms(HEALTH_DEADLINE)) {
                    return Vec::new();
                }
                match recovery {
                    Some(r) => {
                        self.phase = Phase::RecoveryPending {
                            decision: None,
                            domain_stopped: false,
                        };
                        vec![
                            LifecycleAction::Destroy {
                                authorization: StopAuthorization::AutomaticRecovery {
                                    attempt: r.attempt,
                                },
                            },
                            LifecycleAction::EvaluateRestart {
                                reason: format!(
                                    "automatic restart attempt {} was not healthy within 300 s",
                                    r.attempt
                                ),
                            },
                        ]
                    }
                    None if !self.health_alarm_raised => {
                        self.health_alarm_raised = true;
                        vec![LifecycleAction::RaiseAlarm(VmAlarm {
                            code: ALARM_NOT_HEALTHY,
                            severity: AlarmSeverity::Warning,
                            message: "The guest has not been verified healthy within 300 s; its WAN/LAN links stay down".into(),
                            remediation: Some("Check the console tail and guest services.".into()),
                        })]
                    }
                    None => Vec::new(),
                }
            }
            Phase::Stopping { deadline, .. } if now > deadline => self.stop_timed_out(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LifecycleAction as A;
    use LifecycleInput as I;

    fn t(s: i64) -> UtcTimestamp {
        UtcTimestamp::from_secs(1_000_000 + s)
    }

    fn conf(cmd: OperatorCommand) -> Option<OperatorConfirmation> {
        Some(
            OperatorConfirmation::verify("alice", cmd.action(), cmd.confirmation_phrase())
                .expect("c"),
        )
    }

    fn op(cmd: OperatorCommand) -> LifecycleInput {
        I::Operator {
            command: cmd,
            confirmation: conf(cmd),
        }
    }

    fn op_noconf(cmd: OperatorCommand) -> LifecycleInput {
        I::Operator {
            command: cmd,
            confirmation: None,
        }
    }

    fn started() -> LifecycleInput {
        I::Observed(ObservedTransition::Started)
    }

    fn crashed() -> LifecycleInput {
        I::Observed(ObservedTransition::Stopped { crashed: true })
    }

    fn operational(policy: FailurePolicy) -> Lifecycle {
        let mut l = Lifecycle::new(Phase::Stopped, policy);
        assert_eq!(
            l.handle(op_noconf(OperatorCommand::Start), t(0))
                .expect("start"),
            vec![A::StartDomain]
        );
        assert!(l.handle(started(), t(1)).expect("ev").is_empty());
        assert_eq!(l.forwarding_links(), LinkState::Down);
        let a = l.handle(I::GuestHealthy, t(30)).expect("healthy");
        assert_eq!(
            a,
            vec![
                A::SetForwardingLinks(LinkState::Up),
                A::VerifyRouting,
                A::RecordHealthy,
                A::ClearAlarm(ALARM_VM_FAILED),
                A::ClearAlarm(ALARM_PAUSED)
            ]
        );
        assert_eq!(l.forwarding_links(), LinkState::Up);
        l
    }

    #[test]
    fn boot_keeps_links_down_until_healthy() {
        let l = operational(FailurePolicy::FailClosed);
        assert!(matches!(l.phase(), Phase::Operational { .. }));
        assert_eq!(
            Lifecycle::initial_for(true, t(0)),
            Phase::Booting {
                since: t(0),
                recovery: None
            }
        );
        assert_eq!(Lifecycle::initial_for(false, t(0)), Phase::Stopped);
    }

    #[test]
    fn unexpected_crash_restarts_with_policy_retained_and_links_released_after_health() {
        let mut l = operational(FailurePolicy::FailOpen);
        let a = l.handle(crashed(), t(100)).expect("crash");
        assert!(matches!(
            &a[0],
            A::EnterFailurePolicy {
                policy: FailurePolicy::FailOpen,
                ..
            }
        ));
        assert!(
            matches!(&a[1], A::RaiseAlarm(al) if al.code == ALARM_VM_FAILED && al.severity == AlarmSeverity::Critical)
        );
        assert!(matches!(&a[2], A::EvaluateRestart { .. }));
        assert!(l.failure_active());
        assert_eq!(
            l.handle(
                I::RestartDecided(RestartDecision::Restart { attempt: 1 }),
                t(101)
            )
            .expect("d"),
            vec![A::StartDomain]
        );
        assert!(matches!(
            l.phase(),
            Phase::Starting {
                recovery: Some(RecoveryAttempt { attempt: 1, .. }),
                ..
            }
        ));
        l.handle(started(), t(102)).expect("started");
        assert_eq!(l.forwarding_links(), LinkState::Down);
        let a = l.handle(I::GuestHealthy, t(150)).expect("healthy");
        assert_eq!(
            a[0],
            A::ReleaseFailurePolicy,
            "fallback released before links up"
        );
        assert_eq!(a[1], A::SetForwardingLinks(LinkState::Up));
        assert!(a.contains(&A::ClearAlarm(ALARM_NOT_HEALTHY)));
        assert!(!l.failure_active());
        assert_eq!(l.policy(), FailurePolicy::FailOpen);
    }

    #[test]
    fn health_deadline_failure_forces_stop_and_reevaluates() {
        let mut l = operational(FailurePolicy::FailClosed);
        l.handle(crashed(), t(100)).expect("crash");
        l.handle(
            I::RestartDecided(RestartDecision::Restart { attempt: 1 }),
            t(100),
        )
        .expect("d");
        l.handle(started(), t(101)).expect("s");
        assert!(
            l.handle(I::Tick, t(400)).expect("tick").is_empty(),
            "within 300 s"
        );
        let a = l.handle(I::Tick, t(401)).expect("tick");
        assert_eq!(
            a[0],
            A::Destroy {
                authorization: StopAuthorization::AutomaticRecovery { attempt: 1 }
            }
        );
        assert!(matches!(&a[1], A::EvaluateRestart { reason } if reason.contains("300 s")));
        // Decision arrives before the domain stopped: wait for the stop.
        assert!(
            l.handle(
                I::RestartDecided(RestartDecision::Restart { attempt: 2 }),
                t(402)
            )
            .expect("d")
            .is_empty()
        );
        assert_eq!(
            l.handle(
                I::Observed(ObservedTransition::Stopped { crashed: false }),
                t(403)
            )
            .expect("stopped"),
            vec![A::StartDomain]
        );
        // Attempt 2 fails to start at all.
        let a = l
            .handle(
                I::StartFailed {
                    error: "boom".into(),
                },
                t(404),
            )
            .expect("sf");
        assert!(matches!(&a[0], A::EvaluateRestart { reason } if reason.contains("boom")));
        let a = l
            .handle(
                I::RestartDecided(RestartDecision::Exhausted {
                    attempts_in_window: 3,
                    unsuccessful: 1,
                }),
                t(405),
            )
            .expect("d");
        assert!(
            matches!(&a[0], A::RaiseAlarm(al) if al.code == ALARM_RESTART_LIMIT && al.message.contains("FailClosed"))
        );
        assert!(matches!(&a[1], A::SetAppStateError { .. }));
        assert!(matches!(l.phase(), Phase::InterventionRequired { .. }));
        assert!(l.failure_active(), "policy kept during intervention");
        // Operator start from intervention (fail-closed: no confirmation)
        // resets the restart history.
        assert_eq!(
            l.handle(op_noconf(OperatorCommand::Start), t(500))
                .expect("start"),
            vec![A::ResetRestartHistory, A::StartDomain]
        );
    }

    #[test]
    fn stopped_event_after_destroy_then_decision_restarts() {
        let mut l = operational(FailurePolicy::FailClosed);
        l.handle(crashed(), t(1)).expect("c");
        l.handle(
            I::RestartDecided(RestartDecision::Restart { attempt: 1 }),
            t(2),
        )
        .expect("d");
        l.handle(started(), t(3)).expect("s");
        l.handle(I::Tick, t(400)).expect("deadline");
        l.handle(
            I::Observed(ObservedTransition::Stopped { crashed: false }),
            t(401),
        )
        .expect("stopped");
        assert_eq!(
            l.handle(
                I::RestartDecided(RestartDecision::Restart { attempt: 2 }),
                t(402)
            )
            .expect("d"),
            vec![A::StartDomain]
        );
        // Recovery start reaching a crash before Started counts as failure.
        let a = l.handle(crashed(), t(403)).expect("c");
        assert!(
            a.iter().all(|x| !matches!(x, A::EnterFailurePolicy { .. })),
            "policy already active"
        );
        assert!(a.iter().any(|x| matches!(x, A::EvaluateRestart { .. })));
    }

    #[test]
    fn operator_stop_requires_confirmation_and_is_not_a_failure() {
        let mut l = operational(FailurePolicy::FailClosed);
        let err = l
            .handle(op_noconf(OperatorCommand::Stop), t(10))
            .expect_err("needs confirmation");
        match err {
            LifecycleError::ConfirmationRequired(n) => {
                assert_eq!(n.phrase, "stop vOPNsense");
                assert!(n.effect.contains("lose connectivity"));
            }
            other => panic!("unexpected {other:?}"),
        }
        // A confirmation for another action does not count.
        let wrong = I::Operator {
            command: OperatorCommand::Stop,
            confirmation: conf(OperatorCommand::Restart),
        };
        assert!(l.handle(wrong, t(10)).is_err());
        assert_eq!(
            l.handle(op(OperatorCommand::Stop), t(10)).expect("stop"),
            vec![A::ShutdownGraceful {
                timeout: GRACEFUL_SHUTDOWN_TIMEOUT
            }]
        );
        assert_eq!(
            l.handle(op(OperatorCommand::Stop), t(11)),
            Err(LifecycleError::Busy("stopping"))
        );
        assert!(
            l.handle(
                I::Observed(ObservedTransition::Stopped { crashed: false }),
                t(20)
            )
            .expect("ev")
            .is_empty()
        );
        assert_eq!(l.phase(), &Phase::Stopped);
        assert!(!l.failure_active());
        assert!(matches!(
            l.handle(op(OperatorCommand::Stop), t(21)),
            Err(LifecycleError::InvalidInPhase {
                phase: "stopped",
                ..
            })
        ));
        // A stray stop event while stopped is ignored.
        assert!(l.handle(crashed(), t(22)).expect("ev").is_empty());
    }

    #[test]
    fn restart_and_force_stop_paths() {
        let mut l = operational(FailurePolicy::FailClosed);
        l.handle(op(OperatorCommand::Restart), t(10))
            .expect("restart");
        assert!(matches!(
            l.handle(op(OperatorCommand::Start), t(11)),
            Err(LifecycleError::Busy(_))
        ));
        // Guest ignores ACPI: deadline tick offers a forced stop.
        assert!(l.handle(I::Tick, t(100)).expect("tick").is_empty());
        let a = l.handle(I::Tick, t(131)).expect("tick");
        assert!(a.contains(&A::OfferForceStop));
        assert_eq!(l.phase(), &Phase::StopTimedOut { then_start: true });
        assert!(matches!(
            l.handle(op(OperatorCommand::Stop), t(132)),
            Err(LifecycleError::Busy(_))
        ));
        assert!(
            l.handle(op_noconf(OperatorCommand::ForceStop), t(132))
                .is_err()
        );
        let a = l
            .handle(op(OperatorCommand::ForceStop), t(133))
            .expect("force");
        assert!(
            matches!(&a[0], A::Destroy { authorization: StopAuthorization::Operator(c) } if c.actor() == "alice")
        );
        assert!(matches!(
            l.handle(op(OperatorCommand::ForceStop), t(134)),
            Err(LifecycleError::Busy(_))
        ));
        assert_eq!(
            l.handle(
                I::Observed(ObservedTransition::Stopped { crashed: false }),
                t(135)
            )
            .expect("ev"),
            vec![A::StartDomain],
            "restart continues after the forced stop"
        );
        l.handle(started(), t(136)).expect("s");
        // Force stop from booting.
        let a = l
            .handle(op(OperatorCommand::ForceStop), t(137))
            .expect("force");
        assert_eq!(a[0], A::SetForwardingLinks(LinkState::Down));
        l.handle(
            I::Observed(ObservedTransition::Stopped { crashed: false }),
            t(138),
        )
        .expect("ev");
        assert_eq!(l.phase(), &Phase::Stopped);
    }

    #[test]
    fn shutdown_timeout_input_and_force_from_stopping() {
        let mut l = operational(FailurePolicy::FailClosed);
        l.handle(op(OperatorCommand::Stop), t(1)).expect("stop");
        let a = l
            .handle(op(OperatorCommand::ForceStop), t(2))
            .expect("force during stopping");
        assert!(matches!(&a[0], A::Destroy { .. }));
        l.handle(
            I::Observed(ObservedTransition::Stopped { crashed: false }),
            t(3),
        )
        .expect("ev");
        assert_eq!(l.phase(), &Phase::Stopped);
        assert!(
            l.handle(I::ShutdownTimedOut, t(4))
                .expect("ignored")
                .is_empty()
        );
        let mut l = operational(FailurePolicy::FailClosed);
        l.handle(op(OperatorCommand::Stop), t(1)).expect("stop");
        let a = l.handle(I::ShutdownTimedOut, t(121)).expect("timeout");
        assert!(matches!(&a[0], A::RaiseAlarm(al) if al.code == ALARM_STOP_TIMEOUT));
        l.handle(
            I::Observed(ObservedTransition::Stopped { crashed: false }),
            t(130),
        )
        .expect("late stop");
        assert_eq!(l.phase(), &Phase::Stopped);
    }

    #[test]
    fn fail_open_start_requires_confirmation() {
        let mut l = operational(FailurePolicy::FailOpen);
        l.handle(crashed(), t(1)).expect("c");
        l.handle(
            I::RestartDecided(RestartDecision::Exhausted {
                attempts_in_window: 3,
                unsuccessful: 1,
            }),
            t(2),
        )
        .expect("d");
        let n = l
            .confirmation_requirement(OperatorCommand::Start)
            .expect("notice");
        assert!(n.effect.contains("fallback"));
        assert!(matches!(
            l.handle(op_noconf(OperatorCommand::Start), t(3)),
            Err(LifecycleError::ConfirmationRequired(_))
        ));
        assert_eq!(
            l.handle(op(OperatorCommand::Start), t(3)).expect("start"),
            vec![A::ResetRestartHistory, A::StartDomain]
        );
        assert!(
            Lifecycle::new(Phase::Stopped, FailurePolicy::FailOpen)
                .confirmation_requirement(OperatorCommand::Start)
                .is_none()
        );
    }

    #[test]
    fn operator_start_failure_and_health_alarm() {
        let mut l = Lifecycle::new(Phase::Stopped, FailurePolicy::FailClosed);
        l.handle(op_noconf(OperatorCommand::Start), t(0))
            .expect("start");
        assert!(matches!(
            l.handle(op_noconf(OperatorCommand::Start), t(0)),
            Err(LifecycleError::Busy(_))
        ));
        let a = l
            .handle(
                I::StartFailed {
                    error: "no kvm".into(),
                },
                t(1),
            )
            .expect("sf");
        assert!(matches!(&a[0], A::RaiseAlarm(al) if al.code == ALARM_START_FAILED));
        assert_eq!(l.phase(), &Phase::Stopped);
        assert!(
            l.handle(I::StartFailed { error: "x".into() }, t(1))
                .expect("ignored")
                .is_empty()
        );
        // Operator start that never becomes healthy: one warning, no destroy.
        l.handle(op_noconf(OperatorCommand::Start), t(10))
            .expect("start");
        l.handle(started(), t(11)).expect("s");
        let a = l.handle(I::Tick, t(400)).expect("tick");
        assert!(matches!(&a[0], A::RaiseAlarm(al) if al.code == ALARM_NOT_HEALTHY));
        assert!(
            l.handle(I::Tick, t(500)).expect("tick").is_empty(),
            "raised once"
        );
        let a = l.handle(I::GuestHealthy, t(600)).expect("healthy");
        assert!(a.contains(&A::ClearAlarm(ALARM_NOT_HEALTHY)));
        assert!(l.handle(I::GuestHealthy, t(601)).expect("again").is_empty());
        assert!(matches!(
            l.handle(op(OperatorCommand::Start), t(602)),
            Err(LifecycleError::InvalidInPhase { .. })
        ));
    }

    #[test]
    fn pause_resume_reboot_watchdog_and_external_start() {
        let mut l = operational(FailurePolicy::FailClosed);
        let a = l
            .handle(I::Observed(ObservedTransition::WatchdogFired), t(1))
            .expect("wd");
        assert!(matches!(&a[0], A::RaiseAlarm(al) if al.code == ALARM_WATCHDOG));
        let a = l
            .handle(I::Observed(ObservedTransition::Paused), t(2))
            .expect("pause");
        assert_eq!(a[0], A::SetForwardingLinks(LinkState::Down));
        assert!(matches!(&a[1], A::EnterFailurePolicy { .. }));
        assert!(matches!(&a[2], A::RaiseAlarm(al) if al.code == ALARM_PAUSED));
        assert!(
            l.handle(I::Observed(ObservedTransition::Resumed), t(3))
                .expect("resume")
                .is_empty()
        );
        let a = l.handle(I::GuestHealthy, t(4)).expect("healthy");
        assert_eq!(a[0], A::ReleaseFailurePolicy);
        // Guest-initiated reboot: links down until re-verified.
        assert_eq!(
            l.handle(I::Observed(ObservedTransition::Rebooted), t(5))
                .expect("reboot"),
            vec![A::SetForwardingLinks(LinkState::Down)]
        );
        assert!(
            l.handle(I::Observed(ObservedTransition::Rebooted), t(6))
                .expect("again")
                .is_empty()
        );
        // Paused while booting, then stopped: failure without a second
        // policy entry.
        l.handle(I::Observed(ObservedTransition::Paused), t(7))
            .expect("pause");
        let a = l.handle(crashed(), t(8)).expect("crash");
        assert!(!a.iter().any(|x| matches!(x, A::EnterFailurePolicy { .. })));
        // Started by someone else while recovery is pending.
        l.handle(started(), t(9)).expect("ext start");
        assert!(matches!(l.phase(), Phase::Booting { recovery: None, .. }));
        // Decision arriving outside recovery is ignored.
        assert!(
            l.handle(
                I::RestartDecided(RestartDecision::Restart { attempt: 1 }),
                t(10)
            )
            .expect("d")
            .is_empty()
        );
        let mut s = Lifecycle::new(Phase::Stopped, FailurePolicy::FailClosed);
        s.handle(started(), t(0)).expect("ext");
        assert!(matches!(s.phase(), Phase::Booting { .. }));
        assert!(s.handle(I::Tick, t(1)).expect("tick").is_empty());
    }

    #[test]
    fn restored_failure_is_released_before_links_up() {
        // Controller restarted while the fail-open fallback was active and the
        // domain kept running.
        let mut l = Lifecycle::restore(
            Lifecycle::initial_for(true, t(0)),
            FailurePolicy::FailOpen,
            true,
        );
        assert!(l.failure_active());
        assert!(l.confirmation_requirement(OperatorCommand::Start).is_some());
        let a = l.handle(I::GuestHealthy, t(5)).expect("healthy");
        assert_eq!(a[0], A::ReleaseFailurePolicy);
        assert_eq!(a[1], A::SetForwardingLinks(LinkState::Up));
        assert!(!l.failure_active());
        // Restored intervention state: the operator start resets history.
        let mut l = Lifecycle::restore(
            Phase::InterventionRequired { since: t(0) },
            FailurePolicy::FailClosed,
            true,
        );
        assert_eq!(
            l.handle(op_noconf(OperatorCommand::Start), t(1))
                .expect("start"),
            vec![A::ResetRestartHistory, A::StartDomain]
        );
    }

    #[test]
    fn panic_event_then_stop_evaluates_restart_once() {
        use crate::events::{DomainEventKind, LifecycleEvent, LifecycleKind};
        let ev = |kind, detail: &str| LifecycleEvent {
            at: None,
            domain: "vOPNsense".into(),
            kind: DomainEventKind::Lifecycle {
                kind,
                detail: detail.into(),
            },
        };
        let mut l = operational(FailurePolicy::FailClosed);
        let mut actions = Vec::new();
        for e in [
            ev(LifecycleKind::Crashed, "Panicked"),
            ev(LifecycleKind::Stopped, "Crashed"),
        ] {
            if let Some(tr) = e.transition() {
                actions.extend(l.handle(I::Observed(tr), t(50)).expect("ev"));
            }
        }
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, A::EvaluateRestart { .. }))
                .count(),
            1
        );
        assert_eq!(
            l.phase(),
            &Phase::RecoveryPending {
                decision: None,
                domain_stopped: true
            }
        );
        // The restart is issued only for the stopped domain.
        assert_eq!(
            l.handle(
                I::RestartDecided(RestartDecision::Restart { attempt: 1 }),
                t(51)
            )
            .expect("d"),
            vec![A::StartDomain]
        );
    }

    #[test]
    fn alarm_conversion_and_names() {
        let al = VmAlarm {
            code: ALARM_RESTART_LIMIT,
            severity: AlarmSeverity::Critical,
            message: "m".into(),
            remediation: Some("r".into()),
        };
        let a = al.to_alarm(t(0));
        assert_eq!(a.code, ALARM_RESTART_LIMIT);
        assert_eq!(a.component, Component::Hypervisor);
        assert_eq!(a.remediation.as_deref(), Some("r"));
        for p in [
            Phase::Stopped,
            Phase::Starting {
                since: t(0),
                recovery: None,
            },
            Phase::Booting {
                since: t(0),
                recovery: None,
            },
            Phase::Operational { since: t(0) },
            Phase::Stopping {
                deadline: t(0),
                then_start: false,
            },
            Phase::StopTimedOut { then_start: false },
            Phase::ForceStopping { then_start: false },
            Phase::Paused { since: t(0) },
            Phase::RecoveryPending {
                decision: None,
                domain_stopped: false,
            },
            Phase::InterventionRequired { since: t(0) },
        ] {
            assert!(!p.name().is_empty());
        }
        for c in [
            OperatorCommand::Start,
            OperatorCommand::Stop,
            OperatorCommand::Restart,
            OperatorCommand::ForceStop,
        ] {
            assert!(c.confirmation_phrase().ends_with("vOPNsense"));
        }
        let e = LifecycleError::Busy("x");
        assert!(e.to_string().contains("in progress"));
    }
}
