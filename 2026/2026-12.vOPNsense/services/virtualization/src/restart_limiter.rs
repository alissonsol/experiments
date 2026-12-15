//! Requirements: VM-005, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4284e175-556b-4de8-b4e2-2d5f96dd0e0d
//! Automatic restart limits (design 10.3). Two independent conditions stop
//! automatic restarts and require operator intervention:
//!
//! * **No endless restarts**: after [`MAX_RESTART_ATTEMPTS`] consecutive
//!   *unsuccessful* attempts (no verified-healthy point in between), however
//!   far apart they are;
//! * **Rate cap**: at most [`MAX_RESTART_ATTEMPTS`] automatic attempts in any
//!   rolling [`RESTART_WINDOW`] (10 minutes), successful or not.
//!
//! An attempt succeeds only if the guest is verified healthy within
//! [`HEALTH_DEADLINE`] (300 s); the lifecycle declares it failed otherwise.
//! When the limit is reached the controller sets `AppState::Error`, raises an
//! alarm requesting operator intervention and keeps the selected failure
//! policy.
//!
//! [`decide`] and [`attempt_outcome`] are pure. [`RestartLimiter`] combines
//! them with a [`RestartStore`]: the in-memory [`MemoryRestartStore`] or the
//! `restart_attempt` table of `vop_storage::db::Database`, whose `outcome`
//! column holds the [`AttemptRecord`] spelling (`started`, `healthy`,
//! `failed`, `recovered`).

use crate::error::{VirtError, VirtResult};
use std::collections::VecDeque;
use std::time::Duration;
use vop_domain::units::UtcTimestamp;
use vop_storage::db::Database;

/// Rolling window of the rate cap.
pub const RESTART_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Maximum automatic attempts inside the window, and maximum consecutive
/// unsuccessful attempts.
pub const MAX_RESTART_ATTEMPTS: u32 = 3;
/// Deadline for the guest to become healthy after an attempt.
pub const HEALTH_DEADLINE: Duration = Duration::from_secs(300);

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Decision after an unexpected termination or a failed attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartDecision {
    /// Restart automatically; `attempt` is its number in the window (1–3).
    Restart {
        /// Attempt number.
        attempt: u32,
    },
    /// A limit is reached: operator intervention is required.
    Exhausted {
        /// Attempts already made in the window.
        attempts_in_window: u32,
        /// Consecutive unsuccessful attempts since the last verified-healthy
        /// point.
        unsuccessful: u32,
    },
}

/// Pure limit decision from the attempts already made in the window ending
/// now and the consecutive unsuccessful attempts.
pub fn decide(attempts_in_window: u32, unsuccessful: u32) -> RestartDecision {
    if attempts_in_window < MAX_RESTART_ATTEMPTS && unsuccessful < MAX_RESTART_ATTEMPTS {
        RestartDecision::Restart {
            attempt: attempts_in_window + 1,
        }
    } else {
        RestartDecision::Exhausted {
            attempts_in_window,
            unsuccessful,
        }
    }
}

/// Outcome of one restart attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// Still within the health deadline.
    Pending,
    /// Healthy within the deadline.
    Healthy,
    /// Not healthy within the deadline.
    Failed,
}

/// Pure evaluation of an attempt started at `started_at`, healthy at
/// `healthy_at` (if ever), evaluated at `now`.
pub fn attempt_outcome(
    started_at: UtcTimestamp,
    healthy_at: Option<UtcTimestamp>,
    now: UtcTimestamp,
) -> AttemptOutcome {
    let deadline = started_at.plus_millis(ms(HEALTH_DEADLINE));
    match healthy_at {
        Some(h) if h <= deadline => AttemptOutcome::Healthy,
        Some(_) => AttemptOutcome::Failed,
        None if now > deadline => AttemptOutcome::Failed,
        None => AttemptOutcome::Pending,
    }
}

/// State of a recorded attempt (the `restart_attempt.outcome` column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttemptRecord {
    /// Issued, outcome not known yet.
    Started,
    /// Verified healthy: ends the unsuccessful streak.
    Healthy,
    /// Not healthy (deadline, crash or start failure).
    Failed,
    /// A failed attempt of a streak that later ended in a healthy guest.
    Recovered,
}

impl AttemptRecord {
    /// Column spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptRecord::Started => "started",
            AttemptRecord::Healthy => "healthy",
            AttemptRecord::Failed => "failed",
            AttemptRecord::Recovered => "recovered",
        }
    }
}

/// Persistence of automatic restart attempts.
pub trait RestartStore {
    /// Records one attempt at `at` as [`AttemptRecord::Started`].
    fn record_attempt(&mut self, at: UtcTimestamp, reason: &str) -> VirtResult<()>;
    /// Attempts (any state) with timestamp in `[now - window, now]`.
    fn count_attempts(&self, now: UtcTimestamp, window: Duration) -> VirtResult<u32>;
    /// Marks every `Started` attempt `Failed`.
    fn mark_open_failed(&mut self) -> VirtResult<()>;
    /// Marks the newest `Started` attempt `Healthy` and every other
    /// `Started`/`Failed` attempt `Recovered` (ends the streak).
    fn mark_healthy(&mut self) -> VirtResult<()>;
    /// Number of `Failed` attempts (the current unsuccessful streak).
    fn unsuccessful_streak(&self) -> VirtResult<u32>;
    /// Removes closed (`Healthy`/`Recovered`) attempts at or before `before`;
    /// attempts of the current streak are kept whatever their age.
    fn prune(&mut self, before: UtcTimestamp) -> VirtResult<()>;
    /// Removes every attempt (explicit operator reset).
    fn clear(&mut self) -> VirtResult<()>;
}

/// In-memory store (tests, setup mode).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryRestartStore {
    attempts: VecDeque<(UtcTimestamp, String, AttemptRecord)>,
}

impl MemoryRestartStore {
    /// Recorded attempts, oldest first.
    pub fn attempts(&self) -> impl Iterator<Item = (UtcTimestamp, AttemptRecord)> + '_ {
        self.attempts.iter().map(|(t, _, o)| (*t, *o))
    }
}

fn count_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl RestartStore for MemoryRestartStore {
    fn record_attempt(&mut self, at: UtcTimestamp, reason: &str) -> VirtResult<()> {
        self.attempts
            .push_back((at, reason.to_owned(), AttemptRecord::Started));
        Ok(())
    }

    fn count_attempts(&self, now: UtcTimestamp, window: Duration) -> VirtResult<u32> {
        let since = now.minus_millis(ms(window));
        Ok(count_u32(
            self.attempts
                .iter()
                .filter(|(t, _, _)| *t >= since && *t <= now)
                .count(),
        ))
    }

    fn mark_open_failed(&mut self) -> VirtResult<()> {
        for (_, _, o) in &mut self.attempts {
            if *o == AttemptRecord::Started {
                *o = AttemptRecord::Failed;
            }
        }
        Ok(())
    }

    fn mark_healthy(&mut self) -> VirtResult<()> {
        let newest = self
            .attempts
            .iter()
            .rposition(|(_, _, o)| *o == AttemptRecord::Started);
        for (i, (_, _, o)) in self.attempts.iter_mut().enumerate() {
            if Some(i) == newest {
                *o = AttemptRecord::Healthy;
            } else if matches!(*o, AttemptRecord::Started | AttemptRecord::Failed) {
                *o = AttemptRecord::Recovered;
            }
        }
        Ok(())
    }

    fn unsuccessful_streak(&self) -> VirtResult<u32> {
        Ok(count_u32(
            self.attempts
                .iter()
                .filter(|(_, _, o)| *o == AttemptRecord::Failed)
                .count(),
        ))
    }

    fn prune(&mut self, before: UtcTimestamp) -> VirtResult<()> {
        self.attempts.retain(|(t, _, o)| {
            *t > before || matches!(o, AttemptRecord::Started | AttemptRecord::Failed)
        });
        Ok(())
    }

    fn clear(&mut self) -> VirtResult<()> {
        self.attempts.clear();
        Ok(())
    }
}

fn to_dt(t: UtcTimestamp) -> VirtResult<time::OffsetDateTime> {
    t.to_datetime().map_err(|e| VirtError::Store(e.to_string()))
}

fn store_err(e: impl std::fmt::Display) -> VirtError {
    VirtError::Store(e.to_string())
}

/// The `restart_attempt` table (design 10.3).
impl RestartStore for Database {
    fn record_attempt(&mut self, at: UtcTimestamp, reason: &str) -> VirtResult<()> {
        self.record_restart_attempt(to_dt(at)?, reason, AttemptRecord::Started.as_str())
            .map_err(store_err)
    }

    fn count_attempts(&self, now: UtcTimestamp, window: Duration) -> VirtResult<u32> {
        // The table query is `(now - window, now]`; widen by 1 ms to make the
        // lower bound inclusive at millisecond resolution.
        let w = time::Duration::milliseconds(ms(window).saturating_add(1));
        self.count_restart_attempts(to_dt(now)?, w)
            .map_err(store_err)
    }

    fn mark_open_failed(&mut self) -> VirtResult<()> {
        self.conn()
            .execute(
                "UPDATE restart_attempt SET outcome = 'failed' WHERE outcome = 'started'",
                (),
            )
            .map(|_| ())
            .map_err(store_err)
    }

    fn mark_healthy(&mut self) -> VirtResult<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE restart_attempt SET outcome = 'healthy' \
             WHERE id = (SELECT max(id) FROM restart_attempt WHERE outcome = 'started')",
            (),
        )
        .map_err(store_err)?;
        conn.execute(
            "UPDATE restart_attempt SET outcome = 'recovered' WHERE outcome IN ('started', 'failed')",
            (),
        )
        .map(|_| ())
        .map_err(store_err)
    }

    fn unsuccessful_streak(&self) -> VirtResult<u32> {
        self.conn()
            .query_row(
                "SELECT count(*) FROM restart_attempt WHERE outcome = 'failed'",
                (),
                |r| r.get(0),
            )
            .map_err(store_err)
    }

    fn prune(&mut self, before: UtcTimestamp) -> VirtResult<()> {
        self.conn()
            .execute(
                "DELETE FROM restart_attempt WHERE ts_utc <= ?1 AND outcome NOT IN ('started', 'failed')",
                [before.as_millis()],
            )
            .map(|_| ())
            .map_err(store_err)
    }

    fn clear(&mut self) -> VirtResult<()> {
        self.conn()
            .execute("DELETE FROM restart_attempt", ())
            .map(|_| ())
            .map_err(store_err)
    }
}

/// Restart limiter over a store.
#[derive(Debug)]
pub struct RestartLimiter<S: RestartStore> {
    store: S,
}

impl<S: RestartStore> RestartLimiter<S> {
    /// Creates the limiter.
    pub fn new(store: S) -> Self {
        RestartLimiter { store }
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Called after an unexpected termination or a failed attempt
    /// (`LifecycleAction::EvaluateRestart`). Every open attempt becomes
    /// failed; a restart is allowed only if fewer than 3 attempts are in the
    /// window **and** fewer than 3 consecutive attempts were unsuccessful.
    /// An allowed restart is recorded. Closed attempts older than twice the
    /// window are pruned.
    pub fn on_failure(&mut self, now: UtcTimestamp, reason: &str) -> VirtResult<RestartDecision> {
        self.store.mark_open_failed()?;
        self.store.prune(now.minus_millis(ms(RESTART_WINDOW) * 2))?;
        let unsuccessful = self.store.unsuccessful_streak()?;
        let n = self.store.count_attempts(now, RESTART_WINDOW)?;
        let decision = decide(n, unsuccessful);
        match decision {
            RestartDecision::Restart { attempt } => {
                self.store.record_attempt(now, reason)?;
                tracing::warn!(attempt, reason, "automatic VM restart attempt");
            }
            RestartDecision::Exhausted {
                attempts_in_window,
                unsuccessful,
            } => {
                tracing::error!(
                    attempts_in_window,
                    unsuccessful,
                    reason,
                    "VM restart limit reached; operator intervention required"
                );
            }
        }
        Ok(decision)
    }

    /// Called when the guest is verified healthy
    /// (`LifecycleAction::RecordHealthy`): the open attempt succeeded and the
    /// unsuccessful streak ends. Attempts stay in the window for the rate
    /// cap.
    pub fn on_healthy(&mut self) -> VirtResult<()> {
        self.store.mark_healthy()
    }

    /// Attempts in the window ending at `now` (for the GUI).
    pub fn attempts_in_window(&self, now: UtcTimestamp) -> VirtResult<u32> {
        self.store.count_attempts(now, RESTART_WINDOW)
    }

    /// Consecutive unsuccessful attempts (for the GUI).
    pub fn unsuccessful_streak(&self) -> VirtResult<u32> {
        self.store.unsuccessful_streak()
    }

    /// True when the persisted streak alone requires operator intervention;
    /// used at controller start to restore
    /// `Phase::InterventionRequired`.
    pub fn requires_intervention(&self) -> VirtResult<bool> {
        Ok(self.store.unsuccessful_streak()? >= MAX_RESTART_ATTEMPTS)
    }

    /// Clears the attempt history; only on an explicit operator action after
    /// intervention (`LifecycleAction::ResetRestartHistory`).
    pub fn operator_reset(&mut self) -> VirtResult<()> {
        self.store.clear()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::ObservedTransition;
    use crate::lifecycle::{Lifecycle, LifecycleAction, LifecycleInput, OperatorCommand, Phase};
    use proptest::prelude::*;
    use vop_domain::policy::FailurePolicy;

    const MIN: i64 = 60_000;

    #[test]
    fn pure_decision() {
        assert_eq!(decide(0, 0), RestartDecision::Restart { attempt: 1 });
        assert_eq!(decide(2, 2), RestartDecision::Restart { attempt: 3 });
        assert_eq!(
            decide(3, 0),
            RestartDecision::Exhausted {
                attempts_in_window: 3,
                unsuccessful: 0
            }
        );
        assert_eq!(
            decide(1, 3),
            RestartDecision::Exhausted {
                attempts_in_window: 1,
                unsuccessful: 3
            }
        );
        for r in [
            AttemptRecord::Started,
            AttemptRecord::Healthy,
            AttemptRecord::Failed,
            AttemptRecord::Recovered,
        ] {
            assert!(!r.as_str().is_empty());
        }
    }

    #[test]
    fn attempt_outcomes() {
        let t0 = UtcTimestamp::from_secs(1_000);
        assert_eq!(
            attempt_outcome(t0, None, t0.plus_secs(10)),
            AttemptOutcome::Pending
        );
        assert_eq!(
            attempt_outcome(t0, None, t0.plus_secs(300)),
            AttemptOutcome::Pending
        );
        assert_eq!(
            attempt_outcome(t0, None, t0.plus_secs(301)),
            AttemptOutcome::Failed
        );
        assert_eq!(
            attempt_outcome(t0, Some(t0.plus_secs(300)), t0.plus_secs(400)),
            AttemptOutcome::Healthy
        );
        assert_eq!(
            attempt_outcome(t0, Some(t0.plus_secs(301)), t0.plus_secs(400)),
            AttemptOutcome::Failed
        );
    }

    /// Healthy recoveries in between: only the rate cap applies.
    fn window_cap<S: RestartStore>(
        mut l: RestartLimiter<S>,
        t0: UtcTimestamp,
    ) -> RestartLimiter<S> {
        for i in 0..3 {
            assert_eq!(
                l.on_failure(t0.plus_millis(i * MIN), "crash").expect("ok"),
                RestartDecision::Restart {
                    attempt: u32::try_from(i).expect("i") + 1
                }
            );
            l.on_healthy().expect("healthy");
        }
        assert_eq!(l.unsuccessful_streak().expect("s"), 0);
        assert_eq!(
            l.on_failure(t0.plus_millis(3 * MIN), "crash").expect("ok"),
            RestartDecision::Exhausted {
                attempts_in_window: 3,
                unsuccessful: 0
            }
        );
        // The failure was evaluated without an open attempt: no streak.
        assert_eq!(l.attempts_in_window(t0.plus_millis(3 * MIN)).expect("n"), 3);
        // Exactly 10 minutes after the first attempt it still counts (closed
        // interval); 1 ms later it no longer does.
        assert!(matches!(
            l.on_failure(t0.plus_millis(10 * MIN), "c").expect("ok"),
            RestartDecision::Exhausted { .. }
        ));
        assert_eq!(
            l.on_failure(t0.plus_millis(10 * MIN + 1), "c").expect("ok"),
            RestartDecision::Restart { attempt: 3 }
        );
        l
    }

    #[test]
    fn rate_cap_in_memory() {
        let t0 = UtcTimestamp::from_secs(10_000);
        let mut l = window_cap(RestartLimiter::new(MemoryRestartStore::default()), t0);
        l.operator_reset().expect("reset");
        assert_eq!(
            l.attempts_in_window(t0.plus_millis(11 * MIN)).expect("n"),
            0
        );
        assert_eq!(l.store().attempts().count(), 0);
    }

    #[test]
    fn rate_cap_in_database() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Database::open_and_migrate(dir.path().join("v.db"), dir.path()).expect("db");
        let t0 = UtcTimestamp::from_secs(1_800_000_000);
        let mut l = window_cap(RestartLimiter::new(db), t0);
        l.operator_reset().expect("reset");
        assert_eq!(
            l.attempts_in_window(t0.plus_millis(20 * MIN)).expect("n"),
            0
        );
        assert!(matches!(
            l.on_failure(UtcTimestamp::from_millis(i64::MAX), "x"),
            Err(VirtError::Store(_))
        ));
    }

    /// The reviewer's scenario: attempts that boot but never become healthy
    /// are ~5 minutes apart, so the window never holds 3 of them; the streak
    /// still stops after the third unsuccessful attempt.
    fn streak_stops<S: RestartStore>(mut l: RestartLimiter<S>) -> RestartLimiter<S> {
        let t0 = UtcTimestamp::from_secs(1_800_000_000);
        let step = 5 * MIN + 2_000;
        assert_eq!(
            l.on_failure(t0, "crash").expect("d"),
            RestartDecision::Restart { attempt: 1 }
        );
        assert_eq!(
            l.on_failure(t0.plus_millis(step), "deadline").expect("d"),
            RestartDecision::Restart { attempt: 2 }
        );
        assert_eq!(l.unsuccessful_streak().expect("s"), 1);
        // The first attempt already left the window: numbered 2 in it.
        assert_eq!(
            l.on_failure(t0.plus_millis(2 * step), "deadline")
                .expect("d"),
            RestartDecision::Restart { attempt: 2 }
        );
        assert_eq!(l.unsuccessful_streak().expect("s"), 2);
        assert!(!l.requires_intervention().expect("ri"));
        let d = l
            .on_failure(t0.plus_millis(3 * step), "deadline")
            .expect("d");
        assert!(
            matches!(d, RestartDecision::Exhausted { unsuccessful: 3, attempts_in_window } if attempts_in_window < 3),
            "{d:?}"
        );
        assert!(l.requires_intervention().expect("ri"));
        // Much later, still exhausted: the streak never ages out.
        assert!(matches!(
            l.on_failure(t0.plus_millis(100 * MIN), "deadline")
                .expect("d"),
            RestartDecision::Exhausted {
                unsuccessful: 3,
                attempts_in_window: 0
            }
        ));
        l
    }

    #[test]
    fn streak_limit_in_memory() {
        let mut l = streak_stops(RestartLimiter::new(MemoryRestartStore::default()));
        l.on_healthy().expect("healthy");
        assert_eq!(l.unsuccessful_streak().expect("s"), 0);
        assert!(
            l.store()
                .attempts()
                .all(|(_, o)| o == AttemptRecord::Recovered)
        );
        // Closed attempts are pruned after twice the window.
        l.on_failure(UtcTimestamp::from_secs(1_900_000_000), "crash")
            .expect("d");
        assert_eq!(l.store().attempts().count(), 1);
    }

    #[test]
    fn streak_limit_in_database() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Database::open_and_migrate(dir.path().join("v.db"), dir.path()).expect("db");
        let mut l = streak_stops(RestartLimiter::new(db));
        l.on_healthy().expect("healthy");
        assert_eq!(l.unsuccessful_streak().expect("s"), 0);
        let d = l
            .on_failure(UtcTimestamp::from_secs(1_900_000_000), "crash")
            .expect("d");
        assert_eq!(d, RestartDecision::Restart { attempt: 1 });
        let outcomes: Vec<String> = {
            let conn = l.store().conn();
            let mut st = conn
                .prepare("SELECT outcome FROM restart_attempt ORDER BY id")
                .expect("prep");
            st.query_map((), |r| r.get(0))
                .expect("q")
                .collect::<Result<_, _>>()
                .expect("rows")
        };
        assert_eq!(
            outcomes,
            vec!["started".to_owned()],
            "closed attempts pruned"
        );
        l.on_healthy().expect("healthy");
        let healthy: u32 = l
            .store()
            .conn()
            .query_row(
                "SELECT count(*) FROM restart_attempt WHERE outcome = 'healthy'",
                (),
                |r| r.get(0),
            )
            .expect("q");
        assert_eq!(healthy, 1);
    }

    /// Drives the real lifecycle and limiter together: a guest that boots
    /// but is never healthy reaches intervention after the 3rd failed
    /// attempt.
    #[test]
    fn lifecycle_with_limiter_reaches_intervention() {
        let mut lc = Lifecycle::new(Phase::Stopped, FailurePolicy::FailClosed);
        let mut lim = RestartLimiter::new(MemoryRestartStore::default());
        let base = UtcTimestamp::from_secs(2_000_000);
        let mut now = base;
        let mut pending: VecDeque<LifecycleAction> = VecDeque::new();
        let run = |lc: &mut Lifecycle,
                   lim: &mut RestartLimiter<MemoryRestartStore>,
                   input: LifecycleInput,
                   now: UtcTimestamp,
                   pending: &mut VecDeque<LifecycleAction>| {
            pending.extend(lc.handle(input, now).expect("input"));
            let mut log = Vec::new();
            while let Some(a) = pending.pop_front() {
                match &a {
                    LifecycleAction::EvaluateRestart { reason } => {
                        let d = lim.on_failure(now, reason).expect("limiter");
                        pending.extend(
                            lc.handle(LifecycleInput::RestartDecided(d), now)
                                .expect("d"),
                        );
                    }
                    LifecycleAction::Destroy { .. } => {
                        pending.extend(
                            lc.handle(
                                LifecycleInput::Observed(ObservedTransition::Stopped {
                                    crashed: false,
                                }),
                                now,
                            )
                            .expect("stopped"),
                        );
                    }
                    LifecycleAction::RecordHealthy => lim.on_healthy().expect("healthy"),
                    LifecycleAction::ResetRestartHistory => lim.operator_reset().expect("reset"),
                    _ => {}
                }
                log.push(a);
            }
            log
        };
        run(
            &mut lc,
            &mut lim,
            LifecycleInput::Operator {
                command: OperatorCommand::Start,
                confirmation: None,
            },
            now,
            &mut pending,
        );
        run(
            &mut lc,
            &mut lim,
            LifecycleInput::Observed(ObservedTransition::Started),
            now,
            &mut pending,
        );
        run(
            &mut lc,
            &mut lim,
            LifecycleInput::GuestHealthy,
            now.plus_secs(30),
            &mut pending,
        );
        now = now.plus_secs(3600);
        let log = run(
            &mut lc,
            &mut lim,
            LifecycleInput::Observed(ObservedTransition::Stopped { crashed: true }),
            now,
            &mut pending,
        );
        assert!(log.contains(&LifecycleAction::StartDomain));
        let mut starts = 1;
        loop {
            run(
                &mut lc,
                &mut lim,
                LifecycleInput::Observed(ObservedTransition::Started),
                now.plus_secs(2),
                &mut pending,
            );
            now = now.plus_secs(303);
            let log = run(&mut lc, &mut lim, LifecycleInput::Tick, now, &mut pending);
            if log
                .iter()
                .any(|a| matches!(a, LifecycleAction::SetAppStateError { .. }))
            {
                break;
            }
            assert!(log.contains(&LifecycleAction::StartDomain), "{log:?}");
            starts += 1;
            assert!(starts <= 3, "restarted more than 3 times");
        }
        assert_eq!(starts, 3);
        assert!(matches!(lc.phase(), Phase::InterventionRequired { .. }));
        assert!(lim.requires_intervention().expect("ri"));
        // Operator start resets the history.
        let log = run(
            &mut lc,
            &mut lim,
            LifecycleInput::Operator {
                command: OperatorCommand::Start,
                confirmation: None,
            },
            now,
            &mut pending,
        );
        assert!(log.contains(&LifecycleAction::ResetRestartHistory));
        assert_eq!(lim.unsuccessful_streak().expect("s"), 0);
    }

    proptest! {
        /// No rolling closed 10-minute interval ever contains more than 3
        /// approved attempts, whatever the failure times.
        #[test]
        fn never_more_than_three_in_any_window(
            steps in proptest::collection::vec((0i64..400_000, any::<bool>()), 1..60)
        ) {
            let mut l = RestartLimiter::new(MemoryRestartStore::default());
            let mut t = UtcTimestamp::from_secs(1_000_000);
            let mut approved: Vec<i64> = Vec::new();
            for (g, healthy) in steps {
                t = t.plus_millis(g);
                if let RestartDecision::Restart { attempt } = l.on_failure(t, "p").expect("ok") {
                    prop_assert!((1..=3).contains(&attempt));
                    approved.push(t.as_millis());
                    if healthy {
                        l.on_healthy().expect("h");
                    }
                }
            }
            for w in approved.windows(4) {
                prop_assert!(w[3] - w[0] > 10 * MIN);
            }
        }

        /// No endless restarts: without a healthy point, at most 3 restarts
        /// are approved in total, whatever the spacing.
        #[test]
        fn at_most_three_unsuccessful_attempts(gaps in proptest::collection::vec(0i64..4_000_000, 1..60)) {
            let mut l = RestartLimiter::new(MemoryRestartStore::default());
            let mut t = UtcTimestamp::from_secs(1_000_000);
            let mut approved = 0;
            let mut exhausted = false;
            for g in gaps {
                t = t.plus_millis(g);
                match l.on_failure(t, "p").expect("ok") {
                    RestartDecision::Restart { .. } => {
                        prop_assert!(!exhausted, "restart after exhaustion");
                        approved += 1;
                    }
                    RestartDecision::Exhausted { .. } => exhausted = true,
                }
            }
            prop_assert!(approved <= 3);
        }

        /// The limiter is not stricter than VM-005: a failure is allowed when
        /// fewer than 3 attempts happened in the preceding 10 minutes and
        /// every earlier attempt was healthy.
        #[test]
        fn allowed_when_under_limit(gaps in proptest::collection::vec(0i64..400_000, 1..60)) {
            let mut l = RestartLimiter::new(MemoryRestartStore::default());
            let mut t = UtcTimestamp::from_secs(1_000_000);
            let mut approved: Vec<i64> = Vec::new();
            for g in gaps {
                t = t.plus_millis(g);
                let recent = approved.iter().filter(|a| t.as_millis() - **a <= 10 * MIN).count();
                let d = l.on_failure(t, "p").expect("ok");
                if recent < 3 {
                    prop_assert!(matches!(d, RestartDecision::Restart { .. }), "denied: {:?}", d);
                    approved.push(t.as_millis());
                    l.on_healthy().expect("h");
                } else {
                    prop_assert!(matches!(d, RestartDecision::Exhausted { .. }), "allowed: {:?}", d);
                }
            }
        }
    }
}
