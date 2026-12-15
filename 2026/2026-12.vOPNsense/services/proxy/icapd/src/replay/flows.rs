//! Requirements: SEC-003, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421fcf77-70a7-4f0e-9892-0e50749341f3
//!
//! Flow table of the synthetic replay (design 14.3 step 3):
//!
//! * **5-tuple uniqueness guard** — a tuple is leased to one transaction at
//!   a time. A lease is *active* while icapd replays it and *idle* between
//!   REQMOD and RESPMOD. A new transaction waits for an active lease to be
//!   released; an idle one is preempted (Squid serializes requests on one
//!   client connection, so a new request on the same tuple means the
//!   previous one has moved on, e.g. it was a cache hit) and the caller
//!   closes the preempted synthetic flow.
//! * **mapping table** — eve events are matched by Suricata `flow_id` once
//!   bound, else by the tuple (either direction); flow IDs of released
//!   leases are retired so late events of an old flow never reach a new
//!   transaction on the same tuple.
//! * **observation channel** per lease (alerts, flow end) that the
//!   transaction awaits with a deadline.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::{Notify, watch};

use super::FlowKey;
use crate::eve::{EveAlert, EveEvent};

/// Number of retired flow IDs remembered.
pub const RETIRED_CAP: usize = 8192;

/// What the payload Suricata reported for one synthetic flow so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowObservation {
    /// Alerts, in arrival order.
    pub alerts: Vec<EveAlert>,
    /// Flow end state (`Some` once the `flow` record arrived).
    pub ended: Option<String>,
    /// Number of eve `http` transaction records seen for the flow.
    pub http_logged: u32,
}

/// Flow table errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FlowError {
    /// The tuple stayed in use past the timeout.
    #[error("5-tuple busy past the acquire timeout")]
    Busy,
}

struct Slot {
    txid: String,
    epoch: u64,
    active: bool,
    tx: watch::Sender<FlowObservation>,
    flow_ids: Vec<u64>,
}

#[derive(Default)]
struct Inner {
    slots: HashMap<FlowKey, Slot>,
    by_flow_id: HashMap<u64, FlowKey>,
    retired: VecDeque<u64>,
    retired_set: HashSet<u64>,
    next_epoch: u64,
}

impl Inner {
    fn retire(&mut self, slot: &Slot) {
        for id in &slot.flow_ids {
            self.by_flow_id.remove(id);
            if self.retired_set.insert(*id) {
                self.retired.push_back(*id);
            }
        }
        while self.retired.len() > RETIRED_CAP {
            if let Some(old) = self.retired.pop_front() {
                self.retired_set.remove(&old);
            }
        }
    }
}

/// A lease on one 5-tuple.
#[derive(Debug)]
pub struct FlowLease {
    /// Tuple.
    pub key: FlowKey,
    /// Lease epoch (distinguishes successive leases of the same tuple).
    pub epoch: u64,
    /// Owning transaction.
    pub txid: String,
    rx: watch::Receiver<FlowObservation>,
}

impl FlowLease {
    /// Current observation snapshot.
    pub fn observation(&self) -> FlowObservation {
        self.rx.borrow().clone()
    }

    /// A receiver to await changes.
    pub fn watch(&self) -> watch::Receiver<FlowObservation> {
        self.rx.clone()
    }
}

/// The flow table.
pub struct FlowTable {
    inner: Mutex<Inner>,
    released: Notify,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTable {
    /// Empty table.
    pub fn new() -> Self {
        FlowTable {
            inner: Mutex::new(Inner::default()),
            released: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock only means another task panicked while holding
        // it; the map itself stays consistent for our operations.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Leases `key` for `txid`, waiting up to `timeout` for an active lease
    /// to be released. Returns the lease and the txid of a preempted idle
    /// lease, whose synthetic flow the caller must close.
    pub async fn acquire(
        &self,
        key: FlowKey,
        txid: &str,
        timeout: Duration,
    ) -> Result<(FlowLease, Option<String>), FlowError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.released.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.lock();
                let preempted = match inner.slots.get(&key) {
                    Some(s) if s.active => None,
                    Some(_) => inner.slots.remove(&key).map(|old| {
                        inner.retire(&old);
                        old.txid
                    }),
                    None => Some(String::new()),
                };
                if let Some(pre) = preempted {
                    inner.next_epoch += 1;
                    let epoch = inner.next_epoch;
                    let (tx, rx) = watch::channel(FlowObservation::default());
                    inner.slots.insert(
                        key,
                        Slot {
                            txid: txid.to_owned(),
                            epoch,
                            active: true,
                            tx,
                            flow_ids: Vec::new(),
                        },
                    );
                    let lease = FlowLease {
                        key,
                        epoch,
                        txid: txid.to_owned(),
                        rx,
                    };
                    return Ok((lease, if pre.is_empty() { None } else { Some(pre) }));
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(FlowError::Busy);
            }
        }
    }

    /// Marks the lease idle (preemptible). Returns false if it was lost.
    pub fn set_idle(&self, lease: &FlowLease) -> bool {
        self.set_active(lease, false)
    }

    /// Marks the lease active again. Returns false if it was preempted.
    pub fn activate(&self, lease: &FlowLease) -> bool {
        self.set_active(lease, true)
    }

    fn set_active(&self, lease: &FlowLease, active: bool) -> bool {
        let mut inner = self.lock();
        match inner.slots.get_mut(&lease.key) {
            Some(s) if s.epoch == lease.epoch => {
                s.active = active;
                true
            }
            _ => false,
        }
    }

    /// Releases the lease (if still current) and wakes waiters.
    pub fn release(&self, lease: &FlowLease) {
        let mut inner = self.lock();
        if inner
            .slots
            .get(&lease.key)
            .is_some_and(|s| s.epoch == lease.epoch)
            && let Some(old) = inner.slots.remove(&lease.key)
        {
            inner.retire(&old);
        }
        drop(inner);
        self.released.notify_waiters();
    }

    /// Number of leased tuples.
    pub fn len(&self) -> usize {
        self.lock().slots.len()
    }

    /// True if no tuple is leased.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Applies an eve event; returns the txid it was attributed to.
    pub fn observe(&self, ev: &EveEvent) -> Option<String> {
        let tuple = ev.tuple()?;
        let mut inner = self.lock();
        let flow_id = ev.flow_id();
        if let Some(id) = flow_id
            && inner.retired_set.contains(&id)
        {
            return None;
        }
        let key = match flow_id.and_then(|id| inner.by_flow_id.get(&id).copied()) {
            Some(k) => k,
            None if inner.slots.contains_key(&tuple) => tuple,
            None if inner.slots.contains_key(&tuple.reversed()) => tuple.reversed(),
            None => return None,
        };
        let bind = {
            let slot = inner.slots.get_mut(&key)?;
            match flow_id {
                Some(id) if !slot.flow_ids.contains(&id) => {
                    slot.flow_ids.push(id);
                    Some(id)
                }
                _ => None,
            }
        };
        if let Some(id) = bind {
            inner.by_flow_id.insert(id, key);
        }
        let slot = inner.slots.get(&key)?;
        slot.tx.send_modify(|o| match ev {
            EveEvent::Alert(a) => o.alerts.push(a.clone()),
            EveEvent::FlowEnd(f) => {
                o.ended = Some(f.state.clone().unwrap_or_else(|| "ended".into()))
            }
            EveEvent::Http(_) => o.http_logged = o.http_logged.saturating_add(1),
            EveEvent::Other => {}
        });
        Some(slot.txid.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eve::fixtures::{alert_line, flow_line, http_line};
    use crate::eve::parse_eve_line;
    use std::sync::Arc;

    fn key() -> FlowKey {
        FlowKey {
            client: "192.168.1.10:50000".parse().unwrap(),
            server: "93.184.216.34:443".parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn idle_leases_are_preempted_active_ones_wait() {
        let t = Arc::new(FlowTable::new());
        let (a, pre) = t
            .acquire(key(), "a", Duration::from_millis(10))
            .await
            .unwrap();
        assert!(pre.is_none());
        assert_eq!(
            t.acquire(key(), "b", Duration::from_millis(20))
                .await
                .unwrap_err(),
            FlowError::Busy
        );
        assert!(t.set_idle(&a));
        let (b, pre) = t
            .acquire(key(), "b", Duration::from_millis(10))
            .await
            .unwrap();
        assert_eq!(pre.as_deref(), Some("a"));
        assert!(!t.activate(&a), "preempted lease cannot be reactivated");
        // A waiter gets the tuple once the active lease is released.
        let t2 = t.clone();
        let waiter =
            tokio::spawn(async move { t2.acquire(key(), "c", Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        t.release(&a); // stale release is a no-op
        assert_eq!(t.len(), 1);
        t.release(&b);
        let (c, pre) = waiter.await.unwrap().unwrap();
        assert!(pre.is_none());
        assert_eq!(c.txid, "c");
        assert!(!t.is_empty());
        t.release(&c);
        assert!(t.is_empty());
        assert!(FlowTable::default().is_empty());
    }

    #[tokio::test]
    async fn eve_mapping_by_tuple_then_flow_id_and_retirement() {
        let t = FlowTable::new();
        let (a, _) = t
            .acquire(key(), "a", Duration::from_millis(10))
            .await
            .unwrap();
        // Alert in the to-client direction matches the reversed tuple.
        let rev_alert = parse_eve_line(&alert_line(42, key().reversed(), 1, 1, None)).unwrap();
        assert_eq!(t.observe(&rev_alert).as_deref(), Some("a"));
        // Bound flow id is used even if the tuple text differs.
        let other = FlowKey {
            client: "10.9.9.9:9".parse().unwrap(),
            server: "10.8.8.8:8".parse().unwrap(),
        };
        assert_eq!(
            t.observe(&parse_eve_line(&alert_line(42, other, 2, 1, None)).unwrap())
                .as_deref(),
            Some("a")
        );
        assert_eq!(a.observation().alerts.len(), 2);
        t.release(&a);
        // Late events of the retired flow never reach the next lease.
        let (b, _) = t
            .acquire(key(), "b", Duration::from_millis(10))
            .await
            .unwrap();
        assert_eq!(
            t.observe(&parse_eve_line(&flow_line(42, key())).unwrap()),
            None
        );
        assert!(b.observation().ended.is_none());
        assert_eq!(
            t.observe(&parse_eve_line(&flow_line(43, key())).unwrap())
                .as_deref(),
            Some("b")
        );
        assert_eq!(b.observation().ended.as_deref(), Some("closed"));
        assert_eq!(
            t.observe(&parse_eve_line(&http_line(43, key())).unwrap())
                .as_deref(),
            Some("b")
        );
        assert_eq!(b.observation().http_logged, 1);
        assert_eq!(t.observe(&EveEvent::Other), None);
        assert_eq!(
            t.observe(&parse_eve_line(&flow_line(44, other)).unwrap()),
            None
        );
    }

    #[test]
    fn retired_ids_are_bounded() {
        let mut inner = Inner::default();
        let (tx, _rx) = watch::channel(FlowObservation::default());
        let slot = Slot {
            txid: "x".into(),
            epoch: 1,
            active: false,
            tx,
            flow_ids: (0..(RETIRED_CAP as u64 + 5)).collect(),
        };
        inner.retire(&slot);
        assert_eq!(inner.retired.len(), RETIRED_CAP);
        assert!(!inner.retired_set.contains(&0));
    }
}
