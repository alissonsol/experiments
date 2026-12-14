//! Requirements: PRX-003, LOG-001
//!
//! NDP neighbor table (`ndp -an`) parsing and deltas (design 15.3: SLAAC
//! addresses learned from guest NDP entries whose link-layer address equals
//! the bound MAC on the bound VLAN). [`NdpWatcher`] diffs successive tables
//! and appends `add`/`remove`/`change` records to the NDP NDJSON log that
//! the stream tails. Entries are keyed by (address, interface): the same
//! link-local `fe80::` address legitimately appears on several VLANs
//! (scope is per link), and binding depends on the VLAN it appears on.

use crate::error::GuestdError;
use crate::stream::NdjsonLog;
use crate::sys::{Clock, Cmd, CommandRunner};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;
use vop_domain::network::MacAddr;
use vop_domain::units::UtcTimestamp;

/// One neighbor entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdpEntry {
    /// Address (scope removed).
    pub ip: Ipv6Addr,
    /// Link-layer address.
    pub mac: MacAddr,
    /// Interface.
    pub iface: String,
    /// Permanent (own address).
    pub permanent: bool,
}

/// Parses `ndp -an` output; incomplete entries are skipped.
pub fn parse_ndp(text: &str) -> Vec<NdpEntry> {
    text.lines()
        .skip_while(|l| l.trim_start().starts_with("Neighbor"))
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let neighbor = f.next()?;
            let ll = f.next()?;
            let iface = f.next()?.to_owned();
            let expire = f.next().unwrap_or("");
            let ip: Ipv6Addr = neighbor.split('%').next()?.parse().ok()?;
            let mac: MacAddr = ll.parse().ok()?;
            Some(NdpEntry {
                ip,
                mac,
                iface,
                permanent: expire == "permanent",
            })
        })
        .collect()
}

/// Kind of delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaOp {
    /// New entry.
    Add,
    /// Entry gone.
    Remove,
    /// Same address on the same interface, different MAC.
    Change,
}

/// One NDP delta record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NdpDelta {
    /// Observation time.
    pub ts: UtcTimestamp,
    /// Operation.
    pub op: DeltaOp,
    /// Entry (the old one for `remove`).
    pub entry: NdpEntry,
}

/// Identity of a neighbor entry: address (scope removed) and interface.
pub type NdpKey = (Ipv6Addr, String);

/// Non-permanent entries keyed by [`NdpKey`].
pub fn table(entries: &[NdpEntry]) -> BTreeMap<NdpKey, NdpEntry> {
    entries
        .iter()
        .filter(|e| !e.permanent)
        .map(|e| ((e.ip, e.iface.clone()), e.clone()))
        .collect()
}

/// Differences between two tables (non-permanent entries only). An address
/// moving to another interface is a `remove` plus an `add`.
pub fn diff(
    prev: &BTreeMap<NdpKey, NdpEntry>,
    next: &[NdpEntry],
    ts: UtcTimestamp,
) -> Vec<NdpDelta> {
    let next_map = table(next);
    let mut out = Vec::new();
    for (key, e) in &next_map {
        match prev.get(key) {
            None => out.push(NdpDelta {
                ts,
                op: DeltaOp::Add,
                entry: e.clone(),
            }),
            Some(p) if p.mac != e.mac => {
                out.push(NdpDelta {
                    ts,
                    op: DeltaOp::Change,
                    entry: e.clone(),
                });
            }
            Some(_) => {}
        }
    }
    for (key, e) in prev {
        if !next_map.contains_key(key) {
            out.push(NdpDelta {
                ts,
                op: DeltaOp::Remove,
                entry: e.clone(),
            });
        }
    }
    out
}

/// Periodic NDP observer.
pub struct NdpWatcher {
    runner: Arc<dyn CommandRunner>,
    ndp: String,
    clock: Arc<dyn Clock>,
    log: NdjsonLog,
    prev: BTreeMap<NdpKey, NdpEntry>,
}

impl std::fmt::Debug for NdpWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NdpWatcher")
            .field("entries", &self.prev.len())
            .finish()
    }
}

impl NdpWatcher {
    /// Creates the watcher.
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        ndp: &str,
        clock: Arc<dyn Clock>,
        log: NdjsonLog,
    ) -> NdpWatcher {
        NdpWatcher {
            runner,
            ndp: ndp.to_owned(),
            clock,
            log,
            prev: BTreeMap::new(),
        }
    }

    /// Runs `ndp -an` once and logs the deltas; returns their count.
    pub async fn tick(&mut self) -> Result<usize, GuestdError> {
        let out = self
            .runner
            .run(&Cmd::new(&self.ndp, &["-an"])?.with_timeout(Duration::from_secs(10)))
            .await?;
        if !out.success() {
            return Err(GuestdError::Command {
                program: "ndp -an".into(),
                detail: out.detail(),
            });
        }
        let entries = parse_ndp(&out.stdout);
        let deltas = diff(&self.prev, &entries, self.clock.now());
        for d in &deltas {
            self.log
                .append(d)
                .map_err(|e| GuestdError::io(self.log.path(), e))?;
        }
        self.prev = table(&entries);
        Ok(deltas.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeRunner};

    const NDP1: &str = "Neighbor                             Linklayer Address  Netif Expire    1s 5s\n\
fe80::1%vtnet1                       02:00:00:00:00:01  vtnet1 permanent R\n\
2001:db8::10                         aa:bb:cc:dd:ee:01  vtnet1 23h59m58s S\n\
fd00:1::20                           aa:bb:cc:dd:ee:02  vtnet1_vlan20 4s   R\n\
fd00:1::30                           (incomplete)       vtnet1 expired   N\n";

    #[test]
    fn parse_and_diff() {
        let e = parse_ndp(NDP1);
        assert_eq!(e.len(), 3);
        assert!(e[0].permanent);
        assert_eq!(e[2].iface, "vtnet1_vlan20");
        let d = diff(&BTreeMap::new(), &e, UtcTimestamp(1));
        assert_eq!(d.len(), 2);
        assert!(d.iter().all(|x| x.op == DeltaOp::Add));
        let prev = table(&e);
        let mut next = e.clone();
        next.remove(1);
        next[1].mac = "aa:bb:cc:dd:ee:09".parse().expect("mac");
        let d = diff(&prev, &next, UtcTimestamp(2));
        assert_eq!(
            d.iter().map(|x| x.op).collect::<Vec<_>>(),
            vec![DeltaOp::Change, DeltaOp::Remove]
        );
    }

    #[test]
    fn link_local_on_two_vlans_are_distinct() {
        let t = "fe80::aa%vtnet1_vlan10                aa:bb:cc:dd:ee:01  vtnet1_vlan10 23h59m58s S\n\
fe80::aa%vtnet1_vlan20                aa:bb:cc:dd:ee:02  vtnet1_vlan20 23h59m58s S\n";
        let e = parse_ndp(t);
        let d = diff(&BTreeMap::new(), &e, UtcTimestamp(1));
        assert_eq!(d.len(), 2);
        let prev = table(&e);
        assert_eq!(prev.len(), 2);
        assert!(
            diff(&prev, &e, UtcTimestamp(2)).is_empty(),
            "stable: no spurious change"
        );
        // Moving to another VLAN: remove + add, both interfaces kept.
        let moved = vec![
            NdpEntry {
                iface: "vtnet1_vlan30".into(),
                ..e[0].clone()
            },
            e[1].clone(),
        ];
        let d = diff(&prev, &moved, UtcTimestamp(3));
        assert_eq!(
            d.iter()
                .map(|x| (x.op, x.entry.iface.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (DeltaOp::Add, "vtnet1_vlan30"),
                (DeltaOp::Remove, "vtnet1_vlan10"),
            ]
        );
    }

    #[tokio::test]
    async fn watcher_logs_deltas() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/usr/sbin/ndp", "-an"], CmdOutput::ok(NDP1));
        let log = NdjsonLog::new(&dir.path().join("ndp.ndjson"));
        let mut w = NdpWatcher::new(
            runner.clone(),
            "/usr/sbin/ndp",
            Arc::new(FakeClock::at(7)),
            log,
        );
        assert_eq!(w.tick().await.expect("tick"), 2);
        assert_eq!(w.tick().await.expect("tick"), 0);
        let text = std::fs::read_to_string(dir.path().join("ndp.ndjson")).expect("r");
        assert_eq!(text.lines().count(), 2);
        let first: NdpDelta = serde_json::from_str(text.lines().next().expect("l")).expect("json");
        assert_eq!(first.op, DeltaOp::Add);
        runner.on(
            &["/usr/sbin/ndp", "-an"],
            CmdOutput::failed(1, "ndp: permission denied"),
        );
        assert!(w.tick().await.is_err());
        assert!(format!("{w:?}").contains("entries"));
    }
}
