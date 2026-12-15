//! Requirements: MON-001, VM-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421c5ea6-9f11-4297-95d4-44766f07a11b
//! Parsing of `virsh domstats --raw` and derived rates for the monitoring
//! tab (MON-001: VM CPU, memory, NIC and disk counters).
//!
//! ```text
//! Domain: 'vOPNsense'
//!   state.state=1
//!   cpu.time=123456789000
//!   net.0.name=vop-wan
//!   net.0.rx.bytes=1000
//!   ...
//! ```

use crate::error::{VirtError, VirtResult};
use crate::hypervisor::DomainState;
use std::collections::BTreeMap;
use std::time::Duration;

/// Counters of one virtual NIC.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetStats {
    /// Host tap name.
    pub name: String,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Received packets.
    pub rx_pkts: u64,
    /// Receive errors.
    pub rx_errs: u64,
    /// Receive drops.
    pub rx_drop: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Transmitted packets.
    pub tx_pkts: u64,
    /// Transmit errors.
    pub tx_errs: u64,
    /// Transmit drops.
    pub tx_drop: u64,
}

/// Counters of one virtual disk.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BlockStats {
    /// Target (`vda`).
    pub name: String,
    /// Source path.
    pub path: Option<String>,
    /// Read requests.
    pub rd_reqs: u64,
    /// Read bytes.
    pub rd_bytes: u64,
    /// Write requests.
    pub wr_reqs: u64,
    /// Written bytes.
    pub wr_bytes: u64,
    /// Flush requests.
    pub fl_reqs: u64,
    /// Host allocation (bytes).
    pub allocation: Option<u64>,
    /// Virtual capacity (bytes).
    pub capacity: Option<u64>,
    /// Physical size (bytes).
    pub physical: Option<u64>,
}

/// Statistics of one domain.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DomStats {
    /// Domain name as printed.
    pub domain: String,
    /// `state.state`.
    pub state: Option<DomainState>,
    /// `state.reason` (libvirt numeric reason).
    pub state_reason: Option<i64>,
    /// Total guest CPU time (ns).
    pub cpu_time_ns: Option<u64>,
    /// User CPU time (ns).
    pub cpu_user_ns: Option<u64>,
    /// System CPU time (ns).
    pub cpu_system_ns: Option<u64>,
    /// Current memory (KiB).
    pub balloon_current_kib: Option<u64>,
    /// Maximum memory (KiB).
    pub balloon_maximum_kib: Option<u64>,
    /// Host resident set (KiB).
    pub balloon_rss_kib: Option<u64>,
    /// Current vCPUs.
    pub vcpu_current: Option<u32>,
    /// Maximum vCPUs.
    pub vcpu_maximum: Option<u32>,
    /// NICs (by index).
    pub nets: Vec<NetStats>,
    /// Disks (by index).
    pub blocks: Vec<BlockStats>,
    /// Every key as printed.
    pub raw: BTreeMap<String, String>,
}

fn num<T: std::str::FromStr>(raw: &BTreeMap<String, String>, key: &str) -> Option<T> {
    raw.get(key).and_then(|v| v.parse().ok())
}

fn idx_count(raw: &BTreeMap<String, String>, key: &str) -> usize {
    num::<usize>(raw, key).unwrap_or(0).min(64)
}

impl DomStats {
    fn from_raw(domain: String, raw: BTreeMap<String, String>) -> Self {
        let nets = (0..idx_count(&raw, "net.count"))
            .map(|i| {
                let k = |s: &str| format!("net.{i}.{s}");
                let n = |s: &str| num::<u64>(&raw, &k(s)).unwrap_or(0);
                NetStats {
                    name: raw.get(&k("name")).cloned().unwrap_or_default(),
                    rx_bytes: n("rx.bytes"),
                    rx_pkts: n("rx.pkts"),
                    rx_errs: n("rx.errs"),
                    rx_drop: n("rx.drop"),
                    tx_bytes: n("tx.bytes"),
                    tx_pkts: n("tx.pkts"),
                    tx_errs: n("tx.errs"),
                    tx_drop: n("tx.drop"),
                }
            })
            .collect();
        let blocks = (0..idx_count(&raw, "block.count"))
            .map(|i| {
                let k = |s: &str| format!("block.{i}.{s}");
                let n = |s: &str| num::<u64>(&raw, &k(s)).unwrap_or(0);
                BlockStats {
                    name: raw.get(&k("name")).cloned().unwrap_or_default(),
                    path: raw.get(&k("path")).cloned(),
                    rd_reqs: n("rd.reqs"),
                    rd_bytes: n("rd.bytes"),
                    wr_reqs: n("wr.reqs"),
                    wr_bytes: n("wr.bytes"),
                    fl_reqs: n("fl.reqs"),
                    allocation: num(&raw, &k("allocation")),
                    capacity: num(&raw, &k("capacity")),
                    physical: num(&raw, &k("physical")),
                }
            })
            .collect();
        DomStats {
            domain,
            state: num::<i64>(&raw, "state.state").map(DomainState::from_code),
            state_reason: num(&raw, "state.reason"),
            cpu_time_ns: num(&raw, "cpu.time"),
            cpu_user_ns: num(&raw, "cpu.user"),
            cpu_system_ns: num(&raw, "cpu.system"),
            balloon_current_kib: num(&raw, "balloon.current"),
            balloon_maximum_kib: num(&raw, "balloon.maximum"),
            balloon_rss_kib: num(&raw, "balloon.rss"),
            vcpu_current: num(&raw, "vcpu.current"),
            vcpu_maximum: num(&raw, "vcpu.maximum"),
            nets,
            blocks,
            raw,
        }
    }

    /// NIC counters by host tap name.
    pub fn net(&self, name: &str) -> Option<&NetStats> {
        self.nets.iter().find(|n| n.name == name)
    }

    /// Guest CPU utilization in percent of the allocated vCPUs between two
    /// samples taken `elapsed` apart (0–100). `None` if a sample lacks CPU
    /// time, the counter went backwards (domain restarted) or `elapsed` is 0.
    pub fn cpu_percent_since(&self, previous: &DomStats, elapsed: Duration) -> Option<f64> {
        let cur = self.cpu_time_ns?;
        let prev = previous.cpu_time_ns?;
        let delta = cur.checked_sub(prev)?;
        let vcpus = f64::from(
            self.vcpu_current
                .or(previous.vcpu_current)
                .unwrap_or(1)
                .max(1),
        );
        let ns = elapsed.as_nanos() as f64;
        if ns <= 0.0 {
            return None;
        }
        Some((delta as f64 / (ns * vcpus) * 100.0).clamp(0.0, 100.0))
    }
}

/// Receive/transmit rate of a NIC in bits per second between two samples.
pub fn net_rate_bps(
    previous: &NetStats,
    current: &NetStats,
    elapsed: Duration,
) -> Option<(u64, u64)> {
    let ms = u64::try_from(elapsed.as_millis()).ok().filter(|m| *m > 0)?;
    let rx = current.rx_bytes.checked_sub(previous.rx_bytes)?;
    let tx = current.tx_bytes.checked_sub(previous.tx_bytes)?;
    Some((rx.saturating_mul(8000) / ms, tx.saturating_mul(8000) / ms))
}

/// Parses `virsh domstats --raw` output (one or more domains).
pub fn parse_domstats(out: &str) -> VirtResult<Vec<DomStats>> {
    let mut result = Vec::new();
    let mut current: Option<(String, BTreeMap<String, String>)> = None;
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix("Domain:") {
            if let Some((name, raw)) = current.take() {
                result.push(DomStats::from_raw(name, raw));
            }
            let name = rest.trim().trim_matches('\'').to_owned();
            current = Some((name, BTreeMap::new()));
            continue;
        }
        let Some((_, raw)) = current.as_mut() else {
            return Err(VirtError::parse(
                "virsh domstats",
                format!("line before Domain: {t:?}"),
            ));
        };
        let (k, v) = t
            .split_once('=')
            .ok_or_else(|| VirtError::parse("virsh domstats", format!("not key=value: {t:?}")))?;
        raw.insert(k.to_owned(), v.to_owned());
    }
    if let Some((name, raw)) = current {
        result.push(DomStats::from_raw(name, raw));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("testdata/virsh/domstats_raw.txt");

    #[test]
    fn parses_fixture() {
        let all = parse_domstats(FIXTURE).expect("parse");
        assert_eq!(all.len(), 2);
        let s = &all[0];
        assert_eq!(s.domain, "vOPNsense");
        assert_eq!(s.state, Some(DomainState::Running));
        assert_eq!(s.state_reason, Some(1));
        assert_eq!(s.cpu_time_ns, Some(1_234_567_890_123));
        assert_eq!(s.cpu_user_ns, Some(400_000_000_000));
        assert_eq!(s.cpu_system_ns, Some(300_000_000_000));
        assert_eq!(s.balloon_current_kib, Some(8_388_608));
        assert_eq!(s.balloon_maximum_kib, Some(8_388_608));
        assert_eq!(s.balloon_rss_kib, Some(8_500_000));
        assert_eq!(s.vcpu_current, Some(4));
        assert_eq!(s.vcpu_maximum, Some(4));
        assert_eq!(s.nets.len(), 3);
        let wan = s.net("vop-wan").expect("wan");
        assert_eq!(wan.rx_bytes, 987_654_321);
        assert_eq!(wan.tx_pkts, 600_000);
        assert_eq!(wan.rx_drop, 2);
        assert!(s.net("nope").is_none());
        assert_eq!(s.blocks.len(), 2);
        assert_eq!(s.blocks[0].name, "vda");
        assert_eq!(
            s.blocks[0].path.as_deref(),
            Some("/srv/vopnsense/vm/system.qcow2")
        );
        assert_eq!(s.blocks[0].capacity, Some(42_949_672_960));
        assert_eq!(s.blocks[1].wr_bytes, 7_000_000);
        let off = &all[1];
        assert_eq!(off.domain, "win 11 dev");
        assert_eq!(off.state, Some(DomainState::ShutOff));
        assert!(off.nets.is_empty());
    }

    #[test]
    fn rates() {
        let all = parse_domstats(FIXTURE).expect("parse");
        let a = &all[0];
        let mut b = a.clone();
        b.cpu_time_ns = a.cpu_time_ns.map(|t| t + 2_000_000_000);
        // 2 s of CPU over 1 s wall time with 4 vCPUs = 50 %.
        let p = b.cpu_percent_since(a, Duration::from_secs(1)).expect("pct");
        assert!((p - 50.0).abs() < 1e-9);
        assert_eq!(
            a.cpu_percent_since(&b, Duration::from_secs(1)),
            None,
            "counter reset"
        );
        assert_eq!(b.cpu_percent_since(a, Duration::ZERO), None);
        let mut c = a.clone();
        c.cpu_time_ns = None;
        assert_eq!(c.cpu_percent_since(a, Duration::from_secs(1)), None);

        let mut n2 = a.nets[0].clone();
        n2.rx_bytes += 125_000;
        n2.tx_bytes += 250_000;
        assert_eq!(
            net_rate_bps(&a.nets[0], &n2, Duration::from_secs(1)),
            Some((1_000_000, 2_000_000))
        );
        assert_eq!(net_rate_bps(&n2, &a.nets[0], Duration::from_secs(1)), None);
        assert_eq!(net_rate_bps(&a.nets[0], &n2, Duration::ZERO), None);
    }

    #[test]
    fn malformed() {
        assert!(parse_domstats("state.state=1\n").is_err());
        assert!(parse_domstats("Domain: 'x'\n  nonsense\n").is_err());
        assert!(parse_domstats("").expect("empty").is_empty());
        let s = parse_domstats("Domain: 'x'\n  net.count=99999\n").expect("parse");
        assert_eq!(s[0].nets.len(), 64, "index count is bounded");
    }
}
