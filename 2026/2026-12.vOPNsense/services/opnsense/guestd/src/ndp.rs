//! Requirements: PRX-003, LOG-001, NET-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424d3416-048b-4755-a292-dd9789c5497e
//!
//! NDP neighbor table (`ndp -an`) observations (design 15.3: SLAAC and
//! temporary IPv6 addresses learned from guest NDP entries whose link-layer
//! address equals the bound MAC on the bound network).
//!
//! [`NdpWatcher`] runs `ndp -an` every `stream.watch_secs` and appends one
//! [`NdpObservation`] (the contract payload of stream source `ndp`, which
//! the controller parses) per neighbor to the NDP NDJSON log that the
//! stream tails:
//!
//! * a new neighbor, or one whose MAC or network changed, at once;
//! * a neighbor still in the table again every [`NDP_REFRESH`], so the
//!   controller's classification (stale after 15 min, conflict window
//!   10 min) keeps an address that stays in use;
//! * nothing when a neighbor disappears: the controller ages it out.
//!
//! Only addresses the proxy can see are reported: permanent (own),
//! incomplete, link-local, multicast and unspecified entries are skipped.
//! The network is the protected network of the entry's interface (the
//! device named by the interface's `<if>` in `config.xml`, mapped to the
//! network through guestd.toml `[[network]]` or the `config.xml`
//! fallback of [`crate::leases::with_networks`]), else the network whose
//! subnet contains the address; an entry on no protected network (WAN,
//! management) is not reported.
//!
//! Live OPNsense 26.7 found no NDP observation at the controller: guestd
//! wrote its own delta records (`{ts, op, entry}`), which the controller's
//! `NdpObservation` parser rejected, so no enrolled IPv6 address reached
//! `vop_enrolled6`.

use crate::config::GuestdConfig;
use crate::error::GuestdError;
use crate::stream::NdjsonLog;
use crate::sys::{Clock, Cmd, CommandRunner};
use crate::xml_dom;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use vop_contracts::guest::NdpObservation;
use vop_domain::network::MacAddr;
use vop_domain::units::UtcTimestamp;

/// Interval after which a neighbor still in the table is reported again
/// (below the controller's 10 min conflict and 15 min stale windows).
pub const NDP_REFRESH: Duration = Duration::from_secs(300);
/// Timeout of `ndp -an`.
pub const NDP_TIMEOUT: Duration = Duration::from_secs(10);

/// One neighbor entry of `ndp -an`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdpEntry {
    /// Address (scope removed).
    pub ip: Ipv6Addr,
    /// Link-layer address.
    pub mac: MacAddr,
    /// Interface (kernel device name).
    pub iface: String,
    /// Permanent (own address).
    pub permanent: bool,
}

impl NdpEntry {
    /// True when the address can reach the proxy: not link-local,
    /// multicast, unspecified or loopback.
    pub fn routable(&self) -> bool {
        let first = self.ip.segments()[0];
        !(self.ip.is_unspecified()
            || self.ip.is_loopback()
            || self.ip.is_multicast()
            || (first & 0xffc0) == 0xfe80)
    }
}

/// Parses `ndp -an` output (FreeBSD 15, netlink: `Neighbor Linklayer
/// Address Netif Expire S Flags`, address column widened for long
/// addresses, Netif right-aligned). Header, incomplete and malformed lines
/// are skipped.
pub fn parse_ndp(text: &str) -> Vec<NdpEntry> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with("Neighbor"))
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

/// Kernel device of every `config.xml` interface key (`<interfaces><key>
/// <if>device</if>`).
pub fn interface_devices(config_xml: &str) -> Result<BTreeMap<String, String>, GuestdError> {
    let root = xml_dom::parse_document(config_xml)?;
    let mut out = BTreeMap::new();
    if let Some(ifs) = root.child("interfaces") {
        for iface in &ifs.children {
            if let Some(dev) = iface.child_text("if").map(|d| d.trim().to_owned())
                && !dev.is_empty()
            {
                out.insert(iface.name.clone(), dev);
            }
        }
    }
    Ok(out)
}

/// Device → network name of the protected networks of `cfg` (with the
/// `config.xml` fallback of [`crate::leases::with_networks`]).
pub fn device_networks(cfg: &GuestdConfig, config_xml: Option<&str>) -> NetworkMap {
    let cfg = crate::leases::with_networks(cfg, config_xml);
    let devices = config_xml
        .map(interface_devices)
        .transpose()
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "config.xml unreadable for the NDP interface map");
            None
        })
        .unwrap_or_default();
    let mut by_device = BTreeMap::new();
    for n in &cfg.networks {
        if let Some(dev) = devices.get(&n.interface) {
            by_device.insert(dev.clone(), n.name.clone());
        }
    }
    NetworkMap {
        by_device,
        networks: cfg.networks.clone(),
    }
}

/// Network attribution of neighbor entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkMap {
    by_device: BTreeMap<String, String>,
    networks: Vec<crate::config::NetworkDef>,
}

impl NetworkMap {
    /// The protected network of `e`: its interface's network, else the
    /// network whose subnet contains the address; `None` when the entry
    /// is on no protected network.
    pub fn network_of(&self, e: &NdpEntry) -> Option<String> {
        self.by_device.get(&e.iface).cloned().or_else(|| {
            self.networks
                .iter()
                .find(|n| n.subnets.iter().any(|s| s.contains(&IpAddr::V6(e.ip))))
                .map(|n| n.name.clone())
        })
    }
}

/// Identity of a neighbor entry: address (scope removed) and interface.
pub type NdpKey = (Ipv6Addr, String);

/// What was last reported for a neighbor.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reported {
    mac: MacAddr,
    network: String,
    at: UtcTimestamp,
}

/// The observations to report for `entries` at `now` given what was
/// reported before (`reported` is updated; entries no longer present are
/// forgotten). Returns the observations and the number of routable
/// entries on no protected network.
fn observe(
    reported: &mut BTreeMap<NdpKey, Reported>,
    entries: &[NdpEntry],
    map: &NetworkMap,
    now: UtcTimestamp,
    refresh: Duration,
) -> (Vec<NdpObservation>, usize) {
    let refresh_ms = i64::try_from(refresh.as_millis()).unwrap_or(i64::MAX);
    let mut out = Vec::new();
    let mut unattributed = 0usize;
    let mut seen = BTreeMap::new();
    for e in entries.iter().filter(|e| !e.permanent && e.routable()) {
        let Some(network) = map.network_of(e) else {
            unattributed += 1;
            continue;
        };
        let key = (e.ip, e.iface.clone());
        let due = match reported.get(&key) {
            None => true,
            Some(r) => {
                r.mac != e.mac || r.network != network || now.millis_since(r.at) >= refresh_ms
            }
        };
        let at = if due {
            out.push(NdpObservation {
                network: network.clone(),
                address: e.ip,
                mac: e.mac,
                seen_at: now,
            });
            now
        } else {
            reported.get(&key).map_or(now, |r| r.at)
        };
        seen.insert(
            key,
            Reported {
                mac: e.mac,
                network,
                at,
            },
        );
    }
    *reported = seen;
    (out, unattributed)
}

/// `config.xml` identity used to rebuild the network map only on change.
type XmlStamp = Option<(SystemTime, u64)>;

/// Periodic NDP observer.
pub struct NdpWatcher {
    runner: Arc<dyn CommandRunner>,
    ndp: String,
    clock: Arc<dyn Clock>,
    log: NdjsonLog,
    cfg: Arc<GuestdConfig>,
    refresh: Duration,
    map: Option<(XmlStamp, NetworkMap)>,
    reported: BTreeMap<NdpKey, Reported>,
}

impl std::fmt::Debug for NdpWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NdpWatcher")
            .field("entries", &self.reported.len())
            .finish()
    }
}

impl NdpWatcher {
    /// Creates the watcher (`ndp` binary from `cfg.bins`).
    pub fn new(
        cfg: Arc<GuestdConfig>,
        runner: Arc<dyn CommandRunner>,
        clock: Arc<dyn Clock>,
        log: NdjsonLog,
    ) -> NdpWatcher {
        NdpWatcher {
            runner,
            ndp: cfg.bins.ndp.clone(),
            clock,
            log,
            cfg,
            refresh: NDP_REFRESH,
            map: None,
            reported: BTreeMap::new(),
        }
    }

    /// Overrides the refresh interval.
    pub fn with_refresh(mut self, refresh: Duration) -> NdpWatcher {
        self.refresh = refresh;
        self
    }

    /// The network map, rebuilt when `config.xml` changed.
    async fn network_map(&mut self) -> NetworkMap {
        let path = self.cfg.paths.config_xml.clone();
        let stamp: XmlStamp = tokio::fs::metadata(&path)
            .await
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        if let Some((s, map)) = &self.map
            && *s == stamp
            && stamp.is_some()
        {
            return map.clone();
        }
        let xml = match tokio::fs::read_to_string(&path).await {
            Ok(x) => Some(x),
            Err(e) => {
                tracing::debug!(error = %e, file = %path.display(), "config.xml unreadable for NDP");
                None
            }
        };
        let map = device_networks(&self.cfg, xml.as_deref());
        self.map = Some((stamp, map.clone()));
        map
    }

    /// Runs `ndp -an` once and logs the observations; returns their count.
    pub async fn tick(&mut self) -> Result<usize, GuestdError> {
        let out = self
            .runner
            .run(&Cmd::new(&self.ndp, &["-an"])?.with_timeout(NDP_TIMEOUT))
            .await?;
        if !out.success() {
            return Err(GuestdError::Command {
                program: "ndp -an".into(),
                detail: out.detail(),
            });
        }
        let entries = parse_ndp(&out.stdout);
        let map = self.network_map().await;
        let (obs, unattributed) = observe(
            &mut self.reported,
            &entries,
            &map,
            self.clock.now(),
            self.refresh,
        );
        if unattributed > 0 {
            tracing::debug!(
                unattributed,
                "NDP entries on no protected network not reported"
            );
        }
        for o in &obs {
            self.log
                .append(o)
                .map_err(|e| GuestdError::io(self.log.path(), e))?;
        }
        Ok(obs.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkDef;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeRunner};

    /// `ndp -an` of FreeBSD 15.1 (netlink `ndp`): header, a permanent own
    /// address, a router, SLAAC and temporary client addresses (the long
    /// one widens the address column), link-local, a VLAN device and an
    /// incomplete entry.
    const NDP_FREEBSD15: &str = "\
Neighbor                             Linklayer Address  Netif Expire    S Flags
fe80::5054:ff:fe12:3401%vtnet1       52:54:00:12:34:01 vtnet1 permanent R
fd00:1::1                            52:54:00:12:34:01 vtnet1 permanent R
fe80::1%vtnet0                       52:54:00:aa:00:01 vtnet0 23h59m58s S R
2001:db8:ffff::1                     52:54:00:aa:00:01 vtnet0 23h59m58s S R
fe80::a8bb:ccff:fedd:ee01%vtnet1     aa:bb:cc:dd:ee:01 vtnet1 4s        R
fd00:1::a8bb:ccff:fedd:ee01          aa:bb:cc:dd:ee:01 vtnet1 23h59m50s S
fd00:1:0:0:3c1d:9e2f:7a6b:5c4d aa:bb:cc:dd:ee:01 vtnet1 21s      D
fd00:20::1c2d:3e4f:5a6b:7c8d         aa:bb:cc:dd:ee:02 vlan01 2s        R
fd00:1::99                           (incomplete)       vtnet1 expired   I  3
ff02::1:ff00:1                       33:33:ff:00:00:01 vtnet1 23h59m58s S
";

    const CONFIG_XML: &str = "<?xml version=\"1.0\"?>\n<opnsense>\n  <interfaces>\n    <wan>\n      <if>vtnet0</if>\n      <enable>1</enable>\n      <descr>WAN</descr>\n      <ipaddr>dhcp</ipaddr>\n    </wan>\n    <lan>\n      <if>vtnet1</if>\n      <enable>1</enable>\n      <descr>LAN</descr>\n      <ipaddr>192.168.1.1</ipaddr>\n      <subnet>24</subnet>\n      <ipaddrv6>track6</ipaddrv6>\n    </lan>\n    <opt2>\n      <if>vlan01</if>\n      <enable>1</enable>\n      <descr>IOT</descr>\n      <ipaddr>192.168.20.1</ipaddr>\n      <subnet>24</subnet>\n    </opt2>\n    <opt9>\n      <if>vtnet2</if>\n      <enable>1</enable>\n      <descr>MGMT</descr>\n      <ipaddr>10.255.255.2</ipaddr>\n      <subnet>30</subnet>\n    </opt9>\n  </interfaces>\n</opnsense>\n";

    #[test]
    fn parses_freebsd15_output() {
        let e = parse_ndp(NDP_FREEBSD15);
        assert_eq!(e.len(), 9, "{e:#?}");
        assert!(e[0].permanent && e[1].permanent);
        assert_eq!(
            e[0].ip,
            "fe80::5054:ff:fe12:3401".parse::<Ipv6Addr>().expect("ip")
        );
        assert!(!e[0].routable() && e[1].routable());
        assert_eq!(e[6].ip.to_string(), "fd00:1::3c1d:9e2f:7a6b:5c4d");
        assert_eq!(e[6].mac.to_string(), "aa:bb:cc:dd:ee:01");
        assert_eq!(e[7].iface, "vlan01");
        assert!(!e[8].routable(), "multicast");
        assert!(parse_ndp("").is_empty());
        assert!(parse_ndp("garbage line\n").is_empty());
    }

    #[test]
    fn maps_devices_to_protected_networks() {
        let cfg = GuestdConfig::default();
        let map = device_networks(&cfg, Some(CONFIG_XML));
        let e = parse_ndp(NDP_FREEBSD15);
        assert_eq!(map.network_of(&e[5]).as_deref(), Some("LAN"));
        assert_eq!(map.network_of(&e[7]).as_deref(), Some("IOT"));
        assert_eq!(map.network_of(&e[3]), None, "WAN is not protected");
        assert_eq!(
            interface_devices(CONFIG_XML).expect("devs").get("opt9"),
            Some(&"vtnet2".to_owned())
        );
        assert!(interface_devices("<opnsense").is_err());
        assert!(interface_devices("<opnsense/>").expect("empty").is_empty());
        // Unreadable config.xml: subnet fallback of guestd.toml networks.
        let cfg = GuestdConfig {
            networks: vec![NetworkDef {
                name: "LAN".into(),
                interface: "lan".into(),
                subnets: vec!["fd00:1::/64".parse().expect("net")],
            }],
            ..GuestdConfig::default()
        };
        let map = device_networks(&cfg, Some("<opnsense"));
        assert_eq!(map.network_of(&e[5]).as_deref(), Some("LAN"));
        assert_eq!(map.network_of(&e[7]), None);
        // guestd.toml networks take their device from config.xml.
        let map = device_networks(&cfg, Some(CONFIG_XML));
        assert_eq!(map.network_of(&e[6]).as_deref(), Some("LAN"));
    }

    #[test]
    fn observes_new_changed_and_refreshed_neighbors() {
        let map = device_networks(&GuestdConfig::default(), Some(CONFIG_XML));
        let e = parse_ndp(NDP_FREEBSD15);
        let mut rep = BTreeMap::new();
        let refresh = Duration::from_secs(300);
        let (o, un) = observe(&mut rep, &e, &map, UtcTimestamp(1_000), refresh);
        assert_eq!(
            o.iter()
                .map(|x| (x.network.as_str(), x.address.to_string()))
                .collect::<Vec<_>>(),
            vec![
                ("LAN", "fd00:1::a8bb:ccff:fedd:ee01".to_owned()),
                ("LAN", "fd00:1::3c1d:9e2f:7a6b:5c4d".to_owned()),
                ("IOT", "fd00:20::1c2d:3e4f:5a6b:7c8d".to_owned()),
            ]
        );
        assert_eq!(un, 1, "the WAN router");
        assert!(o.iter().all(|x| x.seen_at == UtcTimestamp(1_000)));
        // Unchanged within the refresh interval: nothing.
        let (o, _) = observe(&mut rep, &e, &map, UtcTimestamp(200_000), refresh);
        assert!(o.is_empty());
        // MAC change: reported at once.
        let mut moved = e.clone();
        moved[5].mac = "aa:bb:cc:dd:ee:09".parse().expect("mac");
        let (o, _) = observe(&mut rep, &moved, &map, UtcTimestamp(250_000), refresh);
        assert_eq!(o.len(), 1);
        assert_eq!(o[0].mac.to_string(), "aa:bb:cc:dd:ee:09");
        // Refresh after 300 s for the others.
        let (o, _) = observe(&mut rep, &moved, &map, UtcTimestamp(301_000), refresh);
        assert_eq!(o.len(), 2);
        // Neighbors gone and back are new again.
        let (o, _) = observe(&mut rep, &moved[..5], &map, UtcTimestamp(302_000), refresh);
        assert!(o.is_empty());
        let (o, _) = observe(&mut rep, &moved, &map, UtcTimestamp(303_000), refresh);
        assert_eq!(o.len(), 3);
    }

    #[tokio::test]
    async fn watcher_logs_contract_observations() {
        let dir = tempfile::tempdir().expect("tmp");
        let xml = dir.path().join("config.xml");
        std::fs::write(&xml, CONFIG_XML).expect("w");
        let mut cfg = GuestdConfig::default();
        cfg.paths.config_xml = xml.clone();
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/usr/sbin/ndp", "-an"], CmdOutput::ok(NDP_FREEBSD15));
        let log = NdjsonLog::new(&dir.path().join("ndp.ndjson"));
        let clock = Arc::new(FakeClock::at(7));
        let mut w = NdpWatcher::new(Arc::new(cfg), runner.clone(), clock.clone(), log)
            .with_refresh(Duration::from_secs(60));
        assert_eq!(w.tick().await.expect("tick"), 3);
        assert_eq!(w.tick().await.expect("tick"), 0);
        clock.advance_secs(61);
        assert_eq!(w.tick().await.expect("tick"), 3);
        let text = std::fs::read_to_string(dir.path().join("ndp.ndjson")).expect("r");
        assert_eq!(text.lines().count(), 6);
        // The controller's parser accepts every line.
        for l in text.lines() {
            let o: NdpObservation = serde_json::from_str(l).expect("contract payload");
            assert!(o.network == "LAN" || o.network == "IOT");
        }
        // config.xml changes: the map is rebuilt (IOT renamed).
        std::fs::write(&xml, CONFIG_XML.replace("IOT", "Things")).expect("w");
        clock.advance_secs(61);
        assert_eq!(w.tick().await.expect("tick"), 3);
        let last = std::fs::read_to_string(dir.path().join("ndp.ndjson")).expect("r");
        assert!(last.lines().last().expect("l").contains("\"Things\""));
        runner.on(
            &["/usr/sbin/ndp", "-an"],
            CmdOutput::failed(1, "ndp: permission denied"),
        );
        assert!(w.tick().await.is_err());
        assert!(format!("{w:?}").contains("entries"));
    }

    #[tokio::test]
    async fn watcher_without_config_xml_uses_subnets() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut cfg = GuestdConfig::default();
        cfg.paths.config_xml = dir.path().join("none.xml");
        cfg.networks = vec![NetworkDef {
            name: "LAN".into(),
            interface: "lan".into(),
            subnets: vec!["fd00:1::/64".parse().expect("net")],
        }];
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/usr/sbin/ndp", "-an"], CmdOutput::ok(NDP_FREEBSD15));
        let log = NdjsonLog::new(&dir.path().join("ndp.ndjson"));
        let mut w = NdpWatcher::new(Arc::new(cfg), runner, Arc::new(FakeClock::at(7)), log);
        assert_eq!(w.tick().await.expect("tick"), 2);
    }
}
