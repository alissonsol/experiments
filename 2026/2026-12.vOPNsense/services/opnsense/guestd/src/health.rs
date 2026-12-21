//! Requirements: FAIL-001, FAIL-002, MON-001, PRE-004, SEC-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b19fec-3192-4460-aa51-dc42a48bf20f
//!
//! `GET /v1/health` (design 11.5, 13.1): service state of Squid, c-icap,
//! clamd, freshclam, both Suricata instances, `vop-icapd`, Unbound, the
//! DHCP backend and pf; pf state count; interface carriers; disk use; and
//! the bundle, FreeBSD and OPNsense versions. The controller polls it every
//! second with a 1 s timeout, so every probe runs concurrently with a short
//! timeout and a failed probe reports the service as not running with the
//! reason instead of failing the whole response.
//!
//! Probes: `pgrep -x <process>` (or `pgrep -F <pidfile>` for the two
//! Suricata instances, which share a process name), `pfctl -s info`,
//! `ifconfig <if>`, `statvfs`, `freebsd-version -u`, `opnsense-version -v`.

use crate::config::GuestdConfig;
use crate::sys::{Clock, Cmd, CmdOutput, CommandRunner, HostOps};
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::guest::{GuestHealth, GuestServiceName, IfaceCarrier, ServiceHealth};

/// Per-probe timeout (the whole response must fit in the 1 s heartbeat).
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(700);
/// pid file of the network Suricata (OPNsense).
pub const SURICATA_NETWORK_PID: &str = "/var/run/suricata.pid";
/// pid file of the payload Suricata (`vop_payload_suricata`).
pub const SURICATA_PAYLOAD_PID: &str = "/var/run/vop_payload_suricata.pid";
/// OPNsense core version file read by `opnsense-version` (below
/// `paths.files_root`).
pub const OPNSENSE_CORE_VERSION_FILE: &str = "usr/local/opnsense/version/core";
/// Version cache lifetime when the core version file cannot be read.
pub const VERSION_TTL: Duration = Duration::from_secs(300);

/// Cached `(freebsd, opnsense)` versions with the version file stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionCache {
    stamp: Option<(std::time::SystemTime, u64)>,
    at: vop_domain::units::UtcTimestamp,
    versions: (String, String),
}

/// True for a plausible FreeBSD interface name.
pub fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && !s.starts_with('.')
}

/// `pfctl -s info`: (enabled, current state entries).
pub fn parse_pf_info(text: &str) -> (bool, u64) {
    let enabled = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Status:"))
        .is_some_and(|s| s.trim_start().starts_with("Enabled"));
    let states = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("current entries"))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    (enabled, states)
}

/// Parses the media line speed, e.g. `(10Gbase-T <full-duplex>)` → 10000.
pub fn parse_media_speed(media: &str) -> Option<u32> {
    let inner = media.split('(').nth(1)?;
    let token = inner.split([' ', ')', '<']).next()?;
    let lower = token.to_ascii_lowercase();
    let base = lower.find("base")?;
    let num = &lower[..base];
    let (digits, giga) = match num.strip_suffix('g') {
        Some(d) => (d, true),
        None => (num, false),
    };
    let n: u32 = digits.parse().ok()?;
    Some(if giga { n.saturating_mul(1000) } else { n })
}

/// Parses `ifconfig` output (one or several interfaces).
pub fn parse_ifconfig(text: &str) -> Vec<IfaceCarrier> {
    let mut out: Vec<IfaceCarrier> = Vec::new();
    for line in text.lines() {
        if !line.starts_with(['\t', ' ']) {
            if let Some((name, _)) = line.split_once(": flags=") {
                out.push(IfaceCarrier {
                    name: name.to_owned(),
                    carrier: false,
                    speed_mbps: None,
                });
            }
            continue;
        }
        let Some(cur) = out.last_mut() else { continue };
        let l = line.trim();
        if let Some(s) = l.strip_prefix("status:") {
            cur.carrier = s.trim() == "active";
        } else if let Some(m) = l.strip_prefix("media:") {
            cur.speed_mbps = parse_media_speed(m);
        }
    }
    out
}

/// Health collector.
pub struct HealthCollector {
    cfg: Arc<GuestdConfig>,
    runner: Arc<dyn CommandRunner>,
    host: Arc<dyn HostOps>,
    clock: Arc<dyn Clock>,
    versions: tokio::sync::Mutex<Option<VersionCache>>,
    cache: crate::cache_health::CacheHealth,
    ids_rules: Option<Arc<crate::ids_rules::IdsRules>>,
    squid_check: Option<Arc<crate::squid_check::SquidEffectiveCheck>>,
    clamd_limits: Option<Arc<crate::clamd_limits::ClamdLimitOverlay>>,
    cicap_overlay: Option<Arc<crate::cicap_overlay::CicapOverlay>>,
    link_layer: Option<Arc<crate::link_layer::LinkLayer>>,
}

impl std::fmt::Debug for HealthCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthCollector").finish_non_exhaustive()
    }
}

/// How a service is probed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// `pgrep -x <name>`.
    Process(String),
    /// `pgrep -F <pidfile> <name>`.
    PidFile(String, String),
}

/// The probe table for the configured DHCP backend.
pub fn probes(cfg: &GuestdConfig) -> Vec<(GuestServiceName, Probe)> {
    let p = |s: &str| Probe::Process(s.to_owned());
    vec![
        (GuestServiceName::Squid, p("squid")),
        (GuestServiceName::CIcap, p("c-icap")),
        (GuestServiceName::Clamd, p("clamd")),
        (GuestServiceName::Freshclam, p("freshclam")),
        (
            GuestServiceName::SuricataNetwork,
            Probe::PidFile(SURICATA_NETWORK_PID.into(), "suricata".into()),
        ),
        (
            GuestServiceName::SuricataPayload,
            Probe::PidFile(SURICATA_PAYLOAD_PID.into(), "suricata".into()),
        ),
        (GuestServiceName::Icapd, p("vop-icapd")),
        (GuestServiceName::Unbound, p("unbound")),
        (GuestServiceName::Dhcp, p(cfg.dhcp.backend.process())),
    ]
}

impl HealthCollector {
    /// Creates the collector.
    pub fn new(
        cfg: Arc<GuestdConfig>,
        runner: Arc<dyn CommandRunner>,
        host: Arc<dyn HostOps>,
        clock: Arc<dyn Clock>,
    ) -> HealthCollector {
        HealthCollector {
            cfg,
            runner,
            host,
            clock,
            versions: tokio::sync::Mutex::new(None),
            cache: crate::cache_health::CacheHealth::default(),
            ids_rules: None,
            squid_check: None,
            clamd_limits: None,
            cicap_overlay: None,
            link_layer: None,
        }
    }

    /// Reports a link-layer classification fault ([`crate::link_layer`])
    /// in the pf entry's detail. pf itself keeps running (the guest is not
    /// failed); the controller alarms on its own check of the same state.
    pub fn with_link_layer(mut self, ll: Arc<crate::link_layer::LinkLayer>) -> HealthCollector {
        self.link_layer = Some(ll);
        self
    }

    /// Reports an empty or stub network rule set ([`crate::ids_rules`])
    /// as the network Suricata not running (fail closed).
    pub fn with_ids_rules(mut self, rules: Arc<crate::ids_rules::IdsRules>) -> HealthCollector {
        self.ids_rules = Some(rules);
        self
    }

    /// Reports a clamd limit fault ([`crate::clamd_limits`]) as clamd not
    /// running: a clamd on its default limits (no `AlertExceedsMax`) could
    /// report a limit hit as clean (AV-001, AV-002; fail closed).
    pub fn with_clamd_limits(
        mut self,
        overlay: Arc<crate::clamd_limits::ClamdLimitOverlay>,
    ) -> HealthCollector {
        self.clamd_limits = Some(overlay);
        self
    }

    /// Reports a c-icap configuration fault ([`crate::cicap_overlay`]) as
    /// c-icap not running: a c-icap without the vOPNsense configuration
    /// scans only some file types, without streaming, and shows the stock
    /// page (AV-001, AV-003; fail closed).
    pub fn with_cicap_overlay(
        mut self,
        overlay: Arc<crate::cicap_overlay::CicapOverlay>,
    ) -> HealthCollector {
        self.cicap_overlay = Some(overlay);
        self
    }

    /// Reports a Squid configuration fault of the last effective
    /// configuration check ([`crate::squid_check`]) as Squid not running:
    /// a Squid whose effective configuration conflicts with the vOPNsense
    /// includes does not inspect as configured (fail closed).
    pub fn with_squid_check(
        mut self,
        check: Arc<crate::squid_check::SquidEffectiveCheck>,
    ) -> HealthCollector {
        self.squid_check = Some(check);
        self
    }

    async fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String> {
        let cmd = Cmd::new(program, args)
            .map_err(|e| e.to_string())?
            .with_timeout(PROBE_TIMEOUT);
        self.runner.run(&cmd).await.map_err(|e| e.to_string())
    }

    async fn probe(&self, name: GuestServiceName, probe: &Probe) -> ServiceHealth {
        const PGREP_NO_PIDFILE: &str = "Cannot open pidfile";
        let pgrep = self.cfg.bins.pgrep.as_str();
        let res = match probe {
            Probe::Process(p) => self.run(pgrep, &["-x", p]).await,
            Probe::PidFile(f, p) => self.run(pgrep, &["-F", f, p]).await,
        };
        match res {
            Ok(o) if o.success() => {
                let pids: Vec<&str> = o.stdout.split_whitespace().collect();
                ServiceHealth {
                    name,
                    running: true,
                    detail: format!("pid {}", pids.join(",")),
                }
            }
            Ok(o) if o.status == Some(1) => ServiceHealth {
                name,
                running: false,
                detail: "not running".into(),
            },
            // FreeBSD pgrep fails with "Cannot open pidfile" (exit status 3,
            // STATUS_ERROR) when the pidfile is absent (live 26.7 guest
            // before Suricata runs): the service is down, the probe worked.
            Ok(o)
                if matches!(probe, Probe::PidFile(..))
                    && o.status.is_some_and(|c| c >= 2)
                    && o.stderr.contains(PGREP_NO_PIDFILE) =>
            {
                ServiceHealth {
                    name,
                    running: false,
                    detail: "not running (no pidfile)".into(),
                }
            }
            Ok(o) => ServiceHealth {
                name,
                running: false,
                detail: format!("probe failed: {}", o.detail()),
            },
            Err(e) => ServiceHealth {
                name,
                running: false,
                detail: format!("probe failed: {e}"),
            },
        }
    }

    async fn version_of(&self, program: &str, args: &[&str]) -> String {
        match self.run(program, args).await {
            Ok(o) if o.success() => o.stdout.trim().to_owned(),
            _ => String::new(),
        }
    }

    async fn versions(&self) -> (String, String) {
        let file = self.cfg.paths.files_root.join(OPNSENSE_CORE_VERSION_FILE);
        let stamp = tokio::fs::metadata(&file)
            .await
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        let now = self.clock.now();
        let ttl = i64::try_from(VERSION_TTL.as_millis()).unwrap_or(i64::MAX);
        let mut cache = self.versions.lock().await;
        if let Some(c) = cache.as_ref() {
            let fresh = match (&c.stamp, &stamp) {
                (Some(a), Some(b)) => a == b,
                (None, None) => now.millis_since(c.at) < ttl,
                _ => false,
            };
            if fresh {
                return c.versions.clone();
            }
        }
        let fb = self
            .version_of(&self.cfg.bins.freebsd_version, &["-u"])
            .await;
        let opn = self
            .version_of(&self.cfg.bins.opnsense_version, &["-v"])
            .await;
        if !fb.is_empty() && !opn.is_empty() {
            *cache = Some(VersionCache {
                stamp,
                at: now,
                versions: (fb.clone(), opn.clone()),
            });
        }
        (fb, opn)
    }

    /// Applies the network rule set check to the network Suricata entry.
    async fn check_ids_rules(&self, services: &mut [ServiceHealth]) {
        let Some(rules) = self.ids_rules.clone() else {
            return;
        };
        let Some(net) = services
            .iter_mut()
            .find(|s| s.name == GuestServiceName::SuricataNetwork && s.running)
        else {
            return;
        };
        let state = tokio::task::spawn_blocking(move || rules.state()).await;
        match state {
            Ok(Ok(s)) => match s.fault() {
                Some(fault) => {
                    net.detail = format!("{}; {fault}", net.detail);
                    net.running = false;
                }
                None => net.detail = format!("{}; {}", net.detail, s.summary()),
            },
            Ok(Err(e)) => {
                net.detail = format!("{}; network IDS rule set unreadable: {e}", net.detail);
                net.running = false;
            }
            Err(e) => {
                net.detail = format!("{}; network IDS rule set check failed: {e}", net.detail);
                net.running = false;
            }
        }
    }

    async fn interfaces(&self) -> Vec<IfaceCarrier> {
        let ifs: Vec<&str> = self
            .cfg
            .health
            .interfaces
            .iter()
            .map(String::as_str)
            .filter(|i| valid_ifname(i))
            .collect();
        let futs = ifs.iter().map(|i| async move {
            match self.run(&self.cfg.bins.ifconfig, &[i]).await {
                Ok(o) if o.success() => {
                    parse_ifconfig(&o.stdout)
                        .into_iter()
                        .next()
                        .unwrap_or(IfaceCarrier {
                            name: (*i).to_owned(),
                            carrier: false,
                            speed_mbps: None,
                        })
                }
                _ => IfaceCarrier {
                    name: (*i).to_owned(),
                    carrier: false,
                    speed_mbps: None,
                },
            }
        });
        futures::future::join_all(futs).await
    }

    /// Refresh the independent storage check on a background task.
    pub(crate) async fn refresh_cache(&self) {
        self.cache.refresh(&self.cfg, self.runner.as_ref()).await;
    }

    /// Collects the health report.
    pub async fn collect(&self) -> GuestHealth {
        let table = probes(&self.cfg);
        let services_f = futures::future::join_all(table.iter().map(|(n, p)| self.probe(*n, p)));
        let pf_f = self.run(&self.cfg.bins.pfctl, &["-s", "info"]);
        let (mut services, pf, interfaces, versions) =
            tokio::join!(services_f, pf_f, self.interfaces(), self.versions());
        let (pf_enabled, pf_states, pf_detail) = match pf {
            Ok(o) if o.success() => {
                let (e, s) = parse_pf_info(&o.stdout);
                (
                    e,
                    s,
                    if e {
                        "enabled".to_owned()
                    } else {
                        "disabled".to_owned()
                    },
                )
            }
            Ok(o) => (false, 0, format!("pfctl failed: {}", o.detail())),
            Err(e) => (false, 0, format!("pfctl failed: {e}")),
        };
        self.check_ids_rules(&mut services).await;
        if let Some(fault) = self.clamd_limits.as_ref().and_then(|c| c.fault())
            && let Some(clamd) = services
                .iter_mut()
                .find(|s| s.name == GuestServiceName::Clamd)
        {
            clamd.detail = format!("{}; {fault}", clamd.detail);
            clamd.running = false;
        }
        if let Some(overlay) = self.cicap_overlay.as_ref()
            && let Some(cicap) = services
                .iter_mut()
                .find(|s| s.name == GuestServiceName::CIcap)
        {
            // A recorded fault, or a running c-icap whose pid has not
            // passed the self-check (restarted outside guestd): down.
            let fault = overlay
                .fault()
                .or_else(|| cicap.running.then(|| overlay.unverified_now()).flatten());
            if let Some(fault) = fault {
                cicap.detail = format!("{}; {fault}", cicap.detail);
                cicap.running = false;
            } else if cicap.running
                && let Some(verified) = overlay.verified_detail()
            {
                cicap.detail = format!("{}; {verified}", cicap.detail);
            }
        }
        if let Some(fault) = self.squid_check.as_ref().and_then(|c| c.fault())
            && let Some(squid) = services
                .iter_mut()
                .find(|s| s.name == GuestServiceName::Squid)
        {
            squid.detail = format!("{}; {fault}", squid.detail);
            squid.running = false;
        }
        let pf_detail = match self.link_layer.as_ref().and_then(|l| l.fault()) {
            Some(fault) => format!("{pf_detail}; {fault}"),
            None => pf_detail,
        };
        services.push(ServiceHealth {
            name: GuestServiceName::Pf,
            running: pf_enabled,
            detail: pf_detail,
        });
        let squid = services
            .iter()
            .any(|s| s.name == GuestServiceName::Squid && s.running);
        services.push(self.cache.report(squid));
        let disks = self
            .cfg
            .health
            .mounts
            .iter()
            .filter_map(|m| match self.host.disk_use(m) {
                Ok(d) => Some(d),
                Err(e) => {
                    tracing::debug!(mount = %m.display(), error = %e, "disk use unavailable");
                    None
                }
            })
            .collect();
        GuestHealth {
            collected_at: self.clock.now(),
            services,
            pf_enabled,
            pf_states,
            interfaces,
            disks,
            bundle_version: self.cfg.bundle_version.clone(),
            freebsd_version: versions.0,
            opnsense_version: versions.1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::fake::{FakeClock, FakeHost, FakeReply, FakeRunner};
    use std::path::Path;
    use vop_domain::units::Bytes;

    const PF_INFO: &str = "Status: Enabled for 0 days 01:02:03           Debug: Urgent\n\nState Table                          Total             Rate\n  current entries                      123               \n  searches                         1234567          100.0/s\n";
    const IFCONFIG: &str = "vtnet0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tdescription: WAN (wan)\n\tether 52:54:00:12:34:56\n\tmedia: Ethernet autoselect (10Gbase-T <full-duplex>)\n\tstatus: active\nvtnet1: flags=8843<UP> metric 0 mtu 1500\n\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: no carrier\nlo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n";

    #[test]
    fn parsers() {
        assert_eq!(parse_pf_info(PF_INFO), (true, 123));
        assert_eq!(parse_pf_info("Status: Disabled\n"), (false, 0));
        let i = parse_ifconfig(IFCONFIG);
        assert_eq!(i.len(), 3);
        assert_eq!(
            i[0],
            IfaceCarrier {
                name: "vtnet0".into(),
                carrier: true,
                speed_mbps: Some(10_000)
            }
        );
        assert_eq!(
            i[1],
            IfaceCarrier {
                name: "vtnet1".into(),
                carrier: false,
                speed_mbps: Some(1000)
            }
        );
        assert_eq!(i[2].speed_mbps, None);
        assert_eq!(
            parse_media_speed(" Ethernet autoselect (100baseTX <full-duplex>)"),
            Some(100)
        );
        assert_eq!(
            parse_media_speed(" Ethernet autoselect (2500Base-T)"),
            Some(2500)
        );
        assert_eq!(parse_media_speed(" Ethernet autoselect"), None);
        assert_eq!(parse_media_speed(" (none)"), None);
        assert!(
            valid_ifname("vtnet1_vlan20")
                && !valid_ifname("a;b")
                && !valid_ifname("")
                && !valid_ifname(".x")
        );
    }

    #[tokio::test]
    async fn collects_report() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/bin/pgrep"], CmdOutput::ok("42\n43\n"));
        runner.on(&["/bin/pgrep", "-x", "clamd"], CmdOutput::failed(1, ""));
        runner.on(
            &["/bin/pgrep", "-x", "freshclam"],
            CmdOutput::failed(2, "pgrep: bad"),
        );
        runner.on_seq(
            &["/bin/pgrep", "-F", SURICATA_PAYLOAD_PID],
            vec![FakeReply::Timeout],
        );
        runner.on(&["/sbin/pfctl", "-s", "info"], CmdOutput::ok(PF_INFO));
        let no_pidfile = |runner: &FakeRunner| {
            runner.on(
                &["/bin/pgrep", "-F", SURICATA_PAYLOAD_PID],
                CmdOutput::failed(3, &format!("pgrep: Cannot open pidfile `{SURICATA_PAYLOAD_PID}': No such file or directory")),
            );
        };
        runner.on(
            &["/sbin/ifconfig", "vtnet0"],
            CmdOutput::ok(&IFCONFIG[..IFCONFIG.find("vtnet1:").expect("x")]),
        );
        runner.on(&["/sbin/ifconfig", "vtnet1"], CmdOutput::ok(""));
        runner.on(
            &["/sbin/ifconfig", "vtnet2"],
            CmdOutput::failed(1, "does not exist"),
        );
        runner.on(
            &["/bin/freebsd-version", "-u"],
            CmdOutput::ok("15.0-RELEASE-p2\n"),
        );
        runner.on(
            &["/usr/local/sbin/opnsense-version", "-v"],
            CmdOutput::ok("26.7\n"),
        );
        let host = Arc::new(FakeHost::default());
        host.set_disk("/", 40 * Bytes::GIB, 3 * Bytes::GIB);
        let h = HealthCollector::new(
            Arc::new(GuestdConfig::default()),
            runner.clone(),
            host,
            Arc::new(FakeClock::at(9)),
        );
        let r = h.collect().await;
        assert_eq!(r.services.len(), 11);
        assert!(r.is_running(GuestServiceName::Squid));
        assert_eq!(r.services[0].detail, "pid 42,43");
        assert_eq!(
            r.down_services(),
            vec![
                GuestServiceName::Clamd,
                GuestServiceName::Freshclam,
                GuestServiceName::SuricataPayload,
                GuestServiceName::SquidCache,
            ]
        );
        assert!(
            r.services
                .iter()
                .any(|s| s.detail.starts_with("probe failed"))
        );
        assert!(r.pf_enabled && r.pf_states == 123 && r.is_running(GuestServiceName::Pf));
        assert_eq!(r.interfaces.len(), 3);
        assert!(r.interfaces[0].carrier);
        assert!(!r.interfaces[1].carrier && !r.interfaces[2].carrier);
        assert_eq!(r.disks.len(), 1, "the cache mount is missing in the fake");
        assert_eq!(r.freebsd_version, "15.0-RELEASE-p2");
        assert_eq!(r.opnsense_version, "26.7");
        assert_eq!(r.collected_at.as_millis(), 9);
        // Versions are cached.
        runner.clear_calls();
        let _ = h.collect().await;
        assert!(!runner.call_lines().iter().any(|l| l.contains("version")));
        // A missing pidfile is "not running", not a probe failure.
        no_pidfile(&runner);
        let r = h.collect().await;
        let payload = r
            .services
            .iter()
            .find(|s| s.name == GuestServiceName::SuricataPayload)
            .expect("payload");
        assert_eq!(
            (payload.running, payload.detail.as_str()),
            (false, "not running (no pidfile)")
        );
        // pfctl failure.
        runner.on(
            &["/sbin/pfctl", "-s", "info"],
            CmdOutput::failed(1, "pfctl: /dev/pf: Permission denied"),
        );
        let r = h.collect().await;
        assert!(!r.pf_enabled && !r.is_running(GuestServiceName::Pf));
        runner.on_seq(&["/sbin/pfctl", "-s", "info"], vec![FakeReply::Timeout]);
        assert!(
            h.collect()
                .await
                .services
                .iter()
                .find(|s| s.name == GuestServiceName::Pf)
                .is_some_and(|s| s.detail.contains("timed out"))
        );
        assert!(format!("{h:?}").contains("HealthCollector"));
    }

    /// A Squid configuration fault reports Squid as not running.
    #[tokio::test]
    async fn a_squid_configuration_fault_reports_squid_down() {
        let dir = tempfile::tempdir().expect("tmp");
        let include = dir.path().join("50-vopnsense.conf");
        std::fs::write(&include, "http_port 127.0.0.1:3127\n").expect("w");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/bin/pgrep"], CmdOutput::ok("42\n"));
        runner.on(&["/usr/local/sbin/squid", "-k", "parse"], CmdOutput::ok(""));
        let check = Arc::new(crate::squid_check::SquidEffectiveCheck::new(
            runner.clone(),
            "/usr/local/sbin/squid",
            Path::new("/usr/local/etc/squid/squid.conf"),
            &include,
            &dir.path().join("vop_cache.conf"),
        ));
        let h = HealthCollector::new(
            Arc::new(GuestdConfig::default()),
            runner.clone(),
            Arc::new(FakeHost::default()),
            Arc::new(FakeClock::at(9)),
        )
        .with_squid_check(check.clone());
        assert!(h.collect().await.is_running(GuestServiceName::Squid));
        assert!(check.run().await.is_err());
        let r = h.collect().await;
        assert!(!r.is_running(GuestServiceName::Squid));
        let squid = &r.services[0];
        assert!(
            squid
                .detail
                .starts_with("pid 42; squid configuration fault: "),
            "{}",
            squid.detail
        );
    }

    /// A clamd limit fault reports clamd as not running (fail closed).
    #[tokio::test]
    async fn a_clamd_limit_fault_reports_clamd_down() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/bin/pgrep"], CmdOutput::ok("42\n"));
        let overlay = Arc::new(crate::clamd_limits::ClamdLimitOverlay::new(
            runner.clone(),
            "/usr/local/bin/clamconf",
            "/bin/pgrep",
            crate::clamd_limits::OverlayPaths::under(dir.path(), &dir.path().join("icapd.toml")),
        ));
        let h = HealthCollector::new(
            Arc::new(GuestdConfig::default()),
            runner.clone(),
            Arc::new(FakeHost::default()),
            Arc::new(FakeClock::at(9)),
        )
        .with_clamd_limits(overlay.clone());
        assert!(h.collect().await.is_running(GuestServiceName::Clamd));
        overlay.set_fault(Some("clamd limits not enforced: test".into()));
        let r = h.collect().await;
        assert!(!r.is_running(GuestServiceName::Clamd));
        let clamd = r
            .services
            .iter()
            .find(|s| s.name == GuestServiceName::Clamd)
            .expect("clamd");
        assert!(
            clamd.detail.ends_with("clamd limits not enforced: test"),
            "{}",
            clamd.detail
        );
    }

    /// A link-layer classification fault is reported on the pf entry; pf
    /// itself stays up (the guest has not failed).
    #[tokio::test]
    async fn a_link_layer_fault_is_reported_on_pf() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            &["/sbin/pfctl", "-s", "info"],
            CmdOutput::ok("Status: Enabled for 0 days\n  current entries 3\n"),
        );
        let ll = Arc::new(crate::link_layer::LinkLayer::new(
            runner.clone(),
            "/sbin/pfctl",
            crate::link_layer::LinkLayerPaths::under(dir.path(), dir.path()),
        ));
        let h = HealthCollector::new(
            Arc::new(GuestdConfig::default()),
            runner.clone(),
            Arc::new(FakeHost::default()),
            Arc::new(FakeClock::at(9)),
        )
        .with_link_layer(ll.clone());
        let pf = |r: &GuestHealth| {
            r.services
                .iter()
                .find(|s| s.name == GuestServiceName::Pf)
                .cloned()
                .expect("pf")
        };
        let r = h.collect().await;
        assert!(r.is_running(GuestServiceName::Pf));
        assert_eq!(pf(&r).detail, "enabled");
        ll.set_published(&vop_contracts::pfrules::ether::LinkLayerStatus {
            ether_rules: 2,
            tagged_rules: 4,
            detail: Some("the main ruleset lacks the link-layer hooks".into()),
            ..Default::default()
        });
        let r = h.collect().await;
        assert!(r.is_running(GuestServiceName::Pf));
        assert_eq!(
            pf(&r).detail,
            "enabled; link-layer classification of enrolled clients not effective: the main ruleset lacks the link-layer hooks"
        );
    }

    /// The OPNsense version is re-read after an in-place core update (the
    /// version file changes) and after the TTL without a version file.
    #[tokio::test]
    async fn versions_follow_core_updates() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut cfg = GuestdConfig::default();
        cfg.paths.files_root = dir.path().to_path_buf();
        let vfile = dir.path().join(OPNSENSE_CORE_VERSION_FILE);
        std::fs::create_dir_all(vfile.parent().expect("p")).expect("mk");
        std::fs::write(&vfile, "{\"product_version\": \"26.7\"}").expect("w");
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            &["/bin/freebsd-version", "-u"],
            CmdOutput::ok("15.1-RELEASE-p1\n"),
        );
        runner.on(
            &["/usr/local/sbin/opnsense-version", "-v"],
            CmdOutput::ok("26.7\n"),
        );
        let clock = Arc::new(FakeClock::at(9));
        let h = HealthCollector::new(
            Arc::new(cfg),
            runner.clone(),
            Arc::new(FakeHost::default()),
            clock.clone(),
        );
        assert_eq!(h.versions().await.1, "26.7");
        runner.on(
            &["/usr/local/sbin/opnsense-version", "-v"],
            CmdOutput::ok("26.7.11_1\n"),
        );
        // Unchanged version file: cached.
        assert_eq!(h.versions().await.1, "26.7");
        // The core update rewrites the version file.
        std::fs::write(&vfile, "{\"product_version\": \"26.7.11_1\"}").expect("w");
        let (fb, opn) = h.versions().await;
        assert_eq!(
            (fb.as_str(), opn.as_str()),
            ("15.1-RELEASE-p1", "26.7.11_1")
        );
        // The series stays derivable (`vop_opnsense::compat::lookup`).
        assert!(opn.starts_with("26.7."));
        // Without a version file: re-read after the TTL.
        std::fs::remove_file(&vfile).expect("rm");
        assert_eq!(h.versions().await.1, "26.7.11_1");
        runner.on(
            &["/usr/local/sbin/opnsense-version", "-v"],
            CmdOutput::ok("26.7.12\n"),
        );
        assert_eq!(h.versions().await.1, "26.7.11_1");
        clock.advance_secs(301);
        assert_eq!(h.versions().await.1, "26.7.12");
        // A failed probe is not cached.
        runner.on(
            &["/usr/local/sbin/opnsense-version", "-v"],
            CmdOutput::failed(1, "x"),
        );
        clock.advance_secs(301);
        assert_eq!(h.versions().await.1, "");
    }

    /// A running network Suricata with an empty or stub rule set is
    /// reported down; with rules its detail carries the count.
    #[tokio::test]
    async fn a_stub_network_rule_set_reports_suricata_down() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut cfg = GuestdConfig::default();
        cfg.ids.rules_dir = dir.path().join("opnsense.rules");
        cfg.ids.load_log = dir.path().join("suricata.log");
        let rules = Arc::new(crate::ids_rules::IdsRules::new(
            &cfg.ids,
            &dir.path().join("config.xml"),
        ));
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/bin/pgrep"], CmdOutput::ok("42\n"));
        let h = HealthCollector::new(
            Arc::new(cfg.clone()),
            runner.clone(),
            Arc::new(FakeHost::default()),
            Arc::new(FakeClock::at(9)),
        )
        .with_ids_rules(rules);
        let net = |r: &GuestHealth| {
            r.services
                .iter()
                .find(|s| s.name == GuestServiceName::SuricataNetwork)
                .cloned()
                .expect("net")
        };
        std::fs::create_dir_all(&cfg.ids.rules_dir).expect("mk");
        std::fs::write(
            cfg.ids
                .rules_dir
                .join(crate::ids_rules::OPNSENSE_USER_RULES),
            "",
        )
        .expect("w");
        let s = net(&h.collect().await);
        assert!(
            !s.running && s.detail.contains("rule set is empty"),
            "{s:?}"
        );
        std::fs::write(
            cfg.ids.rules_dir.join("emerging-scan.rules"),
            "alert tcp any any -> any any (sid:1;)\n",
        )
        .expect("w");
        let s = net(&h.collect().await);
        assert!(s.running, "{s:?}");
        assert_eq!(s.detail, "pid 42; 1 rules in 1 files");
        // Unreadable installed set: down.
        std::fs::remove_dir_all(&cfg.ids.rules_dir).expect("rm");
        std::fs::write(&cfg.ids.rules_dir, "file").expect("w");
        let s = net(&h.collect().await);
        assert!(!s.running && s.detail.contains("unreadable"), "{s:?}");
        // A stopped instance is left as it is.
        runner.on(
            &["/bin/pgrep", "-F", SURICATA_NETWORK_PID],
            CmdOutput::failed(1, ""),
        );
        let s = net(&h.collect().await);
        assert_eq!(s.detail, "not running");
    }
}
