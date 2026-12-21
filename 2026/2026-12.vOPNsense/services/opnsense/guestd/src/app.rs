//! Requirements: PRE-003, FAIL-001, LOG-003, CERT-004, CERT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4211de09-8b66-42de-87ff-53a6be3c1eeb
//!
//! Composition root of the guest agent: [`Guestd`] owns every service,
//! built from a [`GuestdConfig`] and the side-effect adapters in [`Deps`]
//! (real ones in production, fakes in tests). [`Guestd::startup`] restores
//! persisted state; [`Guestd::spawn_background`] starts the periodic tasks
//! (probe expiry, enrollment-page auto switch-off, NDP and lease watchers,
//! `actions.d` re-read).

use crate::aliases::PfTables;
use crate::apply::ConfigApplier;
use crate::cache_admission::CacheAdmissionControl;
use crate::cache_inventory::CacheInventory;
use crate::config::GuestdConfig;
use crate::configctl::{Allowlist, Configctl};
use crate::enroll_page::{EnrollPage, IfaceCheck, PageIsolation};
use crate::guest_files::GuestFiles;
use crate::health::HealthCollector;
use crate::leases::LeaseWatcher;
use crate::limits::IcapdFacade;
use crate::ndp::NdpWatcher;
use crate::payload_suricata::PayloadSuricata;
use crate::probe_arm::ProbeArming;
use crate::stream::NdjsonLog;
use crate::sys::{Clock, CommandRunner, HostOps, IcapdControl};
use crate::trust_store::TrustStore;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Side-effect adapters.
#[derive(Clone)]
pub struct Deps {
    /// Command execution.
    pub runner: Arc<dyn CommandRunner>,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// Host operations.
    pub host: Arc<dyn HostOps>,
    /// `vop-icapd` control socket.
    pub icapd: Arc<dyn IcapdControl>,
    /// Confined server of the enrollment page (production); `None`
    /// serves it in-process (tests, development).
    pub enroll_isolation: Option<Arc<dyn PageIsolation>>,
}

/// The guest agent.
pub struct Guestd {
    /// Configuration.
    pub cfg: Arc<GuestdConfig>,
    /// Adapters.
    pub deps: Deps,
    /// configctl executor.
    pub configctl: Arc<Configctl>,
    /// config.xml applier.
    pub applier: ConfigApplier,
    /// pf tables.
    pub tables: Arc<PfTables>,
    /// Probe arming.
    pub probe: ProbeArming,
    /// Health.
    pub health: HealthCollector,
    /// Cache inventory.
    pub cache: CacheInventory,
    /// icapd facade.
    pub icapd: IcapdFacade,
    /// Enrollment page.
    pub enroll: EnrollPage,
    /// Payload Suricata.
    pub payload: PayloadSuricata,
    /// Allowlisted guest file writes.
    pub files: GuestFiles,
    /// Cache admission push.
    pub admission: CacheAdmissionControl,
    /// Inspection CA trust store.
    pub trust: TrustStore,
    /// TLS origin of the enrollment probe (design 15.5 fallback).
    pub probe_origin: Arc<crate::probe_origin::ProbeOrigin>,
    /// Link-layer classification of enrolled clients (design 15.3).
    pub link_layer: Arc<crate::link_layer::LinkLayer>,
}

impl std::fmt::Debug for Guestd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guestd")
            .field("listen", &self.cfg.server.listen)
            .finish_non_exhaustive()
    }
}

impl Guestd {
    /// Builds every service. An unreadable `actions.d` leaves the allowlist
    /// empty, so every configctl action is refused (fail safe) until the
    /// periodic re-read succeeds.
    pub fn new(cfg: GuestdConfig, deps: Deps) -> Arc<Guestd> {
        let cfg = Arc::new(cfg);
        let allowlist = Allowlist::load_dir(&cfg.paths.actions_dir).unwrap_or_else(|e| {
            tracing::error!(error = %e, "cannot read configd actions; every configctl action is refused");
            Allowlist::default()
        });
        let squid_check = Arc::new(crate::squid_check::SquidEffectiveCheck::new(
            deps.runner.clone(),
            &cfg.bins.squid,
            &cfg.paths
                .files_root
                .join(vop_cache::admin::SQUID_CONF.trim_start_matches('/')),
            &cfg.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::SquidVopInclude),
            &cfg.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::SquidCacheInclude),
        ));
        // clamd's LogFile is the streamed `[logs] clamd`; the host adapter
        // prepares its directory and file for `User clamav`.
        let clamd_limits = Arc::new(
            crate::clamd_limits::ClamdLimitOverlay::new(
                deps.runner.clone(),
                &cfg.bins.clamconf,
                &cfg.bins.pgrep,
                crate::clamd_limits::OverlayPaths::for_config(&cfg),
            )
            .with_host(deps.host.clone()),
        );
        let ids_rules = Arc::new(
            crate::ids_rules::IdsRules::new(&cfg.ids, &cfg.paths.config_xml)
                .with_state_dir(&cfg.paths.state_dir),
        );
        let cicap_overlay = Arc::new(crate::cicap_overlay::CicapOverlay::new(
            deps.runner.clone(),
            Arc::new(crate::sys::icap_client::TcpIcapExchange),
            &cfg.bins.pgrep,
            crate::cicap_overlay::OverlayPaths::under(
                &cfg.paths.files_root,
                &cfg.paths
                    .guest_file(vop_contracts::guest::GuestFileTarget::IcapdConfig),
            ),
        ));
        let configctl = Arc::new(
            Configctl::new(
                deps.runner.clone(),
                &cfg.bins.configctl,
                &cfg.paths.actions_dir,
                allowlist,
            )
            .with_squid_swap_init(
                &cfg.bins.squid,
                &cfg.paths
                    .guest_file(vop_contracts::guest::GuestFileTarget::SquidCacheInclude),
            )
            .with_clamd_rc_probe(&cfg.bins.service)
            .with_squid_check(squid_check.clone())
            .with_clamd_limits(clamd_limits.clone())
            .with_cicap_overlay(cicap_overlay.clone())
            .with_ids_rules(ids_rules.clone()),
        );
        let applier = ConfigApplier::new(
            &cfg.paths.config_xml,
            &cfg.paths.backup_dir,
            cfg.paths.backup_keep,
            configctl.clone(),
            deps.clock.clone(),
        )
        .with_model_defaults(crate::apply::ModelDefaults::new(
            deps.runner.clone(),
            &cfg.bins.php,
            &cfg.paths.model_defaults,
        ));
        let tables = Arc::new(PfTables::new(
            deps.runner.clone(),
            &cfg.bins.pfctl,
            &cfg.paths.tables_dir(),
            &cfg.paths.acl_snapshot(),
            configctl.clone(),
            deps.host.clone(),
            deps.clock.clone(),
        ));
        let probe = ProbeArming::new(
            &cfg.paths.probe_arm(),
            tables.clone(),
            deps.host.clone(),
            deps.clock.clone(),
        );
        let link_layer = Arc::new(crate::link_layer::LinkLayer::new(
            deps.runner.clone(),
            &cfg.bins.pfctl,
            crate::link_layer::LinkLayerPaths::under(&cfg.paths.state_dir, &cfg.paths.files_root),
        ));
        let health = HealthCollector::new(
            cfg.clone(),
            deps.runner.clone(),
            deps.host.clone(),
            deps.clock.clone(),
        )
        .with_squid_check(squid_check)
        .with_clamd_limits(clamd_limits)
        .with_cicap_overlay(cicap_overlay)
        .with_ids_rules(ids_rules)
        .with_link_layer(link_layer.clone());
        let cache = CacheInventory::new(
            cfg.clone(),
            deps.runner.clone(),
            configctl.clone(),
            deps.host.clone(),
            deps.clock.clone(),
        );
        let icapd = IcapdFacade::new(deps.icapd.clone())
            .with_limits_timeout(Duration::from_secs(cfg.icapd.limits_probe_timeout_secs));
        let enroll = EnrollPage::new(
            &cfg.paths.enroll_www,
            &cfg.paths.enroll_state(),
            NdjsonLog::new(&cfg.paths.enroll_log()),
            deps.clock.clone(),
            cfg.server.listen,
        )
        .with_iface_check(IfaceCheck::new(deps.runner.clone(), &cfg.bins.ifconfig))
        .with_isolation(deps.enroll_isolation.clone());
        let payload = PayloadSuricata::new(
            deps.runner.clone(),
            &cfg.bins.service,
            &cfg.paths.payload_suricata_conf,
        );
        let files = GuestFiles::new(
            cfg.clone(),
            deps.runner.clone(),
            configctl.clone(),
            deps.host.clone(),
            deps.icapd.clone(),
        );
        let admission = CacheAdmissionControl::new(tables.clone(), &cfg.paths.admission_state());
        let trust = TrustStore::new(cfg.trust.clone());
        let probe_origin = Arc::new(crate::probe_origin::ProbeOrigin::new(
            deps.runner.clone(),
            &cfg.bins.openssl,
            &cfg.paths
                .files_root
                .join(crate::probe_origin::DIR.trim_start_matches('/')),
            &cfg.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::IcapdConfig),
            &cfg.paths.config_xml,
            cfg.server.listen.ip(),
            crate::probe_origin::PORT,
        ));
        Arc::new(Guestd {
            cfg,
            deps,
            configctl,
            applier,
            tables,
            probe,
            health,
            cache,
            icapd,
            enroll,
            payload,
            files,
            admission,
            trust,
            probe_origin,
            link_layer,
        })
    }

    /// Restores persisted tables, clears probe arms and restores the
    /// enrollment page. Failures are logged; the agent keeps serving.
    pub async fn startup(&self) {
        match self.tables.restore_persisted().await {
            Ok(t) => tracing::info!(tables = ?t, "persisted pf tables restored"),
            Err(e) => tracing::error!(error = %e, "restoring pf tables failed"),
        }
        self.link_layer.restore().await;
        if let Err(e) = self.probe.reset().await {
            tracing::error!(error = %e, "resetting probe arms failed");
        }
        match self.enroll.restore().await {
            Ok(s) => {
                tracing::info!(enabled = s.enabled, errors = ?s.errors, "enrollment page restored")
            }
            Err(e) => tracing::error!(error = %e, "restoring the enrollment page failed"),
        }
    }

    /// Starts the periodic tasks; they stop when `shutdown` becomes true.
    pub fn spawn_background(
        self: &Arc<Self>,
        shutdown: watch::Receiver<bool>,
    ) -> Vec<JoinHandle<()>> {
        let mut tasks = Vec::new();
        let every = |secs: u64| Duration::from_secs(secs.max(1));

        // Keep cache manager and disk I/O out of the heartbeat path.
        let g = self.clone();
        tasks.push(periodic(
            crate::cache_health::INTERVAL,
            shutdown.clone(),
            move || {
                let g = g.clone();
                async move { g.health.refresh_cache().await }
            },
        ));

        // Link-layer classification hooks (re-inserted after OPNsense
        // filter reloads) and anchor contents.
        let g = self.clone();
        tasks.push(periodic(
            crate::link_layer::TICK,
            shutdown.clone(),
            move || {
                let g = g.clone();
                async move { g.link_layer.tick().await }
            },
        ));

        let g = self.clone();
        tasks.push(periodic(every(5), shutdown.clone(), move || {
            let g = g.clone();
            async move {
                if let Err(e) = g.probe.expire_tick().await {
                    tracing::warn!(error = %e, "probe expiry failed");
                }
            }
        }));

        let g = self.clone();
        tasks.push(periodic(every(30), shutdown.clone(), move || {
            let g = g.clone();
            async move {
                if let Err(e) = g.enroll.tick().await {
                    tracing::warn!(error = %e, "enrollment page tick failed");
                }
            }
        }));

        // A ClamAV start deferred for a missing signature database runs
        // once freshclam installed it (fresh online guest); the approved
        // clamd limits are re-applied after template reloads; configured
        // bundle services (vop-icapd, payload Suricata) are enabled and
        // started. The first tick runs at start-up.
        let g = self.clone();
        tasks.push(periodic(every(60), shutdown.clone(), move || {
            let g = g.clone();
            async move {
                let _ = g.configctl.reconcile_clamav().await;
                let _ = g.configctl.reconcile_clamd_limits().await;
                let _ = g.configctl.reconcile_cicap_overlay().await;
                let _ = g.files.reconcile_bundle_services().await;
                let _ = g.configctl.reconcile_ids_rules().await;
            }
        }));

        // The probe origin follows the probe host, the material's validity
        // and the protected gateways (first tick at start-up).
        let g = self.clone();
        tasks.push(periodic(every(60), shutdown.clone(), move || {
            let g = g.clone();
            async move { g.probe_origin.tick().await }
        }));

        let g = self.clone();
        tasks.push(periodic(every(300), shutdown.clone(), move || {
            let g = g.clone();
            async move {
                if let Err(e) = g.configctl.reload_allowlist() {
                    tracing::warn!(error = %e, "re-reading configd actions failed");
                }
            }
        }));

        let ndp = Arc::new(tokio::sync::Mutex::new(NdpWatcher::new(
            self.cfg.clone(),
            self.deps.runner.clone(),
            self.deps.clock.clone(),
            NdjsonLog::new(&self.cfg.paths.ndp_log()),
        )));
        tasks.push(periodic(
            every(self.cfg.stream.watch_secs),
            shutdown.clone(),
            move || {
                let ndp = ndp.clone();
                async move {
                    if let Err(e) = ndp.lock().await.tick().await {
                        tracing::debug!(error = %e, "NDP watcher failed");
                    }
                }
            },
        ));

        let leases = Arc::new(std::sync::Mutex::new(LeaseWatcher::new(
            self.cfg.clone(),
            self.deps.clock.clone(),
            NdjsonLog::new(&self.cfg.paths.lease_log()),
        )));
        tasks.push(periodic(
            every(self.cfg.stream.watch_secs),
            shutdown,
            move || {
                let leases = leases.clone();
                async move {
                    let r = tokio::task::spawn_blocking(move || {
                        leases
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .tick()
                    })
                    .await;
                    if let Ok(Err(e)) = r {
                        tracing::debug!(error = %e, "lease watcher failed");
                    }
                }
            },
        ));
        tasks
    }
}

/// Resolves once `shutdown` is true or its sender is gone.
pub async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

/// Runs `f` every `interval` until `shutdown` becomes true.
pub fn periodic<F, Fut>(
    interval: Duration,
    mut shutdown: watch::Receiver<bool>,
    f: F,
) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => f().await,
                () = stopped(&mut shutdown) => break,
            }
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sys::fake::{FakeClock, FakeHost, FakeIcapd, FakeRunner};
    use std::path::Path;

    /// Test environment rooted in a temporary directory.
    pub(crate) struct TestEnv {
        pub dir: tempfile::TempDir,
        pub runner: Arc<FakeRunner>,
        pub clock: Arc<FakeClock>,
        pub host: Arc<FakeHost>,
        pub icapd: Arc<FakeIcapd>,
        pub g: Arc<Guestd>,
    }

    pub(crate) fn test_config(root: &Path) -> GuestdConfig {
        let mut c = GuestdConfig::default();
        c.server.listen = "127.0.0.1:0".parse().expect("addr");
        let p = &mut c.paths;
        p.config_xml = root.join("conf/config.xml");
        p.backup_dir = root.join("conf/backup");
        p.actions_dir = root.join("actions.d");
        p.state_dir = root.join("db");
        p.run_dir = root.join("run");
        p.log_dir = root.join("log");
        p.enroll_www = root.join("www/enroll");
        p.icapd_control = root.join("run/icapd.sock");
        p.squid_cache_dir = root.join("squid/cache");
        p.payload_suricata_conf = root.join("etc/suricata-payload.yaml");
        p.files_root = root.join("files");
        let l = &mut c.logs;
        for (f, n) in [
            (&mut l.eve_network, "eve.json"),
            (&mut l.eve_payload, "payload-eve.json"),
            (&mut l.filterlog, "filter.log"),
            (&mut l.squid_access, "access.log"),
            (&mut l.squid_store, "store.log"),
            (&mut l.squid_cache, "cache.log"),
            (&mut l.icapd_events, "icapd.ndjson"),
            (&mut l.clamd, "clamd.log"),
        ] {
            *f = root.join("var").join(n);
        }
        c.dhcp.dnsmasq_leases = root.join("var/dnsmasq.leases");
        c.dhcp.dhclient_dir = root.join("var");
        c.dhcp.dhcp6c_duid = root.join("var/dhcp6c_duid");
        c.health.mounts = vec!["/".into()];
        c.ids.rules_dir = root.join("suricata/rules");
        c.ids.version_file = root.join("suricata/rules/version.txt");
        c.clamav.db_dir = root.join("clamav");
        c.trust.squid_ca_files = vec![root.join("squid/ssl/ca.pem")];
        c.stream.poll_ms = 10;
        c.stream.heartbeat_secs = 1;
        c.stream.watch_secs = 1;
        c
    }

    pub(crate) fn env() -> TestEnv {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path();
        for d in ["conf", "actions.d", "var"] {
            std::fs::create_dir_all(root.join(d)).expect("mk");
        }
        std::fs::write(
            root.join("conf/config.xml"),
            include_str!("testdata/config.xml"),
        )
        .expect("w");
        std::fs::write(
            root.join("actions.d/actions_filter.conf"),
            "[reload]\ntype:script\n[refresh_aliases]\ntype:script\n",
        )
        .expect("w");
        std::fs::write(
            root.join("actions.d/actions_unbound.conf"),
            "[restart]\ntype:script\n",
        )
        .expect("w");
        std::fs::write(
            root.join("actions.d/actions_proxy.conf"),
            "[stop]\n[start]\n[reconfigure]\n",
        )
        .expect("w");
        std::fs::write(
            root.join("actions.d/actions_dnsmasq.conf"),
            "[stop]\n[start]\n",
        )
        .expect("w");
        let runner = Arc::new(FakeRunner::new());
        let clock = Arc::new(FakeClock::at(1_765_600_000_000));
        let host = Arc::new(FakeHost::default());
        host.set_disk("/", 100, 10);
        let icapd = Arc::new(FakeIcapd::default());
        let deps = Deps {
            runner: runner.clone(),
            clock: clock.clone(),
            host: host.clone(),
            icapd: icapd.clone(),
            enroll_isolation: None,
        };
        let g = Guestd::new(test_config(root), deps);
        TestEnv {
            dir,
            runner,
            clock,
            host,
            icapd,
            g,
        }
    }

    #[tokio::test]
    async fn startup_and_background_tasks() {
        let e = env();
        e.runner.on(&["/sbin/pfctl"], crate::sys::CmdOutput::ok(""));
        e.runner
            .on(&["/usr/sbin/ndp", "-an"], crate::sys::CmdOutput::ok(""));
        std::fs::create_dir_all(e.dir.path().join("db/tables")).expect("mk");
        std::fs::write(
            e.dir.path().join("db/tables/vop_enrolled4.json"),
            r#"["192.168.1.10/32"]"#,
        )
        .expect("w");
        e.g.startup().await;
        assert!(e.dir.path().join("run/acl-tables.json").exists());
        assert!(e.dir.path().join("run/probe-arm.json").exists());
        let (tx, rx) = watch::channel(false);
        let tasks = e.g.spawn_background(rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(true).expect("stop");
        for t in tasks {
            t.await.expect("join");
        }
        assert!(
            e.runner
                .call_lines()
                .iter()
                .any(|l| l == "/usr/sbin/ndp -an")
        );
        assert!(format!("{:?}", e.g).contains("listen"));
        let _ = (&e.clock, &e.host, &e.icapd);
    }

    #[tokio::test]
    async fn unreadable_actions_refuse_everything() {
        let dir = tempfile::tempdir().expect("tmp");
        let deps = Deps {
            runner: Arc::new(FakeRunner::new()),
            clock: Arc::new(FakeClock::at(0)),
            host: Arc::new(FakeHost::default()),
            icapd: Arc::new(FakeIcapd::default()),
            enroll_isolation: None,
        };
        let g = Guestd::new(test_config(dir.path()), deps);
        assert!(
            g.configctl
                .check(&vop_contracts::guest::ConfigctlAction::new(
                    "filter",
                    "reload",
                    &[]
                ))
                .is_err()
        );
        // Startup tolerates missing state everywhere.
        g.startup().await;
    }
}
