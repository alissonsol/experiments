//! Requirements: QUAL-001, APP-003, PRE-003, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42042882-aab4-4463-a5cc-d4681587e4fe
//!
//! The real `vop-guestd` agent (library: `Guestd`, `server::router`,
//! `server::tls_config`, `server::serve_tls`) on `127.0.0.1` with its own
//! test doubles for commands, clock, host and icapd (`vop_guestd::sys::fake`)
//! and every path in a temporary directory. The TLS files are the
//! controller-provisioned management material ([`MtlsMaterial`]), so the
//! controller's production `GuestLink` can be checked against the real
//! agent's mTLS listener and routes.

use crate::guestd::MtlsMaterial;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use vop_guestd::sys::fake::{FakeClock, FakeHost, FakeIcapd, FakeRunner};
use vop_guestd::{Deps, Guestd, GuestdConfig};

/// A running real guest agent.
pub struct RealGuestd {
    /// Its address.
    pub addr: SocketAddr,
    /// Command runner double (scripted `pfctl`, ...).
    pub runner: Arc<FakeRunner>,
    /// The agent.
    pub guestd: Arc<Guestd>,
    /// Temporary directory with its files.
    pub dir: tempfile::TempDir,
    stop: tokio::sync::watch::Sender<bool>,
}

impl std::fmt::Debug for RealGuestd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealGuestd")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

fn config(root: &Path, m: &MtlsMaterial) -> std::io::Result<GuestdConfig> {
    let mut c = GuestdConfig::default();
    c.server.listen = SocketAddr::from(([127, 0, 0, 1], 0));
    let tls = root.join("mtls");
    std::fs::create_dir_all(&tls)?;
    std::fs::write(tls.join("ca.pem"), &m.ca_pem)?;
    std::fs::write(tls.join("server.pem"), &m.server_cert_pem)?;
    std::fs::write(tls.join("server.key"), &m.server_key_pem)?;
    c.server.ca_file = tls.join("ca.pem");
    c.server.cert_file = tls.join("server.pem");
    c.server.key_file = tls.join("server.key");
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
    for d in ["conf", "actions.d", "var", "db", "run", "log"] {
        std::fs::create_dir_all(root.join(d))?;
    }
    std::fs::write(
        root.join("actions.d/actions_filter.conf"),
        "[reload]\ntype:script\n[refresh_aliases]\ntype:script\n",
    )?;
    Ok(c)
}

impl RealGuestd {
    /// Starts the agent with `material` (server side) on an ephemeral
    /// loopback port.
    pub async fn start(material: &MtlsMaterial) -> Result<Self, String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let cfg = config(dir.path(), material).map_err(|e| e.to_string())?;
        let tls = vop_guestd::server::tls_config(
            &cfg.server.ca_file,
            &cfg.server.cert_file,
            &cfg.server.key_file,
        )
        .map_err(|e| e.to_string())?;
        let runner = Arc::new(FakeRunner::new());
        let host = Arc::new(FakeHost::default());
        host.set_disk("/", 100, 10);
        let deps = Deps {
            runner: runner.clone(),
            clock: Arc::new(FakeClock::at(1_797_000_000_000)),
            host,
            icapd: Arc::new(FakeIcapd::default()),
            enroll_isolation: None,
        };
        let guestd = Guestd::new(cfg, deps);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let (stop, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(vop_guestd::server::serve_tls(
            listener,
            tls,
            vop_guestd::server::router(guestd.clone()),
            rx,
        ));
        Ok(RealGuestd {
            addr,
            runner,
            guestd,
            dir,
            stop,
        })
    }
}

impl Drop for RealGuestd {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}
