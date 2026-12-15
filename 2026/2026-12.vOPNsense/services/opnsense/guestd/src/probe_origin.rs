//! Requirements: CERT-004, PRX-007, CERT-001, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426d7f74-9ecf-42fa-9398-7f1b069950ba
//!
//! Probe origin (design 15.5 **[FG-04]** fallback). On OPNsense 26.7
//! os-squid renders its own `ssl_bump` rules before the vOPNsense include
//! (`stare` at step 2, `bump` at step 3), so Squid connects to the probe's
//! original destination — the network's gateway address, port 443 —
//! before it bumps the client and before REQMOD reaches vop-icapd's probe
//! responder. Without a TLS server there the probe ended in
//! `ERR_CONNECT_FAIL` (live run). vop-guestd therefore serves a minimal TLS
//! origin on every protected gateway address, port 443:
//!
//! * **material**: a probe-origin CA (ECDSA P-256, name-constrained to the
//!   probe host) and a leaf for the probe host, generated on the guest with
//!   the base system's `openssl` (fixed argv; the private keys never leave
//!   the guest and are mode `0600`). Only the CA certificate is shared: the
//!   proxy include lists it as a second `tls_outgoing_options cafile=`
//!   ([`vop_proxy::squid_conf::PROBE_ORIGIN_CA_PATH`]), so Squid validates
//!   the origin and mimics its leaf for the client with the inspection CA.
//!   The material is regenerated when a file is missing, the probe host
//!   changed or a certificate expires within 30 days;
//! * **listeners**: one per gateway address of the protected interfaces
//!   of `config.xml` ([`crate::leases::protected_interfaces`]), refreshed
//!   every minute. Only connections from the guest itself (a gateway
//!   address or loopback: Squid) are served; any other peer is closed
//!   before the TLS handshake. The origin never serves content: after the
//!   handshake it answers any request with an empty `404` (vop-icapd
//!   answers the probe at REQMOD, so Squid sends nothing upstream).
//!
//! Deviation from design 15.5: the design places the fallback origin on
//! `127.0.0.2:8444` behind a Squid `cache_peer`; for intercepted
//! connections Squid connects to the original destination instead, so the
//! origin listens there.

use crate::sys::{Cmd, CommandRunner};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// Directory of the material (the CA certificate path is
/// [`vop_proxy::squid_conf::PROBE_ORIGIN_CA_PATH`]).
pub const DIR: &str = "/usr/local/vopnsense/etc/probe-origin";
/// Port Squid connects to (the probe's original destination port).
pub const PORT: u16 = 443;
/// Remaining validity below which the material is regenerated (30 days).
pub const RENEW_BEFORE_SECS: u64 = 30 * 24 * 3600;
/// CA validity in days.
pub const CA_DAYS: u32 = 3650;
/// Leaf validity in days.
pub const LEAF_DAYS: u32 = 397;
/// Time a peer gets for the handshake and its request head.
pub const PEER_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest request head read before the answer.
pub const MAX_HEAD: usize = 8 * 1024;
/// The only answer of the origin.
pub const RESPONSE: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

const CA_CERT: &str = "ca.pem";
const CA_KEY: &str = "ca.key";
const LEAF_CERT: &str = "leaf.pem";
const LEAF_KEY: &str = "leaf.key";
const LEAF_CSR: &str = "leaf.csr";
const SERIAL: &str = "ca.srl";
const HOST: &str = "host";
const OPENSSL_CNF: &str = "openssl.cnf";

/// Reads the probe host from the `[probe]` table of `icapd.toml` (the
/// controller renders the configured host there); the default host when
/// the file or the key is absent. A host that is not a valid name is an
/// error.
pub fn probe_host_from_icapd_toml(text: Option<&str>) -> Result<String, String> {
    let mut in_probe = false;
    let mut host = None;
    for raw in text.unwrap_or_default().lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_probe = line == "[probe]";
            continue;
        }
        if !in_probe {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == "host"
        {
            host = Some(v.trim().trim_matches('"').to_owned());
        }
    }
    let host = host.unwrap_or_else(|| vop_domain::config::DEFAULT_PROBE_HOST.to_owned());
    if vop_domain::validation::is_valid_hostname(&host) && host.contains('.') {
        Ok(host)
    } else {
        Err(format!(
            "icapd.toml [probe] host {host:?} is not a host name"
        ))
    }
}

/// The `openssl.cnf` used for both certificates (no system defaults).
pub fn openssl_config(host: &str) -> String {
    format!(
        "# Written by vop-guestd (probe origin, design 15.5); do not edit.\n\
         [req]\n\
         distinguished_name = dn\n\
         prompt = no\n\
         [dn]\n\
         CN = vOPNsense Probe Origin CA\n\
         [ca_ext]\n\
         basicConstraints = critical,CA:TRUE,pathlen:0\n\
         keyUsage = critical,keyCertSign,cRLSign\n\
         nameConstraints = critical,permitted;DNS:{host}\n\
         subjectKeyIdentifier = hash\n\
         [leaf_ext]\n\
         basicConstraints = critical,CA:FALSE\n\
         keyUsage = critical,digitalSignature\n\
         extendedKeyUsage = serverAuth\n\
         subjectAltName = DNS:{host}\n\
         subjectKeyIdentifier = hash\n\
         authorityKeyIdentifier = keyid\n"
    )
}

/// What [`ProbeOrigin::ensure_material`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Material {
    /// The existing material is current.
    Current,
    /// CA and leaf were (re)generated: Squid trusts the new CA after its
    /// next reconfigure (every proxy apply reloads it).
    Regenerated,
}

/// The probe origin: material and listeners.
pub struct ProbeOrigin {
    runner: Arc<dyn CommandRunner>,
    openssl: String,
    dir: PathBuf,
    icapd_toml: PathBuf,
    config_xml: PathBuf,
    mgmt: IpAddr,
    port: u16,
    state: tokio::sync::Mutex<Listeners>,
    problems: Mutex<Vec<String>>,
}

impl std::fmt::Debug for ProbeOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeOrigin")
            .field("dir", &self.dir)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct Listeners {
    /// Fingerprint (leaf PEM) of the TLS configuration being served.
    leaf: Vec<u8>,
    tasks: BTreeMap<SocketAddr, JoinHandle<()>>,
}

impl Drop for Listeners {
    fn drop(&mut self) {
        for t in self.tasks.values() {
            t.abort();
        }
    }
}

impl ProbeOrigin {
    /// A probe origin with its material in `dir`, the probe host from
    /// `icapd_toml`, the gateways from `config_xml` (management interface
    /// excluded by `mgmt`), serving on `port`.
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        openssl: &str,
        dir: &Path,
        icapd_toml: &Path,
        config_xml: &Path,
        mgmt: IpAddr,
        port: u16,
    ) -> ProbeOrigin {
        ProbeOrigin {
            runner,
            openssl: openssl.to_owned(),
            dir: dir.to_path_buf(),
            icapd_toml: icapd_toml.to_path_buf(),
            config_xml: config_xml.to_path_buf(),
            mgmt,
            port,
            state: tokio::sync::Mutex::new(Listeners::default()),
            problems: Mutex::new(Vec::new()),
        }
    }

    /// Problems of the last [`ProbeOrigin::tick`] (empty when serving).
    pub fn problems(&self) -> Vec<String> {
        self.problems
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Addresses currently served.
    pub async fn serving(&self) -> Vec<SocketAddr> {
        self.state.lock().await.tasks.keys().copied().collect()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    async fn openssl(&self, args: &[&str]) -> Result<(), String> {
        let cmd = Cmd::new(&self.openssl, args).map_err(|e| e.to_string())?;
        let out = self
            .runner
            .run(&cmd)
            .await
            .map_err(|e| format!("openssl: {e}"))?;
        if out.success() {
            Ok(())
        } else {
            Err(format!("openssl {}: {}", args[0], out.detail()))
        }
    }

    async fn valid_for_renewal_window(&self, cert: &Path) -> bool {
        let secs = RENEW_BEFORE_SECS.to_string();
        let path = cert.display().to_string();
        self.openssl(&["x509", "-checkend", &secs, "-noout", "-in", &path])
            .await
            .is_ok()
    }

    /// Generates the material unless the existing one is complete, for
    /// `host`, and valid beyond the renewal window.
    pub async fn ensure_material(&self, host: &str) -> Result<Material, String> {
        let present = [CA_CERT, CA_KEY, LEAF_CERT, LEAF_KEY]
            .iter()
            .all(|f| self.path(f).is_file());
        let same_host = std::fs::read_to_string(self.path(HOST)).is_ok_and(|h| h.trim() == host);
        if present
            && same_host
            && self.valid_for_renewal_window(&self.path(CA_CERT)).await
            && self.valid_for_renewal_window(&self.path(LEAF_CERT)).await
        {
            return Ok(Material::Current);
        }
        self.generate(host).await?;
        Ok(Material::Regenerated)
    }

    async fn generate(&self, host: &str) -> Result<(), String> {
        if !vop_domain::validation::is_valid_hostname(host) {
            return Err(format!("probe host {host:?} is not a host name"));
        }
        let io = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
        std::fs::create_dir_all(&self.dir).map_err(|e| io(&self.dir, e))?;
        set_mode(&self.dir, 0o755)?;
        for f in [CA_CERT, CA_KEY, LEAF_CERT, LEAF_KEY, LEAF_CSR, SERIAL, HOST] {
            match std::fs::remove_file(self.path(f)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(&self.path(f), e)),
            }
        }
        let cnf = self.path(OPENSSL_CNF);
        crate::apply::atomic_write(&cnf, openssl_config(host).as_bytes(), 0o644)
            .map_err(|e| e.to_string())?;
        let p = |f: &str| self.path(f).display().to_string();
        let (cnf, ca, ca_key, leaf, leaf_key, csr, serial) = (
            cnf.display().to_string(),
            p(CA_CERT),
            p(CA_KEY),
            p(LEAF_CERT),
            p(LEAF_KEY),
            p(LEAF_CSR),
            p(SERIAL),
        );
        let ca_days = CA_DAYS.to_string();
        let leaf_days = LEAF_DAYS.to_string();
        let ec = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let mut args = vec!["req", "-x509", "-config", &cnf, "-extensions", "ca_ext"];
        args.extend(ec);
        args.extend(["-keyout", &ca_key, "-out", &ca, "-days", &ca_days]);
        self.openssl(&args).await?;
        let subj = format!("/CN={host}");
        let mut args = vec!["req", "-new", "-config", &cnf, "-subj", &subj];
        args.extend(ec);
        args.extend(["-keyout", &leaf_key, "-out", &csr]);
        self.openssl(&args).await?;
        self.openssl(&[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            &ca,
            "-CAkey",
            &ca_key,
            "-CAserial",
            &serial,
            "-CAcreateserial",
            "-days",
            &leaf_days,
            "-extfile",
            &cnf,
            "-extensions",
            "leaf_ext",
            "-out",
            &leaf,
        ])
        .await?;
        for (f, mode) in [
            (CA_KEY, 0o600),
            (LEAF_KEY, 0o600),
            (CA_CERT, 0o644),
            (LEAF_CERT, 0o644),
        ] {
            let path = self.path(f);
            if !path.is_file() {
                return Err(format!("openssl did not write {}", path.display()));
            }
            set_mode(&path, mode)?;
        }
        let _ = std::fs::remove_file(self.path(LEAF_CSR));
        crate::apply::atomic_write(&self.path(HOST), host.as_bytes(), 0o644)
            .map_err(|e| e.to_string())
    }

    /// The TLS configuration from the material: chain leaf + CA, leaf key.
    pub fn tls_config(&self) -> Result<(Arc<rustls::ServerConfig>, Vec<u8>), String> {
        let read = |f: &str| std::fs::read(self.path(f)).map_err(|e| format!("{f}: {e}"));
        let leaf = read(LEAF_CERT)?;
        let mut chain = Vec::new();
        for pem in [leaf.clone(), read(CA_CERT)?] {
            for c in rustls_pemfile::certs(&mut pem.as_slice()) {
                chain.push(c.map_err(|e| format!("certificate: {e}"))?);
            }
        }
        let key_pem = read(LEAF_KEY)?;
        let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
            .map_err(|e| format!("leaf key: {e}"))?
            .ok_or_else(|| "leaf key: no private key".to_owned())?;
        let cfg = rustls::ServerConfig::builder_with_provider(crate::server::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| format!("probe origin TLS: {e}"))?;
        Ok((Arc::new(cfg), leaf))
    }

    /// The gateway addresses to serve on.
    pub fn gateways(&self) -> Result<Vec<IpAddr>, String> {
        let xml = match std::fs::read_to_string(&self.config_xml) {
            Ok(x) => x,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("{}: {e}", self.config_xml.display())),
        };
        let mut out: Vec<IpAddr> = crate::leases::protected_interfaces(&xml, self.mgmt)
            .map_err(|e| e.to_string())?
            .into_iter()
            .flat_map(|i| i.addrs)
            .collect();
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// One reconciliation: material, TLS configuration, listeners. Every
    /// failure is logged and kept for [`ProbeOrigin::problems`]; listeners
    /// that bind keep serving when others fail.
    pub async fn tick(&self) {
        let mut problems = Vec::new();
        if let Err(e) = self.reconcile(&mut problems).await {
            problems.insert(0, e);
        }
        for p in &problems {
            tracing::warn!(problem = %p, "probe origin");
        }
        *self
            .problems
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = problems;
    }

    async fn reconcile(&self, problems: &mut Vec<String>) -> Result<(), String> {
        let toml = match std::fs::read_to_string(&self.icapd_toml) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("{}: {e}", self.icapd_toml.display())),
        };
        let host = probe_host_from_icapd_toml(toml.as_deref())?;
        if self.ensure_material(&host).await? == Material::Regenerated {
            tracing::info!(host = %host, "probe origin material generated");
        }
        let (tls, leaf) = self.tls_config()?;
        let gateways = self.gateways()?;
        let wanted: BTreeSet<SocketAddr> = gateways
            .iter()
            .map(|ip| SocketAddr::new(*ip, self.port))
            .collect();
        let allowed: Arc<BTreeSet<IpAddr>> = Arc::new(gateways.into_iter().collect());
        let mut st = self.state.lock().await;
        if st.leaf != leaf {
            for (_, t) in std::mem::take(&mut st.tasks) {
                t.abort();
            }
            st.leaf = leaf;
        }
        st.tasks.retain(|addr, task| {
            let keep = wanted.contains(addr) && !task.is_finished();
            if !keep {
                task.abort();
            }
            keep
        });
        for addr in wanted {
            if st.tasks.contains_key(&addr) {
                continue;
            }
            match TcpListener::bind(addr).await {
                Ok(l) => {
                    let task =
                        tokio::spawn(serve(l, TlsAcceptor::from(tls.clone()), allowed.clone()));
                    st.tasks.insert(addr, task);
                }
                Err(e) => problems.push(format!("cannot listen on {addr}: {e}")),
            }
        }
        Ok(())
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// True for a peer the origin serves: the guest itself (Squid connects
/// from the gateway address it connects to, or from loopback).
pub fn peer_allowed(peer: IpAddr, gateways: &BTreeSet<IpAddr>) -> bool {
    let peer = match peer {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(peer, IpAddr::V4),
        v4 => v4,
    };
    peer.is_loopback() || gateways.contains(&peer)
}

/// Accept loop of one listener.
pub async fn serve(listener: TcpListener, acceptor: TlsAcceptor, gateways: Arc<BTreeSet<IpAddr>>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(error = %e, "probe origin accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if !peer_allowed(peer.ip(), &gateways) {
            tracing::debug!(peer = %peer, "probe origin: foreign peer closed");
            drop(stream);
            continue;
        }
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let answer = async {
                let mut tls = acceptor.accept(stream).await?;
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while head.len() < MAX_HEAD && !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read(&mut buf).await?;
                    if n == 0 {
                        return Ok::<(), std::io::Error>(());
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                tls.write_all(RESPONSE).await?;
                tls.shutdown().await
            };
            match tokio::time::timeout(PEER_TIMEOUT, answer).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::debug!(peer = %peer, error = %e, "probe origin connection"),
                Err(_) => tracing::debug!(peer = %peer, "probe origin connection timed out"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use crate::sys::fake::FakeRunner;

    const OPENSSL: &str = "/usr/bin/openssl";

    fn origin(dir: &Path, runner: Arc<FakeRunner>, port: u16) -> ProbeOrigin {
        ProbeOrigin::new(
            runner,
            OPENSSL,
            &dir.join("po"),
            &dir.join("icapd.toml"),
            &dir.join("config.xml"),
            "10.255.253.2".parse().expect("mgmt"),
            port,
        )
    }

    /// Writes CA and leaf for `host` as `openssl` would.
    fn write_material(dir: &Path, host: &str) -> rcgen::Certificate {
        let ca_key = rcgen::KeyPair::generate().expect("k");
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("p");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "vOPNsense Probe Origin CA");
        let ca = ca_params.self_signed(&ca_key).expect("ca");
        let leaf_key = rcgen::KeyPair::generate().expect("k");
        let leaf_params = rcgen::CertificateParams::new(vec![host.to_owned()]).expect("p");
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).expect("leaf");
        std::fs::create_dir_all(dir).expect("dir");
        std::fs::write(dir.join(CA_CERT), ca.pem()).expect("w");
        std::fs::write(dir.join(CA_KEY), ca_key.serialize_pem()).expect("w");
        std::fs::write(dir.join(LEAF_CERT), leaf.pem()).expect("w");
        std::fs::write(dir.join(LEAF_KEY), leaf_key.serialize_pem()).expect("w");
        std::fs::write(dir.join(HOST), host).expect("w");
        ca
    }

    #[test]
    fn the_ca_path_is_the_one_the_proxy_include_trusts() {
        assert_eq!(
            format!("{DIR}/{CA_CERT}"),
            vop_proxy::squid_conf::PROBE_ORIGIN_CA_PATH
        );
    }

    #[test]
    fn probe_host_comes_from_the_probe_table() {
        assert_eq!(
            probe_host_from_icapd_toml(None).expect("default"),
            vop_domain::config::DEFAULT_PROBE_HOST
        );
        assert_eq!(
            probe_host_from_icapd_toml(Some(
                "host = \"other\"\n[probe]\n# c\nhost = \"probe.lan.example\" # x\n[clamav]\nhost = 1\n"
            ))
            .expect("host"),
            "probe.lan.example"
        );
        assert!(probe_host_from_icapd_toml(Some("[probe]\nhost = \"a b\"\n")).is_err());
        assert!(probe_host_from_icapd_toml(Some("[probe]\nhost = \"single\"\n")).is_err());
    }

    #[test]
    fn openssl_config_constrains_the_ca_to_the_probe_host() {
        let c = openssl_config("enroll-probe.vopnsense.internal");
        assert!(c.contains(
            "nameConstraints = critical,permitted;DNS:enroll-probe.vopnsense.internal\n"
        ));
        assert!(c.contains("subjectAltName = DNS:enroll-probe.vopnsense.internal\n"));
        assert!(c.contains("extendedKeyUsage = serverAuth\n"));
        assert!(c.contains("basicConstraints = critical,CA:FALSE\n"));
    }

    /// Missing material is generated with a fixed argv; current material is
    /// kept; a changed host or an expiring certificate regenerates it.
    #[tokio::test]
    async fn material_is_generated_kept_and_renewed() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&[OPENSSL], CmdOutput::ok(""));
        let o = origin(dir.path(), runner.clone(), 0);
        // The fake openssl writes nothing: generation reports it.
        let e = o
            .ensure_material("enroll-probe.vopnsense.internal")
            .await
            .expect_err("no files");
        assert!(e.contains("did not write"), "{e}");
        let calls = runner.call_lines();
        assert_eq!(calls.len(), 3, "{calls:?}");
        let po = dir.path().join("po");
        let at = |f: &str| po.join(f).display().to_string();
        assert_eq!(
            calls[0],
            format!(
                "{OPENSSL} req -x509 -config {} -extensions ca_ext -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {} -out {} -days 3650",
                at(OPENSSL_CNF),
                at(CA_KEY),
                at(CA_CERT)
            )
        );
        assert!(
            calls[1].contains(" req -new ")
                && calls[1].contains("-subj /CN=enroll-probe.vopnsense.internal")
        );
        assert!(calls[2].contains(" x509 -req ") && calls[2].contains("-extensions leaf_ext"));
        assert!(
            std::fs::read_to_string(po.join(OPENSSL_CNF))
                .expect("cnf")
                .contains("permitted;DNS:enroll-probe")
        );

        // Complete material for the host, valid: kept.
        write_material(&po, "enroll-probe.vopnsense.internal");
        runner.clear_calls();
        assert_eq!(
            o.ensure_material("enroll-probe.vopnsense.internal").await,
            Ok(Material::Current)
        );
        assert!(
            runner
                .call_lines()
                .iter()
                .all(|c| c.contains("-checkend 2592000"))
        );

        // Expiring: regenerated (the old files are removed first).
        runner.on(
            &[OPENSSL, "x509", "-checkend"],
            CmdOutput::failed(1, "will expire"),
        );
        assert!(
            o.ensure_material("enroll-probe.vopnsense.internal")
                .await
                .is_err()
        );
        assert!(!po.join(LEAF_CERT).exists());

        // Another host: regenerated.
        write_material(&po, "enroll-probe.vopnsense.internal");
        runner.on(&[OPENSSL, "x509", "-checkend"], CmdOutput::ok(""));
        runner.clear_calls();
        assert!(o.ensure_material("probe.lan.example").await.is_err());
        assert!(
            runner
                .call_lines()
                .iter()
                .any(|c| c.contains("-subj /CN=probe.lan.example"))
        );
        assert!(o.ensure_material("bad host").await.is_err());
        // openssl refuses.
        runner.on(&[OPENSSL, "req"], CmdOutput::failed(1, "unknown option"));
        let e = o
            .ensure_material("enroll-probe.vopnsense.internal")
            .await
            .expect_err("refused");
        assert!(e.contains("unknown option"), "{e}");
    }

    #[test]
    fn only_the_guest_itself_is_served() {
        let gws: BTreeSet<IpAddr> = ["192.168.1.1".parse().expect("a")].into();
        assert!(peer_allowed("192.168.1.1".parse().expect("a"), &gws));
        assert!(peer_allowed("127.0.0.1".parse().expect("a"), &gws));
        assert!(peer_allowed("::1".parse().expect("a"), &gws));
        assert!(peer_allowed("::ffff:192.168.1.1".parse().expect("a"), &gws));
        assert!(!peer_allowed("192.168.1.50".parse().expect("a"), &gws));
    }

    /// End to end on loopback: the tick derives the gateways from
    /// config.xml, serves TLS with the leaf + CA chain, and a client that
    /// trusts only the probe-origin CA completes the handshake for the
    /// probe host and gets the empty 404.
    #[tokio::test]
    async fn serves_tls_on_the_gateways_of_config_xml() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&[OPENSSL], CmdOutput::ok(""));
        let host = "enroll-probe.vopnsense.internal";
        write_material(&dir.path().join("po"), host);
        std::fs::write(
            dir.path().join("config.xml"),
            "<opnsense><interfaces>\
             <wan><enable>1</enable><descr>WAN</descr><ipaddr>127.0.0.9</ipaddr><subnet>8</subnet></wan>\
             <lan><enable>1</enable><descr>LAN</descr><ipaddr>127.0.0.1</ipaddr><subnet>32</subnet></lan>\
             </interfaces></opnsense>",
        )
        .expect("w");
        // The tick binds the LAN gateway (loopback here, port 0 = any).
        let o = origin(dir.path(), runner.clone(), 0);
        assert_eq!(
            o.gateways().expect("gw"),
            ["127.0.0.1".parse::<IpAddr>().expect("a")]
        );
        o.tick().await;
        assert!(o.problems().is_empty(), "{:?}", o.problems());
        assert_eq!(o.serving().await.len(), 1);
        // Unchanged: the listener stays; a new leaf restarts it.
        o.tick().await;
        assert_eq!(o.serving().await.len(), 1);
        write_material(&dir.path().join("po"), host);
        o.tick().await;
        assert_eq!(o.serving().await.len(), 1);
        // The gateway disappears: the listener stops.
        std::fs::remove_file(dir.path().join("config.xml")).expect("rm");
        o.tick().await;
        assert!(o.serving().await.is_empty());
        let ca = write_material(&dir.path().join("po"), host);

        // TLS on an ephemeral loopback port through `serve`.
        let (tls, _) = o.tls_config().expect("tls");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(serve(
            listener,
            TlsAcceptor::from(tls),
            Arc::new(BTreeSet::new()),
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).expect("root");
        let client = rustls::ClientConfig::builder_with_provider(crate::server::provider())
            .with_safe_default_protocol_versions()
            .expect("v")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn = tokio_rustls::TlsConnector::from(Arc::new(client));
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("tcp");
        let name = rustls::pki_types::ServerName::try_from(host).expect("name");
        let mut s = conn.connect(name, tcp).await.expect("handshake");
        s.write_all(b"GET /probe HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("w");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("r");
        assert_eq!(out, RESPONSE);
        task.abort();
    }

    #[tokio::test]
    async fn tick_reports_unreadable_inputs() {
        let dir = tempfile::tempdir().expect("tmp");
        let runner = Arc::new(FakeRunner::new());
        let o = origin(dir.path(), runner.clone(), 0);
        std::fs::write(dir.path().join("icapd.toml"), "[probe]\nhost = \"x y\"\n").expect("w");
        o.tick().await;
        assert!(
            o.problems()[0].contains("not a host name"),
            "{:?}",
            o.problems()
        );
        std::fs::remove_file(dir.path().join("icapd.toml")).expect("rm");
        write_material(
            &dir.path().join("po"),
            vop_domain::config::DEFAULT_PROBE_HOST,
        );
        runner.on(&[OPENSSL], CmdOutput::ok(""));
        std::fs::write(dir.path().join("config.xml"), "<opnsense").expect("w");
        o.tick().await;
        assert!(!o.problems().is_empty());
        std::fs::write(dir.path().join(LEAF_KEY), "").expect("w");
        std::fs::write(
            dir.path().join("po").join(LEAF_KEY),
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        )
        .expect("w");
        assert!(o.tls_config().is_err());
    }
}
