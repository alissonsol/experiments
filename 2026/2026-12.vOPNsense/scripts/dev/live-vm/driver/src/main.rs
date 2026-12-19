//! Requirements: QUAL-001, PRE-003, VM-001, NET-009, FG-03, FG-04, FG-06, FG-08
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f20cbc-a612-4d06-ac23-b814ababe604
//!
//! Live OPNsense VM pre-validation driver, run by `scripts/dev/live-vm/run.sh`.
//! It uses the product code paths the controller uses for provisioning
//! (design 11.2): `vop_virt` renders the domain and management network,
//! `vopnsensed`'s `GuestMaterial` (mTLS from `vop_certs`) and
//! `initial_document` produce the credentials and the initial `config.xml`,
//! `vop_opnsense` serves the bundle, renders `first-boot.sh` and drives the
//! serial console, and `GuestClient` talks to `vop-guestd` over mTLS.
//!
//! Adaptations for the QA host (all named `vop-qa-*`, see run.sh): the domain
//! and networks are renamed, WAN/LAN use isolated libvirt networks instead of
//! the host bridges, the serial console is a TCP socket on 127.0.0.1 (the
//! production unix socket under /run/vopnsense needs the privileged helper),
//! and the disk and NVRAM live in the vop-qa-pool storage pool.
//!
//! Subcommands (state dir layout: `secrets/` 0700, `evidence/`, `work/`):
//!   render    --state DIR --console-port PORT --volume PATH --nvram PATH
//!   provision --state DIR --console ADDR --bundle FILE [--timeout SECS] [--rules product|base|empty]
//!   check     --state DIR [--timeout SECS]
//!   console   --state DIR --console ADDR --commands FILE
//!   activate  --state DIR --console ADDR --bundle FILE --image FILE [--timeout SECS]
//!             [--qa-content DIR] [--client CLIENT_SH]
//!             (then the steady state and the optional LAN client, `steady.rs`)
//!             (controller-driven activation, see `activate.rs`; `--qa-content`
//!             installs the cached real ClamAV/ET Open content, `qa_content.rs`)
//!   verify    --state DIR --console ADDR --commands FILE
//!             (activation checks with the EICAR origin, see `verify.rs`)

mod activate;
mod qa_content;
mod steady;
mod verify;

use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use uuid::Uuid;
use vop_contracts::guest::ConfigExportQuery;
use vop_contracts::pfrules::RuleSet;
use vop_domain::Secret;
use vop_domain::config::DesiredConfig;
use vop_domain::units::Bytes;
use vop_opnsense::bootstrap::{Automaton, BootstrapConfig};
use vop_opnsense::bundle_server::{BundleOutcome, BundleServerConfig};
use vop_opnsense::config_xml::document::render_document;
use vop_opnsense::config_xml::{InterfaceMap, RenderContext, render_sections};
use vop_opnsense::first_boot::FirstBootInput;
use vop_opnsense::guest_client::{GuestClient, GuestClientError};
use vop_virt::domain_xml::{
    DiskPaths, DomainIdentity, DomainSpec, MgmtNetworkSpec, render_domain_xml,
    render_mgmt_network_xml,
};
use vopnsensed::areas::config_security::render::{DEFAULT_WEBGUI_CERTREF, network_map};
use vopnsensed::areas::lifecycle::provision::{GuestMaterial, initial_document};

/// OPNsense release of the verified nano image.
pub(crate) const RELEASE: &str = "26.7";
/// Host NIC names recorded as the WAN/LAN roles of the activation
/// configuration (the QA host has no such NICs: the host topology goes to
/// the controller's fake privileged helper, never to the host).
/// Identity names of the (fake) host role NICs: not a `vop*` name, which
/// `vop_network::HostNics` reserves for the bridges vOPNsense creates.
pub(crate) const QA_WAN_NIC: &str = "qawan0";
pub(crate) const QA_LAN_NIC: &str = "qalan0";
/// QA object names (run.sh/teardown.sh use the same ones).
const QA_DOMAIN: &str = "vop-qa-opnsense";
pub(crate) const QA_MGMT_NET: &str = "vop-qa-mgmt";
const QA_MGMT_BRIDGE: &str = "vopqamgmt0";
pub(crate) const QA_WAN_NET: &str = "vop-qa-wan";
pub(crate) const QA_LAN_NET: &str = "vop-qa-lan";

pub(crate) struct Args(BTreeMap<String, String>);

impl Args {
    fn parse(rest: &[String]) -> Result<Args> {
        let mut map = BTreeMap::new();
        let mut it = rest.iter();
        while let Some(k) = it.next() {
            let key = k
                .strip_prefix("--")
                .ok_or_else(|| anyhow!("unexpected argument {k}"))?;
            let v = it.next().ok_or_else(|| anyhow!("--{key} needs a value"))?;
            map.insert(key.to_owned(), v.clone());
        }
        Ok(Args(map))
    }
    pub(crate) fn get(&self, k: &str) -> Result<&str> {
        self.0
            .get(k)
            .map(String::as_str)
            .ok_or_else(|| anyhow!("missing --{k}"))
    }
    pub(crate) fn path(&self, k: &str) -> Result<PathBuf> {
        Ok(PathBuf::from(self.get(k)?))
    }
    pub(crate) fn secs(&self, k: &str, default: u64) -> Result<Duration> {
        Ok(Duration::from_secs(match self.0.get(k) {
            Some(v) => v.parse().with_context(|| format!("--{k}"))?,
            None => default,
        }))
    }
}

/// The configuration the QA guest is provisioned with: the controller's
/// defaults (management 10.255.253.0/30, guestd on 8443) with small resources.
/// Memory stays at the product minimum (`VM_MIN_MEMORY`, 8 GiB): with 4 GiB
/// the network Suricata was killed ("failed to reclaim memory") during its
/// first rule reload with the full ET set, next to clamd with the full CVDs
/// and the payload Suricata (live 26.7, stage 6).
pub(crate) fn qa_config() -> DesiredConfig {
    let mut cfg = DesiredConfig::default();
    cfg.resources.vcpus = qa_vcpus(std::env::var("VOP_QA_VCPUS").ok().as_deref());
    cfg.resources.memory = vop_domain::config::VM_MIN_MEMORY;
    cfg.resources.cache_disk = qa_cache_disk(std::env::var("VOP_QA_CACHE_DISK").ok().as_deref());
    cfg
}

/// Dedicated cache disk of the QA guest: `VOP_QA_CACHE_DISK` (GiB, 1-256),
/// otherwise none.
fn qa_cache_disk(env: Option<&str>) -> Bytes {
    env.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|n| (1..=256).contains(n))
        .map_or(Bytes(0), Bytes::from_gib)
}

/// Default vCPUs of the QA guest: boot, activation and the Suricata/ClamAV
/// signature loads are CPU-bound in the guest.
const QA_DEFAULT_VCPUS: u32 = 4;

/// vCPUs of the QA guest: `VOP_QA_VCPUS` (1-16), otherwise the default.
fn qa_vcpus(env: Option<&str>) -> u32 {
    env.and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|n| (1..=16).contains(n))
        .unwrap_or(QA_DEFAULT_VCPUS)
}

pub(crate) fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    std::io::Write::write_all(&mut f, data)?;
    Ok(())
}

pub(crate) fn write_public(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, data)?;
    Ok(())
}

pub(crate) fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

pub(crate) fn evidence(state: &Path, name: &str, value: &serde_json::Value) -> Result<()> {
    let text = serde_json::to_string_pretty(value)?;
    write_public(&state.join("evidence").join(name), text.as_bytes())?;
    println!("[driver] evidence/{name} written");
    Ok(())
}

/// `render`: domain XML from `vop_virt` adapted to the QA objects, plus the
/// three isolated networks.
fn render(a: &Args) -> Result<()> {
    let state = a.path("state")?;
    let port: u16 = a.get("console-port")?.parse()?;
    let cfg = qa_config();
    let identity = DomainIdentity::generate(Uuid::new_v4());
    let mut spec = DomainSpec::standard(
        identity,
        cfg.resources.clone(),
        Path::new("/srv/vopnsense"),
        None,
    );
    spec.disks = DiskPaths {
        system: a.path("volume")?,
        cache: a.path("cache-volume")?,
        nvram: a.path("nvram")?,
    };
    let xml = render_domain_xml(&spec)?;
    let xml = adapt_domain(&xml, port)?;
    let work = state.join("work");
    write_public(&work.join("domain.xml"), xml.as_bytes())?;
    write_public(
        &work.join("domain.uuid"),
        identity.uuid.to_string().as_bytes(),
    )?;

    let mut mgmt = MgmtNetworkSpec::from_mgmt_cfg(&cfg.mgmt)?;
    mgmt.name = QA_MGMT_NET.to_owned();
    mgmt.bridge = QA_MGMT_BRIDGE.to_owned();
    let net = render_mgmt_network_xml(&mgmt)?;
    if net.contains("<forward") {
        bail!("the management network must be isolated");
    }
    write_public(&work.join("net-mgmt.xml"), net.as_bytes())?;
    for (file, name, bridge) in [
        ("net-wan.xml", QA_WAN_NET, "vopqawan0"),
        ("net-lan.xml", QA_LAN_NET, "vopqalan0"),
    ] {
        // Pure layer-2 isolated networks: no <forward>, no <ip> (so no
        // libvirt dnsmasq and no host address).
        let x = format!(
            "<network>\n  <name>{name}</name>\n  <bridge name=\"{bridge}\" stp=\"off\" delay=\"0\"/>\n</network>\n"
        );
        write_public(&work.join(file), x.as_bytes())?;
    }
    println!(
        "[driver] rendered domain {QA_DOMAIN} (uuid {}) and networks",
        identity.uuid
    );
    Ok(())
}

/// Rewrites the production domain XML for the QA host. Every replacement
/// must hit exactly once, so a renderer change fails loudly here.
fn adapt_domain(xml: &str, console_port: u16) -> Result<String> {
    let console = format!(
        "<source mode=\"bind\" host=\"127.0.0.1\" service=\"{console_port}\" tls=\"no\"/>\n      <protocol type=\"raw\"/>"
    );
    let mut out = xml.to_owned();
    let replacements: [(&str, String, usize); 9] = [
        (
            "<name>vOPNsense</name>",
            format!("<name>{QA_DOMAIN}</name>"),
            1,
        ),
        (
            "<interface type=\"bridge\">",
            "<interface type=\"network\">".to_owned(),
            2,
        ),
        (
            &format!("<source bridge=\"{}\"/>", vop_virt::domain_xml::WAN_BRIDGE),
            format!("<source network=\"{QA_WAN_NET}\"/>"),
            1,
        ),
        (
            &format!("<source bridge=\"{}\"/>", vop_virt::domain_xml::LAN_BRIDGE),
            format!("<source network=\"{QA_LAN_NET}\"/>"),
            1,
        ),
        (
            &format!(
                "<source network=\"{}\"/>",
                vop_virt::domain_xml::MGMT_NETWORK_NAME
            ),
            format!("<source network=\"{QA_MGMT_NET}\"/>"),
            1,
        ),
        (
            "<serial type=\"unix\">",
            "<serial type=\"tcp\">".to_owned(),
            1,
        ),
        (
            "<console type=\"unix\">",
            "<console type=\"tcp\">".to_owned(),
            1,
        ),
        (
            &format!(
                "<source mode=\"bind\" path=\"{}\"/>",
                vop_virt::domain_xml::CONSOLE_SOCKET
            ),
            console,
            2,
        ),
        // Production starts with the forwarding links down; the QA links
        // are isolated, so they may be up for the factory boot.
        (
            "<link state=\"down\"/>",
            "<link state=\"up\"/>".to_owned(),
            2,
        ),
    ];
    for (from, to, n) in replacements {
        let found = out.matches(from).count();
        if found != n {
            bail!("domain XML adaptation: expected {n}x {from:?}, found {found}");
        }
        out = out.replace(from, &to);
    }
    for (prod, qa) in [
        ("vop-wan", "vopqa-wan"),
        ("vop-lan", "vopqa-lan"),
        ("vop-mgmt", "vopqa-mgmt"),
    ] {
        out = out.replace(
            &format!("<target dev=\"{prod}\"/>"),
            &format!("<target dev=\"{qa}\"/>"),
        );
    }
    if out.contains("bridge=\"br-") || out.contains("<forward") {
        bail!("domain XML still references a host bridge");
    }
    Ok(out)
}

/// Diagnostic override of the initial document's firewall rules (the
/// default, `product`, uses `provision::initial_document` unchanged, so the
/// run validates the code the product ships). `empty` renders no rule at
/// all; `base` is the controller's runtime base policy
/// (`vop_network::base_policy`, as `config_security::render` uses it), which
/// passes the controller's management address to the API and guestd ports.
fn rules(cfg: &DesiredConfig, map: &InterfaceMap, which: &str) -> Result<RuleSet> {
    match which {
        "empty" => Ok(RuleSet::default()),
        "base" => Ok(vop_network::base_policy(cfg, &network_map(cfg, map))?),
        other => bail!("--rules must be product, base or empty, got {other}"),
    }
}

/// The product's initial document must let the controller reach guestd
/// after the first-boot reboot; without any filter rule the management
/// interface blocks 443/8443 and provisioning cannot pass `after_reboot`.
/// Checked before the (long) console bootstrap so the run fails fast.
fn require_mgmt_pass_rule(doc: &str, guestd_port: u16) -> Result<()> {
    let filter = doc
        .split_once("<filter>")
        .map(|(_, rest)| rest.split_once("</filter>").map_or(rest, |(f, _)| f))
        .unwrap_or("");
    if !filter.contains("<rule") || !filter.contains(&format!("<port>{guestd_port}</port>")) {
        bail!(
            "provision::initial_document renders no management pass rule for guestd port {guestd_port}: \
             the guest would block the controller after the first-boot reboot \
             (controller defect; use --rules base only to diagnose the rest of the flow)"
        );
    }
    Ok(())
}

pub(crate) fn caps() -> Result<&'static vop_opnsense::compat::ReleaseCapabilities> {
    vop_opnsense::compat::lookup(RELEASE)
        .ok_or_else(|| anyhow!("no capability record for {RELEASE}"))
}

/// `provision`: design 11.2 step 3 against the real console, then step 4
/// (guestd health over mTLS).
async fn provision(a: &Args) -> Result<()> {
    let state = a.path("state")?;
    let console: SocketAddr = a.get("console")?.parse()?;
    let bundle = a.path("bundle")?;
    let timeout = a.secs("timeout", 900)?;
    let cfg = qa_config();
    let caps = caps()?;
    let material = GuestMaterial::generate(Uuid::new_v4(), &cfg, OffsetDateTime::now_utc())
        .map_err(|e| anyhow!("{e}"))?;
    let secrets = state.join("secrets");
    std::fs::create_dir_all(&secrets)?;
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700))?;
    write_private(
        &secrets.join("root-password"),
        material.root_password.expose().as_bytes(),
    )?;
    write_private(&secrets.join("api-key"), material.api_key.as_bytes())?;
    write_private(
        &secrets.join("api-secret"),
        material.api_secret.expose().as_bytes(),
    )?;
    write_private(
        &secrets.join("mgmt-ca.pem"),
        material.mgmt_ca.cert_pem().as_bytes(),
    )?;
    write_private(
        &secrets.join("client.pem"),
        material.client.cert_pem().as_bytes(),
    )?;
    write_private(
        &secrets.join("client.key"),
        material.client.key_pem().expose().as_bytes(),
    )?;
    write_private(
        &secrets.join("webgui-sha256"),
        hex::encode(material.webgui.cert_sha256()).as_bytes(),
    )?;

    let server = vop_opnsense::bundle_server::start(BundleServerConfig {
        bind: SocketAddr::new(cfg.mgmt.host4.into(), 0),
        file: bundle,
        timeout,
        identity: None,
        allowed_peer: Some(cfg.mgmt.guest4.into()),
    })
    .await
    .context("bundle server")?;
    println!(
        "[driver] bundle server on {} (sha256 {})",
        server.local_addr, server.file_sha256
    );
    let which = a.0.get("rules").map_or("product", String::as_str);
    let doc = if which == "product" {
        let doc =
            initial_document(&cfg, caps, &material, None, None).map_err(|e| anyhow!("{e}"))?;
        require_mgmt_pass_rule(doc.expose(), cfg.mgmt.guestd_port)?;
        doc
    } else {
        let map = InterfaceMap::assign(&cfg, None)?;
        let rules = rules(&cfg, &map, which)?;
        let ctx = RenderContext {
            cfg: &cfg,
            map: &map,
            caps,
            dhcp: caps.dhcp_backend(None),
            rules: &rules,
            pppoe_password: None,
            webgui_certref: DEFAULT_WEBGUI_CERTREF,
            previous_map: None,
        };
        render_document(&ctx, &material.identity(None))?
    };
    println!("[driver] initial config.xml rendered with the '{which}' firewall rules");
    write_private(&secrets.join("config.xml"), doc.expose().as_bytes())?;
    let script = vop_opnsense::first_boot::render(&FirstBootInput {
        config_xml: doc,
        root_password_hash: material.root_password_hash.clone(),
        bundle_url: server.url.parse()?,
        bundle_pin: server.curl_pin.clone(),
        bundle_sha256: server.file_sha256.clone(),
        bundle_timeout_secs: 600,
        guestd_tls: material.guestd_tls(),
        guestd_listen: SocketAddr::new(cfg.mgmt.guest4.into(), cfg.mgmt.guestd_port),
        webgui_cert_pem: material.webgui.cert_pem(),
        reboot: true,
    })?;
    let mut bc = BootstrapConfig::new(caps.freebsd_major);
    bc.stage_timeout = timeout;
    bc.execute_timeout = timeout;
    bc.expected_series = Some(caps.series.to_owned());
    bc.expected_webgui_sha256 = Some(material.webgui.cert_sha256());
    bc.redact = vec![material.root_password.clone(), material.api_secret.clone()];
    let stream = TcpStream::connect(console).await.context("console")?;
    let mut automaton = Automaton::new(stream, bc)?;
    println!("[driver] console automaton: login, probe, upload, execute");
    let run = automaton.run(&script).await;
    write_public(
        &state.join("evidence/bootstrap-transcript.log"),
        automaton.into_transcript().render().as_bytes(),
    )?;
    let report = match run {
        Ok(r) => r,
        Err(e) => {
            server.abort();
            bail!("console bootstrap failed: {e} (see evidence/bootstrap-transcript.log)");
        }
    };
    let outcome = server.wait().await?;
    evidence(
        &state,
        "bootstrap-report.json",
        &serde_json::json!({
            "opnsense_version": report.opnsense_version,
            "freebsd_release": report.freebsd_release,
            "freebsd_major": report.freebsd_major,
            "webgui_sha256": report.webgui_sha256,
            "steps": report.first_boot.steps,
            "errors": report.first_boot.errors,
            "chunks": report.chunks,
            "chunk_retries": report.chunk_retries,
            "bundle": format!("{outcome:?}"),
        }),
    )?;
    if !matches!(outcome, BundleOutcome::Served { .. }) {
        bail!("the guest did not fetch the bundle: {outcome:?}");
    }
    println!(
        "[driver] first boot done on OPNsense {} / FreeBSD {}; waiting for vop-guestd",
        report.opnsense_version, report.freebsd_release
    );
    let client = guest_client(&state, &cfg)?;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match client.health().await {
            Ok(h) => {
                evidence(
                    &state,
                    "guestd-health-first.json",
                    &serde_json::to_value(&h)?,
                )?;
                println!("[driver] vop-guestd answers GET /v1/health over mTLS");
                return Ok(());
            }
            Err(e) if tokio::time::Instant::now() < deadline => {
                println!("[driver] guestd not ready yet: {e}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            Err(e) => bail!("vop-guestd did not answer after the reboot: {e}"),
        }
    }
}

pub(crate) fn guest_client(state: &Path, cfg: &DesiredConfig) -> Result<GuestClient> {
    let s = state.join("secrets");
    Ok(GuestClient::connect(
        IpAddr::V4(cfg.mgmt.guest4),
        cfg.mgmt.guestd_port,
        &read(&s.join("mgmt-ca.pem"))?,
        &read(&s.join("client.pem"))?,
        &read(&s.join("client.key"))?,
    )?)
}

pub(crate) fn outcome<T: serde::Serialize, E: std::fmt::Display>(
    r: Result<T, E>,
) -> serde_json::Value {
    match r {
        Ok(v) => {
            serde_json::json!({ "ok": serde_json::to_value(v).unwrap_or(serde_json::Value::Null) })
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    }
}

pub(crate) fn is_unavailable(e: &GuestClientError) -> bool {
    matches!(e, GuestClientError::Http { status: 503, .. })
}

/// Endpoint results of `check`, with the pass/fail verdict per endpoint.
#[derive(Default)]
struct Checks {
    results: serde_json::Map<String, serde_json::Value>,
    failures: Vec<String>,
}

impl Checks {
    /// An endpoint that must answer successfully.
    fn required<T: serde::Serialize>(&mut self, name: &str, r: Result<T, GuestClientError>) {
        if let Err(e) = &r {
            self.failures.push(format!("{name}: {e}"));
        }
        self.results.insert(name.to_owned(), outcome(r));
    }

    /// An endpoint that needs a plugin the nano image does not ship
    /// (Squid, c-icap, Suricata): success or 503 `service_unavailable`
    /// pass, anything else fails.
    fn plugin<T: serde::Serialize>(&mut self, name: &str, r: Result<T, GuestClientError>) {
        if let Err(e) = &r
            && !is_unavailable(e)
        {
            self.failures
                .push(format!("{name}: expected success or 503, got {e}"));
        }
        self.results.insert(name.to_owned(), outcome(r));
    }
}

/// `check`: the read-only guestd endpoints, a config read, and an
/// idempotent config apply (the same owned sections as the initial
/// document, so nothing changes on the guest).
async fn check(a: &Args) -> Result<()> {
    let state = a.path("state")?;
    let cfg = qa_config();
    let client = guest_client(&state, &cfg)?;
    let mut c = Checks::default();
    c.required("GET /v1/health", client.health().await);
    c.plugin("GET /v1/limits", client.limits().await);
    c.required("GET /v1/leases", client.leases().await);
    c.plugin("GET /v1/quarantine", client.quarantine().await);
    c.plugin(
        "GET /v1/cache/inventory",
        client.cache_inventory(None).await,
    );
    c.required("GET /v1/content/versions", client.content_versions().await);
    c.plugin("GET /v1/ids/rules", client.ids_rules().await);
    c.required("GET /v1/inspection-trust", client.inspection_trust().await);
    let export = client
        .export_config(ConfigExportQuery {
            include_ca_keys: false,
        })
        .await;
    if let Err(e) = &export {
        c.failures.push(format!("GET /v1/config/export: {e}"));
    }
    let export_summary = match &export {
        Ok(e) => {
            let v = serde_json::to_value(e)?;
            let xml = v
                .get("xml")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_owned();
            if !xml.is_empty() {
                write_private(&state.join("secrets/exported-config.xml"), xml.as_bytes())?;
            }
            serde_json::json!({ "ok": { "bytes": xml.len(), "fields": v.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()) } })
        }
        Err(e) => serde_json::json!({ "error": e.to_string() }),
    };
    c.results
        .insert("GET /v1/config/export".into(), export_summary);

    let caps = caps()?;
    let map = InterfaceMap::assign(&cfg, None)?;
    let rules = rules(&cfg, &map, "base")?;
    let ctx = RenderContext {
        cfg: &cfg,
        map: &map,
        caps,
        dhcp: caps.dhcp_backend(None),
        rules: &rules,
        pppoe_password: None,
        webgui_certref: DEFAULT_WEBGUI_CERTREF,
        previous_map: None,
    };
    let apply = render_sections(&ctx)?.to_config_apply()?;
    let paths: Vec<String> = apply.sections.iter().map(|s| s.xpath.clone()).collect();
    let reloads: Vec<String> = apply.reloads.iter().map(|r| format!("{r:?}")).collect();
    let applied = client.apply_config(&apply).await;
    if let Err(e) = &applied {
        c.failures.push(format!("POST /v1/config/apply: {e}"));
    }
    c.results.insert(
        "POST /v1/config/apply (idempotent re-apply)".into(),
        serde_json::json!({ "sections": paths, "reloads": reloads, "result": outcome(applied) }),
    );
    c.required("GET /v1/health (after apply)", client.health().await);
    c.results
        .insert("failures".into(), serde_json::json!(c.failures));
    evidence(
        &state,
        "guestd-checks.json",
        &serde_json::Value::Object(c.results),
    )?;
    if !c.failures.is_empty() {
        bail!(
            "{} guestd check(s) failed:\n  {}",
            c.failures.len(),
            c.failures.join("\n  ")
        );
    }
    println!("[driver] all guestd checks passed");
    Ok(())
}

/// Logs in with the provisioned root password and runs `commands` (one
/// console session); the transcript goes to `evidence/<transcript>`.
pub(crate) async fn console_run(
    state: &Path,
    addr: SocketAddr,
    commands: &[String],
    timeout: Duration,
    transcript: &str,
) -> Result<Vec<vop_opnsense::bootstrap::ConsoleCommandOutput>> {
    let caps = caps()?;
    let mut bc = BootstrapConfig::new(caps.freebsd_major);
    bc.stage_timeout = timeout;
    let pw = state.join("secrets/root-password");
    if pw.exists() {
        bc.password = Secret::new(read(&pw)?.trim().to_owned());
        bc.redact = vec![bc.password.clone()];
    }
    let stream = TcpStream::connect(addr).await.context("console")?;
    let mut automaton = Automaton::new(stream, bc)?;
    let run = automaton.diagnose(commands).await;
    write_public(
        &state.join("evidence").join(transcript),
        automaton.into_transcript().render().as_bytes(),
    )?;
    Ok(run?)
}

/// Non-empty, non-comment lines of a command file.
pub(crate) fn command_lines(path: &Path) -> Result<Vec<String>> {
    Ok(read(path)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect())
}

/// `console`: logs in with the provisioned root password and runs the
/// read-only FG check commands (one per line in the file).
async fn console(a: &Args) -> Result<()> {
    let state = a.path("state")?;
    let addr: SocketAddr = a.get("console")?.parse()?;
    let commands = command_lines(&a.path("commands")?)?;
    let out = console_run(
        &state,
        addr,
        &commands,
        a.secs("timeout", 300)?,
        "console-transcript.log",
    )
    .await?;
    let list: Vec<serde_json::Value> = out
        .iter()
        .map(
            |c| serde_json::json!({ "command": c.command, "status": c.status, "output": c.output }),
        )
        .collect();
    evidence(
        &state,
        "console-checks.json",
        &serde_json::Value::Array(list),
    )?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = argv.split_first().ok_or_else(|| {
        anyhow!(
            "usage: vop-live-vm <render|provision|check|console|preflight|activate|verify> --state DIR ..."
        )
    })?;
    let args = Args::parse(rest)?;
    match cmd.as_str() {
        "render" => render(&args),
        "provision" => provision(&args).await,
        "check" => check(&args).await,
        "console" => console(&args).await,
        "activate" => activate::activate(&args).await,
        "preflight" => activate::preflight_only(&args).await,
        "export-secrets" => activate::export_secrets(&args).await,
        "verify" => verify::verify(&args).await,
        other => bail!("unknown subcommand {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qa_vcpus_default_override_and_bounds() {
        assert_eq!(qa_vcpus(None), QA_DEFAULT_VCPUS);
        assert_eq!(qa_vcpus(Some("8")), 8);
        assert_eq!(qa_vcpus(Some(" 2 ")), 2);
        assert_eq!(qa_vcpus(Some("0")), QA_DEFAULT_VCPUS);
        assert_eq!(qa_vcpus(Some("17")), QA_DEFAULT_VCPUS);
        assert_eq!(qa_vcpus(Some("many")), QA_DEFAULT_VCPUS);
    }
}
