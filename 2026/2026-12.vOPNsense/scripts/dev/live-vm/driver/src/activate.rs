//! Requirements: QUAL-001, PRE-003, IMG-002, CFG-001, DAT-003, FG-03, FG-04, FG-08
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422f6059-b556-4112-a4f9-9cb53aa8b579
//!
//! `vop-live-vm activate`: the controller-driven activation of the QA guest
//! (design 11.2 steps 3–5 and 7.3), run through the `vopnsensed` library
//! with its production code paths:
//!
//! 1. a controller [`AppContext`] in a private state directory with a
//!    temporary runtime root, a master key, the system clock and the real
//!    guestd / OPNsense API links. Host-side effects (hypervisor, privileged
//!    helper) are the controller's fakes: the QA host must not be changed,
//!    and the VM, bridges and networks are created by run.sh as isolated
//!    `vop-qa-*` libvirt objects instead;
//! 2. `provision::preflight_packages`: the plugin packages and their
//!    dependency closure from the official OPNsense mirror into the
//!    runtime root's offline package cache (catalogue checksums; the
//!    catalogue signature is verified by the guest's `pkg` against the
//!    image's trusted fingerprints, and by `verify-pkgsite` on the host);
//! 3. `provision::bootstrap`: console automaton, first boot with the
//!    bundle server and the package repository server on the QA management
//!    network, guestd over mTLS, the pinned OPNsense API and the plugin
//!    installation from the offline repository;
//! 4. the runtime wiring (inspection CA backend, probe key), the CA
//!    distribution to the guest trust store and the cache capacity facts;
//! 5. the full desired configuration through `ConfigTxn` (draft, plan,
//!    approve, apply), i.e. the `ApplyPipeline` of the
//!    configuration & security area against the live guest.
//!
//! The only adaptation of the production provisioning I/O is the console
//! transport (a TCP socket on 127.0.0.1 instead of the unix socket under
//! `/run/vopnsense`, which needs the privileged helper). The OPNsense API
//! client is the production one (`SysProvisionIo::connect_api`, HTTP/2 by
//! ALPN since lighttpd on 26.7 corrupts large HTTP/1.x answers).

use crate::{QA_LAN_NIC, QA_WAN_NIC, evidence, qa_config, write_private, write_public};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use uuid::Uuid;
use vop_contracts::api::{ApplyDraft, ApproveDraft, CreateDraft};
use vop_contracts::privileged::ApprovalKey;
use vop_domain::Secret;
use vop_domain::config::DesiredConfig;
use vop_domain::network::{MacAddr, NicIdentity, NicKind};
use vop_domain::operation::OperationState;
use vop_opnsense::api::ApiCredentials;
use vop_storage::runtime_root::RuntimeRoot;
use vop_storage::secrets::MasterKey;
use vopnsensed::app::{AppContext, AppState, Ports, Settings};
use vopnsensed::areas::lifecycle::ports::{BootstrapRequest, PreparedImage, Reporter};
use vopnsensed::areas::lifecycle::provision::{
    self, ConsoleIo, Firmware, GuestFacts, ProvisionIo, secret_ids,
};
use vopnsensed::areas::lifecycle::sys::provision::SysProvisionIo;
use vopnsensed::auth::FakeAccounts;
use vopnsensed::clock::{Clock, SystemClock};
use vopnsensed::guest::{GuestLink, OpnApiLink};
use vopnsensed::privileged_client::FakePrivileged;

/// Release of the verified nano image.
const RELEASE: &str = crate::RELEASE;
/// Installs the QA ClamAV database: one MD5 signature of the 68-byte
/// EICAR test file (no real signatures can be fetched without Internet).
const QA_CLAMAV_DB_COMMAND: &str = "install -d -o clamav -g clamav -m 0755 /var/db/clamav && \
printf '%s\\n' '44d88612fea8a8f36de82e1278abb02f:68:Vop.QA.Eicar-Test-File' >/var/db/clamav/vop-qa-eicar.hdb && \
chown clamav:clamav /var/db/clamav/vop-qa-eicar.hdb && echo VOP_OK";
/// QA-only attempt to satisfy the `clamav_clamd` rc precheck offline: the
/// QA hash database is packed with `sigtool --build --unsigned` into a
/// `.cud` and installed as `main.cld` (plain tar after the 512-byte header,
/// as freshclam writes `.cld` files; the gzip form as a fallback), each
/// variant first loaded with `clamscan -d`. Informational: prints
/// `VOP_CLD=plain|gzip|none`; nothing is installed when neither loads.
/// sigtool counts the signatures of `main.*` files only, so the hash
/// database is packed as `main.hdb` (live: "Signatures in main db files:
/// 0, loaded by libclamav: 1"). One short line per step: the console keeps a 384-byte receive ring
/// (`vop_opnsense::bootstrap::MAX_DIAGNOSTIC_COMMAND`); the session's shell
/// keeps `$v` and the working directory between the lines.
const QA_CLAMAV_CLD_COMMANDS: [&str; 5] = [
    "rm -rf /tmp/vopqa-cld && mkdir -m 700 /tmp/vopqa-cld && cd /tmp/vopqa-cld && \
cp /var/db/clamav/vop-qa-eicar.hdb main.hdb && echo 'vOPNsense QA-only test database' > COPYING",
    "printf 'vop-qa\\n' | timeout 60 sigtool --build=main.cud --unsigned --no-cdiff >build.log 2>&1; \
echo VOP_CLD_BUILD_RC=$?; tail -n 5 build.log; ls -l",
    "v=none; [ -s main.cud ] && { head -c 512 main.cud; tail -c +513 main.cud | gzip -dc; } > plain.cld 2>/dev/null; \
cp main.cud gzip.cld 2>/dev/null; true",
    "for c in plain gzip; do timeout 60 clamscan --no-summary -d $c.cld /etc/hosts </dev/null >/dev/null 2>&1 && \
{ v=$c; break; }; done; echo VOP_CLD=$v",
    "[ $v = none ] || install -o clamav -g clamav -m 0644 $v.cld /var/db/clamav/main.cld; cd / && rm -rf /tmp/vopqa-cld; true",
];
/// The client utility scripts of the source tree (packaging installs them
/// to `<release>/share/client`).
const CLIENT_SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../client");
/// Operator recorded for the QA run's approvals.
const QA_OPERATOR: &str = "vop-qa";

/// Production provisioning I/O with the console on a local TCP socket.
struct QaIo {
    inner: SysProvisionIo,
    console: SocketAddr,
}

#[async_trait]
impl ProvisionIo for QaIo {
    fn guest_bundle(&self, freebsd_major: u32) -> Result<PathBuf, String> {
        self.inner.guest_bundle(freebsd_major)
    }
    async fn open_console(&self) -> Result<Box<dyn ConsoleIo>, String> {
        let s = TcpStream::connect(self.console)
            .await
            .map_err(|e| format!("console {}: {e}", self.console))?;
        Ok(Box::new(s))
    }
    async fn store_secrets(
        &self,
        root: &Path,
        items: Vec<(String, Secret<String>)>,
    ) -> Result<(), String> {
        self.inner.store_secrets(root, items).await
    }
    async fn secret(&self, root: &Path, id: &str) -> Result<Option<Secret<String>>, String> {
        self.inner.secret(root, id).await
    }
    fn connect_guest(
        &self,
        link: &GuestLink,
        addr: SocketAddr,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<(), String> {
        self.inner
            .connect_guest(link, addr, ca_pem, cert_pem, key_pem)
    }
    fn connect_api(
        &self,
        link: &OpnApiLink,
        addr: SocketAddr,
        creds: ApiCredentials,
        pin: [u8; 32],
    ) -> Result<Arc<dyn Firmware>, String> {
        self.inner.connect_api(link, addr, creds, pin)
    }
    async fn extract_packagesite(&self, archive: &Path) -> Result<String, String> {
        self.inner.extract_packagesite(archive).await
    }
}

/// Lifecycle facts for the apply pipeline. The QA VM was defined by
/// run.sh (with the resources of [`crate::qa_config`]) as an isolated
/// `vop-qa-*` domain, so a resource change is only recorded; the role NICs
/// come from the configuration's identities.
/// The host NIC names are the configuration's identities (fake host
/// NICs: the host side goes to the fake privileged helper), the guest
/// MACs those of the rendered QA domain.
struct QaHooks {
    macs: Option<(MacAddr, MacAddr)>,
}

#[async_trait]
impl vopnsensed::areas::config_security::ports::LifecycleHooks for QaHooks {
    fn host_nics(&self, cfg: &DesiredConfig) -> Option<vop_network::HostNics> {
        vop_network::HostNics::from_config(cfg).ok()
    }
    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)> {
        self.macs
    }
    async fn define_vm(
        &self,
        _actor: &vop_domain::ids::Actor,
        cfg: &DesiredConfig,
    ) -> Result<(), String> {
        println!(
            "[hooks] VM definition recorded (the QA domain is managed by run.sh): {:?}",
            cfg.resources
        );
        Ok(())
    }
}

/// MACs of the WAN and LAN interfaces (`vtnet0`, `vtnet1`) of the rendered
/// QA domain (`work/domain.xml`), found by their `vop-qa-*` networks.
fn domain_macs(xml: &str) -> Option<(MacAddr, MacAddr)> {
    let mac_of = |net: &str| {
        xml.split("<interface ").skip(1).find_map(|block| {
            let block = block.split("</interface>").next()?;
            if !block.contains(&format!("<source network=\"{net}\"/>")) {
                return None;
            }
            let rest = block.split("<mac address=\"").nth(1)?;
            rest.split('"').next()?.parse::<MacAddr>().ok()
        })
    };
    Some((mac_of(crate::QA_WAN_NET)?, mac_of(crate::QA_LAN_NET)?))
}

/// Paths of one activation run below the QA state directory.
pub struct Layout {
    state: PathBuf,
    runtime: PathBuf,
    pkgcache: PathBuf,
    master_key: PathBuf,
    root_uuid: PathBuf,
    controller: PathBuf,
}

impl Layout {
    pub fn new(state: &Path) -> Self {
        Layout {
            state: state.to_owned(),
            runtime: state.join("runtime"),
            pkgcache: state.join("pkgcache"),
            master_key: state.join("secrets/master.key"),
            root_uuid: state.join("work/runtime-root.uuid"),
            controller: state.join("controller"),
        }
    }
}

/// The configuration the QA guest is activated with: the controller's
/// defaults (management 10.255.253.0/30, untagged LAN, IDS, explicit and
/// transparent proxy, cache) with small resources, NIC identities for the
/// isolated QA networks, the shipped exclusion policy approved and the
/// derived antivirus limits approved.
/// With `client` (the optional LAN client VM, `client.sh`), the WAN is
/// static on the QA origin's network (the origin is the gateway, IPv4 and
/// IPv6), the LAN has the static ULA prefix [`crate::steady::LAN_PREFIX6`]
/// with SLAAC plus DHCPv6 (assisted RA), the client's MAC has its DHCP
/// reservation on LAN, and the SNI exclusion
/// [`crate::steady::EXCLUDED_HOST`] is part of the approved policy.
pub fn activation_config(runtime_root: &Path, client: bool) -> Result<DesiredConfig> {
    use vop_domain::config::{
        Dhcp6Range, ExclusionCategory, ExclusionEntry, ExclusionTarget, RaMode, V6Addressing,
        V6NetCfg, Wan6,
    };
    let mut cfg = qa_config();
    if client {
        cfg.wan.mode4 = vop_domain::config::WanMode::Static4 {
            addr: crate::steady::WAN_ADDR
                .parse()
                .map_err(|e| anyhow!("{}: {e}", crate::steady::WAN_ADDR))?,
            gw: crate::steady::ORIGIN_IP,
        };
        cfg.wan.v6 = Wan6::Static6 {
            addr: crate::steady::WAN_ADDR6
                .parse()
                .map_err(|e| anyhow!("{}: {e}", crate::steady::WAN_ADDR6))?,
            gw: crate::steady::ORIGIN_IP6,
            prefix: None,
        };
        let lan = cfg
            .lan
            .untagged
            .as_mut()
            .ok_or_else(|| anyhow!("the default configuration has no untagged LAN"))?;
        lan.v6 = Some(V6NetCfg {
            addressing: V6Addressing::Static {
                prefix: crate::steady::LAN_PREFIX6
                    .parse()
                    .map_err(|e| anyhow!("{}: {e}", crate::steady::LAN_PREFIX6))?,
                gateway: crate::steady::LAN_GW6,
            },
            ra: RaMode::Assisted,
            dhcp6_range: Some(Dhcp6Range {
                start: crate::steady::DHCP6_START,
                end: crate::steady::DHCP6_END,
            }),
        });
        lan.reservations.push(vop_domain::config::Reservation {
            mac: crate::steady::CLIENT_MAC
                .parse()
                .map_err(|e| anyhow!("{}: {e:?}", crate::steady::CLIENT_MAC))?,
            ip: crate::steady::CLIENT_IP,
            hostname: Some("vop-qa-client".into()),
            duid: None,
            ipv6: None,
        });
    }
    cfg.storage.runtime_root = Some(runtime_root.to_owned());
    cfg.interfaces.wan = Some(nic("0000:00:03.0", "52:54:00:51:00:01", QA_WAN_NIC)?);
    cfg.interfaces.lan = Some(nic("0000:00:04.0", "52:54:00:51:00:02", QA_LAN_NIC)?);
    let now = vop_domain::UtcTimestamp::now();
    let catalogue = vop_proxy::exclusions::ExclusionCatalogue::default_catalogue()?;
    let mut proposal = catalogue.proposal();
    if client {
        proposal.entries.push(ExclusionEntry {
            category: ExclusionCategory::Custom,
            target: ExclusionTarget::Domain {
                name: crate::steady::EXCLUDED_HOST.to_owned(),
            },
            reason: "QA: SNI exclusion check (spliced, never bumped)".to_owned(),
        });
    }
    cfg.exclusions = vop_proxy::exclusions::approve(&proposal, QA_OPERATOR, now)?;
    let children = vop_malware::cicap_conf::CicapSettings::default().icap_children();
    let derivation = vop_malware::limits::derive_limits(
        &vop_malware::limits::ResourceInputs::from_config(&cfg, children),
        &vop_malware::limits::ComponentMaxima::stock(),
    )?;
    cfg.av.approved_limits = Some(derivation.proposal);
    let issues = cfg.validate();
    if issues
        .iter()
        .any(|i| i.severity == vop_domain::validation::IssueSeverity::Error)
    {
        bail!("the QA activation configuration is invalid: {issues:?}");
    }
    Ok(cfg)
}

fn nic(pci: &str, mac: &str, name: &str) -> Result<NicIdentity> {
    Ok(NicIdentity {
        pci_path: pci.to_owned(),
        perm_mac: mac.parse().map_err(|e| anyhow!("{mac}: {e:?}"))?,
        name: name.to_owned(),
        kind: NicKind::Ethernet,
    })
}

/// Opens the runtime root of an earlier run (same master key), or
/// initializes a fresh one. The package cache lives outside the root
/// (`<state>/pkgcache`, linked in) so verified downloads survive teardown.
fn runtime_root(l: &Layout) -> Result<(RuntimeRoot, MasterKey)> {
    std::fs::create_dir_all(&l.pkgcache)?;
    if l.master_key.is_file() && l.root_uuid.is_file() && l.runtime.is_dir() {
        let uuid: Uuid = std::fs::read_to_string(&l.root_uuid)?.trim().parse()?;
        let key = MasterKey::load_from_path(&l.master_key)?;
        let root = RuntimeRoot::open(&l.runtime, uuid).context("reopening the QA runtime root")?;
        println!(
            "[driver] resuming with the runtime root {}",
            l.runtime.display()
        );
        return Ok((root, key));
    }
    if l.runtime.exists() {
        std::fs::remove_dir_all(&l.runtime)?;
    }
    let root =
        RuntimeRoot::initialize_new(&l.runtime).context("initializing the QA runtime root")?;
    let raw = random_key()?;
    write_private(&l.master_key, hex::encode(raw).as_bytes())?;
    let key = MasterKey::from_bytes(raw);
    write_public(&l.root_uuid, root.uuid().to_string().as_bytes())?;
    let guest = l.runtime.join("guest");
    std::fs::create_dir_all(&guest)?;
    std::os::unix::fs::symlink(&l.pkgcache, guest.join("pkgcache"))?;
    println!("[driver] new runtime root {}", l.runtime.display());
    Ok((root, key))
}

/// The controller application for the QA run.
fn controller(l: &Layout, root: RuntimeRoot, key: MasterKey) -> Result<AppState> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let approval =
        ApprovalKey::new(random_key()?.to_vec()).map_err(|e| anyhow!("approval key: {e}"))?;
    let accounts = Arc::new(FakeAccounts::new());
    let uid = nix_uid();
    accounts.add_user(uid, QA_OPERATOR, &[vop_contracts::api::ADMIN_GROUP]);
    let ports = Ports {
        hypervisor: Arc::new(vop_virt::fake::FakeHypervisor::new()),
        privileged: Arc::new(FakePrivileged::with_key(approval.clone(), clock.clone())),
        guest: Arc::new(GuestLink::new()),
        opn_api: Arc::new(OpnApiLink::new()),
        host: vop_host::sys::real_deps(),
        accounts,
    };
    let settings = Settings::in_dir(vopnsensed::app::Mode::Normal, &l.controller);
    let tls = vopnsensed::admin_tls::ephemeral(time::OffsetDateTime::now_utc())?;
    let ctx = AppContext::build(settings, ports, clock, approval, tls, Some(root))?;
    ctx.secrets.set_master_key(key);
    ctx.config_txn
        .set_pipeline(vopnsensed::areas::config_security::apply_pipeline(&ctx));
    let macs = std::fs::read_to_string(l.state.join("work/domain.xml"))
        .ok()
        .and_then(|x| domain_macs(&x));
    ctx.areas
        .config_security
        .set_lifecycle_hooks(Arc::new(QaHooks { macs }));
    Ok(ctx)
}

/// 32 random bytes from the kernel.
fn random_key() -> Result<[u8; 32]> {
    let mut k = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut k)?;
    Ok(k)
}

fn nix_uid() -> u32 {
    std::fs::metadata("/proc/self")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap_or(1000)
}

pub(crate) fn actor() -> vop_domain::ids::Actor {
    vop_domain::ids::Actor {
        uid: nix_uid(),
        user: QA_OPERATOR.to_owned(),
    }
}

fn reporter(log: &'static str) -> Reporter {
    Arc::new(move |m| println!("[{log}] {m}"))
}

/// Exports what the `check` and `console` subcommands need (0600 files
/// in `<state>/secrets`, deleted by the teardown).
async fn export_link_secrets(io: &QaIo, l: &Layout, facts: &GuestFacts) -> Result<()> {
    let s = l.state.join("secrets");
    let get = |id: &'static str| async move {
        io.secret(&l.runtime, id)
            .await
            .map_err(|e| anyhow!("{e}"))?
            .ok_or_else(|| anyhow!("secret {id} missing"))
    };
    write_private(
        &s.join("root-password"),
        get(secret_ids::ROOT_PASSWORD).await?.expose().as_bytes(),
    )?;
    write_private(
        &s.join("client.key"),
        get(secret_ids::MTLS_CLIENT_KEY).await?.expose().as_bytes(),
    )?;
    write_private(&s.join("api-key"), facts.api_key.as_bytes())?;
    write_private(
        &s.join("api-secret"),
        get(secret_ids::API_SECRET).await?.expose().as_bytes(),
    )?;
    write_private(&s.join("mgmt-ca.pem"), facts.mgmt_ca_pem.as_bytes())?;
    write_private(&s.join("client.pem"), facts.client_cert_pem.as_bytes())?;
    write_private(&s.join("webgui-sha256"), facts.webgui_sha256.as_bytes())?;
    Ok(())
}

/// Release directory with the bundle at `share/guest/` (as packaging lays
/// it out), so `SysProvisionIo::guest_bundle` selects it unchanged.
fn release_dir(state: &Path, bundle: &Path) -> Result<PathBuf> {
    let release = state.join("work/release");
    let guest = release.join("share/guest");
    if guest.exists() {
        std::fs::remove_dir_all(&guest)?;
    }
    std::fs::create_dir_all(&guest)?;
    let name = bundle
        .file_name()
        .ok_or_else(|| anyhow!("bundle has no file name"))?;
    std::fs::copy(bundle, guest.join(name))?;
    Ok(release)
}

/// `activate`.
pub async fn activate(a: &crate::Args) -> Result<()> {
    let state = a.path("state")?;
    let console: SocketAddr = a.get("console")?.parse()?;
    let bundle = a.path("bundle")?;
    let image = a.path("image")?;
    let timeout = a.secs("timeout", 900)?;
    let l = Layout::new(&state);
    let (root, key) = runtime_root(&l)?;
    let client_script = a.get("client").ok().map(PathBuf::from);
    let cfg = activation_config(root.path(), client_script.is_some())?;
    write_public(
        &state.join("evidence/activation-config.json"),
        serde_json::to_string_pretty(&cfg)?.as_bytes(),
    )?;
    let ctx = controller(&l, root, key)?;
    let io = QaIo {
        inner: SysProvisionIo {
            release: Some(release_dir(&state, &bundle)?),
            console_socket: PathBuf::from("/nonexistent/console.sock"),
            secrets: ctx.secrets.clone(),
        },
        console,
    };

    // 1. Offline plugin package cache (host uplink, official mirror).
    // With `--skip-preflight 1` (controller-VM mode, run.sh
    // VOP_QA_CONTROLLER=vm) the host already filled `<state>/pkgcache`
    // with `vop-live-vm preflight`; this side has no uplink.
    if a.get("skip-preflight").is_ok() {
        if !l.pkgcache.join(".catalogue").is_dir() {
            bail!(
                "--skip-preflight: no prepared package cache in {}",
                l.pkgcache.display()
            );
        }
        println!("[preflight] package cache prepared by the host (vop-live-vm preflight)");
    } else {
        let summary = preflight(&io, &l, &cfg).await?;
        evidence(&state, "pkgcache.json", &serde_json::to_value(&summary)?)?;
    }

    // 2. Console bootstrap, guestd, OPNsense API, plugins.
    let uuid: Uuid = crate::read(&state.join("work/domain.uuid"))?
        .trim()
        .parse()?;
    let image_sha = crate::read(&state.join("evidence/image.sha256"))?
        .trim()
        .to_owned();
    let req = BootstrapRequest {
        config: cfg.clone(),
        runtime_root: l.runtime.clone(),
        vm_uuid: uuid,
        image: PreparedImage {
            version: RELEASE.to_owned(),
            path: image,
            sha256: image_sha,
            ids_sha256: None,
            av_sha256: None,
        },
        stage_timeout: timeout,
        poll: Duration::from_secs(5),
    };
    let boot = provision::bootstrap(
        &io,
        &req,
        &ctx.ports.guest,
        &ctx.ports.opn_api,
        &reporter("bootstrap"),
    )
    .await;
    let transcript = l.runtime.join(provision::TRANSCRIPT_FILE);
    if transcript.is_file() {
        std::fs::copy(&transcript, state.join("evidence/bootstrap-transcript.log"))?;
    }
    let facts = boot.map_err(|e| anyhow!("provisioning: {e}"))?;
    export_link_secrets(&io, &l, &facts).await?;
    evidence(
        &state,
        "provision-facts.json",
        &serde_json::to_value(&facts)?,
    )?;
    let health = ctx.ports.guest.client()?.health().await?;
    evidence(
        &state,
        "guestd-health-provisioned.json",
        &serde_json::to_value(&health)?,
    )?;

    // QA-only: the guest has no Internet, so freshclam cannot fetch the
    // ClamAV databases; clamd gets a one-signature database (the EICAR
    // test file's MD5) so it can start and the end-to-end AV path can be
    // exercised. Recorded as such in docs/qualification.md.
    let sig = crate::console_run(
        &state,
        console,
        &[QA_CLAMAV_DB_COMMAND.to_owned()],
        Duration::from_secs(120),
        "clamav-test-db-transcript.log",
    )
    .await?;
    if !sig
        .iter()
        .all(|c| c.status == 0 && c.output.contains("VOP_OK"))
    {
        bail!("installing the QA ClamAV test database failed: {sig:?}");
    }
    println!("[driver] QA ClamAV test database installed");
    // Optional: real ClamAV databases and ET Open rules from the host's
    // QA content cache (qa-content.sh), verified on the guest before they
    // are installed (sigtool, SHA-256 of the cached files).
    let real_clamav = match a.get("qa-content").ok() {
        Some(dir) => {
            let host = IpAddr::V4(cfg.mgmt.host4);
            let got = crate::qa_content::install(&state, console, host, Path::new(dir)).await?;
            println!(
                "[driver] QA content installed: ClamAV databases {}, ET Open rules {}",
                got.clamav, got.ids
            );
            got.clamav
        }
        None => false,
    };
    // Informational: a failure of the experiment does not stop the
    // activation (the rc refusal is then tolerated by guestd). Not needed
    // once the real databases are installed.
    let variant = if real_clamav {
        "not needed (real ClamAV databases installed)".to_owned()
    } else {
        match crate::console_run(
            &state,
            console,
            &QA_CLAMAV_CLD_COMMANDS.map(str::to_owned),
            Duration::from_secs(240),
            "clamav-test-cld-transcript.log",
        )
        .await
        {
            Ok(cld) => cld
                .iter()
                .flat_map(|c| c.output.lines())
                .find_map(|l| l.trim().strip_prefix("VOP_CLD="))
                .unwrap_or("unknown")
                .to_owned(),
            Err(e) => format!("not run ({e})"),
        }
    };
    println!("[driver] QA ClamAV main.cld for the rc precheck: {variant}");

    // 3. Runtime wiring, inspection CA, probe key, cache capacity.
    // Production wiring deps: RSA keys of the inspection CA through
    // `openssl genpkey` (fixed argv), the host sampler over /proc.
    // The QA controller has no installed release (`<release>/share/client`):
    // the enrollment package takes the client utility scripts from the
    // source tree (scripts/client), as packaging installs them.
    let mut deps = vopnsensed::sys::wiring::production_deps(&ctx);
    if deps.scripts.is_none() {
        let dir = a
            .get("client-scripts")
            .map_or_else(|_| PathBuf::from(CLIENT_SCRIPTS), PathBuf::from);
        deps.scripts = Some(
            vop_certs::export::ClientScripts::from_dir(&dir)
                .map_err(|e| anyhow!("client scripts {}: {e}", dir.display()))?,
        );
    }
    vopnsensed::wiring::wire_runtime(&ctx, deps).map_err(|e| anyhow!("runtime wiring: {e}"))?;
    match vopnsensed::areas::proxy_ca_cache::ca::distribute_now(&ctx, Some(&cfg)).await {
        Ok(m) => println!(
            "[wiring] inspection CA: {}",
            m.unwrap_or_else(|| "not available".into())
        ),
        Err(e) => println!("[wiring] inspection CA distribution failed: {}", e.0),
    }
    if let Some(m) = vopnsensed::wiring::deliver_probe_key(&ctx).await {
        println!("[wiring] {m}");
    }
    match vopnsensed::areas::proxy_ca_cache::cache::capacity_now(&ctx) {
        Ok(r) => println!("[wiring] cache store {} bytes", r.squid_cache_dir.get()),
        Err(e) => println!("[wiring] cache capacity unknown: {}", e.0.message),
    }

    // 4. The full configuration through the apply pipeline.
    let op = apply(&ctx, &state, cfg).await?;
    let health = ctx.ports.guest.client()?.health().await;
    evidence(
        &state,
        "guestd-health-activated.json",
        &crate::outcome(health),
    )?;
    let snapshot = ctx.state.tick();
    evidence(
        &state,
        "controller-state.json",
        &serde_json::json!({
            "snapshot": snapshot,
            "alarms": ctx.state.alarms(),
            "capabilities": ctx.state.capabilities(),
        }),
    )?;
    if op.state != OperationState::Succeeded {
        bail!(
            "configuration apply ended {:?}: {} (see evidence/apply-operation.json)",
            op.state,
            op.message.unwrap_or_default()
        );
    }
    println!("[driver] activation complete: configuration applied through the controller pipeline");

    // 5. Steady state: the areas' background work and the first IDS
    // policy push (payload Suricata from the received rule inventory).
    crate::steady::steady_state(&ctx, &state).await?;
    let mut failed = Vec::new();
    if let Some(script) = client_script {
        // QA only: Squid must trust the isolated QA origin's CA for the
        // HTTPS inspection checks (docs/qualification.md).
        if let Err(e) = crate::steady::qa_trust_origin_ca(&state, console, &script).await {
            failed.push(format!("QA origin CA trust: {e:#}"));
        }
        match crate::steady::client_phase(&ctx, &state, script).await {
            Ok(checks) => {
                failed.extend(checks.iter().filter(|c| !c.pass).map(|c| c.name.to_owned()))
            }
            Err(e) => failed.push(format!("client phase: {e:#}")),
        }
    }
    let health = ctx.ports.guest.client()?.health().await;
    evidence(&state, "guestd-health-steady.json", &crate::outcome(health))?;
    evidence(
        &state,
        "controller-state-steady.json",
        &serde_json::json!({
            "snapshot": ctx.state.tick(),
            "alarms": ctx.state.alarms(),
            "capabilities": ctx.state.capabilities(),
            "operations": ctx.ops.list(50).map_err(|e| anyhow!("{}", e.message))?,
        }),
    )?;
    if !failed.is_empty() {
        bail!("LAN client checks failed: {}", failed.join(", "));
    }
    println!("[driver] steady state reached");
    Ok(())
}

/// Fills the runtime root's offline package cache from the official
/// mirror (the catalogue is always fetched; cached files are kept).
async fn preflight(
    io: &QaIo,
    l: &Layout,
    cfg: &DesiredConfig,
) -> Result<provision::PkgCacheSummary> {
    let fetch = vop_opnsense::sys::http::ReqwestFetcher::new()?;
    let mirror = reqwest::Url::parse(vop_opnsense::images::DEFAULT_MIRROR)?;
    provision::preflight_packages(
        io,
        &fetch,
        &mirror,
        &l.runtime,
        cfg,
        RELEASE,
        &reporter("preflight"),
    )
    .await
    .context("package preflight")
}

/// `preflight`: only the offline package cache (`<state>/pkgcache`), on
/// the host with its uplink, for an activation that runs elsewhere
/// (`activate --skip-preflight` in the QA client VM; run.sh
/// `VOP_QA_CONTROLLER=vm`).
pub async fn preflight_only(a: &crate::Args) -> Result<()> {
    let state = a.path("state")?;
    let l = Layout::new(&state);
    let (root, _key) = runtime_root(&l)?;
    let cfg = activation_config(root.path(), true)?;
    let io = QaIo {
        inner: SysProvisionIo {
            release: None,
            console_socket: PathBuf::from("/nonexistent"),
            secrets: Arc::new(vopnsensed::secrets::SecretService::default()),
        },
        console: SocketAddr::from(([127, 0, 0, 1], 0)),
    };
    let summary = preflight(&io, &l, &cfg).await?;
    evidence(&state, "pkgcache.json", &serde_json::to_value(&summary)?)?;
    Ok(())
}

/// `export-secrets`: re-exports the link secrets of a provisioned QA
/// guest from the runtime root's secret store (diagnostics after a failed
/// activation step; the files are 0600 and deleted by the teardown).
pub async fn export_secrets(a: &crate::Args) -> Result<()> {
    let state = a.path("state")?;
    let l = Layout::new(&state);
    let (_root, key) = runtime_root(&l)?;
    let secrets = Arc::new(vopnsensed::secrets::SecretService::default());
    secrets.set_master_key(key);
    let io = QaIo {
        inner: SysProvisionIo {
            release: None,
            console_socket: PathBuf::from("/nonexistent"),
            secrets,
        },
        console: SocketAddr::from(([127, 0, 0, 1], 0)),
    };
    let facts = GuestFacts::load(&l.runtime)
        .map_err(|e| anyhow!("{e}"))?
        .ok_or_else(|| anyhow!("the guest was not provisioned"))?;
    export_link_secrets(&io, &l, &facts).await?;
    println!(
        "[driver] link secrets exported to {}",
        state.join("secrets").display()
    );
    Ok(())
}

/// Draft → plan → approve (typed `APPLY` when disruptive) → apply, as the
/// GUI does; waits for the operation.
async fn apply(
    ctx: &AppState,
    state: &Path,
    cfg: DesiredConfig,
) -> Result<vop_domain::operation::Operation> {
    let actor = actor();
    let txn = &ctx.config_txn;
    let base = txn
        .applied()
        .map_err(|e| anyhow!("{}", e.message))?
        .map(|(id, ..)| id);
    let draft = txn
        .create_draft(
            &actor,
            CreateDraft {
                base,
                config: Some(cfg),
                secrets: Default::default(),
            },
        )
        .map_err(|e| anyhow!("draft: {}", e.message))?;
    let plan = txn
        .plan(draft.id)
        .await
        .map_err(|e| anyhow!("plan: {} {:?}", e.message, e.issues))?;
    evidence(state, "apply-plan.json", &serde_json::to_value(&plan)?)?;
    for s in &plan.steps {
        println!("[plan] {}: {}", s.name, s.description);
    }
    let confirmation = plan
        .is_disruptive()
        .then(|| vopnsensed::confirm::APPLY.to_owned());
    txn.approve(
        &actor,
        draft.id,
        &ApproveDraft {
            plan_hash: plan.plan_hash.clone(),
            confirmation,
        },
    )
    .map_err(|e| anyhow!("approve: {}", e.message))?;
    let id = txn
        .apply(
            &actor,
            vopnsensed::ops::Origin::Ctl,
            draft.id,
            &ApplyDraft {
                plan_hash: plan.plan_hash,
            },
        )
        .await
        .map_err(|e| anyhow!("apply: {}", e.message))?;
    let op = ctx
        .ops
        .wait(id)
        .await
        .ok_or_else(|| anyhow!("operation {id} vanished"))?;
    evidence(state, "apply-operation.json", &serde_json::to_value(&op)?)?;
    for s in &op.steps {
        println!(
            "[apply] {} {:?} {}",
            s.name,
            s.state,
            s.message.clone().unwrap_or_default()
        );
    }
    Ok(op)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guest_macs_come_from_the_rendered_domain() {
        let xml = format!(
            "<domain><devices><interface type=\"network\"><mac address=\"52:54:00:00:00:01\"/>\
             <source network=\"{}\"/></interface><interface type=\"network\">\
             <source network=\"{}\"/><mac address=\"52:54:00:00:00:02\"/></interface>\
             <interface type=\"network\"><mac address=\"52:54:00:00:00:03\"/>\
             <source network=\"{}\"/></interface></devices></domain>",
            crate::QA_MGMT_NET,
            crate::QA_LAN_NET,
            crate::QA_WAN_NET
        );
        let (wan, lan) = domain_macs(&xml).expect("macs");
        assert_eq!(wan.to_string(), "52:54:00:00:00:03");
        assert_eq!(lan.to_string(), "52:54:00:00:00:02");
        assert_eq!(domain_macs("<domain/>"), None);
    }

    #[test]
    fn the_activation_configuration_is_valid_and_complete() {
        let cfg = activation_config(Path::new("/var/tmp/vop-qa-runtime"), true).expect("valid");
        assert!(cfg.exclusions.is_approved());
        assert!(cfg.av.approved_limits.is_some());
        assert_eq!(
            cfg.interfaces.wan.as_ref().map(|n| n.name.as_str()),
            Some(QA_WAN_NIC)
        );
        // IPv6 on both sides and the SNI exclusion of the client checks.
        assert!(matches!(
            cfg.wan.v6,
            vop_domain::config::Wan6::Static6 { .. }
        ));
        let lan6 = cfg
            .lan
            .untagged
            .as_ref()
            .and_then(|n| n.v6.as_ref())
            .expect("lan v6");
        assert!(matches!(
            lan6.addressing,
            vop_domain::config::V6Addressing::Static { .. }
        ));
        assert!(cfg.exclusions.entries.iter().any(|e| matches!(
            &e.target,
            vop_domain::config::ExclusionTarget::Domain { name } if name == crate::steady::EXCLUDED_HOST
        )));
        let plain = activation_config(Path::new("/var/tmp/vop-qa-runtime"), false).expect("valid");
        assert!(!plain.exclusions.entries.iter().any(|e| matches!(
            &e.target,
            vop_domain::config::ExclusionTarget::Domain { name } if name == crate::steady::EXCLUDED_HOST
        )));
    }

    /// The QA configuration renders and plans through the controller
    /// pipeline without a guest (no host or guest effects).
    #[tokio::test]
    async fn the_activation_configuration_plans() {
        let base = std::env::var_os("XDG_CACHE_HOME").map_or_else(
            || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache"),
            PathBuf::from,
        );
        let dir = base
            .join("vopnsense-dev")
            .join(format!("vop-qa-plan-{}", Uuid::new_v4()));
        let l = Layout::new(&dir);
        let (root, key) = runtime_root(&l).expect("root");
        let cfg = activation_config(root.path(), true).expect("cfg");
        let ctx = controller(&l, root, key).expect("ctx");
        vopnsensed::wiring::wire_runtime(&ctx, vopnsensed::wiring::WiringDeps::in_process())
            .expect("wire");
        let txn = &ctx.config_txn;
        let d = txn
            .create_draft(
                &actor(),
                CreateDraft {
                    base: None,
                    config: Some(cfg),
                    secrets: Default::default(),
                },
            )
            .expect("draft");
        let plan = txn
            .plan(d.id)
            .await
            .map_err(|e| format!("{} {:?}", e.message, e.issues))
            .expect("plan");
        for s in &plan.steps {
            println!("{}: {}", s.name, s.description);
        }
        let reloads = plan
            .steps
            .iter()
            .find(|s| s.name == "service-reloads")
            .expect("reloads");
        assert!(
            reloads.description.contains("clamav restart"),
            "{}",
            reloads.description
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod et_probe {
    use super::*;
    #[tokio::test]
    #[ignore]
    async fn plan_with_et_rules() {
        let et = PathBuf::from(std::env::var("VOP_QA_ET_DIR").expect("VOP_QA_ET_DIR"));
        let dir = PathBuf::from(std::env::var("HOME").unwrap())
            .join(".cache/vopnsense-dev")
            .join(format!("vop-qa-et-{}", Uuid::new_v4()));
        let l = Layout::new(&dir);
        let (root, key) = runtime_root(&l).expect("root");
        let cfg = activation_config(root.path(), true).expect("cfg");
        let ctx = controller(&l, root, key).expect("ctx");
        vopnsensed::wiring::wire_runtime(&ctx, vopnsensed::wiring::WiringDeps::in_process())
            .expect("wire");
        let mut texts = Vec::new();
        for e in std::fs::read_dir(&et).expect("dir") {
            let p = e.expect("e").path();
            if p.extension().is_some_and(|x| x == "rules") {
                texts.push(vopnsensed::areas::config_security::ports::RuleFileText {
                    name: p.file_name().unwrap().to_string_lossy().into_owned(),
                    text: std::fs::read_to_string(&p).unwrap_or_default(),
                });
            }
        }
        let r = ctx
            .areas
            .config_security
            .ids
            .update_rule_texts(&ctx.db, &texts, ctx.clock.now());
        println!(
            "update: {:?}",
            r.as_ref()
                .map(|o| o.as_ref().map(|r| (r.rules, r.review_queue.len())))
                .map_err(|e| e.message.clone())
        );
        let d = ctx
            .config_txn
            .create_draft(
                &actor(),
                CreateDraft {
                    base: None,
                    config: Some(cfg),
                    secrets: Default::default(),
                },
            )
            .expect("draft");
        match ctx.config_txn.plan(d.id).await {
            Ok(p) => {
                for s in &p.steps {
                    println!("{}: {}", s.name, s.description)
                }
            }
            Err(e) => println!("PLAN ERROR {} {:?}", e.message, e.issues),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
