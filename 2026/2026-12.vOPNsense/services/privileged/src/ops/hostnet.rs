//! Requirements: NET-010, NET-001, NET-002, FAIL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ad40eb-64be-410f-b243-467ae72a6892
//!
//! Host network capture, topology and restoration (design 12.1, NET-010):
//!
//! * `CaptureHostNetwork` copies the configured directories (`/etc/netplan`,
//!   `/etc/NetworkManager/system-connections`, `/etc/NetworkManager/conf.d`,
//!   `/etc/systemd/network`), the `ip -j addr/link/route` outputs, the
//!   nftables ruleset and the forwarding sysctls into
//!   `<runtime-root>/host-capture/<id>/` (root, `0700`: the copied files can
//!   contain Wi-Fi or PPPoE secrets) with a `manifest.json`. The runtime
//!   root is owned by the controller, so every write below it goes through
//!   a descriptor-pinned [`DirHandle`] (no path re-resolution, no symlinks);
//!   `host-capture` itself must be owned by the helper.
//! * `ValidateHostCapture` checks the stored files before deactivation.
//!   Restoration repeats these checks before its first write to /etc.
//! * `ApplyHostTopology` first checks the NIC identities the spec carries
//!   (udev `ID_PATH` and permanent MAC of each named NIC) and turns bridge
//!   netfilter off when `br_netfilter` is loaded (`/proc/sys/net/bridge`
//!   exists: every `net.bridge.bridge-nf-call-*` that is not `0` is set
//!   to `0`, design 12.1; with it on, bridged LAN/WAN frames would pass
//!   the host's iptables/nftables forward hooks, where the route guard
//!   `inet vopnsense_failclosed` and a host firewall's FORWARD policy would
//!   drop them; the helper's start turns it off again while the topology
//!   is applied, because `sysctl -w` does not survive a reboot). Then it
//!   writes the `90-vopnsense-*` bridge and VM tap files, the
//!   `00-vopnsense-port-*` port files and the NetworkManager unmanaged
//!   drop-in atomically, removes stale vOPNsense files, and asks
//!   NetworkManager to release the ports before `networkctl reload` and
//!   `reconfigure` (of the taps too, when the VM runs). A systemd-networkd
//!   that is disabled or stopped is enabled and started first, and its
//!   earlier state recorded ([`super::networkd`]). It verifies with `ip -j link show dev <nic>`
//!   that each NIC's master is its bridge (retried for
//!   `link_verify_attempts`); a NIC kept out of its bridge by another
//!   configuration fails the operation. It then checks, as warnings in
//!   the result (HW-05), that NetworkManager reports each NIC `10
//!   (unmanaged)` (`nmcli -g GENERAL.STATE device show`; skipped without
//!   nmcli or a running NetworkManager) and that no address other than a
//!   link-local one is left on the NICs. Unchanged files with both NICs
//!   already enslaved run nothing else (idempotent).
//! * `RestoreHostNetwork` removes the vOPNsense files, restores the captured
//!   files, deletes the bridges, puts the recorded systemd-networkd state
//!   back, reloads networkd if it runs, reloads NetworkManager's
//!   connection profiles from disk (`nmcli connection reload`) and its
//!   configuration (`nmcli general reload`), restores the captured
//!   sysctls (the bridge-netfilter values included) and, once all of that
//!   succeeded, removes the topology record and the persisted boot guard
//!   (`/etc/nftables.d/vopnsense_boot_guard.nft`). It accepts only a
//!   capture directory owned by the helper and restores only into the
//!   configured source directories.

use super::system::link_master;
use super::{OpContext, Warnings, done, networkd};
use crate::allowlist::check_sysctl;
use crate::commands;
use crate::error::OpError;
use crate::exec::{CommandOutput, ExecError};
use crate::fsutil::{
    EntryKind, atomic_write, ensure_real_dir, list_dir, read_no_follow, read_text_no_follow,
};
use crate::render::{
    BRIDGES, FALLBACK_DROPIN_NAME, NM_UNMANAGED_FILE, VM_TAPS, is_vopnsense_dropin_dir,
    is_vopnsense_networkd_file, networkd_files, nm_unmanaged,
};
use crate::safedir::DirHandle;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;
use vop_contracts::privileged::{
    HOST_NETWORK_CAPTURE_MANIFEST, HOST_NETWORK_CAPTURE_OUTPUTS, HostTopologySpec, PrivOutput,
    validate_ifname,
};
use vop_domain::network::MacAddr;
use vop_domain::units::UtcTimestamp;

/// Schema 2 adds checksums and active NetworkManager profiles. Existing
/// schema 1 backups are still usable.
const CAPTURE_SCHEMA: u32 = 2;
/// Maximum files captured per source directory.
const MAX_FILES: usize = 2000;
/// Maximum size of one captured file.
const MAX_FILE: u64 = 4 * 1024 * 1024;
/// Maximum directory depth captured.
const MAX_DEPTH: usize = 4;
/// `br_netfilter`'s sysctl directory; it exists only while the module is
/// loaded.
const BRIDGE_NF_DIR: &str = "/proc/sys/net/bridge";
/// Bridge netfilter keys `ApplyHostTopology` turns off (design 12.1).
const BRIDGE_NF_KEYS: [&str; 3] = [
    "net.bridge.bridge-nf-call-iptables",
    "net.bridge.bridge-nf-call-ip6tables",
    "net.bridge.bridge-nf-call-arptables",
];
/// NetworkManager device state "unmanaged".
const NM_STATE_UNMANAGED: u32 = 10;
/// Sysctls recorded by the capture.
const CAPTURED_SYSCTLS: [&str; 6] = [
    "net.ipv4.ip_forward",
    "net.ipv6.conf.all.forwarding",
    "net.ipv6.conf.default.forwarding",
    "net.bridge.bridge-nf-call-iptables",
    "net.bridge.bridge-nf-call-ip6tables",
    "net.bridge.bridge-nf-call-arptables",
];

/// One captured file or symlink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedFile {
    /// Path relative to its source directory.
    pub rel: String,
    /// Permission bits.
    pub mode: u32,
    /// Symlink target (symlinks only).
    #[serde(default)]
    pub link_target: Option<String>,
    /// SHA-256 of a regular file in captures created since schema 2.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// One captured source directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedSource {
    /// Absolute source directory.
    pub path: PathBuf,
    /// Whether it existed.
    pub existed: bool,
    /// Captured entries.
    pub files: Vec<CapturedFile>,
}

/// One captured command output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedCommand {
    /// argv.
    pub argv: Vec<String>,
    /// Output file inside the capture directory.
    pub file: String,
    /// Error, when the command failed.
    #[serde(default)]
    pub error: Option<String>,
}

/// `manifest.json` of a capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureManifest {
    /// Schema.
    pub schema: u32,
    /// Capture identifier.
    pub capture_id: String,
    /// Capture time.
    pub created: UtcTimestamp,
    /// Captured directories (index = subdirectory of `files/`).
    pub sources: Vec<CapturedSource>,
    /// Command outputs.
    pub commands: Vec<CapturedCommand>,
    /// Sysctl values.
    pub sysctls: BTreeMap<String, String>,
    /// Active Ethernet profiles by NIC. Only role NICs are reconnected.
    #[serde(default)]
    pub nm_connections: BTreeMap<String, Uuid>,
}

/// Helper record of the applied topology (used by the restore).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TopologyRecord {
    wan_nic: String,
    lan_nic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_client: Option<vop_contracts::privileged::HostLanClient>,
    /// What systemd-networkd was before the first apply turned it on
    /// (`None`: it was enabled and running, or the record is older).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    networkd_before: Option<networkd::Before>,
}

/// The record of the applied topology, if there is a readable one.
fn topology_record(ctx: &OpContext) -> Option<TopologyRecord> {
    read_no_follow(&ctx.cfg.paths.topology_file(), 64 * 1024)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

pub(super) fn host_client(ctx: &OpContext) -> Option<vop_contracts::privileged::HostLanClient> {
    topology_record(ctx)?.host_client
}

/// Independent of the live topology marker, which must be removed even
/// if the operator has yet to reconnect the original cable.
#[derive(Serialize, Deserialize)]
struct PendingReconnect {
    capture_id: String,
    profiles: BTreeMap<String, Uuid>,
}

fn capture_id(ts: UtcTimestamp) -> String {
    match ts.to_datetime() {
        Ok(dt) => format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}{:03}Z",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
            dt.millisecond()
        ),
        Err(_) => format!("ts{}", ts.as_millis()),
    }
}

fn copy_tree(
    src: &Path,
    rel: &Path,
    dst: &DirHandle,
    depth: usize,
    files: &mut Vec<CapturedFile>,
) -> Result<(), OpError> {
    if depth > MAX_DEPTH {
        return Err(OpError::Failed(format!(
            "cannot back up {}: directory depth exceeds {MAX_DEPTH}",
            src.join(rel).display()
        )));
    }
    for (name, path, kind) in list_dir(&src.join(rel)).map_err(|e| OpError::io(src, e))? {
        if files.len() >= MAX_FILES {
            return Err(OpError::Failed(format!(
                "{} has too many files",
                src.display()
            )));
        }
        if path.file_name().and_then(|s| s.to_str()).is_none() {
            return Err(OpError::Invalid(format!(
                "non-UTF-8 name in {}",
                src.display()
            )));
        }
        let r = rel.join(&name);
        let rel_text = r.to_string_lossy().into_owned();
        match kind {
            EntryKind::Dir => {
                let sub = dst
                    .ensure_dir(&name, 0o700)
                    .map_err(|e| OpError::io(&dst.path().join(&name), e))?;
                copy_tree(src, &r, &sub, depth + 1, files)?;
            }
            EntryKind::File => {
                let meta = std::fs::symlink_metadata(&path).map_err(|e| OpError::io(&path, e))?;
                let bytes = read_no_follow(&path, MAX_FILE).map_err(|e| OpError::io(&path, e))?;
                dst.write(&name, &bytes, 0o600, None)
                    .map_err(|e| OpError::io(&dst.path().join(&name), e))?;
                files.push(CapturedFile {
                    rel: rel_text,
                    mode: meta.permissions().mode() & 0o7777,
                    link_target: None,
                    sha256: Some(hex::encode(Sha256::digest(&bytes))),
                });
            }
            EntryKind::Symlink => {
                let target = std::fs::read_link(&path).map_err(|e| OpError::io(&path, e))?;
                files.push(CapturedFile {
                    rel: rel_text,
                    mode: 0o777,
                    link_target: Some(
                        target
                            .to_str()
                            .ok_or_else(|| {
                                OpError::Invalid(format!("non-UTF-8 link at {}", path.display()))
                            })?
                            .to_owned(),
                    ),
                    sha256: None,
                });
            }
            EntryKind::Other => {}
        }
    }
    Ok(())
}

/// Checks that a directory handle is a real directory owned by the helper
/// and not writable by group or others.
fn check_owned(d: &DirHandle, what: &str) -> Result<(), OpError> {
    let st = d.stat().map_err(|e| OpError::io(d.path(), e))?;
    let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
    if !is_dir || st.st_uid != nix::unistd::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(OpError::Refused(format!(
            "{} is not a helper-owned {what}",
            d.path().display()
        )));
    }
    Ok(())
}

/// The capture base directory `<runtime-root>/host-capture`, pinned by
/// descriptor and required to be owned by the helper. Only capture may
/// create it. Read-only validation and restore never create missing data.
fn capture_base(ctx: &OpContext, create: bool) -> Result<DirHandle, OpError> {
    let root = ctx.runtime_root()?;
    let rh = DirHandle::open(&root).map_err(|e| OpError::io(&root, e))?;
    let base = if create {
        rh.ensure_dir("host-capture", 0o700)
    } else {
        rh.open_dir("host-capture")
    }
    .map_err(|e| OpError::io(&root.join("host-capture"), e))?;
    check_owned(&base, "capture directory")?;
    Ok(base)
}

/// A missing directory is fine. A source or an ancestor that has become
/// a symlink, or cannot be read, must not be mistaken for an empty backup.
fn real_directory(ctx: &OpContext, path: &Path) -> Result<bool, OpError> {
    let root = &ctx.cfg.paths.sysroot;
    let rel = path
        .strip_prefix(root)
        .map_err(|_| OpError::Refused(format!("{} is outside the system root", path.display())))?;
    match DirHandle::open(root).and_then(|d| d.open_path(rel, None)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(OpError::io(path, e)),
    }
}

fn connection(line: &str) -> Option<(Uuid, &str, &str)> {
    let (uuid, rest) = line.split_once(':')?;
    let (kind, nic) = rest.split_once(':')?;
    Some((uuid.parse().ok()?, kind, nic))
}

async fn active_connections(
    ctx: &OpContext,
    capture: bool,
) -> Result<BTreeMap<String, Uuid>, OpError> {
    let out = ctx
        .network_read(commands::nmcli_active_connections(), |o| {
            // Do not treat malformed output on retry as evidence that a
            // port is idle. A device-less connection (e.g. VPN) is valid.
            if !o.success() {
                return capture && o.status == 8;
            }
            let text = o.stdout_text();
            let mut valid = false;
            for line in text.lines().filter(|s| !s.is_empty()) {
                if connection(line).is_some() {
                    valid = true;
                } else if !capture {
                    return false;
                }
            }
            valid || text.trim().is_empty()
        })
        .await;
    let out = match out {
        Err(OpError::Exec(ExecError::NotFound(_))) if capture => return Ok(BTreeMap::new()),
        Ok(o) if o.status == 8 => return Ok(BTreeMap::new()),
        other => other?,
    };
    Ok(out
        .stdout_text()
        .lines()
        .filter_map(connection)
        .filter(|(_, kind, nic)| {
            (!capture || matches!(*kind, "802-3-ethernet" | "ethernet"))
                && validate_ifname(nic).is_ok()
        })
        .map(|(id, _, nic)| (nic.to_owned(), id))
        .collect())
}

pub(super) async fn capture(ctx: &OpContext) -> Result<PrivOutput, OpError> {
    let base = capture_base(ctx, true)?;
    let now = (ctx.clock)();
    let mut id = capture_id(now);
    let mut n = 1;
    while base.exists(&id) {
        id = format!("{}-{n}", capture_id(now));
        n += 1;
    }
    let dir_path = base.path().join(&id);
    let dir = base
        .create_dir(&id, 0o700)
        .map_err(|e| OpError::io(&dir_path, e))?;

    let mut sources = Vec::new();
    for (i, src) in ctx.cfg.paths.capture_sources.iter().enumerate() {
        let existed = real_directory(ctx, src)?;
        let mut files = Vec::new();
        if existed {
            let rel = Path::new("files").join(i.to_string());
            let dst = dir
                .open_path(&rel, Some(0o700))
                .map_err(|e| OpError::io(&dir_path.join(&rel), e))?;
            copy_tree(src, Path::new(""), &dst, 0, &mut files)?;
        }
        sources.push(CapturedSource {
            path: src.clone(),
            existed,
            files,
        });
    }

    let mut cmds = Vec::new();
    let [addr, link, route4, route6, ruleset] = HOST_NETWORK_CAPTURE_OUTPUTS;
    let specs = [
        (commands::ip_json(&["addr", "show"]), addr),
        (commands::ip_json(&["link", "show"]), link),
        (
            commands::ip_json(&["route", "show", "table", "all"]),
            route4,
        ),
        (
            commands::ip_json(&["-6", "route", "show", "table", "all"]),
            route6,
        ),
        (commands::nft_list_ruleset(), ruleset),
    ];
    let mut failures = 0;
    for (spec, file) in specs {
        let argv = spec.argv();
        let result = if spec.program == commands::IP {
            ctx.network_read(spec, CommandOutput::success).await
        } else {
            // Listing a potentially large ruleset is only diagnostic.
            ctx.run(spec.with_timeout(Duration::from_secs(5)), &[])
                .await
        };
        let error = match result {
            Ok(out) => {
                dir.write(file, &out.stdout, 0o600, None)
                    .map_err(|e| OpError::io(&dir_path.join(file), e))?;
                None
            }
            Err(e) => {
                failures += 1;
                Some(e.to_string())
            }
        };
        cmds.push(CapturedCommand {
            argv,
            file: file.into(),
            error,
        });
    }
    let mut sysctls = BTreeMap::new();
    for key in CAPTURED_SYSCTLS {
        // `sysctl -e` succeeds with no output for a missing kernel key.
        // A failed read is different: losing the original would make a
        // later change to forwarding impossible to undo reliably.
        if let Some(v) = super::status::read_sysctl(ctx, key).await? {
            sysctls.insert(key.to_owned(), v);
        }
    }
    let manifest = CaptureManifest {
        schema: CAPTURE_SCHEMA,
        capture_id: id.clone(),
        created: now,
        sources,
        commands: cmds,
        sysctls,
        nm_connections: active_connections(ctx, true).await?,
    };
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| OpError::Failed(e.to_string()))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(OpError::Failed(
            "host network backup manifest exceeds the restore limit".into(),
        ));
    }
    dir.write(HOST_NETWORK_CAPTURE_MANIFEST, &bytes, 0o600, None)
        .map_err(|e| OpError::io(&dir_path.join(HOST_NETWORK_CAPTURE_MANIFEST), e))?;
    // Only publish a backup that the restore path can actually read.
    load_capture(ctx, &id)?;
    tracing::info!(capture_id = %id, failures, "host network captured");
    Ok(PrivOutput::Captured {
        capture_id: id,
        path: dir_path,
    })
}

/// Writes `content` to `path` unless it already has exactly that content.
fn write_if_changed(ctx: &OpContext, path: &Path, content: &str) -> Result<bool, OpError> {
    if read_text_no_follow(path, MAX_FILE).is_ok_and(|cur| cur == content) {
        return Ok(false);
    }
    ctx.write_file(path, content.as_bytes(), 0o644)?;
    Ok(true)
}

/// The NICs whose master is not their bridge (`(nic, bridge, master)`).
async fn unenslaved_ports(
    ctx: &OpContext,
    spec: &HostTopologySpec,
) -> Result<Vec<(String, String, String)>, OpError> {
    let mut bad = Vec::new();
    for (nic, bridge) in [(&spec.wan_nic, "br-wan"), (&spec.lan_nic, "br-lan")] {
        let out = ctx
            .network_read(commands::ip_link_show(nic), |o| {
                o.success() && super::system::device_link(&o.stdout_text(), nic).is_some()
            })
            .await?;
        let master = link_master(&out.stdout_text(), nic);
        if master.as_deref() != Some(bridge) {
            bad.push((
                nic.clone(),
                bridge.to_owned(),
                master.unwrap_or_else(|| "none".into()),
            ));
        }
    }
    Ok(bad)
}

/// Waits until both NICs are enslaved to their bridges.
async fn verify_ports(ctx: &OpContext, spec: &HostTopologySpec) -> Result<(), OpError> {
    let attempts = ctx.cfg.link_verify_attempts.max(1);
    let mut bad = Vec::new();
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(ctx.cfg.link_verify_interval).await;
        }
        bad = unenslaved_ports(ctx, spec).await?;
        if bad.is_empty() {
            return Ok(());
        }
    }
    let detail: Vec<String> = bad
        .iter()
        .map(|(nic, br, m)| format!("{nic} is not a port of {br} (master: {m})"))
        .collect();
    Err(OpError::Failed(format!(
        "host topology not effective: {}; another network configuration (for example netplan or a networkd file sorting before 00-vopnsense-port-) still manages the NIC",
        detail.join("; ")
    )))
}

/// `ID_PATH` from `udevadm info --query=property` output.
fn udev_id_path(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("ID_PATH="))
        .map(|v| v.trim().to_owned())
}

/// Permanent MAC from `ip -j link show` output: `permaddr` when the
/// current address differs from it, otherwise `address`.
fn link_perm_mac(json: &str) -> Option<MacAddr> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let link = v.as_array()?.first()?;
    link.get("permaddr")
        .or_else(|| link.get("address"))?
        .as_str()?
        .parse()
        .ok()
}

/// Checks that each NIC named by the spec is the device of its persisted
/// identity (PCI path from udev `ID_PATH`, permanent MAC from `ip -j
/// link`). A renamed or replaced NIC is refused before anything is written
/// (NET-002: no substitution).
async fn verify_identities(ctx: &OpContext, spec: &HostTopologySpec) -> Result<(), OpError> {
    for (nic, id) in [
        (&spec.wan_nic, &spec.wan_identity),
        (&spec.lan_nic, &spec.lan_identity),
    ] {
        let Some(id) = id else { continue };
        let udev = ctx
            .network_read(commands::udevadm_net_properties(nic), |o| {
                o.success() && udev_id_path(&o.stdout_text()).is_some()
            })
            .await?;
        let path = udev_id_path(&udev.stdout_text());
        let link = ctx
            .network_read(commands::ip_link_show(nic), |o| {
                o.success()
                    && super::system::device_link(&o.stdout_text(), nic).is_some()
                    && link_perm_mac(&o.stdout_text()).is_some()
            })
            .await?;
        let mac = link_perm_mac(&link.stdout_text());
        let want_path = format!("pci-{}", id.pci_path);
        if path.as_deref() != Some(want_path.as_str()) || mac != Some(id.perm_mac) {
            return Err(OpError::Refused(format!(
                "{nic} is not the selected NIC {} (found {} / {})",
                id.stable_id(),
                path.as_deref().unwrap_or("no ID_PATH"),
                mac.map_or_else(|| "no MAC".to_owned(), |m| m.to_string())
            )));
        }
    }
    Ok(())
}

/// Turns bridge netfilter off when `br_netfilter` is loaded: every
/// `bridge-nf-call-*` key whose `/proc/sys/net/bridge` file does not read
/// `0` is set to `0` with `sysctl -w`. Returns the keys it changed. The
/// capture taken before activation recorded the previous values, which
/// `RestoreHostNetwork` puts back. `sysctl -w` lasts until the next boot,
/// where the module comes back with its defaults (`1`), so the helper's
/// start runs this again while a topology is applied
/// ([`super::nft::apply_boot_guard`]).
pub(super) async fn disable_bridge_netfilter(ctx: &OpContext) -> Result<Vec<String>, OpError> {
    let dir = ctx.cfg.paths.host_path(Path::new(BRIDGE_NF_DIR));
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut changed = Vec::new();
    for key in BRIDGE_NF_KEYS {
        let leaf = key.rsplit('.').next().unwrap_or(key);
        let current = std::fs::read_to_string(dir.join(leaf)).ok();
        if current.as_deref().map(str::trim) == Some("0") {
            continue;
        }
        ctx.run(commands::sysctl_write(key, "0"), &[])
            .await
            .map_err(|e| OpError::Failed(format!("cannot turn bridge netfilter off: {e}")))?;
        changed.push(format!("{key}=0"));
    }
    Ok(changed)
}

/// The leading number of `nmcli -g GENERAL.STATE device show` output
/// (`10 (unmanaged)` → 10).
fn nm_state_number(text: &str) -> Option<u32> {
    text.split_whitespace().next()?.parse().ok()
}

/// A failed probe for one port must not hide another port still being
/// managed. Only documented "not running" / "device unknown" statuses
/// and a missing nmcli are safe to ignore.
async fn nm_still_managing(
    ctx: &OpContext,
    spec: &HostTopologySpec,
) -> Vec<(String, Option<String>)> {
    let mut managed = Vec::new();
    for nic in [&spec.wan_nic, &spec.lan_nic] {
        match ctx
            .run(
                commands::nmcli_device_state(nic).with_timeout(Duration::from_secs(2)),
                &[],
            )
            .await
        {
            Ok(out) => {
                let text = out.stdout_text();
                match nm_state_number(&text) {
                    Some(NM_STATE_UNMANAGED) => {}
                    Some(_) => managed.push((nic.clone(), Some(text.trim().to_owned()))),
                    None => managed.push((nic.clone(), None)),
                }
            }
            Err(
                OpError::CommandFailed { status: 8 | 10, .. }
                | OpError::Exec(ExecError::NotFound(_)),
            ) => {}
            Err(_) => managed.push((nic.clone(), None)),
        }
    }
    managed
}

/// HW-05 checks after the bridges took the NICs, reported as warnings:
/// NetworkManager let go of both NICs (polled like the port check, since
/// `nmcli general reload conf` takes effect asynchronously), and no
/// address other than a link-local one is left on them.
async fn check_released(ctx: &OpContext, spec: &HostTopologySpec, w: &mut Warnings) {
    let attempts = ctx.cfg.link_verify_attempts.max(1);
    let mut managed = Vec::new();
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(ctx.cfg.link_verify_interval).await;
        }
        managed = nm_still_managing(ctx, spec).await;
        if managed.is_empty() {
            break;
        }
    }
    for (nic, state) in managed {
        let Some(state) = state else {
            w.push(format!("Could not confirm whether NetworkManager released {nic}. Check the device in Ubuntu."));
            continue;
        };
        w.push(format!(
            "NetworkManager still manages {nic} (state {state}); a NetworkManager configuration file read after {} may override unmanaged-devices, and a connection that activates on {nic} would take it out of its bridge",
            NM_UNMANAGED_FILE
        ));
    }
    for nic in [&spec.wan_nic, &spec.lan_nic] {
        let Ok(addresses) = super::status::iface_addresses(ctx, nic).await else {
            w.push(format!(
                "Could not verify the remaining addresses on {nic}. Check the device in Ubuntu."
            ));
            continue;
        };
        let left: Vec<String> = addresses
            .into_iter()
            .filter(|(_, _, scope)| scope != "link" && scope != "host")
            .map(|(a, p, _)| format!("{a}/{p}"))
            .collect();
        if !left.is_empty() {
            w.push(format!(
                "{nic} still carries {} from before activation",
                left.join(", ")
            ));
        }
    }
}

/// Applies the tap files to the taps of a running VM, so a changed VLAN
/// list reaches them without a restart. A stopped VM has no taps; networkd
/// configures them when libvirt creates them. During fail-open the taps are
/// detached on purpose and stay so.
async fn reconfigure_taps(ctx: &OpContext, w: &mut Warnings) {
    if !matches!(super::fallback::load_state(ctx), Ok(None)) {
        return;
    }
    let net = ctx.cfg.paths.host_path(Path::new("/sys/class/net"));
    let taps: Vec<String> = VM_TAPS
        .iter()
        .filter(|t| net.join(t).exists())
        .map(|t| (*t).to_owned())
        .collect();
    if !taps.is_empty() {
        ctx.run_tolerant(commands::networkctl_reconfigure(&taps), &[], w)
            .await;
    }
}

pub(super) async fn apply_topology(
    ctx: &OpContext,
    spec: &HostTopologySpec,
) -> Result<PrivOutput, OpError> {
    verify_identities(ctx, spec).await?;
    let previous = topology_record(ctx);
    if previous.as_ref().and_then(|r| r.host_client) != spec.host_client {
        if let Some(client) = &spec.host_client {
            super::host_client::preflight(ctx, client).await?;
        }
        super::host_client_link::remove(ctx).await?;
    }
    let stopped = networkd::needs_start(ctx).await?;
    ctx.remove_file(&ctx.cfg.paths.reconnect_file())?;
    let nf_off = disable_bridge_netfilter(ctx).await?;
    let nf_note = if nf_off.is_empty() {
        String::new()
    } else {
        format!("; bridge netfilter turned off ({})", nf_off.join(", "))
    };
    let paths = &ctx.cfg.paths;
    let files = networkd_files(spec);
    let mut changed = false;
    for f in &files {
        changed |= write_if_changed(ctx, &paths.networkd_dir.join(&f.name), &f.content)?;
    }
    for (name, path, kind) in
        list_dir(&paths.networkd_dir).map_err(|e| OpError::io(&paths.networkd_dir, e))?
    {
        let stale = is_vopnsense_networkd_file(&name)
            && !name.starts_with("90-vopnsense-fallback-")
            && !files.iter().any(|f| f.name == name);
        if stale && kind != EntryKind::Dir {
            ctx.remove_file(&path)?;
            changed = true;
        }
    }
    // Ubuntu Server can use only networkd. With ProtectSystem=strict the
    // helper cannot create a missing /etc/NetworkManager tree, and there
    // is no manager to opt out when neither the tree nor tools exist.
    if real_directory(ctx, &paths.host_path(Path::new("/etc/NetworkManager")))?
        || paths.host_path(Path::new(commands::NMCLI)).is_file()
        || paths
            .host_path(Path::new("/usr/sbin/NetworkManager"))
            .is_file()
    {
        let nm = nm_unmanaged(spec);
        changed |= write_if_changed(ctx, &paths.nm_conf_dir.join(&nm.name), &nm.content)?;
    }
    let record = TopologyRecord {
        wan_nic: spec.wan_nic.clone(),
        lan_nic: spec.lan_nic.clone(),
        host_client: spec.host_client,
        // the first apply saw the host's own state; later ones see ours
        networkd_before: previous
            .and_then(|r| r.networkd_before)
            .or_else(|| stopped.clone()),
    };
    let bytes = serde_json::to_vec_pretty(&record).map_err(|e| OpError::Failed(e.to_string()))?;
    ctx.write_file(&paths.topology_file(), &bytes, 0o600)?;
    if !changed && stopped.is_none() && unenslaved_ports(ctx, spec).await?.is_empty() {
        return Ok(done(format!("host topology unchanged{nf_note}")));
    }
    let mut w = Warnings::default();
    // networkctl reload can immediately remove the port addresses. Load
    // the unmanaged rules first so NetworkManager does not see a failed
    // connection and try to reactivate the profile during the handoff.
    ctx.run_optional(commands::nmcli_reload_conf(), &[], &mut w)
        .await;
    if let Some(now) = &stopped {
        let before = record.networkd_before.as_ref().unwrap_or(now);
        networkd::enable_and_start(ctx, before, &mut w).await?;
    }
    ctx.run(commands::networkctl_reload(), &[]).await?;
    ctx.run(
        commands::networkctl_reconfigure(&[spec.wan_nic.clone(), spec.lan_nic.clone()]),
        &[],
    )
    .await?;
    reconfigure_taps(ctx, &mut w).await;
    tokio::time::timeout(Duration::from_secs(10), verify_ports(ctx, spec))
        .await
        .map_err(|_| OpError::Failed("Timed out verifying Ubuntu bridge membership".into()))??;
    if tokio::time::timeout(Duration::from_secs(10), check_released(ctx, spec, &mut w))
        .await
        .is_err()
    {
        w.push("Timed out checking NetworkManager and port addresses. Check the role interfaces in Ubuntu.");
    }
    Ok(done(format!(
        "host topology applied{nf_note}{}",
        w.suffix()
    )))
}

fn safe_rel(rel: &str) -> Option<PathBuf> {
    let p = PathBuf::from(rel);
    let ok = !rel.is_empty()
        && !rel.contains('\0')
        && p.components().count() <= MAX_DEPTH + 1
        && p.components().all(|c| matches!(c, Component::Normal(_)));
    ok.then_some(p)
}

/// The stored files are indexed by source position. Require exactly one
/// entry for each source, in the same order as when the backup was taken.
/// Check every file before changing any live profile. Read a file at a
/// time so a large backup cannot exhaust the helper's memory.
fn load_capture(
    ctx: &OpContext,
    capture_id: &str,
) -> Result<(DirHandle, CaptureManifest), OpError> {
    let base = capture_base(ctx, false)?;
    let dir_path = base.path().join(capture_id);
    let dir = base
        .open_dir(capture_id)
        .map_err(|e| OpError::io(&dir_path, e))?;
    check_owned(&dir, "capture directory")?;
    let manifest: CaptureManifest = serde_json::from_slice(
        &dir.read(HOST_NETWORK_CAPTURE_MANIFEST, MAX_FILE)
            .map_err(|e| OpError::io(&dir_path.join(HOST_NETWORK_CAPTURE_MANIFEST), e))?,
    )
    .map_err(|e| OpError::Invalid(format!("capture manifest: {e}")))?;
    if !matches!(manifest.schema, 1 | CAPTURE_SCHEMA) || manifest.capture_id != capture_id {
        return Err(OpError::Invalid(
            "capture manifest does not match the capture".into(),
        ));
    }
    let paths = &ctx.cfg.paths;
    if manifest.sources.len() != paths.capture_sources.len() {
        return Err(OpError::Invalid("incomplete capture source list".into()));
    }
    for (i, src) in manifest.sources.iter().enumerate() {
        if src.path != paths.capture_sources[i] {
            return Err(OpError::Refused(format!(
                "{} is not the configured capture source at index {i}",
                src.path.display()
            )));
        }
        real_directory(ctx, &src.path)?;
        if (!src.existed && !src.files.is_empty()) || src.files.len() > MAX_FILES {
            return Err(OpError::Invalid(format!(
                "invalid file list for {}",
                src.path.display()
            )));
        }
        let mut names = BTreeSet::new();
        for f in &src.files {
            let rel = safe_rel(&f.rel)
                .ok_or_else(|| OpError::Invalid(format!("unsafe captured path {:?}", f.rel)))?;
            if rel.components().collect::<PathBuf>().as_os_str() != f.rel.as_str()
                || !names.insert(rel.clone())
                || f.mode > 0o7777
                || f.link_target
                    .as_ref()
                    .is_some_and(|s| s.is_empty() || s.contains('\0'))
            {
                return Err(OpError::Invalid(format!("invalid captured file {}", f.rel)));
            }
            let target = src.path.join(&rel);
            if std::fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
                return Err(OpError::Invalid(format!(
                    "cannot restore a file over directory {}",
                    target.display()
                )));
            }
            if let Some(parent) = target.parent() {
                real_directory(ctx, parent)?;
            }
            if f.link_target.is_none() {
                let stored = Path::new("files").join(i.to_string()).join(&rel);
                let bytes = dir
                    .read_path(&stored, MAX_FILE)
                    .map_err(|e| OpError::io(&dir_path.join(&stored), e))?;
                if manifest.schema == CAPTURE_SCHEMA
                    && f.sha256.as_ref() != Some(&hex::encode(Sha256::digest(&bytes)))
                {
                    return Err(OpError::Invalid(format!(
                        "checksum mismatch for {}",
                        target.display()
                    )));
                }
            }
        }
        // A link restored by one entry cannot become another's parent.
        for name in &names {
            if name.ancestors().skip(1).any(|p| names.contains(p)) {
                return Err(OpError::Invalid(format!(
                    "conflicting captured paths at {}",
                    name.display()
                )));
            }
        }
    }
    for (key, value) in &manifest.sysctls {
        if !CAPTURED_SYSCTLS.contains(&key.as_str()) || !matches!(value.as_str(), "0" | "1") {
            return Err(OpError::Invalid(format!("invalid captured sysctl {key}")));
        }
    }
    if manifest
        .nm_connections
        .keys()
        .any(|nic| validate_ifname(nic).is_err())
    {
        return Err(OpError::Invalid(
            "invalid NetworkManager interface in capture".into(),
        ));
    }
    Ok((dir, manifest))
}

pub(super) fn validate_capture(ctx: &OpContext, capture_id: &str) -> Result<PrivOutput, OpError> {
    load_capture(ctx, capture_id)?;
    Ok(done(format!("host network backup {capture_id} validated")))
}

/// Pre-change backups taken while the appliance is running can include
/// our own overrides. Never put those back during Ubuntu recovery.
fn owned_file(ctx: &OpContext, source: &Path, rel: &str) -> bool {
    let paths = &ctx.cfg.paths;
    if source == paths.nm_conf_dir {
        return rel == NM_UNMANAGED_FILE;
    }
    source == paths.networkd_dir
        && match rel.split_once('/') {
            None => is_vopnsense_networkd_file(rel),
            Some((dir, leaf)) => is_vopnsense_dropin_dir(dir) && leaf == FALLBACK_DROPIN_NAME,
        }
}

/// Removes the fail-open drop-in from a vOPNsense bridge drop-in
/// directory and the directory itself when it became empty.
fn remove_our_dropin(ctx: &OpContext, dir: &Path) -> Result<(), OpError> {
    ctx.remove_file(&dir.join(FALLBACK_DROPIN_NAME))?;
    let _ = std::fs::remove_dir(dir);
    Ok(())
}

fn restore_source(
    ctx: &OpContext,
    src: &CapturedSource,
    stored: Option<&DirHandle>,
    w: &mut Warnings,
) -> Result<usize, OpError> {
    let mut restored = 0;
    let current = list_dir(&src.path).map_err(|e| OpError::io(&src.path, e))?;
    for (name, path, kind) in &current {
        let captured = src
            .files
            .iter()
            .any(|f| f.rel == *name || f.rel.starts_with(&format!("{name}/")));
        let ours_file = owned_file(ctx, &src.path, name) && *kind != EntryKind::Dir;
        let ours_dropin = src.path == ctx.cfg.paths.networkd_dir
            && is_vopnsense_dropin_dir(name)
            && *kind == EntryKind::Dir;
        if ours_file {
            ctx.remove_file(path)?;
        } else if ours_dropin {
            remove_our_dropin(ctx, path)?;
        } else if !captured {
            w.push(format!(
                "{} was added after the capture and was left in place",
                path.display()
            ));
        }
    }
    for f in &src.files {
        if owned_file(ctx, &src.path, &f.rel) {
            continue;
        }
        let Some(rel) = safe_rel(&f.rel) else {
            return Err(OpError::Invalid(format!(
                "unsafe captured path {:?}",
                f.rel
            )));
        };
        let target = src.path.join(&rel);
        ctx.cfg.paths.write_roots().check(&target)?;
        if let Some(parent) = target.parent() {
            ensure_real_dir(parent, 0o755).map_err(|e| OpError::io(parent, e))?;
        }
        match &f.link_target {
            Some(link) => {
                crate::fsutil::remove_file_if_exists(&target)
                    .map_err(|e| OpError::io(&target, e))?;
                std::os::unix::fs::symlink(link, &target).map_err(|e| OpError::io(&target, e))?;
            }
            None => {
                let stored = stored.ok_or_else(|| {
                    OpError::Invalid(format!("captured file {} is missing", f.rel))
                })?;
                let bytes = stored
                    .read_path(&rel, MAX_FILE)
                    .map_err(|e| OpError::io(&stored.path().join(&rel), e))?;
                atomic_write(&target, &bytes, f.mode & 0o7777)
                    .map_err(|e| OpError::io(&target, e))?;
            }
        }
        restored += 1;
    }
    Ok(restored)
}

async fn remove_bridges(ctx: &OpContext, networkd: bool, w: &mut Warnings) -> Result<(), OpError> {
    if networkd {
        ctx.run_tolerant(commands::networkctl_delete(&BRIDGES), &["delete"], w)
            .await;
    }
    // The previous activation may have failed with just one bridge
    // present, or networkd may have stopped since it created the links.
    for bridge in BRIDGES {
        let dev = ctx
            .cfg
            .paths
            .host_path(Path::new("/sys/class/net"))
            .join(bridge);
        let marker = dev.join("bridge");
        if marker.try_exists().map_err(|e| OpError::io(&marker, e))? {
            let result = ctx
                .run(commands::ip_delete_bridge(bridge), &["delete"])
                .await;
            // A concurrent networkd removal can make the command fail
            // harmlessly. Conversely, an exit code alone must not release
            // the guard if the kernel still shows the bridge.
            if marker.try_exists().map_err(|e| OpError::io(&marker, e))? {
                result?;
                return Err(OpError::Failed(format!(
                    "Ubuntu still reports bridge {bridge} after removal. Check the network service and retry."
                )));
            }
        }
    }
    Ok(())
}

/// NetworkManager does not reload connection profiles with a general
/// reload. Restore them before releasing the role NICs from the unmanaged
/// setting, then re-activate only previously active wired profiles.
async fn reload_nm(
    ctx: &OpContext,
    profiles: &mut BTreeMap<String, Uuid>,
    retry: bool,
    w: &mut Warnings,
) -> Result<bool, OpError> {
    match ctx.run(commands::nmcli_connection_reload(), &[]).await {
        Ok(_) => {}
        Err(OpError::Exec(ExecError::NotFound(_)) | OpError::CommandFailed { status: 8, .. })
            if profiles.is_empty() =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    ctx.run(commands::nmcli_reload(), &[]).await?;
    if profiles.is_empty() {
        return Ok(true);
    }
    let Ok(active) = active_connections(ctx, false).await else {
        w.push("NetworkManager could not list active connections. Retry the restore to reconnect the original wired profiles.");
        return Ok(true);
    };
    for (nic, uuid) in std::mem::take(profiles) {
        if let Some(current) = active.get(&nic) {
            if *current == uuid {
                continue;
            }
            if retry {
                w.push(format!("Another connection is now active on {nic}. Its current profile was left in place."));
                continue;
            }
        }
        if let Err(e) = ctx
            .run(commands::nmcli_connection_up(uuid, &nic), &[])
            .await
        {
            // nmcli can hit its wait deadline just as DHCP succeeds.
            // Read back the target instead of repeating the activation.
            if active_connections(ctx, false)
                .await
                .is_ok_and(|now| now.get(&nic) == Some(&uuid))
            {
                continue;
            }
            w.push(format!("NetworkManager could not reconnect {nic}. Check the cable and retry the restore or reconnect the original wired profile: {e}"));
            profiles.insert(nic, uuid);
        }
    }
    Ok(true)
}

async fn reload_managers(
    ctx: &OpContext,
    manifest: &CaptureManifest,
    networkd_runs: bool,
    w: &mut Warnings,
) -> Result<(), OpError> {
    let paths = &ctx.cfg.paths;
    let topo = topology_record(ctx);
    let mut profiles = BTreeMap::new();
    let mut ports = Vec::new();
    if let Some(t) = &topo {
        for nic in [&t.wan_nic, &t.lan_nic] {
            if validate_ifname(nic).is_err() {
                w.push("The topology record contains an invalid NIC name. Check the interface in Ubuntu.");
            } else if let Some(uuid) = manifest.nm_connections.get(nic) {
                profiles.insert(nic.clone(), *uuid);
            } else {
                ports.push(nic.clone());
            }
        }
    } else if let Some(pending) = read_no_follow(&paths.reconnect_file(), 4096)
        .ok()
        .and_then(|b| serde_json::from_slice::<PendingReconnect>(&b).ok())
        && pending.capture_id == manifest.capture_id
        && pending.profiles.len() <= BRIDGES.len()
    {
        // Only retry failed role NICs from this same backup. The validated
        // manifest remains authoritative for both interface and UUID.
        profiles = pending.profiles;
        profiles.retain(|nic, uuid| manifest.nm_connections.get(nic) == Some(uuid));
    }
    let mut result = Ok(());
    if networkd_runs {
        result = ctx
            .run(commands::networkctl_reload(), &[])
            .await
            .map(|_| ());
        if result.is_ok() && !ports.is_empty() {
            ctx.run_tolerant(commands::networkctl_reconfigure(&ports), &[], w)
                .await;
        }
    }
    // Still give NetworkManager a chance to recover the uplink if the
    // networkd reload failed on a mixed-renderer host.
    let nm = reload_nm(ctx, &mut profiles, topo.is_none(), w).await?;
    let was_active = topo
        .as_ref()
        .and_then(|t| t.networkd_before.as_ref())
        .is_none_or(networkd::Before::was_active);
    if !networkd_runs && !nm && !was_active {
        // As before the activation: another tool configured the network.
        w.push("Neither systemd-networkd nor NetworkManager ran before the activation. Check the role interfaces in Ubuntu.");
    } else if !networkd_runs && !nm {
        return Err(OpError::Failed("Ubuntu network files restored, but neither systemd-networkd nor NetworkManager is running. Start the original network service and retry.".into()));
    }
    if let Err(e) = result {
        if !nm
            || !ports.is_empty()
            || manifest.nm_connections.is_empty()
            || !networkd::inactive(ctx).await
        {
            return Err(e);
        }
        w.push("systemd-networkd stopped during recovery. NetworkManager reloaded the Ubuntu profiles. Check any ports managed by networkd.");
    }
    if profiles.is_empty() {
        ctx.remove_file(&paths.reconnect_file())?;
    } else {
        let pending = PendingReconnect {
            capture_id: manifest.capture_id.clone(),
            profiles,
        };
        let bytes = serde_json::to_vec(&pending).map_err(|e| OpError::Failed(e.to_string()))?;
        ctx.write_file(&paths.reconnect_file(), &bytes, 0o600)?;
    }
    Ok(())
}

/// The backup includes every routing table. Only compare usable defaults
/// from the main table with `ip route show default` after the reload.
fn has_default_route(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Vec<serde_json::Value>>(bytes)
        .is_ok_and(|routes| routes.iter().any(super::status::is_default_route))
}

/// DHCP and IPv6 router advertisements can arrive after the manager's
/// reload completes. Use only the local kernel routing tables and bound
/// the total wait, including both families and the commands themselves.
async fn check_default_routes(ctx: &OpContext, dir: &DirHandle, w: &mut Warnings) {
    let [_, _, v4, v6, _] = HOST_NETWORK_CAPTURE_OUTPUTS;
    let mut missing = [(false, v4), (true, v6)].map(|(ipv6, file)| {
        (
            ipv6,
            dir.read(file, MAX_FILE)
                .is_ok_and(|b| has_default_route(&b)),
        )
    });
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        for attempt in 0..ctx.cfg.link_verify_attempts.max(1) {
            if !missing.iter().any(|(_, needed)| *needed) {
                break;
            }
            if attempt > 0 {
                tokio::time::sleep(ctx.cfg.link_verify_interval).await;
            }
            for (ipv6, needed) in &mut missing {
                if *needed
                    && let Some(out) = ctx.probe(commands::ip_route_default(*ipv6)).await
                    && out.success()
                    && has_default_route(&out.stdout)
                {
                    *needed = false;
                }
            }
        }
    })
    .await;
    for (ipv6, needed) in missing {
        if needed {
            let family = if ipv6 { "IPv6" } else { "IPv4" };
            w.push(format!("The backup had an {family} default route. Ubuntu has not confirmed one yet. Check the original cable, router and Ubuntu network settings."));
        }
    }
}

pub(super) async fn restore(ctx: &OpContext, capture_id: &str) -> Result<PrivOutput, OpError> {
    let paths = &ctx.cfg.paths;
    let (dir, manifest) = load_capture(ctx, capture_id)?;
    // DNS and all client routes are bound to this transient interface.
    // Delete it while confinement is still in place.
    super::host_client_link::remove(ctx).await?;
    // A repeated restore after deactivation must not delete an unrelated
    // bridge just because it now shares one of the appliance's names.
    let had_topology = paths.topology_file().is_file()
        || BRIDGES.iter().any(|br| {
            paths
                .networkd_dir
                .join(format!("90-vopnsense-{br}.netdev"))
                .is_file()
        });
    let mut w = Warnings::default();
    let mut restored = 0;
    for (i, src) in manifest.sources.iter().enumerate() {
        let rel = Path::new("files").join(i.to_string());
        let stored = if src.files.iter().any(|f| f.link_target.is_none()) {
            Some(
                dir.open_path(&rel, None)
                    .map_err(|e| OpError::io(&dir.path().join(&rel), e))?,
            )
        } else {
            None
        };
        restored += restore_source(ctx, src, stored.as_ref(), &mut w)?;
    }
    let mut networkd_runs = !networkd::inactive(ctx).await;
    if had_topology {
        remove_bridges(ctx, networkd_runs, &mut w).await?;
    }
    if let Some(before) = topology_record(ctx).and_then(|r| r.networkd_before) {
        networkd::restore(ctx, &before, &mut w).await;
        networkd_runs = !networkd::inactive(ctx).await;
    }
    let netplan = paths.host_path(Path::new("/etc/netplan"));
    if paths.host_path(Path::new(commands::NETPLAN)).is_file()
        || manifest
            .sources
            .iter()
            .any(|s| s.path == netplan && s.files.iter().any(|f| f.rel.ends_with(".yaml")))
    {
        // Netplan parse errors may include the original line, including
        // Wi-Fi passwords. Never forward its stderr to the controller.
        ctx.run(commands::netplan_generate(), &[]).await.map_err(|_| OpError::Failed(
            "Netplan could not generate Ubuntu network settings. Check /etc/netplan, including files added since this backup, and retry.".into()
        ))?;
    }
    reload_managers(ctx, &manifest, networkd_runs, &mut w).await?;
    for (key, value) in &manifest.sysctls {
        // default.forwarding is captured for diagnostics only.
        if check_sysctl(key, value).is_ok() {
            if BRIDGE_NF_KEYS.contains(&key.as_str()) {
                ctx.run_tolerant(commands::sysctl_write(key, value), &[], &mut w)
                    .await;
            } else {
                ctx.run(commands::sysctl_write(key, value), &[]).await?;
            }
        }
    }
    check_default_routes(ctx, &dir, &mut w).await;
    ctx.remove_file(&paths.topology_file())?;
    // The persisted boot guard belongs to the applied topology. With the
    // bridges gone, `vopnsense-boot-guard.service` would load it at every
    // boot for nothing, and `vopnsense-install --uninstall` refuses while
    // it exists. Removing the live table never deletes it (FAIL-003: a
    // guard at every boot while vOPNsense is active); this successful
    // restore does. The route guard's file goes with its removal, which
    // the controller sends after this operation.
    let guard = paths
        .nft_dir
        .join(format!("{}.nft", super::nft::BOOT_GUARD_TABLE));
    let guard_note = if ctx.remove_file(&guard)? {
        format!("; persisted boot guard {} removed", guard.display())
    } else {
        String::new()
    };
    Ok(done(format!(
        "host network restored from {capture_id} ({restored} files){guard_note}{}",
        w.suffix()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_paths() {
        assert_eq!(
            capture_id(UtcTimestamp::from_millis(1_797_157_500_123)),
            "20261213T102500123Z"
        );
        assert!(capture_id(UtcTimestamp::from_millis(i64::MAX)).starts_with("ts"));
        assert!(safe_rel("a/b.yaml").is_some());
        assert!(safe_rel("../x").is_none());
        assert!(safe_rel("/etc/x").is_none());
        assert!(safe_rel("").is_none());
        assert!(safe_rel("a/./b").is_some_and(|p| p == Path::new("a/b")));
        assert_eq!(
            udev_id_path("ID_NET_NAME=x\nID_PATH=pci-0000:01:00.0\n").as_deref(),
            Some("pci-0000:01:00.0")
        );
        assert_eq!(udev_id_path("X=1\n"), None);
        let m = |s: &str| s.parse::<MacAddr>().ok();
        assert_eq!(
            link_perm_mac(r#"[{"address":"02:00:00:00:00:01","permaddr":"00:11:22:33:44:55"}]"#),
            m("00:11:22:33:44:55")
        );
        assert_eq!(
            link_perm_mac(r#"[{"address":"00:11:22:33:44:56"}]"#),
            m("00:11:22:33:44:56")
        );
        assert_eq!(link_perm_mac("[]"), None);
        assert_eq!(nm_state_number("10 (unmanaged)\n"), Some(10));
        assert_eq!(nm_state_number("100 (connected)"), Some(100));
        assert_eq!(nm_state_number(""), None);
        assert_eq!(nm_state_number("unmanaged"), None);
    }
}
