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
//! * `ApplyHostTopology` first checks the NIC identities the spec carries
//!   (udev `ID_PATH` and permanent MAC of each named NIC) and turns bridge
//!   netfilter off when `br_netfilter` is loaded (`/proc/sys/net/bridge`
//!   exists: every `net.bridge.bridge-nf-call-*` that is not `0` is set
//!   to `0`, design 12.1; with it on, bridged LAN/WAN frames would pass
//!   the host's iptables/nftables forward hooks, where the route guard
//!   `inet vopnsense_failclosed` and a host firewall's FORWARD policy would
//!   drop them; the helper's start turns it off again while the topology
//!   is applied, because `sysctl -w` does not survive a reboot). Then it
//!   writes the `90-vopnsense-*` bridge files, the
//!   `00-vopnsense-port-*` port files and the NetworkManager unmanaged
//!   drop-in atomically, removes stale vOPNsense files, then `networkctl
//!   reload` + `reconfigure`, and verifies with `ip -j link show dev <nic>`
//!   that each NIC's master is its bridge (retried for
//!   `link_verify_attempts`); a NIC kept out of its bridge by another
//!   configuration fails the operation. It then checks, as warnings in
//!   the result (HW-05), that NetworkManager reports each NIC `10
//!   (unmanaged)` (`nmcli -g GENERAL.STATE device show`; skipped without
//!   nmcli or a running NetworkManager) and that no address other than a
//!   link-local one is left on the NICs. Unchanged files with both NICs
//!   already enslaved run nothing else (idempotent).
//! * `RestoreHostNetwork` removes the vOPNsense files, restores the captured
//!   files, deletes the bridges, reloads networkd, reloads NetworkManager's
//!   connection profiles from disk (`nmcli connection reload`) and its
//!   configuration (`nmcli general reload`), restores the captured
//!   sysctls (the bridge-netfilter values included) and, once all of that
//!   succeeded, removes the topology record and the persisted boot guard
//!   (`/etc/nftables.d/vopnsense_boot_guard.nft`). It accepts only a
//!   capture directory owned by the helper and restores only into the
//!   configured source directories.

use super::system::link_master;
use super::{OpContext, Warnings, done};
use crate::allowlist::check_sysctl;
use crate::commands;
use crate::error::OpError;
use crate::fsutil::{
    EntryKind, atomic_write, ensure_real_dir, list_dir, read_no_follow, read_text_no_follow,
};
use crate::render::{
    FALLBACK_DROPIN_NAME, NM_UNMANAGED_FILE, is_vopnsense_dropin_dir, is_vopnsense_networkd_file,
    networkd_files, nm_unmanaged,
};
use crate::safedir::DirHandle;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use vop_contracts::privileged::{
    HOST_NETWORK_CAPTURE_MANIFEST, HOST_NETWORK_CAPTURE_OUTPUTS, HostTopologySpec, PrivOutput,
};
use vop_domain::network::MacAddr;
use vop_domain::units::UtcTimestamp;

/// Manifest schema.
const CAPTURE_SCHEMA: u32 = 1;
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
}

/// Helper record of the applied topology (used by the restore).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TopologyRecord {
    wan_nic: String,
    lan_nic: String,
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
        return Ok(());
    }
    for (name, path, kind) in list_dir(&src.join(rel)).map_err(|e| OpError::io(src, e))? {
        if files.len() >= MAX_FILES {
            return Err(OpError::Failed(format!(
                "{} has too many files",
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
                });
            }
            EntryKind::Symlink => {
                let target = std::fs::read_link(&path).map_err(|e| OpError::io(&path, e))?;
                files.push(CapturedFile {
                    rel: rel_text,
                    mode: 0o777,
                    link_target: Some(target.to_string_lossy().into_owned()),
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

/// The capture base directory `<runtime-root>/host-capture`, created
/// root-only if missing, pinned by descriptor and required to be owned by
/// the helper (so the controller cannot rename captures inside it).
fn capture_base(ctx: &OpContext) -> Result<DirHandle, OpError> {
    let root = ctx.runtime_root()?;
    let rh = DirHandle::open(&root).map_err(|e| OpError::io(&root, e))?;
    let base = rh
        .ensure_dir("host-capture", 0o700)
        .map_err(|e| OpError::io(&root.join("host-capture"), e))?;
    check_owned(&base, "capture directory")?;
    Ok(base)
}

pub(super) async fn capture(ctx: &OpContext) -> Result<PrivOutput, OpError> {
    let base = capture_base(ctx)?;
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
        let existed = std::fs::symlink_metadata(src).is_ok_and(|m| m.is_dir());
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
        let error = match ctx.run(spec, &[]).await {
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
        if let Ok(out) = ctx.run(commands::sysctl_read(key), &[]).await {
            let v = out.stdout_text().trim().to_owned();
            if !v.is_empty() {
                sysctls.insert(key.to_owned(), v);
            }
        }
    }
    let manifest = CaptureManifest {
        schema: CAPTURE_SCHEMA,
        capture_id: id.clone(),
        created: now,
        sources,
        commands: cmds,
        sysctls,
    };
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| OpError::Failed(e.to_string()))?;
    dir.write(HOST_NETWORK_CAPTURE_MANIFEST, &bytes, 0o600, None)
        .map_err(|e| OpError::io(&dir_path.join(HOST_NETWORK_CAPTURE_MANIFEST), e))?;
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
        let out = ctx.run(commands::ip_link_show(nic), &[]).await?;
        let master = link_master(&out.stdout_text());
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
        let udev = ctx.run(commands::udevadm_net_properties(nic), &[]).await?;
        let path = udev_id_path(&udev.stdout_text());
        let link = ctx.run(commands::ip_link_show(nic), &[]).await?;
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

/// The role NICs NetworkManager still reports as managed (`(nic, state)`).
/// A NIC NetworkManager does not know, NetworkManager not running (exit 8)
/// or nmcli missing count as unmanaged.
async fn nm_still_managing(ctx: &OpContext, spec: &HostTopologySpec) -> Vec<(String, String)> {
    let mut managed = Vec::new();
    for nic in [&spec.wan_nic, &spec.lan_nic] {
        let Some(out) = ctx.probe(commands::nmcli_device_state(nic)).await else {
            return Vec::new();
        };
        if !out.success() {
            continue;
        }
        let text = out.stdout_text();
        if nm_state_number(&text).is_some_and(|n| n != NM_STATE_UNMANAGED) {
            managed.push((nic.clone(), text.trim().to_owned()));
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
        w.push(format!(
            "NetworkManager still manages {nic} (state {state}); a NetworkManager configuration file read after {} may override unmanaged-devices, and a connection that activates on {nic} would take it out of its bridge",
            NM_UNMANAGED_FILE
        ));
    }
    for nic in [&spec.wan_nic, &spec.lan_nic] {
        let Some(out) = ctx.probe(commands::ip_addr_show(nic)).await else {
            continue;
        };
        if !out.success() {
            continue;
        }
        let left: Vec<String> = super::status::addresses(&out.stdout_text())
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

pub(super) async fn apply_topology(
    ctx: &OpContext,
    spec: &HostTopologySpec,
) -> Result<PrivOutput, OpError> {
    verify_identities(ctx, spec).await?;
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
    let nm = nm_unmanaged(spec);
    changed |= write_if_changed(ctx, &paths.nm_conf_dir.join(&nm.name), &nm.content)?;
    let record = TopologyRecord {
        wan_nic: spec.wan_nic.clone(),
        lan_nic: spec.lan_nic.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&record).map_err(|e| OpError::Failed(e.to_string()))?;
    ctx.write_file(&paths.topology_file(), &bytes, 0o600)?;
    if !changed && unenslaved_ports(ctx, spec).await?.is_empty() {
        return Ok(done(format!("host topology unchanged{nf_note}")));
    }
    let mut w = Warnings::default();
    ctx.run(commands::networkctl_reload(), &[]).await?;
    ctx.run(
        commands::networkctl_reconfigure(&[spec.wan_nic.clone(), spec.lan_nic.clone()]),
        &[],
    )
    .await?;
    ctx.run_optional(commands::nmcli_reload_conf(), &[], &mut w)
        .await;
    verify_ports(ctx, spec).await?;
    check_released(ctx, spec, &mut w).await;
    Ok(done(format!(
        "host topology applied{nf_note}{}",
        w.suffix()
    )))
}

fn safe_rel(rel: &str) -> Option<PathBuf> {
    let p = PathBuf::from(rel);
    let ok = !rel.is_empty()
        && p.components().count() <= MAX_DEPTH + 1
        && p.components().all(|c| matches!(c, Component::Normal(_)));
    ok.then_some(p)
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
        let ours_file = (is_vopnsense_networkd_file(name) || name == NM_UNMANAGED_FILE)
            && *kind != EntryKind::Dir;
        let ours_dropin = is_vopnsense_dropin_dir(name) && *kind == EntryKind::Dir;
        if ours_file && !captured {
            ctx.remove_file(path)?;
        } else if ours_dropin && !captured {
            remove_our_dropin(ctx, path)?;
        } else if !captured && !ours_file && !ours_dropin {
            w.push(format!(
                "{} was added after the capture and was left in place",
                path.display()
            ));
        }
    }
    for f in &src.files {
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

pub(super) async fn restore(ctx: &OpContext, capture_id: &str) -> Result<PrivOutput, OpError> {
    let paths = &ctx.cfg.paths;
    let base = capture_base(ctx)?;
    let dir_path = base.path().join(capture_id);
    let dir = base
        .open_dir(capture_id)
        .map_err(|e| OpError::io(&dir_path, e))?;
    check_owned(&dir, "capture directory")?;
    let mp = dir_path.join(HOST_NETWORK_CAPTURE_MANIFEST);
    let manifest: CaptureManifest = serde_json::from_slice(
        &dir.read(HOST_NETWORK_CAPTURE_MANIFEST, MAX_FILE)
            .map_err(|e| OpError::io(&mp, e))?,
    )
    .map_err(|e| OpError::Invalid(format!("capture manifest: {e}")))?;
    if manifest.schema != CAPTURE_SCHEMA || manifest.capture_id != capture_id {
        return Err(OpError::Invalid(
            "capture manifest does not match the capture".into(),
        ));
    }
    // validate the whole manifest before changing anything
    for src in &manifest.sources {
        if !paths.capture_sources.contains(&src.path) {
            return Err(OpError::Refused(format!(
                "{} is not a configured capture source",
                src.path.display()
            )));
        }
        if let Some(f) = src.files.iter().find(|f| safe_rel(&f.rel).is_none()) {
            return Err(OpError::Invalid(format!(
                "unsafe captured path {:?}",
                f.rel
            )));
        }
    }
    let mut w = Warnings::default();
    let mut restored = 0;
    for (i, src) in manifest.sources.iter().enumerate() {
        let rel = Path::new("files").join(i.to_string());
        let stored = if src.files.iter().any(|f| f.link_target.is_none()) {
            Some(
                dir.open_path(&rel, None)
                    .map_err(|e| OpError::io(&dir_path.join(&rel), e))?,
            )
        } else {
            None
        };
        restored += restore_source(ctx, src, stored.as_ref(), &mut w)?;
    }
    // vOPNsense files outside the captured sources
    for d in [&paths.networkd_dir, &paths.nm_conf_dir] {
        if manifest.sources.iter().any(|s| &s.path == d) {
            continue;
        }
        for (name, path, kind) in list_dir(d).map_err(|e| OpError::io(d, e))? {
            if (is_vopnsense_networkd_file(&name) || name == NM_UNMANAGED_FILE)
                && kind != EntryKind::Dir
            {
                ctx.remove_file(&path)?;
            } else if is_vopnsense_dropin_dir(&name) && kind == EntryKind::Dir {
                remove_our_dropin(ctx, &path)?;
            }
        }
    }
    let topo: Option<TopologyRecord> = read_no_follow(&paths.topology_file(), 64 * 1024)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    ctx.run_tolerant(
        commands::networkctl_delete(&["br-wan", "br-lan"]),
        &["delete"],
        &mut w,
    )
    .await;
    // the restored /etc/netplan must be rendered again before networkd
    // reloads (skipped on hosts without netplan)
    ctx.run_optional(commands::netplan_generate(), &[], &mut w)
        .await;
    ctx.run(commands::networkctl_reload(), &[]).await?;
    if let Some(t) = &topo {
        ctx.run_tolerant(
            commands::networkctl_reconfigure(&[t.wan_nic.clone(), t.lan_nic.clone()]),
            &[],
            &mut w,
        )
        .await;
    }
    // NetworkManager never reloads connection profiles by itself: the
    // restored /etc/NetworkManager/system-connections and the profiles
    // netplan generated are read again before its configuration is
    // (HW-05)
    ctx.run_optional(commands::nmcli_connection_reload(), &[], &mut w)
        .await;
    ctx.run_optional(commands::nmcli_reload(), &[], &mut w)
        .await;
    for (key, value) in &manifest.sysctls {
        if check_sysctl(key, value).is_ok() {
            ctx.run_tolerant(commands::sysctl_write(key, value), &[], &mut w)
                .await;
        }
    }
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
