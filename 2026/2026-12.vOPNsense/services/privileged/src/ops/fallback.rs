//! Requirements: FAIL-004, FAIL-005, FAIL-003, NET-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425071c8-718e-476e-9fd0-47f5b1f53544
//!
//! `FallbackActivate` / `FallbackDeactivate` (design 13.3, D09). Admission
//! required a valid fail-open [`PolicyGrant`](vop_contracts::privileged::PolicyGrant).
//!
//! Activation applies a validated pre-rendered profile
//! ([`crate::fallback_profile`]) in this order: detach VM taps, load the
//! `inet vopnsense_fallback` table (`nft -c` then `nft -f`) and the
//! fail-open variant of `bridge vopnsense_bridge` (when the profile has
//! one; the normal variant is restored at deactivation), delete the route
//! guard `inet vopnsense_failclosed` (it would drop the routed traffic;
//! its persisted file stays, so a reboot during fail-open comes back
//! closed), set the bridge MACs to the guest's, install the networkd files (bridge drop-ins and
//! VLAN device files) and `networkctl reload`, wait for the VLAN devices,
//! add the gateway addresses
//! (`nodad` for IPv6), send gratuitous ARP / unsolicited NA, start dnsmasq
//! as the transient unit `vopnsense-fallback-dnsmasq`, bring up the WAN
//! (`networkctl reconfigure br-wan`, plus pppd as `vopnsense-fallback-pppd`
//! for PPPoE with a root-only tmpfs options file), and set the forwarding
//! sysctls.
//!
//! Before changing anything the helper records what it needs to undo the
//! change (previous MACs and sysctls, the bridge of each tap, the route
//! guard) in
//! `privileged-fallback.json`; deactivation reverses every step from that
//! record and is idempotent. It loads the route guard (the profile's
//! `failclosed.nft`, else the persisted
//! `/etc/nftables.d/vopnsense_failclosed.nft`) before it removes the
//! fallback table, so the host never routes unguarded; when the guard
//! cannot be loaded it fails before the fallback table, the forwarding
//! sysctls and the record go, and a retry runs it again. An activation
//! whose route guard removal fails is undone the same way (the guard is
//! still loaded) and fails. The VM taps go back to their bridges last: a VM
//! that was not restarted still uses them, and raising its links alone does
//! not attach them.
//! An interrupted activation is resumed (every step is idempotent: the
//! transient units are stopped and reset before they are started again);
//! an interrupted activation of an *older* profile is undone first so a
//! newer profile can be applied.
//!
//! `FallbackValidate` is the read-only dry run of a stored profile
//! (FAIL-001): the profile loads and validates, every nftables script
//! passes `nft -c`, the dnsmasq configuration passes `dnsmasq --test`, and
//! `pppd --version` runs for a PPPoE WAN. Nothing is applied.
//!
//! The runtime files live in the helper-private tmpfs directory
//! (`/run/vopnsense-privileged/fallback`), whose ownership is verified
//! before use: dnsmasq and pppd run as root and read their configuration
//! from there. The leases are handed back to the controller through a
//! descriptor-pinned profile directory ([`DirHandle`]) and returned parsed
//! in `PrivOutput::FallbackDeactivated` ([`crate::leases`]).

use super::nft::{check_and_load, check_only, persisted_definition, route_guard_removal};
use super::system::link_master;
use super::{OpContext, Warnings, done};
use crate::commands::{self, FALLBACK_DNSMASQ_UNIT, FALLBACK_PPPD_UNIT};
use crate::error::OpError;
use crate::fallback_profile::{
    ActiveFallback, BRIDGE_TABLE, FALLBACK_TABLE, FallbackWan, LoadedProfile, PPP_IFNAME,
    PppoeOptions, ROUTE_GUARD_TABLE, load_profile, pppd_options,
};
use crate::fsutil::{EntryKind, list_dir, read_no_follow, read_text_no_follow};
use crate::journal::Redactor;
use crate::leases::parse_dnsmasq_leases;
use crate::render::{BRIDGES, shadowed};
use crate::safedir::{DirHandle, ensure_private_dir};
use std::path::{Path, PathBuf};
use vop_contracts::guest::Leases;
use vop_contracts::privileged::PrivOutput;
use vop_domain::network::MacAddr;

/// Runtime files of the fallback inside the private run directory.
const RUN_FILES: [&str; 4] = [
    "pppoe.options",
    "dnsmasq.conf",
    "dnsmasq.leases",
    "dnsmasq.pid",
];
/// Name of the exported lease file in the profile directory.
pub const EXPORTED_LEASES: &str = "dnsmasq.leases.final";

fn mac_from_link_json(json: &str) -> Option<MacAddr> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v.as_array()?
        .first()?
        .get("address")?
        .as_str()?
        .parse()
        .ok()
}

fn save_state(ctx: &OpContext, st: &ActiveFallback) -> Result<(), OpError> {
    let bytes = serde_json::to_vec_pretty(st).map_err(|e| OpError::Failed(e.to_string()))?;
    ctx.write_file(&ctx.cfg.paths.fallback_state_file(), &bytes, 0o600)
}

/// Loads and re-validates the helper's fallback record.
pub(super) fn load_state(ctx: &OpContext) -> Result<Option<ActiveFallback>, OpError> {
    let p = ctx.cfg.paths.fallback_state_file();
    match read_no_follow(&p, 1024 * 1024) {
        Ok(b) => {
            let st: ActiveFallback = serde_json::from_slice(&b)
                .map_err(|e| OpError::Failed(format!("fallback state: {e}")))?;
            st.validate()?;
            Ok(Some(st))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(OpError::io(&p, e)),
    }
}

/// The private fallback run directory, created and verified.
fn private_run_dir(ctx: &OpContext) -> Result<PathBuf, OpError> {
    let paths = &ctx.cfg.paths;
    ensure_private_dir(&paths.run_dir, 0o700).map_err(|e| OpError::Refused(e.to_string()))?;
    let run = paths.fallback_run_dir();
    ensure_private_dir(&run, 0o700).map_err(|e| OpError::Refused(e.to_string()))?;
    Ok(run)
}

/// The `.network` files currently installed in the networkd directory.
fn installed_network_files(dir: &Path) -> Result<Vec<(String, String)>, OpError> {
    let mut out = Vec::new();
    for (name, path, kind) in list_dir(dir).map_err(|e| OpError::io(dir, e))? {
        if kind == EntryKind::File && name.ends_with(".network") {
            let text =
                read_text_no_follow(&path, 1024 * 1024).map_err(|e| OpError::io(&path, e))?;
            out.push((name, text));
        }
    }
    Ok(out)
}

/// Refuses a profile whose VLAN `.network` files would not be the first
/// match for their links (networkd applies only the first matching file).
fn check_precedence(ctx: &OpContext, prof: &LoadedProfile) -> Result<(), OpError> {
    let flat: Vec<(String, String)> = prof
        .networkd
        .iter()
        .filter(|(rel, _)| !rel.contains('/'))
        .cloned()
        .collect();
    let existing = installed_network_files(&ctx.cfg.paths.networkd_dir)?;
    if let Some((file, link, winner)) = shadowed(&existing, &flat) {
        return Err(OpError::Refused(format!(
            "fallback file {file} would not apply to {link}: {winner} matches it first"
        )));
    }
    Ok(())
}

/// Stops and resets a transient unit so it can be started again under the
/// same name. Both fail harmlessly when the unit does not exist.
async fn clear_unit(ctx: &OpContext, unit: &str) {
    let mut ignored = Warnings::default();
    ctx.run_tolerant(
        commands::systemctl_stop(&format!("{unit}.service")),
        &[],
        &mut ignored,
    )
    .await;
    ctx.run_tolerant(commands::systemctl_reset_failed(unit), &[], &mut ignored)
        .await;
}

pub(super) async fn activate(
    ctx: &OpContext,
    profile_id: &str,
    redactor: &mut Redactor,
) -> Result<PrivOutput, OpError> {
    let mut w = Warnings::default();
    let mut existing = load_state(ctx)?;
    if let Some(active) = &existing {
        if active.profile_id != profile_id {
            if active.complete {
                return Err(OpError::Refused(format!(
                    "fallback profile {} is active; deactivate it first",
                    active.profile_id
                )));
            }
            // an interrupted activation of another (older) profile: undo it
            // so the newer profile starts from the original host state
            let old = active.clone();
            undo(ctx, &old, false, &mut w).await?;
            w.push(format!(
                "interrupted activation of profile {} was undone",
                old.profile_id
            ));
            existing = None;
        } else if active.complete {
            return Ok(done(format!(
                "fallback profile {profile_id} already active"
            )));
        }
    }
    let root = ctx.runtime_root()?;
    let prof = load_profile(&root, profile_id)?;
    if let Some(pw) = &prof.pppoe_password {
        redactor.add_secret(pw.expose());
    }
    check_precedence(ctx, &prof)?;
    // The fallback takes the guest gateway address on the host.
    super::host_client_link::remove(ctx).await?;
    let run = private_run_dir(ctx)?;
    let p = &prof.profile;

    // 1. record what must be restored (kept from an interrupted attempt,
    //    whose "previous" values would otherwise be the fallback's own)
    let fresh = existing.is_none();
    let mut st = match existing {
        Some(st) => st,
        None => {
            let mut st = ActiveFallback {
                profile_id: profile_id.to_owned(),
                ..ActiveFallback::default()
            };
            for b in &p.bridge_macs {
                let out = ctx
                    .network_read(commands::ip_link_show(&b.iface), |o| {
                        o.success()
                            && super::system::device_link(&o.stdout_text(), &b.iface).is_some()
                            && mac_from_link_json(&o.stdout_text()).is_some()
                    })
                    .await?;
                let mac = mac_from_link_json(&out.stdout_text()).ok_or_else(|| {
                    OpError::Failed(format!("cannot read the MAC of {}", b.iface))
                })?;
                st.prev_macs.push((b.iface.clone(), mac));
            }
            for s in &p.sysctls {
                if let Some(prev) = super::status::read_sysctl(ctx, &s.key).await? {
                    st.prev_sysctls.push((s.key.clone(), prev));
                } else if !created_by_fallback(&prof, &s.key) {
                    // nothing has been changed yet: refuse before step 2
                    return Err(OpError::Refused(missing_sysctl(&s.key)));
                }
            }
            st
        }
    };
    st.addresses = p
        .addresses
        .iter()
        .map(|a| (a.iface.clone(), a.cidr))
        .collect();
    st.networkd_files = prof.networkd.iter().map(|(n, _)| n.clone()).collect();
    st.vlan_devices = prof.vlan_devices.clone();
    st.pppoe = matches!(p.wan, FallbackWan::Pppoe { .. });
    st.bridge_restore = prof.bridge.as_ref().map(|(_, restore)| restore.clone());
    st.route_guard = prof.route_guard.clone();
    st.sysctls = p
        .sysctls
        .iter()
        .map(|s| (s.key.clone(), s.value.clone()))
        .collect();
    st.networks = p
        .networks
        .iter()
        .map(|n| (n.iface.clone(), n.name.clone()))
        .collect();
    let mut attached = Vec::new();
    for tap in &p.vm_taps {
        if let Tap::Attached(bridge) = tap_state(ctx, tap).await? {
            // A resumed attempt keeps the bridge recorded before the detach.
            if BRIDGES.contains(&bridge.as_str()) && !st.prev_taps.iter().any(|(t, _)| t == tap) {
                st.prev_taps.push((tap.clone(), bridge));
            }
            attached.push(tap);
        }
    }
    save_state(ctx, &st)?;

    // 2. detach VM taps (absent taps are fine)
    for tap in attached {
        ctx.run(commands::ip_link_nomaster(tap), &[]).await?;
    }
    // 3. firewall first, so nothing forwards unfiltered; then the bridge
    //    table's fail-open variant (the normal one drops host traffic on
    //    the bridges)
    check_and_load(ctx, FALLBACK_TABLE, &prof.nft).await?;
    if let Some((on, _)) = &prof.bridge {
        check_and_load(ctx, BRIDGE_TABLE, on).await?;
    }
    //    the route guard drops everything routed through the vOPNsense
    //    interfaces: it goes only now that the fallback policy filters
    //    (its persisted file is kept for the next boot). If it cannot be
    //    removed the fallback could not route: undo what was done so far
    //    (the guard is still loaded, so the host stays closed) and fail.
    if let Err(e) = check_and_load(ctx, ROUTE_GUARD_TABLE, &route_guard_removal()).await {
        let mut ignored = Warnings::default();
        return Err(match undo(ctx, &st, false, &mut ignored).await {
            Ok(_) => OpError::Failed(format!(
                "route guard could not be removed: {e}; the activation was undone"
            )),
            Err(u) => OpError::Failed(format!(
                "route guard could not be removed: {e}; undoing the activation also failed: {u}"
            )),
        });
    }
    // 4. gateway identity: bridge MACs
    for b in &p.bridge_macs {
        ctx.run(commands::ip_link_address(&b.iface, b.mac), &[])
            .await?;
    }
    // 5. networkd: bridge drop-ins (WAN addressing, VLAN lists) and VLAN
    //    device files
    for (rel, content) in &prof.networkd {
        ctx.write_file(
            &ctx.cfg.paths.networkd_dir.join(rel),
            content.as_bytes(),
            0o644,
        )?;
    }
    if !prof.networkd.is_empty() {
        ctx.run(commands::networkctl_reload(), &[]).await?;
    }
    // networkd creates the VLAN devices asynchronously; addresses and
    // sysctls need them
    for dev in &prof.vlan_devices {
        wait_for_link(ctx, dev, &mut w).await;
    }
    // 6. gateway addresses
    for a in &p.addresses {
        ctx.run(commands::ip_addr_replace(&a.cidr, &a.iface), &[])
            .await?;
    }
    // 7. gratuitous ARP / unsolicited NA
    for a in &p.announce {
        if let Err(e) = ctx.announcer.announce(&a.iface, a.ip, a.mac).await {
            w.push(format!("announce {} on {}: {e}", a.ip, a.iface));
        }
    }
    // 8. dnsmasq (a unit left over from an interrupted attempt is stopped)
    let conf = run.join("dnsmasq.conf");
    let leases = run.join("dnsmasq.leases");
    ctx.write_file(&conf, prof.dnsmasq.as_bytes(), 0o600)?;
    // a resumed attempt keeps the leases its dnsmasq already handed out
    if fresh || !leases.exists() {
        ctx.write_file(
            &leases,
            prof.leases.as_deref().unwrap_or("").as_bytes(),
            0o600,
        )?;
    }
    clear_unit(ctx, FALLBACK_DNSMASQ_UNIT).await;
    ctx.run(
        commands::fallback_dnsmasq(&conf, &leases, &run.join("dnsmasq.pid")),
        &[],
    )
    .await?;
    // 9. WAN
    if let (
        FallbackWan::Pppoe {
            user,
            mtu,
            nic,
            service,
        },
        Some(pw),
    ) = (&p.wan, &prof.pppoe_password)
    {
        let opts = run.join("pppoe.options");
        let o = PppoeOptions {
            user,
            mtu: *mtu,
            nic: nic.as_deref(),
            service: service.as_deref(),
        };
        ctx.write_file(&opts, pppd_options(o, pw).expose().as_bytes(), 0o600)?;
        clear_unit(ctx, FALLBACK_PPPD_UNIT).await;
        ctx.run(commands::fallback_pppd(&opts), &[]).await?;
    } else {
        ctx.run(
            commands::networkctl_reconfigure(&["br-wan".to_owned()]),
            &[],
        )
        .await?;
    }
    // 10. forwarding
    for s in &p.sysctls {
        ctx.run(commands::sysctl_write(&s.key, &s.value), &[])
            .await?;
    }
    st.complete = true;
    save_state(ctx, &st)?;
    Ok(done(format!(
        "fallback profile {profile_id} active{}",
        w.suffix()
    )))
}

/// The interface of a per-interface key `net.ipv{4,6}.conf.<iface>.<leaf>`
/// (interface names may contain dots: `br-lan.20`).
fn sysctl_iface(key: &str) -> Option<&str> {
    let rest = key
        .strip_prefix("net.ipv4.conf.")
        .or_else(|| key.strip_prefix("net.ipv6.conf."))?;
    rest.rsplit_once('.').map(|(iface, _)| iface)
}

/// True if `key` belongs to a device the fallback itself creates (its VLAN
/// devices, `vop-ppp0`): such a key cannot be read before activation and is
/// removed with the device at deactivation.
fn created_by_fallback(prof: &LoadedProfile, key: &str) -> bool {
    sysctl_iface(key).is_some_and(|i| i == PPP_IFNAME || prof.vlan_devices.iter().any(|d| d == i))
}

/// Refusal text for a sysctl that does not exist on this host.
fn missing_sysctl(key: &str) -> String {
    if key.ends_with(".force_forwarding") {
        format!(
            "sysctl {key} does not exist: the kernel lacks net.ipv6.conf.*.force_forwarding \
             (needs Linux >= 6.17); no host change was made"
        )
    } else {
        format!("sysctl {key} does not exist on this host; no host change was made")
    }
}

/// Polls `ip -j link show dev <dev>` until the device exists
/// (`link_verify_attempts` x `link_verify_interval`); a device that does
/// not appear is reported as a warning (the following address step then
/// fails with the real error).
async fn wait_for_link(ctx: &OpContext, dev: &str, w: &mut Warnings) {
    let attempts = ctx.cfg.link_verify_attempts.max(1);
    for i in 0..attempts {
        if i > 0 {
            tokio::time::sleep(ctx.cfg.link_verify_interval).await;
        }
        if ctx.run(commands::ip_link_show(dev), &[]).await.is_ok() {
            return;
        }
    }
    w.push(format!("{dev} did not appear after networkctl reload"));
}

/// Copies the final leases into `<runtime-root>/fallback/<id>/` for the
/// controller. Every path component below the runtime root is resolved
/// without following symlinks and the owner is set on the descriptor
/// before the file is published.
fn export_leases(ctx: &OpContext, profile_id: &str, bytes: &[u8]) -> std::io::Result<()> {
    let root = ctx
        .runtime_root()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::NotFound, e.to_string()))?;
    let dir = DirHandle::open(&root)?
        .open_dir("fallback")?
        .open_dir(profile_id)?;
    let gid = dir.stat()?.st_gid;
    dir.write(
        EXPORTED_LEASES,
        bytes,
        0o640,
        Some((ctx.cfg.controller_uid, gid)),
    )
}

/// Removes a fallback networkd file and, for a drop-in, its directory when
/// it became empty.
fn remove_networkd_file(ctx: &OpContext, rel: &str) -> Result<(), OpError> {
    let path = ctx.cfg.paths.networkd_dir.join(rel);
    ctx.remove_file(&path)?;
    if rel.contains('/')
        && let Some(dir) = path.parent()
    {
        // only succeeds when empty; an administrator's own drop-ins stay
        let _ = std::fs::remove_dir(dir);
    }
    Ok(())
}

/// A VM tap as `ip link` shows it.
#[derive(Debug, PartialEq, Eq)]
enum Tap {
    /// The VM does not run (or no longer has this tap).
    Absent,
    /// No bridge.
    Detached,
    /// A port of this bridge.
    Attached(String),
}

async fn tap_state(ctx: &OpContext, tap: &str) -> Result<Tap, OpError> {
    let out = ctx
        .network_read(commands::ip_link_show(tap), |o| {
            if o.success() {
                return super::system::device_link(&o.stdout_text(), tap).is_some();
            }
            let reason = o.stderr_text();
            reason.contains("does not exist")
                || reason.contains("Cannot find device")
                || reason.contains("No such device")
        })
        .await?;
    if !out.success() {
        return Ok(Tap::Absent);
    }
    Ok(link_master(&out.stdout_text(), tap).map_or(Tap::Detached, Tap::Attached))
}

/// Attaches the recorded taps to their bridges again. A VM that was
/// restarted meanwhile has new taps, which libvirt attached itself. The VLAN
/// list of a port is lost with its bridge, so networkd applies the tap files
/// once more; only that part may fail with a warning.
async fn reattach_taps(
    ctx: &OpContext,
    st: &ActiveFallback,
    w: &mut Warnings,
) -> Result<(), OpError> {
    let mut present = Vec::new();
    for (tap, bridge) in &st.prev_taps {
        match tap_state(ctx, tap).await? {
            Tap::Absent => continue,
            Tap::Attached(b) if b == *bridge => {}
            Tap::Detached | Tap::Attached(_) => {
                if let Err(e) = ctx.run(commands::ip_link_master(tap, bridge), &[]).await {
                    // the VM may have stopped in between
                    if tap_state(ctx, tap).await? == Tap::Absent {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        present.push(tap.clone());
    }
    if !present.is_empty() {
        ctx.run_tolerant(commands::networkctl_reconfigure(&present), &[], w)
            .await;
    }
    Ok(())
}

/// Reverses every step recorded in `st` and removes the record. With
/// `export`, the final dnsmasq leases are written to the profile directory
/// and returned parsed.
async fn undo(
    ctx: &OpContext,
    st: &ActiveFallback,
    export: bool,
    w: &mut Warnings,
) -> Result<Option<Leases>, OpError> {
    let run = ctx.cfg.paths.fallback_run_dir();
    ctx.run_tolerant(
        commands::systemctl_stop(&format!("{FALLBACK_DNSMASQ_UNIT}.service")),
        &[],
        w,
    )
    .await;
    let mut leases = None;
    if export {
        // hand the leases to the controller (it imports them into the guest)
        match read_no_follow(&run.join("dnsmasq.leases"), 16 * 1024 * 1024) {
            Ok(bytes) => {
                if let Err(e) = export_leases(ctx, &st.profile_id, &bytes) {
                    w.push(format!("leases not exported: {e}"));
                }
                let (parsed, skipped) =
                    parse_dnsmasq_leases(&String::from_utf8_lossy(&bytes), st, (ctx.clock)());
                if skipped > 0 {
                    w.push(format!("{skipped} lease lines skipped"));
                }
                leases = Some(parsed);
            }
            Err(e) => w.push(format!("leases not exported: {e}")),
        }
    }
    if st.pppoe {
        ctx.run_tolerant(
            commands::systemctl_stop(&format!("{FALLBACK_PPPD_UNIT}.service")),
            &[],
            w,
        )
        .await;
    }
    for (iface, cidr) in &st.addresses {
        ctx.run_tolerant(commands::ip_addr_del(cidr, iface), &[], w)
            .await;
    }
    for (iface, mac) in &st.prev_macs {
        ctx.run_tolerant(commands::ip_link_address(iface, *mac), &[], w)
            .await;
    }
    for rel in &st.networkd_files {
        remove_networkd_file(ctx, rel)?;
    }
    if !st.networkd_files.is_empty() {
        ctx.run_tolerant(commands::networkctl_reload(), &[], w)
            .await;
    }
    if !st.vlan_devices.is_empty() {
        let devs: Vec<&str> = st.vlan_devices.iter().map(String::as_str).collect();
        ctx.run_tolerant(commands::networkctl_delete(&devs), &["delete"], w)
            .await;
    }
    if let Some(restore) = &st.bridge_restore
        && let Err(e) = check_and_load(ctx, BRIDGE_TABLE, restore).await
    {
        w.push(format!("normal bridge table not restored: {e}"));
    }
    // the route guard returns before the fallback table goes, so nothing
    // routes unguarded in between (FAIL-003). If it cannot be loaded, stop
    // here: the fallback table, the forwarding sysctls and the record stay,
    // the operation fails and a retry runs the whole (idempotent) undo
    // again. Going on would leave the host routing with neither table.
    let restored = match route_guard_source(ctx, st) {
        Ok(Some(guard)) => check_and_load(ctx, ROUTE_GUARD_TABLE, &guard).await,
        Ok(None) => Ok(()),
        Err(e) => Err(e),
    };
    if let Err(e) = restored {
        return Err(OpError::Failed(format!(
            "route guard not restored: {e}; inet {FALLBACK_TABLE}, the forwarding sysctls and the fallback record were kept"
        )));
    }
    ctx.run_tolerant(
        commands::nft_delete_table("inet", FALLBACK_TABLE),
        &["delete"],
        w,
    )
    .await;
    for (key, value) in &st.prev_sysctls {
        ctx.run_tolerant(commands::sysctl_write(key, value), &[], w)
            .await;
    }
    // last, with the host closed again. A failure keeps the record, so a
    // retry attaches the taps: without them the VM forwards nothing.
    reattach_taps(ctx, st, w).await.map_err(|e| {
        OpError::Failed(format!(
            "VM taps not attached to their bridges again: {e}; the fallback record was kept"
        ))
    })?;
    for f in RUN_FILES {
        ctx.remove_file(&run.join(f))?;
    }
    ctx.remove_file(&ctx.cfg.paths.fallback_state_file())?;
    Ok(leases)
}

/// The route guard to load at deactivation: the one recorded from the
/// profile, else the persisted definition written at activation (profiles
/// rendered before the route guard existed have none); `None` on hosts
/// activated before it.
fn route_guard_source(ctx: &OpContext, st: &ActiveFallback) -> Result<Option<String>, OpError> {
    match &st.route_guard {
        Some(g) => Ok(Some(g.clone())),
        None => persisted_definition(ctx, ROUTE_GUARD_TABLE),
    }
}

/// `FallbackValidate`: dry run of profile `profile_id` (see the module
/// documentation).
pub(super) async fn validate(ctx: &OpContext, profile_id: &str) -> Result<PrivOutput, OpError> {
    let root = ctx.runtime_root()?;
    let prof = load_profile(&root, profile_id)?;
    check_only(ctx, FALLBACK_TABLE, &prof.nft).await?;
    if let Some((on, restore)) = &prof.bridge {
        check_only(ctx, BRIDGE_TABLE, on).await?;
        check_only(ctx, BRIDGE_TABLE, restore).await?;
    }
    if let Some(guard) = &prof.route_guard {
        check_only(ctx, ROUTE_GUARD_TABLE, guard).await?;
    }
    let conf = ctx
        .cfg
        .paths
        .scratch_dir()
        .join(format!("fallback-{profile_id}.dnsmasq.conf"));
    ctx.write_file(&conf, prof.dnsmasq.as_bytes(), 0o600)?;
    let tested = ctx.run(commands::dnsmasq_test(&conf), &[]).await;
    let _ = ctx.remove_file(&conf);
    tested?;
    if matches!(prof.profile.wan, FallbackWan::Pppoe { .. }) {
        ctx.run(commands::pppd_version(), &[]).await?;
    }
    Ok(done(format!("fallback profile {profile_id} validated")))
}

pub(super) async fn deactivate(ctx: &OpContext) -> Result<PrivOutput, OpError> {
    let Some(st) = load_state(ctx)? else {
        return Ok(PrivOutput::FallbackDeactivated {
            message: "fallback not active".into(),
            leases: None,
        });
    };
    let mut w = Warnings::default();
    let leases = undo(ctx, &st, true, &mut w).await?;
    Ok(PrivOutput::FallbackDeactivated {
        message: format!(
            "fallback profile {} deactivated{}",
            st.profile_id,
            w.suffix()
        ),
        leases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parse() {
        assert_eq!(
            mac_from_link_json(r#"[{"ifname":"br-lan","address":"02:00:00:00:00:09"}]"#),
            "02:00:00:00:00:09".parse().ok()
        );
        assert_eq!(mac_from_link_json("[]"), None);
    }
}
