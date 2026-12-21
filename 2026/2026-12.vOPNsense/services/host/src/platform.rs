//! Requirements: QUAL-001, PERF-003, FAIL-005, PRE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cbc53c-f5b4-4006-b9a0-2940db06e31c
//!
//! Platform facts for the QUAL-001 inventory and the host advisories
//! (HW-02, HW-06, HW-08, HW-09, HW-10):
//!
//! * system and firmware identity from `/sys/class/dmi/id` (0444 files
//!   only; serial numbers and the product UUID are root only and never
//!   read);
//! * CPU power: cpufreq driver, governor and energy-performance
//!   preference per policy, `amd_pstate`/`intel_pstate` status, boost,
//!   ACPI platform profile, and the power-profiles-daemon profile through
//!   `busctl --auto-start=no` (only while the daemon runs, so the query
//!   never starts it);
//! * memory pressure (`/proc/pressure/memory`, PSI);
//! * boot: GRUB defaults from `/etc/default/grub` and
//!   `/etc/default/grub.d/*.cfg` (the last assignment wins;
//!   `/boot/grub/grub.cfg` is root only and reflects them only after
//!   `update-grub`), EFI `BootOrder`/`BootCurrent`/`Boot####` variables
//!   and evidence of another operating system (NTFS or Microsoft partition
//!   types, a Windows Boot Manager entry);
//! * non-loopback listeners from [`crate::procnet`].
//!
//! Missing files are normal (VMs, non-EFI hosts, kernels without PSI) and
//! give `None` without a note; other read errors become notes.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
use vop_domain::network::NicKind;

use crate::advisories::advisory;
use crate::memory::MemInfo;
use crate::nics::HostNic;
use crate::os::parse_assignments;
use crate::procnet::{Proto, Socket};
use crate::services::{UnitState, unit};
use crate::source::{CommandRunner, CommandSpec, FileSource, read_trimmed, tools};
use crate::storage::BlockDevice;

/// DMI identity directory.
pub const DMI_ID: &str = "/sys/class/dmi/id";
/// cpufreq policies.
pub const CPUFREQ: &str = "/sys/devices/system/cpu/cpufreq";
/// PSI memory pressure.
pub const PSI_MEMORY: &str = "/proc/pressure/memory";
/// GRUB defaults.
pub const GRUB_DEFAULT: &str = "/etc/default/grub";
/// GRUB default snippets, sourced after the main file in sorted order.
pub const GRUB_DEFAULT_D: &str = "/etc/default/grub.d";
/// EFI variables.
pub const EFIVARS: &str = "/sys/firmware/efi/efivars";
/// EFI global variable GUID.
pub const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// System identity (DMI).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SystemInfo {
    /// `sys_vendor`.
    pub sys_vendor: Option<String>,
    /// `product_name`.
    pub product_name: Option<String>,
    /// `product_version`.
    pub product_version: Option<String>,
    /// `board_vendor`.
    pub board_vendor: Option<String>,
    /// `board_name`.
    pub board_name: Option<String>,
    /// `bios_vendor`.
    pub bios_vendor: Option<String>,
    /// `bios_version` (system firmware version, HW-08).
    pub bios_version: Option<String>,
    /// `bios_date`.
    pub bios_date: Option<String>,
}

/// CPU power settings (HW-09). Per-policy values that differ are shown as
/// `mixed: a×n, b×m`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PowerInfo {
    /// cpufreq driver (`amd-pstate-epp`, `intel_pstate`, `acpi-cpufreq`).
    pub scaling_driver: Option<String>,
    /// Governor.
    pub governor: Option<String>,
    /// Energy-performance preference.
    pub energy_performance_preference: Option<String>,
    /// `amd_pstate` or `intel_pstate` status (`active`, `passive`,
    /// `guided`).
    pub pstate_status: Option<String>,
    /// Frequency boost.
    pub boost: Option<bool>,
    /// ACPI platform profile.
    pub platform_profile: Option<String>,
    /// Profiles the platform offers.
    pub platform_profile_choices: Vec<String>,
    /// power-profiles-daemon `ActiveProfile`.
    pub power_profile: Option<String>,
}

/// One PSI line; averages in hundredths of a percent (`3.14` → 314).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PsiLine {
    /// 10 s average.
    pub avg10: u32,
    /// 60 s average.
    pub avg60: u32,
    /// 300 s average.
    pub avg300: u32,
    /// Total stall time (µs).
    pub total_us: u64,
}

/// Memory pressure (`/proc/pressure/memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MemoryPressure {
    /// Some tasks stalled.
    pub some: PsiLine,
    /// All non-idle tasks stalled (absent on old kernels).
    pub full: Option<PsiLine>,
}

/// Effective GRUB defaults.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GrubDefaults {
    /// `GRUB_DEFAULT`.
    pub default: Option<String>,
    /// `GRUB_TIMEOUT` (`-1` waits forever).
    pub timeout: Option<String>,
    /// `GRUB_TIMEOUT_STYLE`.
    pub timeout_style: Option<String>,
    /// `GRUB_RECORDFAIL_TIMEOUT` (Ubuntu: menu timeout after an unclean
    /// shutdown, 30 s when unset).
    pub recordfail_timeout: Option<String>,
    /// `GRUB_DISABLE_OS_PROBER`.
    pub disable_os_prober: Option<String>,
    /// Keys of interest whose value uses the shell (`$`, backquote): not
    /// evaluated.
    pub unparsed: Vec<String>,
    /// Files read, in order.
    pub sources: Vec<String>,
}

/// One EFI boot entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EfiBootEntry {
    /// `0001`.
    pub id: String,
    /// Description (`ubuntu`, `Windows Boot Manager`).
    pub description: String,
    /// The entry this boot used (`BootCurrent`).
    pub current: bool,
}

/// Kind of evidence of another operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtherOsKind {
    /// NTFS filesystem.
    Ntfs,
    /// Microsoft basic data partition type.
    MicrosoftBasicData,
    /// Microsoft reserved partition type.
    MicrosoftReserved,
    /// Windows recovery partition type.
    WindowsRecovery,
    /// "Windows Boot Manager" EFI entry.
    WindowsBootManager,
}

impl OtherOsKind {
    fn from_label(l: &str) -> Option<Self> {
        Some(match l {
            "ntfs" => Self::Ntfs,
            "microsoft_basic_data" => Self::MicrosoftBasicData,
            "microsoft_reserved" => Self::MicrosoftReserved,
            "windows_recovery" => Self::WindowsRecovery,
            _ => return None,
        })
    }

    /// snake_case label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ntfs => "ntfs",
            Self::MicrosoftBasicData => "microsoft_basic_data",
            Self::MicrosoftReserved => "microsoft_reserved",
            Self::WindowsRecovery => "windows_recovery",
            Self::WindowsBootManager => "windows_boot_manager",
        }
    }
}

/// One piece of evidence of another operating system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherOsEvidence {
    /// Kind.
    pub kind: OtherOsKind,
    /// Partition (`nvme0n1p3`) or EFI entry (`Boot0000`).
    pub source: String,
}

/// Boot configuration (HW-08).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BootInfo {
    /// Booted through UEFI (`/sys/firmware/efi`).
    pub efi: bool,
    /// GRUB defaults, when `/etc/default/grub` exists.
    pub grub: Option<GrubDefaults>,
    /// EFI boot entries in `BootOrder` order.
    pub efi_boot_order: Vec<EfiBootEntry>,
    /// Evidence of another operating system.
    pub other_os: Vec<OtherOsEvidence>,
}

/// A socket bound to a non-loopback address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Listener {
    /// `tcp`, `udp`.
    pub proto: Proto,
    /// Bound address (`0.0.0.0`, `::` for every address).
    pub address: IpAddr,
    /// Port.
    pub port: u16,
}

/// Platform facts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PlatformInfo {
    /// DMI identity.
    pub system: Option<SystemInfo>,
    /// CPU power settings.
    pub power: Option<PowerInfo>,
    /// Memory pressure.
    pub memory_pressure: Option<MemoryPressure>,
    /// Boot configuration.
    pub boot: BootInfo,
    /// Non-loopback listeners (TCP listening, UDP bound), deduplicated.
    pub listeners: Vec<Listener>,
}

/// Reads the DMI identity; `None` when nothing is readable.
pub fn read_system(files: &dyn FileSource) -> Option<SystemInfo> {
    let g = |k: &str| read_trimmed(files, &format!("{DMI_ID}/{k}"));
    let s = SystemInfo {
        sys_vendor: g("sys_vendor"),
        product_name: g("product_name"),
        product_version: g("product_version"),
        board_vendor: g("board_vendor"),
        board_name: g("board_name"),
        bios_vendor: g("bios_vendor"),
        bios_version: g("bios_version"),
        bios_date: g("bios_date"),
    };
    (s != SystemInfo::default()).then_some(s)
}

/// One value when all inputs agree, else `mixed: a×n, b×m` (sorted).
pub fn uniform(values: &[String]) -> Option<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for v in values {
        *counts.entry(v.as_str()).or_default() += 1;
    }
    match counts.len() {
        0 => None,
        1 => counts.keys().next().map(|k| (*k).to_owned()),
        _ => Some(format!(
            "mixed: {}",
            counts
                .iter()
                .map(|(k, n)| format!("{k}×{n}"))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Reads the cpufreq and platform profile settings; `None` when the host
/// has neither (a VM without cpufreq).
pub fn read_power(files: &dyn FileSource) -> Option<PowerInfo> {
    let policies: Vec<String> = files
        .read_dir(CPUFREQ)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.starts_with("policy"))
        .collect();
    let per = |k: &str| -> Vec<String> {
        policies
            .iter()
            .filter_map(|p| read_trimmed(files, &format!("{CPUFREQ}/{p}/{k}")))
            .collect()
    };
    let p = PowerInfo {
        scaling_driver: uniform(&per("scaling_driver")),
        governor: uniform(&per("scaling_governor")),
        energy_performance_preference: uniform(&per("energy_performance_preference")),
        pstate_status: read_trimmed(files, "/sys/devices/system/cpu/amd_pstate/status")
            .or_else(|| read_trimmed(files, "/sys/devices/system/cpu/intel_pstate/status")),
        boost: read_trimmed(files, &format!("{CPUFREQ}/boost")).map(|v| v != "0"),
        platform_profile: read_trimmed(files, "/sys/firmware/acpi/platform_profile"),
        platform_profile_choices: read_trimmed(
            files,
            "/sys/firmware/acpi/platform_profile_choices",
        )
        .map(|v| v.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default(),
        power_profile: None,
    };
    (p != PowerInfo::default()).then_some(p)
}

/// `3.14` → 314 (hundredths), saturating; `None` when not a number.
fn hundredths(v: &str) -> Option<u32> {
    let (i, f) = v.split_once('.').unwrap_or((v, ""));
    let i: u32 = i.parse().ok()?;
    let mut f: String = f.chars().take(2).collect();
    while f.len() < 2 {
        f.push('0');
    }
    let f: u32 = f.parse().ok()?;
    Some(i.saturating_mul(100).saturating_add(f))
}

/// Parses `/proc/pressure/memory`.
pub fn parse_psi(text: &str) -> Option<MemoryPressure> {
    let line = |kind: &str| -> Option<PsiLine> {
        let l = text.lines().find(|l| l.starts_with(kind))?;
        let kv: BTreeMap<&str, &str> = l
            .split_whitespace()
            .skip(1)
            .filter_map(|x| x.split_once('='))
            .collect();
        Some(PsiLine {
            avg10: hundredths(kv.get("avg10")?)?,
            avg60: hundredths(kv.get("avg60")?)?,
            avg300: hundredths(kv.get("avg300")?)?,
            total_us: kv.get("total")?.parse().ok()?,
        })
    };
    Some(MemoryPressure {
        some: line("some ")?,
        full: line("full "),
    })
}

/// Effective GRUB defaults from `(source, text)` in the order GRUB sources
/// them; the last assignment wins.
pub fn parse_grub_defaults(sources: &[(String, String)]) -> GrubDefaults {
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    for (_, text) in sources {
        merged.extend(parse_assignments(text));
    }
    let keys = [
        "GRUB_DEFAULT",
        "GRUB_TIMEOUT",
        "GRUB_TIMEOUT_STYLE",
        "GRUB_RECORDFAIL_TIMEOUT",
        "GRUB_DISABLE_OS_PROBER",
    ];
    let mut unparsed = Vec::new();
    let mut get = |k: &str| -> Option<String> {
        let v = merged.get(k)?.clone();
        if v.contains('$') || v.contains('`') {
            unparsed.push(k.to_owned());
            None
        } else {
            Some(v)
        }
    };
    let [
        default,
        timeout,
        timeout_style,
        recordfail_timeout,
        disable_os_prober,
    ] = keys.map(&mut get);
    GrubDefaults {
        default,
        timeout,
        timeout_style,
        recordfail_timeout,
        disable_os_prober,
        unparsed,
        sources: sources.iter().map(|(s, _)| s.clone()).collect(),
    }
}

/// `BootOrder`: the 4-byte efivarfs attribute prefix, then little-endian
/// `u16` entry numbers.
pub fn parse_efi_boot_order(bytes: &[u8]) -> Vec<u16> {
    bytes
        .get(4..)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

/// Description of a `Boot####` load option: the 4-byte attribute prefix,
/// `u32` attributes, `u16` file path list length, then a NUL-terminated
/// UTF-16LE description.
pub fn parse_efi_load_option(bytes: &[u8]) -> Option<String> {
    let desc = bytes.get(10..)?;
    let units: Vec<u16> = desc
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|u| *u != 0)
        .collect();
    if units.len() * 2 >= desc.len() {
        return None; // no terminator: truncated
    }
    String::from_utf16(&units).ok()
}

fn read_bytes_opt(files: &dyn FileSource, path: &str, notes: &mut Vec<String>) -> Option<Vec<u8>> {
    match files.read_bytes(path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            notes.push(format!("{path} could not be read: {e}"));
            None
        }
    }
}

/// Reads the boot configuration.
pub fn read_boot(
    files: &dyn FileSource,
    block_devices: &[BlockDevice],
    notes: &mut Vec<String>,
) -> BootInfo {
    let efi = files.exists("/sys/firmware/efi");
    let grub = read_bytes_opt(files, GRUB_DEFAULT, notes).map(|main| {
        let mut sources = vec![(
            GRUB_DEFAULT.to_owned(),
            String::from_utf8_lossy(&main).into_owned(),
        )];
        for name in files.read_dir(GRUB_DEFAULT_D).unwrap_or_default() {
            if !name.ends_with(".cfg") {
                continue;
            }
            let path = format!("{GRUB_DEFAULT_D}/{name}");
            if let Some(b) = read_bytes_opt(files, &path, notes) {
                sources.push((path, String::from_utf8_lossy(&b).into_owned()));
            }
        }
        parse_grub_defaults(&sources)
    });
    let var = |name: &str| format!("{EFIVARS}/{name}-{EFI_GLOBAL}");
    let mut efi_boot_order = Vec::new();
    if efi && let Some(order) = read_bytes_opt(files, &var("BootOrder"), notes) {
        let current = read_bytes_opt(files, &var("BootCurrent"), notes)
            .map(|b| parse_efi_boot_order(&b))
            .and_then(|v| v.first().copied());
        // Only the entries BootOrder names (efivarfs rate-limits
        // unprivileged reads).
        for n in parse_efi_boot_order(&order).into_iter().take(16) {
            let id = format!("{n:04X}");
            let description = read_bytes_opt(files, &var(&format!("Boot{id}")), notes)
                .and_then(|b| parse_efi_load_option(&b))
                .unwrap_or_default();
            efi_boot_order.push(EfiBootEntry {
                current: current == Some(n),
                id,
                description,
            });
        }
    }
    // Removable media (an installer stick, a USB data stick) say nothing
    // about what this host boots.
    let mut other_os: Vec<OtherOsEvidence> = block_devices
        .iter()
        .filter(|d| !d.removable)
        .flat_map(|d| d.partitions.iter())
        .filter_map(|p| {
            p.windows_evidence()
                .and_then(OtherOsKind::from_label)
                .map(|kind| OtherOsEvidence {
                    kind,
                    source: p.name.clone(),
                })
        })
        .collect();
    other_os.extend(
        efi_boot_order
            .iter()
            .filter(|e| e.description.contains("Windows Boot Manager"))
            .map(|e| OtherOsEvidence {
                kind: OtherOsKind::WindowsBootManager,
                source: format!("Boot{}", e.id),
            }),
    );
    BootInfo {
        efi,
        grub,
        efi_boot_order,
        other_os,
    }
}

/// Non-loopback listeners, sorted and deduplicated.
pub fn listeners(sockets: &[Socket]) -> Vec<Listener> {
    let set: BTreeSet<Listener> = sockets
        .iter()
        .filter(|s| s.listening() && !s.loopback())
        .map(|s| Listener {
            proto: s.proto,
            address: s.local.ip(),
            port: s.local.port(),
        })
        .collect();
    set.into_iter().collect()
}

/// The power-profiles-daemon profile, only while the daemon runs.
async fn power_profile(
    commands: &dyn CommandRunner,
    units: &[UnitState],
    notes: &mut Vec<String>,
) -> Option<String> {
    if !unit(units, "power-profiles-daemon.service").is_some_and(UnitState::active) {
        return None;
    }
    let mut last = String::new();
    for (dest, path, iface) in [
        (
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.UPower.PowerProfiles",
        ),
        (
            "net.hadess.PowerProfiles",
            "/net/hadess/PowerProfiles",
            "net.hadess.PowerProfiles",
        ),
    ] {
        let spec = CommandSpec::new(
            tools::BUSCTL,
            &[
                "--system",
                "--auto-start=no",
                "--json=short",
                "get-property",
                dest,
                path,
                iface,
                "ActiveProfile",
            ],
        );
        match commands.run(&spec).await {
            Ok(o) if o.success() => {
                let v: Option<String> = serde_json::from_str::<serde_json::Value>(o.stdout.trim())
                    .ok()
                    .and_then(|j| j.get("data").and_then(|d| d.as_str()).map(str::to_owned));
                if v.is_some() {
                    return v;
                }
                last = format!("unexpected output {:?}", o.stdout.trim());
            }
            Ok(o) => last = o.error_summary(),
            Err(e) => last = e.to_string(),
        }
    }
    notes.push(format!("power profile unknown: {last}"));
    None
}

/// Collects the platform facts.
pub async fn collect(
    files: &dyn FileSource,
    commands: &dyn CommandRunner,
    units: &[UnitState],
    block_devices: &[BlockDevice],
    sockets: &[Socket],
) -> (PlatformInfo, Vec<String>) {
    let mut notes = Vec::new();
    let mut power = read_power(files);
    if let Some(profile) = power_profile(commands, units, &mut notes).await {
        power.get_or_insert_with(PowerInfo::default).power_profile = Some(profile);
    }
    let memory_pressure = match files.read_to_string(PSI_MEMORY) {
        Ok(t) => {
            let p = parse_psi(&t);
            if p.is_none() {
                notes.push(format!("{PSI_MEMORY}: unexpected format"));
            }
            p
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            notes.push(format!("{PSI_MEMORY} could not be read: {e}"));
            None
        }
    };
    let boot = read_boot(files, block_devices, &mut notes);
    (
        PlatformInfo {
            system: read_system(files),
            power,
            memory_pressure,
            boot,
            listeners: listeners(sockets),
        },
        notes,
    )
}

/// Desktop services that answer on the network, with the listener that
/// shows it (attribution by port: the owning process is not visible
/// without root) and the operator's remedy.
pub const DESKTOP_NETWORK_SERVICES: [(&str, Proto, u16, &str); 3] = [
    (
        "avahi-daemon.service",
        Proto::Udp,
        5353,
        "sudo systemctl disable --now avahi-daemon.service avahi-daemon.socket",
    ),
    (
        "cups.service",
        Proto::Tcp,
        631,
        "sudo systemctl disable --now cups.service cups.socket cups.path",
    ),
    (
        "cups-browsed.service",
        Proto::Udp,
        631,
        "sudo systemctl disable --now cups-browsed.service",
    ),
];

/// Desktop services without a network role on an appliance (HW-10).
pub const DESKTOP_LOCAL_SERVICES: [(&str, &str); 2] = [
    (
        "bluetooth.service",
        "sudo systemctl disable --now bluetooth.service (keep it if a Bluetooth keyboard or mouse is the console)",
    ),
    (
        "ModemManager.service",
        "sudo systemctl disable --now ModemManager.service",
    ),
];

/// Active desktop services that have a non-loopback listener (sorted unit
/// names without `.service`): the QUAL-001 record of HW-10.
pub fn network_services(units: &[UnitState], listeners: &[Listener]) -> Vec<String> {
    DESKTOP_NETWORK_SERVICES
        .iter()
        .filter(|(u, proto, port, _)| {
            unit(units, u).is_some_and(UnitState::active)
                && listeners
                    .iter()
                    .any(|l| l.proto == *proto && l.port == *port)
        })
        .map(|(u, ..)| u.trim_end_matches(".service").to_owned())
        .collect()
}

fn active_wifi(nics: &[HostNic]) -> impl Iterator<Item = &HostNic> {
    nics.iter().filter(|n| {
        n.kind == NicKind::Wireless
            && (n.operstate.as_deref() == Some("up")
                || n.addresses.iter().any(|a| a.scope == "global"))
    })
}

/// Wireless NICs that are associated (`operstate` up) or have a global
/// address. `dormant` (radio on, not associated or not yet authenticated)
/// does not count.
pub fn wifi_up(nics: &[HostNic]) -> Vec<String> {
    active_wifi(nics).map(|n| n.name.clone()).collect()
}

fn power_summary(p: &PowerInfo) -> String {
    let mut parts = Vec::new();
    if let Some(d) = &p.scaling_driver {
        parts.push(match &p.pstate_status {
            Some(s) => format!("driver {d} ({s})"),
            None => format!("driver {d}"),
        });
    }
    if let Some(g) = &p.governor {
        parts.push(format!("governor {g}"));
    }
    if let Some(e) = &p.energy_performance_preference {
        parts.push(format!("EPP {e}"));
    }
    if let Some(b) = p.boost {
        parts.push(format!("boost {}", if b { "on" } else { "off" }));
    }
    if let Some(pp) = &p.platform_profile {
        parts.push(format!("platform profile {pp}"));
    }
    if let Some(pp) = &p.power_profile {
        parts.push(format!("profile {pp}"));
    }
    parts.join(", ")
}

fn pct(h: u32) -> String {
    format!("{}.{:02} %", h / 100, h % 100)
}

fn gib(b: u64) -> String {
    format!("{:.1} GiB", b as f64 / f64::from(1u32 << 30))
}

/// Appends the platform advisories.
pub fn advisories(
    p: &PlatformInfo,
    memory: Option<&MemInfo>,
    units: &[UnitState],
    nics: &[HostNic],
    out: &mut Vec<HostAdvisory>,
) {
    use HostAdvisoryLevel::{Note, Warning};
    if let Some(pw) = &p.power {
        let mixed = |v: &Option<String>| v.as_deref().is_some_and(|x| x.starts_with("mixed"));
        let epp_driver = pw
            .scaling_driver
            .as_deref()
            .is_some_and(|d| d.ends_with("-epp") || d == "intel_pstate");
        let warn = mixed(&pw.governor)
            || mixed(&pw.energy_performance_preference)
            || pw.power_profile.as_deref() == Some("power-saver")
            || (pw.governor.as_deref() == Some("powersave") && !epp_driver);
        out.push(advisory(
            "power.profile",
            if warn { Warning } else { Note },
            "PERF-003, QUAL-001",
            None,
            format!(
                "CPU power: {}; FG-07 and soak results hold for this setting only",
                power_summary(pw)
            ),
            Some("fix and record the power profile before FG-07 and the soak (HW-09)".into()),
        ));
    }
    if let Some(m) = memory {
        let used = m.swap_total.0.saturating_sub(m.swap_free.0);
        if used > 0 {
            let warn = used.saturating_mul(4) >= m.swap_total.0;
            out.push(advisory(
                "memory.swap",
                if warn { Warning } else { Note },
                "PERF-003, QUAL-001",
                None,
                format!(
                    "{} of {} swap in use (HW-06)",
                    gib(used),
                    gib(m.swap_total.0)
                ),
                warn.then(|| {
                    "free memory before activation and record swap during FG-07 and the soak; do not run builds on the appliance".to_owned()
                }),
            ));
        }
    }
    if let Some(mp) = &p.memory_pressure {
        let full60 = mp.full.map_or(0, |f| f.avg60);
        if mp.some.avg10 > 0 || mp.some.avg60 > 0 || mp.some.avg300 > 0 {
            let warn = mp.some.avg60 >= 1000 || full60 >= 500;
            out.push(advisory(
                "memory.pressure",
                if warn { Warning } else { Note },
                "PERF-003, QUAL-001",
                None,
                format!(
                    "memory pressure (PSI): some avg10 {}, avg60 {}, avg300 {}; full avg60 {} (HW-06)",
                    pct(mp.some.avg10),
                    pct(mp.some.avg60),
                    pct(mp.some.avg300),
                    pct(full60)
                ),
                warn.then(|| {
                    "tasks stall on memory: reduce the load or the guest allocation before qualification runs".to_owned()
                }),
            ));
        }
    }
    if unit(units, "systemd-oomd.service").is_some_and(UnitState::active) {
        out.push(advisory(
            "memory.oomd",
            Note,
            "QUAL-001",
            Some("systemd-oomd.service"),
            "systemd-oomd is active: under sustained memory pressure it kills the cgroups that opt in (on Ubuntu the user sessions, so the desktop and the native GUI); record its kills during FG-07 and the soak (journalctl -u systemd-oomd)",
            None,
        ));
    }
    if let Some(g) = &p.boot.grub {
        let waits =
            g.timeout.as_deref() == Some("-1") || g.recordfail_timeout.as_deref() == Some("-1");
        let values = format!(
            "GRUB_DEFAULT={} GRUB_TIMEOUT={} GRUB_TIMEOUT_STYLE={} GRUB_RECORDFAIL_TIMEOUT={}",
            g.default.as_deref().unwrap_or("(unset)"),
            g.timeout.as_deref().unwrap_or("(unset)"),
            g.timeout_style.as_deref().unwrap_or("(unset)"),
            g.recordfail_timeout.as_deref().unwrap_or("(unset, 30 s)")
        );
        let unparsed = if g.unparsed.is_empty() {
            String::new()
        } else {
            format!("; not evaluated (shell values): {}", g.unparsed.join(", "))
        };
        if waits {
            out.push(advisory(
                "boot.grub_wait",
                Warning,
                "FAIL-005",
                None,
                format!(
                    "GRUB waits at the menu ({values}): the host does not come back unattended after a reboot or power loss{unparsed}"
                ),
                Some(
                    "set GRUB_TIMEOUT and GRUB_RECORDFAIL_TIMEOUT to a finite value in /etc/default/grub and run sudo update-grub".into(),
                ),
            ));
        } else {
            out.push(advisory(
                "boot.grub",
                Note,
                "FAIL-005, QUAL-001",
                None,
                format!(
                    "{values} (from {}; /boot/grub/grub.cfg is root only and reflects these only after update-grub; after an unclean shutdown Ubuntu shows the menu for GRUB_RECORDFAIL_TIMEOUT){unparsed}",
                    g.sources.join(", ")
                ),
                None,
            ));
        }
    }
    if let Some(first) = p.boot.efi_boot_order.first()
        && first.description.contains("Windows Boot Manager")
    {
        out.push(advisory(
            "boot.efi_order",
            Warning,
            "FAIL-005",
            Some(&format!("Boot{}", first.id)),
            "the first EFI boot entry is Windows Boot Manager: after a power loss the host starts Windows, not Ubuntu",
            Some("put the Ubuntu entry first in the firmware setup or with sudo efibootmgr -o".into()),
        ));
    }
    if !p.boot.other_os.is_empty() {
        let mut kinds: Vec<String> = p
            .boot
            .other_os
            .iter()
            .map(|o| format!("{} ({})", o.kind.label(), o.source))
            .collect();
        kinds.dedup();
        out.push(advisory(
            "boot.other_os",
            Note,
            "FAIL-005, QUAL-001",
            None,
            format!(
                "another operating system is installed ({}): check that Windows Fast Startup and hibernation are off and that GRUB defaults to Ubuntu (HW-08)",
                kinds.join(", ")
            ),
            None,
        ));
    }
    for (u, proto, port, remedy) in DESKTOP_NETWORK_SERVICES {
        if !unit(units, u).is_some_and(UnitState::active) {
            continue;
        }
        let open = p
            .listeners
            .iter()
            .any(|l| l.proto == proto && l.port == port);
        let proto_s = match proto {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        };
        let (level, msg) = if open {
            (
                Warning,
                format!(
                    "{u} is active and a service answers on {proto_s} {port} on a non-loopback address: it plays no appliance role and answers on the host's networks (attributed by port)"
                ),
            )
        } else {
            (
                Note,
                format!("{u} is active; nothing answers on {proto_s} {port} beyond loopback"),
            )
        };
        out.push(advisory(
            "desktop.network_service",
            level,
            "PRE-001, QUAL-001",
            Some(u),
            msg,
            Some(remedy.to_owned()),
        ));
    }
    for (u, remedy) in DESKTOP_LOCAL_SERVICES {
        if unit(units, u).is_some_and(UnitState::active) {
            out.push(advisory(
                "desktop.service",
                Note,
                "PRE-001, QUAL-001",
                Some(u),
                format!("{u} is active and plays no appliance role (HW-10)"),
                Some(remedy.to_owned()),
            ));
        }
    }
    for w in active_wifi(nics) {
        let route = if w.has_ipv4_uplink() {
            "has an IPv4 default route"
        } else {
            "has no verified IPv4 default route on a connected link"
        };
        out.push(advisory(
            "nic.wifi_up",
            Warning,
            "PRE-001, QUAL-001",
            Some(&w.name),
            format!("Wi-Fi {} {route}. Use it only for Ubuntu recovery. Traffic over Wi-Fi bypasses vOPNsense inspection.", w.name),
            Some("Verify recovery access before activation. Keep Wi-Fi separate from WAN and LAN.".into()),
        ));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::memory::parse_meminfo;
    use crate::procnet::parse_proc_net;
    use crate::services::parse_systemctl_show;
    use crate::source::{CommandOutput, FakeCommands, FakeFiles};
    use crate::storage::{BlockKind, Partition};
    use vop_domain::Bytes;

    const SHOW: &str = include_str!("../tests/fixtures/systemctl-show.txt");
    const BUSCTL: &str = "/usr/bin/busctl --system --auto-start=no --json=short get-property org.freedesktop.UPower.PowerProfiles /org/freedesktop/UPower/PowerProfiles org.freedesktop.UPower.PowerProfiles ActiveProfile";

    /// EFI variable bytes: attributes then payload.
    pub(crate) fn efi_var(payload: &[u8]) -> Vec<u8> {
        let mut v = vec![7, 0, 0, 0];
        v.extend_from_slice(payload);
        v
    }

    /// A `Boot####` load option with `desc` and a dummy device path.
    pub(crate) fn load_option(desc: &str) -> Vec<u8> {
        let mut p = vec![1, 0, 0, 0, 4, 0];
        for u in desc.encode_utf16() {
            p.extend_from_slice(&u.to_le_bytes());
        }
        p.extend_from_slice(&[0, 0, 0x7f, 0xff, 4, 0]);
        efi_var(&p)
    }

    /// The MS-A2's platform files (2026-12-16).
    pub(crate) fn ms_a2_files(f: FakeFiles) -> FakeFiles {
        let var = |n: &str| format!("{EFIVARS}/{n}-{EFI_GLOBAL}");
        let mut f = f
            .file(
                &format!("{DMI_ID}/sys_vendor"),
                "Micro Computer (HK) Tech Limited\n",
            )
            .file(&format!("{DMI_ID}/product_name"), "MS-A2\n")
            .file(&format!("{DMI_ID}/product_version"), "1.0\n")
            .file(
                &format!("{DMI_ID}/board_vendor"),
                "Shenzhen Meigao Electronic Equipment Co.,Ltd\n",
            )
            .file(&format!("{DMI_ID}/board_name"), "F1WSA\n")
            .file(
                &format!("{DMI_ID}/bios_vendor"),
                "American Megatrends International, LLC.\n",
            )
            .file(&format!("{DMI_ID}/bios_version"), "1.02\n")
            .file(&format!("{DMI_ID}/bios_date"), "06/16/2025\n")
            .error(
                &format!("{DMI_ID}/product_serial"),
                io::ErrorKind::PermissionDenied,
            )
            .file(&format!("{CPUFREQ}/boost"), "1\n")
            .file("/sys/devices/system/cpu/amd_pstate/status", "active\n")
            .file(
                PSI_MEMORY,
                include_str!("../tests/fixtures/pressure-memory.ms-a2"),
            )
            .file(
                GRUB_DEFAULT,
                include_str!("../tests/fixtures/grub-default.ms-a2"),
            )
            .file(
                &format!("{GRUB_DEFAULT_D}/kdump-tools.cfg"),
                include_str!("../tests/fixtures/grub.d-kdump-tools.cfg"),
            )
            .dir("/sys/firmware/efi")
            .file(&var("BootOrder"), efi_var(&[1, 0, 4, 0]))
            .file(&var("BootCurrent"), efi_var(&[1, 0]))
            .file(&var("Boot0001"), load_option("Ubuntu"))
            .file(&var("Boot0004"), load_option("UEFI: Built-in EFI Shell"));
        for p in 0..2 {
            let d = format!("{CPUFREQ}/policy{p}");
            f = f
                .file(&format!("{d}/scaling_driver"), "amd-pstate-epp\n")
                .file(&format!("{d}/scaling_governor"), "powersave\n")
                .file(
                    &format!("{d}/energy_performance_preference"),
                    "balance_performance\n",
                );
        }
        f
    }

    pub(crate) fn busctl_ok(c: FakeCommands) -> FakeCommands {
        c.ok(BUSCTL, "{\"type\":\"s\",\"data\":\"balanced\"}\n")
    }

    fn units() -> Vec<UnitState> {
        parse_systemctl_show(SHOW)
    }

    fn sockets() -> Vec<Socket> {
        let mut s = parse_proc_net(
            include_str!("../tests/fixtures/proc-net-tcp.ms-a2"),
            Proto::Tcp,
        );
        s.extend(parse_proc_net(
            include_str!("../tests/fixtures/proc-net-tcp6.ms-a2"),
            Proto::Tcp,
        ));
        s.extend(parse_proc_net(
            include_str!("../tests/fixtures/proc-net-udp.ms-a2"),
            Proto::Udp,
        ));
        s.extend(parse_proc_net(
            include_str!("../tests/fixtures/proc-net-udp6.ms-a2"),
            Proto::Udp,
        ));
        s
    }

    fn disk(parts: &[(&str, Option<&str>, Option<&str>)]) -> Vec<BlockDevice> {
        vec![BlockDevice {
            name: "nvme0n1".into(),
            kind: BlockKind::Nvme,
            size: Bytes(1),
            rotational: Some(false),
            removable: false,
            read_only: false,
            model: None,
            dm_name: None,
            wwid: None,
            serial: None,
            partitions: parts
                .iter()
                .map(|(n, fs, pt)| Partition {
                    name: (*n).into(),
                    size: Bytes(1),
                    fs_type: fs.map(str::to_owned),
                    part_type: pt.map(str::to_owned),
                })
                .collect(),
        }]
    }

    fn eval(p: &PlatformInfo, mem: Option<&MemInfo>, u: &[UnitState]) -> Vec<HostAdvisory> {
        let mut out = Vec::new();
        advisories(p, mem, u, &[], &mut out);
        out
    }

    #[test]
    fn parsers() {
        let p = parse_psi("some avg10=0.02 avg60=1.24 avg300=3.14 total=59806432\nfull avg10=0.01 avg60=1.08 avg300=3.01 total=57713509\n")
            .expect("psi");
        assert_eq!((p.some.avg10, p.some.avg60, p.some.avg300), (2, 124, 314));
        assert_eq!(p.full.map(|f| f.avg60), Some(108));
        assert_eq!(p.some.total_us, 59_806_432);
        let old = parse_psi("some avg10=12.5 avg60=0 avg300=0.0 total=1\n").expect("some only");
        assert_eq!((old.some.avg10, old.full), (1250, None));
        assert!(parse_psi("garbage\n").is_none());
        assert_eq!(hundredths("100.999"), Some(10099));

        let g = parse_grub_defaults(&[
            (
                GRUB_DEFAULT.into(),
                include_str!("../tests/fixtures/grub-default.ms-a2").into(),
            ),
            (
                "/etc/default/grub.d/x.cfg".into(),
                "GRUB_TIMEOUT=-1\nGRUB_RECORDFAIL_TIMEOUT=$GRUB_TIMEOUT\n".into(),
            ),
        ]);
        assert_eq!(g.default.as_deref(), Some("0"));
        assert_eq!(g.timeout.as_deref(), Some("-1"), "grub.d overrides");
        assert_eq!(g.timeout_style.as_deref(), Some("hidden"));
        assert_eq!(g.recordfail_timeout, None);
        assert_eq!(g.unparsed, vec!["GRUB_RECORDFAIL_TIMEOUT"]);
        assert_eq!(g.sources.len(), 2);

        assert_eq!(parse_efi_boot_order(&efi_var(&[1, 0, 4, 0])), vec![1, 4]);
        assert_eq!(parse_efi_boot_order(&[7, 0, 0, 0, 1]), Vec::<u16>::new());
        assert!(parse_efi_boot_order(&[]).is_empty());
        assert_eq!(
            parse_efi_load_option(&load_option("Ubuntu")).as_deref(),
            Some("Ubuntu")
        );
        assert_eq!(parse_efi_load_option(&[7, 0, 0, 0, 1]), None);
        // no terminator: truncated
        let mut t = efi_var(&[1, 0, 0, 0, 4, 0]);
        t.extend_from_slice(&[b'U', 0]);
        assert_eq!(parse_efi_load_option(&t), None);
        assert_eq!(
            uniform(&["a".into(), "b".into(), "a".into()]).as_deref(),
            Some("mixed: a×2, b×1")
        );
        assert_eq!(uniform(&[]), None);
    }

    #[tokio::test]
    async fn ms_a2_platform() {
        let cmds = busctl_ok(FakeCommands::new());
        let disks = disk(&[
            (
                "nvme0n1p1",
                Some("vfat"),
                Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b"),
            ),
            (
                "nvme0n1p2",
                Some("ext4"),
                Some("0fc63daf-8483-4772-8e79-3d69d8477de4"),
            ),
            (
                "nvme0n1p3",
                Some("LVM2_member"),
                Some("0fc63daf-8483-4772-8e79-3d69d8477de4"),
            ),
        ]);
        let (p, notes) = collect(
            &ms_a2_files(FakeFiles::new()),
            &cmds,
            &units(),
            &disks,
            &sockets(),
        )
        .await;
        assert!(notes.is_empty(), "{notes:?}");
        let s = p.system.as_ref().expect("dmi");
        assert_eq!(s.product_name.as_deref(), Some("MS-A2"));
        assert_eq!(s.bios_version.as_deref(), Some("1.02"));
        let pw = p.power.as_ref().expect("power");
        assert_eq!(pw.scaling_driver.as_deref(), Some("amd-pstate-epp"));
        assert_eq!(pw.governor.as_deref(), Some("powersave"));
        assert_eq!(pw.pstate_status.as_deref(), Some("active"));
        assert_eq!(pw.boost, Some(true));
        assert_eq!(pw.platform_profile, None, "absent on the MS-A2");
        assert_eq!(pw.power_profile.as_deref(), Some("balanced"));
        assert_eq!(p.memory_pressure.map(|m| m.some.avg60), Some(0));
        let g = p.boot.grub.as_ref().expect("grub");
        assert_eq!(
            (g.timeout.as_deref(), g.timeout_style.as_deref()),
            (Some("0"), Some("hidden"))
        );
        assert!(
            g.unparsed.is_empty(),
            "GRUB_DISTRIBUTOR and the cmdline are not keys of interest"
        );
        assert_eq!(g.sources.len(), 2);
        assert!(p.boot.efi);
        let ids: Vec<_> = p
            .boot
            .efi_boot_order
            .iter()
            .map(|e| (e.id.as_str(), e.description.as_str(), e.current))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("0001", "Ubuntu", true),
                ("0004", "UEFI: Built-in EFI Shell", false)
            ]
        );
        assert!(p.boot.other_os.is_empty(), "no Windows any more");
        // avahi on 5353 (v4, v6), the 0.0.0.0:22 and [::]:22 listeners, a
        // high UDP port; cups and resolved are loopback only.
        assert!(p.listeners.iter().all(|l| !l.address.is_loopback()));
        assert!(
            p.listeners
                .iter()
                .any(|l| l.proto == Proto::Udp && l.port == 5353)
        );
        assert!(!p.listeners.iter().any(|l| l.port == 631));
        assert_eq!(
            network_services(&units(), &p.listeners),
            vec!["avahi-daemon"]
        );

        let mem = parse_meminfo(include_str!("../tests/fixtures/meminfo.32g")).expect("mem");
        let a = eval(&p, Some(&mem), &units());
        let ids: Vec<_> = a
            .iter()
            .map(|x| (x.id.as_str(), x.level, x.subject.as_deref()))
            .collect();
        use HostAdvisoryLevel::{Note, Warning};
        assert_eq!(
            ids,
            vec![
                ("power.profile", Note, None),
                ("memory.oomd", Note, Some("systemd-oomd.service")),
                ("boot.grub", Note, None),
                (
                    "desktop.network_service",
                    Warning,
                    Some("avahi-daemon.service")
                ),
                ("desktop.network_service", Note, Some("cups.service")),
                (
                    "desktop.network_service",
                    Note,
                    Some("cups-browsed.service")
                ),
                ("desktop.service", Note, Some("bluetooth.service")),
                ("desktop.service", Note, Some("ModemManager.service")),
            ]
        );
        assert_eq!(
            a[0].message,
            "CPU power: driver amd-pstate-epp (active), governor powersave, EPP balance_performance, boost on, profile balanced; FG-07 and soak results hold for this setting only"
        );
        assert!(a[2].message.contains("GRUB_TIMEOUT=0"));
        assert!(a.iter().all(|x| !x.ack_required));
    }

    #[tokio::test]
    async fn ppd_not_queried_when_inactive_and_absent_files() {
        let mut u = units();
        u.iter_mut()
            .find(|x| x.id == "power-profiles-daemon.service")
            .expect("ppd")
            .active_state = "inactive".into();
        let cmds = busctl_ok(FakeCommands::new());
        let (p, notes) = collect(&FakeFiles::new(), &cmds, &u, &[], &[]).await;
        assert!(cmds.calls().is_empty(), "no D-Bus activation");
        assert_eq!(p, PlatformInfo::default());
        assert!(notes.is_empty());
        // ppd active but both names fail: a note
        let cmds = FakeCommands::new().respond(
            BUSCTL,
            Ok(CommandOutput::failed(
                1,
                "Failed to get property: Unknown object",
            )),
        );
        let (p, notes) = collect(&FakeFiles::new(), &cmds, &units(), &[], &[]).await;
        assert_eq!(cmds.calls().len(), 2, "legacy name tried");
        assert!(p.power.is_none());
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("power profile unknown"));
        // unreadable PSI and GRUB files: notes
        let files = FakeFiles::new()
            .error(PSI_MEMORY, io::ErrorKind::PermissionDenied)
            .error(GRUB_DEFAULT, io::ErrorKind::PermissionDenied);
        let (_, notes) = collect(&files, &FakeCommands::new(), &[], &[], &[]).await;
        assert_eq!(notes.len(), 2);
    }

    #[test]
    fn warnings() {
        let mut p = PlatformInfo {
            power: Some(PowerInfo {
                scaling_driver: Some("acpi-cpufreq".into()),
                governor: Some("powersave".into()),
                ..PowerInfo::default()
            }),
            memory_pressure: Some(MemoryPressure {
                some: PsiLine {
                    avg10: 1500,
                    avg60: 1250,
                    avg300: 10,
                    total_us: 1,
                },
                full: None,
            }),
            ..PlatformInfo::default()
        };
        p.boot.grub = Some(GrubDefaults {
            timeout: Some("-1".into()),
            timeout_style: Some("menu".into()),
            ..GrubDefaults::default()
        });
        p.boot.efi_boot_order = vec![EfiBootEntry {
            id: "0000".into(),
            description: "Windows Boot Manager".into(),
            current: false,
        }];
        p.boot.other_os = vec![
            OtherOsEvidence {
                kind: OtherOsKind::Ntfs,
                source: "nvme0n1p3".into(),
            },
            OtherOsEvidence {
                kind: OtherOsKind::WindowsBootManager,
                source: "Boot0000".into(),
            },
        ];
        let mem = MemInfo {
            total: Bytes(32 << 30),
            available: Bytes(1 << 30),
            swap_total: Bytes(8 << 30),
            swap_free: Bytes(4 << 30),
            hugepages_total: 0,
            hugepages_free: 0,
            hugepage_size: Bytes(0),
        };
        let a = eval(&p, Some(&mem), &[]);
        let ids: Vec<_> = a.iter().map(|x| (x.id.as_str(), x.level)).collect();
        use HostAdvisoryLevel::{Note, Warning};
        assert_eq!(
            ids,
            vec![
                ("power.profile", Warning),
                ("memory.swap", Warning),
                ("memory.pressure", Warning),
                ("boot.grub_wait", Warning),
                ("boot.efi_order", Warning),
                ("boot.other_os", Note),
            ]
        );
        assert!(a[1].message.starts_with("4.0 GiB of 8.0 GiB swap"));
        assert!(a[2].message.contains("avg60 12.50 %"));
        assert!(
            a[5].message
                .contains("ntfs (nvme0n1p3), windows_boot_manager (Boot0000)")
        );
        // mixed governors warn even with an EPP driver
        let p = PlatformInfo {
            power: Some(PowerInfo {
                scaling_driver: Some("amd-pstate-epp".into()),
                governor: uniform(&["performance".into(), "powersave".into()]),
                ..PowerInfo::default()
            }),
            ..PlatformInfo::default()
        };
        assert_eq!(eval(&p, None, &[])[0].level, Warning);
        // partitions give other-OS evidence
        let mut notes = Vec::new();
        let b = read_boot(
            &FakeFiles::new(),
            &disk(&[(
                "nvme0n1p5",
                None,
                Some(crate::storage::GPT_WINDOWS_RECOVERY),
            )]),
            &mut notes,
        );
        assert_eq!(b.other_os[0].kind, OtherOsKind::WindowsRecovery);
        assert!(!b.efi && b.grub.is_none());
        // the same evidence on removable media (an installer or data stick
        // left plugged in) is ignored, and an exFAT basic data partition on
        // a fixed disk is not Windows
        let mut stick = disk(&[
            (
                "sda1",
                Some("iso9660"),
                Some(crate::storage::GPT_MICROSOFT_BASIC_DATA),
            ),
            ("sda2", Some("ntfs"), None),
        ]);
        stick[0].name = "sda".into();
        stick[0].removable = true;
        let b = read_boot(&FakeFiles::new(), &stick, &mut notes);
        assert!(b.other_os.is_empty(), "{:?}", b.other_os);
        let b = read_boot(
            &FakeFiles::new(),
            &disk(&[(
                "nvme0n1p6",
                Some("exfat"),
                Some(crate::storage::GPT_MICROSOFT_BASIC_DATA),
            )]),
            &mut notes,
        );
        assert!(b.other_os.is_empty(), "{:?}", b.other_os);
        // the fixed disk's NTFS partition still counts
        stick[0].removable = false;
        let b = read_boot(&FakeFiles::new(), &stick, &mut notes);
        let kinds: Vec<_> = b.other_os.iter().map(|o| o.kind).collect();
        assert_eq!(kinds, vec![OtherOsKind::Ntfs]);
    }

    #[test]
    fn wifi_up_warns() {
        use crate::nics::tests::{appliance_files, appliance_probe};
        let mut nics =
            crate::nics::read_sysfs_nics(&appliance_files(), &appliance_probe()).expect("nics");
        assert!(wifi_up(&nics).is_empty(), "wlp6s0 is down on the MS-A2");
        let w = nics.iter_mut().find(|n| n.name == "wlp6s0").expect("w");
        w.operstate = Some("dormant".into());
        assert!(wifi_up(&nics).is_empty(), "radio on, not associated");
        nics.iter_mut()
            .find(|n| n.name == "wlp6s0")
            .expect("w")
            .operstate = Some("up".into());
        let mut out = Vec::new();
        advisories(&PlatformInfo::default(), None, &[], &nics, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, "nic.wifi_up");
        assert_eq!(out[0].subject.as_deref(), Some("wlp6s0"));
        assert!(out[0].message.contains("no verified IPv4 default route"));

        let w = nics.iter_mut().find(|n| n.name == "wlp6s0").expect("w");
        w.carrier = Some(true);
        w.default_ipv4_route = Some(true);
        w.addresses.push(crate::nics::IfAddress {
            address: "10.0.0.20".parse().expect("address"),
            prefix_len: 24,
            scope: "global".into(),
            dynamic: true,
        });
        out.clear();
        advisories(&PlatformInfo::default(), None, &[], &nics, &mut out);
        assert!(out[0].message.contains("has an IPv4 default route"));
        assert!(out[0].message.contains("only for Ubuntu recovery"));
        assert!(out[0].message.contains("bypasses vOPNsense inspection"));
        assert!(!out[0].ack_required);
    }
}
