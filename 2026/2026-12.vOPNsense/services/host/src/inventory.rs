//! Requirements: PRE-001, QUAL-001, MON-001, DEV-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425c7844-b4b1-49ec-822d-cf3e8627730c
//!
//! [`HostInventory`]: the serializable aggregate of host discovery used by
//! monitoring (MON-001), the setup workflow and qualification evidence
//! (QUAL-001). [`QualificationProfile`] extracts the qualification-relevant
//! subset; comparing two profiles lists the changes that require an impact
//! assessment and the repetition of affected acceptance tests.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel, HostInventory as ApiHostInventory};
use vop_domain::network::NicKind;
use vop_domain::{Bytes, UtcTimestamp};

use crate::advisories::{advisory, sort_advisories};
use crate::cpu::CpuInfo;
use crate::hypervisors::ExclusivityReport;
use crate::memory::MemInfo;
use crate::nics::{HostNic, flags_summary, offloads_summary};
use crate::os::{HostGate, OsRelease};
use crate::packages::InstalledPackage;
use crate::platform::{PlatformInfo, network_services, wifi_up};
use crate::services::UnitState;
use crate::storage::{FsCapacity, StorageInfo};

/// Paths whose filesystem the runtime root should not share (HW-07): home
/// directories hold the source trees and the build caches (`~/.cargo`,
/// `~/.cache/bazel`, `target/`).
pub const BUILD_PATHS: [&str; 2] = ["/home", "/root"];

/// The i40e private flag that hands LLDP to the NIC firmware when off.
pub const FW_LLDP_FLAG: &str = "disable-fw-lldp";

/// KVM facilities.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct KvmInfo {
    /// `/dev/kvm` exists.
    pub dev_kvm: bool,
    /// Loaded vendor modules (`kvm_intel`, `kvm_amd`).
    pub modules: Vec<String>,
    /// Nested virtualization enabled in the vendor module.
    pub nested: Option<bool>,
}

/// Filesystem holding the runtime root candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeRootFs {
    /// Candidate path.
    pub path: String,
    /// Mount point containing it.
    pub mount_point: String,
    /// Filesystem type.
    pub fs_type: String,
    /// Source device.
    pub source: String,
    /// Capacity.
    pub capacity: Option<FsCapacity>,
    /// Paths of [`BUILD_PATHS`] on the same filesystem (same device), so
    /// that builds and the cache compete for its free space (HW-07).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_with: Vec<String>,
}

/// [`CollectionError::component`] of the NIC list.
pub const COMPONENT_NICS: &str = "nics";
/// [`CollectionError::component`] of the systemd unit states.
pub const COMPONENT_SERVICES: &str = "services";
/// [`CollectionError::component`] of the network-management facts
/// (`networkctl`, `nmcli`, HW-05), wherever they are collected.
pub const COMPONENT_NETWORK_MANAGEMENT: &str = "network_management";
/// [`CollectionError::component`] of the platform facts (QUAL-001).
pub const COMPONENT_PLATFORM: &str = "platform";

/// A component that could not be inventoried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionError {
    /// Component (`cpu`, `memory`, [`COMPONENT_NICS`], ...): one id per
    /// subsystem, whichever collection reports it.
    pub component: String,
    /// Error text.
    pub message: String,
}

/// Full host inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInventory {
    /// Collection time.
    pub collected_at: UtcTimestamp,
    /// os-release.
    pub os: Option<OsRelease>,
    /// Kernel release.
    pub kernel: Option<String>,
    /// Machine architecture.
    pub arch: Option<String>,
    /// OS gate (DEV-001).
    pub gate: HostGate,
    /// CPU.
    pub cpu: Option<CpuInfo>,
    /// Memory.
    pub memory: Option<MemInfo>,
    /// KVM.
    pub kvm: KvmInfo,
    /// IOMMU enabled (`/sys/kernel/iommu_groups` populated).
    pub iommu: bool,
    /// Storage.
    pub storage: StorageInfo,
    /// Runtime root filesystem.
    pub runtime_root: Option<RuntimeRootFs>,
    /// Network interfaces.
    pub nics: Vec<HostNic>,
    /// Installed versions of the required and virtualization packages.
    pub packages: Vec<InstalledPackage>,
    /// systemd units of interest.
    pub services: Vec<UnitState>,
    /// Foreign hypervisors (when requested).
    pub hypervisors: Option<ExclusivityReport>,
    /// System identity, power, memory pressure, boot and listeners.
    #[serde(default)]
    pub platform: PlatformInfo,
    /// Components that could not be collected (shown as unavailable).
    pub errors: Vec<CollectionError>,
}

impl HostInventory {
    /// Version of an installed package.
    pub fn package_version(&self, name: &str) -> Option<&str> {
        self.packages
            .iter()
            .find(|p| p.name == name && p.is_installed())
            .map(|p| p.version.as_str())
    }

    /// Advisories that need the full inventory (ethtool facts and the
    /// runtime root), sorted. `roles` maps NIC stable IDs to `wan`/`lan`.
    ///
    /// * `nic.vlan_filter_fixed`: the NIC filters VLAN tags in hardware and
    ///   the filter cannot be turned off (`rx-vlan-filter: on [fixed]`,
    ///   X710/i40e). Frames of VLANs the host has not configured may never
    ///   reach `br-lan`, so the NET-004 probe can miss a foreign DHCP
    ///   server on such a VLAN (HW-02). Warning on the LAN NIC, else a
    ///   note.
    /// * `nic.fw_lldp`: the NIC firmware's LLDP agent consumes LLDP frames
    ///   (i40e `disable-fw-lldp` off). Note, recorded for QUAL-001.
    /// * `storage.runtime_root_shared`: the runtime root shares its
    ///   filesystem with home directories, where source trees and build
    ///   caches grow (HW-07). Note.
    pub fn advisories(&self, roles: &BTreeMap<String, String>) -> Vec<HostAdvisory> {
        use HostAdvisoryLevel::{Note, Warning};
        let mut out = Vec::new();
        for n in self
            .nics
            .iter()
            .filter(|n| n.is_physical() && n.kind == NicKind::Ethernet)
        {
            let role = n
                .identity
                .as_ref()
                .and_then(|i| roles.get(&i.stable_id()))
                .map(String::as_str);
            if n.offloads.get("rx-vlan-filter") == Some(&true)
                && n.fixed_offloads.contains("rx-vlan-filter")
            {
                let lan = role == Some("lan");
                out.push(advisory(
                    "nic.vlan_filter_fixed",
                    if lan { Warning } else { Note },
                    "NET-002, NET-004, QUAL-001",
                    Some(&n.name),
                    format!(
                        "{} filters VLAN tags in hardware and the filter cannot be turned off (rx-vlan-filter on [fixed]): frames of VLANs that are not configured may not reach br-lan, so the NET-004 probe may not see a DHCP server on such a VLAN{}",
                        n.name,
                        if lan { "; this is the LAN NIC" } else { "" }
                    ),
                    Some(
                        "verify FG-02 and the NET-004 probe on tagged VLANs with this NIC as LAN (HW-02), or use a NIC without a fixed VLAN filter for the LAN".into(),
                    ),
                ));
            }
            if n.private_flags.get(FW_LLDP_FLAG) == Some(&false) {
                out.push(advisory(
                    "nic.fw_lldp",
                    Note,
                    "QUAL-001",
                    Some(&n.name),
                    format!(
                        "the firmware LLDP agent of {} is on ({FW_LLDP_FLAG} off): it consumes LLDP frames, so neither the host nor the guest sees them",
                        n.name
                    ),
                    None,
                ));
            }
        }
        if let Some(r) = &self.runtime_root
            && !r.shared_with.is_empty()
        {
            out.push(advisory(
                "storage.runtime_root_shared",
                Note,
                "CACHE-005, QUAL-001",
                Some(&r.path),
                format!(
                    "the runtime root {} is on the filesystem of {} ({} {}), which holds the source trees and build caches: builds compete with the cache for its free space, and CACHE-005 counts them as unrelated writers (HW-07)",
                    r.path,
                    r.shared_with.join(", "),
                    r.mount_point,
                    r.source
                ),
                Some(
                    "keep builds off the appliance during qualification, and recompute the cache reserve after any resize".into(),
                ),
            ));
        }
        sort_advisories(&mut out);
        out
    }

    /// API view (`GET /host/inventory`). `roles` maps NIC stable IDs to the
    /// role assigned in the applied configuration. It carries the
    /// inventory advisories ([`Self::advisories`]) and the qualification
    /// profile with its fingerprint ([`Self::qualification_profile`]), the
    /// QUAL-001 evidence that `vop-qual` records.
    pub fn to_api(&self, roles: &BTreeMap<String, String>) -> ApiHostInventory {
        let profile = self.qualification_profile();
        ApiHostInventory {
            collected_at: self.collected_at,
            os: self
                .os
                .as_ref()
                .map(OsRelease::display)
                .unwrap_or_else(|| "unknown".into()),
            kernel: self.kernel.clone().unwrap_or_else(|| "unknown".into()),
            cpus: self.cpu.as_ref().map_or(0, |c| c.threads),
            memory: self.memory.as_ref().map_or(Bytes(0), |m| m.total),
            kvm: self.kvm.dev_kvm,
            iommu: self.iommu,
            nics: self
                .nics
                .iter()
                .filter_map(|n| {
                    let role = n
                        .identity
                        .as_ref()
                        .and_then(|i| roles.get(&i.stable_id()))
                        .cloned();
                    n.to_api(role)
                })
                .collect(),
            fs_total: self
                .runtime_root
                .as_ref()
                .and_then(|r| r.capacity)
                .map(|c| c.total),
            fs_free: self
                .runtime_root
                .as_ref()
                .and_then(|r| r.capacity)
                .map(|c| c.available),
            advisories: self.advisories(roles),
            qualification_fingerprint: profile.fingerprint(),
            qualification_profile: profile.items,
        }
    }

    /// Qualification-relevant subset (QUAL-001): OS, kernel, CPU, memory,
    /// KVM/IOMMU, NIC driver, PCI IDs, subsystem IDs, model name, link
    /// speed, MTU, offload settings, private flags and firmware keyed by
    /// the NIC stable identity, disks keyed by
    /// [`crate::storage::BlockDevice::stable_id`], the runtime root
    /// filesystem, installed package versions, the system model and
    /// firmware, the CPU power settings (HW-09), the boot settings and
    /// other operating systems (HW-08), and the desktop services that
    /// answer on the network and Wi-Fi links that are up (HW-10).
    pub fn qualification_profile(&self) -> QualificationProfile {
        let mut items = BTreeMap::new();
        let mut put = |k: String, v: String| {
            items.insert(k, v);
        };
        put(
            "os".into(),
            self.os.as_ref().map(OsRelease::display).unwrap_or_default(),
        );
        put("kernel".into(), self.kernel.clone().unwrap_or_default());
        put("arch".into(), self.arch.clone().unwrap_or_default());
        if let Some(c) = &self.cpu {
            put("cpu.model".into(), c.model_name.clone());
            put("cpu.cores".into(), c.cores.to_string());
            put("cpu.threads".into(), c.threads.to_string());
            put("cpu.virtualization".into(), c.virtualization.flag().into());
        }
        if let Some(m) = &self.memory {
            put("memory.total".into(), m.total.0.to_string());
        }
        put("kvm.nested".into(), format!("{:?}", self.kvm.nested));
        put("iommu".into(), self.iommu.to_string());
        for n in self.nics.iter().filter(|n| n.identity.is_some()) {
            if let Some(id) = &n.identity {
                let k = format!("nic.{}", id.stable_id());
                put(format!("{k}.driver"), n.driver.clone().unwrap_or_default());
                put(
                    format!("{k}.device"),
                    format!(
                        "{}:{}",
                        n.vendor_id.clone().unwrap_or_default(),
                        n.device_id.clone().unwrap_or_default()
                    ),
                );
                put(
                    format!("{k}.subsystem"),
                    format!(
                        "{}:{}",
                        n.subsystem_vendor_id.clone().unwrap_or_default(),
                        n.subsystem_device_id.clone().unwrap_or_default()
                    ),
                );
                put(
                    format!("{k}.model"),
                    format!(
                        "{} {}",
                        n.vendor_name.clone().unwrap_or_default(),
                        n.model_name.clone().unwrap_or_default()
                    )
                    .trim()
                    .to_owned(),
                );
                put(format!("{k}.offloads"), offloads_summary(&n.offloads));
                put(
                    format!("{k}.max_speed_mbps"),
                    n.max_link_speed_mbps
                        .map(|s| s.to_string())
                        .unwrap_or_default(),
                );
                put(
                    format!("{k}.mtu"),
                    n.mtu.map(|s| s.to_string()).unwrap_or_default(),
                );
                if !n.private_flags.is_empty() {
                    put(
                        format!("{k}.private_flags"),
                        flags_summary(&n.private_flags),
                    );
                }
                if let Some(fw) = &n.firmware_version {
                    put(format!("{k}.firmware"), fw.clone());
                }
            }
        }
        for d in &self.storage.block_devices {
            put(
                format!("disk.{}", d.stable_id()),
                format!(
                    "{} {} {:?}",
                    d.model.clone().unwrap_or_default(),
                    d.size.0,
                    d.rotational
                ),
            );
        }
        if let Some(r) = &self.runtime_root {
            put(
                "runtime_root.fs".into(),
                format!("{} {} {}", r.mount_point, r.fs_type, r.source),
            );
        }
        for p in self.packages.iter().filter(|p| p.is_installed()) {
            put(format!("package.{}", p.name), p.version.clone());
        }
        let pf = &self.platform;
        let join = |v: &[Option<&String>]| -> String {
            v.iter()
                .flatten()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        };
        if let Some(sys) = &pf.system {
            put(
                "system.model".into(),
                join(&[
                    sys.sys_vendor.as_ref(),
                    sys.product_name.as_ref(),
                    sys.product_version.as_ref(),
                ]),
            );
            put(
                "system.firmware".into(),
                join(&[
                    sys.bios_vendor.as_ref(),
                    sys.bios_version.as_ref(),
                    sys.bios_date.as_ref(),
                ]),
            );
        }
        if let Some(pw) = &pf.power {
            for (k, v) in [
                ("power.scaling_driver", &pw.scaling_driver),
                ("power.pstate_status", &pw.pstate_status),
                ("power.governor", &pw.governor),
                ("power.epp", &pw.energy_performance_preference),
                ("power.platform_profile", &pw.platform_profile),
                ("power.profile", &pw.power_profile),
            ] {
                if let Some(v) = v {
                    put(k.into(), v.clone());
                }
            }
            if let Some(b) = pw.boost {
                put("power.boost".into(), b.to_string());
            }
        }
        if let Some(g) = &pf.boot.grub {
            let v = |o: &Option<String>| o.clone().unwrap_or_else(|| "unset".into());
            put(
                "boot.grub".into(),
                format!(
                    "default={} timeout={} style={} recordfail={}",
                    v(&g.default),
                    v(&g.timeout),
                    v(&g.timeout_style),
                    v(&g.recordfail_timeout)
                ),
            );
        }
        if let Some(e) = pf.boot.efi_boot_order.first() {
            put("boot.efi_first".into(), e.description.clone());
        }
        put(
            "boot.other_os".into(),
            pf.boot
                .other_os
                .iter()
                .map(|o| o.kind.label())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(","),
        );
        put(
            "host.network_services".into(),
            network_services(&self.services, &pf.listeners).join(","),
        );
        put("host.wifi_up".into(), wifi_up(&self.nics).join(","));
        QualificationProfile { items }
    }
}

/// Flat key/value view of the qualification-relevant inventory.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct QualificationProfile {
    /// Sorted items.
    pub items: BTreeMap<String, String>,
}

/// One qualification-relevant change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileChange {
    /// Item key.
    pub key: String,
    /// Previous value (`None` when added).
    pub before: Option<String>,
    /// Current value (`None` when removed).
    pub after: Option<String>,
}

impl QualificationProfile {
    /// Lowercase hex SHA-256 over the sorted items.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        for (k, v) in &self.items {
            h.update(k.as_bytes());
            h.update([0u8]);
            h.update(v.as_bytes());
            h.update([0u8]);
        }
        hex::encode(h.finalize())
    }

    /// Items that differ from `previous`.
    pub fn changes_since(&self, previous: &QualificationProfile) -> Vec<ProfileChange> {
        let mut keys: Vec<&String> = self.items.keys().chain(previous.items.keys()).collect();
        keys.sort();
        keys.dedup();
        keys.into_iter()
            .filter_map(|k| {
                let (b, a) = (previous.items.get(k), self.items.get(k));
                (b != a).then(|| ProfileChange {
                    key: k.clone(),
                    before: b.cloned(),
                    after: a.cloned(),
                })
            })
            .collect()
    }
}
