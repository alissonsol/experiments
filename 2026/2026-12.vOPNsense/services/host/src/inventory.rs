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
use vop_contracts::api::HostInventory as ApiHostInventory;
use vop_domain::{Bytes, UtcTimestamp};

use crate::cpu::CpuInfo;
use crate::hypervisors::ExclusivityReport;
use crate::memory::MemInfo;
use crate::nics::{HostNic, offloads_summary};
use crate::os::{HostGate, OsRelease};
use crate::packages::InstalledPackage;
use crate::services::UnitState;
use crate::storage::{FsCapacity, StorageInfo};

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
}

/// A component that could not be inventoried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionError {
    /// Component (`cpu`, `memory`, `nics`, ...).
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

    /// API view (`GET /host/inventory`). `roles` maps NIC stable IDs to the
    /// role assigned in the applied configuration.
    pub fn to_api(&self, roles: &BTreeMap<String, String>) -> ApiHostInventory {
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
        }
    }

    /// Qualification-relevant subset (QUAL-001): OS, kernel, CPU, memory,
    /// KVM/IOMMU, NIC driver, PCI IDs, subsystem IDs, model name, link
    /// speed, MTU and offload settings keyed by the NIC stable identity,
    /// disks keyed by [`crate::storage::BlockDevice::stable_id`], the
    /// runtime root filesystem and installed package versions.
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
