//! Requirements: PRE-001, PRE-002, DEV-001, VM-002, QUAL-001, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e55dec-b3be-4635-b7e4-8ff8b5a9c46c
//!
//! [`HostDiscovery`]: the controller's entry point. It gathers the inputs
//! through the side-effect traits ([`FileSource`], [`CommandRunner`],
//! [`FsStats`], [`NicProbe`]) and hands them to the pure parsers and
//! evaluators of the other modules. Discovery never modifies the host.

use std::collections::BTreeMap;
use std::sync::Arc;

use vop_contracts::privileged::{validate_ifname, validate_package_name};
use vop_domain::UtcTimestamp;

use crate::access;
use crate::advisories::{self, AdvisoryFacts, HostChecks, LocalHostCheck};
use crate::cpu::{CpuInfo, parse_cpuinfo};
use crate::error::HostError;
use crate::firewall;
use crate::forwarding;
use crate::hypervisors::{ExclusivityReport, OwnVm, detect_foreign_vms};
use crate::inventory::{
    BUILD_PATHS, COMPONENT_NETWORK_MANAGEMENT, COMPONENT_NICS, COMPONENT_PLATFORM,
    COMPONENT_SERVICES, CollectionError, HostInventory, KvmInfo, RuntimeRootFs,
};
use crate::memory::{MemInfo, parse_meminfo};
use crate::netmgmt;
use crate::nics::{
    HostNic, NicProbe, apply_default_routes, apply_ethtool, apply_ip_addr,
    parse_default_route_devs, parse_ethtool, parse_ethtool_driver_info, parse_ethtool_features,
    parse_ethtool_priv_flags, parse_fixed_features, parse_ip_addr_json, read_sysfs_nics,
};
use crate::os::{GateInputs, HostGate, OsRelease, evaluate_gate, parse_os_release};
use crate::packages::{
    AptPolicy, DPKG_SHOWFORMAT, InstalledPackage, RequiredPackage, parse_apt_policy,
    parse_dpkg_query, required_packages,
};
use crate::platform;
use crate::prereq::{PrereqInputs, PrerequisiteReport, evaluate};
use crate::procnet::read_sockets;
use crate::services::{
    QUERIED_UNITS, SHOW_PROPERTIES, UnitState, evaluate_services, parse_systemctl_show, unit,
};
use crate::source::{CommandRunner, CommandSpec, FileSource, read_trimmed, tools};
use crate::storage::{
    FsStats, MountEntry, StorageInfo, collect_block_devices, collect_filesystems, mount_for_path,
    parse_mountinfo,
};

/// Side-effect adapters used by discovery.
#[derive(Clone)]
pub struct HostDeps {
    /// File reads.
    pub files: Arc<dyn FileSource>,
    /// Commands.
    pub commands: Arc<dyn CommandRunner>,
    /// statvfs.
    pub fs_stats: Arc<dyn FsStats>,
    /// Permanent MAC reader.
    pub nic_probe: Arc<dyn NicProbe>,
}

impl std::fmt::Debug for HostDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostDeps")
    }
}

/// What [`HostDiscovery::inventory`] collects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryRequest {
    /// Timestamp recorded in the inventory.
    pub collected_at: UtcTimestamp,
    /// Runtime root candidate whose filesystem is reported.
    pub runtime_root: Option<String>,
    /// Run the foreign hypervisor detectors, excluding this VM.
    pub hypervisors: Option<OwnVm>,
    /// Query supported link modes, offload settings, private flags and
    /// driver/firmware versions with ethtool (four commands per physical
    /// NIC).
    pub link_modes: bool,
}

impl InventoryRequest {
    /// Everything, at `now`.
    pub fn full(now: UtcTimestamp, runtime_root: Option<String>, own: OwnVm) -> Self {
        Self {
            collected_at: now,
            runtime_root,
            hypervisors: Some(own),
            link_modes: true,
        }
    }
}

/// Whether systemd-networkd and NetworkManager run: `networkctl` and
/// `nmcli` are only asked while their service runs (neither starts it,
/// and an idle service has nothing to say about a link).
fn managers_active(units: &[UnitState]) -> (bool, bool) {
    let active = |id: &str| unit(units, id).is_some_and(UnitState::active);
    (
        active("systemd-networkd.service"),
        active("NetworkManager.service"),
    )
}

/// Host discovery service.
#[derive(Debug, Clone)]
pub struct HostDiscovery {
    deps: HostDeps,
}

impl HostDiscovery {
    /// Creates the service.
    pub fn new(deps: HostDeps) -> Self {
        Self { deps }
    }

    fn files(&self) -> &dyn FileSource {
        self.deps.files.as_ref()
    }

    fn read(&self, path: &str) -> Result<String, HostError> {
        self.files()
            .read_to_string(path)
            .map_err(|e| HostError::io(path, &e))
    }

    async fn run_ok(&self, program: &str, args: &[&str]) -> Result<String, HostError> {
        let spec = CommandSpec::new(program, args);
        let out = self.deps.commands.run(&spec).await?;
        if out.success() {
            Ok(out.stdout)
        } else {
            Err(HostError::CommandFailed {
                command: spec.display(),
                message: out.error_summary(),
            })
        }
    }

    /// `/etc/os-release` (falls back to `/usr/lib/os-release`).
    pub fn os_release(&self) -> Result<OsRelease, HostError> {
        self.read("/etc/os-release")
            .or_else(|_| self.read("/usr/lib/os-release"))
            .map(|t| parse_os_release(&t))
    }

    /// Machine architecture: `/proc/sys/kernel/arch`, else `uname -m`.
    pub async fn arch(&self) -> Option<String> {
        if let Some(a) = read_trimmed(self.files(), "/proc/sys/kernel/arch") {
            return Some(a);
        }
        self.run_ok(tools::UNAME, &["-m"])
            .await
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    /// Kernel release.
    pub fn kernel(&self) -> Option<String> {
        read_trimmed(self.files(), "/proc/sys/kernel/osrelease")
    }

    /// CPU inventory.
    pub fn cpu(&self) -> Result<CpuInfo, HostError> {
        parse_cpuinfo(&self.read("/proc/cpuinfo")?)
            .map_err(|e| HostError::parse("/proc/cpuinfo", e))
    }

    /// Memory inventory.
    pub fn memory(&self) -> Result<MemInfo, HostError> {
        parse_meminfo(&self.read("/proc/meminfo")?)
            .map_err(|e| HostError::parse("/proc/meminfo", e))
    }

    /// KVM facilities.
    pub fn kvm(&self) -> KvmInfo {
        let f = self.files();
        let modules: Vec<String> = ["kvm_intel", "kvm_amd"]
            .iter()
            .filter(|m| f.exists(&format!("/sys/module/{m}")))
            .map(|m| (*m).to_owned())
            .collect();
        let nested = modules
            .iter()
            .find_map(|m| read_trimmed(f, &format!("/sys/module/{m}/parameters/nested")))
            .map(|v| v == "Y" || v == "1");
        KvmInfo {
            dev_kvm: f.exists("/dev/kvm"),
            modules,
            nested,
        }
    }

    /// IOMMU enabled.
    pub fn iommu(&self) -> bool {
        self.files()
            .read_dir("/sys/kernel/iommu_groups")
            .is_ok_and(|g| !g.is_empty())
    }

    /// The OS gate (DEV-001).
    pub async fn gate(&self) -> HostGate {
        let kvm = self.kvm();
        evaluate_gate(&GateInputs {
            os_release: self.os_release().map_err(|e| e.to_string()),
            arch: self.arch().await,
            cpu_virt: self.cpu().ok().map(|c| c.virtualization),
            dev_kvm: kvm.dev_kvm,
            kvm_modules: kvm.modules,
        })
    }

    /// Mount table.
    pub fn mounts(&self) -> Result<Vec<MountEntry>, HostError> {
        parse_mountinfo(&self.read("/proc/self/mountinfo")?)
            .map_err(|e| HostError::parse("mountinfo", e))
    }

    /// Storage inventory; partial failures are returned as collection
    /// errors.
    pub fn storage(&self) -> (StorageInfo, Vec<MountEntry>, Vec<CollectionError>) {
        let mut errors = Vec::new();
        let mounts = self.mounts().unwrap_or_else(|e| {
            errors.push(CollectionError {
                component: "filesystems".into(),
                message: e.to_string(),
            });
            Vec::new()
        });
        let block_devices = collect_block_devices(self.files()).unwrap_or_else(|e| {
            errors.push(CollectionError {
                component: "block_devices".into(),
                message: e.to_string(),
            });
            Vec::new()
        });
        let filesystems = collect_filesystems(&mounts, self.deps.fs_stats.as_ref());
        (
            StorageInfo {
                block_devices,
                filesystems,
            },
            mounts,
            errors,
        )
    }

    /// Network interfaces with addresses, default routes and (optionally)
    /// supported link modes. Failures of the iproute2/ethtool parts are
    /// returned as collection errors; the sysfs part is mandatory.
    pub async fn nics(
        &self,
        link_modes: bool,
    ) -> Result<(Vec<HostNic>, Vec<CollectionError>), HostError> {
        let mut nics = read_sysfs_nics(self.files(), self.deps.nic_probe.as_ref())
            .map_err(|e| HostError::io("/sys/class/net", &e))?;
        let mut errors = Vec::new();
        let mut err = |component: &str, e: HostError| {
            errors.push(CollectionError {
                component: component.into(),
                message: e.to_string(),
            })
        };
        match self
            .run_ok(tools::IP, &["-j", "addr", "show"])
            .await
            .and_then(|t| parse_ip_addr_json(&t).map_err(|e| HostError::parse("ip -j addr", e)))
        {
            Ok(a) => apply_ip_addr(&mut nics, &a),
            Err(e) => err("addresses", e),
        }
        let mut devs = Vec::new();
        for (ipv4, args) in [
            (true, &["-j", "route", "show", "default"][..]),
            (false, &["-j", "-6", "route", "show", "default"][..]),
        ] {
            match self.run_ok(tools::IP, args).await.and_then(|t| {
                parse_default_route_devs(&t).map_err(|e| HostError::parse("ip -j route", e))
            }) {
                Ok(d) => {
                    if ipv4 {
                        for nic in &mut nics {
                            nic.default_ipv4_route = Some(d.contains(&nic.name));
                        }
                    }
                    devs.extend(d);
                }
                Err(e) => err("routes", e),
            }
        }
        apply_default_routes(&mut nics, &devs);
        if link_modes {
            for nic in nics.iter_mut().filter(|n| n.is_physical()) {
                if let Err(e) = validate_ifname(&nic.name) {
                    nic.notes.push(format!("link modes not queried: {e}"));
                    continue;
                }
                // ethtool prints the settings even when the netlink part it
                // needs CAP_NET_ADMIN for fails; parse stdout regardless.
                let spec = CommandSpec::new(tools::ETHTOOL, &[nic.name.as_str()]);
                match self.deps.commands.run(&spec).await {
                    Ok(out) => match parse_ethtool(&out.stdout) {
                        Ok(info) => apply_ethtool(nic, &info),
                        Err(e) => nic.notes.push(format!("link modes unavailable: {e}")),
                    },
                    Err(e) => nic.notes.push(format!("link modes unavailable: {e}")),
                }
                // offload settings (QUAL-001); reading features needs no
                // privilege.
                let spec = CommandSpec::new(tools::ETHTOOL, &["-k", nic.name.as_str()]);
                match self.deps.commands.run(&spec).await {
                    Ok(out) if out.success() => match parse_ethtool_features(&out.stdout) {
                        Ok(f) => {
                            nic.offloads = f;
                            nic.fixed_offloads = parse_fixed_features(&out.stdout);
                        }
                        Err(e) => nic.notes.push(format!("offload settings unavailable: {e}")),
                    },
                    Ok(out) => nic.notes.push(format!(
                        "offload settings unavailable: {}",
                        out.error_summary()
                    )),
                    Err(e) => nic.notes.push(format!("offload settings unavailable: {e}")),
                }
                // driver private flags (i40e `disable-fw-lldp`, ...); a
                // driver without any answers "No private flags defined" or
                // EOPNOTSUPP, which is not worth a note.
                let spec =
                    CommandSpec::new(tools::ETHTOOL, &["--show-priv-flags", nic.name.as_str()]);
                match self.deps.commands.run(&spec).await {
                    Ok(out) if out.success() => match parse_ethtool_priv_flags(&out.stdout) {
                        Ok(f) => nic.private_flags = f,
                        Err(e) => nic.notes.push(format!("private flags unavailable: {e}")),
                    },
                    Ok(out) if out.stderr.contains("Operation not supported") => {}
                    Ok(out) => nic.notes.push(format!(
                        "private flags unavailable: {}",
                        out.error_summary()
                    )),
                    Err(e) => nic.notes.push(format!("private flags unavailable: {e}")),
                }
                // NIC firmware version (QUAL-001, HW-08).
                let spec = CommandSpec::new(tools::ETHTOOL, &["-i", nic.name.as_str()]);
                match self.deps.commands.run(&spec).await {
                    Ok(out) if out.success() => {
                        nic.firmware_version = parse_ethtool_driver_info(&out.stdout);
                    }
                    Ok(out) => nic.notes.push(format!(
                        "firmware version unavailable: {}",
                        out.error_summary()
                    )),
                    Err(e) => nic.notes.push(format!("firmware version unavailable: {e}")),
                }
            }
        }
        Ok((nics, errors))
    }

    /// [`Self::nics`] without ethtool plus which service configures each
    /// NIC (`networkd_file`, `nm_state`, `nm_connection`; HW-05): the
    /// systemd unit states and `networkctl`/`nmcli` only while the service
    /// each one talks to runs, as in [`Self::host_check`]. Cheap enough for
    /// draft validation, which must not collect a full inventory. Unit
    /// states or link facts that cannot be read are collection errors.
    pub async fn managed_nics(&self) -> Result<(Vec<HostNic>, Vec<CollectionError>), HostError> {
        let (mut nics, mut errors) = self.nics(false).await?;
        let units = match self.services().await {
            Ok(u) => u,
            Err(e) => {
                errors.push(CollectionError {
                    component: COMPONENT_SERVICES.into(),
                    message: e.to_string(),
                });
                return Ok((nics, errors));
            }
        };
        let (networkd, nm) = managers_active(&units);
        let network =
            netmgmt::collect(self.files(), self.deps.commands.as_ref(), networkd, nm).await;
        netmgmt::apply_to_nics(&network, &mut nics);
        errors.extend(network.notes.into_iter().map(|message| CollectionError {
            component: COMPONENT_NETWORK_MANAGEMENT.into(),
            message,
        }));
        Ok((nics, errors))
    }

    /// dpkg database.
    pub async fn installed_packages(
        &self,
    ) -> Result<BTreeMap<String, InstalledPackage>, HostError> {
        let fmt = format!("--showformat={DPKG_SHOWFORMAT}");
        self.run_ok(tools::DPKG_QUERY, &["-W", fmt.as_str()])
            .await
            .map(|t| parse_dpkg_query(&t))
    }

    /// Candidate versions from the local apt lists (no network).
    pub async fn apt_candidates(
        &self,
        names: &[String],
    ) -> Result<BTreeMap<String, AptPolicy>, HostError> {
        for n in names {
            validate_package_name(n).map_err(|e| HostError::InvalidArgument(e.to_string()))?;
        }
        let mut args = vec!["policy"];
        args.extend(names.iter().map(String::as_str));
        self.run_ok(tools::APT_CACHE, &args)
            .await
            .map(|t| parse_apt_policy(&t))
    }

    /// systemd units of interest.
    pub async fn services(&self) -> Result<Vec<UnitState>, HostError> {
        let mut args = vec!["show", SHOW_PROPERTIES];
        args.extend(QUERIED_UNITS);
        self.run_ok(tools::SYSTEMCTL, &args)
            .await
            .map(|t| parse_systemctl_show(&t))
    }

    /// Prerequisite report (PRE-002).
    pub async fn prerequisites(&self, required: &[RequiredPackage]) -> PrerequisiteReport {
        let gate = self.gate().await;
        let installed = self.installed_packages().await;
        let names: Vec<String> = required.iter().map(|r| r.name.clone()).collect();
        let candidates = self.apt_candidates(&names).await;
        let services = self.services().await.map(|u| evaluate_services(&u));
        let mut report = evaluate(&PrereqInputs {
            required,
            installed: installed.as_ref().ok(),
            candidates: candidates.as_ref().ok(),
            gate: Some(&gate),
            services: services.as_ref().ok(),
        });
        for e in [installed.err(), candidates.err(), services.err()]
            .into_iter()
            .flatten()
        {
            report.notes.push(e.to_string());
        }
        report
    }

    /// Non-blocking host findings (see [`crate::advisories`]) from cheap
    /// facts only: the NIC list without ethtool, the unit states, file and
    /// `/proc` reads, and `virsh -r`, `networkctl`, `nmcli` and `busctl
    /// --auto-start=no` only while the service each one talks to runs (so
    /// asking never starts a service). `roles` maps NIC stable IDs to roles
    /// (empty before a configuration exists). Facts that cannot be read
    /// become notes.
    pub async fn host_check(&self, roles: &BTreeMap<String, String>) -> HostChecks {
        let mut notes = Vec::new();
        let nics = match self.nics(false).await {
            Ok((n, errors)) => {
                notes.extend(
                    errors
                        .into_iter()
                        .map(|e| format!("network {}: {}", e.component, e.message)),
                );
                Some(n)
            }
            Err(e) => {
                notes.push(format!("network interfaces: {e}"));
                None
            }
        };
        let units = self.services().await.unwrap_or_else(|e| {
            notes.push(format!("systemd unit state: {e}"));
            Vec::new()
        });
        let memory = self
            .memory()
            .map_err(|e| notes.push(format!("memory: {e}")))
            .ok();
        let block_devices = collect_block_devices(self.files()).unwrap_or_else(|e| {
            notes.push(format!(
                "block devices (other operating systems not checked): {e}"
            ));
            Vec::new()
        });
        let (sockets, socket_notes) = read_sockets(self.files());
        notes.extend(socket_notes);
        let files = self.files();
        let commands = self.deps.commands.as_ref();
        let firewall = firewall::collect(files, &units);
        let forwarding = forwarding::collect(files, commands, &units).await;
        let (networkd, nm) = managers_active(&units);
        let network = netmgmt::collect(files, commands, networkd, nm).await;
        // Without the NIC list the administration path is unknown, not
        // absent.
        let access = nics
            .as_ref()
            .map(|n| access::collect(files, &units, n, &sockets));
        let (platform, platform_notes) =
            platform::collect(files, commands, &units, &block_devices, &sockets).await;
        notes.extend(platform_notes);
        let facts = AdvisoryFacts {
            nics: nics.unwrap_or_default(),
            units,
            firewall: Some(firewall),
            forwarding: Some(forwarding),
            network: Some(network),
            access,
            platform: Some(platform),
            memory,
        };
        let (advisories, detector_notes) = advisories::evaluate(&facts, roles);
        notes.extend(detector_notes);
        HostChecks { advisories, notes }
    }

    /// `vopnsensectl host check` without a controller: the OS gate plus
    /// [`Self::host_check`] with no roles.
    pub async fn local_check(&self) -> LocalHostCheck {
        let gate = self.gate().await;
        let HostChecks { advisories, notes } = self.host_check(&BTreeMap::new()).await;
        LocalHostCheck {
            gate,
            advisories,
            notes,
        }
    }

    /// Foreign VM detection (VM-002).
    pub async fn exclusivity(&self, own: &OwnVm) -> ExclusivityReport {
        detect_foreign_vms(self.files(), self.deps.commands.as_ref(), own).await
    }

    /// Full inventory (PRE-001, QUAL-001, MON-001). Never fails: components
    /// that cannot be collected are listed in `errors` and left empty.
    pub async fn inventory(&self, req: &InventoryRequest) -> HostInventory {
        let mut errors = Vec::new();
        let mut note = |component: &str, e: HostError| {
            errors.push(CollectionError {
                component: component.into(),
                message: e.to_string(),
            })
        };
        let os = self.os_release().map_err(|e| note("os", e)).ok();
        let cpu = self.cpu().map_err(|e| note("cpu", e)).ok();
        let memory = self.memory().map_err(|e| note("memory", e)).ok();
        let gate = self.gate().await;
        let (storage, mounts, storage_errors) = self.storage();
        let mut nics = match self.nics(req.link_modes).await {
            Ok((n, e)) => {
                errors.extend(e);
                n
            }
            Err(e) => {
                errors.push(CollectionError {
                    component: COMPONENT_NICS.into(),
                    message: e.to_string(),
                });
                Vec::new()
            }
        };
        errors.extend(storage_errors);
        let wanted: Vec<String> = required_packages()
            .into_iter()
            .map(|r| r.name)
            .chain(["libvirt0".to_owned()])
            .collect();
        let packages = match self.installed_packages().await {
            Ok(all) => all
                .into_values()
                .filter(|p| wanted.contains(&p.name))
                .collect(),
            Err(e) => {
                errors.push(CollectionError {
                    component: "packages".into(),
                    message: e.to_string(),
                });
                Vec::new()
            }
        };
        let services = self.services().await.unwrap_or_else(|e| {
            errors.push(CollectionError {
                component: COMPONENT_SERVICES.into(),
                message: e.to_string(),
            });
            Vec::new()
        });
        let runtime_root = req.runtime_root.as_ref().and_then(|path| {
            mount_for_path(&mounts, path).map(|m| RuntimeRootFs {
                path: path.clone(),
                mount_point: m.mount_point.clone(),
                fs_type: m.fs_type.clone(),
                source: m.source.clone(),
                capacity: self.deps.fs_stats.stat(&m.mount_point).ok(),
                shared_with: BUILD_PATHS
                    .iter()
                    .filter(|p| mount_for_path(&mounts, p).is_some_and(|o| o.dev == m.dev))
                    .map(|p| (*p).to_owned())
                    .collect(),
            })
        });
        // Which service manages each NIC (HW-05); only here, not in
        // `nics()`, which the management discovery also uses.
        let (networkd, nm) = managers_active(&services);
        let network =
            netmgmt::collect(self.files(), self.deps.commands.as_ref(), networkd, nm).await;
        netmgmt::apply_to_nics(&network, &mut nics);
        let (sockets, mut platform_notes) = read_sockets(self.files());
        let (platform, notes) = platform::collect(
            self.files(),
            self.deps.commands.as_ref(),
            &services,
            &storage.block_devices,
            &sockets,
        )
        .await;
        platform_notes.extend(notes);
        for (component, list) in [
            (COMPONENT_NETWORK_MANAGEMENT, network.notes),
            (COMPONENT_PLATFORM, platform_notes),
        ] {
            errors.extend(list.into_iter().map(|message| CollectionError {
                component: component.into(),
                message,
            }));
        }
        let hypervisors = match &req.hypervisors {
            Some(own) => Some(self.exclusivity(own).await),
            None => None,
        };
        HostInventory {
            collected_at: req.collected_at,
            os,
            kernel: self.kernel(),
            arch: self.arch().await,
            gate,
            cpu,
            memory,
            kvm: self.kvm(),
            iommu: self.iommu(),
            storage,
            runtime_root,
            nics,
            packages,
            services,
            hypervisors,
            platform,
            errors,
        }
    }
}

#[cfg(test)]
mod tests;
