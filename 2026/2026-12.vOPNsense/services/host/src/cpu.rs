//! Requirements: PRE-001, DEV-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4241cd48-f89b-4987-a302-b4833fef3f62
//!
//! `/proc/cpuinfo` parsing: vendor, model, sockets, physical cores, logical
//! threads, flags and the hardware virtualization extension (`vmx`/`svm`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Hardware virtualization extension advertised by the CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtExtension {
    /// Intel VT-x.
    Vmx,
    /// AMD-V.
    Svm,
    /// None advertised (disabled in firmware or unsupported).
    None,
}

impl VirtExtension {
    /// The cpuinfo flag name (`vmx`, `svm`, or `none`).
    pub fn flag(self) -> &'static str {
        match self {
            Self::Vmx => "vmx",
            Self::Svm => "svm",
            Self::None => "none",
        }
    }
}

/// CPU inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuInfo {
    /// `vendor_id` (e.g. `GenuineIntel`, `AuthenticAMD`).
    pub vendor: String,
    /// `model name`.
    pub model_name: String,
    /// Physical packages.
    pub sockets: u32,
    /// Physical cores (all sockets).
    pub cores: u32,
    /// Logical CPUs.
    pub threads: u32,
    /// Flags of the first logical CPU, sorted.
    pub flags: Vec<String>,
    /// Virtualization extension.
    pub virtualization: VirtExtension,
    /// The `hypervisor` flag: this host is itself a virtual machine.
    pub running_under_hypervisor: bool,
}

impl CpuInfo {
    /// True when the CPU advertises `flag`.
    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags
            .binary_search_by(|f| f.as_str().cmp(flag))
            .is_ok()
    }
}

/// Error parsing cpuinfo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cpuinfo contains no processor entries")]
pub struct CpuInfoError;

/// Parses `/proc/cpuinfo` (x86 layout). Cores are the distinct
/// (`physical id`, `core id`) pairs; when the topology fields are absent
/// (some hypervisors), every logical CPU counts as one core.
pub fn parse_cpuinfo(text: &str) -> Result<CpuInfo, CpuInfoError> {
    let mut threads = 0u32;
    let mut vendor = String::new();
    let mut model = String::new();
    let mut flags: Option<BTreeSet<String>> = None;
    let mut sockets = BTreeSet::new();
    let mut cores = BTreeSet::new();
    let mut topology_complete = true;

    for block in text.split("\n\n") {
        let mut is_proc = false;
        let mut phys: Option<String> = None;
        let mut core: Option<String> = None;
        for line in block.lines() {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "processor" => is_proc = true,
                "vendor_id" if vendor.is_empty() => vendor = v.to_owned(),
                "model name" if model.is_empty() => model = v.to_owned(),
                "flags" if flags.is_none() => {
                    flags = Some(v.split_whitespace().map(str::to_owned).collect())
                }
                "physical id" => phys = Some(v.to_owned()),
                "core id" => core = Some(v.to_owned()),
                _ => {}
            }
        }
        if !is_proc {
            continue;
        }
        threads += 1;
        match (phys, core) {
            (Some(p), Some(c)) => {
                sockets.insert(p.clone());
                cores.insert((p, c));
            }
            _ => topology_complete = false,
        }
    }
    if threads == 0 {
        return Err(CpuInfoError);
    }
    let flags = flags.unwrap_or_default();
    let virtualization = if flags.contains("vmx") {
        VirtExtension::Vmx
    } else if flags.contains("svm") {
        VirtExtension::Svm
    } else {
        VirtExtension::None
    };
    let (sockets, cores) = if topology_complete {
        (sockets.len() as u32, cores.len() as u32)
    } else {
        (sockets.len().max(1) as u32, threads)
    };
    Ok(CpuInfo {
        vendor,
        model_name: model,
        sockets,
        cores,
        threads,
        running_under_hypervisor: flags.contains("hypervisor"),
        flags: flags.into_iter().collect(),
        virtualization,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amd_smt() {
        let c = parse_cpuinfo(include_str!("../tests/fixtures/cpuinfo.amd-ryzen")).unwrap();
        assert_eq!(c.vendor, "AuthenticAMD");
        assert_eq!(c.model_name, "AMD Ryzen 9 9955HX 16-Core Processor");
        assert_eq!((c.sockets, c.cores, c.threads), (1, 2, 4));
        assert_eq!(c.virtualization, VirtExtension::Svm);
        assert!(c.has_flag("npt") && c.has_flag("avx2") && !c.has_flag("vmx"));
        assert!(!c.running_under_hypervisor);
    }

    #[test]
    fn intel_no_smt() {
        let c = parse_cpuinfo(include_str!("../tests/fixtures/cpuinfo.intel-n305")).unwrap();
        assert_eq!(c.vendor, "GenuineIntel");
        assert_eq!((c.sockets, c.cores, c.threads), (1, 8, 8));
        assert_eq!(c.virtualization, VirtExtension::Vmx);
        assert_eq!(c.virtualization.flag(), "vmx");
        // "vmx flags" must not be confused with "flags".
        assert!(c.has_flag("ept") && !c.has_flag("preemption_timer"));
    }

    #[test]
    fn nested_guest_without_topology() {
        let text = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: QEMU Virtual CPU\nflags\t\t: fpu sse2 hypervisor\n\nprocessor\t: 1\nflags\t\t: fpu\n";
        let c = parse_cpuinfo(text).unwrap();
        assert_eq!((c.sockets, c.cores, c.threads), (1, 2, 2));
        assert_eq!(c.virtualization, VirtExtension::None);
        assert_eq!(c.virtualization.flag(), "none");
        assert!(c.running_under_hypervisor);
        assert_eq!(VirtExtension::Svm.flag(), "svm");
    }

    #[test]
    fn empty_is_error() {
        assert_eq!(parse_cpuinfo(""), Err(CpuInfoError));
        assert_eq!(parse_cpuinfo("model name: x\n"), Err(CpuInfoError));
    }
}
