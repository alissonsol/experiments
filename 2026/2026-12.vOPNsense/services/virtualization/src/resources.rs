//! Requirements: VM-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420f7f51-bd5e-4991-a952-b12c7b14ca70
//! VM resource recommendation and validation (design 10.2).
//!
//! * vCPU = `max(4, min(cores − 2, 12))`, keeping at least 2 host cores;
//! * RAM = `clamp(total − 6 GiB, 8 GiB, 32 GiB)`, keeping at least 4 GiB for
//!   the host (Ubuntu, GUI, fallback, telemetry, recovery);
//! * system disk = 40 GiB;
//! * cache disk = the capacity calculation of design 18.1 (input).
//!
//! Every value comes with the formula and its evaluation for the GUI.
//! [`validate`] rejects anything above what the host has available; the
//! design floor (4 vCPU / 8 GiB) is a warning because adequacy is
//! established only by FG-07.

use vop_domain::config::{VM_MIN_MEMORY, VM_MIN_VCPUS, VmResources};
use vop_domain::units::Bytes;

/// Host cores kept for Ubuntu (design 10.2).
pub const HOST_CORE_RESERVE: u32 = 2;
/// Host memory kept for Ubuntu, GUI, fallback, telemetry and recovery.
pub const HOST_MEMORY_RESERVE: Bytes = Bytes(4 * Bytes::GIB);
/// Memory subtracted by the recommendation formula.
pub const RECOMMENDATION_MEMORY_HEADROOM: Bytes = Bytes(6 * Bytes::GIB);
/// Recommendation ceiling for vCPUs.
pub const MAX_RECOMMENDED_VCPUS: u32 = 12;
/// Recommendation ceiling for memory.
pub const MAX_RECOMMENDED_MEMORY: Bytes = Bytes(32 * Bytes::GIB);
/// Recommended system disk.
pub const SYSTEM_DISK: Bytes = Bytes(40 * Bytes::GIB);
/// Smallest system disk accepted (OPNsense installation minimum).
pub const MIN_SYSTEM_DISK: Bytes = Bytes(16 * Bytes::GIB);
/// Smallest guest memory accepted at all.
pub const MIN_MEMORY: Bytes = Bytes(2 * Bytes::GIB);

/// Host facts used by the recommendation (from `vop-host` discovery).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostResources {
    /// Physical cores.
    pub cores: u32,
    /// Logical CPUs (threads).
    pub logical_cpus: u32,
    /// Total memory.
    pub memory_total: Bytes,
    /// Free space on the runtime-root filesystem usable for VM disks (after
    /// the reserve of design 18.1).
    pub disk_available: Bytes,
    /// Space already allocated by existing VM disks (counted as available
    /// when they are resized).
    pub disk_already_allocated: Bytes,
    /// Free hugepage memory, if hugepages are configured.
    pub hugepages_free: Option<Bytes>,
}

/// One formula, as shown in the GUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormulaExplanation {
    /// Field (`vcpus`, `memory`, `system_disk`, `cache_disk`).
    pub field: &'static str,
    /// The formula.
    pub formula: String,
    /// The formula with the host values substituted and its result.
    pub evaluation: String,
}

/// Severity of a validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IssueSeverity {
    /// Shown, does not block approval.
    Warning,
    /// Blocks approval.
    Error,
}

/// A validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceIssue {
    /// Field.
    pub field: &'static str,
    /// Severity.
    pub severity: IssueSeverity,
    /// Message.
    pub message: String,
}

/// A recommendation with explanations and the findings for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    /// Recommended resources.
    pub resources: VmResources,
    /// One explanation per field.
    pub explanations: Vec<FormulaExplanation>,
    /// Findings of [`validate`] for the recommendation itself (a small host
    /// may not satisfy the floor and the reserve at the same time).
    pub issues: Vec<ResourceIssue>,
}

/// Computes the recommendation of design 10.2.
pub fn recommend(host: &HostResources, cache_disk: Bytes) -> Recommendation {
    let mut resources = VmResources::recommended(host.cores, host.memory_total);
    resources.system_disk = SYSTEM_DISK;
    resources.cache_disk = cache_disk;
    let explanations = vec![
        FormulaExplanation {
            field: "vcpus",
            formula: format!(
                "vCPU = max({VM_MIN_VCPUS}, min(cores − {HOST_CORE_RESERVE}, {MAX_RECOMMENDED_VCPUS}))"
            ),
            evaluation: format!(
                "max({VM_MIN_VCPUS}, min({} − {HOST_CORE_RESERVE}, {MAX_RECOMMENDED_VCPUS})) = {}",
                host.cores, resources.vcpus
            ),
        },
        FormulaExplanation {
            field: "memory",
            formula: format!(
                "RAM = clamp(total − {}, {}, {})",
                RECOMMENDATION_MEMORY_HEADROOM.human(),
                VM_MIN_MEMORY.human(),
                MAX_RECOMMENDED_MEMORY.human()
            ),
            evaluation: format!(
                "clamp({} − {}, {}, {}) = {}",
                host.memory_total.human(),
                RECOMMENDATION_MEMORY_HEADROOM.human(),
                VM_MIN_MEMORY.human(),
                MAX_RECOMMENDED_MEMORY.human(),
                resources.memory.human()
            ),
        },
        FormulaExplanation {
            field: "system_disk",
            formula: "system disk = 40 GiB".into(),
            evaluation: SYSTEM_DISK.human(),
        },
        FormulaExplanation {
            field: "cache_disk",
            formula:
                "cache disk = min(operator ceiling, fs total − reserve − committed) (design 18.1)"
                    .into(),
            evaluation: format!("{} ({})", cache_disk.human(), cache_disk.exact()),
        },
    ];
    let issues = validate(&resources, host);
    Recommendation {
        resources,
        explanations,
        issues,
    }
}

fn err(field: &'static str, message: String) -> ResourceIssue {
    ResourceIssue {
        field,
        severity: IssueSeverity::Error,
        message,
    }
}

fn warn(field: &'static str, message: String) -> ResourceIssue {
    ResourceIssue {
        field,
        severity: IssueSeverity::Warning,
        message,
    }
}

/// Validates proposed resources against the host (VM-004).
pub fn validate(r: &VmResources, host: &HostResources) -> Vec<ResourceIssue> {
    let mut out = Vec::new();
    // CPU
    if r.vcpus == 0 {
        out.push(err("vcpus", "at least 1 vCPU is required".into()));
    } else if r.vcpus > host.logical_cpus {
        out.push(err(
            "vcpus",
            format!(
                "{} vCPUs exceed the {} logical CPUs available",
                r.vcpus, host.logical_cpus
            ),
        ));
    } else if r.vcpus > host.logical_cpus.saturating_sub(HOST_CORE_RESERVE) {
        out.push(warn(
            "vcpus",
            format!(
                "{} vCPUs leave fewer than {HOST_CORE_RESERVE} logical CPUs for the host (GUI, fallback, telemetry)",
                r.vcpus
            ),
        ));
    }
    if r.vcpus > 0 && r.vcpus < VM_MIN_VCPUS {
        out.push(warn(
            "vcpus",
            format!("below the design floor of {VM_MIN_VCPUS} vCPUs for proxy profiles"),
        ));
    }
    if !r.cpu_pinning.is_empty() {
        let mut uniq = r.cpu_pinning.clone();
        uniq.sort_unstable();
        uniq.dedup();
        if r.cpu_pinning.len() != r.vcpus as usize || uniq.len() != r.cpu_pinning.len() {
            out.push(err(
                "cpu_pinning",
                "pinning needs one distinct host CPU per vCPU".into(),
            ));
        }
        if let Some(bad) = r.cpu_pinning.iter().find(|c| **c >= host.logical_cpus) {
            out.push(err("cpu_pinning", format!("host CPU {bad} does not exist")));
        }
        if host
            .logical_cpus
            .saturating_sub(u32::try_from(uniq.len()).unwrap_or(u32::MAX))
            < HOST_CORE_RESERVE
        {
            out.push(err(
                "cpu_pinning",
                format!("pinning must leave at least {HOST_CORE_RESERVE} host CPUs unpinned"),
            ));
        }
    }
    // Memory
    let mem_available = host.memory_total.saturating_sub(HOST_MEMORY_RESERVE);
    if r.memory < MIN_MEMORY {
        out.push(err(
            "memory",
            format!("at least {} is required", MIN_MEMORY.human()),
        ));
    } else if r.memory > mem_available {
        out.push(err(
            "memory",
            format!(
                "{} exceeds the {} available after the {} host reserve",
                r.memory.human(),
                mem_available.human(),
                HOST_MEMORY_RESERVE.human()
            ),
        ));
    }
    if r.memory >= MIN_MEMORY && r.memory < VM_MIN_MEMORY {
        out.push(warn(
            "memory",
            format!("below the design floor of {}", VM_MIN_MEMORY.human()),
        ));
    }
    if r.hugepages {
        match host.hugepages_free {
            Some(free) if free >= r.memory => {}
            Some(free) => out.push(err(
                "hugepages",
                format!(
                    "{} of free hugepages is less than the guest memory",
                    free.human()
                ),
            )),
            None => out.push(err(
                "hugepages",
                "the host has no hugepages configured".into(),
            )),
        }
    }
    // Disks
    if r.system_disk < MIN_SYSTEM_DISK {
        out.push(err(
            "system_disk",
            format!("at least {} is required", MIN_SYSTEM_DISK.human()),
        ));
    } else if r.system_disk < SYSTEM_DISK {
        out.push(warn(
            "system_disk",
            format!("smaller than the recommended {}", SYSTEM_DISK.human()),
        ));
    }
    let needed = r.system_disk.saturating_add(r.cache_disk);
    let available = host
        .disk_available
        .saturating_add(host.disk_already_allocated);
    if needed > available {
        out.push(err(
            "disks",
            format!(
                "system + cache disks ({}) exceed the {} available on the runtime root",
                needed.human(),
                available.human()
            ),
        ));
    }
    out
}

/// Approves `proposed` if [`validate`] finds no error; returns the warnings
/// to display with the approval, or every finding on rejection.
pub fn approve(
    proposed: &VmResources,
    host: &HostResources,
) -> Result<Vec<ResourceIssue>, Vec<ResourceIssue>> {
    let issues = validate(proposed, host);
    if issues.iter().any(|i| i.severity == IssueSeverity::Error) {
        Err(issues)
    } else {
        Ok(issues)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(cores: u32, threads: u32, mem_gib: u64) -> HostResources {
        HostResources {
            cores,
            logical_cpus: threads,
            memory_total: Bytes::from_gib(mem_gib),
            disk_available: Bytes::from_gib(500),
            disk_already_allocated: Bytes::ZERO,
            hugepages_free: None,
        }
    }

    #[test]
    fn recommendation_formulas() {
        let r = recommend(&host(16, 32, 64), Bytes::from_gib(200));
        assert_eq!(r.resources.vcpus, 12);
        assert_eq!(r.resources.memory, Bytes::from_gib(32));
        assert_eq!(r.resources.system_disk, Bytes::from_gib(40));
        assert_eq!(r.resources.cache_disk, Bytes::from_gib(200));
        assert!(r.issues.is_empty(), "{:?}", r.issues);
        assert_eq!(r.explanations.len(), 4);
        assert_eq!(r.explanations[0].evaluation, "max(4, min(16 − 2, 12)) = 12");
        assert_eq!(
            r.explanations[1].evaluation,
            "clamp(64.00 GiB − 6.00 GiB, 8.00 GiB, 32.00 GiB) = 32.00 GiB"
        );
        assert!(r.explanations[3].evaluation.contains("bytes"));

        let r = recommend(&host(8, 16, 16), Bytes::from_gib(50));
        assert_eq!(r.resources.vcpus, 6);
        assert_eq!(r.resources.memory, Bytes::from_gib(10));
        assert!(r.issues.is_empty());

        let small = recommend(&host(4, 4, 10), Bytes::ZERO);
        assert_eq!(small.resources.vcpus, 4);
        assert_eq!(small.resources.memory, Bytes::from_gib(8));
        // 4 vCPU on 4 threads: warning; 8 GiB on a 10 GiB host: error.
        assert!(
            small
                .issues
                .iter()
                .any(|i| i.field == "vcpus" && i.severity == IssueSeverity::Warning)
        );
        assert!(
            small
                .issues
                .iter()
                .any(|i| i.field == "memory" && i.severity == IssueSeverity::Error)
        );
    }

    #[test]
    fn validation_rejects_over_allocation() {
        let h = host(8, 16, 32);
        let ok = recommend(&h, Bytes::from_gib(100)).resources;
        assert_eq!(approve(&ok, &h), Ok(Vec::new()));

        let mut r = ok.clone();
        r.vcpus = 17;
        assert!(approve(&r, &h).is_err());
        r.vcpus = 0;
        assert!(approve(&r, &h).is_err());
        let mut r = ok.clone();
        r.memory = Bytes::from_gib(29);
        assert!(approve(&r, &h).is_err());
        r.memory = Bytes::from_gib(1);
        assert!(approve(&r, &h).is_err());
        let mut r = ok.clone();
        r.memory = Bytes::from_gib(4);
        r.vcpus = 2;
        let warnings = approve(&r, &h).expect("warnings only");
        assert_eq!(warnings.len(), 2);
        assert!(
            warnings
                .iter()
                .all(|w| w.severity == IssueSeverity::Warning)
        );
        let mut r = ok.clone();
        r.system_disk = Bytes::from_gib(8);
        assert!(approve(&r, &h).is_err());
        r.system_disk = Bytes::from_gib(20);
        assert!(approve(&r, &h).is_ok());
        let mut r = ok.clone();
        r.cache_disk = Bytes::from_gib(470);
        assert!(approve(&r, &h).is_err());
        let mut h2 = h.clone();
        h2.disk_already_allocated = Bytes::from_gib(40);
        assert!(
            approve(&r, &h2).is_ok(),
            "existing disks count as available"
        );
    }

    #[test]
    fn pinning_and_hugepages() {
        let h = host(8, 8, 32);
        let mut r = recommend(&h, Bytes::ZERO).resources;
        assert_eq!(r.vcpus, 6);
        r.cpu_pinning = vec![2, 3, 4, 5, 6, 7];
        assert_eq!(
            approve(&r, &h),
            Ok(Vec::new()),
            "pinning 6 of 8 CPUs leaves 2 for the host"
        );
        r.vcpus = 4;
        r.cpu_pinning = vec![4, 5, 6, 7];
        assert!(approve(&r, &h).is_ok());
        r.cpu_pinning = vec![4, 4, 6, 7];
        assert!(approve(&r, &h).is_err());
        r.cpu_pinning = vec![4, 5, 6, 8];
        assert!(approve(&r, &h).is_err());
        r.cpu_pinning = vec![4, 5];
        assert!(approve(&r, &h).is_err());
        let mut r2 = r.clone();
        r2.vcpus = 7;
        r2.cpu_pinning = (0..7).collect();
        assert!(
            validate(&r2, &h)
                .iter()
                .any(|i| i.message.contains("unpinned"))
        );

        let mut r = recommend(&h, Bytes::ZERO).resources;
        r.vcpus = 4;
        r.hugepages = true;
        assert!(approve(&r, &h).is_err());
        let mut h3 = h.clone();
        h3.hugepages_free = Some(Bytes::from_gib(4));
        assert!(approve(&r, &h3).is_err());
        h3.hugepages_free = Some(Bytes::from_gib(64));
        assert!(approve(&r, &h3).is_ok());
    }
}
