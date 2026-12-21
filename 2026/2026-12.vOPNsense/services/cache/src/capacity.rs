//! Requirements: CACHE-002, CACHE-005, CACHE-006, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4293c1ef-c77a-4943-aeee-dd8ff1bc8c07
//!
//! Capacity planning on top of [`vop_domain::cache::compute_capacity`]
//! (design 18.1):
//!
//! * [`capacity_inputs`] assembles the domain inputs from the desired
//!   configuration and host facts, counting each commitment once;
//! * [`guest_store_sizing`] turns the cache disk into the in-guest Squid
//!   `cache_dir` size (in Squid MB) and quarantine quota, using the usable
//!   size of the guest filesystem when known;
//! * [`explain`] lists every term with the binding one marked;
//! * [`AdmissionMonitor`] is the stop/resume state machine with 5 %
//!   hysteresis;
//! * [`reclaim_watermarks`] lowers `cache_swap_low/high` for reclamation;
//! * [`plan_quarantine_reclaim`] picks quarantine items in LRU order.

use serde::{Deserialize, Serialize};
use vop_contracts::guest::{CacheAdmission, CacheAdmissionState, DiskUse};
use vop_domain::cache::{
    BindingConstraint, CapacityInputs, CapacityReport, CapacityWarning, QuarantineItem,
    QuarantineState, admission_allowed, compute_capacity, resume_threshold,
};
use vop_domain::config::{CacheCfg, TelemetryCfg};
use vop_domain::ids::QuarantineId;
use vop_domain::units::{Bytes, UtcTimestamp};

/// Temporary space budget (design 18.1: 2 GiB).
pub const TEMP_BUDGET: Bytes = Bytes::from_gib(2);
/// One Squid "MB" (`cache_dir` size unit) in bytes.
pub const SQUID_MB: u64 = 1024 * 1024;
/// Default `cache_swap_low` (Squid default).
pub const DEFAULT_SWAP_LOW: u8 = 90;
/// Default `cache_swap_high` (Squid default).
pub const DEFAULT_SWAP_HIGH: u8 = 95;
/// Lowest `cache_swap_low` reclamation tuning will render.
pub const MIN_SWAP_LOW: u8 = 50;
/// Share of the guest filesystem usable for the store (design 18.1).
pub const STORE_FS_SHARE_PCT: u64 = 90;

/// Host storage facts measured by the controller (statvfs of the runtime
/// root, qcow2 sizes, budgets). Each item is counted once by
/// [`capacity_inputs`]; callers pass actual allocated sizes when known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStorageFacts {
    /// Total usable size of the runtime root filesystem.
    pub fs_total: Bytes,
    /// Free space on it.
    pub fs_free: Bytes,
    /// VM system disk (virtual size, or allocated if larger is impossible).
    pub system_disk: Bytes,
    /// Retained OPNsense images.
    pub images: Bytes,
    /// Backups budget.
    pub backups_budget: Bytes,
    /// Fallback profiles and evidence budget.
    pub fallback_evidence_budget: Bytes,
}

/// Builds the domain capacity inputs from configuration and host facts.
pub fn capacity_inputs(
    cache: &CacheCfg,
    telemetry: &TelemetryCfg,
    host: &HostStorageFacts,
) -> CapacityInputs {
    CapacityInputs {
        host_fs_total: host.fs_total,
        host_fs_free: host.fs_free,
        reserve_override: cache.reserve_override,
        operator_ceiling: cache.ceiling,
        system_disk: host.system_disk,
        images: host.images,
        telemetry_ceiling: telemetry.ceiling,
        backups_budget: host.backups_budget,
        temp: TEMP_BUDGET,
        fallback_evidence_budget: host.fallback_evidence_budget,
        max_object: cache.max_object,
        quarantine_quota_pct: cache.quarantine_quota_pct,
    }
}

/// Computes the host-side capacity report (delegates to the domain).
pub fn plan(cache: &CacheCfg, telemetry: &TelemetryCfg, host: &HostStorageFacts) -> CapacityReport {
    compute_capacity(&capacity_inputs(cache, telemetry, host))
}

/// A new raw disk is fully preallocated. The total-based plan alone can
/// exceed what is free now when unrelated files share the volume. Credit
/// the already allocated blocks of the cache and the paid part of each
/// commitment once, leaving the admission resume threshold untouched.
pub fn limit_to_host_space(
    mut report: CapacityReport,
    cache: &CacheCfg,
    allocated: Bytes,
    paid: Bytes,
) -> CapacityReport {
    let growth = report
        .host_fs_free
        .saturating_sub(report.resume_threshold)
        .saturating_sub(report.committed.saturating_sub(paid));
    report.host_available = report.host_available.min(allocated.saturating_add(growth));
    if report.host_available >= report.cache_disk {
        return report;
    }
    report.binding = BindingConstraint::HostCapacity;
    report.cache_disk = report.host_available;
    let sizing = guest_store_sizing(report.cache_disk, None, cache.quarantine_quota_pct);
    report.quarantine_quota = sizing.quarantine_quota;
    report.squid_cache_dir = sizing.cache_dir_bytes;
    let minimum = cache
        .max_object
        .saturating_add(cache.max_object)
        .saturating_add(report.quarantine_quota);
    for (warn, reason) in [
        (
            report.cache_disk == Bytes::ZERO,
            CapacityWarning::NoCapacity,
        ),
        (
            report.cache_disk < minimum,
            CapacityWarning::BelowTwiceMaxObject,
        ),
        (
            report.squid_cache_dir < cache.max_object,
            CapacityWarning::MaxObjectExceedsStore,
        ),
    ] {
        if warn && !report.warnings.contains(&reason) {
            report.warnings.push(reason);
        }
    }
    report
}

/// Share of the system disk a store without a dedicated cache disk may use
/// (percent). The rest holds OPNsense, its logs, the signatures, the IDS
/// rules and the quarantine; a full root filesystem stops the firewall.
pub const SYSTEM_DISK_STORE_PCT: u64 = 25;

/// Largest store the guest disk holds: the dedicated `cache_disk` less its
/// reserve and the quarantine quota, or a share of the `system_disk` when
/// there is none (zero).
pub fn guest_disk_limit(cache: &CacheCfg, cache_disk: Bytes, system_disk: Bytes) -> Bytes {
    if cache_disk == Bytes::ZERO {
        system_disk.percent(SYSTEM_DISK_STORE_PCT)
    } else {
        guest_store_sizing(cache_disk, None, cache.quarantine_quota_pct).cache_dir_bytes
    }
}

/// A statvfs sample for the cache path also succeeds when its mount is
/// missing. The current guest protocol reports totals and usage, not device
/// IDs. Equal totals are ambiguous, so never grant extra space from them.
pub fn dedicated_filesystem(disks: &[DiskUse]) -> Option<Bytes> {
    let total = |mount: &str| {
        let mut matches = disks.iter().filter(|d| d.mount == mount);
        let d = matches.next()?;
        (matches.next().is_none() && d.total > Bytes::ZERO && d.used <= d.total).then_some(d.total)
    };
    let root = total("/")?;
    let store = total(crate::squid_cache_conf::CACHE_MOUNT)?;
    (root != store).then_some(store)
}

/// Clamp to the running guest as well as the proposed disk. During a disk
/// change the VM can still be using the old store until its next start.
pub fn mounted_store_limit(
    cache: &CacheCfg,
    cache_disk: Bytes,
    system_disk: Bytes,
    dedicated: Option<Bytes>,
) -> Bytes {
    let system_limit = system_disk.percent(SYSTEM_DISK_STORE_PCT);
    if cache_disk == Bytes::ZERO {
        return system_limit;
    }
    let granted =
        guest_store_sizing(cache_disk, dedicated, cache.quarantine_quota_pct).cache_dir_bytes;
    if dedicated.is_some() {
        granted
    } else {
        granted.min(system_limit)
    }
}

/// Limits the store of `report`, which the host capacity allows, to the
/// guest disk currently available ([`mounted_store_limit`]).
pub fn limit_to_guest_disk(
    mut report: CapacityReport,
    cache: &CacheCfg,
    cache_disk: Bytes,
    system_disk: Bytes,
    dedicated: Option<Bytes>,
) -> CapacityReport {
    let limit = mounted_store_limit(cache, cache_disk, system_disk, dedicated);
    report.squid_cache_dir = report.squid_cache_dir.min(limit);
    let w = CapacityWarning::MaxObjectExceedsStore;
    if cache.max_object > report.squid_cache_dir && !report.warnings.contains(&w) {
        report.warnings.push(w);
    }
    report
}

/// In-guest store sizing (design 18.1 "inside guest").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestStoreSizing {
    /// Size basis used: the guest filesystem's usable size, or the cache
    /// disk when the guest has not reported it yet.
    pub basis: Bytes,
    /// Whether `basis` is the measured guest filesystem size.
    pub measured: bool,
    /// Quarantine quota (percent of the cache disk).
    pub quarantine_quota: Bytes,
    /// `cache_dir` size in bytes (`basis × 0.90 − quarantine_quota`).
    pub cache_dir_bytes: Bytes,
    /// `cache_dir` size in Squid MB (rounded down).
    pub cache_dir_mb: u64,
}

/// `cache_dir = fs_usable × 0.90 − quarantine_quota`, quarantine quota =
/// `pct` of the cache disk. Without a measured guest filesystem the cache
/// disk itself is the basis (same formula as the domain report).
pub fn guest_store_sizing(
    cache_disk: Bytes,
    guest_fs_usable: Option<Bytes>,
    quarantine_quota_pct: u8,
) -> GuestStoreSizing {
    let quarantine_quota = cache_disk.percent(u64::from(quarantine_quota_pct.min(100)));
    let (basis, measured) = match guest_fs_usable {
        Some(u) => (u.min(cache_disk), true),
        None => (cache_disk, false),
    };
    let cache_dir_bytes = basis
        .percent(STORE_FS_SHARE_PCT)
        .saturating_sub(quarantine_quota);
    GuestStoreSizing {
        basis,
        measured,
        quarantine_quota,
        cache_dir_bytes,
        cache_dir_mb: cache_dir_bytes.get() / SQUID_MB,
    }
}

/// One term of the capacity minimum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityTerm {
    /// Stable identifier (`operator_ceiling`, `host_capacity`, `guest_filesystem`).
    pub id: String,
    /// Value of the term.
    pub value: Bytes,
    /// True for the term that limits the allocation.
    pub binding: bool,
    /// Human explanation with exact byte values.
    pub detail: String,
}

/// Binding-constraint explanation shown in the GUI (CACHE-005).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityExplanation {
    /// The terms.
    pub terms: Vec<CapacityTerm>,
    /// One-line summary naming the binding term.
    pub summary: String,
}

/// Explains which term binds the cache allocation. The guest filesystem
/// term is included when measured and it limits the store below the
/// host-side estimate.
pub fn explain(
    report: &CapacityReport,
    ceiling: Option<Bytes>,
    sizing: &GuestStoreSizing,
) -> CapacityExplanation {
    let mut terms = Vec::new();
    let guest_binds = sizing.measured && sizing.basis < report.cache_disk;
    if let Some(c) = ceiling {
        terms.push(CapacityTerm {
            id: "operator_ceiling".to_owned(),
            value: c,
            binding: report.binding == BindingConstraint::OperatorCeiling && !guest_binds,
            detail: format!("operator cache ceiling {}", c.exact()),
        });
    }
    terms.push(CapacityTerm {
        id: "host_capacity".to_owned(),
        value: report.host_available,
        binding: report.binding == BindingConstraint::HostCapacity && !guest_binds,
        detail: format!(
            "host filesystem after reserve {} and commitments {}: {}",
            report.reserve.exact(),
            report.committed.exact(),
            report.host_available.exact()
        ),
    });
    if sizing.measured {
        terms.push(CapacityTerm {
            id: "guest_filesystem".to_owned(),
            value: sizing.basis,
            binding: guest_binds,
            detail: format!("usable guest cache filesystem {}", sizing.basis.exact()),
        });
    }
    let summary = match terms.iter().find(|t| t.binding) {
        Some(t) => format!("cache allocation limited by {}", t.detail),
        None => "cache allocation unconstrained".to_owned(),
    };
    CapacityExplanation { terms, summary }
}

/// An admission transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionTransition {
    /// Free space fell below the reserve: stop admission (alarm).
    Stopped,
    /// Free space reached reserve + 5 %: resume admission.
    Resumed,
}

/// Result of one free-space observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionDecision {
    /// Admission allowed after this observation.
    pub allowed: bool,
    /// Transition, if the state changed.
    pub transition: Option<AdmissionTransition>,
    /// Bytes to free to reach the resume threshold (zero when allowed).
    pub reclaim_needed: Bytes,
    /// Resume threshold.
    pub resume_threshold: Bytes,
}

impl AdmissionDecision {
    /// The contract state answered by the `vop_admission` helper.
    pub fn state(&self) -> CacheAdmissionState {
        if self.allowed {
            CacheAdmissionState::Allow
        } else {
            CacheAdmissionState::Stop
        }
    }

    /// The `POST /v1/cache/admission` body to push for this observation:
    /// `Some` on a transition, `None` when nothing changed. (On controller
    /// start the caller pushes [`AdmissionDecision::push_body`] once
    /// regardless.)
    pub fn transition_push(&self, at: UtcTimestamp) -> Option<CacheAdmission> {
        self.transition.map(|_| self.push_body(at))
    }

    /// The `POST /v1/cache/admission` body for the current state.
    pub fn push_body(&self, at: UtcTimestamp) -> CacheAdmission {
        CacheAdmission {
            state: self.state(),
            since: at,
        }
    }
}

/// Stop/resume state machine for cache admission (design 18.1, checked
/// every 60 s by the controller; the result is pushed to the guest
/// aclhelper that answers `vop_admission`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionMonitor {
    allowed: bool,
}

impl Default for AdmissionMonitor {
    fn default() -> Self {
        AdmissionMonitor { allowed: true }
    }
}

impl AdmissionMonitor {
    /// Starts in the given state (persisted across controller restarts).
    pub fn new(allowed: bool) -> Self {
        AdmissionMonitor { allowed }
    }

    /// Current state.
    pub fn allowed(&self) -> bool {
        self.allowed
    }

    /// Observes host free space against the reserve.
    pub fn observe(&mut self, host_fs_free: Bytes, reserve: Bytes) -> AdmissionDecision {
        let before = self.allowed;
        self.allowed = admission_allowed(before, host_fs_free, reserve);
        let transition = match (before, self.allowed) {
            (true, false) => Some(AdmissionTransition::Stopped),
            (false, true) => Some(AdmissionTransition::Resumed),
            _ => None,
        };
        let threshold = resume_threshold(reserve);
        AdmissionDecision {
            allowed: self.allowed,
            transition,
            reclaim_needed: if self.allowed {
                Bytes::ZERO
            } else {
                threshold.saturating_sub(host_fs_free)
            },
            resume_threshold: threshold,
        }
    }
}

/// `cache_swap_low` / `cache_swap_high` percentages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapWatermarks {
    /// `cache_swap_low`.
    pub low: u8,
    /// `cache_swap_high`.
    pub high: u8,
}

impl Default for SwapWatermarks {
    fn default() -> Self {
        SwapWatermarks {
            low: DEFAULT_SWAP_LOW,
            high: DEFAULT_SWAP_HIGH,
        }
    }
}

/// Watermarks for a reclaim need, with what they can actually achieve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimWatermarks {
    /// Watermarks to render.
    pub watermarks: SwapWatermarks,
    /// Bytes Squid's replacement frees with these watermarks (usage down
    /// to `cache_swap_low`); may exceed the need.
    pub achievable: Bytes,
    /// Part of the need the watermarks cannot free (clamped at
    /// [`MIN_SWAP_LOW`], or not enough in the store): the caller reclaims
    /// it elsewhere (quarantine, [`plan_quarantine_reclaim`]) or raises the
    /// CACHE-005 condition.
    pub shortfall: Bytes,
}

impl ReclaimWatermarks {
    /// True when the low watermark was clamped or the store cannot supply
    /// the need: watermark tuning alone is insufficient.
    pub fn clamped(&self) -> bool {
        self.shortfall > Bytes::ZERO
    }
}

/// Watermarks that make Squid's LRU replacement shrink the store by
/// `reclaim` bytes: the target usage `used − reclaim` becomes the low
/// watermark (clamped to `[MIN_SWAP_LOW, 90]`), high = low + 5. Without a
/// reclaim need the Squid defaults are returned. The result reports the
/// achievable reclaim and any shortfall.
pub fn reclaim_watermarks(cache_dir: Bytes, used: Bytes, reclaim: Bytes) -> ReclaimWatermarks {
    if reclaim == Bytes::ZERO || cache_dir == Bytes::ZERO {
        return ReclaimWatermarks {
            watermarks: SwapWatermarks::default(),
            achievable: Bytes::ZERO,
            shortfall: reclaim,
        };
    }
    let target = used.saturating_sub(reclaim);
    let pct = u128::from(target.get()) * 100 / u128::from(cache_dir.get());
    let low = u8::try_from(pct.min(u128::from(DEFAULT_SWAP_LOW)))
        .unwrap_or(DEFAULT_SWAP_LOW)
        .max(MIN_SWAP_LOW);
    let low_bytes =
        u64::try_from(u128::from(cache_dir.get()) * u128::from(low) / 100).unwrap_or(u64::MAX);
    let achievable = used.saturating_sub(Bytes(low_bytes));
    ReclaimWatermarks {
        watermarks: SwapWatermarks {
            low,
            high: (low + 5).min(DEFAULT_SWAP_HIGH),
        },
        achievable,
        shortfall: reclaim.saturating_sub(achievable),
    }
}

/// Quarantine items to delete, oldest use first (LRU by last reinspection
/// or storage time), until `needed` bytes are freed. Items being
/// reinspected are never selected (active work is protected).
pub fn plan_quarantine_reclaim(
    items: &[QuarantineItem],
    needed: Bytes,
) -> (Vec<QuarantineId>, Bytes) {
    let mut candidates: Vec<&QuarantineItem> = items
        .iter()
        .filter(|i| {
            !matches!(
                i.state,
                QuarantineState::Reinspecting | QuarantineState::MalwareDeleted
            )
        })
        .collect();
    candidates.sort_by_key(|i| {
        (
            i.last_reinspect_at.unwrap_or(i.stored_at).max(i.stored_at),
            i.stored_at,
        )
    });
    let mut freed = Bytes::ZERO;
    let mut out = Vec::new();
    for i in candidates {
        if freed >= needed {
            break;
        }
        freed = freed.saturating_add(i.size);
        out.push(i.id);
    }
    (out, freed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::cache::QuarantineReason;
    use vop_domain::config::MIN_HOST_RESERVE;

    #[test]
    fn the_store_fits_the_guest_disk() {
        let cache = CacheCfg::default();
        let telemetry = TelemetryCfg::default();
        let big = || plan(&cache, &telemetry, &host(4096, 4000));
        let system = Bytes::from_gib(40);
        assert!(big().squid_cache_dir > Bytes::from_gib(1000));
        // No cache disk: a quarter of the system disk.
        let r = limit_to_guest_disk(big(), &cache, Bytes::ZERO, system, None);
        assert_eq!(r.squid_cache_dir, Bytes::from_gib(10));
        assert_eq!(
            r.warnings
                .iter()
                .filter(|w| **w == CapacityWarning::MaxObjectExceedsStore)
                .count(),
            1
        );
        // A cache disk: 90 % less the quarantine quota (10 %).
        let disk = Bytes::from_gib(100);
        let r = limit_to_guest_disk(big(), &cache, disk, system, Some(disk));
        assert_eq!(r.squid_cache_dir, Bytes::from_gib(80));
        assert!(!r.warnings.contains(&CapacityWarning::MaxObjectExceedsStore));
        // The host capacity still limits it.
        let small = plan(&cache, &telemetry, &host(200, 190));
        let allowed = small.squid_cache_dir;
        let large = Bytes::from_gib(4000);
        let r = limit_to_guest_disk(small, &cache, large, system, Some(large));
        assert_eq!(r.squid_cache_dir, allowed);
    }

    #[test]
    fn mounting_a_dedicated_disk_requires_distinct_valid_measurements() {
        let root = DiskUse {
            mount: "/".into(),
            total: Bytes::from_gib(40),
            used: Bytes::from_gib(5),
        };
        let mut store = DiskUse {
            mount: crate::squid_cache_conf::CACHE_MOUNT.into(),
            ..root.clone()
        };
        assert_eq!(dedicated_filesystem(&[]), None);
        assert_eq!(dedicated_filesystem(std::slice::from_ref(&store)), None);
        // The cache directory exists on the root volume before mounting.
        assert_eq!(dedicated_filesystem(&[root.clone(), store.clone()]), None);
        store.total = Bytes::from_gib(96);
        assert_eq!(
            dedicated_filesystem(&[store.clone(), root.clone()]),
            Some(store.total)
        );
        assert_eq!(
            dedicated_filesystem(&[root.clone(), store.clone(), store.clone()]),
            None
        );
        store.used = Bytes::from_gib(97);
        assert_eq!(dedicated_filesystem(&[root, store]), None);
    }

    #[test]
    fn a_requested_cache_disk_does_not_enlarge_the_store_until_mounted() {
        let cfg = CacheCfg::default();
        let disk = Bytes::from_gib(100);
        let system = Bytes::from_gib(40);
        let grant = |raw, mounted| mounted_store_limit(&cfg, raw, system, mounted);
        assert_eq!(grant(disk, None), Bytes::from_gib(10));
        assert_eq!(grant(Bytes::from_gib(5), None), Bytes::from_gib(4));
        let usable = Bytes::from_gib(96);
        let actual = usable.percent(90).saturating_sub(disk.percent(10));
        assert_eq!(grant(disk, Some(usable)), actual);
        assert_eq!(grant(Bytes::ZERO, Some(usable)), Bytes::from_gib(10));
        // Once allocated the raw disk itself takes up host space. Lower
        // free space gates admission, without shrinking the mounted store.
        for free in [0, 60, 600] {
            let r = plan(&cfg, &TelemetryCfg::default(), &host(1000, free));
            assert_eq!(
                limit_to_guest_disk(r, &cfg, disk, system, Some(usable)).squid_cache_dir,
                actual
            );
        }
    }
    fn host(total_gib: u64, free_gib: u64) -> HostStorageFacts {
        HostStorageFacts {
            fs_total: Bytes::from_gib(total_gib),
            fs_free: Bytes::from_gib(free_gib),
            system_disk: Bytes::from_gib(40),
            images: Bytes::from_gib(4),
            backups_budget: Bytes::from_gib(10),
            fallback_evidence_budget: Bytes::from_gib(4),
        }
    }

    #[test]
    fn inputs_count_each_commitment_once() {
        let r = plan(
            &CacheCfg::default(),
            &TelemetryCfg::default(),
            &host(1000, 600),
        );
        // 40 + 4 + 20 (telemetry) + 10 + 2 (temp) + 4 = 80 GiB.
        assert_eq!(r.committed, Bytes::from_gib(80));
        assert_eq!(r.reserve, Bytes::from_gib(100));
        assert_eq!(r.cache_disk, Bytes::from_gib(820));
        let i = capacity_inputs(
            &CacheCfg::default(),
            &TelemetryCfg::default(),
            &host(1000, 600),
        );
        assert_eq!(i.temp, TEMP_BUDGET);
        assert_eq!(i.max_object.get(), 34_359_738_368);
    }

    #[test]
    fn live_space_reserves_unpaid_commitments_and_credits_the_existing_raw_disk() {
        let cache = CacheCfg::default();
        let grant = |free, disk, paid| {
            limit_to_host_space(
                plan(&cache, &TelemetryCfg::default(), &host(1000, free)),
                &cache,
                Bytes::from_gib(disk),
                Bytes::from_gib(paid),
            )
        };
        // 105 GiB to resume, 80 GiB committed of which 20 is paid.
        let r = grant(265, 0, 20);
        assert_eq!(r.cache_disk, Bytes::from_gib(100));
        assert_eq!(r.quarantine_quota, Bytes::from_gib(10));
        assert_eq!(r.squid_cache_dir, Bytes::from_gib(80));
        assert_eq!(grant(165, 100, 20).cache_disk, r.cache_disk);
        assert_eq!(grant(0, 100, 20).cache_disk, r.cache_disk);
        assert_eq!(grant(265, 0, 0).cache_disk, Bytes::from_gib(80));
        assert_eq!(grant(165, 0, 20).cache_disk, Bytes::ZERO);
        assert!(
            grant(160, 0, 20)
                .warnings
                .contains(&CapacityWarning::NoCapacity)
        );
        assert_eq!(grant(1000, 0, 80).cache_disk, Bytes::from_gib(820));
        let capped = CacheCfg {
            ceiling: Some(Bytes::from_gib(70)),
            ..cache
        };
        let r = limit_to_host_space(
            plan(&capped, &TelemetryCfg::default(), &host(1000, 265)),
            &capped,
            Bytes::ZERO,
            Bytes::ZERO,
        );
        assert_eq!(r.cache_disk, Bytes::from_gib(70));
        assert_eq!(r.host_available, Bytes::from_gib(80));
    }

    #[test]
    fn small_host_uses_20gib_floor() {
        let r = plan(
            &CacheCfg::default(),
            &TelemetryCfg::default(),
            &host(150, 100),
        );
        assert_eq!(r.reserve, MIN_HOST_RESERVE);
        assert_eq!(r.cache_disk, Bytes::from_gib(150 - 20 - 80));
        assert!(r.warnings.contains(&CapacityWarning::BelowTwiceMaxObject));
    }

    #[test]
    fn guest_sizing() {
        let disk = Bytes::from_gib(100);
        let s = guest_store_sizing(disk, None, 10);
        assert!(!s.measured);
        assert_eq!(s.quarantine_quota, Bytes::from_gib(10));
        assert_eq!(s.cache_dir_bytes, Bytes::from_gib(80));
        assert_eq!(s.cache_dir_mb, 80 * 1024);
        // UFS overhead: usable 96 GiB → 86.4 − 10 GiB.
        let m = guest_store_sizing(disk, Some(Bytes::from_gib(96)), 10);
        assert!(m.measured);
        assert_eq!(
            m.cache_dir_bytes,
            Bytes::from_gib(96)
                .percent(90)
                .saturating_sub(Bytes::from_gib(10))
        );
        // Usable larger than the disk is capped at the disk.
        assert_eq!(
            guest_store_sizing(disk, Some(Bytes::from_gib(200)), 10).basis,
            disk
        );
        // Quota over 100 % clamps; nothing left for the store.
        assert_eq!(guest_store_sizing(disk, None, 250).cache_dir_mb, 0);
    }

    #[test]
    fn explanations() {
        let mut cfg = CacheCfg::default();
        let tel = TelemetryCfg::default();
        let r = plan(&cfg, &tel, &host(1000, 600));
        let s = guest_store_sizing(r.cache_disk, None, 10);
        let e = explain(&r, None, &s);
        assert_eq!(e.terms.len(), 1);
        assert!(e.terms[0].binding);
        assert!(e.summary.contains("host filesystem"), "{}", e.summary);
        assert!(e.summary.contains("880,468,295,680 bytes"), "{}", e.summary);

        cfg.ceiling = Some(Bytes::from_gib(100));
        let r = plan(&cfg, &tel, &host(1000, 600));
        let s = guest_store_sizing(r.cache_disk, Some(Bytes::from_gib(95)), 10);
        let e = explain(&r, cfg.ceiling, &s);
        assert_eq!(e.terms.len(), 3);
        let binding: Vec<_> = e
            .terms
            .iter()
            .filter(|t| t.binding)
            .map(|t| t.id.as_str())
            .collect();
        assert_eq!(binding, vec!["guest_filesystem"]);

        let s = guest_store_sizing(r.cache_disk, Some(Bytes::from_gib(100)), 10);
        let e = explain(&r, cfg.ceiling, &s);
        let binding: Vec<_> = e
            .terms
            .iter()
            .filter(|t| t.binding)
            .map(|t| t.id.as_str())
            .collect();
        assert_eq!(binding, vec!["operator_ceiling"]);
        assert!(
            e.summary
                .starts_with("cache allocation limited by operator cache ceiling")
        );

        // No binding term can only happen with a contradictory report.
        let mut odd = r.clone();
        odd.binding = BindingConstraint::OperatorCeiling;
        let e = explain(&odd, None, &guest_store_sizing(r.cache_disk, None, 10));
        assert_eq!(e.summary, "cache allocation unconstrained");
    }

    #[test]
    fn admission_hysteresis_transitions() {
        let reserve = Bytes::from_gib(100);
        let mut m = AdmissionMonitor::default();
        assert!(m.allowed());
        let d = m.observe(Bytes::from_gib(150), reserve);
        assert_eq!((d.allowed, d.transition), (true, None));
        assert_eq!(d.reclaim_needed, Bytes::ZERO);
        let d = m.observe(Bytes::from_gib(99), reserve);
        assert_eq!(
            (d.allowed, d.transition),
            (false, Some(AdmissionTransition::Stopped))
        );
        assert_eq!(d.reclaim_needed, Bytes::from_gib(6));
        assert_eq!(d.resume_threshold, Bytes::from_gib(105));
        // Back above the reserve but inside the 5 % band: still stopped.
        let d = m.observe(Bytes::from_gib(103), reserve);
        assert_eq!((d.allowed, d.transition), (false, None));
        assert_eq!(d.transition_push(UtcTimestamp(5)), None);
        assert_eq!(
            d.push_body(UtcTimestamp(5)),
            CacheAdmission {
                state: CacheAdmissionState::Stop,
                since: UtcTimestamp(5)
            }
        );
        let d = m.observe(Bytes::from_gib(105), reserve);
        assert_eq!(
            (d.allowed, d.transition),
            (true, Some(AdmissionTransition::Resumed))
        );
        assert_eq!(
            d.transition_push(UtcTimestamp(6)),
            Some(CacheAdmission {
                state: CacheAdmissionState::Allow,
                since: UtcTimestamp(6)
            })
        );
        assert!(!AdmissionMonitor::new(false).allowed());
    }

    #[test]
    fn watermarks() {
        let none = reclaim_watermarks(Bytes::from_gib(100), Bytes::from_gib(90), Bytes::ZERO);
        assert_eq!(none.watermarks, SwapWatermarks::default());
        assert!(!none.clamped());
        let zero = reclaim_watermarks(Bytes::ZERO, Bytes::ZERO, Bytes(5));
        assert_eq!(
            (zero.watermarks, zero.achievable, zero.shortfall),
            (SwapWatermarks::default(), Bytes::ZERO, Bytes(5))
        );
        assert!(zero.clamped());
        let w = reclaim_watermarks(
            Bytes::from_gib(100),
            Bytes::from_gib(90),
            Bytes::from_gib(20),
        );
        assert_eq!(w.watermarks, SwapWatermarks { low: 70, high: 75 });
        assert_eq!(
            (w.achievable, w.shortfall),
            (Bytes::from_gib(20), Bytes::ZERO)
        );
        assert!(!w.clamped());
        // Clamped at 50 %: only 40 GiB of the 80 GiB need is achievable.
        let w = reclaim_watermarks(
            Bytes::from_gib(100),
            Bytes::from_gib(90),
            Bytes::from_gib(80),
        );
        assert_eq!(
            w.watermarks,
            SwapWatermarks {
                low: MIN_SWAP_LOW,
                high: 55
            }
        );
        assert_eq!(
            (w.achievable, w.shortfall),
            (Bytes::from_gib(40), Bytes::from_gib(40))
        );
        assert!(w.clamped());
        // Store holds less than the need.
        let w = reclaim_watermarks(
            Bytes::from_gib(100),
            Bytes::from_gib(10),
            Bytes::from_gib(30),
        );
        assert_eq!(
            (w.achievable, w.shortfall),
            (Bytes::ZERO, Bytes::from_gib(30))
        );
        // Small need on a full store keeps the defaults' ceiling and
        // over-achieves (usage drops to 90 %).
        let w = reclaim_watermarks(
            Bytes::from_gib(100),
            Bytes::from_gib(99),
            Bytes::from_gib(1),
        );
        assert_eq!(w.watermarks, SwapWatermarks { low: 90, high: 95 });
        assert_eq!(
            (w.achievable, w.shortfall),
            (Bytes::from_gib(9), Bytes::ZERO)
        );
    }

    fn q(id_n: i64, size: u64, state: QuarantineState, reinspect: Option<i64>) -> QuarantineItem {
        QuarantineItem {
            id: QuarantineId::new(),
            key_hash: format!("k{id_n}"),
            sanitized_url: "https://x/f".into(),
            origin_host: "x".into(),
            size: Bytes(size),
            declared_length: None,
            stored_at: UtcTimestamp(id_n),
            reason: QuarantineReason::KnownOversize,
            state,
            last_reinspect_at: reinspect.map(UtcTimestamp),
            last_outcome: None,
        }
    }

    #[test]
    fn quarantine_reclaim_is_lru_and_protects_active() {
        let items = vec![
            q(10, 100, QuarantineState::Quarantined, Some(50)),
            q(20, 100, QuarantineState::Quarantined, None),
            q(5, 100, QuarantineState::Reinspecting, None),
            q(30, 100, QuarantineState::CleanVerified, None),
        ];
        let (ids, freed) = plan_quarantine_reclaim(&items, Bytes(150));
        assert_eq!(ids, vec![items[1].id, items[3].id]);
        assert_eq!(freed, Bytes(200));
        let (ids, _) = plan_quarantine_reclaim(&items, Bytes(10_000));
        assert_eq!(ids.len(), 3);
        assert!(!ids.contains(&items[2].id));
        let (ids, freed) = plan_quarantine_reclaim(&items, Bytes::ZERO);
        assert!(ids.is_empty());
        assert_eq!(freed, Bytes::ZERO);
    }
}
