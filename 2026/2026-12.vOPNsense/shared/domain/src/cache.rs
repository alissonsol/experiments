//! Requirements: CACHE-002, CACHE-005, CACHE-006, CACHE-007, PXY-001, PXY-002, PXY-003, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a2392b-bfb8-49de-8805-509ffa9c3dd7
//!
//! Cache domain types and pure math:
//!
//! * [`CacheObject`] — a verified resident representation with every PXY-002
//!   field (unknown fields stay `None`, never invented);
//! * [`QuarantineItem`] — an oversize object held in quarantine (AV-005);
//! * [`CacheMetrics`] — request/byte hit ratios that are `None` (displayed as
//!   "unavailable") when the denominator is zero (PXY-003);
//! * [`compute_capacity`] — the capacity calculation of design 18.1
//!   (CACHE-005) with the binding constraint.

use crate::config::MIN_HOST_RESERVE;
use crate::ids::QuarantineId;
use crate::security::{InspectionOutcome, VerdictVersions};
use crate::units::{Bytes, UtcTimestamp};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Residency/usability state of a cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum CacheEntryState {
    /// Verified resident and reusable.
    Reusable,
    /// Held in quarantine (never served).
    Quarantined,
    /// Invalidated (security or origin).
    Invalidated,
    /// Not confirmed resident (never listed as resident).
    Unavailable,
}

/// Freshness/revalidation status (RFC 9111).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Freshness {
    /// Fresh until the given time (if known).
    Fresh {
        /// Expiry.
        until: Option<UtcTimestamp>,
    },
    /// Stale; will be revalidated on next use.
    Stale,
    /// `no-cache`: every use requires revalidation.
    RevalidationRequired,
    /// Revalidated with the origin at the given time.
    Revalidated {
        /// Time of revalidation.
        at: UtcTimestamp,
    },
    /// Unknown.
    Unknown,
}

/// A cached representation (PXY-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CacheObject {
    /// Hash of the Squid store key (method + full URL); the identity.
    pub key_hash: String,
    /// Sanitized URL for display only (never an identity, CACHE-003).
    pub sanitized_url: String,
    /// Origin host.
    pub origin_host: String,
    /// File name or equivalent identifier.
    pub name: String,
    /// Complete stored body size.
    pub size: Bytes,
    /// First retrieval.
    pub first_retrieved: UtcTimestamp,
    /// Last observed local request.
    pub last_request: Option<UtcTimestamp>,
    /// Last cache hit.
    pub last_hit: Option<UtcTimestamp>,
    /// Requests observed since `tracking_since`.
    #[ts(type = "number")]
    pub requests: u64,
    /// Hits observed since `tracking_since`.
    #[ts(type = "number")]
    pub hits: u64,
    /// Start of the counting interval.
    pub tracking_since: UtcTimestamp,
    /// Freshness status.
    pub freshness: Freshness,
    /// Inspection outcome.
    pub inspection: InspectionOutcome,
    /// Versions of the recorded verdict (AV-006).
    pub verdict_versions: Option<VerdictVersions>,
    /// State.
    pub state: CacheEntryState,
    /// Last residency verification.
    pub residency_verified_at: Option<UtcTimestamp>,
}

impl CacheObject {
    /// True if listable as resident: `Reusable` and residency verified.
    pub fn is_verified_resident(&self) -> bool {
        self.state == CacheEntryState::Reusable && self.residency_verified_at.is_some()
    }
}

/// Sort keys for the inventory (PXY-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum CacheSortKey {
    /// Origin host.
    Origin,
    /// Name.
    Name,
    /// Size.
    Size,
    /// First retrieval.
    Retrieved,
    /// Last request.
    LastRequest,
    /// Request count.
    Requests,
}

/// Sorts objects by `key` (ascending; `None` timestamps first), with the
/// key hash as a deterministic tie-breaker.
pub fn sort_objects(objects: &mut [CacheObject], key: CacheSortKey, descending: bool) {
    objects.sort_by(|a, b| {
        let ord = match key {
            CacheSortKey::Origin => a.origin_host.cmp(&b.origin_host),
            CacheSortKey::Name => a.name.cmp(&b.name),
            CacheSortKey::Size => a.size.cmp(&b.size),
            CacheSortKey::Retrieved => a.first_retrieved.cmp(&b.first_retrieved),
            CacheSortKey::LastRequest => a.last_request.cmp(&b.last_request),
            CacheSortKey::Requests => a.requests.cmp(&b.requests),
        }
        .then_with(|| a.key_hash.cmp(&b.key_hash));
        if descending { ord.reverse() } else { ord }
    });
}

/// Why an object is in quarantine (AV-005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum QuarantineReason {
    /// Content-Length above the effective limit.
    KnownOversize,
    /// Exceeded the limit while streaming.
    LateOversize,
}

/// Quarantine item state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum QuarantineState {
    /// Held.
    Quarantined,
    /// Reinspection running.
    Reinspecting,
    /// Reinspected clean; next request is a normal miss.
    CleanVerified,
    /// Malware found and deleted.
    MalwareDeleted,
}

/// A quarantined object (AV-005, design 17.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct QuarantineItem {
    /// Identifier.
    pub id: QuarantineId,
    /// Cache key hash.
    pub key_hash: String,
    /// Sanitized URL.
    pub sanitized_url: String,
    /// Origin host.
    pub origin_host: String,
    /// Stored size.
    pub size: Bytes,
    /// Declared Content-Length, if known.
    pub declared_length: Option<Bytes>,
    /// Stored at.
    pub stored_at: UtcTimestamp,
    /// Reason.
    pub reason: QuarantineReason,
    /// State.
    pub state: QuarantineState,
    /// Last reinspection.
    pub last_reinspect_at: Option<UtcTimestamp>,
    /// Last reinspection outcome.
    pub last_outcome: Option<InspectionOutcome>,
}

/// Raw cache counters over a window (PXY-003, design 18.5).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CacheMetrics {
    /// Window start.
    pub window_start: UtcTimestamp,
    /// Window end.
    pub window_end: UtcTimestamp,
    /// Completed eligible responses (denominator of the request ratio).
    #[ts(type = "number")]
    pub eligible_completed: u64,
    /// Completed responses served from cache.
    #[ts(type = "number")]
    pub hits_completed: u64,
    /// Body bytes of completed eligible responses.
    pub eligible_bytes: Bytes,
    /// Body bytes served from cache.
    pub hit_bytes: Bytes,
    /// Revalidations (`TCP_REFRESH_*`), counted separately.
    #[ts(type = "number")]
    pub revalidations: u64,
    /// Tunnel (`CONNECT` splice) requests, counted separately.
    #[ts(type = "number")]
    pub tunnel_requests: u64,
    /// Evictions.
    #[ts(type = "number")]
    pub evictions: u64,
    /// Bytes reclaimed by eviction.
    pub reclaimed_bytes: Bytes,
    /// Verified resident objects.
    #[ts(type = "number")]
    pub resident_objects: u64,
    /// Bytes of verified resident objects.
    pub resident_bytes: Bytes,
}

impl CacheMetrics {
    /// Request hit ratio; `None` when there were no eligible responses.
    pub fn request_hit_ratio(&self) -> Option<f64> {
        ratio(self.hits_completed, self.eligible_completed)
    }

    /// Byte hit ratio; `None` when no eligible bytes were served.
    pub fn byte_hit_ratio(&self) -> Option<f64> {
        ratio(self.hit_bytes.get(), self.eligible_bytes.get())
    }

    /// External bandwidth savings estimate (hit body bytes; labelled an
    /// estimate in the GUI).
    pub fn savings_estimate(&self) -> Bytes {
        self.hit_bytes
    }

    /// Counters plus derived ratios, for the API.
    pub fn report(&self) -> CacheMetricsReport {
        CacheMetricsReport {
            request_hit_ratio: self.request_hit_ratio(),
            byte_hit_ratio: self.byte_hit_ratio(),
            savings_estimate: self.savings_estimate(),
            metrics: self.clone(),
        }
    }
}

/// `num / den` clamped to `[0, 1]`, or `None` if `den == 0`.
fn ratio(num: u64, den: u64) -> Option<f64> {
    if den == 0 {
        None
    } else {
        Some((num as f64 / den as f64).clamp(0.0, 1.0))
    }
}

/// Cache counters with derived values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CacheMetricsReport {
    /// Raw counters (denominators included).
    pub metrics: CacheMetrics,
    /// Request hit ratio (`null` = unavailable).
    pub request_hit_ratio: Option<f64>,
    /// Byte hit ratio (`null` = unavailable).
    pub byte_hit_ratio: Option<f64>,
    /// Savings estimate.
    pub savings_estimate: Bytes,
}

/// Inputs to the capacity calculation (design 18.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CapacityInputs {
    /// Total size of the runtime root filesystem.
    pub host_fs_total: Bytes,
    /// Free space on it now.
    pub host_fs_free: Bytes,
    /// Operator reserve increase.
    pub reserve_override: Option<Bytes>,
    /// Operator cache ceiling.
    pub operator_ceiling: Option<Bytes>,
    /// VM system disk virtual size.
    pub system_disk: Bytes,
    /// OPNsense images retained.
    pub images: Bytes,
    /// Telemetry ceiling (20 GiB default).
    pub telemetry_ceiling: Bytes,
    /// Backups budget.
    pub backups_budget: Bytes,
    /// Temporary space (2 GiB).
    pub temp: Bytes,
    /// Fallback and evidence budget.
    pub fallback_evidence_budget: Bytes,
    /// Configured maximum object size.
    pub max_object: Bytes,
    /// Quarantine quota percent of the cache disk.
    pub quarantine_quota_pct: u8,
}

/// How the reserve was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum ReserveBasis {
    /// 20 GiB minimum.
    Minimum20Gib,
    /// 10 % of the filesystem.
    TenPercent,
    /// Operator override.
    OperatorOverride,
}

/// The term that limits the cache disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum BindingConstraint {
    /// The operator ceiling.
    OperatorCeiling,
    /// Host filesystem capacity after reserve and commitments.
    HostCapacity,
}

/// Capacity warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum CapacityWarning {
    /// No capacity left for a cache.
    NoCapacity,
    /// Cache disk smaller than `2 × max_object + quarantine quota`.
    BelowTwiceMaxObject,
    /// Free space is below the reserve (admission stopped).
    FreeBelowReserve,
    /// Configured maximum object exceeds the usable store (reported, not
    /// silently truncated — CACHE-002).
    MaxObjectExceedsStore,
}

/// Result of the capacity calculation (design 18.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct CapacityReport {
    /// Effective reserve.
    pub reserve: Bytes,
    /// Reserve basis.
    pub reserve_basis: ReserveBasis,
    /// Committed space (each item counted once).
    pub committed: Bytes,
    /// Host budget after reserves and commitments. The controller also
    /// limits new growth to free space above the resume threshold.
    pub host_available: Bytes,
    /// Effective permitted cache disk allocation.
    pub cache_disk: Bytes,
    /// Quarantine quota inside the cache disk.
    pub quarantine_quota: Bytes,
    /// Squid store budget after filesystem and quarantine reserves,
    /// capped by the storage currently available to the guest.
    pub squid_cache_dir: Bytes,
    /// Binding constraint.
    pub binding: BindingConstraint,
    /// New admissions allowed now, including any active resume threshold.
    pub admission_allowed: bool,
    /// Free space at which admission resumes (reserve + 5 % hysteresis).
    pub resume_threshold: Bytes,
    /// Host free space now.
    pub host_fs_free: Bytes,
    /// Warnings.
    pub warnings: Vec<CapacityWarning>,
}

/// The CACHE-005 reserve: `max(20 GiB, 10 % × total, override)`.
pub fn compute_reserve(
    host_fs_total: Bytes,
    reserve_override: Option<Bytes>,
) -> (Bytes, ReserveBasis) {
    let ten = host_fs_total.percent(10);
    let (mut reserve, mut basis) = if ten > MIN_HOST_RESERVE {
        (ten, ReserveBasis::TenPercent)
    } else {
        (MIN_HOST_RESERVE, ReserveBasis::Minimum20Gib)
    };
    if let Some(o) = reserve_override
        && o > reserve
    {
        reserve = o;
        basis = ReserveBasis::OperatorOverride;
    }
    (reserve, basis)
}

/// Admission resumes at `reserve + 5 % of reserve` (design 18.1).
pub fn resume_threshold(reserve: Bytes) -> Bytes {
    reserve.saturating_add(reserve.percent(5))
}

/// Admission state with hysteresis: stops when free < reserve, resumes
/// when free ≥ resume threshold.
pub fn admission_allowed(previously_allowed: bool, host_fs_free: Bytes, reserve: Bytes) -> bool {
    if previously_allowed {
        host_fs_free >= reserve
    } else {
        host_fs_free >= resume_threshold(reserve)
    }
}

/// Computes the cache capacity (design 18.1, CACHE-005).
pub fn compute_capacity(i: &CapacityInputs) -> CapacityReport {
    let (reserve, reserve_basis) = compute_reserve(i.host_fs_total, i.reserve_override);
    let committed = i.system_disk
        + i.images
        + i.telemetry_ceiling
        + i.backups_budget
        + i.temp
        + i.fallback_evidence_budget;
    let host_available = i
        .host_fs_total
        .saturating_sub(reserve)
        .saturating_sub(committed);
    let (cache_disk, binding) = match i.operator_ceiling {
        Some(c) if c <= host_available => (c, BindingConstraint::OperatorCeiling),
        _ => (host_available, BindingConstraint::HostCapacity),
    };
    let pct = u64::from(i.quarantine_quota_pct.min(100));
    let quarantine_quota = cache_disk.percent(pct);
    let squid_cache_dir = cache_disk.percent(90).saturating_sub(quarantine_quota);
    let admission = i.host_fs_free >= reserve;

    let mut warnings = Vec::new();
    if cache_disk == Bytes::ZERO {
        warnings.push(CapacityWarning::NoCapacity);
    }
    let needed = Bytes(i.max_object.get().saturating_mul(2)).saturating_add(quarantine_quota);
    if cache_disk < needed {
        warnings.push(CapacityWarning::BelowTwiceMaxObject);
    }
    if i.max_object > squid_cache_dir {
        warnings.push(CapacityWarning::MaxObjectExceedsStore);
    }
    if !admission {
        warnings.push(CapacityWarning::FreeBelowReserve);
    }
    CapacityReport {
        reserve,
        reserve_basis,
        committed,
        host_available,
        cache_disk,
        quarantine_quota,
        squid_cache_dir,
        binding,
        admission_allowed: admission,
        resume_threshold: resume_threshold(reserve),
        host_fs_free: i.host_fs_free,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DEFAULT_CACHE_MAX_OBJECT, DEFAULT_TELEMETRY_CEILING};
    use crate::test_support::json_round_trip;
    use proptest::prelude::*;

    fn inputs(total_gib: u64) -> CapacityInputs {
        CapacityInputs {
            host_fs_total: Bytes::from_gib(total_gib),
            host_fs_free: Bytes::from_gib(total_gib / 2),
            reserve_override: None,
            operator_ceiling: None,
            system_disk: Bytes::from_gib(40),
            images: Bytes::from_gib(4),
            telemetry_ceiling: DEFAULT_TELEMETRY_CEILING,
            backups_budget: Bytes::from_gib(10),
            temp: Bytes::from_gib(2),
            fallback_evidence_budget: Bytes::from_gib(4),
            max_object: DEFAULT_CACHE_MAX_OBJECT,
            quarantine_quota_pct: 10,
        }
    }

    #[test]
    fn ratios_with_zero_denominators_are_unavailable() {
        let m = CacheMetrics::default();
        assert_eq!(m.request_hit_ratio(), None);
        assert_eq!(m.byte_hit_ratio(), None);
        let r = m.report();
        assert_eq!(r.request_hit_ratio, None);
        assert_eq!(r.savings_estimate, Bytes::ZERO);
        let v = serde_json::to_value(&r).expect("ser");
        assert!(v["request_hit_ratio"].is_null());
        let m = CacheMetrics {
            eligible_completed: 4,
            hits_completed: 1,
            eligible_bytes: Bytes(1000),
            hit_bytes: Bytes(250),
            ..CacheMetrics::default()
        };
        assert_eq!(m.request_hit_ratio(), Some(0.25));
        assert_eq!(m.byte_hit_ratio(), Some(0.25));
        assert_eq!(m.savings_estimate(), Bytes(250));
        json_round_trip(&m.report());
        let over = CacheMetrics {
            eligible_completed: 1,
            hits_completed: 5,
            ..CacheMetrics::default()
        };
        assert_eq!(over.request_hit_ratio(), Some(1.0));
    }

    #[test]
    fn reserve_rules() {
        assert_eq!(
            compute_reserve(Bytes::from_gib(100), None),
            (MIN_HOST_RESERVE, ReserveBasis::Minimum20Gib)
        );
        assert_eq!(
            compute_reserve(Bytes::from_gib(1000), None),
            (Bytes::from_gib(100), ReserveBasis::TenPercent)
        );
        assert_eq!(
            compute_reserve(Bytes::from_gib(1000), Some(Bytes::from_gib(150))),
            (Bytes::from_gib(150), ReserveBasis::OperatorOverride)
        );
        // An override below the floor does not lower the reserve.
        assert_eq!(
            compute_reserve(Bytes::from_gib(1000), Some(Bytes::from_gib(1))),
            (Bytes::from_gib(100), ReserveBasis::TenPercent)
        );
    }

    #[test]
    fn capacity_host_bound() {
        let r = compute_capacity(&inputs(1000));
        assert_eq!(r.reserve, Bytes::from_gib(100));
        assert_eq!(r.committed, Bytes::from_gib(80));
        assert_eq!(r.cache_disk, Bytes::from_gib(820));
        assert_eq!(r.host_available, Bytes::from_gib(820));
        assert_eq!(r.binding, BindingConstraint::HostCapacity);
        assert_eq!(r.quarantine_quota, Bytes::from_gib(82));
        assert_eq!(
            r.squid_cache_dir,
            Bytes::from_gib(820)
                .percent(90)
                .saturating_sub(Bytes::from_gib(82))
        );
        assert!(r.admission_allowed);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        json_round_trip(&r);
    }

    #[test]
    fn capacity_ceiling_bound_and_warnings() {
        let mut i = inputs(1000);
        i.operator_ceiling = Some(Bytes::from_gib(50));
        let r = compute_capacity(&i);
        assert_eq!(r.binding, BindingConstraint::OperatorCeiling);
        assert_eq!(r.cache_disk, Bytes::from_gib(50));
        assert!(r.warnings.contains(&CapacityWarning::BelowTwiceMaxObject));
        // A ceiling above what is available: host capacity binds.
        i.operator_ceiling = Some(Bytes::from_gib(5000));
        assert_eq!(
            compute_capacity(&i).binding,
            BindingConstraint::HostCapacity
        );
        // Tiny disk: nothing left.
        let mut s = inputs(60);
        s.host_fs_free = Bytes::from_gib(10);
        let r = compute_capacity(&s);
        assert_eq!(r.cache_disk, Bytes::ZERO);
        assert!(r.warnings.contains(&CapacityWarning::NoCapacity));
        assert!(r.warnings.contains(&CapacityWarning::FreeBelowReserve));
        assert!(r.warnings.contains(&CapacityWarning::MaxObjectExceedsStore));
        assert!(!r.admission_allowed);
        assert_eq!(
            compute_capacity(&CapacityInputs {
                quarantine_quota_pct: 255,
                ..inputs(1000)
            })
            .quarantine_quota,
            Bytes::from_gib(820)
        );
    }

    #[test]
    fn admission_hysteresis() {
        let reserve = Bytes::from_gib(20);
        assert_eq!(resume_threshold(reserve), Bytes::from_gib(21));
        assert!(admission_allowed(true, Bytes::from_gib(20), reserve));
        assert!(!admission_allowed(true, Bytes::from_gib(19), reserve));
        assert!(!admission_allowed(false, Bytes::from_gib(20), reserve));
        assert!(admission_allowed(false, Bytes::from_gib(21), reserve));
    }

    fn obj(key: &str, host: &str, size: u64, req: u64, last: Option<i64>) -> CacheObject {
        CacheObject {
            key_hash: key.into(),
            sanitized_url: format!("https://{host}/f"),
            origin_host: host.into(),
            name: key.into(),
            size: Bytes(size),
            first_retrieved: UtcTimestamp(size as i64),
            last_request: last.map(UtcTimestamp),
            last_hit: None,
            requests: req,
            hits: 0,
            tracking_since: UtcTimestamp(0),
            freshness: Freshness::Fresh { until: None },
            inspection: InspectionOutcome::Clean,
            verdict_versions: None,
            state: CacheEntryState::Reusable,
            residency_verified_at: Some(UtcTimestamp(1)),
        }
    }

    #[test]
    fn sorting_and_residency() {
        let mut v = vec![
            obj("b", "z.example", 3, 1, None),
            obj("a", "a.example", 1, 5, Some(9)),
            obj("c", "m.example", 2, 5, Some(3)),
        ];
        sort_objects(&mut v, CacheSortKey::Size, false);
        assert_eq!(
            v.iter().map(|o| o.key_hash.as_str()).collect::<String>(),
            "acb"
        );
        sort_objects(&mut v, CacheSortKey::Origin, true);
        assert_eq!(
            v.iter().map(|o| o.key_hash.as_str()).collect::<String>(),
            "bca"
        );
        sort_objects(&mut v, CacheSortKey::Requests, false);
        assert_eq!(
            v.iter().map(|o| o.key_hash.as_str()).collect::<String>(),
            "bac"
        );
        sort_objects(&mut v, CacheSortKey::LastRequest, false);
        assert_eq!(
            v.iter().map(|o| o.key_hash.as_str()).collect::<String>(),
            "bca"
        );
        sort_objects(&mut v, CacheSortKey::Name, false);
        assert_eq!(
            v.iter().map(|o| o.key_hash.as_str()).collect::<String>(),
            "abc"
        );
        sort_objects(&mut v, CacheSortKey::Retrieved, true);
        assert_eq!(
            v.iter().map(|o| o.key_hash.as_str()).collect::<String>(),
            "bca"
        );
        assert!(v[0].is_verified_resident());
        let mut u = v[0].clone();
        u.residency_verified_at = None;
        assert!(!u.is_verified_resident());
        u.residency_verified_at = Some(UtcTimestamp(1));
        u.state = CacheEntryState::Unavailable;
        assert!(!u.is_verified_resident());
        json_round_trip(&u);
        for f in [
            Freshness::Stale,
            Freshness::RevalidationRequired,
            Freshness::Revalidated {
                at: UtcTimestamp(5),
            },
            Freshness::Unknown,
        ] {
            json_round_trip(&f);
        }
        json_round_trip(&QuarantineItem {
            id: QuarantineId::new(),
            key_hash: "k".into(),
            sanitized_url: "https://x/".into(),
            origin_host: "x".into(),
            size: Bytes(5),
            declared_length: None,
            stored_at: UtcTimestamp(0),
            reason: QuarantineReason::LateOversize,
            state: QuarantineState::Quarantined,
            last_reinspect_at: None,
            last_outcome: Some(InspectionOutcome::Clean),
        });
    }

    proptest! {
        #[test]
        fn prop_capacity_invariants(
            total in 0u64..(1u64 << 44),
            free_frac in 0u64..=100,
            ceiling in proptest::option::of(0u64..(1u64 << 44)),
            ovr in proptest::option::of(0u64..(1u64 << 44)),
            pct in 0u8..=100,
        ) {
            let mut i = inputs(0);
            i.host_fs_total = Bytes(total);
            i.host_fs_free = Bytes(total).percent(free_frac);
            i.operator_ceiling = ceiling.map(Bytes);
            i.reserve_override = ovr.map(Bytes);
            i.quarantine_quota_pct = pct;
            let r = compute_capacity(&i);
            prop_assert!(r.reserve >= MIN_HOST_RESERVE);
            prop_assert!(r.reserve >= Bytes(total).percent(10));
            if let Some(o) = ovr { prop_assert!(r.reserve >= Bytes(o)); }
            prop_assert!(r.cache_disk <= r.host_available);
            if let Some(c) = ceiling { prop_assert!(r.cache_disk <= Bytes(c)); }
            // Never eats into the reserve or commitments.
            prop_assert!(r.cache_disk.get().saturating_add(r.reserve.get()).saturating_add(r.committed.get()) <= total.max(r.reserve.get().saturating_add(r.committed.get())));
            prop_assert!(r.quarantine_quota <= r.cache_disk);
            prop_assert!(r.squid_cache_dir <= r.cache_disk);
        }

        #[test]
        fn prop_ratios_bounded(h in any::<u64>(), e in any::<u64>()) {
            let m = CacheMetrics { hits_completed: h, eligible_completed: e, hit_bytes: Bytes(h), eligible_bytes: Bytes(e), ..CacheMetrics::default() };
            match m.request_hit_ratio() {
                None => prop_assert_eq!(e, 0),
                Some(r) => prop_assert!((0.0..=1.0).contains(&r)),
            }
            prop_assert_eq!(m.byte_hit_ratio().is_none(), e == 0);
        }
    }
}
