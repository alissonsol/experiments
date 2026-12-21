//! Requirements: MON-001, GUI-002, SEC-005, AV-001, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a4364b-cd65-4c3b-aded-0d339fe64eb6
//!
//! Monitoring metric producers (design 19 "Monitoring metrics"). Every
//! sample is published on the event bus as `DomainEvent::Metric`: the
//! GUIs read the SSE `metric` events, and the telemetry bus consumer
//! stores them. Values that cannot be measured are published as `None`
//! (MON-001: shown as unavailable, never as zero).
//!
//! | metric | source |
//! |---|---|
//! | `vm.cpu.util` | libvirt `domstats` CPU time of the domain over the interval, % of the allocated vCPUs (includes emulation threads) |
//! | `vm.mem.actual` | `balloon.rss` (host memory actually used by the VM) |
//! | `guest.cpu.util` | sum of the per-vCPU run times (`vcpu.<n>.time`), % of the allocated vCPUs |
//! | `guest.mem.util` | balloon statistics `available − unused` of `available` (needs the guest balloon driver) |
//! | `guest.disk.util` | guest health `disks`, per mount (`path` label) |
//! | `fw.states` | guest health `pf_states` |
//! | `fw.blocks`, `ids.alerts`, `ids.blocks` | firewall / routed-IDS security events per interval |
//! | `payload_ids.inspected`, `payload_ids.uninspectable` | intercepted proxy transactions per interval by outcome |
//! | `av.scans`, `av.detections`, `av.incomplete` | intercepted transactions with an AV verdict, malware events, size/scan-limit outcomes |
//! | `ids.rules.age`, `av.signatures.age` | guest `GET /v1/versions` update times |
//! | `proxy.requests` | proxy transactions per interval |
//! | `cache.util` | verified resident cache bytes of the `cache_dir` size |
//!
//! Event counts are only available while the guest stream is ingested;
//! otherwise they are published as unavailable.

use std::collections::BTreeMap;
use std::time::Duration;

use vop_contracts::guest::{GuestContentVersions, GuestHealth};
use vop_contracts::metrics as m;
use vop_domain::UtcTimestamp;
use vop_domain::enrollment::FlowTreatment;
use vop_domain::events::{DomainEvent, MetricSample, MetricUnit};
use vop_domain::security::{Action, EventCategory, InspectionOutcome};
use vop_virt::stats::DomStats;

use crate::app::AppContext;

/// Interval of the fast producers (design 19: every 2 s).
pub const FAST_INTERVAL: Duration = Duration::from_secs(2);
/// Guest health and versions are read every this many fast ticks.
pub const GUEST_EVERY: u32 = 5;

/// Security and proxy event counts of one interval.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventCounts {
    /// Firewall blocks.
    pub fw_blocks: u64,
    /// Routed IDS alerts.
    pub ids_alerts: u64,
    /// Routed IDS (IPS) blocks.
    pub ids_blocks: u64,
    /// Intercepted transactions inspected.
    pub payload_inspected: u64,
    /// Intercepted transactions that could not be inspected.
    pub payload_uninspectable: u64,
    /// AV verdicts.
    pub av_scans: u64,
    /// Malware detections.
    pub av_detections: u64,
    /// Incomplete scans (limits, scanner errors).
    pub av_incomplete: u64,
    /// Proxy transactions.
    pub proxy_requests: u64,
}

fn intercepted(t: FlowTreatment) -> bool {
    matches!(
        t,
        FlowTreatment::TransparentInterception | FlowTreatment::ExplicitInterception
    )
}

impl EventCounts {
    /// Counts one bus event.
    pub fn count(&mut self, ev: &DomainEvent) {
        match ev {
            DomainEvent::SecurityEvent(e) => match e.category {
                EventCategory::Firewall if e.action.is_blocking() => self.fw_blocks += 1,
                EventCategory::RoutedIds if e.action.is_blocking() => self.ids_blocks += 1,
                EventCategory::RoutedIds if e.action == Action::Alerted => self.ids_alerts += 1,
                // A detection is an outcome, not a category (as telemetry's
                // stats): Malware-category limit and scan-error outcomes are
                // incomplete scans, not detections (FLT-001/FLT-002).
                EventCategory::Malware
                    if matches!(
                        e.outcome,
                        InspectionOutcome::MalwareDetected { .. } | InspectionOutcome::Quarantined
                    ) =>
                {
                    self.av_detections += 1
                }
                _ => {}
            },
            DomainEvent::ProxyTx(t) => {
                self.proxy_requests += 1;
                if !intercepted(t.treatment) {
                    return;
                }
                match &t.outcome {
                    InspectionOutcome::Uninspectable { .. } => self.payload_uninspectable += 1,
                    InspectionOutcome::Excluded { .. } | InspectionOutcome::NotApplicable => {}
                    InspectionOutcome::CachedVerdict { .. } => self.payload_inspected += 1,
                    InspectionOutcome::LimitExceededKnown
                    | InspectionOutcome::LimitExceededLate { .. }
                    | InspectionOutcome::ScanError { .. } => {
                        self.payload_inspected += 1;
                        self.av_scans += 1;
                        self.av_incomplete += 1;
                    }
                    _ => {
                        self.payload_inspected += 1;
                        self.av_scans += 1;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Producer state.
#[derive(Debug, Default)]
pub struct MetricState {
    prev_dom: Option<(UtcTimestamp, DomStats)>,
    counts: EventCounts,
    ticks: u32,
}

/// One sample.
pub fn sample(
    name: &str,
    ts: UtcTimestamp,
    value: Option<f64>,
    unit: MetricUnit,
    interval: Duration,
    labels: &[(&str, &str)],
) -> MetricSample {
    MetricSample {
        name: name.to_owned(),
        ts,
        value: value.filter(|v| v.is_finite()),
        unit,
        interval_ms: u32::try_from(interval.as_millis()).unwrap_or(u32::MAX),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn vcpu_time_ns(s: &DomStats) -> Option<u64> {
    let mut total: Option<u64> = None;
    for (k, v) in &s.raw {
        let is_time = k
            .strip_prefix("vcpu.")
            .and_then(|r| r.strip_suffix(".time"))
            .is_some_and(|n| n.parse::<u32>().is_ok());
        if is_time && let Ok(n) = v.parse::<u64>() {
            total = Some(total.unwrap_or(0).saturating_add(n));
        }
    }
    total
}

fn raw_kib(s: &DomStats, key: &str) -> Option<u64> {
    s.raw.get(key).and_then(|v| v.parse().ok())
}

/// The VM and guest CPU/memory samples from two `domstats` readings.
pub fn vm_samples(
    prev: Option<&(UtcTimestamp, DomStats)>,
    cur: Option<&DomStats>,
    now: UtcTimestamp,
    interval: Duration,
) -> Vec<MetricSample> {
    let elapsed =
        prev.map(|(t, _)| Duration::from_millis(u64::try_from(now.millis_since(*t)).unwrap_or(0)));
    let (vm_cpu, guest_cpu) = match (prev, cur, elapsed) {
        (Some((_, p)), Some(c), Some(e)) if !e.is_zero() => {
            let vcpus = f64::from(c.vcpu_current.or(p.vcpu_current).unwrap_or(1).max(1));
            let guest = vcpu_time_ns(c)
                .zip(vcpu_time_ns(p))
                .and_then(|(c, p)| c.checked_sub(p))
                .map(|d| (d as f64 / (e.as_nanos() as f64 * vcpus) * 100.0).clamp(0.0, 100.0));
            (c.cpu_percent_since(p, e), guest)
        }
        _ => (None, None),
    };
    let mem_actual = cur
        .and_then(|c| c.balloon_rss_kib)
        .map(|k| k as f64 * 1024.0);
    let mem_util = cur.and_then(|c| {
        let avail = raw_kib(c, "balloon.available")?;
        let unused = raw_kib(c, "balloon.unused")?;
        (avail > 0)
            .then(|| (avail.saturating_sub(unused) as f64 / avail as f64 * 100.0).clamp(0.0, 100.0))
    });
    vec![
        sample(
            m::VM_CPU_UTIL,
            now,
            vm_cpu,
            MetricUnit::Percent,
            interval,
            &[],
        ),
        sample(
            m::VM_MEM_ACTUAL,
            now,
            mem_actual,
            MetricUnit::Bytes,
            interval,
            &[],
        ),
        sample(
            m::GUEST_CPU_UTIL,
            now,
            guest_cpu,
            MetricUnit::Percent,
            interval,
            &[],
        ),
        sample(
            m::GUEST_MEM_UTIL,
            now,
            mem_util,
            MetricUnit::Percent,
            interval,
            &[],
        ),
    ]
}

/// Event count samples (`available`: the guest stream is ingested).
pub fn count_samples(
    c: &EventCounts,
    available: bool,
    now: UtcTimestamp,
    interval: Duration,
) -> Vec<MetricSample> {
    let v = |n: u64| available.then_some(n as f64);
    [
        (m::FW_BLOCKS, c.fw_blocks),
        (m::IDS_ALERTS, c.ids_alerts),
        (m::IDS_BLOCKS, c.ids_blocks),
        (m::PAYLOAD_IDS_INSPECTED, c.payload_inspected),
        (m::PAYLOAD_IDS_UNINSPECTABLE, c.payload_uninspectable),
        (m::AV_SCANS, c.av_scans),
        (m::AV_DETECTIONS, c.av_detections),
        (m::AV_INCOMPLETE, c.av_incomplete),
        (m::PROXY_REQUESTS, c.proxy_requests),
    ]
    .into_iter()
    .map(|(name, n)| sample(name, now, v(n), MetricUnit::Count, interval, &[]))
    .collect()
}

fn age_secs(now: UtcTimestamp, at: Option<UtcTimestamp>) -> Option<f64> {
    at.map(|t| (now.millis_since(t).max(0) / 1000) as f64)
}

/// Guest samples from the health report and the content versions.
pub fn guest_samples(
    health: Option<&GuestHealth>,
    versions: Option<&GuestContentVersions>,
    now: UtcTimestamp,
    interval: Duration,
) -> Vec<MetricSample> {
    let mut out = vec![sample(
        m::FW_STATES,
        now,
        health.map(|h| h.pf_states as f64),
        MetricUnit::Count,
        interval,
        &[],
    )];
    match health {
        Some(h) if !h.disks.is_empty() => {
            for d in &h.disks {
                let util =
                    (d.total.get() > 0).then(|| d.used.get() as f64 / d.total.get() as f64 * 100.0);
                out.push(sample(
                    m::GUEST_DISK_UTIL,
                    now,
                    util.map(|u| u.clamp(0.0, 100.0)),
                    MetricUnit::Percent,
                    interval,
                    &[(m::LABEL_PATH, d.mount.as_str())],
                ));
            }
        }
        _ => out.push(sample(
            m::GUEST_DISK_UTIL,
            now,
            None,
            MetricUnit::Percent,
            interval,
            &[],
        )),
    }
    let rules_at = versions
        .and_then(|v| v.ids_rules.as_ref())
        .and_then(|r| r.updated_at);
    let sigs_at = versions
        .and_then(|v| v.av_signatures.as_ref())
        .and_then(|a| a.freshclam_last_update);
    out.push(sample(
        m::IDS_RULES_AGE,
        now,
        age_secs(now, rules_at),
        MetricUnit::Seconds,
        interval,
        &[],
    ));
    out.push(sample(
        m::AV_SIGNATURES_AGE,
        now,
        age_secs(now, sigs_at),
        MetricUnit::Seconds,
        interval,
        &[],
    ));
    out
}

/// Publishes `samples` on the bus.
pub fn publish(ctx: &AppContext, samples: Vec<MetricSample>) {
    for s in samples {
        ctx.bus.publish(DomainEvent::Metric(s));
    }
}

/// Counts bus events into the current interval (runs until shutdown).
pub async fn count_events(ctx: std::sync::Arc<AppContext>) {
    let mut rx = ctx.bus.subscribe();
    loop {
        let ev = tokio::select! {
            () = ctx.shutdown.cancelled() => return,
            r = rx.recv() => r,
        };
        match ev {
            Ok(e) => ctx.wiring.metrics.lock().counts.count(&e.event),
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                tracing::debug!(skipped = n, "metric event counter lagged");
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// One fast tick: VM and guest CPU/memory, event counts, cache
/// utilization; every [`GUEST_EVERY`] ticks also the guest health and
/// versions. Returns the published samples (tests).
pub async fn tick(ctx: &crate::app::AppState) -> Vec<MetricSample> {
    let now = ctx.clock.now();
    let cur = match crate::areas::lifecycle::support::vm_uuid(ctx) {
        Some(uuid) => {
            // A healthy domain can run indefinitely without a libvirt
            // transition. Refresh the evidence from this existing poll.
            let runtime = ctx.areas.lifecycle.subscribe_recovery();
            let stats = ctx.ports.hypervisor.domstats(uuid).await.ok();
            if let (Some(runtime), Some(sample)) = (runtime, &stats) {
                crate::areas::lifecycle::recovery::observe_domain(ctx, &runtime, sample.state);
            }
            stats
        }
        None => None,
    };
    let available =
        ctx.areas.config_security.telemetry().is_some() && ctx.ports.guest.is_connected();
    let (mut out, guest_due) = {
        let mut st = ctx.wiring.metrics.lock();
        let mut out = vm_samples(st.prev_dom.as_ref(), cur.as_ref(), now, FAST_INTERVAL);
        st.prev_dom = cur.map(|c| (now, c));
        out.extend(count_samples(&st.counts, available, now, FAST_INTERVAL));
        st.counts = EventCounts::default();
        let due = st.ticks.is_multiple_of(GUEST_EVERY);
        st.ticks = st.ticks.wrapping_add(1);
        (out, due)
    };
    out.push(sample(
        m::CACHE_UTIL,
        now,
        crate::areas::proxy_ca_cache::cache::utilization(ctx),
        MetricUnit::Percent,
        FAST_INTERVAL,
        &[],
    ));
    if let Some(host) = ctx.wiring.host_sampler.lock().as_mut() {
        out.extend(host(now));
    }
    if guest_due {
        let interval = FAST_INTERVAL * GUEST_EVERY;
        let (health, versions) = match ctx.ports.guest.client() {
            Ok(c) => (c.health().await.ok(), c.content_versions().await.ok()),
            Err(_) => (None, None),
        };
        out.extend(guest_samples(
            health.as_ref(),
            versions.as_ref(),
            now,
            interval,
        ));
    }
    publish(ctx, out.clone());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::guest::DiskUse;
    use vop_domain::Bytes;

    fn dom(cpu: u64, vcpu: u64) -> DomStats {
        let mut s = DomStats {
            cpu_time_ns: Some(cpu),
            vcpu_current: Some(2),
            balloon_rss_kib: Some(1024),
            ..DomStats::default()
        };
        s.raw.insert("vcpu.0.time".into(), vcpu.to_string());
        s.raw.insert("vcpu.1.time".into(), vcpu.to_string());
        s.raw.insert("vcpu.1.wait".into(), "99".into());
        s.raw.insert("balloon.available".into(), "1000".into());
        s.raw.insert("balloon.unused".into(), "250".into());
        s
    }

    fn security_event() -> vop_domain::security::SecurityEvent {
        vop_domain::security::SecurityEvent {
            id: vop_domain::ids::EventId::derive("t", &["1"]),
            source_ts: UtcTimestamp::from_millis(1),
            ingest_ts: UtcTimestamp::from_millis(2),
            component: vop_domain::security::Component::Firewall,
            category: EventCategory::Firewall,
            severity: vop_domain::security::Severity::Low,
            src: None,
            dst: None,
            proto: None,
            iface: None,
            vlan: None,
            rule: None,
            description: String::new(),
            action: Action::Blocked,
            outcome: InspectionOutcome::NotApplicable,
            client_id: None,
            request_id: None,
            bytes_before_action: None,
            treatment: None,
        }
    }

    fn proxy_tx() -> vop_domain::events::ProxyTransaction {
        vop_domain::events::ProxyTransaction {
            txid: "t".into(),
            ts: UtcTimestamp::from_millis(1),
            client_addr: None,
            client_id: None,
            method: "GET".into(),
            sanitized_url: "https://example.com/".into(),
            origin_host: "example.com".into(),
            status: 200,
            result: vop_domain::events::ProxyResult::Miss,
            bytes_to_client: Bytes(1),
            bytes_from_origin: Bytes(1),
            treatment: FlowTreatment::TransparentInterception,
            reason: None,
            outcome: InspectionOutcome::Clean,
        }
    }

    fn value(v: &[MetricSample], name: &str) -> Option<f64> {
        v.iter().find(|s| s.name == name).and_then(|s| s.value)
    }

    #[test]
    fn vm_samples_need_two_readings() {
        let t0 = UtcTimestamp::from_millis(1_000);
        let t1 = UtcTimestamp::from_millis(3_000);
        let first = vm_samples(None, Some(&dom(0, 0)), t0, FAST_INTERVAL);
        assert_eq!(value(&first, m::VM_CPU_UTIL), None);
        assert_eq!(value(&first, m::VM_MEM_ACTUAL), Some(1024.0 * 1024.0));
        assert_eq!(value(&first, m::GUEST_MEM_UTIL), Some(75.0));
        let prev = (t0, dom(0, 0));
        // 2 s, 2 vCPUs: 2e9 ns of CPU = 50 %, 1e9 ns per vCPU = 50 %.
        let next = vm_samples(
            Some(&prev),
            Some(&dom(2_000_000_000, 1_000_000_000)),
            t1,
            FAST_INTERVAL,
        );
        assert_eq!(value(&next, m::VM_CPU_UTIL), Some(50.0));
        assert_eq!(value(&next, m::GUEST_CPU_UTIL), Some(50.0));
        let none = vm_samples(Some(&prev), None, t1, FAST_INTERVAL);
        assert!(none.iter().all(|s| s.value.is_none()));
        assert_eq!(none.len(), 4);
        assert!(
            vm_samples(Some(&prev), Some(&dom(1, 1)), t0, FAST_INTERVAL)
                .iter()
                .any(|s| s.value.is_some())
        );
    }

    #[test]
    fn events_are_counted_by_kind() {
        let mut c = EventCounts::default();
        let mut sec = security_event();
        sec.category = EventCategory::Firewall;
        sec.action = Action::Blocked;
        c.count(&DomainEvent::SecurityEvent(sec.clone()));
        sec.category = EventCategory::RoutedIds;
        c.count(&DomainEvent::SecurityEvent(sec.clone()));
        sec.action = Action::Alerted;
        c.count(&DomainEvent::SecurityEvent(sec.clone()));
        sec.category = EventCategory::Malware;
        sec.outcome = InspectionOutcome::MalwareDetected {
            name: "Eicar-Signature".into(),
        };
        c.count(&DomainEvent::SecurityEvent(sec.clone()));
        // Malware-category limit and scan-error outcomes are no detections.
        for o in [
            InspectionOutcome::LimitExceededKnown,
            InspectionOutcome::LimitExceededLate { released: None },
            InspectionOutcome::ScanError { detail: "x".into() },
            InspectionOutcome::NotApplicable,
        ] {
            sec.outcome = o;
            c.count(&DomainEvent::SecurityEvent(sec.clone()));
        }
        sec.category = EventCategory::Ca;
        c.count(&DomainEvent::SecurityEvent(sec));
        let mut tx = proxy_tx();
        tx.treatment = FlowTreatment::DirectRoute;
        c.count(&DomainEvent::ProxyTx(tx.clone()));
        tx.treatment = FlowTreatment::TransparentInterception;
        for o in [
            InspectionOutcome::Clean,
            InspectionOutcome::Uninspectable { reason: "x".into() },
            InspectionOutcome::LimitExceededKnown,
            InspectionOutcome::NotApplicable,
            InspectionOutcome::Quarantined,
        ] {
            tx.outcome = o;
            c.count(&DomainEvent::ProxyTx(tx.clone()));
        }
        c.count(&DomainEvent::Resync(vop_domain::events::ResyncNotice {
            reason: "r".into(),
            skipped: None,
        }));
        assert_eq!(
            c,
            EventCounts {
                fw_blocks: 1,
                ids_alerts: 1,
                ids_blocks: 1,
                payload_inspected: 3,
                payload_uninspectable: 1,
                av_scans: 3,
                av_detections: 1,
                av_incomplete: 1,
                proxy_requests: 6,
            }
        );
        let now = UtcTimestamp::from_millis(5);
        let s = count_samples(&c, true, now, FAST_INTERVAL);
        assert_eq!(value(&s, m::PROXY_REQUESTS), Some(6.0));
        assert_eq!(s.len(), 9);
        assert!(
            count_samples(&c, false, now, FAST_INTERVAL)
                .iter()
                .all(|s| s.value.is_none())
        );
    }

    #[test]
    fn guest_samples_from_health_and_versions() {
        let now = UtcTimestamp::from_millis(100_000);
        let none = guest_samples(None, None, now, FAST_INTERVAL);
        assert!(none.iter().all(|s| s.value.is_none()));
        let mut h = crate::areas::lifecycle::fakes::healthy_guest();
        h.pf_states = 42;
        h.disks = vec![
            DiskUse {
                mount: "/".into(),
                total: Bytes(200),
                used: Bytes(50),
            },
            DiskUse {
                mount: "/var/squid".into(),
                total: Bytes(0),
                used: Bytes(0),
            },
        ];
        let v: GuestContentVersions = serde_json::from_value(serde_json::json!({
            "collected_at": 100_000,
            "ids_rules": {"version": "1", "digest": "ab", "updated_at": 40_000, "files": 3},
            "av_signatures": {"engine_version": "1.4.1", "freshclam_last_update": 70_000},
            "errors": []
        }))
        .expect("versions");
        let s = guest_samples(Some(&h), Some(&v), now, FAST_INTERVAL);
        assert_eq!(value(&s, m::FW_STATES), Some(42.0));
        assert_eq!(value(&s, m::GUEST_DISK_UTIL), Some(25.0));
        assert_eq!(s.iter().filter(|x| x.name == m::GUEST_DISK_UTIL).count(), 2);
        assert_eq!(value(&s, m::IDS_RULES_AGE), Some(60.0));
        assert_eq!(value(&s, m::AV_SIGNATURES_AGE), Some(30.0));
        h.disks.clear();
        let s = guest_samples(Some(&h), None, now, FAST_INTERVAL);
        assert_eq!(value(&s, m::GUEST_DISK_UTIL), None);
    }
}
