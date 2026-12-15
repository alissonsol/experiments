//! Requirements: SEC-005, FLT-002, SEC-001, SEC-003, PRX-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421df43b-d927-47f0-adbf-0f56c6d056f4
//!
//! Coverage reporting (design 14.4): the per-scope statement shown on the
//! Filtering tab and the per-treatment counters (FLT-002).
//!
//! Scopes:
//! * mandatory scope = enrolled clients' HTTP/HTTPS (excluding approved
//!   exclusions): payload IDS/IPS, antivirus, policy; uninspectable
//!   content is blocked (SEC-005);
//! * network IDS scope = all routed interfaces, IPv4/IPv6, VLANs;
//! * direct-routed traffic = firewall + network IDS only (intentional,
//!   PRX-006, not a failure);
//! * approved tunnels and exclusions = metadata only;
//! * failure fallback, when active.
//!
//! Counters are kept separately for each [`FlowTreatment`] and never mix
//! routed counters into inspected-object figures. "No alerts" is never
//! reported as "no threats".

use crate::events::{FlowRecord, Normalized};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vop_contracts::api::{CountRow, CoverageReport, FilteringStats, TrafficCounters};
use vop_domain::config::IdsMode;
use vop_domain::enrollment::FlowTreatment;
use vop_domain::policy::FailurePolicy;
use vop_domain::security::{Action, EventCategory, InspectionOutcome, SecurityEvent};
use vop_domain::units::{Bytes, UtcTimestamp};

/// Availability of an inspection service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ServiceState {
    /// Running and reporting.
    Available,
    /// Not running or not reporting.
    Unavailable {
        /// Why.
        reason: String,
    },
    /// Not configured (e.g. no enrolled clients yet).
    NotConfigured,
}

impl ServiceState {
    fn is_available(&self) -> bool {
        matches!(self, ServiceState::Available)
    }
}

/// Inspection layer applied to a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionLayer {
    /// Baseline firewall.
    Firewall,
    /// Network IDS (alerts).
    NetworkIds,
    /// Network IPS (approved drop set).
    NetworkIps,
    /// Decrypted payload IDS (alerts).
    PayloadIds,
    /// Decrypted payload IPS (approved drop set).
    PayloadIps,
    /// Antivirus.
    Antivirus,
    /// Connection metadata only.
    MetadataOnly,
}

/// Scope kinds of the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    /// Mandatory inspection scope.
    Mandatory,
    /// Network IDS scope.
    NetworkIds,
    /// Direct-routed traffic.
    DirectRouted,
    /// Approved tunnels and exclusions.
    TunnelsAndExclusions,
    /// Failure fallback.
    FailureFallback,
}

/// One statement entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeEntry {
    /// Scope.
    pub scope: ScopeKind,
    /// Treatments the scope covers.
    pub treatments: Vec<FlowTreatment>,
    /// Layers in force (only those currently available).
    pub layers: Vec<InspectionLayer>,
    /// Human-readable statement.
    pub statement: String,
}

/// Inputs of the statement builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageInputs {
    /// IDS mode.
    pub ids_mode: IdsMode,
    /// Network Suricata.
    pub network_ids: ServiceState,
    /// Payload Suricata + icapd.
    pub payload_ids: ServiceState,
    /// Antivirus chain.
    pub antivirus: ServiceState,
    /// Active (probe-verified) enrolled clients.
    pub enrolled_clients: u32,
    /// Direct-routed clients.
    pub direct_clients: u32,
    /// Approved exclusions (PRX-005).
    pub approved_exclusions: u32,
    /// Approved exceptions in force (SEC-004).
    pub active_exceptions: u32,
    /// Active failure fallback, if any.
    pub failure_fallback: Option<FailurePolicy>,
    /// Measurements that are currently unavailable (FLT-002).
    pub unavailable_measurements: Vec<String>,
    /// Further known limitations (e.g. unsupported encodings seen).
    pub known_limitations: Vec<String>,
}

/// The coverage statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageStatement {
    /// Entries.
    pub entries: Vec<ScopeEntry>,
    /// Known gaps.
    pub gaps: Vec<String>,
}

fn mode_word(m: IdsMode) -> &'static str {
    match m {
        IdsMode::Ids => "IDS (alerts only)",
        IdsMode::Ips => "IPS (approved drop set enforced)",
    }
}

fn service_missing(name: &str, st: &ServiceState) -> Option<String> {
    match st {
        ServiceState::Available => None,
        ServiceState::Unavailable { .. } => Some(format!("{name} unavailable")),
        ServiceState::NotConfigured => Some(format!("{name} not configured")),
    }
}

/// The mandatory-scope sentence, built only from the layers in force
/// (SEC-005: partial inspection is never presented as complete).
fn mandatory_layers_text(i: &CoverageInputs) -> String {
    let mut in_force: Vec<String> = Vec::new();
    if i.payload_ids.is_available() {
        in_force.push(format!("decrypted payload {}", mode_word(i.ids_mode)));
    }
    if i.antivirus.is_available() {
        in_force.push("antivirus".into());
    }
    in_force.push("policy".into());
    let mut missing: Vec<String> = Vec::new();
    missing.extend(service_missing("payload IDS", &i.payload_ids));
    missing.extend(service_missing("antivirus", &i.antivirus));
    let mut t = format!("In force: {}.", in_force.join(", "));
    if missing.is_empty() {
        t.push_str(" Content that cannot be inspected is blocked.");
    } else {
        let consequence = match i.failure_fallback {
            Some(FailurePolicy::FailOpen) => {
                "mandatory-scope content forwards WITHOUT these protections (fail-open fallback active)"
            }
            _ => "mandatory-scope content that needs them is blocked, not passed",
        };
        t.push_str(&format!(" {}: {consequence}.", missing.join(", ")));
    }
    t
}

/// Builds the statement.
pub fn build_statement(i: &CoverageInputs) -> CoverageStatement {
    let mut entries = Vec::new();
    let mut gaps = Vec::new();
    let net_layers = |avail: bool| -> Vec<InspectionLayer> {
        let mut v = vec![InspectionLayer::Firewall];
        if avail {
            v.push(InspectionLayer::NetworkIds);
            if i.ids_mode == IdsMode::Ips {
                v.push(InspectionLayer::NetworkIps);
            }
        }
        v
    };

    // Mandatory scope.
    let mut m_layers = net_layers(i.network_ids.is_available());
    if i.payload_ids.is_available() {
        m_layers.push(InspectionLayer::PayloadIds);
        if i.ids_mode == IdsMode::Ips {
            m_layers.push(InspectionLayer::PayloadIps);
        }
    }
    if i.antivirus.is_available() {
        m_layers.push(InspectionLayer::Antivirus);
    }
    let excl = if i.approved_exclusions > 0 {
        format!(
            ", excluding {} approved exclusion(s)",
            i.approved_exclusions
        )
    } else {
        String::new()
    };
    entries.push(ScopeEntry {
        scope: ScopeKind::Mandatory,
        treatments: vec![
            FlowTreatment::TransparentInterception,
            FlowTreatment::ExplicitInterception,
        ],
        layers: m_layers,
        statement: format!(
            "Mandatory inspection: HTTP/HTTPS of {} enrolled client(s){excl}. {}",
            i.enrolled_clients,
            mandatory_layers_text(i)
        ),
    });

    entries.push(ScopeEntry {
        scope: ScopeKind::NetworkIds,
        treatments: vec![
            FlowTreatment::TransparentInterception,
            FlowTreatment::ExplicitInterception,
            FlowTreatment::ApprovedTunnel,
            FlowTreatment::DirectRoute,
        ],
        layers: net_layers(i.network_ids.is_available()),
        statement: format!(
            "Network IDS: all routed interfaces (WAN, LAN, VLANs), IPv4 and IPv6, mode {}; encrypted payloads are seen as ciphertext and TLS metadata only.",
            mode_word(i.ids_mode)
        ),
    });

    entries.push(ScopeEntry {
        scope: ScopeKind::DirectRouted,
        treatments: vec![FlowTreatment::DirectRoute],
        layers: net_layers(i.network_ids.is_available()),
        statement: format!(
            "Direct-routed traffic ({} client(s), by policy): firewall and network IDS only; application payload is not inspected. This is intentional, not an inspection failure.",
            i.direct_clients
        ),
    });

    entries.push(ScopeEntry {
        scope: ScopeKind::TunnelsAndExclusions,
        treatments: vec![FlowTreatment::ApprovedTunnel],
        layers: vec![InspectionLayer::Firewall, InspectionLayer::MetadataOnly],
        statement: format!(
            "Approved tunnels and exclusions ({}): end-to-end TLS preserved, connection metadata only; reported as uninspected payload.",
            i.approved_exclusions
        ),
    });

    if let Some(policy) = i.failure_fallback {
        let statement = match policy {
            FailurePolicy::FailOpen => "Failure fallback active (fail-open): traffic forwards without the unavailable protections; payload inspection is absent.".to_owned(),
            FailurePolicy::FailClosed => "Failure policy active (fail-closed): traffic needing the unavailable protections does not forward.".to_owned(),
        };
        entries.push(ScopeEntry {
            scope: ScopeKind::FailureFallback,
            treatments: vec![FlowTreatment::FailureFallback],
            layers: match policy {
                FailurePolicy::FailOpen => vec![InspectionLayer::Firewall],
                FailurePolicy::FailClosed => vec![],
            },
            statement,
        });
        gaps.push(format!("A failure policy is active ({policy:?})."));
    }

    if let ServiceState::Unavailable { reason } = &i.network_ids {
        gaps.push(format!("Network IDS unavailable: {reason}."));
    }
    match &i.payload_ids {
        ServiceState::Unavailable { reason } => gaps.push(format!(
            "Decrypted payload IDS unavailable: {reason}; mandatory-scope content is blocked, not passed."
        )),
        ServiceState::NotConfigured => gaps.push("Decrypted payload IDS not configured: no content is inspected as plaintext.".into()),
        ServiceState::Available => {}
    }
    if let ServiceState::Unavailable { reason } = &i.antivirus {
        gaps.push(format!("Antivirus unavailable: {reason}."));
    }
    if i.ids_mode == IdsMode::Ids {
        gaps.push("IDS mode: signature matches alert; nothing is blocked by IDS/IPS.".into());
    }
    if i.active_exceptions > 0 {
        gaps.push(format!(
            "{} approved exception(s) narrow inspection.",
            i.active_exceptions
        ));
    }
    for m in &i.unavailable_measurements {
        gaps.push(format!("Measurement unavailable: {m}."));
    }
    gaps.extend(i.known_limitations.iter().cloned());
    gaps.push("No-alert status does not establish the absence of threats.".into());
    CoverageStatement { entries, gaps }
}

impl CoverageStatement {
    /// The `GET /filtering/coverage` response.
    pub fn to_report(&self, generated_at: UtcTimestamp) -> CoverageReport {
        CoverageReport {
            scope: self.entries.iter().map(|e| e.statement.clone()).collect(),
            gaps: self.gaps.clone(),
            generated_at,
        }
    }
}

/// Counters for one treatment.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TreatmentCounters {
    /// Traffic seen by the network instance.
    pub routed: TrafficCounters,
    /// Content inspected by the payload instance (replays).
    pub inspected: TrafficCounters,
    /// Signature alerts.
    pub alerts: u64,
    /// Actual blocks / terminations.
    pub blocks: u64,
    /// Malware detections.
    pub malware: u64,
    /// Incomplete or impossible scans.
    pub incomplete: u64,
    /// Exceptions applied.
    pub exceptions: u64,
}

fn add(t: &mut TrafficCounters, o: &TrafficCounters) {
    t.bytes = Bytes(t.bytes.get().saturating_add(o.bytes.get()));
    t.packets = t.packets.saturating_add(o.packets);
    t.flows = t.flows.saturating_add(o.flows);
    t.requests = t.requests.saturating_add(o.requests);
}

/// Per-treatment counter model (FLT-002).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CoverageCounters {
    /// Counters per treatment.
    pub per_treatment: BTreeMap<FlowTreatment, TreatmentCounters>,
    /// Records without attribution.
    pub unattributed: TreatmentCounters,
    /// pf blocks by the fail-closed failure-policy rules
    /// ([`crate::events::is_fail_closed_block`]), whatever the treatment.
    #[serde(default)]
    pub fail_closed_blocks: u64,
    rules: BTreeMap<String, u64>,
    categories: BTreeMap<String, u64>,
    clients: BTreeMap<String, u64>,
}

impl CoverageCounters {
    fn bucket(&mut self, t: Option<FlowTreatment>) -> &mut TreatmentCounters {
        match t {
            Some(t) => self.per_treatment.entry(t).or_default(),
            None => &mut self.unattributed,
        }
    }

    /// Adds a flow record: network flows count as routed traffic, payload
    /// flows as inspected content.
    pub fn record_flow(&mut self, f: &FlowRecord) {
        let c = f.counters();
        let b = self.bucket(f.treatment);
        match f.instance {
            crate::events::EveInstance::Network => add(&mut b.routed, &c),
            crate::events::EveInstance::Payload => add(&mut b.inspected, &c),
        }
    }

    /// Adds inspected proxy requests (from icapd/Squid telemetry).
    pub fn record_requests(&mut self, t: Option<FlowTreatment>, requests: u64, bytes: Bytes) {
        let b = self.bucket(t);
        add(
            &mut b.inspected,
            &TrafficCounters {
                bytes,
                packets: 0,
                flows: 0,
                requests,
            },
        );
    }

    /// Adds a security event. Alerts and blocks are counted from the
    /// action, never inferred from each other.
    pub fn record_event(&mut self, e: &SecurityEvent) {
        if crate::events::is_fail_closed_block(e) {
            self.fail_closed_blocks += 1;
        }
        let b = self.bucket(e.treatment);
        match e.action {
            Action::Alerted => b.alerts += 1,
            Action::Blocked | Action::Terminated | Action::Quarantined => b.blocks += 1,
            Action::Excepted => b.exceptions += 1,
            Action::Allowed => {}
        }
        if matches!(e.outcome, InspectionOutcome::MalwareDetected { .. }) {
            b.malware += 1;
        }
        if matches!(
            e.outcome,
            InspectionOutcome::Uninspectable { .. }
                | InspectionOutcome::ScanError { .. }
                | InspectionOutcome::LimitExceededKnown
                | InspectionOutcome::LimitExceededLate { .. }
        ) {
            b.incomplete += 1;
        }
        let security = matches!(e.action, Action::Alerted) || e.action.is_blocking();
        if security && e.category != EventCategory::Firewall {
            if let Some(r) = &e.rule {
                *self
                    .rules
                    .entry(format!("{}:{}", r.source, r.sid))
                    .or_insert(0) += 1;
                if let Some(c) = &r.classtype {
                    *self.categories.entry(c.clone()).or_insert(0) += 1;
                }
            }
            if let Some(c) = e.client_id {
                *self.clients.entry(c.to_string()).or_insert(0) += 1;
            }
        }
    }

    /// Counters for one treatment.
    pub fn get(&self, t: FlowTreatment) -> TreatmentCounters {
        self.per_treatment.get(&t).cloned().unwrap_or_default()
    }

    /// Total alerts.
    pub fn total_alerts(&self) -> u64 {
        self.per_treatment
            .values()
            .chain(std::iter::once(&self.unattributed))
            .map(|c| c.alerts)
            .sum()
    }

    /// Total blocks.
    pub fn total_blocks(&self) -> u64 {
        self.per_treatment
            .values()
            .chain(std::iter::once(&self.unattributed))
            .map(|c| c.blocks)
            .sum()
    }

    fn top(map: &BTreeMap<String, u64>, n: usize) -> Vec<CountRow> {
        let mut v: Vec<CountRow> = map
            .iter()
            .map(|(k, c)| CountRow {
                key: k.clone(),
                count: *c,
            })
            .collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
        v.truncate(n);
        v
    }

    /// Adds one normalised record: `Security` events and `Flow` records
    /// are counted; `Observation` and `DropDetail` are not (a drop detail
    /// is evidence of a block already counted from its `blocked` alert).
    pub fn record(&mut self, n: &Normalized) {
        match n {
            Normalized::Security(e) => self.record_event(e),
            Normalized::Flow(f) => self.record_flow(f),
            Normalized::Observation(_) | Normalized::DropDetail(_) | Normalized::Ignored(_) => {}
        }
    }

    /// Counters of traffic handled under an active failure fallback
    /// (FLT-002 keeps them separate); its routed counters are reported as
    /// `api::FilteringStats::failure_fallback`. Blocks *by* the failure
    /// policy (`failure_fallback_blocks`) are [`Self::fail_closed_blocks`].
    pub fn failure_fallback(&self) -> TreatmentCounters {
        self.get(FlowTreatment::FailureFallback)
    }

    /// Builds the `GET /filtering/stats` response. `enrolled` = content
    /// inspected for transparent and explicit interception (payload
    /// replays and proxy requests); the routed counters of enrolled
    /// clients are not added. `direct` and `excluded` are the routed
    /// counters of direct-routed and tunnelled traffic. Failure-fallback
    /// traffic is reported separately in `failure_fallback` (routed
    /// counters, see [`CoverageCounters::failure_fallback`]);
    /// `failure_fallback_blocks` counts the flows blocked by the
    /// fail-closed failure-policy rules ([`Self::fail_closed_blocks`], as
    /// the contract defines it).
    pub fn to_filtering_stats(
        &self,
        from: UtcTimestamp,
        to: UtcTimestamp,
        top_n: usize,
    ) -> FilteringStats {
        let mut enrolled = TrafficCounters::default();
        for t in [
            FlowTreatment::TransparentInterception,
            FlowTreatment::ExplicitInterception,
        ] {
            let c = self.get(t);
            add(&mut enrolled, &c.inspected);
        }
        let direct = self.get(FlowTreatment::DirectRoute).routed;
        let excluded = self.get(FlowTreatment::ApprovedTunnel).routed;
        FilteringStats {
            from,
            to,
            enrolled,
            direct,
            excluded,
            alerts: self.total_alerts(),
            blocks: self.total_blocks(),
            failure_fallback: self.failure_fallback().routed,
            failure_fallback_blocks: self.fail_closed_blocks,
            top_rules: Self::top(&self.rules, top_n),
            top_categories: Self::top(&self.categories, top_n),
            top_clients: Self::top(&self.clients, top_n),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EveInstance, FlowRecord};
    use crate::test_support::ts;
    use vop_domain::ids::{ClientId, EventId};
    use vop_domain::security::{Component, RuleRef, Severity};

    fn inputs() -> CoverageInputs {
        CoverageInputs {
            ids_mode: IdsMode::Ips,
            network_ids: ServiceState::Available,
            payload_ids: ServiceState::Available,
            antivirus: ServiceState::Available,
            enrolled_clients: 3,
            direct_clients: 2,
            approved_exclusions: 1,
            active_exceptions: 0,
            failure_fallback: None,
            unavailable_measurements: vec![],
            known_limitations: vec![],
        }
    }

    #[test]
    fn statement_full_coverage() {
        let s = build_statement(&inputs());
        assert_eq!(s.entries.len(), 4);
        assert_eq!(
            s.entries[0].layers,
            vec![
                InspectionLayer::Firewall,
                InspectionLayer::NetworkIds,
                InspectionLayer::NetworkIps,
                InspectionLayer::PayloadIds,
                InspectionLayer::PayloadIps,
                InspectionLayer::Antivirus
            ]
        );
        assert!(s.entries[0].statement.contains("3 enrolled"));
        assert!(
            s.entries[0]
                .statement
                .contains("decrypted payload IPS (approved drop set enforced), antivirus, policy")
        );
        assert!(
            s.entries[0]
                .statement
                .contains("cannot be inspected is blocked")
        );
        assert!(s.entries[0].statement.contains("excluding 1 approved"));
        assert!(s.entries[2].statement.contains("intentional"));
        assert!(!s.entries[2].layers.contains(&InspectionLayer::PayloadIds));
        assert_eq!(
            s.entries[3].layers,
            vec![InspectionLayer::Firewall, InspectionLayer::MetadataOnly]
        );
        assert_eq!(
            s.gaps,
            vec!["No-alert status does not establish the absence of threats.".to_owned()]
        );
        let r = s.to_report(ts());
        assert_eq!(r.scope.len(), 4);
        assert_eq!(r.generated_at, ts());
    }

    #[test]
    fn statement_gaps() {
        let mut i = inputs();
        i.ids_mode = IdsMode::Ids;
        i.network_ids = ServiceState::Unavailable {
            reason: "suricata stopped".into(),
        };
        i.payload_ids = ServiceState::Unavailable {
            reason: "icapd down".into(),
        };
        i.antivirus = ServiceState::Unavailable {
            reason: "clamd down".into(),
        };
        i.failure_fallback = Some(FailurePolicy::FailOpen);
        i.active_exceptions = 2;
        i.approved_exclusions = 0;
        i.unavailable_measurements = vec!["guest NIC counters".into()];
        i.known_limitations = vec!["zstd responses are uninspectable".into()];
        let s = build_statement(&i);
        assert_eq!(s.entries.len(), 5);
        assert_eq!(s.entries[0].layers, vec![InspectionLayer::Firewall]);
        assert!(!s.entries[0].statement.contains("excluding"));
        assert!(
            !s.entries[0].statement.contains("decrypted payload IDS"),
            "{}",
            s.entries[0].statement
        );
        assert!(!s.entries[0].statement.contains("antivirus,"));
        assert!(s.entries[0].statement.contains("payload IDS unavailable, antivirus unavailable: mandatory-scope content forwards WITHOUT"));
        assert_eq!(s.entries[4].scope, ScopeKind::FailureFallback);
        assert_eq!(s.entries[4].layers, vec![InspectionLayer::Firewall]);
        let g = s.gaps.join("\n");
        for needle in [
            "FailOpen",
            "Network IDS unavailable",
            "payload IDS unavailable",
            "Antivirus unavailable",
            "IDS mode",
            "2 approved exception",
            "guest NIC counters",
            "zstd",
            "No-alert",
        ] {
            assert!(g.contains(needle), "{needle}");
        }
        i.failure_fallback = Some(FailurePolicy::FailClosed);
        i.payload_ids = ServiceState::NotConfigured;
        let s = build_statement(&i);
        assert!(s.entries[4].layers.is_empty());
        assert!(s.gaps.iter().any(|g| g.contains("not configured")));
        assert!(s.entries[0].statement.contains("payload IDS not configured, antivirus unavailable: mandatory-scope content that needs them is blocked"));
    }

    fn flow(instance: EveInstance, t: Option<FlowTreatment>) -> FlowRecord {
        FlowRecord {
            instance,
            flow_id: 1,
            ts: ts(),
            start: None,
            end: None,
            src: None,
            dst: None,
            proto: None,
            app_proto: None,
            iface: None,
            vlan: None,
            pkts_toserver: 3,
            pkts_toclient: 4,
            bytes_toserver: 100,
            bytes_toclient: 900,
            state: None,
            reason: None,
            alerted: false,
            client_id: None,
            treatment: t,
        }
    }

    fn event(
        action: Action,
        outcome: InspectionOutcome,
        t: Option<FlowTreatment>,
        cat: EventCategory,
    ) -> SecurityEvent {
        SecurityEvent {
            id: EventId("x".into()),
            source_ts: ts(),
            ingest_ts: ts(),
            component: Component::NetworkSuricata,
            category: cat,
            severity: Severity::Low,
            src: None,
            dst: None,
            proto: None,
            iface: None,
            vlan: None,
            rule: Some(RuleRef {
                source: "et_open".into(),
                sid: 7,
                rev: 1,
                msg: None,
                classtype: Some("trojan".into()),
            }),
            description: String::new(),
            action,
            outcome,
            client_id: Some(ClientId::from_uuid(uuid::Uuid::nil())),
            request_id: None,
            bytes_before_action: None,
            treatment: t,
        }
    }

    #[test]
    fn counters_per_treatment() {
        let mut c = CoverageCounters::default();
        c.record_flow(&flow(
            EveInstance::Network,
            Some(FlowTreatment::DirectRoute),
        ));
        c.record_flow(&flow(
            EveInstance::Network,
            Some(FlowTreatment::ApprovedTunnel),
        ));
        c.record_flow(&flow(
            EveInstance::Payload,
            Some(FlowTreatment::TransparentInterception),
        ));
        c.record_flow(&flow(
            EveInstance::Network,
            Some(FlowTreatment::TransparentInterception),
        ));
        c.record_flow(&flow(EveInstance::Network, None));
        c.record_requests(Some(FlowTreatment::ExplicitInterception), 5, Bytes(50));
        let ti = Some(FlowTreatment::TransparentInterception);
        c.record_event(&event(
            Action::Alerted,
            InspectionOutcome::Alerted { sid: 7, rev: 1 },
            ti,
            EventCategory::PayloadIds,
        ));
        c.record_event(&event(
            Action::Blocked,
            InspectionOutcome::IpsBlocked { sid: 7, rev: 1 },
            ti,
            EventCategory::PayloadIds,
        ));
        c.record_event(&event(
            Action::Terminated,
            InspectionOutcome::MalwareDetected {
                name: "Eicar".into(),
            },
            ti,
            EventCategory::Malware,
        ));
        c.record_event(&event(
            Action::Blocked,
            InspectionOutcome::Uninspectable {
                reason: "zstd".into(),
            },
            ti,
            EventCategory::TlsLimitation,
        ));
        c.record_event(&event(
            Action::Excepted,
            InspectionOutcome::NotApplicable,
            None,
            EventCategory::PolicyException,
        ));
        c.record_event(&event(
            Action::Allowed,
            InspectionOutcome::NotApplicable,
            None,
            EventCategory::RoutedIds,
        ));
        c.record_event(&event(
            Action::Blocked,
            InspectionOutcome::NotApplicable,
            None,
            EventCategory::Firewall,
        ));

        let t = c.get(FlowTreatment::TransparentInterception);
        assert_eq!(t.inspected.bytes, Bytes(1000));
        assert_eq!(t.routed.flows, 1);
        assert_eq!((t.alerts, t.blocks, t.malware, t.incomplete), (1, 3, 1, 1));
        assert_eq!(c.unattributed.exceptions, 1);
        assert_eq!(c.unattributed.blocks, 1);
        assert_eq!(c.unattributed.routed.packets, 7);
        assert_eq!(c.total_alerts(), 1);
        assert_eq!(c.total_blocks(), 4);

        let st = c.to_filtering_stats(ts(), ts(), 5);
        assert_eq!(st.enrolled.bytes, Bytes(1050));
        assert_eq!(st.enrolled.requests, 5);
        assert_eq!(st.direct.flows, 1);
        assert_eq!(st.excluded.bytes, Bytes(1000));
        assert_eq!(
            st.top_rules,
            vec![CountRow {
                key: "et_open:7".into(),
                count: 4
            }]
        );
        assert_eq!(st.top_categories[0].count, 4);
        assert_eq!(st.top_clients.len(), 1);
        assert_eq!(
            c.get(FlowTreatment::FailureFallback),
            TreatmentCounters::default()
        );
        c.record_flow(&flow(
            EveInstance::Network,
            Some(FlowTreatment::FailureFallback),
        ));
        assert_eq!(c.failure_fallback().routed.flows, 1);
        let report = c.to_filtering_stats(ts(), ts(), 5);
        assert_eq!(report.failure_fallback.flows, 1);
        assert_eq!(
            report.failure_fallback_blocks, 0,
            "no fail-closed block yet"
        );
        // A block of fallback traffic by an IDS rule is not a block *by*
        // the failure policy.
        c.record_event(&event(
            Action::Blocked,
            InspectionOutcome::NotApplicable,
            Some(FlowTreatment::FailureFallback),
            EventCategory::RoutedIds,
        ));
        assert_eq!(
            c.to_filtering_stats(ts(), ts(), 5).failure_fallback_blocks,
            0
        );
        // pf blocks by the fail-closed rules count, whatever the treatment;
        // passes and other pf rules do not.
        let pf = |action: Action, msg: &str| SecurityEvent {
            component: Component::Firewall,
            category: EventCategory::Firewall,
            rule: Some(RuleRef {
                source: "pf".into(),
                sid: 12,
                rev: 0,
                msg: Some(msg.into()),
                classtype: None,
            }),
            ..event(
                action,
                InspectionOutcome::NotApplicable,
                Some(FlowTreatment::TransparentInterception),
                EventCategory::Firewall,
            )
        };
        c.record_event(&pf(Action::Blocked, "vop:prx:inspect-down:lan:inet"));
        c.record_event(&pf(Action::Blocked, "vop:prx:inspect-down:opt2:inet6"));
        c.record_event(&pf(Action::Allowed, "vop:prx:inspect-down:lan:inet"));
        c.record_event(&pf(Action::Blocked, "vop:iso:opt2"));
        c.record_event(&pf(Action::Blocked, "inspect-down without prefix"));
        let report = c.to_filtering_stats(ts(), ts(), 5);
        assert_eq!(report.failure_fallback_blocks, 2);
        assert_eq!(report.direct.flows, 1);
        let json = serde_json::to_value(&report).expect("json");
        assert_eq!(json["failure_fallback"]["flows"], 1);
        let back: FilteringStats = serde_json::from_value(json).expect("back");
        assert_eq!(back, report);
    }

    #[test]
    fn record_dispatch_counts_drop_details_once() {
        let mut c = CoverageCounters::default();
        let ti = Some(FlowTreatment::TransparentInterception);
        let blocked = event(
            Action::Blocked,
            InspectionOutcome::IpsBlocked { sid: 7, rev: 1 },
            ti,
            EventCategory::RoutedIds,
        );
        c.record(&Normalized::Security(Box::new(blocked.clone())));
        c.record(&Normalized::DropDetail(Box::new(blocked.clone())));
        c.record(&Normalized::DropDetail(Box::new(blocked.clone())));
        c.record(&Normalized::Observation(Box::new(blocked)));
        c.record(&Normalized::Flow(Box::new(flow(EveInstance::Payload, ti))));
        c.record(&Normalized::Ignored("stats".into()));
        assert_eq!(c.total_blocks(), 1);
        assert_eq!(
            c.get(FlowTreatment::TransparentInterception)
                .inspected
                .flows,
            1
        );
    }
}
