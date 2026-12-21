//! Requirements: QUAL-003, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e3e6cc-70ed-4792-bffa-451e36be4911
//!
//! Test support: a fake controller serving the API contracts over a Unix
//! socket in a temporary directory, typed fixtures of a healthy appliance,
//! a scripted command runner and environment builders. Compiled for tests
//! only.

use crate::remote::{CommandOutput, CommandRunner};
use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use vop_contracts::api::*;
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::capability::{CapStatus, Capability, CapabilityId};
use vop_domain::config::{AvLimits, DesiredConfig};
use vop_domain::ids::{AlarmId, RevisionId};
use vop_domain::network::{MacAddr, NicIdentity, NicKind};
use vop_domain::policy::FailurePolicy;
use vop_domain::security::Component;
use vop_domain::state::{AppState, Availability, StateSnapshot};
use vop_domain::units::Bytes;
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, CheckStatus, RemediationStatus,
    VersionInventoryEntry,
};

type Queue = VecDeque<(u16, Vec<u8>)>;
/// Request bodies received, with their `METHOD target`.
type Bodies = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A fake controller on a Unix socket.
pub struct FakeController {
    socket: String,
    routes: Arc<Mutex<HashMap<String, Queue>>>,
    requests: Arc<Mutex<Vec<String>>>,
    bodies: Bodies,
    task: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Drop for FakeController {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn key(method: &str, path: &str) -> String {
    format!("{method} {API_PREFIX}{path}")
}

impl FakeController {
    /// Starts a controller serving [`healthy`] responses.
    pub async fn start() -> FakeController {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let routes: Arc<Mutex<HashMap<String, Queue>>> = Arc::new(Mutex::new(HashMap::new()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let bodies: Bodies = Arc::new(Mutex::new(Vec::new()));
        let (r, q, b) = (
            Arc::clone(&routes),
            Arc::clone(&requests),
            Arc::clone(&bodies),
        );
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (r, q, b) = (Arc::clone(&r), Arc::clone(&q), Arc::clone(&b));
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_end = loop {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        let Ok(n) = stream.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let line = head.lines().next().unwrap_or_default();
                    let k = line
                        .rsplit_once(' ')
                        .map(|(a, _)| a.to_owned())
                        .unwrap_or_default();
                    q.lock().unwrap().push(k.clone());
                    let end = buf.len().min(head_end + len);
                    b.lock()
                        .unwrap()
                        .push((k.clone(), buf[head_end..end].to_vec()));
                    let (status, body) = {
                        let mut map = r.lock().unwrap();
                        // Exact target first, then the path without its query.
                        let route = if map.contains_key(&k) {
                            k.clone()
                        } else {
                            k.split_once('?')
                                .map(|(a, _)| a.to_owned())
                                .unwrap_or(k.clone())
                        };
                        match map.get_mut(&route) {
                            Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
                            Some(queue) if !queue.is_empty() => queue[0].clone(),
                            _ => (404, br#"{"code":"not_found"}"#.to_vec()),
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        let fake = FakeController {
            socket: path.to_string_lossy().into_owned(),
            routes,
            requests,
            bodies,
            task,
            _dir: dir,
        };
        for (method, path, value) in healthy() {
            fake.set(method, path, 200, &value);
        }
        fake.raw("GET", EXPORT_DOWNLOAD, 200, host_resource_rows().as_bytes());
        fake
    }

    /// Socket path.
    pub fn socket(&self) -> &str {
        &self.socket
    }

    /// Replaces a route with a single response.
    pub fn set(&self, method: &str, path: &str, status: u16, body: &impl Serialize) {
        self.sequence(
            method,
            path,
            vec![(status, serde_json::to_value(body).unwrap())],
        );
    }

    /// Replaces a route with a sequence (the last response repeats).
    pub fn sequence(&self, method: &str, path: &str, responses: Vec<(u16, Value)>) {
        let q = responses
            .into_iter()
            .map(|(s, v)| (s, serde_json::to_vec(&v).unwrap()))
            .collect();
        self.routes.lock().unwrap().insert(key(method, path), q);
    }

    /// Sets a raw (possibly invalid) body.
    pub fn raw(&self, method: &str, path: &str, status: u16, body: &[u8]) {
        self.routes
            .lock()
            .unwrap()
            .insert(key(method, path), VecDeque::from([(status, body.to_vec())]));
    }

    /// Requests received (`METHOD target`).
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    /// JSON bodies of the requests to `METHOD path` (relative to the API
    /// prefix), in order.
    pub fn bodies(&self, method: &str, path: &str) -> Vec<Value> {
        let k = key(method, path);
        self.bodies
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _)| *t == k)
            .map(|(_, b)| serde_json::from_slice(b).unwrap_or(Value::Null))
            .collect()
    }
}

/// A verified capability.
pub fn cap(id: CapabilityId, status: CapStatus) -> Capability {
    let mut c = Capability::unknown(id, true, true);
    c.status = status;
    c
}

/// A state snapshot.
pub fn state(s: AppState, alarms: Vec<Alarm>) -> StateSnapshot {
    StateSnapshot {
        state: s,
        reason: "fixture".into(),
        since: UtcTimestamp::now(),
        activity: None,
        failure_policy: FailurePolicy::FailClosed,
        capabilities: CapabilityId::ALL
            .iter()
            .map(|c| cap(*c, CapStatus::Verified))
            .collect(),
        alarms,
        pending_approvals: 0,
        forwarding: Availability::Available,
        protection: Availability::Available,
    }
}

/// An active alarm.
pub fn alarm(code: &str, severity: AlarmSeverity) -> Alarm {
    Alarm {
        id: AlarmId::new(),
        code: code.into(),
        severity,
        component: Component::Hypervisor,
        message: "fixture alarm".into(),
        remediation: None,
        raised_at: UtcTimestamp::now(),
        cleared_at: None,
        acknowledged_by: None,
        acknowledged_at: None,
    }
}

/// A page of `GET /events`.
pub fn events_page(events: Vec<SequencedEvent>, next_since: u64, more: bool) -> EventsPage {
    EventsPage {
        events,
        next_since,
        more,
    }
}

/// A sequenced event stamped now.
pub fn seq_event(seq: u64, event: vop_domain::events::DomainEvent) -> SequencedEvent {
    SequencedEvent {
        seq,
        at: UtcTimestamp::now(),
        event,
    }
}

/// A NIC identity.
pub fn nic(name: &str, last: u8) -> NicIdentity {
    NicIdentity {
        pci_path: format!("0000:0{last}:00.0"),
        perm_mac: MacAddr([2, 0, 0, 0, 0, last]),
        name: name.into(),
        kind: NicKind::Ethernet,
    }
}

/// A version entry.
pub fn version(component: &str, compatible: Option<bool>) -> VersionInventoryEntry {
    VersionInventoryEntry {
        component: component.into(),
        installed: Some("1.0".into()),
        available: None,
        compatible,
        qualified: false,
        checked_at: UtcTimestamp::now(),
        source: "fixture".into(),
        status: CheckStatus::Ok,
    }
}

/// An advisory.
pub fn advisory(
    severity: AdvisorySeverity,
    applicable: Applicability,
    remediation: RemediationStatus,
) -> Advisory {
    Advisory {
        id: "CVE-2026-0001".into(),
        source: AdvisorySource::Opnsense,
        component: "squid".into(),
        severity,
        cvss: None,
        applicable,
        affected_versions: "*".into(),
        remediation,
        assessed_at: Some(UtcTimestamp::now()),
    }
}

/// A CA status with one active generation.
pub fn ca(fp: &str) -> CaStatus {
    let now = UtcTimestamp::now();
    CaStatus {
        zip_sha256: None,
        install_script_sha256: None,
        generations: vec![CaGenerationView {
            generation: 1,
            state: CaGenerationState::Active,
            subject: "CN=vOPNsense inspection CA".into(),
            serial_hex: "01".into(),
            fp_sha256: fp.into(),
            not_before: now,
            not_after: now,
            clients: 0,
        }],
        rotation: None,
        enroll_page: EnrollPageStatus {
            setup_ready: false,
            setup_issue: None,
            pac_urls: vec![],
            enabled: false,
            networks: vec![],
            port: 8080,
            urls: vec![],
            disable_at: None,
            downloads: 0,
        },
    }
}

/// The applied configuration with a WAN NIC.
pub fn config_view(with_wan: bool) -> ConfigView {
    let mut config = DesiredConfig::default();
    if with_wan {
        config.interfaces.wan = Some(nic("enp1s0", 1));
        config.interfaces.lan = Some(nic("enp2s0", 2));
    }
    ConfigView {
        revision: Some(RevisionId(3)),
        config,
        applied_at: None,
    }
}

/// A validation report.
pub fn validation(valid: bool) -> ValidationReport {
    ValidationReport {
        valid,
        issues: if valid {
            vec![]
        } else {
            vec![ValidationIssue {
                path: "interfaces.lan".into(),
                severity: IssueSeverity::Error,
                message: "the LAN role uses the WAN NIC".into(),
                req: "NET-002".into(),
            }]
        },
    }
}

/// Components `GET /versions` reports on the healthy fixture (each at
/// version `1.0`).
pub const HEALTHY_COMPONENTS: &[&str] = &[
    "opnsense", "os-squid", "squid", "suricata", "clamav", "c-icap",
];

/// The independent guest inventory matching [`healthy`].
pub fn healthy_inventory() -> String {
    HEALTHY_COMPONENTS
        .iter()
        .map(|c| format!("{c} 1.0\n"))
        .collect()
}

/// Operation id of the fake telemetry export.
pub const EXPORT_OP: &str = "00000000-0000-4000-8000-0000000000e1";
/// `GET /telemetry/exports/{EXPORT_OP}`.
pub const EXPORT_ITEM: &str = "/telemetry/exports/00000000-0000-4000-8000-0000000000e1";
/// Its download target.
pub const EXPORT_DOWNLOAD: &str =
    "/telemetry/exports/00000000-0000-4000-8000-0000000000e1?download=true";

/// The export file of the fake controller: minute rows of the host
/// resource metrics during the two [`bound_trial`]s of the performance
/// tests (00:00-00:06 and 01:00-01:06 on 2026-12-01), with MS-A2 figures
/// (k10temp, amd-pstate-epp clocks, 8 GiB swap), plus a row of another
/// metric that the harness must ignore.
pub fn host_resource_rows() -> String {
    let row = |ts: &str, name: &str, labels: &str, unit: &str, v: f64, lo: f64, hi: f64| {
        serde_json::json!({
            "ts": ts, "resolution_ms": 60000, "name": name, "labels": labels, "unit": unit,
            "value": v, "min": lo, "max": hi, "samples": 30,
        })
        .to_string()
    };
    let tctl = r#"{"host":"host","sensor":"k10temp/Tctl"}"#;
    [
        row(
            "2026-12-01T00:01:00.000Z",
            "host.cpu.util",
            "{}",
            "percent",
            40.0,
            30.0,
            55.0,
        ),
        row(
            "2026-12-01T00:01:00.000Z",
            "host.cpu.temp",
            tctl,
            "celsius",
            70.0,
            60.5,
            78.375,
        ),
        row(
            "2026-12-01T00:01:00.000Z",
            "host.cpu.freq.max",
            "{}",
            "hertz",
            4.9e9,
            4.6e9,
            5.06e9,
        ),
        row(
            "2026-12-01T00:01:00.000Z",
            "host.swap.used",
            "{}",
            "bytes",
            1.5e9,
            1.5e9,
            1_560_342_528.0,
        ),
        row(
            "2026-12-01T00:01:00.000Z",
            "host.mem.pressure.some.avg10",
            "{}",
            "percent",
            0.0,
            0.0,
            0.0,
        ),
        row(
            "2026-12-01T00:01:00.000Z",
            "nic.rx.rate",
            r#"{"host":"host","iface":"enp4s0"}"#,
            "bits_per_second",
            9.4e8,
            9e8,
            9.5e8,
        ),
        row(
            "2026-12-01T01:02:00.000Z",
            "host.cpu.util",
            "{}",
            "percent",
            80.0,
            70.0,
            97.5,
        ),
        row(
            "2026-12-01T01:02:00.000Z",
            "host.cpu.temp",
            tctl,
            "celsius",
            90.0,
            85.0,
            95.375,
        ),
        row(
            "2026-12-01T01:02:00.000Z",
            "host.cpu.freq.max",
            "{}",
            "hertz",
            3.4e9,
            3.2e9,
            3.6e9,
        ),
        row(
            "2026-12-01T01:02:00.000Z",
            "host.mem.pressure.some.avg10",
            "{}",
            "percent",
            2.0,
            0.0,
            4.5,
        ),
    ]
    .join("\n")
        + "\n"
}

/// A trial evidence document recorded under the [`healthy`] configuration
/// (six minutes long).
pub fn bound_trial(started_at: &str) -> Value {
    let versions: serde_json::Map<String, Value> = HEALTHY_COMPONENTS
        .iter()
        .map(|c| ((*c).to_owned(), Value::String("1.0".into())))
        .collect();
    let finished_at = UtcTimestamp::parse_rfc3339(started_at)
        .map(|t| UtcTimestamp(t.as_millis() + 360_000).to_rfc3339())
        .unwrap_or_default();
    serde_json::json!({
        "cell": { "mode": "ids" },
        "started_at": started_at,
        "finished_at": finished_at,
        "configuration": {
            "declared_security_configuration": { "config_revision": 3, "versions": versions, "ids_mode": "ids" },
        },
    })
}

/// Writes `matrix.json` and one evidence file per trial into `run_dir`.
pub fn write_perf_run(run_dir: &std::path::Path, trials: &[Value]) {
    let mut summaries = Vec::new();
    for (i, t) in trials.iter().enumerate() {
        let rel = format!("TEST-P02/cell/trial-{}/attempt-1/evidence.json", i + 1);
        let path = run_dir.join(&rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(t).unwrap()).unwrap();
        summaries.push(serde_json::json!({ "trial": i + 1, "evidence": rel }));
    }
    let matrix = serde_json::json!({ "cells": [ { "trials": summaries } ], "report_only": [] });
    std::fs::write(
        run_dir.join("matrix.json"),
        serde_json::to_vec(&matrix).unwrap(),
    )
    .unwrap();
}

/// Responses of a healthy, operational appliance.
pub fn healthy() -> Vec<(&'static str, &'static str, Value)> {
    let now = UtcTimestamp::now();
    let limits = AvLimits::proposal(Bytes(1 << 30));
    vec![
        (
            "GET",
            paths::STATE,
            v(&state(AppState::Operational, vec![])),
        ),
        (
            "GET",
            paths::CAPABILITIES,
            v(&CapabilityList {
                capabilities: CapabilityId::ALL
                    .iter()
                    .map(|c| cap(*c, CapStatus::Verified))
                    .collect(),
            }),
        ),
        ("GET", paths::ALARMS, v(&AlarmList { alarms: vec![] })),
        ("GET", paths::EVENTS, v(&events_page(vec![], 0, false))),
        (
            "POST",
            paths::TELEMETRY_EXPORT,
            serde_json::json!({ "operation_id": EXPORT_OP }),
        ),
        (
            "GET",
            EXPORT_ITEM,
            serde_json::json!({
                "operation_id": EXPORT_OP, "ready": true, "size": 2048, "rows": 10,
                "download": EXPORT_DOWNLOAD,
            }),
        ),
        (
            "GET",
            paths::FAILURE_EVENTS,
            v(&FailureEventList { events: vec![] }),
        ),
        (
            "GET",
            paths::HOST_PREREQUISITES,
            v(&PrerequisiteReport {
                items: vec![PrerequisiteItem {
                    package: "qemu-system-x86".into(),
                    installed: Some("10.1".into()),
                    candidate: None,
                    satisfied: true,
                }],
                conditions: vec![],
                advisories: vec![],
                notes: vec![],
            }),
        ),
        (
            "GET",
            paths::HOST_INVENTORY,
            v(&HostInventory {
                collected_at: now,
                os: "Ubuntu 26.04".into(),
                kernel: "7.0".into(),
                cpus: 16,
                memory: Bytes(32 << 30),
                kvm: true,
                iommu: true,
                nics: vec![NicInfo {
                    identity: nic("enp1s0", 1),
                    driver: "igc".into(),
                    carrier: Some(true),
                    speed_mbps: Some(2500),
                    addresses: vec![],
                    default_route: false,
                    iommu_group: None,
                    sriov: false,
                    role: None,
                    master: None,
                    networkd_file: None,
                    nm_state: None,
                    nm_connection: None,
                }],
                fs_total: None,
                fs_free: None,
                advisories: vec![],
                qualification_fingerprint: String::new(),
                qualification_profile: Default::default(),
            }),
        ),
        (
            "GET",
            paths::VERSIONS,
            v(&VersionsReport {
                inventory: HEALTHY_COMPONENTS
                    .iter()
                    .map(|c| version(c, Some(true)))
                    .collect(),
                qualification: None,
            }),
        ),
        (
            "GET",
            paths::ADVISORIES,
            v(&AdvisoryList {
                advisories: vec![],
                fetched_at: Some(now),
            }),
        ),
        (
            "GET",
            paths::UPDATES,
            v(&UpdatesReport {
                checked_at: Some(now),
                items: vec![],
            }),
        ),
        (
            "GET",
            paths::FAILURE,
            v(&FailureStatus {
                policy: FailurePolicy::FailClosed,
                disclosures: vec![],
                active: None,
            }),
        ),
        ("GET", paths::CA, v(&ca(&"ab".repeat(32)))),
        (
            "GET",
            paths::AV_LIMITS,
            v(&AvLimitsReport {
                proposal_memory: None,
                configured: limits.clone(),
                effective: Some(limits),
                verified_at: Some(now),
                mismatches: vec![],
                budget: Bytes(1 << 30),
                provenance: None,
                supported_formats: vec![],
            }),
        ),
        (
            "GET",
            paths::OPERATIONS,
            v(&OperationList { operations: vec![] }),
        ),
        ("GET", paths::ATTENTION, v(&AttentionList { items: vec![] })),
        ("GET", paths::CONFIG, v(&config_view(true))),
        (
            "POST",
            paths::CONFIG_DRAFTS,
            v(&DraftView {
                id: RevisionId(7),
                replaced_by: None,
                base: Some(RevisionId(3)),
                status: RevisionStatus::Draft,
                config: config_view(true).config,
                issues: vec![],
            }),
        ),
        ("POST", "/config/drafts/7/validate", v(&validation(false))),
        (
            "POST",
            "/config/drafts/7/discard",
            serde_json::json!({ "ok": true }),
        ),
        (
            "GET",
            paths::CACHE_CAPACITY,
            serde_json::json!({ "used": 0 }),
        ),
    ]
}

fn v<T: Serialize>(x: &T) -> Value {
    serde_json::to_value(x).unwrap()
}

type Script = dyn Fn(&[String]) -> std::io::Result<CommandOutput> + Send + Sync;

/// A scripted command runner recording every argv.
pub struct FakeCommands {
    script: Box<Script>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl FakeCommands {
    /// Every command exits with `status`.
    pub fn exiting(status: i32) -> Arc<FakeCommands> {
        FakeCommands::scripted(move |_| {
            Ok(CommandOutput {
                status: Some(status),
                ..Default::default()
            })
        })
    }

    /// Custom script.
    pub fn scripted(
        f: impl Fn(&[String]) -> std::io::Result<CommandOutput> + Send + Sync + 'static,
    ) -> Arc<FakeCommands> {
        Arc::new(FakeCommands {
            script: Box::new(f),
            calls: Mutex::new(Vec::new()),
        })
    }

    /// Recorded argv lists.
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl CommandRunner for FakeCommands {
    async fn run(&self, argv: &[String], _timeout: Duration) -> std::io::Result<CommandOutput> {
        self.calls.lock().unwrap().push(argv.to_vec());
        (self.script)(argv)
    }
}

/// Minimal environment text for a socket, with extra TOML appended.
pub fn env_text(socket: &str, authorized: bool, extra: &str) -> String {
    format!(
        "schema = \"vop-qual/env/v1\"\n[authorization]\nauthorized_test_environment = {authorized}\napproved_by = \"lab operator\"\nstatement = \"isolated lab\"\n[appliance]\nname = \"appliance-01\"\napi_socket = \"{socket}\"\n{extra}"
    )
}
