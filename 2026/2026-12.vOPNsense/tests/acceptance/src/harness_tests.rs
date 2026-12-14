//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004, REL-001, REL-003
//!
//! Hermetic tests of the API checks, the runner, the soak driver and the
//! CLI against a fake controller on a Unix socket in a temporary directory,
//! a `wiremock` origin on 127.0.0.1 and a scripted command runner.

use crate::api_checks::{self, TestCtx, advisory_blocks};
use crate::catalog;
use crate::cli::{Deps, main_with};
use crate::env::QualEnv;
use crate::evidence::{EvidenceRun, HASHES_FILE};
use crate::model::{ApiCheck, OriginCheck};
use crate::origin::OriginClient;
use crate::remote::CommandRunner;
use crate::results::{StepOutcome, TestResult, Verdict};
use crate::runner::{Harness, HarnessConfig, Timing};
use crate::soak::{self, PlannedAction, SoakPlan};
use crate::testkit::*;
use crate::uds::{ApiTransport, UdsClient};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::api::*;
use vop_domain::UtcTimestamp;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::{CapStatus, CapabilityId};
use vop_domain::state::AppState;
use vop_domain::versions::{AdvisorySeverity, Applicability, RemediationStatus};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const POLL: Duration = Duration::from_millis(10);

fn client(fake: &FakeController) -> UdsClient {
    UdsClient::new(fake.socket(), Duration::from_secs(5))
}

async fn check(fake: &FakeController, c: ApiCheck) -> StepOutcome {
    let mut ctx = TestCtx::default();
    api_checks::run(&client(fake), &c, &mut ctx, POLL)
        .await
        .outcome
}

fn is_fail(o: &StepOutcome) -> bool {
    matches!(o, StepOutcome::Fail { .. })
}

fn is_blocked(o: &StepOutcome) -> bool {
    matches!(o, StepOutcome::Blocked { .. })
}

// ------------------------------------------------------------ API checks

#[tokio::test]
async fn healthy_controller_passes_every_api_check() {
    let fake = FakeController::start().await;
    let checks = [
        ApiCheck::StateReadable,
        ApiCheck::StateIn {
            states: &[AppState::Operational],
        },
        ApiCheck::WaitForState {
            states: &[AppState::Operational],
            within_secs: 1,
        },
        ApiCheck::CapabilitiesVerified {
            ids: &[CapabilityId::Proxy, CapabilityId::Cache],
        },
        ApiCheck::NoActiveCriticalAlarm,
        ApiCheck::PrerequisitesSatisfied,
        ApiCheck::HostInventoryRecorded,
        ApiCheck::VersionsCompatible,
        ApiCheck::AdvisoriesClear,
        ApiCheck::UpdatesCheckedWithin { hours: 24 },
        ApiCheck::FailurePolicyRecorded,
        ApiCheck::AvLimitsVerified,
        ApiCheck::OperationsRecorded,
        ApiCheck::AttentionRecorded,
        ApiCheck::DraftRejectsDuplicateWanLan,
    ];
    for c in checks {
        assert_eq!(check(&fake, c).await, StepOutcome::Pass, "{c:?}");
    }
    let reqs = fake.requests();
    assert!(reqs.contains(&"POST /api/v1/config/drafts".to_owned()));
    assert!(reqs.contains(&"POST /api/v1/config/drafts/7/validate".to_owned()));
    assert!(
        reqs.contains(&"POST /api/v1/config/drafts/7/discard".to_owned()),
        "draft must be discarded"
    );
}

#[tokio::test]
async fn api_failures_and_blocks() {
    let fake = FakeController::start().await;
    // state
    fake.set("GET", paths::STATE, 200, &state(AppState::Degraded, vec![]));
    assert!(is_fail(
        &check(
            &fake,
            ApiCheck::StateIn {
                states: &[AppState::Operational]
            }
        )
        .await
    ));
    assert!(is_fail(
        &check(
            &fake,
            ApiCheck::WaitForState {
                states: &[AppState::Operational],
                within_secs: 0
            }
        )
        .await
    ));
    fake.sequence(
        "GET",
        paths::STATE,
        vec![
            (
                200,
                serde_json::to_value(state(AppState::Recovering, vec![])).unwrap(),
            ),
            (503, json!({"code": "unavailable"})),
            (
                200,
                serde_json::to_value(state(AppState::Operational, vec![])).unwrap(),
            ),
        ],
    );
    let mut ctx = TestCtx::default();
    let run = api_checks::run(
        &client(&fake),
        &ApiCheck::WaitForState {
            states: &[AppState::Operational],
            within_secs: 5,
        },
        &mut ctx,
        POLL,
    )
    .await;
    assert_eq!(run.outcome, StepOutcome::Pass);
    assert_eq!(run.raw["samples"].as_array().unwrap().len(), 3);
    assert!(
        run.raw["samples"][1]["error"]
            .as_str()
            .unwrap()
            .contains("503")
    );
    fake.raw("GET", paths::STATE, 500, b"oops");
    let o = check(&fake, ApiCheck::StateReadable).await;
    assert!(is_blocked(&o), "{o:?}");
    fake.raw("GET", paths::STATE, 200, b"{\"state\":1}");
    let o = check(&fake, ApiCheck::StateReadable).await;
    assert!(
        matches!(&o, StepOutcome::Blocked { reason } if reason.contains("contract")),
        "{o:?}"
    );

    // capabilities
    fake.set(
        "GET",
        paths::CAPABILITIES,
        200,
        &CapabilityList {
            capabilities: vec![cap(CapabilityId::Proxy, CapStatus::Degraded)],
        },
    );
    let o = check(
        &fake,
        ApiCheck::CapabilitiesVerified {
            ids: &[CapabilityId::Proxy, CapabilityId::Cache],
        },
    )
    .await;
    assert!(
        matches!(&o, StepOutcome::Fail { reason } if reason.contains("proxy is degraded") && reason.contains("cache not reported")),
        "{o:?}"
    );

    // alarms
    fake.set(
        "GET",
        paths::ALARMS,
        200,
        &AlarmList {
            alarms: vec![alarm("foreign-vm", AlarmSeverity::Critical)],
        },
    );
    assert!(is_fail(
        &check(&fake, ApiCheck::NoActiveCriticalAlarm).await
    ));
    assert_eq!(
        check(
            &fake,
            ApiCheck::AlarmPresent {
                code_prefix: "foreign-vm"
            }
        )
        .await,
        StepOutcome::Pass
    );
    assert!(is_fail(
        &check(
            &fake,
            ApiCheck::AlarmPresent {
                code_prefix: "restart-limit"
            }
        )
        .await
    ));

    // prerequisites and inventory
    fake.set(
        "GET",
        paths::HOST_PREREQUISITES,
        200,
        &PrerequisiteReport {
            items: vec![PrerequisiteItem {
                package: "libvirt".into(),
                installed: None,
                candidate: None,
                satisfied: false,
            }],
            conditions: vec!["kvm".into()],
        },
    );
    let o = check(&fake, ApiCheck::PrerequisitesSatisfied).await;
    assert!(
        matches!(&o, StepOutcome::Fail { reason } if reason.contains("libvirt") && reason.contains("kvm")),
        "{o:?}"
    );
    let mut inv: Value = serde_json::from_slice(
        &client(&fake)
            .request("GET", "/api/v1/host/inventory", None)
            .await
            .unwrap()
            .body,
    )
    .unwrap();
    inv["kvm"] = json!(false);
    fake.set("GET", paths::HOST_INVENTORY, 200, &inv);
    assert!(is_fail(
        &check(&fake, ApiCheck::HostInventoryRecorded).await
    ));

    // versions
    fake.set(
        "GET",
        paths::VERSIONS,
        200,
        &VersionsReport {
            inventory: vec![],
            qualification: None,
        },
    );
    assert!(is_fail(&check(&fake, ApiCheck::VersionsCompatible).await));
    fake.set(
        "GET",
        paths::VERSIONS,
        200,
        &VersionsReport {
            inventory: vec![version("squid", None), version("opnsense", Some(true))],
            qualification: None,
        },
    );
    let o = check(&fake, ApiCheck::VersionsCompatible).await;
    assert!(
        matches!(&o, StepOutcome::Fail { reason } if reason.contains("squid")),
        "{o:?}"
    );

    // advisories
    fake.set(
        "GET",
        paths::ADVISORIES,
        200,
        &AdvisoryList {
            advisories: vec![],
            fetched_at: None,
        },
    );
    assert!(is_blocked(&check(&fake, ApiCheck::AdvisoriesClear).await));
    let critical = advisory(
        AdvisorySeverity::Critical,
        Applicability::Applicable,
        RemediationStatus::Unresolved,
    );
    fake.set(
        "GET",
        paths::ADVISORIES,
        200,
        &AdvisoryList {
            advisories: vec![critical],
            fetched_at: Some(UtcTimestamp::now()),
        },
    );
    assert!(is_fail(&check(&fake, ApiCheck::AdvisoriesClear).await));

    // updates
    fake.set(
        "GET",
        paths::UPDATES,
        200,
        &UpdatesReport {
            checked_at: None,
            items: vec![],
        },
    );
    assert!(is_fail(
        &check(&fake, ApiCheck::UpdatesCheckedWithin { hours: 24 }).await
    ));
    let old = UtcTimestamp(UtcTimestamp::now().as_millis() - 25 * 3_600_000);
    fake.set(
        "GET",
        paths::UPDATES,
        200,
        &UpdatesReport {
            checked_at: Some(old),
            items: vec![],
        },
    );
    assert!(is_fail(
        &check(&fake, ApiCheck::UpdatesCheckedWithin { hours: 24 }).await
    ));

    // AV limits
    let mut limits: Value = serde_json::from_slice(
        &client(&fake)
            .request("GET", "/api/v1/av/limits", None)
            .await
            .unwrap()
            .body,
    )
    .unwrap();
    limits["mismatches"] = json!(["max_scan_size differs"]);
    fake.set("GET", paths::AV_LIMITS, 200, &limits);
    let o = check(&fake, ApiCheck::AvLimitsVerified).await;
    assert!(
        matches!(&o, StepOutcome::Fail { reason } if reason.contains("mismatches")),
        "{o:?}"
    );
    limits["verified_at"] = Value::Null;
    fake.set("GET", paths::AV_LIMITS, 200, &limits);
    let o = check(&fake, ApiCheck::AvLimitsVerified).await;
    assert!(
        matches!(&o, StepOutcome::Fail { reason } if reason.contains("not verified")),
        "{o:?}"
    );
}

#[tokio::test]
async fn ca_checks() {
    let fake = FakeController::start().await;
    let api = client(&fake);
    let mut ctx = TestCtx::default();
    let r = api_checks::run(&api, &ApiCheck::CaFingerprintUnchanged, &mut ctx, POLL).await;
    assert!(is_blocked(&r.outcome));
    let r = api_checks::run(&api, &ApiCheck::CaIdentityRecorded, &mut ctx, POLL).await;
    assert_eq!(r.outcome, StepOutcome::Pass);
    assert_eq!(
        ctx.ca_fingerprint.as_deref(),
        Some("ab".repeat(32).as_str())
    );
    let r = api_checks::run(&api, &ApiCheck::CaFingerprintUnchanged, &mut ctx, POLL).await;
    assert_eq!(r.outcome, StepOutcome::Pass);
    fake.set("GET", paths::CA, 200, &ca(&"cd".repeat(32)));
    let r = api_checks::run(&api, &ApiCheck::CaFingerprintUnchanged, &mut ctx, POLL).await;
    assert!(matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("changed")));
    fake.set("GET", paths::CA, 200, &ca("short"));
    let r = api_checks::run(&api, &ApiCheck::CaFingerprintUnchanged, &mut ctx, POLL).await;
    assert!(is_fail(&r.outcome));
    assert!(is_fail(
        &api_checks::run(&api, &ApiCheck::CaIdentityRecorded, &mut ctx, POLL)
            .await
            .outcome
    ));
    let mut none = ca("x");
    none.generations.clear();
    fake.set("GET", paths::CA, 200, &none);
    let r = api_checks::run(&api, &ApiCheck::CaIdentityRecorded, &mut ctx, POLL).await;
    assert!(matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("no active")));
    let mut two = ca(&"ab".repeat(32));
    two.generations.push(two.generations[0].clone());
    fake.set("GET", paths::CA, 200, &two);
    let r = api_checks::run(&api, &ApiCheck::CaIdentityRecorded, &mut ctx, POLL).await;
    assert!(matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("2 active")));
}

#[tokio::test]
async fn draft_check_paths() {
    let fake = FakeController::start().await;
    fake.set("POST", "/config/drafts/7/validate", 200, &validation(true));
    let o = check(&fake, ApiCheck::DraftRejectsDuplicateWanLan).await;
    assert!(
        matches!(&o, StepOutcome::Fail { reason } if reason.contains("accepted")),
        "{o:?}"
    );
    fake.raw("POST", "/config/drafts/7/validate", 500, b"{}");
    assert!(is_blocked(
        &check(&fake, ApiCheck::DraftRejectsDuplicateWanLan).await
    ));
    fake.set(
        "POST",
        paths::CONFIG_DRAFTS,
        422,
        &json!({"code": "validation_failed"}),
    );
    assert_eq!(
        check(&fake, ApiCheck::DraftRejectsDuplicateWanLan).await,
        StepOutcome::Pass
    );
    fake.set(
        "POST",
        paths::CONFIG_DRAFTS,
        409,
        &json!({"code": "conflict"}),
    );
    assert!(is_blocked(
        &check(&fake, ApiCheck::DraftRejectsDuplicateWanLan).await
    ));
    fake.set("GET", paths::CONFIG, 200, &config_view(false));
    let o = check(&fake, ApiCheck::DraftRejectsDuplicateWanLan).await;
    assert!(
        matches!(&o, StepOutcome::Blocked { reason } if reason.contains("no WAN")),
        "{o:?}"
    );
    // transport failure: controller gone
    let gone = UdsClient::new("/nonexistent/vop-qual.sock", Duration::from_millis(200));
    let r = api_checks::run(
        &gone,
        &ApiCheck::StateReadable,
        &mut TestCtx::default(),
        POLL,
    )
    .await;
    assert!(
        matches!(&r.outcome, StepOutcome::Blocked { reason } if reason.contains("controller API unavailable"))
    );
}

#[test]
fn stricter_advisory_rule() {
    let unknown = advisory(
        AdvisorySeverity::Unknown,
        Applicability::Applicable,
        RemediationStatus::Unresolved,
    );
    assert!(advisory_blocks(&unknown));
    let mitigated = advisory(
        AdvisorySeverity::Unknown,
        Applicability::Applicable,
        RemediationStatus::Mitigated,
    );
    assert!(!advisory_blocks(&mitigated));
    let low = advisory(
        AdvisorySeverity::Low,
        Applicability::Applicable,
        RemediationStatus::Unresolved,
    );
    assert!(!advisory_blocks(&low));
}

// --------------------------------------------------------------- runner

fn harness(
    fake: &FakeController,
    env: &str,
    cli_authorized: bool,
    commands: Arc<FakeCommands>,
) -> Harness {
    Harness::new(HarnessConfig {
        env: QualEnv::parse(env).unwrap(),
        env_sha256: "0".repeat(64),
        cli_authorized,
        api: Arc::new(client(fake)),
        commands,
        timing: Timing {
            poll: POLL,
            origin_timeout: Duration::from_secs(5),
        },
        run_id: "run-1".into(),
    })
}

async fn run_one(h: &Harness, id: &str, root: &Path) -> (TestResult, std::path::PathBuf) {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let run = EvidenceRun::create(root, &format!("r{n}-{id}")).unwrap();
    let dir = run.begin_test(id).unwrap();
    let def = catalog::find(id).unwrap();
    let r = h.run_test(def, &dir, &[]).await.unwrap();
    (r, dir.dir().to_path_buf())
}

fn actions(ids: &[&str]) -> String {
    ids.iter()
        .map(|id| {
            format!(
                "[[action]]\nid = \"{id}\"\nendpoint = \"appliance\"\nargv = [\"/opt/qual/{id}\"]\n"
            )
        })
        .collect()
}

const AT34_ACTIONS: &[&str] = &[
    "at34.ca-properties",
    "at34.restarts-reprovision",
    "at34.export-both-guis",
    "at34.missing-key",
];

#[tokio::test]
async fn unauthorized_tests_are_blocked_without_contact() {
    let fake = FakeController::start().await;
    let root = tempfile::tempdir().unwrap();
    let env = env_text(fake.socket(), true, &actions(AT34_ACTIONS));
    let cmds = FakeCommands::exiting(0);
    let h = harness(&fake, &env, false, Arc::clone(&cmds));
    let (r, dir) = run_one(&h, "AT-34", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("--authorized-test-environment"))
    );
    assert!(
        r.steps
            .iter()
            .all(|s| s.outcome == StepOutcome::NotExecuted)
    );
    assert!(
        dir.join("result.json").is_file()
            && dir.join("procedure.md").is_file()
            && dir.join(HASHES_FILE).is_file()
    );

    let env_unauth = env_text(fake.socket(), false, &actions(AT34_ACTIONS));
    let h = harness(&fake, &env_unauth, true, Arc::clone(&cmds));
    let (r, _) = run_one(&h, "AT-34", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("does not declare"))
    );
    let run = EvidenceRun::create(root.path(), "snap").unwrap();
    assert!(h.snapshot(&run).await.unwrap().is_empty());
    assert!(
        fake.requests().is_empty(),
        "nothing may be contacted without authorization"
    );
    assert!(cmds.calls().is_empty());
}

#[tokio::test]
async fn missing_endpoints_block_before_any_step() {
    let fake = FakeController::start().await;
    let root = tempfile::tempdir().unwrap();
    let cmds = FakeCommands::exiting(0);
    let h = harness(
        &fake,
        &env_text(fake.socket(), true, ""),
        true,
        Arc::clone(&cmds),
    );
    let (r, _) = run_one(&h, "AT-34", root.path()).await;
    let Verdict::Blocked { reason } = &r.verdict else {
        panic!("{:?}", r.verdict)
    };
    for a in AT34_ACTIONS {
        assert!(reason.contains(a), "{reason}");
    }
    let (r, _) = run_one(&h, "AT-17", root.path()).await;
    assert!(matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("no [[origin]]")));
    let (r, _) = run_one(&h, "FG-07", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("loadgen_evidence_root"))
    );
    let (r, _) = run_one(&h, "AT-33", root.path()).await;
    assert!(matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("soak_mix")));
    let mix = concat!(env!("CARGO_MANIFEST_DIR"), "/../soak/mix.toml");
    let h = harness(
        &fake,
        &env_text(
            fake.socket(),
            true,
            &format!("[tools]\nsoak_mix = \"{mix}\"\n"),
        ),
        true,
        Arc::clone(&cmds),
    );
    let (r, _) = run_one(&h, "AT-33", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("soak.ids-to-ips")),
        "{:?}",
        r.verdict
    );
    let h = harness(
        &fake,
        &env_text(
            fake.socket(),
            true,
            "[tools]\nsoak_mix = \"/nonexistent/mix.toml\"\n",
        ),
        true,
        Arc::clone(&cmds),
    );
    let (r, _) = run_one(&h, "AT-33", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("cannot read soak mix"))
    );
    assert!(cmds.calls().is_empty());
}

#[tokio::test]
async fn api_and_lab_action_procedure_passes() {
    let fake = FakeController::start().await;
    let root = tempfile::tempdir().unwrap();
    let cmds = FakeCommands::exiting(0);
    let h = harness(
        &fake,
        &env_text(fake.socket(), true, &actions(AT34_ACTIONS)),
        true,
        Arc::clone(&cmds),
    );
    let run = EvidenceRun::create(root.path(), "snap").unwrap();
    let snap = h.snapshot(&run).await.unwrap();
    assert_eq!(snap.len(), crate::runner::SNAPSHOT_PATHS.len());
    assert!(run.dir().join("appliance/versions.json").is_file());
    let (r, dir) = run_one(&h, "AT-34", root.path()).await;
    assert_eq!(r.verdict, Verdict::Pass, "{:#?}", r.steps);
    assert!(
        r.steps
            .iter()
            .all(|s| s.outcome == StepOutcome::Pass && s.started_at.is_some())
    );
    assert_eq!(cmds.calls().len(), 4);
    assert_eq!(cmds.calls()[0], vec!["/opt/qual/at34.ca-properties"]);
    assert_eq!(r.steps[1].log.as_deref(), Some("logs/step-02.log"));
    assert!(dir.join("logs/step-02.log").is_file());
    let saved: TestResult =
        serde_json::from_slice(&std::fs::read(dir.join("result.json")).unwrap()).unwrap();
    assert_eq!(saved.verdict, Verdict::Pass);
    assert_eq!(
        saved.requirements,
        vec!["CERT-001", "CERT-002", "DAT-003", "DAT-004"]
    );
    assert_eq!(saved.configuration["environment_sha256"], "0".repeat(64));
    assert!(
        std::fs::read_to_string(dir.join("procedure.md"))
            .unwrap()
            .contains("**PASS**")
    );
    let skipped = h.skipped(catalog::find("AT-34").unwrap(), "operator");
    assert!(matches!(skipped.verdict, Verdict::Skipped { .. }));
}

#[tokio::test]
async fn failing_observation_stops_the_procedure() {
    let fake = FakeController::start().await;
    fake.sequence(
        "GET",
        paths::CA,
        vec![
            (200, serde_json::to_value(ca(&"ab".repeat(32))).unwrap()),
            (200, serde_json::to_value(ca(&"ef".repeat(32))).unwrap()),
        ],
    );
    let root = tempfile::tempdir().unwrap();
    let cmds = FakeCommands::exiting(0);
    let h = harness(
        &fake,
        &env_text(fake.socket(), true, &actions(AT34_ACTIONS)),
        true,
        Arc::clone(&cmds),
    );
    let (r, _) = run_one(&h, "AT-34", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Fail { reason } if reason.starts_with("step 5:")),
        "{:?}",
        r.verdict
    );
    assert_eq!(r.steps[5].outcome, StepOutcome::NotExecuted);
    assert_eq!(r.steps[6].outcome, StepOutcome::NotExecuted);
    assert_eq!(cmds.calls().len(), 2);
}

#[tokio::test]
async fn lab_action_blocked_failed_or_unrunnable() {
    let fake = FakeController::start().await;
    let root = tempfile::tempdir().unwrap();
    let env = env_text(fake.socket(), true, &actions(AT34_ACTIONS));
    let h = harness(&fake, &env, true, FakeCommands::exiting(4));
    let (r, _) = run_one(&h, "AT-34", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("exit 4")),
        "{:?}",
        r.verdict
    );
    let h = harness(&fake, &env, true, FakeCommands::exiting(1));
    let (r, _) = run_one(&h, "AT-34", root.path()).await;
    assert!(matches!(&r.verdict, Verdict::Fail { reason } if reason.contains("status 1")));
    let h = harness(
        &fake,
        &env,
        true,
        FakeCommands::scripted(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such file",
            ))
        }),
    );
    let (r, _) = run_one(&h, "AT-34", root.path()).await;
    assert!(matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("cannot execute")));
}

#[tokio::test]
async fn performance_matrix_through_loadgen_binary() {
    let fake = FakeController::start().await;
    let root = tempfile::tempdir().unwrap();
    let perf = tempfile::tempdir().unwrap();
    let env = env_text(
        fake.socket(),
        true,
        &format!(
            "[tools]\nloadgen = \"/opt/vop/bin/vop-loadgen\"\nloadgen_evidence_root = \"{}\"\nloadgen_run_id = \"perf-1\"\n",
            perf.path().display()
        ),
    );
    let cmds = FakeCommands::exiting(0);
    let h = harness(&fake, &env, true, Arc::clone(&cmds));
    let (r, _) = run_one(&h, "AT-32", root.path()).await;
    assert_eq!(r.verdict, Verdict::Pass);
    assert_eq!(
        cmds.calls()[0][..2],
        ["/opt/vop/bin/vop-loadgen".to_owned(), "matrix".to_owned()]
    );
    let h = harness(&fake, &env, true, FakeCommands::exiting(3));
    let (r, _) = run_one(&h, "FG-07", root.path()).await;
    assert!(matches!(r.verdict, Verdict::Fail { .. }));
}

// --------------------------------------------------------------- origin

async fn origin_server(log_entries: usize) -> MockServer {
    let server = MockServer::start().await;
    let body = b"x".to_vec();
    let sha = hex::encode(Sha256::digest(&body));
    Mock::given(method("GET"))
        .and(path("/healthz"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok\n"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hash/1/at17-one"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sha))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/obj/1/at17-one"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/admin/stats"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"last_id": 10, "entries": 10})),
        )
        .mount(&server)
        .await;
    let entries: Vec<Value> = (0..log_entries)
        .map(|i| json!({"id": 11 + i, "path": format!("/obj/{i}/s"), "bytes_sent": 1, "outcome": "completed", "status": 200}))
        .chain([json!({"id": 99, "path": "/obj/9/s", "bytes_sent": 0, "outcome": "completed", "status": 304})])
        .collect();
    Mock::given(method("GET"))
        .and(path("/admin/log"))
        .respond_with(ResponseTemplate::new(200).set_body_json(entries))
        .mount(&server)
        .await;
    server
}

fn origin_toml(uri: &str) -> String {
    format!(
        "[[origin]]\nname = \"origin-a\"\nbase_url = \"{uri}\"\nadmin_url = \"{uri}\"\nadmin_token_env = \"VOP_QUAL_TEST_UNSET_TOKEN\"\nfamily = \"dual\"\n"
    )
}

#[tokio::test]
async fn origin_evidence_proves_cache_behaviour() {
    let fake = FakeController::start().await;
    let root = tempfile::tempdir().unwrap();
    let server = origin_server(4).await;
    let env = env_text(
        fake.socket(),
        true,
        &format!(
            "{}{}",
            origin_toml(&server.uri()),
            actions(&["at17.boundary-objects", "at17.default-32gib"])
        ),
    );
    // AT-17 lab actions run on an enrolled LAN client over SSH.
    let client_toml = "[[client]]\nname = \"lan-1\"\nos = \"ubuntu\"\nrole = \"enrolled\"\ntransport = \"ssh\"\naccess = { host = \"192.0.2.5\", user = \"qual\" }\n";
    let env = format!(
        "{}{client_toml}",
        env.replace("endpoint = \"appliance\"", "endpoint = \"lan-1\"")
    );
    let cmds = FakeCommands::exiting(0);
    let h = harness(&fake, &env, true, Arc::clone(&cmds));
    let (r, _) = run_one(&h, "AT-17", root.path()).await;
    assert_eq!(r.verdict, Verdict::Pass, "{:#?}", r.steps);
    assert_eq!(cmds.calls()[0][0], "ssh");
    assert_eq!(r.steps[2].raw["last_id"], 10);
    assert_eq!(r.steps[4].raw["count"], 4);

    let server3 = origin_server(3).await;
    let env3 = env.replace(&server.uri(), &server3.uri());
    let h = harness(&fake, &env3, true, FakeCommands::exiting(0));
    let (r, _) = run_one(&h, "AT-17", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Fail { reason } if reason.contains("expected 4..=4")),
        "{:?}",
        r.verdict
    );

    let dead = env.replace(&server.uri(), "http://127.0.0.1:9");
    let h = harness(&fake, &dead, true, FakeCommands::exiting(0));
    let (r, _) = run_one(&h, "AT-17", root.path()).await;
    assert!(
        matches!(&r.verdict, Verdict::Blocked { reason } if reason.contains("origin `origin-a` unavailable"))
    );
}

#[tokio::test]
async fn origin_client_edge_cases() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/healthz"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hash/2/s"))
        .respond_with(ResponseTemplate::new(200).set_body_string("00"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/obj/2/s"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ab".to_vec()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/hash/3/s"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/obj/3/s"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/admin/stats"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let env = QualEnv::parse(&env_text("/x.sock", true, &origin_toml(&server.uri()))).unwrap();
    let c = OriginClient::new(&env.origins[0], Duration::from_secs(5)).unwrap();
    let mut ctx = TestCtx::default();
    assert!(is_fail(
        &c.run(&OriginCheck::Healthy, &mut ctx).await.outcome
    ));
    assert!(is_fail(
        &c.run(
            &OriginCheck::ObjectIntegrity { size: 2, seed: "s" },
            &mut ctx
        )
        .await
        .outcome
    ));
    assert!(is_blocked(
        &c.run(
            &OriginCheck::ObjectIntegrity { size: 3, seed: "s" },
            &mut ctx
        )
        .await
        .outcome
    ));
    assert!(is_blocked(
        &c.run(
            &OriginCheck::ObjectIntegrity {
                size: u64::MAX,
                seed: "s"
            },
            &mut ctx
        )
        .await
        .outcome
    ));
    assert!(is_blocked(
        &c.run(&OriginCheck::Mark { name: "m" }, &mut ctx)
            .await
            .outcome
    ));
    let o = c
        .run(
            &OriginCheck::BodyRequestsSince {
                mark: "m",
                path_prefix: "/",
                min: 0,
                max: 1,
            },
            &mut ctx,
        )
        .await;
    assert!(
        matches!(&o.outcome, StepOutcome::Blocked { reason } if reason.contains("not recorded"))
    );
}

// ----------------------------------------------------------------- soak

fn soak_env(socket: &str) -> QualEnv {
    QualEnv::parse(&env_text(
        socket,
        true,
        &actions(&["soak.load", "soak.event"]),
    ))
    .unwrap()
}

fn short_plan(grace_all: bool) -> SoakPlan {
    let ms = Duration::from_millis;
    SoakPlan {
        duration: ms(300),
        sample_interval: ms(40),
        sample_paths: vec![paths::CACHE_CAPACITY.into()],
        gui_interval: ms(100),
        gui_paths: vec![paths::ALARMS.into(), paths::CAPABILITIES.into()],
        loads: vec![PlannedAction {
            action: "soak.load".into(),
            start: ms(0),
            grace: ms(0),
            timeout: ms(1000),
        }],
        events: vec![PlannedAction {
            action: "soak.event".into(),
            start: if grace_all { ms(0) } else { ms(100) },
            grace: if grace_all { ms(10_000) } else { ms(50) },
            timeout: ms(1000),
        }],
    }
}

async fn soak_run(
    fake: &FakeController,
    plan: &SoakPlan,
    cmds: Arc<FakeCommands>,
) -> (crate::api_checks::StepRun, Vec<Value>) {
    let env = soak_env(fake.socket());
    let prepared = soak::prepare_all(&env, plan).unwrap();
    let mut lines = Vec::new();
    let mut sink = |b: &[u8]| lines.push(serde_json::from_slice::<Value>(b).unwrap());
    let api: Arc<dyn ApiTransport> = Arc::new(client(fake));
    let commands: Arc<dyn CommandRunner> = cmds;
    let r = soak::run(api, commands, plan, prepared, &mut sink).await;
    (r, lines)
}

#[tokio::test]
async fn soak_passes_on_a_healthy_appliance() {
    let fake = FakeController::start().await;
    let cmds = FakeCommands::exiting(0);
    let (r, lines) = soak_run(&fake, &short_plan(false), Arc::clone(&cmds)).await;
    assert_eq!(r.outcome, StepOutcome::Pass, "{}", r.observed);
    assert!(lines.len() >= 3, "{}", lines.len());
    assert_eq!(lines[0]["state"], "operational");
    assert_eq!(lines[0]["resources"]["/cache/capacity"]["body"]["used"], 0);
    assert_eq!(cmds.calls().len(), 2);
    assert!(r.raw["gui_reads"].as_u64().unwrap() >= 2);
    assert!(
        String::from_utf8(r.log.unwrap())
            .unwrap()
            .contains("=== soak.event ===")
    );
}

#[tokio::test]
async fn soak_failures() {
    let fake = FakeController::start().await;
    fake.set(
        "GET",
        paths::STATE,
        200,
        &state(
            AppState::Degraded,
            vec![alarm("x", AlarmSeverity::Critical)],
        ),
    );
    let (r, lines) = soak_run(&fake, &short_plan(false), FakeCommands::exiting(0)).await;
    assert!(
        matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("unexplained") && reason.contains("critical alarm x"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l["problems"].as_array().is_some_and(|p| !p.is_empty()))
    );
    // degradation fully inside an event's grace window is explained, but the
    // final state must still be operational
    let (r, lines) = soak_run(&fake, &short_plan(true), FakeCommands::exiting(0)).await;
    assert!(
        matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("final state")),
        "{:?}",
        r.outcome
    );
    assert!(lines.iter().all(|l| l["explained_by_event"] == true));
    fake.raw("GET", paths::STATE, 200, b"{}");
    let (r, _) = soak_run(&fake, &short_plan(false), FakeCommands::exiting(0)).await;
    assert!(matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("contract")));
    fake.raw("GET", paths::STATE, 503, b"{}");
    let (r, _) = soak_run(&fake, &short_plan(false), FakeCommands::exiting(0)).await;
    assert!(matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("HTTP 503")));

    let healthy = FakeController::start().await;
    let (r, _) = soak_run(&healthy, &short_plan(false), FakeCommands::exiting(2)).await;
    assert!(matches!(&r.outcome, StepOutcome::Fail { reason } if reason.contains("soak.load")));
    let (r, _) = soak_run(&healthy, &short_plan(false), FakeCommands::exiting(4)).await;
    assert!(is_blocked(&r.outcome));
    let (r, _) = soak_run(
        &healthy,
        &short_plan(false),
        FakeCommands::scripted(|_| Err(std::io::Error::other("boom"))),
    )
    .await;
    assert!(matches!(&r.outcome, StepOutcome::Blocked { reason } if reason.contains("boom")));
    let env = QualEnv::parse(&env_text(healthy.socket(), true, "")).unwrap();
    let missing = soak::prepare_all(&env, &short_plan(false)).unwrap_err();
    assert_eq!(missing.len(), 2);
}

// ------------------------------------------------------------------ CLI

struct TestDeps(Arc<FakeCommands>);

impl Deps for TestDeps {
    fn api(&self, socket: &str) -> Arc<dyn ApiTransport> {
        Arc::new(UdsClient::new(socket, Duration::from_secs(5)))
    }
    fn commands(&self) -> Arc<dyn CommandRunner> {
        self.0.clone()
    }
    fn timing(&self) -> Timing {
        Timing {
            poll: POLL,
            origin_timeout: Duration::from_secs(5),
        }
    }
}

async fn cli(args: &[&str]) -> (u8, String, String) {
    let deps = TestDeps(FakeCommands::exiting(0));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let argv: Vec<OsString> = std::iter::once("vop-qual")
        .chain(args.iter().copied())
        .map(OsString::from)
        .collect();
    let code = main_with(argv, &mut out, &mut err, &deps).await;
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[tokio::test]
async fn cli_list_help_and_usage() {
    let (code, out, _) = cli(&["list"]).await;
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), 47);
    assert!(out.starts_with("AT-01  "));
    let (code, out, _) = cli(&["list", "--json"]).await;
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 47);
    assert_eq!(v[46]["id"], "FG-08");
    let (code, out, _) = cli(&["--help"]).await;
    assert_eq!(code, 0);
    assert!(out.contains("--authorized-test-environment"));
    let (code, _, err) = cli(&["bogus"]).await;
    assert_eq!(code, 64);
    assert!(!err.is_empty());
    let (code, _, err) = cli(&["acceptance"]).await;
    assert_eq!((code, err.contains("--env")), (64, true));
    let (code, _, _) = cli(&["acceptance", "--test", "FG-01", "--env", "/x"]).await;
    assert_eq!(code, 64);
    let (code, _, err) = cli(&["acceptance", "--env", "/nonexistent/env.toml"]).await;
    assert_eq!(code, 78, "{err}");
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, "schema = \"nope\"\n[authorization]\nauthorized_test_environment = false\n[appliance]\nname = \"a\"\n").unwrap();
    let (code, _, err) = cli(&["acceptance", "--env", bad.to_str().unwrap()]).await;
    assert_eq!(code, 78);
    assert!(err.contains("schema"));
    let ok = dir.path().join("ok.toml");
    std::fs::write(&ok, env_text("/x.sock", false, "")).unwrap();
    let (code, _, err) = cli(&["acceptance", "--env", ok.to_str().unwrap()]).await;
    assert_eq!(code, 78);
    assert!(err.contains("no evidence location"));
    let (code, _, _) = cli(&[
        "acceptance",
        "--env",
        ok.to_str().unwrap(),
        "--evidence-dir",
        "/tmp",
        "--run-id",
        "../x",
    ])
    .await;
    assert_eq!(code, 64);
}

#[tokio::test]
async fn cli_unauthorized_suite_is_all_blocked_with_evidence() {
    let fake = FakeController::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env_path = dir.path().join("env.toml");
    std::fs::write(&env_path, env_text(fake.socket(), true, "")).unwrap();
    let ev = dir.path().join("evidence");
    let (code, out, err) = cli(&[
        "acceptance",
        "--env",
        env_path.to_str().unwrap(),
        "--evidence-dir",
        ev.to_str().unwrap(),
        "--run-id",
        "run-a",
    ])
    .await;
    assert_eq!(code, 4, "{err}");
    assert!(
        out.contains("pass 0, fail 0, blocked 39, skipped 0"),
        "{out}"
    );
    let run = ev.join("run-a");
    for f in [
        "run.json",
        "environment.json",
        "summary.json",
        "summary.md",
        HASHES_FILE,
        "AT-01/result.json",
        "AT-39/procedure.md",
    ] {
        assert!(run.join(f).is_file(), "{f}");
    }
    assert!(!run.join("appliance").exists());
    let summary: Value =
        serde_json::from_slice(&std::fs::read(run.join("summary.json")).unwrap()).unwrap();
    assert_eq!(
        summary["counts"],
        json!({"total": 39, "pass": 0, "fail": 0, "blocked": 39, "skipped": 0})
    );
    assert!(
        summary["not_authorized"]
            .as_str()
            .unwrap()
            .contains("--authorized-test-environment")
    );
    assert!(fake.requests().is_empty());
    // same run id again: evidence is write-once
    let (code, _, err) = cli(&[
        "acceptance",
        "--env",
        env_path.to_str().unwrap(),
        "--evidence-dir",
        ev.to_str().unwrap(),
        "--run-id",
        "run-a",
    ])
    .await;
    assert_eq!(code, 70, "{err}");
}

#[tokio::test]
async fn cli_authorized_feasibility_pass_fail_and_skip() {
    let fake = FakeController::start().await;
    let dir = tempfile::tempdir().unwrap();
    let env_path = dir.path().join("env.toml");
    let text = env_text(fake.socket(), true, "").replacen(
        "schema = \"vop-qual/env/v1\"\n",
        &format!(
            "schema = \"vop-qual/env/v1\"\nevidence_dir = \"{}\"\n",
            dir.path().join("ev").display()
        ),
        1,
    );
    std::fs::write(&env_path, text).unwrap();
    let env = env_path.to_str().unwrap();
    let (code, out, err) = cli(&[
        "feasibility",
        "--env",
        env,
        "--authorized-test-environment",
        "--only",
        "FG-03",
        "--json",
    ])
    .await;
    assert_eq!(code, 0, "{out}{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["counts"]["pass"], 1);
    assert_eq!(v["tests"][0]["verdict"], "pass");
    let run_dir = Path::new(v["evidence_dir"].as_str().unwrap()).to_path_buf();
    assert!(run_dir.join("appliance/state.json").is_file());

    fake.set(
        "GET",
        paths::VERSIONS,
        200,
        &VersionsReport {
            inventory: vec![version("squid", Some(false))],
            qualification: None,
        },
    );
    let (code, out, _) = cli(&[
        "feasibility",
        "--env",
        env,
        "--authorized-test-environment",
        "--test",
        "FG-03,FG-01",
        "--skip",
        "FG-01",
    ])
    .await;
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("pass 0, fail 1, blocked 0, skipped 1"),
        "{out}"
    );
    assert!(out.contains("FG-03  FAIL"));
    let (code, out, _) = cli(&["performance", "--env", env, "--authorized-test-environment"]).await;
    assert_eq!(code, 4);
    assert!(out.contains("blocked 2"), "{out}");
}
