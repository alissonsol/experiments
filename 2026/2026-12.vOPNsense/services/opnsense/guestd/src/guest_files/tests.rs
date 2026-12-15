//! Requirements: PRX-001, SEC-003, SEC-004, CACHE-008, CERT-004, AV-006, UPD-004, REQ-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bb92ae-931b-47d1-ab7d-dfc5bb09c65b
//!
//! Tests of the allowlisted guest file writer.

use super::*;
use crate::app::tests::{TestEnv, env};
use crate::sys::fake::FakeReply;
use std::os::unix::fs::PermissionsExt;
use vop_contracts::guest::GuestFileWrite;

const SQUID: &str = "/usr/local/sbin/squid";
const SERVICE: &str = "/usr/sbin/service";
const CC: &str = "/usr/local/sbin/configctl";

const PAYLOAD_YAML: &str = "%YAML 1.1\n---\naf-packet:\n  - interface: tap0\noutputs:\n  - eve-log:\n      filetype: unix_stream\n      filename: /var/run/vopnsense/payload-eve.sock\nstream:\n  reassembly:\n    depth: 0\napp-layer:\n  protocols:\n    http:\n      libhtp:\n        default-config:\n          request-body-limit: 0\n          response-body-limit: 0\n";

fn req(files: Vec<GuestFileWrite>) -> GuestFileWriteRequest {
    GuestFileWriteRequest {
        files,
        reloads: vec![],
    }
}

fn file(e: &TestEnv, t: GuestFileTarget) -> PathBuf {
    e.g.files.path_of(t)
}

fn read(e: &TestEnv, t: GuestFileTarget) -> Option<String> {
    std::fs::read_to_string(file(e, t)).ok()
}

fn mode(e: &TestEnv, t: GuestFileTarget) -> u32 {
    std::fs::metadata(file(e, t))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777
}

fn squid_ok(e: &TestEnv) {
    e.runner.on(&[SQUID, "-k", "parse"], CmdOutput::ok(""));
    e.runner
        .on(&[SQUID, "-k", "reconfigure"], CmdOutput::ok(""));
}

#[tokio::test]
async fn squid_files_are_written_verified_and_reconfigured_once() {
    let e = env();
    squid_ok(&e);
    let cache = GuestFileWrite::new(GuestFileTarget::SquidCacheInclude, "cache_mem 256 MB\n");
    let signed = GuestFileWrite::new(GuestFileTarget::SquidSignedUrlList, "X-Amz-Signature=\n");
    let r =
        e.g.files
            .write(&req(vec![cache.clone(), signed.clone()]))
            .await
            .expect("write");
    assert!(r.applied && !r.rolled_back, "{r:?}");
    assert_eq!(
        r.files.iter().map(|f| f.changed).collect::<Vec<_>>(),
        vec![true, true]
    );
    assert_eq!(r.files[0].sha256, cache.sha256);
    assert_eq!(r.reloads.len(), 1, "one squid reconfigure for both files");
    assert_eq!(r.reloads[0].action, "squid -k reconfigure");
    assert_eq!(
        read(&e, GuestFileTarget::SquidCacheInclude).as_deref(),
        Some("cache_mem 256 MB\n")
    );
    assert_eq!(mode(&e, GuestFileTarget::SquidCacheInclude), 0o644);
    assert!(
        file(&e, GuestFileTarget::SquidCacheInclude)
            .starts_with(e.dir.path().join("files/usr/local/etc/squid"))
    );
    let lines = e.runner.call_lines();
    assert_eq!(
        lines,
        vec![
            format!("{SQUID} -k parse"),
            format!("{SQUID} -k reconfigure")
        ]
    );

    // Same content and mode again: nothing written, nothing reloaded.
    e.runner.clear_calls();
    let r =
        e.g.files
            .write(&req(vec![cache.clone()]))
            .await
            .expect("again");
    assert!(r.applied && !r.files[0].changed && r.reloads.is_empty());
    assert!(e.runner.calls().is_empty());

    // A mode change alone is a change.
    let mut tighter = cache.clone();
    tighter.mode = 0o600;
    let r = e.g.files.write(&req(vec![tighter])).await.expect("mode");
    assert!(r.files[0].changed);
    assert_eq!(mode(&e, GuestFileTarget::SquidCacheInclude), 0o600);
}

#[tokio::test]
async fn squid_parse_error_restores_previous_files() {
    let e = env();
    squid_ok(&e);
    let old = GuestFileWrite::new(GuestFileTarget::SquidVopInclude, "# old\n");
    e.g.files.write(&req(vec![old])).await.expect("seed");
    e.runner.on(
        &[SQUID, "-k", "parse"],
        CmdOutput {
            status: Some(0),
            stdout: String::new(),
            stderr: "2026/12/14| ERROR: unknown directive\n".into(),
        },
    );
    e.runner.clear_calls();
    let new_vop = GuestFileWrite::new(GuestFileTarget::SquidVopInclude, "bogus directive\n");
    let new_sni = GuestFileWrite::new(GuestFileTarget::SquidNoInspectSni, ".bank.example\n");
    let r =
        e.g.files
            .write(&req(vec![new_vop, new_sni]))
            .await
            .expect("result");
    assert!(!r.applied && r.rolled_back, "{r:?}");
    assert!(
        !r.reloads[0].ok && r.reloads[0].detail.contains("unknown directive"),
        "{:?}",
        r.reloads
    );
    assert_eq!(
        read(&e, GuestFileTarget::SquidVopInclude).as_deref(),
        Some("# old\n"),
        "previous content restored"
    );
    assert_eq!(
        read(&e, GuestFileTarget::SquidNoInspectSni),
        None,
        "a new file is removed again"
    );
    // The reload ran again after the restore.
    assert_eq!(
        e.runner
            .call_lines()
            .iter()
            .filter(|l| l.ends_with("-k parse"))
            .count(),
        2
    );
}

fn parse_says(e: &TestEnv, stderr: &str) {
    e.runner.on(
        &[SQUID, "-k", "parse"],
        CmdOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: stderr.into(),
        },
    );
}

fn missing_ca_lines(ca: &Path) -> String {
    format!(
        "2026/12/15| ERROR: unable to load certificate file '{}': error:80000002:system library::No such file or directory\n\
         2026/12/15| WARNING: 'HTTPS_port [fd00:20::1]:3130' missing certificate in '{}'\n\
         2026/12/15| FATAL: No valid signing certificate configured for HTTPS_port [fd00:20::1]:3130\n",
        ca.display(),
        ca.display()
    )
}

#[tokio::test]
async fn a_missing_os_squid_bump_ca_defers_the_squid_reload_to_the_proxy_start() {
    let e = env();
    squid_ok(&e);
    let ca = e.g.cfg.trust.squid_ca_files[0].clone();
    assert!(!ca.exists());
    parse_says(&e, &missing_ca_lines(&ca));
    e.runner.clear_calls();
    let inc = GuestFileWrite::new(GuestFileTarget::SquidVopInclude, "# with gw6 https_port\n");
    let r = e.g.files.write(&req(vec![inc])).await.expect("write");
    assert!(r.applied && !r.rolled_back, "{r:?}");
    assert!(
        r.reloads[0].ok && r.reloads[0].detail.contains("bump CA is not generated yet"),
        "{:?}",
        r.reloads
    );
    assert_eq!(
        read(&e, GuestFileTarget::SquidVopInclude).as_deref(),
        Some("# with gw6 https_port\n")
    );
    // No reconfigure: Squid cannot load the listeners before the CA exists.
    assert_eq!(e.runner.call_lines(), vec![format!("{SQUID} -k parse")]);
}

#[tokio::test]
async fn bump_ca_errors_still_fail_when_the_ca_exists_or_with_other_errors() {
    let e = env();
    squid_ok(&e);
    let ca = e.g.cfg.trust.squid_ca_files[0].clone();
    // Another parse error next to the missing CA: rolled back.
    parse_says(
        &e,
        &format!(
            "2026/12/15| ERROR: unknown directive\n{}",
            missing_ca_lines(&ca)
        ),
    );
    let inc = GuestFileWrite::new(GuestFileTarget::SquidVopInclude, "bogus\n");
    let r = e.g.files.write(&req(vec![inc])).await.expect("write");
    assert!(!r.applied && r.rolled_back, "{r:?}");
    // The CA exists but cannot be loaded: a real fault.
    std::fs::create_dir_all(ca.parent().expect("dir")).expect("mk");
    std::fs::write(&ca, "not a pem\n").expect("ca");
    parse_says(&e, &missing_ca_lines(&ca));
    let inc = GuestFileWrite::new(GuestFileTarget::SquidVopInclude, "# again\n");
    let r = e.g.files.write(&req(vec![inc])).await.expect("write");
    assert!(!r.applied && r.rolled_back, "{r:?}");
}

#[test]
fn only_bump_ca_missing_cases() {
    let cas = vec![PathBuf::from("/nonexistent/vop/ca.pem")];
    let missing = "ERROR: unable to load certificate file '/nonexistent/vop/ca.pem': x".to_owned();
    let fatal =
        "FATAL: No valid signing certificate configured for HTTPS_port [::1]:3130".to_owned();
    assert!(only_bump_ca_missing(
        &[missing.clone(), fatal.clone()],
        &cas
    ));
    assert!(
        !only_bump_ca_missing(std::slice::from_ref(&fatal), &cas),
        "no missing file named"
    );
    assert!(!only_bump_ca_missing(&[], &cas));
    let other = "ERROR: unable to load certificate file '/nonexistent/other.pem': x".to_owned();
    assert!(
        !only_bump_ca_missing(&[other, fatal.clone()], &cas),
        "not a bump CA"
    );
    let unquoted = "ERROR: unable to load certificate file '/nonexistent/vop/ca.pem".to_owned();
    assert!(!only_bump_ca_missing(&[unquoted], &cas));
    assert!(!only_bump_ca_missing(
        &[missing, "FATAL: bungled".into()],
        &cas
    ));
}

#[tokio::test]
async fn squid_states() {
    let e = env();
    let n = std::sync::atomic::AtomicU32::new(0);
    let f = || {
        req(vec![GuestFileWrite::new(
            GuestFileTarget::SquidCacheInclude,
            format!(
                "# {}\n",
                n.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ),
        )])
    };
    // Not running: parsed, applied.
    e.runner.on(&[SQUID, "-k", "parse"], CmdOutput::ok(""));
    e.runner.on(
        &[SQUID, "-k", "reconfigure"],
        CmdOutput::failed(1, "squid: ERROR: No running copy"),
    );
    let r = e.g.files.write(&f()).await.expect("w");
    assert!(
        r.applied && r.reloads[0].detail.contains("not running"),
        "{r:?}"
    );
    // Squid 7.7 (live 26.7) words it as a missing pid file.
    e.runner.on(
        &[SQUID, "-k", "reconfigure"],
        CmdOutput::failed(
            1,
            "2026/12/15 00:45:05| FATAL: failed to open /var/run/squid/squid.pid: (2) No such file or directory\n    exception location: File.cc(191) open",
        ),
    );
    let r = e.g.files.write(&f()).await.expect("w");
    assert!(
        r.applied && r.reloads[0].detail.contains("not running"),
        "{r:?}"
    );
    assert!(!super::squid_not_running(
        "FATAL: failed to open /etc/x.conf: (13) Permission denied"
    ));
    // Reconfigure failing otherwise: rolled back.
    e.runner.on(
        &[SQUID, "-k", "reconfigure"],
        CmdOutput::failed(1, "kill: permission denied"),
    );
    assert!(e.g.files.write(&f()).await.expect("w").rolled_back);
    e.runner
        .on_seq(&[SQUID, "-k", "reconfigure"], vec![FakeReply::Timeout]);
    assert!(e.g.files.write(&f()).await.expect("w").rolled_back);
    // Parse exit status alone fails too, and so does a parse timeout.
    e.runner
        .on(&[SQUID, "-k", "parse"], CmdOutput::failed(1, ""));
    assert!(e.g.files.write(&f()).await.expect("w").rolled_back);
    e.runner
        .on_seq(&[SQUID, "-k", "parse"], vec![FakeReply::Timeout]);
    let r = e.g.files.write(&f()).await.expect("w");
    assert!(
        r.rolled_back && r.reloads[0].detail.contains("timed out"),
        "{r:?}"
    );
    assert_eq!(
        squid_parse_errors("WARNING: x\nFATAL: Bungled\nERROR: y\n ok"),
        vec!["FATAL: Bungled", "ERROR: y"]
    );
}

#[tokio::test]
async fn probe_key_is_group_readable_by_icapd_and_reloaded() {
    let e = env();
    let key = GuestFileWrite::new(GuestFileTarget::ProbeKey, format!("{}\n", "ab".repeat(32)));
    // icapd not running: written, its next start reads it.
    let r =
        e.g.files
            .write(&req(vec![key.clone()]))
            .await
            .expect("write");
    assert!(r.applied, "{r:?}");
    assert!(r.reloads[0].detail.contains("not running"), "{r:?}");
    assert_eq!(mode(&e, GuestFileTarget::ProbeKey), 0o640);
    let path = file(&e, GuestFileTarget::ProbeKey);
    // The group is given to the 0600 temporary file before the rename, never
    // to the key at its final path (no window for the directory's group).
    let chowns = e.host.chowns();
    assert!(!chowns.iter().any(|c| c.0 == path), "{chowns:?}");
    let tmp = chowns
        .iter()
        .find(|c| c.2.as_deref() == Some("vopicap"))
        .expect("chown");
    assert_eq!(tmp.0.parent(), path.parent());
    assert!(
        tmp.0
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".probe.key.vop-tmp-")),
        "{tmp:?}"
    );
    assert!(!tmp.0.exists(), "renamed into place");
    // Running icapd accepting the files.
    e.icapd.reply(
        "POST",
        ICAPD_RELOAD_PATH,
        200,
        r#"{"ok":true,"errors":[],"policy_version":"p1"}"#,
    );
    let fp = GuestFileWrite::new(
        GuestFileTarget::CaFingerprint,
        format!("{}\n", "cd".repeat(32)),
    );
    let r = e.g.files.write(&req(vec![fp])).await.expect("fp");
    assert!(
        r.applied && r.reloads[0].detail == "vop-icapd reloaded",
        "{r:?}"
    );
    let call = e.icapd.calls().into_iter().last().expect("call");
    assert_eq!(
        (call.method.as_str(), call.path.as_str()),
        ("POST", "/v1/reload")
    );
    // icapd rejecting the drop policy: rolled back.
    e.icapd.reply(
        "POST",
        ICAPD_RELOAD_PATH,
        200,
        r#"{"ok":false,"errors":["malformed drop policy"]}"#,
    );
    let policy = GuestFileWrite::new(
        GuestFileTarget::IcapdDropPolicy,
        r#"{"version":"p2","drop":"nope"}"#,
    );
    let r =
        e.g.files
            .write(&req(vec![policy.clone()]))
            .await
            .expect("policy");
    assert!(
        r.rolled_back && r.reloads[0].detail.contains("malformed drop policy"),
        "{r:?}"
    );
    assert_eq!(read(&e, GuestFileTarget::IcapdDropPolicy), None);
    for (status, body) in [(500, "boom"), (200, "not json")] {
        e.icapd.reply("POST", ICAPD_RELOAD_PATH, status, body);
        assert!(
            e.g.files
                .write(&req(vec![policy.clone()]))
                .await
                .expect("w")
                .rolled_back,
            "{status} {body}"
        );
    }
    // icapd accepted the connection, then reset while validating: that is a
    // failed reload (rolled back), not "not running".
    e.icapd
        .fail_after_connect("POST", ICAPD_RELOAD_PATH, "connection reset by peer");
    let r =
        e.g.files
            .write(&req(vec![policy.clone()]))
            .await
            .expect("reset");
    assert!(
        !r.applied && r.rolled_back && r.reloads[0].detail.contains("connection reset"),
        "{r:?}"
    );
    assert_eq!(read(&e, GuestFileTarget::IcapdDropPolicy), None);
}

#[tokio::test]
async fn probe_key_without_group_read_is_refused() {
    let e = env();
    let mut key = GuestFileWrite::new(GuestFileTarget::ProbeKey, "ab".repeat(32));
    key.mode = 0o600;
    let err = e.g.files.write(&req(vec![key])).await.expect_err("0600");
    assert!(matches!(err, GuestdError::Contract(_)), "{err}");
    assert!(err.to_string().contains("group read"), "{err}");
    assert_eq!(read(&e, GuestFileTarget::ProbeKey), None);
    assert!(e.icapd.calls().is_empty());
}

#[tokio::test]
async fn probe_key_rollback_regroups_before_rename() {
    let e = env();
    e.icapd
        .reply("POST", ICAPD_RELOAD_PATH, 200, r#"{"ok":true}"#);
    let old = GuestFileWrite::new(GuestFileTarget::ProbeKey, "ab".repeat(32));
    assert!(
        e.g.files
            .write(&req(vec![old]))
            .await
            .expect("seed")
            .applied
    );
    e.icapd.reply(
        "POST",
        ICAPD_RELOAD_PATH,
        200,
        r#"{"ok":false,"errors":["bad key"]}"#,
    );
    let new = GuestFileWrite::new(GuestFileTarget::ProbeKey, "cd".repeat(32));
    let r = e.g.files.write(&req(vec![new])).await.expect("w");
    assert!(r.rolled_back, "{r:?}");
    assert_eq!(
        read(&e, GuestFileTarget::ProbeKey).as_deref(),
        Some("ab".repeat(32).as_str())
    );
    assert_eq!(mode(&e, GuestFileTarget::ProbeKey), 0o640);
    let path = file(&e, GuestFileTarget::ProbeKey);
    let chowns = e.host.chowns();
    assert_eq!(chowns.len(), 3, "seed, new, restore: {chowns:?}");
    assert!(
        chowns
            .iter()
            .all(|c| c.0 != path && c.2.as_deref() == Some("vopicap"))
    );
}

#[tokio::test]
async fn probe_key_without_icapd_group_is_refused_and_undone() {
    let e = env();
    e.host.forget_principal("vopicap");
    let key = GuestFileWrite::new(GuestFileTarget::ProbeKey, "ab".repeat(32));
    let err =
        e.g.files
            .write(&req(vec![key]))
            .await
            .expect_err("no group");
    assert!(err.to_string().contains("vopicap"), "{err}");
    assert_eq!(
        read(&e, GuestFileTarget::ProbeKey),
        None,
        "the unreadable key is removed again"
    );
}

#[tokio::test]
async fn payload_suricata_files() {
    let e = env();
    // Invalid configuration: refused before anything is written.
    let bad = GuestFileWrite::new(
        GuestFileTarget::PayloadSuricataYaml,
        "%YAML 1.1\ninterface: em0\n",
    );
    let err = e.g.files.write(&req(vec![bad])).await.expect_err("invalid");
    assert!(matches!(err, GuestdError::Contract(_)), "{err}");
    assert!(err.to_string().contains("tap0"), "{err}");
    assert_eq!(read(&e, GuestFileTarget::PayloadSuricataYaml), None);

    let yaml = GuestFileWrite::new(GuestFileTarget::PayloadSuricataYaml, PAYLOAD_YAML);
    let rules = GuestFileWrite::new(
        GuestFileTarget::PayloadSuricataRules,
        "alert http any any -> any any (sid:1;)\n",
    );
    // Not enabled (a guest provisioned before first boot enabled it):
    // guestd enables it, then configtest, restart and status.
    e.runner
        .on(&[SERVICE, "vop_payload_suricata"], CmdOutput::ok(""));
    e.runner.on_seq(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        vec![
            FakeReply::Output(CmdOutput::failed(1, "")),
            FakeReply::Output(CmdOutput::ok("")),
        ],
    );
    let r =
        e.g.files
            .write(&req(vec![yaml.clone(), rules.clone()]))
            .await
            .expect("disabled");
    assert!(
        r.applied && r.reloads.len() == 1 && r.reloads[0].ok,
        "{r:?}"
    );
    let rc =
        e.g.cfg
            .paths
            .files_root
            .join("etc/rc.conf.d/vop_payload_suricata");
    assert!(
        std::fs::read_to_string(&rc)
            .expect("rc.conf.d")
            .contains("vop_payload_suricata_enable=\"YES\"")
    );
    let verbs: Vec<String> = e.runner.calls().iter().map(|c| c.args[1].clone()).collect();
    assert_eq!(
        verbs,
        ["enabled", "enabled", "configtest", "restart", "status"]
    );
    // Enabling that does not take effect fails the write (rolled back).
    std::fs::remove_file(&rc).expect("rm");
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        CmdOutput::failed(1, ""),
    );
    let r =
        e.g.files
            .write(&req(vec![GuestFileWrite::new(
                GuestFileTarget::PayloadSuricataRules,
                "alert http any any -> any any (sid:9;)\n",
            )]))
            .await
            .expect("still disabled");
    assert!(
        r.rolled_back && r.reloads[0].detail.contains("still not enabled"),
        "{r:?}"
    );
    assert_eq!(
        e.g.files.path_of(GuestFileTarget::PayloadSuricataYaml),
        e.g.cfg
            .paths
            .files_root
            .join("usr/local/vopnsense/etc/suricata-payload.yaml")
    );

    // Enabled: configtest, restart, status.
    e.runner
        .on(&[SERVICE, "vop_payload_suricata"], CmdOutput::ok(""));
    e.runner.clear_calls();
    let threshold = GuestFileWrite::new(
        GuestFileTarget::PayloadSuricataThreshold,
        "suppress gen_id 1, sig_id 2\n",
    );
    let r =
        e.g.files
            .write(&req(vec![threshold]))
            .await
            .expect("enabled");
    assert!(r.applied, "{r:?}");
    assert_eq!(r.reloads[0].action, "service vop_payload_suricata restart");
    let verbs: Vec<String> = e.runner.calls().iter().map(|c| c.args[1].clone()).collect();
    assert_eq!(verbs, ["enabled", "configtest", "restart", "status"]);

    // configtest failing: rolled back, restarted again with the old files.
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "configtest"],
        CmdOutput::failed(1, "rule parse error"),
    );
    let new_rules = GuestFileWrite::new(GuestFileTarget::PayloadSuricataRules, "garbage\n");
    let r =
        e.g.files
            .write(&req(vec![new_rules]))
            .await
            .expect("bad rules");
    assert!(
        r.rolled_back && r.reloads[0].detail.contains("rule parse error"),
        "{r:?}"
    );
    assert_eq!(
        read(&e, GuestFileTarget::PayloadSuricataRules).as_deref(),
        Some("alert http any any -> any any (sid:1;)\n")
    );
    e.runner.on_seq(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        vec![FakeReply::Timeout],
    );
    let r =
        e.g.files
            .write(&req(vec![GuestFileWrite::new(
                GuestFileTarget::PayloadSuricataRules,
                "x\n",
            )]))
            .await
            .expect("t");
    assert!(r.rolled_back, "{r:?}");
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        CmdOutput::ok(""),
    );
    e.runner.on_seq(
        &[SERVICE, "vop_payload_suricata", "configtest"],
        vec![FakeReply::Timeout],
    );
    assert!(
        e.g.files
            .write(&req(vec![GuestFileWrite::new(
                GuestFileTarget::PayloadSuricataRules,
                "y\n"
            )]))
            .await
            .expect("t")
            .rolled_back
    );
}

#[tokio::test]
async fn icapd_config_restarts_icapd() {
    let e = env();
    e.runner.on(&[SERVICE, "vop_icapd"], CmdOutput::ok(""));
    let cfg = GuestFileWrite::new(GuestFileTarget::IcapdConfig, "mode = \"ips\"\n");
    let r = e.g.files.write(&req(vec![cfg])).await.expect("icapd");
    assert!(
        r.applied && r.reloads[0].action == "service vop_icapd restart",
        "{r:?}"
    );
    e.runner.on(
        &[SERVICE, "vop_icapd", "status"],
        CmdOutput::failed(1, "vop_icapd is not running."),
    );
    let cfg = GuestFileWrite::new(GuestFileTarget::IcapdConfig, "mode = \"ids\"\n");
    let r = e.g.files.write(&req(vec![cfg])).await.expect("icapd");
    assert!(
        r.rolled_back && r.reloads[0].detail.contains("not running"),
        "{r:?}"
    );
    assert_eq!(
        read(&e, GuestFileTarget::IcapdConfig).as_deref(),
        Some("mode = \"ips\"\n")
    );
}

#[tokio::test]
async fn configd_reloads_are_resolved_before_writing() {
    let e = env();
    // Network Suricata threshold: no ids actions on this release.
    let thr = GuestFileWrite::new(
        GuestFileTarget::SuricataThreshold,
        "suppress gen_id 1, sig_id 9\n",
    );
    let err =
        e.g.files
            .write(&req(vec![thr.clone()]))
            .await
            .expect_err("refused");
    assert!(matches!(err, GuestdError::ActionRefused(_)), "{err}");
    assert_eq!(read(&e, GuestFileTarget::SuricataThreshold), None);
    // Only restart: used. With reload: preferred.
    std::fs::write(
        e.dir.path().join("actions.d/actions_ids.conf"),
        "[restart]\ntype:script\n",
    )
    .expect("w");
    e.g.configctl.reload_allowlist().expect("reload");
    assert_eq!(
        reload_for(GuestFileTarget::SuricataThreshold, &e.g.configctl)
            .expect("r")
            .label(),
        "configctl ids restart"
    );
    std::fs::write(
        e.dir.path().join("actions.d/actions_ids.conf"),
        "[restart]\n[reload]\n",
    )
    .expect("w");
    e.g.configctl.reload_allowlist().expect("reload");
    e.runner.on(&[CC, "ids"], CmdOutput::ok("OK"));
    let r = e.g.files.write(&req(vec![thr])).await.expect("ids");
    assert!(
        r.applied && r.reloads[0].action == "configctl ids reload",
        "{r:?}"
    );

    // Requested reloads: refused before writing when unknown, rolled back
    // when they fail.
    let unbound = GuestFileWrite::new(GuestFileTarget::UnboundOverrides, "server:\n");
    let mut bad = req(vec![unbound.clone()]);
    bad.reloads = vec![ConfigctlAction::new("nope", "restart", &[])];
    assert!(matches!(
        e.g.files.write(&bad).await,
        Err(GuestdError::ActionRefused(_))
    ));
    assert_eq!(read(&e, GuestFileTarget::UnboundOverrides), None);
    e.runner
        .on(&[CC, "unbound", "restart"], CmdOutput::ok("OK"));
    e.runner.on(
        &[CC, "filter", "reload"],
        CmdOutput::failed(1, "Execute error"),
    );
    let mut failing = req(vec![unbound.clone()]);
    failing.reloads = vec![ConfigctlAction::new("filter", "reload", &[])];
    let r = e.g.files.write(&failing).await.expect("failing");
    assert!(
        r.rolled_back && r.reloads.len() == 2 && !r.reloads[1].ok,
        "{r:?}"
    );
    assert_eq!(read(&e, GuestFileTarget::UnboundOverrides), None);
    e.runner.on(&[CC, "filter", "reload"], CmdOutput::ok("OK"));
    let r = e.g.files.write(&failing).await.expect("ok");
    assert!(r.applied && r.reloads.len() == 2, "{r:?}");
}

#[tokio::test]
async fn contract_validation_and_symlinks() {
    let e = env();
    let mut f = GuestFileWrite::new(GuestFileTarget::SquidCacheInclude, "x\n");
    f.sha256 = "00".repeat(32);
    assert!(matches!(
        e.g.files.write(&req(vec![f])).await,
        Err(GuestdError::Contract(_))
    ));
    assert!(matches!(
        e.g.files.write(&req(vec![])).await,
        Err(GuestdError::Contract(_))
    ));

    // A symlink planted at the target is never read and is replaced.
    squid_ok(&e);
    let secret = e.dir.path().join("secret");
    std::fs::write(&secret, "do not copy").expect("w");
    let target = file(&e, GuestFileTarget::SquidSignedUrlList);
    std::fs::create_dir_all(target.parent().expect("p")).expect("mk");
    std::os::unix::fs::symlink(&secret, &target).expect("link");
    let r =
        e.g.files
            .write(&req(vec![GuestFileWrite::new(
                GuestFileTarget::SquidSignedUrlList,
                "sig=\n",
            )]))
            .await
            .expect("w");
    assert!(r.applied && r.files[0].changed);
    assert!(
        !std::fs::symlink_metadata(&target)
            .expect("m")
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_to_string(&secret).expect("r"), "do not copy");
    // A directory in the way fails the write and leaves earlier files
    // restored.
    let dir_target = file(&e, GuestFileTarget::SquidNoInspectSni);
    std::fs::create_dir_all(&dir_target).expect("mk");
    let first = GuestFileWrite::new(GuestFileTarget::SquidVopInclude, "# new\n");
    let err =
        e.g.files
            .write(&req(vec![
                first,
                GuestFileWrite::new(GuestFileTarget::SquidNoInspectSni, "a\n"),
            ]))
            .await
            .expect_err("dir");
    assert!(matches!(err, GuestdError::Io { .. }), "{err}");
    assert_eq!(read(&e, GuestFileTarget::SquidVopInclude), None);
    assert!(format!("{:?}", e.g.files).contains("files_root"));
    assert_eq!(group_for(GuestFileTarget::SquidVopInclude), None);
    assert_eq!(ReloadStep::IcapdReload.label(), "vop-icapd /v1/reload");
}

/// A guest whose payload Suricata configuration was delivered while the
/// service was disabled (live OPNsense 26.7: "no pidfile") converges:
/// enabled, then started; a running or unconfigured service is left alone.
#[tokio::test]
async fn bundle_services_are_enabled_and_started_once_configured() {
    let e = env();
    // Nothing configured yet: nothing runs.
    assert!(e.g.files.reconcile_bundle_services().await.is_empty());
    assert!(e.runner.calls().is_empty());

    let yaml = file(&e, GuestFileTarget::PayloadSuricataYaml);
    std::fs::create_dir_all(yaml.parent().expect("dir")).expect("mk");
    std::fs::write(&yaml, PAYLOAD_YAML).expect("w");
    e.runner.on_seq(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        vec![
            FakeReply::Output(CmdOutput::failed(1, "")),
            FakeReply::Output(CmdOutput::ok("")),
        ],
    );
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "status"],
        CmdOutput::failed(1, "vop_payload_suricata is not running."),
    );
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "start"],
        CmdOutput::ok(""),
    );
    let r = e.g.files.reconcile_bundle_services().await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(
        r[0].ok && r[0].action == "service vop_payload_suricata start",
        "{r:?}"
    );
    assert!(
        e.g.cfg
            .paths
            .files_root
            .join("etc/rc.conf.d/vop_payload_suricata")
            .is_file()
    );

    // Running: nothing to do; enabled by this run but running: reported.
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "status"],
        CmdOutput::ok("vop_payload_suricata is running as pid 7."),
    );
    assert!(e.g.files.reconcile_bundle_services().await.is_empty());
    e.runner.on_seq(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        vec![
            FakeReply::Output(CmdOutput::failed(1, "")),
            FakeReply::Output(CmdOutput::ok("")),
        ],
    );
    let r = e.g.files.reconcile_bundle_services().await;
    assert!(r[0].ok && r[0].detail.contains("already running"), "{r:?}");

    // A failing start and an enable that does not take effect are reported.
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "status"],
        CmdOutput::failed(1, ""),
    );
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "start"],
        CmdOutput::failed(1, "configtest failed"),
    );
    let r = e.g.files.reconcile_bundle_services().await;
    assert!(
        !r[0].ok && r[0].detail.contains("configtest failed"),
        "{r:?}"
    );
    // First failure: retried on the next tick; the second one backs off.
    e.runner.on_seq(
        &[SERVICE, "vop_payload_suricata", "start"],
        vec![FakeReply::Timeout],
    );
    assert!(!e.g.files.reconcile_bundle_services().await[0].ok);
    // Deferred tick: nothing runs, the last failure stays visible.
    e.runner.clear_calls();
    let r = e.g.files.reconcile_bundle_services().await;
    assert!(
        !r[0].ok
            && r[0].action == "service vop_payload_suricata start"
            && r[0].detail.contains("next attempt in 1 reconcile tick"),
        "{r:?}"
    );
    assert!(e.runner.calls().is_empty(), "{:?}", e.runner.call_lines());
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        CmdOutput::failed(1, ""),
    );
    let r = e.g.files.reconcile_bundle_services().await;
    assert!(!r[0].ok && r[0].action.ends_with("enable"), "{r:?}");
    // Third failure: three ticks skipped.
    for left in [3, 2, 1] {
        let r = e.g.files.reconcile_bundle_services().await;
        assert!(
            r[0].detail
                .contains(&format!("next attempt in {left} reconcile tick")),
            "{r:?}"
        );
    }
    e.runner.on_seq(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        vec![FakeReply::Timeout],
    );
    assert!(!e.g.files.reconcile_bundle_services().await[0].ok);
    // A new delivery resets the backoff.
    e.g.files.backoff_reset("vop_payload_suricata");
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "enabled"],
        CmdOutput::ok(""),
    );
    e.runner.on(
        &[SERVICE, "vop_payload_suricata", "start"],
        CmdOutput::ok(""),
    );
    let r = e.g.files.reconcile_bundle_services().await;
    assert!(r[0].ok, "{r:?}");
    assert!(e.g.files.backoff_deferred("vop_payload_suricata").is_none());

    // A tick during a guest file apply is skipped without waiting.
    let apply = e.g.files.serial.lock().await;
    e.runner.clear_calls();
    assert!(e.g.files.reconcile_bundle_services().await.is_empty());
    assert!(e.runner.calls().is_empty());
    drop(apply);
}

#[test]
fn backoff_doubles_up_to_thirty_minutes() {
    let ticks: Vec<u32> = (0..=8).map(backoff_ticks).collect();
    assert_eq!(ticks, [0, 0, 1, 3, 7, 15, 29, 29, 29]);
    assert_eq!(backoff_ticks(u32::MAX), BACKOFF_MAX_TICKS - 1);
}
