//! Requirements: APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b1642d-0620-4c04-8a34-89820ac9a7f8
//!
//! Shared test harness: a helper rooted in a tempdir with the fake
//! executor, a recording announcer, a fixed clock and the current UID as
//! the controller.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vop_contracts::privileged::{
    ApprovalKey, ApprovalToken, PolicyGrant, PrivErrorCode, PrivOp, PrivOutcome, PrivOutput,
    PrivRequest, PrivResponse,
};
use vop_domain::units::UtcTimestamp;
use vopnsense_privileged::neighbor::RecordingAnnouncer;
use vopnsense_privileged::ops::StaticAccounts;
use vopnsense_privileged::{FakeExecutor, Helper, HelperConfig, HelperPaths};

pub const NOW_MS: i64 = 1_797_157_500_123;

pub fn now() -> UtcTimestamp {
    UtcTimestamp::from_millis(NOW_MS)
}

pub fn key() -> ApprovalKey {
    ApprovalKey::new(vec![0x42; 32]).expect("key")
}

pub fn my_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// Removes group/other write permission from every directory below `p`
/// (inclusive), so tests do not depend on the umask they run with.
pub fn strip_group_other_write(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return;
    };
    if !m.is_dir() {
        return;
    }
    let mode = m.permissions().mode() & 0o7777;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode & !0o022)).expect("chmod");
    for e in std::fs::read_dir(p).expect("read_dir") {
        strip_group_other_write(&e.expect("entry").path());
    }
}

pub fn my_gid() -> u32 {
    nix::unistd::getgid().as_raw()
}

pub struct Harness {
    pub dir: tempfile::TempDir,
    pub paths: HelperPaths,
    pub exec: Arc<FakeExecutor>,
    pub announcer: Arc<RecordingAnnouncer>,
    pub helper: Arc<Helper>,
}

impl Harness {
    pub fn new() -> Self {
        Self::with_uid(my_uid())
    }

    pub fn with_uid(controller_uid: u32) -> Self {
        Self::build(controller_uid, RecordingAnnouncer::new())
    }

    /// A harness whose controller group is `gid` (`None`: unknown).
    pub fn with_gid(gid: Option<u32>) -> Self {
        Self::build_with(my_uid(), gid, RecordingAnnouncer::new())
    }

    pub fn build(controller_uid: u32, announcer: RecordingAnnouncer) -> Self {
        Self::build_with(controller_uid, Some(my_gid()), announcer)
    }

    pub fn build_with(
        controller_uid: u32,
        controller_gid: Option<u32>,
        announcer: RecordingAnnouncer,
    ) -> Self {
        Self::build_full(controller_uid, controller_gid, announcer, None)
    }

    /// A harness whose helper probes DHCP with `prober`.
    pub fn with_prober(prober: Arc<dyn vopnsense_privileged::dhcp_probe::DhcpProber>) -> Self {
        Self::build_full(
            my_uid(),
            Some(my_gid()),
            RecordingAnnouncer::new(),
            Some(prober),
        )
    }

    fn build_full(
        controller_uid: u32,
        controller_gid: Option<u32>,
        announcer: RecordingAnnouncer,
        prober: Option<Arc<dyn vopnsense_privileged::dhcp_probe::DhcpProber>>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        // the helper refuses state directories with group/other-writable
        // ancestors; make the test root independent of the umask
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("chmod");
        let paths = HelperPaths::under(dir.path());
        std::fs::create_dir_all(paths.install_toml.parent().expect("etc")).expect("mkdir");
        std::fs::write(&paths.install_toml, "runtime_root = \"/srv/vopnsense\"\n")
            .expect("install.toml");
        std::fs::create_dir_all(dir.path().join("srv/vopnsense")).expect("runtime root");
        strip_group_other_write(&dir.path().join("srv"));
        let exec = Arc::new(FakeExecutor::new());
        let announcer = Arc::new(announcer);
        let mut cfg = HelperConfig::new(controller_uid, key(), paths.clone());
        cfg.controller_gid = controller_gid;
        cfg.journal_max_bytes = 1 << 20;
        cfg.link_verify_attempts = 3;
        cfg.link_verify_interval = std::time::Duration::from_millis(1);
        let accounts = StaticAccounts(HashMap::from([
            ("alice".to_owned(), 1001),
            ("root".to_owned(), 0),
        ]));
        let mut helper = Helper::new(
            cfg,
            exec.clone(),
            announcer.clone(),
            Arc::new(accounts),
            Arc::new(now),
        )
        .expect("helper");
        if let Some(p) = prober {
            helper = helper.with_dhcp_prober(p);
        }
        let helper = Arc::new(helper);
        Harness {
            dir,
            paths,
            exec,
            announcer,
            helper,
        }
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn runtime_root(&self) -> PathBuf {
        self.dir.path().join("srv/vopnsense")
    }

    /// Path string under the tempdir for argv assertions.
    pub fn p(&self, rel: &str) -> String {
        self.dir.path().join(rel).to_string_lossy().into_owned()
    }

    pub async fn approved(&self, op: PrivOp) -> PrivResponse {
        let tok = ApprovalToken::issue_op(&key(), &op, now()).expect("token");
        self.helper
            .handle(my_uid(), PrivRequest::new(op, Some(tok)))
            .await
    }

    pub async fn approved_id(&self, id: &str, op: PrivOp) -> PrivResponse {
        let tok = ApprovalToken::issue_op(&key(), &op, now()).expect("token");
        let mut req = PrivRequest::new(op, Some(tok));
        req.request_id = id.to_owned();
        self.helper.handle(my_uid(), req).await
    }

    pub async fn unapproved(&self, op: PrivOp) -> PrivResponse {
        self.helper
            .handle(my_uid(), PrivRequest::new(op, None))
            .await
    }

    pub async fn with_grant(&self, op: PrivOp, revision: u64) -> PrivResponse {
        let grant = PolicyGrant::issue(&key(), revision, now()).expect("grant");
        self.helper
            .handle(
                my_uid(),
                PrivRequest::new(op, None).with_policy_grant(grant),
            )
            .await
    }

    /// Scripts `ip -j link show dev <nic>` so both NICs are enslaved.
    pub fn script_ports(&self, wan: &str, lan: &str) {
        use vopnsense_privileged::CommandOutput;
        use vopnsense_privileged::commands::IP;
        self.exec.on(
            &[IP, "-j", "link", "show", "dev", wan],
            CommandOutput::ok(format!(r#"[{{"ifname":"{wan}","master":"br-wan"}}]"#)),
        );
        self.exec.on(
            &[IP, "-j", "link", "show", "dev", lan],
            CommandOutput::ok(format!(r#"[{{"ifname":"{lan}","master":"br-lan"}}]"#)),
        );
        for nic in [wan, lan] {
            self.exec.on(
                &[IP, "-j", "addr", "show", "dev", nic],
                CommandOutput::ok(format!(r#"[{{"ifname":"{nic}","addr_info":[]}}]"#)),
            );
        }
    }

    pub fn loaded_table(&self, family: &str, name: &str) {
        use vopnsense_privileged::{CommandOutput, commands::NFT};
        self.exec.on(
            &[NFT, "list", "table", family, name],
            CommandOutput::ok(format!("table {family} {name} {{\n}}\n")),
        );
    }

    pub fn argvs(&self) -> Vec<Vec<String>> {
        self.exec.argvs()
    }

    pub fn journal_text(&self) -> String {
        std::fs::read_to_string(&self.paths.journal).unwrap_or_default()
    }
}

pub fn v(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// The message of a `Done` (or `FallbackDeactivated`) output.
pub fn ok_message(r: &PrivResponse) -> String {
    match &r.outcome {
        PrivOutcome::Ok {
            output: PrivOutput::Done { message } | PrivOutput::FallbackDeactivated { message, .. },
        } => message.clone(),
        other => panic!("expected Done, got {other:?}"),
    }
}

/// The leases returned by `FallbackDeactivate`.
pub fn deactivated_leases(r: &PrivResponse) -> Option<vop_contracts::guest::Leases> {
    match &r.outcome {
        PrivOutcome::Ok {
            output: PrivOutput::FallbackDeactivated { leases, .. },
        } => leases.clone(),
        other => panic!("expected FallbackDeactivated, got {other:?}"),
    }
}

pub fn err_code(r: &PrivResponse) -> PrivErrorCode {
    match &r.outcome {
        PrivOutcome::Err { code, .. } => *code,
        other => panic!("expected error, got {other:?}"),
    }
}

pub fn err_message(r: &PrivResponse) -> String {
    match &r.outcome {
        PrivOutcome::Err { message, .. } => message.clone(),
        other => panic!("expected error, got {other:?}"),
    }
}
