//! Requirements: VM-001, VM-003, VM-005, MON-001, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423900c6-35f8-4669-85fa-919b8340641d
//! [`Hypervisor`] implemented with `virsh -c qemu:///system` (design D06).
//! Command construction and parsing live in [`crate::virsh_cli`]; this module
//! only sequences calls through a [`CommandRunner`].

use crate::command::{CommandRunner, CommandSpec};
use crate::domain_xml::{CONSOLE_SOCKET, LinkState, parse_domain_xml};
use crate::error::{VirtError, VirtResult};
use crate::events::{EventStream, spawn_line_parser};
use crate::hypervisor::{
    ConfirmableAction, DomainState, DomainSummary, Hypervisor, OperatorConfirmation,
    ShutdownOutcome, StopAuthorization,
};
use crate::stats::{DomStats, parse_domstats};
use crate::virsh_cli::{self as cli, DomInfo, NetworkInfo, VIRSH};
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

/// `virsh`-backed hypervisor.
#[derive(Clone)]
pub struct VirshHypervisor {
    runner: Arc<dyn CommandRunner>,
    poll_interval: Duration,
}

impl std::fmt::Debug for VirshHypervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirshHypervisor")
            .field("poll_interval", &self.poll_interval)
            .finish_non_exhaustive()
    }
}

impl VirshHypervisor {
    /// Creates the hypervisor over `runner` (normally
    /// [`crate::sys::TokioCommandRunner`]).
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        VirshHypervisor {
            runner,
            poll_interval: Duration::from_secs(1),
        }
    }

    /// Overrides the state polling interval used by graceful shutdown.
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval;
        self
    }

    async fn exec(&self, spec: CommandSpec, subject: &str) -> VirtResult<String> {
        let out = self.runner.run(&spec).await?;
        out.into_result(VIRSH)
            .map(|o| o.stdout)
            .map_err(|e| cli::classify_error(subject, e))
    }
}

#[async_trait]
impl Hypervisor for VirshHypervisor {
    async fn define_domain(&self, xml: &str) -> VirtResult<()> {
        // Never define a document that does not parse or lacks a UUID: a
        // definition without UUID would create a new identity.
        let parsed = parse_domain_xml(xml)?;
        if parsed.uuid.is_none() {
            return Err(VirtError::invalid("domain xml", "missing <uuid>"));
        }
        self.exec(cli::define(xml)?, "define").await.map(|_| ())
    }

    async fn rename_domain(&self, uuid: Uuid, new_name: &str) -> VirtResult<()> {
        let spec = cli::domrename(uuid, new_name)?;
        tracing::warn!(%uuid, new_name, "renaming the managed domain");
        self.exec(spec, &uuid.to_string()).await.map(|_| ())
    }

    async fn undefine_domain(
        &self,
        uuid: Uuid,
        confirmation: &OperatorConfirmation,
    ) -> VirtResult<()> {
        confirmation.require(ConfirmableAction::Undefine)?;
        tracing::warn!(%uuid, actor = confirmation.actor(), "undefining domain on operator request");
        self.exec(cli::undefine(uuid), &uuid.to_string())
            .await
            .map(|_| ())
    }

    async fn start(&self, uuid: Uuid) -> VirtResult<()> {
        self.exec(cli::start(uuid), &uuid.to_string())
            .await
            .map(|_| ())
    }

    async fn shutdown_graceful(
        &self,
        uuid: Uuid,
        timeout: Duration,
    ) -> VirtResult<ShutdownOutcome> {
        if !self.domain_state(uuid).await?.is_active() {
            return Ok(ShutdownOutcome::AlreadyStopped);
        }
        self.exec(cli::shutdown_acpi(uuid), &uuid.to_string())
            .await?;
        let deadline = Instant::now() + timeout;
        loop {
            if !self.domain_state(uuid).await?.is_active() {
                return Ok(ShutdownOutcome::Stopped);
            }
            if Instant::now() >= deadline {
                return Ok(ShutdownOutcome::TimedOut);
            }
            tokio::time::sleep(self.poll_interval).await;
        }
    }

    async fn destroy(&self, uuid: Uuid, authorization: &StopAuthorization) -> VirtResult<()> {
        authorization.check_force_stop()?;
        match authorization {
            StopAuthorization::Operator(c) => {
                tracing::warn!(%uuid, actor = c.actor(), "forced stop confirmed by operator");
            }
            StopAuthorization::AutomaticRecovery { attempt } => {
                tracing::warn!(%uuid, attempt, "forced stop by automatic recovery");
            }
        }
        self.exec(cli::destroy(uuid), &uuid.to_string())
            .await
            .map(|_| ())
    }

    async fn domain_state(&self, uuid: Uuid) -> VirtResult<DomainState> {
        let id = uuid.to_string();
        let out = self.exec(cli::domstate(&id)?, &id).await?;
        cli::parse_domstate(&out).map(|(s, _)| s)
    }

    async fn set_link_state(&self, uuid: Uuid, iface: &str, state: LinkState) -> VirtResult<()> {
        self.exec(cli::domif_setlink(uuid, iface, state)?, &uuid.to_string())
            .await
            .map(|_| ())
    }

    async fn link_state(&self, uuid: Uuid, iface: &str) -> VirtResult<LinkState> {
        let out = self
            .exec(cli::domif_getlink(uuid, iface)?, &uuid.to_string())
            .await?;
        cli::parse_getlink(&out)
    }

    async fn set_autostart(&self, uuid: Uuid, enabled: bool) -> VirtResult<()> {
        self.exec(cli::autostart(uuid, enabled), &uuid.to_string())
            .await
            .map(|_| ())
    }

    async fn list_all_domains(&self) -> VirtResult<Vec<DomainSummary>> {
        let uuids = cli::parse_uuid_list(&self.exec(cli::list_uuids(), "list").await?)?;
        let mut out = Vec::with_capacity(uuids.len());
        for uuid in uuids {
            let id = uuid.to_string();
            // A domain may disappear between list and dumpxml.
            let xml = match self.exec(cli::dumpxml(&id)?, &id).await {
                Ok(x) => x,
                Err(VirtError::DomainNotFound(_)) => continue,
                Err(e) => return Err(e),
            };
            let parsed = parse_domain_xml(&xml)?;
            let state = match self.domain_state(uuid).await {
                Ok(s) => s,
                Err(VirtError::DomainNotFound(_)) => continue,
                Err(e) => return Err(e),
            };
            out.push(DomainSummary {
                name: parsed.name.unwrap_or_default(),
                uuid,
                state,
                identity: parsed.identity,
            });
        }
        Ok(out)
    }

    async fn domain_xml(&self, uuid: Uuid) -> VirtResult<String> {
        let id = uuid.to_string();
        self.exec(cli::dumpxml(&id)?, &id).await
    }

    async fn dominfo(&self, uuid: Uuid) -> VirtResult<DomInfo> {
        let id = uuid.to_string();
        cli::parse_dominfo(&self.exec(cli::dominfo(&id)?, &id).await?)
    }

    async fn domstats(&self, uuid: Uuid) -> VirtResult<DomStats> {
        let id = uuid.to_string();
        let out = self.exec(cli::domstats(uuid), &id).await?;
        parse_domstats(&out)?
            .into_iter()
            .next()
            .ok_or(VirtError::DomainNotFound(id))
    }

    async fn define_network(&self, xml: &str) -> VirtResult<()> {
        self.exec(cli::net_define(xml)?, "net-define")
            .await
            .map(|_| ())
    }

    async fn start_network(&self, name: &str) -> VirtResult<()> {
        self.exec(cli::net_start(name)?, name).await.map(|_| ())
    }

    async fn stop_network(&self, name: &str) -> VirtResult<()> {
        self.exec(cli::net_destroy(name)?, name).await.map(|_| ())
    }

    async fn undefine_network(&self, name: &str) -> VirtResult<()> {
        self.exec(cli::net_undefine(name)?, name).await.map(|_| ())
    }

    async fn set_network_autostart(&self, name: &str, enabled: bool) -> VirtResult<()> {
        self.exec(cli::net_autostart(name, enabled)?, name)
            .await
            .map(|_| ())
    }

    async fn network_info(&self, name: &str) -> VirtResult<Option<NetworkInfo>> {
        match self.exec(cli::net_info(name)?, name).await {
            Ok(out) => cli::parse_net_info(&out).map(Some),
            Err(VirtError::NetworkNotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn network_xml(&self, name: &str) -> VirtResult<String> {
        self.exec(cli::net_dumpxml(name)?, name).await
    }

    async fn events(&self) -> VirtResult<EventStream> {
        let lines = self.runner.stream_lines(&cli::event_loop()).await?;
        spawn_line_parser(lines)
    }

    fn console_socket_path(&self) -> PathBuf {
        PathBuf::from(CONSOLE_SOCKET)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::CommandOutput;
    use crate::events::ObservedTransition;
    use crate::fake::ScriptedRunner;

    const U: &str = "6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b";
    const DUMP: &str = include_str!("../testdata/virsh/dumpxml_vopnsense.xml");
    const FOREIGN: &str = include_str!("../testdata/virsh/dumpxml_foreign_same_name.xml");

    fn u() -> Uuid {
        Uuid::parse_str(U).expect("uuid")
    }

    fn v(args: &[&str]) -> Vec<String> {
        let mut a = vec![VIRSH.to_owned(), "-c".into(), "qemu:///system".into()];
        a.extend(args.iter().map(|s| (*s).to_owned()));
        a
    }

    fn expect(r: &ScriptedRunner, args: &[&str], out: CommandOutput) {
        let argv = v(args);
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        r.expect(&refs, out);
    }

    fn hv(r: &ScriptedRunner) -> VirshHypervisor {
        VirshHypervisor::new(Arc::new(r.clone())).with_poll_interval(Duration::from_millis(1))
    }

    #[tokio::test]
    async fn list_all_domains_reads_xml_and_state() {
        let r = ScriptedRunner::new();
        let foreign = "d2a7f4b0-9c1e-4b8a-a3f5-7e6d5c4b3a21";
        let gone = "8e2f3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b";
        expect(
            &r,
            &["list", "--all", "--uuid"],
            CommandOutput::ok(format!("{U}\n{gone}\n{foreign}\n")),
        );
        expect(&r, &["dumpxml", U], CommandOutput::ok(DUMP));
        expect(
            &r,
            &["domstate", "--reason", U],
            CommandOutput::ok("running (booted)\n"),
        );
        expect(
            &r,
            &["dumpxml", gone],
            CommandOutput::failed("error: failed to get domain '8e2f'"),
        );
        expect(&r, &["dumpxml", foreign], CommandOutput::ok(FOREIGN));
        expect(
            &r,
            &["domstate", "--reason", foreign],
            CommandOutput::ok("shut off (shutdown)\n"),
        );
        let all = hv(&r).list_all_domains().await.expect("list");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].uuid, u());
        assert!(all[0].identity.is_some());
        assert_eq!(all[0].state, DomainState::Running);
        assert_eq!(all[1].name, "vOPNsense");
        assert!(all[1].identity.is_none());
        assert_eq!(all[1].state, DomainState::ShutOff);
        assert_eq!(r.remaining(), 0);
    }

    #[tokio::test]
    async fn lifecycle_commands() {
        let r = ScriptedRunner::new();
        let argv = v(&["define", "--validate", "/dev/stdin"]);
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        r.expect_stdin(
            &refs,
            DUMP.as_bytes(),
            CommandOutput::ok("Domain 'vOPNsense' defined from /dev/stdin\n"),
        );
        expect(
            &r,
            &["start", U],
            CommandOutput::ok("Domain 'vOPNsense' started\n"),
        );
        expect(
            &r,
            &["domif-setlink", U, "vop-wan", "up"],
            CommandOutput::ok("Device updated successfully\n"),
        );
        expect(
            &r,
            &["domif-getlink", U, "vop-wan"],
            CommandOutput::ok("vop-wan up\n"),
        );
        expect(&r, &["autostart", "--disable", U], CommandOutput::ok(""));
        expect(
            &r,
            &["domstate", "--reason", U],
            CommandOutput::ok("running (booted)"),
        );
        expect(
            &r,
            &["shutdown", "--mode", "acpi", U],
            CommandOutput::ok(""),
        );
        expect(
            &r,
            &["domstate", "--reason", U],
            CommandOutput::ok("in shutdown"),
        );
        expect(
            &r,
            &["domstate", "--reason", U],
            CommandOutput::ok("shut off (shutdown)"),
        );
        expect(
            &r,
            &["domstate", "--reason", U],
            CommandOutput::ok("shut off (shutdown)"),
        );
        expect(&r, &["destroy", U], CommandOutput::ok(""));
        expect(&r, &["undefine", "--keep-nvram", U], CommandOutput::ok(""));
        let h = hv(&r);
        h.define_domain(DUMP).await.expect("define");
        h.start(u()).await.expect("start");
        h.set_link_state(u(), "vop-wan", LinkState::Up)
            .await
            .expect("link");
        assert_eq!(
            h.link_state(u(), "vop-wan").await.expect("get"),
            LinkState::Up
        );
        h.set_autostart(u(), false).await.expect("autostart");
        assert_eq!(
            h.shutdown_graceful(u(), Duration::from_secs(5))
                .await
                .expect("sd"),
            ShutdownOutcome::Stopped
        );
        assert_eq!(
            h.shutdown_graceful(u(), Duration::from_secs(5))
                .await
                .expect("sd"),
            ShutdownOutcome::AlreadyStopped
        );
        h.destroy(u(), &StopAuthorization::AutomaticRecovery { attempt: 2 })
            .await
            .expect("destroy");
        let c =
            OperatorConfirmation::verify("op", ConfirmableAction::Undefine, "undefine vOPNsense")
                .expect("c");
        h.undefine_domain(u(), &c).await.expect("undefine");
        // Confirmations of other actions authorize neither undefine nor a
        // forced stop; nothing is executed.
        let stop = OperatorConfirmation::verify("op", ConfirmableAction::Stop, "stop vOPNsense")
            .expect("c");
        assert!(matches!(
            h.undefine_domain(u(), &stop).await,
            Err(VirtError::ConfirmationRequired(_))
        ));
        assert!(matches!(
            h.destroy(u(), &StopAuthorization::Operator(stop)).await,
            Err(VirtError::ConfirmationRequired(_))
        ));
        assert_eq!(r.remaining(), 0);
        assert!(
            h.define_domain("<domain><name>x</name></domain>")
                .await
                .is_err()
        );
        assert!(
            h.set_link_state(u(), "bad iface", LinkState::Up)
                .await
                .is_err()
        );
        assert!(format!("{h:?}").contains("VirshHypervisor"));
    }

    #[tokio::test]
    async fn shutdown_times_out() {
        let r = ScriptedRunner::new();
        expect(
            &r,
            &["domstate", "--reason", U],
            CommandOutput::ok("running"),
        );
        expect(
            &r,
            &["shutdown", "--mode", "acpi", U],
            CommandOutput::ok(""),
        );
        for _ in 0..200 {
            expect(
                &r,
                &["domstate", "--reason", U],
                CommandOutput::ok("running"),
            );
        }
        let out = hv(&r)
            .shutdown_graceful(u(), Duration::from_millis(20))
            .await
            .expect("sd");
        assert_eq!(out, ShutdownOutcome::TimedOut);
        let c = OperatorConfirmation::verify(
            "op",
            ConfirmableAction::ForceStop,
            "force-stop vOPNsense",
        )
        .expect("c");
        let r2 = ScriptedRunner::new();
        expect(
            &r2,
            &["destroy", U],
            CommandOutput::failed("error: Requested operation is not valid"),
        );
        assert!(
            hv(&r2)
                .destroy(u(), &StopAuthorization::Operator(c))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn not_found_and_info() {
        let r = ScriptedRunner::new();
        expect(
            &r,
            &["domstate", "--reason", U],
            CommandOutput::failed("error: failed to get domain"),
        );
        expect(&r, &["dumpxml", U], CommandOutput::ok(DUMP));
        expect(
            &r,
            &["dominfo", U],
            CommandOutput::ok(include_str!("../testdata/virsh/dominfo.txt")),
        );
        expect(
            &r,
            &["domstats", "--raw", U],
            CommandOutput::ok(include_str!("../testdata/virsh/domstats_raw.txt")),
        );
        expect(&r, &["domstats", "--raw", U], CommandOutput::ok(""));
        expect(
            &r,
            &["list", "--all", "--uuid"],
            CommandOutput::failed("error: failed to connect to the hypervisor"),
        );
        let h = hv(&r);
        assert!(matches!(
            h.domain_state(u()).await,
            Err(VirtError::DomainNotFound(_))
        ));
        assert!(
            h.domain_xml(u())
                .await
                .expect("xml")
                .contains("vop:identity")
        );
        assert_eq!(h.dominfo(u()).await.expect("info").vcpus, Some(4));
        assert_eq!(h.domstats(u()).await.expect("stats").nets.len(), 3);
        assert!(matches!(
            h.domstats(u()).await,
            Err(VirtError::DomainNotFound(_))
        ));
        assert!(matches!(
            h.list_all_domains().await,
            Err(VirtError::CommandFailed { .. })
        ));
        assert_eq!(h.console_socket_path(), PathBuf::from(CONSOLE_SOCKET));
    }

    #[tokio::test]
    async fn networks_and_events() {
        let r = ScriptedRunner::new();
        expect(
            &r,
            &["net-info", "vopnsense-mgmt"],
            CommandOutput::failed(
                "error: failed to get network 'vopnsense-mgmt'\nerror: Network not found",
            ),
        );
        let argv = v(&["net-define", "--validate", "/dev/stdin"]);
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        r.expect(&refs, CommandOutput::ok(""));
        expect(
            &r,
            &["net-info", "vopnsense-mgmt"],
            CommandOutput::ok(include_str!("../testdata/virsh/net_info.txt")),
        );
        expect(&r, &["net-start", "vopnsense-mgmt"], CommandOutput::ok(""));
        expect(
            &r,
            &["net-autostart", "vopnsense-mgmt"],
            CommandOutput::ok(""),
        );
        expect(
            &r,
            &["net-dumpxml", "vopnsense-mgmt"],
            CommandOutput::ok("<network/>"),
        );
        expect(
            &r,
            &["net-info", "x"],
            CommandOutput::failed("error: permission denied"),
        );
        expect(
            &r,
            &["net-destroy", "vopnsense-mgmt"],
            CommandOutput::ok("Network vopnsense-mgmt destroyed\n"),
        );
        expect(
            &r,
            &["net-undefine", "vopnsense-mgmt"],
            CommandOutput::ok("Network vopnsense-mgmt has been undefined\n"),
        );
        expect(
            &r,
            &["domrename", U, "vOPNsense"],
            CommandOutput::ok("Domain successfully renamed\n"),
        );
        let ev_argv = v(&["event", "--all", "--loop", "--timestamp"]);
        let ev_refs: Vec<&str> = ev_argv.iter().map(String::as_str).collect();
        r.expect_lines(
            &ev_refs,
            &["2026-12-13 10:20:00.010+0000: event 'lifecycle' for domain 'vOPNsense': Stopped Crashed"],
        );
        let h = hv(&r);
        assert!(
            h.network_info("vopnsense-mgmt")
                .await
                .expect("info")
                .is_none()
        );
        h.define_network("<network><name>vopnsense-mgmt</name></network>")
            .await
            .expect("def");
        assert!(
            h.network_info("vopnsense-mgmt")
                .await
                .expect("info")
                .expect("some")
                .active
        );
        h.start_network("vopnsense-mgmt").await.expect("start");
        h.set_network_autostart("vopnsense-mgmt", true)
            .await
            .expect("autostart");
        assert_eq!(
            h.network_xml("vopnsense-mgmt").await.expect("xml"),
            "<network/>"
        );
        assert!(h.network_info("x").await.is_err());
        h.stop_network("vopnsense-mgmt").await.expect("net-destroy");
        h.undefine_network("vopnsense-mgmt")
            .await
            .expect("net-undefine");
        h.rename_domain(u(), "vOPNsense").await.expect("rename");
        assert!(h.rename_domain(u(), "bad name").await.is_err());
        let mut ev = h.events().await.expect("events");
        let e = ev.next().await.expect("event");
        assert_eq!(
            e.transition(),
            Some(ObservedTransition::Stopped { crashed: true })
        );
        assert!(ev.next().await.is_none());
    }
}
