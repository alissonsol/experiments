//! Requirements: PRE-001, PRE-002, PRE-003, IMG-001, IMG-002, NET-009, DEV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42173906-997d-4897-a27d-d6d02a574fe4
//!
//! Production adapters of the lifecycle ports (excluded from coverage):
//!
//! * [`SysHost`]: `vop-host` discovery over the controller's host deps,
//!   plus `ip -j route` for the management proposal;
//! * [`SysProvisioner`]: official image discovery, download and
//!   verification (`vop-opnsense`), system and cache disks (`qemu-img`,
//!   `fallocate` through `vop-virt`), the offline plugin package cache, the
//!   unattended console bootstrap and guest link reconnection (orchestrated
//!   by `provision`, effects in [`provision::SysProvisionIo`]);
//! * [`SysConsole`]: the serial console socket, ANSI-stripped and
//!   redacted;
//! * [`SysInstaller`]: `pkexec <release>/libexec/vopnsense-install
//!   --runtime-root <p> --handover` with a fixed argv and a clean
//!   environment (the start is queued; this setup-mode controller then
//!   releases what the service waits for).

use super::ports::{
    BootstrapRequest, ConsolePort, GateSummary, HostPort, InstallerPort, LifecyclePorts, NicList,
    PreparedImage, PrereqSummary, Provisioner, Reporter,
};
use crate::app::AppState;
use crate::guest::{GuestLink, OpnApiLink};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use vop_contracts::api;
use vop_domain::config::{DesiredConfig, VmResources};
use vop_host::advisories::HostChecks;
use vop_host::hypervisors::ExclusivityReport;
use vop_host::prereq::PlanOptions;
use vop_host::source::{CommandSpec, tools};
use vop_host::{HostDeps, HostDiscovery, InventoryRequest, OwnVm};
use vop_network::mgmt::{HostNet, MgmtDiscovery};

pub mod provision;

/// Host discovery over `vop-host`.
#[derive(Debug)]
pub struct SysHost {
    deps: HostDeps,
}

impl SysHost {
    fn discovery(&self) -> HostDiscovery {
        HostDiscovery::new(self.deps.clone())
    }
}

#[async_trait]
impl HostPort for SysHost {
    async fn gate(&self) -> GateSummary {
        let g = self.discovery().gate().await;
        GateSummary {
            passed: g.passed,
            reasons: g.reasons(),
        }
    }

    async fn prerequisites(&self) -> PrereqSummary {
        let r = self
            .discovery()
            .prerequisites(&vop_host::packages::required_packages())
            .await;
        PrereqSummary {
            report: r.to_api(),
            blocking: if r.blocks_activation() {
                r.blocking_reasons()
            } else {
                Vec::new()
            },
            install_plan: r.install_plan(PlanOptions::default()),
            service_plan: r.service_plan(),
            // Set from the gate by `prerequisites_and_gate`.
            gate_passed: true,
        }
    }

    async fn inventory(
        &self,
        runtime_root: Option<&Path>,
        own_vm: Option<Uuid>,
        roles: &BTreeMap<String, String>,
    ) -> api::HostInventory {
        let req = InventoryRequest::full(
            vop_domain::UtcTimestamp::now(),
            runtime_root.map(|p| p.display().to_string()),
            OwnVm::new(own_vm.map(|u| u.to_string())),
        );
        self.discovery().inventory(&req).await.to_api(roles)
    }

    async fn advisories(&self, roles: &BTreeMap<String, String>) -> HostChecks {
        self.discovery().host_check(roles).await
    }

    async fn nics(&self, roles: &BTreeMap<String, String>) -> NicList {
        let (nics, errors) = match self.discovery().managed_nics().await {
            Ok(r) => r,
            Err(e) => {
                return NicList {
                    nics: Vec::new(),
                    errors: vec![format!("{}: {e}", vop_host::inventory::COMPONENT_NICS)],
                };
            }
        };
        NicList {
            nics: nics
                .iter()
                .filter_map(|n| {
                    let role = n
                        .identity
                        .as_ref()
                        .and_then(|i| roles.get(&i.stable_id()))
                        .cloned();
                    n.to_api(role)
                })
                .collect(),
            errors: errors
                .into_iter()
                .map(|e| format!("{}: {}", e.component, e.message))
                .collect(),
        }
    }

    async fn exclusivity(&self, own_vm: Option<Uuid>) -> ExclusivityReport {
        self.discovery()
            .exclusivity(&OwnVm::new(own_vm.map(|u| u.to_string())))
            .await
    }

    async fn bridge_members(&self, bridge: &str) -> Option<Vec<String>> {
        let dir = Path::new("/sys/class/net").join(bridge).join("brif");
        let mut rd = tokio::fs::read_dir(&dir).await.ok()?;
        let mut out = Vec::new();
        while let Ok(Some(e)) = rd.next_entry().await {
            if let Ok(n) = e.file_name().into_string() {
                out.push(n);
            }
        }
        out.sort();
        Some(out)
    }

    async fn mgmt_discovery(&self) -> MgmtDiscovery {
        let d = self.discovery();
        let mut out = MgmtDiscovery::default();
        if let Ok((nics, _)) = d.nics(false).await {
            for n in nics {
                for a in &n.addresses {
                    if let Ok(net) = a.cidr().parse() {
                        out.addresses.push(HostNet {
                            net,
                            dev: Some(n.name.clone()),
                        });
                    }
                }
            }
        }
        for fam in ["-4", "-6"] {
            // `tools::IP` (/usr/bin/ip): `CommandSpec::validate` accepts
            // only the programs in `tools::ALL`.
            let spec = CommandSpec::new(tools::IP, &["-j", fam, "route", "show", "table", "all"]);
            let Ok(o) = self.deps.commands.run(&spec).await else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Vec<serde_json::Value>>(&o.stdout) else {
                continue;
            };
            for r in v {
                let dev = r.get("dev").and_then(|d| d.as_str()).map(str::to_owned);
                if let Some(dst) = r.get("dst").and_then(|d| d.as_str())
                    && dst != "default"
                    && let Ok(net) = dst
                        .parse::<ipnet::IpNet>()
                        .or_else(|_| dst.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                {
                    out.routes.push(HostNet { net, dev });
                }
            }
        }
        out
    }
}

/// IMG-002 retention of `<root>/images/` after a download or a successful
/// provisioning: keeps the latest verified image, the previous known-good
/// one while the runtime filesystem keeps the CACHE-005 reserve free, and
/// `in_use`; the plan (with its limitations) is recorded in
/// `images/retention.json` and limitations are reported.
fn apply_image_retention(root: &Path, in_use: &Path, cfg: &DesiredConfig, report: &Reporter) {
    use vop_host::storage::FsStats;
    use vop_opnsense::image_store;
    let allows_previous = match vop_host::sys::StatvfsStats.stat(&root.to_string_lossy()) {
        Ok(c) => {
            image_store::storage_allows_previous(c.total, c.available, cfg.cache.reserve_override)
        }
        Err(e) => {
            report(format!("image retention: cannot measure free space ({e})"));
            false
        }
    };
    match image_store::apply(
        &root.join("images"),
        &[in_use.to_path_buf()],
        allows_previous,
    ) {
        Ok(plan) => {
            for l in plan.limitations {
                report(format!("image retention: {l}"));
            }
        }
        Err(e) => report(format!("image retention failed: {e}")),
    }
}

/// [`Provisioner::ensure_disks`] over a command runner.
async fn ensure_disks_with(
    runner: &dyn vop_virt::command::CommandRunner,
    paths: &vop_virt::domain_xml::DiskPaths,
    resources: &VmResources,
    running: bool,
    report: &Reporter,
) -> Result<(), String> {
    use vop_domain::Bytes;
    use vop_virt::disks;
    let err = |e: vop_virt::VirtError| e.to_string();
    let want = resources.cache_disk;
    if want.get() > 0 {
        match std::fs::metadata(&paths.cache) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let plan = disks::plan_cache_disk_create(&paths.cache, want).map_err(err)?;
                disks::execute_plan(runner, &plan).await.map_err(err)?;
                report("cache disk created".into());
            }
            Err(e) => return Err(format!("{}: {e}", paths.cache.display())),
            Ok(m) if !running && Bytes(m.len()) < want => {
                let plan = disks::plan_cache_disk_growth(&paths.cache, Bytes(m.len()), want, None)
                    .map_err(err)?;
                disks::execute_plan(runner, &plan).await.map_err(err)?;
                report(format!("cache disk grown to {}", want.human()));
            }
            Ok(_) => {}
        }
    }
    if running {
        return Ok(());
    }
    let cmd = disks::image_info_command(&paths.system).map_err(err)?;
    let out = runner
        .run(&cmd)
        .await
        .and_then(|o| o.into_result(&cmd.program))
        .map_err(err)?;
    let info = disks::parse_image_info(&out.stdout).map_err(err)?;
    if let Some(plan) =
        disks::plan_system_disk_growth(&paths.system, info.virtual_size, resources.system_disk)
            .map_err(err)?
    {
        disks::execute_plan(runner, &plan).await.map_err(err)?;
        report(format!(
            "system disk grown to {}",
            resources.system_disk.human()
        ));
    }
    Ok(())
}

/// Image, disks and guest provisioning through `vop-opnsense` and
/// `vop-virt`.
#[derive(Debug)]
pub struct SysProvisioner {
    io: provision::SysProvisionIo,
}

#[async_trait]
impl Provisioner for SysProvisioner {
    async fn prepare_image(
        &self,
        root: &Path,
        cfg: &DesiredConfig,
        report: Reporter,
    ) -> Result<PreparedImage, String> {
        use vop_opnsense::{download, images, verify};
        let fetch = vop_opnsense::sys::http::ReqwestFetcher::new().map_err(|e| e.to_string())?;
        let ids_sha256 = super::provision::ids::prepare(&fetch, root, cfg, &report)
            .await
            .map_err(|e| e.to_string())?;
        let av_sha256 = super::provision::antivirus::prepare(root, cfg, &report)
            .await
            .map_err(|e| e.to_string())?;
        let mirror = reqwest::Url::parse(images::DEFAULT_MIRROR).map_err(|e| e.to_string())?;
        // IMG-001 / PRE-005: only a release of a qualified series (one
        // with a compatibility entry) is provisioned; a newer unqualified
        // release is reported, never downloaded.
        let qualified = |v: &images::ReleaseVersion| super::provision::is_qualified(v);
        let sel = images::discover_qualified(&fetch, &mirror, &qualified)
            .await
            .map_err(|e| e.to_string())?;
        if !sel.newer_unqualified.is_empty() {
            let newer: Vec<String> = sel
                .newer_unqualified
                .iter()
                .map(ToString::to_string)
                .collect();
            report(format!(
                "OPNsense {} available, not qualified; provisioning the qualified {}",
                newer.join(", "),
                sel.qualified.files.version
            ));
        }
        let rel = sel.qualified;
        if rel.requires_installer {
            return Err(format!(
                "OPNsense {} publishes only an installer image; unattended provisioning needs the nano image",
                rel.files.version
            ));
        }
        report(format!("OPNsense {} found", rel.files.version));
        let keys = verify::KeyRing::shipped().map_err(|e| e.to_string())?;
        let plan = download::DownloadPlan::new(rel.files.clone(), &root.join("images"));
        let r = report.clone();
        let progress = move |p: download::Progress| r(format!("{p:?}"));
        let stored = download::acquire(
            &fetch,
            &plan,
            &keys,
            download::DEFAULT_MAX_IMAGE_BYTES,
            &progress,
        )
        .await
        .map_err(|e| e.to_string())?;
        apply_image_retention(root, &stored.path, cfg, &report);
        let image = PreparedImage {
            version: stored.version.to_string(),
            path: stored.path,
            sha256: stored.sha256,
            ids_sha256,
            av_sha256,
        };
        super::provision::preflight_packages(
            &self.io,
            &fetch,
            &mirror,
            root,
            cfg,
            &image.version,
            &report,
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(image)
    }

    async fn prepare_disks(
        &self,
        root: &Path,
        image: &PreparedImage,
        resources: &VmResources,
        report: Reporter,
    ) -> Result<(), String> {
        use vop_virt::disks;
        let paths = vop_virt::domain_xml::DiskPaths::under_runtime_root(root);
        let runner = vop_virt::sys::process::TokioCommandRunner;
        if !paths.system.exists() {
            let plan = disks::plan_system_disk(
                &image.path,
                disks::ImageFormat::Raw,
                None,
                &paths.system,
                false,
                resources.system_disk,
            )
            .map_err(|e| e.to_string())?;
            disks::execute_plan(&runner, &plan)
                .await
                .map_err(|e| e.to_string())?;
            report("system disk created".into());
        }
        // Also covers disks left by an earlier attempt with other sizes.
        self.ensure_disks(root, resources, false, report).await
    }

    async fn ensure_disks(
        &self,
        root: &Path,
        resources: &VmResources,
        running: bool,
        report: Reporter,
    ) -> Result<(), String> {
        let paths = vop_virt::domain_xml::DiskPaths::under_runtime_root(root);
        ensure_disks_with(
            &vop_virt::sys::process::TokioCommandRunner,
            &paths,
            resources,
            running,
            &report,
        )
        .await
    }

    async fn bootstrap(
        &self,
        req: &BootstrapRequest,
        guest: &GuestLink,
        opn: &OpnApiLink,
        report: Reporter,
    ) -> Result<(), String> {
        super::provision::bootstrap(&self.io, req, guest, opn, &report)
            .await
            .map_err(String::from)?;
        // IMG-002: the image just provisioned successfully is known good.
        let images = req.runtime_root.join("images");
        if let Err(e) = vop_opnsense::image_store::mark_provisioned_ok(&images, &req.image.path) {
            report(format!(
                "image retention: cannot record known-good image: {e}"
            ));
        }
        apply_image_retention(&req.runtime_root, &req.image.path, &req.config, &report);
        Ok(())
    }

    async fn stage_cache_agent(
        &self,
        root: &Path,
        cfg: &DesiredConfig,
        health: &vop_contracts::guest::GuestHealth,
    ) -> Result<(), String> {
        super::provision::stage_cache_agent(&self.io, root, cfg, health).await
    }

    async fn reconnect(
        &self,
        root: &Path,
        cfg: &DesiredConfig,
        guest: &GuestLink,
        opn: &OpnApiLink,
    ) -> Result<bool, String> {
        super::provision::reconnect(&self.io, root, cfg, guest, opn)
            .await
            .map_err(String::from)
    }
}

/// Serial console reader.
#[derive(Debug)]
pub struct SysConsole {
    socket: PathBuf,
}

#[async_trait]
impl ConsolePort for SysConsole {
    async fn tail(&self, max_lines: usize) -> Result<api::ConsoleTail, String> {
        let tail = Arc::new(std::sync::Mutex::new(vop_virt::console::ConsoleTail::new(
            max_lines,
        )));
        vop_virt::sys::console::read_console(&self.socket, tail.clone(), Duration::from_secs(2))
            .await
            .map_err(|e| e.to_string())?;
        let t = tail
            .lock()
            .map_err(|_| "console buffer poisoned".to_owned())?;
        Ok(t.snapshot())
    }
}

/// polkit installer.
#[derive(Debug)]
pub struct SysInstaller {
    script: Option<PathBuf>,
}

#[async_trait]
impl InstallerPort for SysInstaller {
    async fn install_service(&self, runtime_root: &Path) -> Result<(), String> {
        let script = self
            .script
            .as_ref()
            .ok_or("the release installer was not found")?;
        let out = tokio::process::Command::new("/usr/bin/pkexec")
            .arg(script)
            .arg("--runtime-root")
            .arg(runtime_root)
            .arg("--handover")
            .env_clear()
            .env("PATH", crate::sys::ctl::SAFE_PATH)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "pkexec is not installed: sudo apt-get install pkexec".to_owned()
                } else {
                    e.to_string()
                }
            })?;
        match out.status.code() {
            Some(0) => Ok(()),
            code => Err(super::activation::installer_failure(
                code,
                &String::from_utf8_lossy(&out.stderr),
                runtime_root,
            )),
        }
    }
}

/// The production lifecycle ports.
pub fn production_ports(ctx: &AppState) -> LifecyclePorts {
    let release = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().and_then(Path::parent).map(Path::to_path_buf));
    let script = release
        .as_ref()
        .map(|r| r.join("libexec").join("vopnsense-install"))
        .filter(|p| p.is_file());
    let mut forbidden: Vec<PathBuf> = vop_storage::RootPolicy::from_env().forbidden_prefixes;
    if let Some(r) = &release {
        forbidden.push(r.clone());
    }
    let release_dir = release;
    LifecyclePorts {
        host: Arc::new(SysHost {
            deps: ctx.ports.host.clone(),
        }),
        provisioner: Arc::new(SysProvisioner {
            io: provision::SysProvisionIo {
                release: release_dir,
                console_socket: ctx.ports.hypervisor.console_socket_path(),
                secrets: ctx.secrets.clone(),
            },
        }),
        console: Arc::new(SysConsole {
            socket: ctx.ports.hypervisor.console_socket_path(),
        }),
        installer: Arc::new(SysInstaller { script }),
        fs_probe: Arc::new(vop_storage::sys::statfs::LinuxFsProbe),
        forbidden_roots: forbidden,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_host::source::FakeCommands;

    fn host(commands: FakeCommands) -> SysHost {
        SysHost {
            deps: HostDeps {
                files: Arc::new(vop_host::source::FakeFiles::new()),
                commands: Arc::new(commands),
                fs_stats: Arc::new(vop_host::storage::FakeFsStats::new()),
                nic_probe: Arc::new(vop_host::nics::FakeNicProbe::new()),
            },
        }
    }

    /// A cache disk approved after activation is created, disks grow to
    /// the approved sizes and never shrink (VM-004).
    #[tokio::test]
    async fn disks_follow_the_approved_resources() {
        use vop_domain::Bytes;
        use vop_virt::command::CommandOutput;
        use vop_virt::disks::{FALLOCATE, LN, QEMU_IMG, RM};
        let dir = tempfile::tempdir().expect("tmp");
        let paths = vop_virt::domain_xml::DiskPaths::under_runtime_root(dir.path());
        let (sys, cache) = (
            paths.system.display().to_string(),
            paths.cache.display().to_string(),
        );
        let tmp = format!("{cache}.partial");
        let report: Reporter = Arc::new(|_| {});
        let ok = || CommandOutput::ok("");
        let mut want = VmResources {
            system_disk: Bytes::from_gib(60),
            cache_disk: Bytes::from_gib(1),
            ..VmResources::default()
        };
        let gib = (1_u64 << 30).to_string();
        let info = |gib: u64| {
            CommandOutput::ok(format!(
                r#"{{"virtual-size": {}, "actual-size": 1, "format": "qcow2"}}"#,
                gib << 30
            ))
        };
        let create = |r: &vop_virt::fake::ScriptedRunner| {
            r.expect(&[RM, "-f", &tmp], ok());
            r.expect(&[FALLOCATE, "-l", &gib, &tmp], ok());
            r.expect(&[LN, "-T", &tmp, &cache], ok());
            r.expect(&[RM, "-f", &tmp], ok());
        };
        // Running VM: only the missing file is created.
        let r = vop_virt::fake::ScriptedRunner::new();
        create(&r);
        ensure_disks_with(&r, &paths, &want, true, &report)
            .await
            .expect("running");
        assert_eq!(r.remaining(), 0);
        // Stopped VM: a short cache disk and the system disk grow.
        std::fs::create_dir_all(paths.cache.parent().expect("dir")).expect("dir");
        std::fs::write(&paths.cache, b"short").expect("cache");
        let r = vop_virt::fake::ScriptedRunner::new();
        r.expect(&[FALLOCATE, "-l", &gib, &cache], ok());
        let argv = vop_virt::disks::image_info_command(&paths.system).expect("info");
        r.expect(&argv.argv(), info(40));
        let size = (60_u64 << 30).to_string();
        r.expect(&[QEMU_IMG, "resize", "-f", "qcow2", &sys, &size], ok());
        ensure_disks_with(&r, &paths, &want, false, &report)
            .await
            .expect("grow");
        assert_eq!(r.remaining(), 0);
        // Smaller approved sizes change nothing.
        want.cache_disk = Bytes::ZERO;
        want.system_disk = Bytes::from_gib(40);
        let r = vop_virt::fake::ScriptedRunner::new();
        r.expect(&argv.argv(), info(60));
        ensure_disks_with(&r, &paths, &want, false, &report)
            .await
            .expect("no shrink");
        assert_eq!(r.remaining(), 0);
    }

    /// NET-009: the host routes come from `ip -j route` run as `tools::IP`;
    /// a program outside `tools::ALL` is refused by `CommandSpec::validate`
    /// and left the routes empty without an error.
    #[tokio::test]
    async fn mgmt_discovery_reads_the_host_routes() {
        let route = |fam: &str| format!("{} -j {fam} route show table all", tools::IP);
        let h = host(
            FakeCommands::new()
                .ok(
                    &route("-4"),
                    r#"[{"dst":"default","gateway":"192.168.7.1","dev":"enp4s0"},
                        {"dst":"192.168.122.0/24","dev":"virbr0"},
                        {"dst":"192.168.7.1","dev":"enp4s0"}]"#,
                )
                .ok(&route("-6"), r#"[{"dst":"fe80::/64","dev":"enp4s0"}]"#),
        );
        let d = h.mgmt_discovery().await;
        let routes: Vec<(String, Option<String>)> = d
            .routes
            .iter()
            .map(|r| (r.net.to_string(), r.dev.clone()))
            .collect();
        assert_eq!(
            routes,
            vec![
                ("192.168.122.0/24".to_owned(), Some("virbr0".to_owned())),
                ("192.168.7.1/32".to_owned(), Some("enp4s0".to_owned())),
                ("fe80::/64".to_owned(), Some("enp4s0".to_owned())),
            ]
        );
    }
}
