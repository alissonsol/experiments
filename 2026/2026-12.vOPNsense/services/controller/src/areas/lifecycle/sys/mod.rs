//! Requirements: PRE-001, PRE-002, PRE-003, IMG-001, IMG-002, NET-009, DEV-006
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
//!   --runtime-root <p> --start` with a fixed argv and a clean environment.

use super::ports::{
    BootstrapRequest, ConsolePort, GateSummary, HostPort, InstallerPort, LifecyclePorts,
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
use vop_host::hypervisors::ExclusivityReport;
use vop_host::prereq::PlanOptions;
use vop_host::source::CommandSpec;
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
            let spec = CommandSpec::new(
                "/usr/sbin/ip",
                &["-j", fam, "route", "show", "table", "all"],
            );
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
        let mirror = reqwest::Url::parse(images::DEFAULT_MIRROR).map_err(|e| e.to_string())?;
        let rel = images::discover_latest(&fetch, &mirror)
            .await
            .map_err(|e| e.to_string())?;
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
        let image = PreparedImage {
            version: stored.version.to_string(),
            path: stored.path,
            sha256: stored.sha256,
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
        if resources.cache_disk.get() > 0 && !paths.cache.exists() {
            let plan = disks::plan_cache_disk_create(&paths.cache, resources.cache_disk)
                .map_err(|e| e.to_string())?;
            disks::execute_plan(&runner, &plan)
                .await
                .map_err(|e| e.to_string())?;
            report("cache disk created".into());
        }
        Ok(())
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
            .map(|_| ())
            .map_err(String::from)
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
            .arg("--start")
            .env_clear()
            .env("PATH", crate::sys::ctl::SAFE_PATH)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        match out.status.code() {
            Some(0) => Ok(()),
            Some(126 | 127 | 77) => Err("authorization denied (polkit)".into()),
            code => Err(format!(
                "installer failed ({code:?}): {}",
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or_default()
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
