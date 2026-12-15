//! Requirements: UPD-001, UPD-004, PRE-004, DAT-003, DAT-004, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42876173-cabf-4124-9976-1e0f9eb82690
//!
//! Production [`MaintenanceBackend`] (OS and network adapters, excluded
//! from unit coverage): `vop_maintenance`'s `TokioCommandRunner` (fixed
//! argv, cleared environment) for apt, `pro`, `journalctl` and the VM
//! snapshot commands; the OPNsense REST API for the firmware status and
//! update and the Suricata state; `vop-guestd` for versions, health
//! (freshclam) and `pkg audit`; the release directory for the shipped
//! guest bundle and newer releases; OSV.dev for Ubuntu advisory severity
//! (package names and versions only); the systemd credential
//! `vopnsense-master` for the secret store and the inspection CA key.

use super::backend::{
    AdvisoryCheck, ComponentReport, GuestVersions, InspectionCa, MaintenanceBackend,
};
use super::sources;
use crate::app::AppContext;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use vop_domain::Secret;
use vop_domain::versions::{AdvisorySource, QualificationRecord};
use vop_maintenance::advisories::{osv, ubuntu, vuxml};
use vop_maintenance::diagnostics::BundleFile;
use vop_maintenance::snapshot::SnapshotTarget;
use vop_maintenance::sys::{CommandRunner, TokioCommandRunner};
use vop_maintenance::updates::apt::{UbuntuRelease, parse_apt_list_upgradable};
use vop_maintenance::updates::discovery::apt_list_command;
use vop_maintenance::updates::opnsense::{
    FirmwarePackage, FirmwareState, FirmwareStatus, PackageAction,
};
use vop_maintenance::updates::pkg_audit::{PkgAuditIssue, PkgAuditPackage};
use vop_storage::runtime_root::Subdir;
use vop_storage::secrets::{SecretMap, SecretStore, labels};

/// Qualification matrix file (a `vop_opnsense::compat::QualificationMatrix`
/// in JSON) next to the controller database.
pub const MATRIX_FILE: &str = "qualification-matrix.json";
/// libvirt domain of the appliance VM.
pub const DOMAIN: &str = "vopnsense";
/// Firmware action poll interval.
pub const FIRMWARE_POLL: Duration = Duration::from_secs(5);
/// Firmware action time limit.
pub const FIRMWARE_TIMEOUT: Duration = Duration::from_secs(3600);

/// The production backend.
#[derive(Debug, Default)]
pub struct SystemBackend {
    release: OnceLock<Result<UbuntuRelease, String>>,
    /// The versions in the guest agent's most recent health answer (the
    /// running record's source until the inventory names them).
    guest: parking_lot::Mutex<Option<GuestVersions>>,
}

impl SystemBackend {
    /// Creates the backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Remembers the versions of a guest health answer.
    fn remember_guest(&self, h: &vop_contracts::guest::GuestHealth) -> GuestVersions {
        let v = GuestVersions {
            opnsense: Some(h.opnsense_version.clone()),
            freebsd: Some(h.freebsd_version.clone()),
            bundle: Some(h.bundle_version.clone()),
        };
        *self.guest.lock() = Some(v.clone());
        v
    }

    /// The running combination's record: OPNsense and guest bundle from the
    /// persisted version inventory, or, while the inventory does not name
    /// them yet (first check after a fresh install), from the guest's most
    /// recent health answer (`sources::current_running_record`).
    fn running_record(
        &self,
        matrix: &[QualificationRecord],
        installed: &[(String, String)],
    ) -> Option<QualificationRecord> {
        let guest = self.guest.lock().clone();
        sources::current_running_record(matrix, installed, guest.as_ref())
    }
}

/// The running release directory: the install pointer's release path, or
/// the directory above this binary's `bin/`.
fn current_release(ctx: &AppContext) -> Option<PathBuf> {
    ctx.settings
        .install
        .as_ref()
        .map(|i| i.release_path.clone())
        .or_else(|| {
            std::env::current_exe().ok().and_then(|e| {
                e.parent()
                    .and_then(std::path::Path::parent)
                    .map(std::path::Path::to_path_buf)
            })
        })
}

fn convert_firmware(s: vop_opnsense::api::FirmwareStatus) -> FirmwareStatus {
    let state = match s.status.as_str() {
        "update" => FirmwareState::Update,
        "upgrade" => FirmwareState::Upgrade,
        "none" => FirmwareState::None,
        _ => FirmwareState::Error,
    };
    FirmwareStatus {
        state,
        product_version: s.product_version,
        product_latest: s.product_latest,
        os_version: s.os_version,
        needs_reboot: s.needs_reboot,
        major_upgrade: s.upgrade_major_version,
        major_needs_reboot: true,
        download_size: None,
        last_check: None,
        message: Some(s.status_msg),
        repository_ok: state != FirmwareState::Error,
        packages: s
            .updates
            .into_iter()
            .map(|u| FirmwarePackage {
                name: u.name,
                action: PackageAction::Upgrade,
                current: Some(u.current),
                new: Some(u.new),
            })
            .collect(),
    }
}

async fn ubuntu_advisories(
    runner: &dyn CommandRunner,
    now: vop_domain::UtcTimestamp,
) -> Result<Vec<vop_domain::versions::Advisory>, String> {
    let out = runner
        .run(&ubuntu::security_status_command())
        .await
        .map_err(|e| e.to_string())?;
    if !out.success() {
        return Err("pro security-status failed".to_owned());
    }
    let status = ubuntu::parse_security_status(&out.stdout).map_err(|e| e.to_string())?;
    let mut findings = ubuntu::to_findings(&status, now);
    let list = runner
        .run(&apt_list_command())
        .await
        .map_err(|e| e.to_string())?;
    let installed: BTreeMap<String, String> = parse_apt_list_upgradable(&list.stdout)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|p| (p.name, p.installed))
        .collect();
    let queries = ubuntu::osv_queries(&status, &installed);
    if !queries.is_empty() {
        let client = osv::OsvClient::new(osv::DEFAULT_BASE_URL).map_err(|e| e.to_string())?;
        let osv_findings = client
            .assess(&queries, now)
            .await
            .map_err(|e| e.to_string())?;
        ubuntu::link_osv_findings(&mut findings, &osv_findings);
    }
    Ok(findings.into_iter().map(|f| f.advisory).collect())
}

#[async_trait]
impl MaintenanceBackend for SystemBackend {
    fn runner(&self) -> Arc<dyn CommandRunner> {
        Arc::new(TokioCommandRunner)
    }

    fn ubuntu_release(&self) -> Result<UbuntuRelease, String> {
        self.release
            .get_or_init(|| vop_maintenance::sys::host_ubuntu_release().map_err(|e| e.to_string()))
            .clone()
    }

    fn qualification(
        &self,
        ctx: &AppContext,
    ) -> (Vec<QualificationRecord>, Option<QualificationRecord>) {
        let path = super::state_dir(ctx).join(MATRIX_FILE);
        let matrix: Vec<QualificationRecord> = if path.exists() {
            match vop_storage::atomic::read_json::<vop_opnsense::compat::QualificationMatrix>(&path)
            {
                Ok(m) => m.entries.into_iter().map(|e| e.record).collect(),
                Err(e) => {
                    tracing::warn!(error = %e, "qualification matrix unreadable");
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        let installed = sources::installed_pairs(&ctx.areas.maintenance.persisted(ctx).inventory);
        let running = self.running_record(&matrix, &installed);
        (matrix, running)
    }

    async fn firmware_status(&self, ctx: &AppContext) -> Result<FirmwareStatus, String> {
        let api = ctx.ports.opn_api.client().map_err(|e| e.to_string())?;
        let s = convert_firmware(api.firmware_status().await.map_err(|e| e.to_string())?);
        if s.state == FirmwareState::Error {
            return Err(s
                .message
                .unwrap_or_else(|| "firmware check failed".to_owned()));
        }
        Ok(s)
    }

    async fn firmware_update(
        &self,
        ctx: &AppContext,
        major: Option<String>,
    ) -> Result<String, String> {
        let api = ctx.ports.opn_api.client().map_err(|e| e.to_string())?;
        let baseline = api.action_baseline(None).await;
        if major.is_some() {
            api.firmware_upgrade().await
        } else {
            api.firmware_update().await
        }
        .map_err(|e| e.to_string())?;
        let st = api
            .wait_for_new_action(&baseline, FIRMWARE_POLL, FIRMWARE_TIMEOUT)
            .await
            .map_err(|e| e.to_string())?;
        if st.progress == vop_opnsense::api::ActionProgress::Error {
            return Err("the firmware action reported an error".to_owned());
        }
        let after = api.firmware_status().await.map_err(|e| e.to_string())?;
        let version = after.product_version.unwrap_or_default();
        if let Some(target) = major
            && !sources::major_upgrade_reached(&target, &version)
        {
            return Err(format!("expected OPNsense {target}, found {version}"));
        }
        Ok(version)
    }

    async fn install_guest_bundle(&self, _ctx: &AppContext) -> Result<(), String> {
        Err("the guest bundle is installed by guest provisioning; re-run the activation".to_owned())
    }

    async fn guest_versions(&self, ctx: &AppContext) -> Result<GuestVersions, String> {
        let g = ctx.ports.guest.client().map_err(|e| e.to_string())?;
        let h = g.health().await.map_err(|e| e.to_string())?;
        Ok(self.remember_guest(&h))
    }

    async fn components(&self, ctx: &AppContext) -> Vec<ComponentReport> {
        let release = current_release(ctx);
        let health = match ctx.ports.guest.client() {
            Ok(g) => g.health().await.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        if let Ok(h) = &health {
            self.remember_guest(h);
        }
        let (matrix, _) = self.qualification(ctx);
        let opnsense = health.as_ref().ok().map(|h| h.opnsense_version.clone());
        let bundle = sources::guest_bundle_report(
            health
                .as_ref()
                .map(|h| Some(h.bundle_version.clone()))
                .map_err(Clone::clone),
            release.as_deref().and_then(sources::shipped_bundle_version),
            &matrix,
            opnsense.as_deref(),
        );
        let current = release
            .as_deref()
            .and_then(|r| r.file_name())
            .and_then(|n| n.to_str())
            .map_or_else(|| env!("CARGO_PKG_VERSION").to_owned(), str::to_owned);
        let newer = release.as_deref().and_then(sources::newer_release);
        let ids = match ctx.ports.opn_api.client() {
            Ok(api) => api.ids_status().await.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        let versions = match ctx.ports.guest.client() {
            Ok(g) => g.content_versions().await.map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        vec![
            bundle,
            sources::release_report(current, newer),
            sources::ids_rules_version_report(versions.as_ref().map_err(Clone::clone), ids),
            sources::av_signatures_version_report(
                versions.as_ref().map_err(Clone::clone),
                health.as_ref().map_err(Clone::clone),
            ),
        ]
    }

    async fn advisories(
        &self,
        ctx: &AppContext,
        components: &[(String, String)],
    ) -> Vec<AdvisoryCheck> {
        let mut out = Vec::new();
        let runner = self.runner();
        out.push(AdvisoryCheck {
            source: AdvisorySource::Usn,
            components: components
                .iter()
                .filter(|(c, _)| c.starts_with("ubuntu:"))
                .cloned()
                .collect(),
            outcome: ubuntu_advisories(&*runner, ctx.clock.now()).await,
        });
        // `components` is this check's inventory (saved right after), so the
        // record (`self.running_record`, the derivation `qualification`
        // applies to the saved inventory) and the evidence versions
        // (`sources::running_evidence`, which `versions::gate` also calls)
        // are the ones the qualification gate later looks up; the OPNsense
        // evidence names the installed patch level.
        let (matrix, _) = self.qualification(ctx);
        let running = self.running_record(&matrix, components);
        let guest_components = sources::running_evidence(running.as_ref(), components);
        let audit = async {
            let g = ctx.ports.guest.client().map_err(|e| e.to_string())?;
            let report = g.pkg_audit().await.map_err(|e| e.to_string())?;
            let pkgs: Vec<PkgAuditPackage> = report
                .vulnerable
                .into_iter()
                .map(|v| PkgAuditPackage {
                    name: v.package,
                    version: v.version,
                    issues: vec![PkgAuditIssue {
                        affected: Vec::new(),
                        description: v.description,
                        cves: v.cves,
                        url: Some(format!(
                            "https://vuxml.freebsd.org/freebsd/{}.html",
                            v.vuxml_id
                        )),
                    }],
                })
                .collect();
            Ok::<_, String>(
                vuxml::to_findings(&pkgs, &BTreeMap::new(), ctx.clock.now())
                    .into_iter()
                    .map(|f| f.advisory)
                    .collect(),
            )
        };
        out.push(AdvisoryCheck {
            source: AdvisorySource::Vuxml,
            components: guest_components,
            outcome: audit.await,
        });
        out
    }

    async fn guest_config_xml(&self, ctx: &AppContext) -> Result<Option<Vec<u8>>, String> {
        // `GET /v1/config/export` without CA keys: the inspection CA is
        // backed up separately (with or without its key, design 5.4).
        let g = ctx.ports.guest.client().map_err(|e| e.to_string())?;
        let export = g
            .export_config(vop_contracts::guest::ConfigExportQuery {
                include_ca_keys: false,
            })
            .await
            .map_err(|e| e.to_string())?;
        export.verify().map_err(|e| e.to_string())?;
        Ok(Some(export.xml.into_bytes()))
    }

    fn snapshot_target(&self, ctx: &AppContext) -> Option<SnapshotTarget> {
        let root = ctx.runtime_root()?;
        Some(SnapshotTarget {
            domain: DOMAIN.to_owned(),
            system_disk: "vda".to_owned(),
            excluded_disks: vec!["vdb".to_owned()],
            vm_dir: root.dir(Subdir::Vm),
            guest_config_backup: super::state_dir(ctx).join("guest-config-before-update.xml"),
        })
    }

    fn secret_store(&self, ctx: &AppContext) -> Result<Option<SecretStore>, String> {
        let Some(root) = ctx.runtime_root() else {
            return Ok(None);
        };
        ctx.secrets
            .snapshot(&root.secrets_path())
            .map_err(|e| e.to_string())
    }

    fn secret_store_file(&self, ctx: &AppContext) -> Option<PathBuf> {
        ctx.runtime_root().map(|r| r.secrets_path())
    }

    fn import_secrets(&self, ctx: &AppContext, entries: SecretMap) -> Result<usize, String> {
        let root = ctx
            .runtime_root()
            .ok_or_else(|| "no runtime root".to_owned())?;
        ctx.secrets
            .update(&root.secrets_path(), |store| {
                store
                    .import(entries, true)
                    .map(|ids| ids.len())
                    .map_err(|e| e.to_string())
            })
            .map_err(|e| e.to_string())
    }

    fn inspection_ca(&self, ctx: &AppContext) -> Result<Option<InspectionCa>, String> {
        let Some(root) = ctx.runtime_root() else {
            return Ok(None);
        };
        let gen_no: Option<i64> = ctx
            .db
            .with(|d| {
                d.conn()
                    .query_row(
                        "SELECT gen FROM ca_generation WHERE state = 'active' ORDER BY gen DESC LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .map(Some)
                    .or_else(|e| match e {
                        rusqlite::Error::QueryReturnedNoRows => Ok(None),
                        other => Err(other),
                    })
            })
            .map_err(|e| e.to_string())?;
        let Some(gen_no) = gen_no else {
            return Ok(None);
        };
        let dir: PathBuf = root.dir(Subdir::CaInspection).join(format!("gen-{gen_no}"));
        let der = std::fs::read(dir.join("ca.crt")).map_err(|e| e.to_string())?;
        let cert_pem = if der.starts_with(b"-----BEGIN") {
            der
        } else {
            vop_certs::keys::cert_to_pem(&der).into_bytes()
        };
        let key_pem = match std::fs::read(dir.join("ca.key.enc")) {
            Ok(sealed) => {
                let k = ctx
                    .secrets
                    .subkey(labels::INSPECTION_CA)
                    .map_err(|e| e.to_string())?;
                Some(Secret::new(
                    k.open(&sealed).map_err(|e| e.to_string())?.to_vec(),
                ))
            }
            Err(_) => None,
        };
        Ok(Some(InspectionCa { cert_pem, key_pem }))
    }

    fn ca_install_supported(&self) -> bool {
        // The proxy/CA area installs a restored generation
        // (`proxy_ca_cache::ca::install_restored`).
        true
    }

    fn install_ca(&self, ctx: &AppContext, cert: &[u8], key: &[u8]) -> Result<(), String> {
        crate::areas::proxy_ca_cache::ca::install_restored(ctx, cert, key).map(|_| ())
    }

    async fn diagnostic_logs(&self, ctx: &AppContext) -> Vec<BundleFile> {
        let root = ctx.runtime_root().map(|r| r.path().to_path_buf());
        let mut files = super::diagnostics::host_logs(&*self.runner(), root.as_deref()).await;
        let health = match ctx.ports.guest.client() {
            Ok(g) => g
                .health()
                .await
                .map_err(|e| e.to_string())
                .and_then(|h| serde_json::to_vec_pretty(&h).map_err(|e| e.to_string())),
            Err(e) => Err(e.to_string()),
        };
        files.push(BundleFile {
            path: "guest/health.json".to_owned(),
            content: health
                .unwrap_or_else(|e| format!("guest agent health unavailable: {e}\n").into_bytes()),
        });
        files
    }

    async fn console_tail(&self, ctx: &AppContext) -> Option<String> {
        let root = ctx.runtime_root()?;
        let text = std::fs::read_to_string(root.dir(Subdir::Vm).join("console.log")).ok()?;
        let lines: Vec<&str> = text.lines().collect();
        Some(lines[lines.len().saturating_sub(200)..].join("\n"))
    }
}
