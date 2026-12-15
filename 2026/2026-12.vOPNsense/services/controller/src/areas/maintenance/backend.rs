//! Requirements: UPD-001, UPD-003, UPD-004, PRE-004, DAT-004, CFG-002, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cdaf28-c360-478b-8200-30268a083fbd
//!
//! The side-effect port of the maintenance area. Everything the area needs
//! from outside the controller core goes through [`MaintenanceBackend`]:
//! apt queries and VM snapshot commands (a `vop_maintenance` command
//! runner), the OPNsense firmware status and update, guest component
//! versions, advisory sources, the guest `config.xml`, the secret store,
//! the inspection CA, and diagnostic log sources.
//!
//! * [`UnavailableBackend`] is installed until the area starts: every
//!   source reports "unavailable" (UPD-001: reported, never fatal).
//! * [`FakeBackend`] is a scriptable in-memory backend for tests.
//! * The production backend lives in `sys/` (excluded from unit coverage).

use crate::app::AppContext;
use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use vop_domain::Secret;
use vop_domain::versions::{Advisory, AdvisorySource, QualificationRecord};
use vop_maintenance::diagnostics::BundleFile;
use vop_maintenance::snapshot::SnapshotTarget;
use vop_maintenance::sys::{CommandOutput, CommandRunner, CommandSpec, FakeCommandRunner};
use vop_maintenance::updates::UpdateKind;
use vop_maintenance::updates::apt::UbuntuRelease;
use vop_maintenance::updates::opnsense::FirmwareStatus;
use vop_maintenance::{MaintenanceError, MaintenanceResult};
use vop_storage::secrets::{MasterKey, SecretMap, SecretStore};

/// Versions reported by the guest agent.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct GuestVersions {
    /// OPNsense product version.
    pub opnsense: Option<String>,
    /// FreeBSD version.
    pub freebsd: Option<String>,
    /// vOPNsense guest bundle version.
    pub bundle: Option<String>,
}

/// One non-package component (rules, signatures, guest bundle, release).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentReport {
    /// Kind.
    pub kind: UpdateKind,
    /// Installed version, or why it could not be read.
    pub result: Result<ComponentVersions, String>,
}

/// Installed and available versions of a component.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ComponentVersions {
    /// Installed version.
    pub installed: Option<String>,
    /// Available version (`None`: nothing offered).
    pub available: Option<String>,
    /// Compatibility verdict (`None`: not tracked).
    pub compatible: Option<bool>,
}

/// Result of one advisory source check (PRE-004).
#[derive(Debug, Clone, PartialEq)]
pub struct AdvisoryCheck {
    /// Source.
    pub source: AdvisorySource,
    /// Components (name, installed version) the source covered.
    pub components: Vec<(String, String)>,
    /// Findings, or why the source failed.
    pub outcome: Result<Vec<Advisory>, String>,
}

/// The inspection CA (PEM).
#[derive(Clone)]
pub struct InspectionCa {
    /// Certificate (PEM).
    pub cert_pem: Vec<u8>,
    /// Private key (PEM), when readable.
    pub key_pem: Option<Secret<Vec<u8>>>,
}

impl std::fmt::Debug for InspectionCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectionCa")
            .field("cert_len", &self.cert_pem.len())
            .field("key", &self.key_pem.as_ref().map(|_| "***"))
            .finish()
    }
}

/// External sources and effects of the maintenance area.
#[async_trait]
pub trait MaintenanceBackend: Send + Sync + std::fmt::Debug {
    /// Runner for apt queries and VM snapshot commands (fixed argv).
    fn runner(&self) -> Arc<dyn CommandRunner>;
    /// The host's Ubuntu release (pins apt to the running release).
    fn ubuntu_release(&self) -> Result<UbuntuRelease, String>;
    /// The qualification matrix and the record of the running combination.
    fn qualification(
        &self,
        ctx: &AppContext,
    ) -> (Vec<QualificationRecord>, Option<QualificationRecord>);
    /// `GET /api/core/firmware/status` of the guest.
    async fn firmware_status(&self, ctx: &AppContext) -> Result<FirmwareStatus, String>;
    /// Runs the guest firmware update (in-series, or the major upgrade to
    /// `major`) and waits for completion; returns the installed version.
    async fn firmware_update(
        &self,
        ctx: &AppContext,
        major: Option<String>,
    ) -> Result<String, String>;
    /// Installs the guest bundle of this release.
    async fn install_guest_bundle(&self, ctx: &AppContext) -> Result<(), String>;
    /// Versions reported by the guest agent.
    async fn guest_versions(&self, ctx: &AppContext) -> Result<GuestVersions, String>;
    /// Rules, signatures, guest bundle and release versions.
    async fn components(&self, ctx: &AppContext) -> Vec<ComponentReport>;
    /// Checks the advisory sources for the deployed components.
    async fn advisories(
        &self,
        ctx: &AppContext,
        components: &[(String, String)],
    ) -> Vec<AdvisoryCheck>;
    /// The guest `config.xml` (`Ok(None)`: no guest export available).
    async fn guest_config_xml(&self, ctx: &AppContext) -> Result<Option<Vec<u8>>, String>;
    /// The VM system disk to snapshot before a guest firmware update.
    fn snapshot_target(&self, ctx: &AppContext) -> Option<SnapshotTarget>;
    /// The secret store (`Ok(None)`: none exists yet).
    fn secret_store(&self, ctx: &AppContext) -> Result<Option<SecretStore>, String>;
    /// The sealed secret store file (copied before a restore replaces
    /// secrets, so the restore can be undone).
    fn secret_store_file(&self, ctx: &AppContext) -> Option<PathBuf>;
    /// Imports restored secrets (replacing existing ids); returns their count.
    fn import_secrets(&self, ctx: &AppContext, entries: SecretMap) -> Result<usize, String>;
    /// The active inspection CA, if any.
    fn inspection_ca(&self, ctx: &AppContext) -> Result<Option<InspectionCa>, String>;
    /// Whether [`MaintenanceBackend::install_ca`] can install a restored
    /// CA on this installation (checked before a CA identity change is
    /// offered for approval).
    fn ca_install_supported(&self) -> bool;
    /// Installs a restored inspection CA (CERT-005; approved beforehand).
    fn install_ca(&self, ctx: &AppContext, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), String>;
    /// Log files for the diagnostics bundle (`logs/<path>`).
    async fn diagnostic_logs(&self, ctx: &AppContext) -> Vec<BundleFile>;
    /// The VM console tail.
    async fn console_tail(&self, ctx: &AppContext) -> Option<String>;
}

/// A runner that refuses every command.
#[derive(Debug, Default, Clone, Copy)]
pub struct RefusingRunner;

#[async_trait]
impl CommandRunner for RefusingRunner {
    async fn run(&self, spec: &CommandSpec) -> MaintenanceResult<CommandOutput> {
        Err(MaintenanceError::Command {
            program: spec.program.clone(),
            detail: "command execution is not available".to_owned(),
        })
    }
}

const UNAVAILABLE: &str = "not available before the maintenance area has started";

/// Backend used until the area starts: every source is unavailable.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableBackend;

#[async_trait]
impl MaintenanceBackend for UnavailableBackend {
    fn runner(&self) -> Arc<dyn CommandRunner> {
        Arc::new(RefusingRunner)
    }
    fn ubuntu_release(&self) -> Result<UbuntuRelease, String> {
        Err(UNAVAILABLE.to_owned())
    }
    fn qualification(
        &self,
        _ctx: &AppContext,
    ) -> (Vec<QualificationRecord>, Option<QualificationRecord>) {
        (Vec::new(), None)
    }
    async fn firmware_status(&self, _ctx: &AppContext) -> Result<FirmwareStatus, String> {
        Err(UNAVAILABLE.to_owned())
    }
    async fn firmware_update(
        &self,
        _ctx: &AppContext,
        _major: Option<String>,
    ) -> Result<String, String> {
        Err(UNAVAILABLE.to_owned())
    }
    async fn install_guest_bundle(&self, _ctx: &AppContext) -> Result<(), String> {
        Err(UNAVAILABLE.to_owned())
    }
    async fn guest_versions(&self, _ctx: &AppContext) -> Result<GuestVersions, String> {
        Err(UNAVAILABLE.to_owned())
    }
    async fn components(&self, _ctx: &AppContext) -> Vec<ComponentReport> {
        Vec::new()
    }
    async fn advisories(
        &self,
        _ctx: &AppContext,
        _components: &[(String, String)],
    ) -> Vec<AdvisoryCheck> {
        Vec::new()
    }
    async fn guest_config_xml(&self, _ctx: &AppContext) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
    fn snapshot_target(&self, _ctx: &AppContext) -> Option<SnapshotTarget> {
        None
    }
    fn secret_store(&self, _ctx: &AppContext) -> Result<Option<SecretStore>, String> {
        Ok(None)
    }
    fn secret_store_file(&self, _ctx: &AppContext) -> Option<PathBuf> {
        None
    }
    fn import_secrets(&self, _ctx: &AppContext, _entries: SecretMap) -> Result<usize, String> {
        Err(UNAVAILABLE.to_owned())
    }
    fn inspection_ca(&self, _ctx: &AppContext) -> Result<Option<InspectionCa>, String> {
        Ok(None)
    }
    fn ca_install_supported(&self) -> bool {
        false
    }
    fn install_ca(&self, _ctx: &AppContext, _cert: &[u8], _key: &[u8]) -> Result<(), String> {
        Err(UNAVAILABLE.to_owned())
    }
    async fn diagnostic_logs(&self, _ctx: &AppContext) -> Vec<BundleFile> {
        Vec::new()
    }
    async fn console_tail(&self, _ctx: &AppContext) -> Option<String> {
        None
    }
}

/// Mutable script of the [`FakeBackend`].
#[derive(Debug, Default)]
pub struct FakeScript {
    /// Ubuntu release (`None`: unavailable).
    pub ubuntu: Option<UbuntuRelease>,
    /// Qualification matrix.
    pub matrix: Vec<QualificationRecord>,
    /// Running qualified record.
    pub running: Option<QualificationRecord>,
    /// Firmware status answers (the last one repeats).
    pub firmware: VecDeque<Result<FirmwareStatus, String>>,
    /// Firmware update results (`Ok` with no queued answer).
    pub firmware_updates: VecDeque<Result<String, String>>,
    /// Major versions requested from `firmware_update`.
    pub firmware_calls: Vec<Option<String>>,
    /// Guest bundle install result.
    pub bundle_install: Option<Result<(), String>>,
    /// Guest versions.
    pub guest: Option<GuestVersions>,
    /// Component reports.
    pub components: Vec<ComponentReport>,
    /// Advisory checks.
    pub advisories: Vec<AdvisoryCheck>,
    /// Guest `config.xml`.
    pub config_xml: Option<Vec<u8>>,
    /// Error of the guest `config.xml` export (wins over `config_xml`).
    pub config_xml_error: Option<String>,
    /// Snapshot target.
    pub snapshot: Option<SnapshotTarget>,
    /// Secret store file (created with the master key on first use).
    pub secrets_path: Option<PathBuf>,
    /// Error returned when the secret store is opened.
    pub secret_store_error: Option<String>,
    /// Inspection CA.
    pub ca: Option<InspectionCa>,
    /// CAs installed by restores.
    pub installed_cas: Vec<Vec<u8>>,
    /// The backend cannot install a restored CA.
    pub ca_install_unsupported: bool,
    /// Error returned by `install_ca`.
    pub install_ca_error: Option<String>,
    /// Diagnostic logs.
    pub logs: Vec<BundleFile>,
    /// Console tail.
    pub console: Option<String>,
}

/// Scriptable backend for tests.
pub struct FakeBackend {
    /// Command runner (apt, virsh, qemu-img).
    pub runner: Arc<FakeCommandRunner>,
    /// Script.
    pub script: Mutex<FakeScript>,
    master: MasterKey,
}

impl std::fmt::Debug for FakeBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeBackend").finish_non_exhaustive()
    }
}

impl Default for FakeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeBackend {
    /// An empty fake (every source unavailable until scripted).
    pub fn new() -> Self {
        FakeBackend {
            runner: Arc::new(FakeCommandRunner::new()),
            script: Mutex::new(FakeScript::default()),
            master: MasterKey::generate(),
        }
    }

    /// Opens (or creates) the fake secret store.
    fn open_store(&self) -> Result<Option<SecretStore>, String> {
        let (path, error) = {
            let s = self.script.lock();
            (s.secrets_path.clone(), s.secret_store_error.clone())
        };
        if let Some(e) = error {
            return Err(e);
        }
        let Some(path) = path else {
            return Ok(None);
        };
        let r = if path.exists() {
            SecretStore::open(&path, &self.master)
        } else {
            SecretStore::create(&path, &self.master)
        };
        r.map(Some).map_err(|e| e.to_string())
    }

    /// Stores a secret in the fake secret store.
    pub fn put_secret(&self, id: &str, value: &str) -> Result<(), String> {
        self.put_secret_bytes(id, value.as_bytes())
    }

    /// Stores a binary secret in the fake secret store.
    pub fn put_secret_bytes(&self, id: &str, value: &[u8]) -> Result<(), String> {
        let mut store = self
            .open_store()?
            .ok_or_else(|| "no secret store path scripted".to_owned())?;
        store.put(id, value).map_err(|e| e.to_string())
    }

    /// Reads a secret from the fake secret store.
    pub fn secret(&self, id: &str) -> Option<Vec<u8>> {
        self.open_store()
            .ok()
            .flatten()
            .and_then(|s| s.get(id).map(<[u8]>::to_vec))
    }
}

#[async_trait]
impl MaintenanceBackend for FakeBackend {
    fn runner(&self) -> Arc<dyn CommandRunner> {
        self.runner.clone()
    }
    fn ubuntu_release(&self) -> Result<UbuntuRelease, String> {
        self.script
            .lock()
            .ubuntu
            .clone()
            .ok_or_else(|| "os-release unavailable".to_owned())
    }
    fn qualification(
        &self,
        _ctx: &AppContext,
    ) -> (Vec<QualificationRecord>, Option<QualificationRecord>) {
        let s = self.script.lock();
        (s.matrix.clone(), s.running.clone())
    }
    async fn firmware_status(&self, _ctx: &AppContext) -> Result<FirmwareStatus, String> {
        let mut s = self.script.lock();
        match s.firmware.len() {
            0 => Err("guest API unavailable".to_owned()),
            1 => s.firmware.front().cloned().unwrap_or(Err(String::new())),
            _ => s.firmware.pop_front().unwrap_or(Err(String::new())),
        }
    }
    async fn firmware_update(
        &self,
        _ctx: &AppContext,
        major: Option<String>,
    ) -> Result<String, String> {
        let mut s = self.script.lock();
        s.firmware_calls.push(major);
        s.firmware_updates
            .pop_front()
            .unwrap_or_else(|| Ok("updated".to_owned()))
    }
    async fn install_guest_bundle(&self, _ctx: &AppContext) -> Result<(), String> {
        self.script.lock().bundle_install.clone().unwrap_or(Ok(()))
    }
    async fn guest_versions(&self, _ctx: &AppContext) -> Result<GuestVersions, String> {
        self.script
            .lock()
            .guest
            .clone()
            .ok_or_else(|| "guest agent unavailable".to_owned())
    }
    async fn components(&self, _ctx: &AppContext) -> Vec<ComponentReport> {
        self.script.lock().components.clone()
    }
    async fn advisories(
        &self,
        _ctx: &AppContext,
        _components: &[(String, String)],
    ) -> Vec<AdvisoryCheck> {
        self.script.lock().advisories.clone()
    }
    async fn guest_config_xml(&self, _ctx: &AppContext) -> Result<Option<Vec<u8>>, String> {
        let s = self.script.lock();
        match &s.config_xml_error {
            Some(e) => Err(e.clone()),
            None => Ok(s.config_xml.clone()),
        }
    }
    fn snapshot_target(&self, _ctx: &AppContext) -> Option<SnapshotTarget> {
        self.script.lock().snapshot.clone()
    }
    fn secret_store(&self, _ctx: &AppContext) -> Result<Option<SecretStore>, String> {
        self.open_store()
    }
    fn secret_store_file(&self, _ctx: &AppContext) -> Option<PathBuf> {
        self.script.lock().secrets_path.clone()
    }
    fn import_secrets(&self, _ctx: &AppContext, entries: SecretMap) -> Result<usize, String> {
        let mut store = self
            .open_store()?
            .ok_or_else(|| "no secret store".to_owned())?;
        store
            .import(entries, true)
            .map(|ids| ids.len())
            .map_err(|e| e.to_string())
    }
    fn inspection_ca(&self, _ctx: &AppContext) -> Result<Option<InspectionCa>, String> {
        Ok(self.script.lock().ca.clone())
    }
    fn ca_install_supported(&self) -> bool {
        !self.script.lock().ca_install_unsupported
    }
    fn install_ca(&self, _ctx: &AppContext, cert: &[u8], key: &[u8]) -> Result<(), String> {
        let mut s = self.script.lock();
        if let Some(e) = s.install_ca_error.clone() {
            return Err(e);
        }
        s.installed_cas.push(cert.to_vec());
        s.ca = Some(InspectionCa {
            cert_pem: cert.to_vec(),
            key_pem: Some(Secret::new(key.to_vec())),
        });
        Ok(())
    }
    async fn diagnostic_logs(&self, _ctx: &AppContext) -> Vec<BundleFile> {
        self.script.lock().logs.clone()
    }
    async fn console_tail(&self, _ctx: &AppContext) -> Option<String> {
        self.script.lock().console.clone()
    }
}
