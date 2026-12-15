//! Requirements: UPD-001, DAT-004, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4221cff6-e362-4f08-9273-9d80e3b4ad82
//!
//! Test support for the maintenance area (used by the unit tests and the
//! `tests/maintenance_*.rs` integration tests): sample apt output, firmware
//! status and qualification records, a test CA certificate and a
//! [`FakeBackend`] scripted as a healthy installation.

use super::backend::{
    AdvisoryCheck, ComponentReport, ComponentVersions, FakeBackend, GuestVersions,
};
use crate::app::AppContext;
use std::path::Path;
use std::sync::Arc;
use vop_domain::ids::OperationId;
use vop_domain::operation::Operation;
use vop_domain::versions::{AdvisorySource, QualificationRecord, QualificationStatus};
use vop_maintenance::updates::UpdateKind;
use vop_maintenance::updates::apt::UbuntuRelease;
use vop_maintenance::updates::discovery::{apt_list_command, apt_simulate_command};
use vop_maintenance::updates::opnsense::{FirmwareState, FirmwareStatus};

/// `apt list --upgradable` with one security update (openssl).
pub const APT_LIST: &str = "Listing... Done\n\
openssl/resolute-security 3.5.3-1ubuntu1.2 amd64 [upgradable from: 3.5.3-1ubuntu1.1]\n";
/// `apt list --upgradable` after the update.
pub const APT_LIST_EMPTY: &str = "Listing... Done\n";
/// `apt-get -s upgrade` matching [`APT_LIST`].
pub const APT_SIM: &str = "Reading package lists... Done\n\
Calculating upgrade... Done\n\
The following packages will be upgraded:\n  openssl\n\
1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n\
Inst openssl [3.5.3-1ubuntu1.1] (3.5.3-1ubuntu1.2 Ubuntu:26.04/resolute-security [amd64])\n\
Conf openssl (3.5.3-1ubuntu1.2 Ubuntu:26.04/resolute-security [amd64])\n";

/// Ubuntu 26.04 ("resolute").
pub fn release() -> UbuntuRelease {
    UbuntuRelease::from_fields("ubuntu", Some("resolute"), Some("26.04"))
        .unwrap_or_else(|e| panic!("test release: {e}"))
}

/// A firmware status: `target` offered (state `update`) or none.
pub fn firmware(installed: &str, target: Option<&str>) -> FirmwareStatus {
    FirmwareStatus {
        state: if target.is_some() {
            FirmwareState::Update
        } else {
            FirmwareState::None
        },
        product_version: Some(installed.to_owned()),
        product_latest: target.map(str::to_owned),
        os_version: Some("FreeBSD 15.0-RELEASE-p2".to_owned()),
        needs_reboot: target.is_some(),
        major_upgrade: None,
        major_needs_reboot: false,
        download_size: None,
        last_check: None,
        message: None,
        repository_ok: true,
        packages: Vec::new(),
    }
}

/// A qualification record for OPNsense `opn`.
pub fn record(opn: &str, status: QualificationStatus) -> QualificationRecord {
    QualificationRecord {
        opnsense: opn.to_owned(),
        freebsd: "15.0".to_owned(),
        squid: "7.1".to_owned(),
        suricata: "8.0".to_owned(),
        clamav: "1.5".to_owned(),
        c_icap: "0.6".to_owned(),
        guest_bundle: "0.1.0".to_owned(),
        status,
    }
}

/// A PEM "certificate" whose DER is `seed` (fingerprints only).
pub fn ca_pem(seed: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(seed);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n").into_bytes()
}

impl FakeBackend {
    /// Queues one answer for each apt discovery command.
    pub fn queue_apt(&self, list: &str, sim: &str) {
        let l = apt_list_command().argv();
        let s = apt_simulate_command(false).argv();
        self.runner
            .answer(&l.iter().map(String::as_str).collect::<Vec<_>>(), list);
        self.runner
            .answer(&s.iter().map(String::as_str).collect::<Vec<_>>(), sim);
    }

    /// A backend scripted as a healthy, qualified installation running
    /// OPNsense 26.7.2 with no firmware update, one Ubuntu update queued
    /// for one check, clean advisory sources and a secret store in `dir`.
    pub fn healthy(dir: &Path) -> Arc<Self> {
        let b = FakeBackend::new();
        b.queue_apt(APT_LIST, APT_SIM);
        {
            let mut s = b.script.lock();
            s.ubuntu = Some(release());
            s.matrix = vec![record("26.7.2", QualificationStatus::Qualified)];
            s.running = Some(record("26.7.2", QualificationStatus::Qualified));
            s.firmware.push_back(Ok(firmware("26.7.2", None)));
            s.guest = Some(GuestVersions {
                opnsense: Some("26.7.2".to_owned()),
                freebsd: Some("15.0".to_owned()),
                bundle: Some("0.1.0".to_owned()),
            });
            s.components = vec![ComponentReport {
                kind: UpdateKind::GuestBundle,
                result: Ok(ComponentVersions {
                    installed: Some("0.1.0".to_owned()),
                    available: None,
                    compatible: Some(true),
                }),
            }];
            let comps: Vec<(String, String)> = vop_maintenance::versions::MATRIX_COMPONENTS
                .iter()
                .filter_map(|c| {
                    let r = record("26.7.2", QualificationStatus::Qualified);
                    vop_maintenance::versions::matrix_field(&r, c)
                        .map(|v| ((*c).to_owned(), v.to_owned()))
                })
                .collect();
            s.advisories = vec![AdvisoryCheck {
                source: AdvisorySource::Vuxml,
                components: comps,
                outcome: Ok(Vec::new()),
            }];
            s.secrets_path = Some(dir.join("secrets.enc"));
            s.ca = Some(super::backend::InspectionCa {
                cert_pem: ca_pem(b"inspection CA one"),
                key_pem: Some(vop_domain::Secret::new(b"CA KEY ONE".to_vec())),
            });
        }
        Arc::new(b)
    }
}

/// Waits for operation `id` to finish (panics after 30 s).
pub async fn wait_op(ctx: &AppContext, id: OperationId) -> Operation {
    match tokio::time::timeout(std::time::Duration::from_secs(30), ctx.ops.wait(id)).await {
        Ok(Some(op)) => op,
        Ok(None) => panic!("operation {id} unknown"),
        Err(_) => panic!("operation {id} did not finish"),
    }
}
