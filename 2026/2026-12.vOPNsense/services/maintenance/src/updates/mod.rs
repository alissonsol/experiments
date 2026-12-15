//! Requirements: UPD-001, UPD-002, UPD-003, UPD-004, PRE-002, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42080b1a-5018-4e30-ae62-9f8cd068372d
//! Update discovery model, classification (disruptive or not, expected
//! interruption), approval requirements and validation of an operator's
//! apply request into an [`ApplyPlan`].
//!
//! * IDS rules and antivirus signatures are automatic (UPD-002).
//! * Ubuntu packages, OPNsense firmware/plugins, the guest bundle and
//!   vOPNsense releases need approval; disruptive items need the typed
//!   confirmation [`DISRUPTIVE_CONFIRMATION`].
//! * Incompatible candidates are rejected, never substituted (UPD-003).
//! * Disruptive plans require a pre-update backup; guest firmware plans
//!   also a guest `config.xml` backup and a system-disk snapshot (UPD-004).
//! * Release upgrades are rejected by [`apt::check_simulation_release`].

pub mod apt;
pub mod discovery;
pub mod opnsense;
pub mod pkg_audit;
pub mod schedule;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{ApplyUpdates, UpdateItem};
use vop_contracts::privileged::{AptMode, PrivOp};
use vop_domain::UtcTimestamp;
use vop_domain::versions::{CheckStatus, QualificationRecord, VersionInventoryEntry};

use crate::versions::{CompatPolicy, Observation, inventory_entry};
use apt::UpgradablePackage;
use opnsense::{FirmwareState, FirmwareStatus};

/// Typed confirmation required to apply disruptive items (CFG-002).
pub const DISRUPTIVE_CONFIRMATION: &str = "APPLY DISRUPTIVE UPDATES";

/// Kind of update item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateKind {
    /// Ubuntu package (`ubuntu:<name>`).
    UbuntuPackage,
    /// OPNsense firmware within the series (`opnsense:firmware`).
    OpnsenseFirmware,
    /// OPNsense major upgrade (`opnsense:major`).
    OpnsenseMajorUpgrade,
    /// IDS rule set (`ids:rules`).
    IdsRules,
    /// ClamAV signatures (`av:signatures`).
    AvSignatures,
    /// vOPNsense guest bundle (`guest:bundle`).
    GuestBundle,
    /// vOPNsense release (`vopnsense:release`).
    VopnsenseRelease,
}

impl UpdateKind {
    /// Kind of an item ID.
    pub fn of_id(id: &str) -> Option<Self> {
        Some(match id {
            "opnsense:firmware" => Self::OpnsenseFirmware,
            "opnsense:major" => Self::OpnsenseMajorUpgrade,
            "ids:rules" => Self::IdsRules,
            "av:signatures" => Self::AvSignatures,
            "guest:bundle" => Self::GuestBundle,
            "vopnsense:release" => Self::VopnsenseRelease,
            _ => {
                let name = id.strip_prefix("ubuntu:")?;
                vop_contracts::privileged::validate_package_name(name).ok()?;
                Self::UbuntuPackage
            }
        })
    }
}

/// Approval needed before applying an item (UPD-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRequirement {
    /// Applied automatically (rules, signatures).
    Automatic,
    /// Operator approval.
    Approval,
    /// Operator approval plus typed confirmation (disruptive).
    TypedConfirmation,
}

/// Disruption classification of an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Classification {
    /// Kind.
    pub kind: UpdateKind,
    /// Interrupts forwarding or reduces protection.
    pub disruptive: bool,
    /// Expected interruption in seconds.
    pub expected_interruption_secs: Option<u32>,
    /// Virtualization component (flagged on the Updates page, design 22).
    pub virtualization: bool,
    /// Short explanation.
    pub reason: String,
    /// Approval requirement.
    pub approval: ApprovalRequirement,
}

impl Classification {
    fn new(
        kind: UpdateKind,
        disruptive: bool,
        secs: Option<u32>,
        virtualization: bool,
        reason: &str,
    ) -> Self {
        let approval = match kind {
            UpdateKind::IdsRules | UpdateKind::AvSignatures => ApprovalRequirement::Automatic,
            _ if disruptive => ApprovalRequirement::TypedConfirmation,
            _ => ApprovalRequirement::Approval,
        };
        Self {
            kind,
            disruptive,
            expected_interruption_secs: secs,
            virtualization,
            reason: reason.to_owned(),
            approval,
        }
    }
}

/// Expected host reboot time.
pub const HOST_REBOOT_SECS: u32 = 180;
/// Expected VM restart time.
pub const VM_RESTART_SECS: u32 = 90;
/// Expected guest reboot after a firmware update.
pub const GUEST_REBOOT_SECS: u32 = 120;
/// Expected interruption of a guest service restart.
pub const SERVICE_RESTART_SECS: u32 = 20;

fn matches_any(name: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == *p,
    })
}

const REBOOT_PACKAGES: [&str; 8] = [
    "linux-image-*",
    "linux-modules-*",
    "linux-generic*",
    "linux-firmware",
    "linux-signed-*",
    "libc6",
    "systemd",
    "intel-microcode",
];
const VIRT_PACKAGES: [&str; 7] = [
    "qemu-*",
    "libvirt*",
    "ovmf",
    "seabios",
    "ipxe-qemu*",
    "virtinst",
    "amd64-microcode",
];

/// Classifies an Ubuntu package update.
pub fn classify_ubuntu_package(name: &str) -> Classification {
    let k = UpdateKind::UbuntuPackage;
    if matches_any(name, &REBOOT_PACKAGES) {
        Classification::new(
            k,
            true,
            Some(HOST_REBOOT_SECS),
            false,
            "host reboot needed to take effect",
        )
    } else if matches_any(name, &VIRT_PACKAGES) {
        let reboot = name == "amd64-microcode";
        Classification::new(
            k,
            true,
            Some(if reboot {
                HOST_REBOOT_SECS
            } else {
                VM_RESTART_SECS
            }),
            !reboot,
            if reboot {
                "host reboot needed to take effect"
            } else {
                "virtualization component: VM restart needed to take effect"
            },
        )
    } else {
        Classification::new(k, false, None, false, "no interruption expected")
    }
}

/// Guest packages whose update restarts a required service.
const GUEST_SERVICE_PACKAGES: [&str; 8] = [
    "squid",
    "suricata",
    "c-icap",
    "clamav",
    "os-squid",
    "os-c-icap",
    "os-clamav",
    "opnsense",
];

/// Classifies the pending OPNsense firmware update.
pub fn classify_firmware(status: &FirmwareStatus) -> Classification {
    let k = UpdateKind::OpnsenseFirmware;
    if status.needs_reboot {
        Classification::new(
            k,
            true,
            Some(GUEST_REBOOT_SECS),
            false,
            "guest reboot: forwarding stops during the reboot",
        )
    } else if status
        .packages
        .iter()
        .any(|p| matches_any(&p.name, &GUEST_SERVICE_PACKAGES))
    {
        Classification::new(
            k,
            true,
            Some(SERVICE_RESTART_SECS),
            false,
            "required guest services restart",
        )
    } else {
        Classification::new(
            k,
            false,
            None,
            false,
            "library updates only, no service restart",
        )
    }
}

/// Classification of the other kinds.
pub fn classify_kind(kind: UpdateKind) -> Classification {
    match kind {
        UpdateKind::UbuntuPackage => classify_ubuntu_package(""),
        UpdateKind::OpnsenseFirmware => Classification::new(
            kind,
            true,
            Some(GUEST_REBOOT_SECS),
            false,
            "guest firmware update",
        ),
        UpdateKind::OpnsenseMajorUpgrade => Classification::new(
            kind,
            true,
            Some(GUEST_REBOOT_SECS * 2),
            false,
            "major OPNsense upgrade: guest reboot, qualification required",
        ),
        UpdateKind::IdsRules => Classification::new(
            kind,
            false,
            None,
            false,
            "rules reload without interruption; new rules alert only",
        ),
        UpdateKind::AvSignatures => Classification::new(
            kind,
            false,
            None,
            false,
            "signature reload without interruption",
        ),
        UpdateKind::GuestBundle => Classification::new(
            kind,
            true,
            Some(SERVICE_RESTART_SECS),
            false,
            "vop-guestd and vop-icapd restart: inspection pauses",
        ),
        UpdateKind::VopnsenseRelease => Classification::new(
            kind,
            false,
            None,
            false,
            "controller restart; forwarding unaffected",
        ),
    }
}

fn item(id: String, entry: VersionInventoryEntry, c: &Classification) -> UpdateItem {
    UpdateItem {
        id,
        entry,
        disruptive: c.disruptive,
        expected_interruption_secs: c.expected_interruption_secs,
        requires_approval: c.approval != ApprovalRequirement::Automatic,
    }
}

/// Update items for the Ubuntu packages offered by `apt list --upgradable`.
/// All are offered (PRE-002); phased packages deferred by apt are left
/// out unless `include_phased`.
pub fn ubuntu_items(
    pkgs: &[UpgradablePackage],
    phased_deferred: &[String],
    include_phased: bool,
    now: UtcTimestamp,
) -> Vec<UpdateItem> {
    pkgs.iter()
        .filter(|p| include_phased || !phased_deferred.contains(&p.name))
        .map(|p| {
            let c = classify_ubuntu_package(&p.name);
            let obs = Observation {
                component: format!("ubuntu:{}", p.name),
                installed: Some(p.installed.clone()),
                available: Some(p.candidate.clone()),
                source: "apt".to_owned(),
                policy: CompatPolicy::WithinRelease,
                matrix_component: None,
            };
            item(
                format!("ubuntu:{}", p.name),
                inventory_entry(&obs, &[], None, now),
                &c,
            )
        })
        .collect()
}

/// Update items for the OPNsense firmware status: the in-series update
/// (checked against the matrix) and, separately, any major upgrade (only
/// compatible once a matrix record lists it).
pub fn firmware_items(
    status: &FirmwareStatus,
    matrix: &[QualificationRecord],
    running: Option<&QualificationRecord>,
    now: UtcTimestamp,
) -> Vec<UpdateItem> {
    let mut out = Vec::new();
    if status.state == FirmwareState::Update
        && let Some(target) = status.target_version()
    {
        let obs = Observation {
            component: "opnsense".to_owned(),
            installed: status.product_version.clone(),
            available: Some(target.to_owned()),
            source: "opnsense-firmware".to_owned(),
            policy: CompatPolicy::Matrix,
            matrix_component: None,
        };
        let mut entry = inventory_entry(&obs, matrix, running, now);
        if status.has_downgrades() {
            // A downgrade is never applied silently (UPD-003).
            entry.compatible = Some(false);
        }
        out.push(item(
            "opnsense:firmware".to_owned(),
            entry,
            &classify_firmware(status),
        ));
    }
    if let Some(major) = &status.major_upgrade {
        let obs = Observation {
            component: "opnsense".to_owned(),
            installed: status.product_version.clone(),
            available: Some(major.clone()),
            source: "opnsense-firmware".to_owned(),
            policy: CompatPolicy::Matrix,
            matrix_component: None,
        };
        let entry = inventory_entry(&obs, matrix, running, now);
        out.push(item(
            "opnsense:major".to_owned(),
            entry,
            &classify_kind(UpdateKind::OpnsenseMajorUpgrade),
        ));
    }
    out
}

/// An item for a non-package component (rules, signatures, guest
/// bundle, release). `compatible` is the caller's compatibility verdict.
pub fn component_item(
    kind: UpdateKind,
    installed: Option<String>,
    available: Option<String>,
    compatible: Option<bool>,
    now: UtcTimestamp,
) -> Option<UpdateItem> {
    let (id, component) = match kind {
        UpdateKind::IdsRules => ("ids:rules", "ids-rules"),
        UpdateKind::AvSignatures => ("av:signatures", "clamav-signatures"),
        UpdateKind::GuestBundle => ("guest:bundle", "guest_bundle"),
        UpdateKind::VopnsenseRelease => ("vopnsense:release", "vopnsense"),
        UpdateKind::UbuntuPackage
        | UpdateKind::OpnsenseFirmware
        | UpdateKind::OpnsenseMajorUpgrade => {
            return None;
        }
    };
    let entry = VersionInventoryEntry {
        component: component.to_owned(),
        installed,
        available,
        compatible,
        qualified: false,
        checked_at: now,
        source: id.to_owned(),
        status: CheckStatus::Ok,
    };
    Some(item(id.to_owned(), entry, &classify_kind(kind)))
}

/// Why an apply request was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// Nothing selected.
    #[error("no update items selected")]
    Empty,
    /// Unknown or no longer offered item.
    #[error("update item {0} is not offered")]
    UnknownItem(String),
    /// Item is automatic and cannot be applied by request.
    #[error("update item {0} is applied automatically")]
    Automatic(String),
    /// Incompatible candidate (UPD-003).
    #[error(
        "update item {0} is incompatible with the qualification matrix; the current combination is kept"
    )]
    Incompatible(String),
    /// A disruptive item needs the typed confirmation.
    #[error("disruptive items need the typed confirmation")]
    ConfirmationRequired,
}

/// Facts from the Ubuntu discovery that the apply plan must honour
/// ([`discovery::UbuntuDiscovery::offer`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UbuntuOffer {
    /// Phased updates were included when the items were offered.
    pub include_phased: bool,
    /// Packages `apt-get upgrade` keeps back (simulation `kept back`).
    pub kept_back: Vec<String>,
}

/// The validated plan the controller executes under one approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyPlan {
    /// Selected item IDs (sorted).
    pub items: Vec<String>,
    /// Ubuntu packages to upgrade.
    pub ubuntu_packages: Vec<String>,
    /// All offered Ubuntu packages are selected and none is kept back, so
    /// `apt-get upgrade` applies exactly the selection.
    pub ubuntu_all: bool,
    /// Phased updates are included (same choice as the offer).
    pub ubuntu_include_phased: bool,
    /// Selected packages that `apt-get upgrade` would keep back; they are
    /// installed explicitly by name.
    pub ubuntu_kept_back: Vec<String>,
    /// Apply the OPNsense in-series firmware update.
    pub opnsense_firmware: bool,
    /// Apply this OPNsense major upgrade.
    pub opnsense_major: Option<String>,
    /// Install the guest bundle.
    pub guest_bundle: bool,
    /// Install the vOPNsense release.
    pub vopnsense_release: bool,
    /// Any disruptive item.
    pub disruptive: bool,
    /// Sum of expected interruptions (upper bound).
    pub expected_interruption_secs: u32,
    /// Take an automatic backup first (UPD-004).
    pub backup_first: bool,
    /// Back up guest `config.xml` and snapshot the system disk first.
    pub guest_snapshot_first: bool,
}

impl ApplyPlan {
    /// Privileged host operations for the Ubuntu part. The pre-flight
    /// `apt-get -s upgrade` must have passed
    /// [`apt::check_simulation_release`] before these are submitted.
    ///
    /// `apt-get upgrade` (with the offer's phasing choice) is used only
    /// when it installs exactly the selection; otherwise, in particular
    /// when a selected package is kept back, the selected names are
    /// installed explicitly (the helper admits currently upgradable names).
    /// After execution, check the result with [`verify_ubuntu_applied`].
    pub fn host_ops(&self) -> Vec<PrivOp> {
        if self.ubuntu_packages.is_empty() {
            Vec::new()
        } else if self.ubuntu_all && self.ubuntu_kept_back.is_empty() {
            vec![PrivOp::AptUpgrade {
                mode: AptMode::Safe,
                phased: self.ubuntu_include_phased,
            }]
        } else {
            vec![PrivOp::InstallPackages {
                names: self.ubuntu_packages.clone(),
            }]
        }
    }
}

/// Result of the post-apply check of the Ubuntu part (DAT-004).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UbuntuApplyCheck {
    /// Packages no longer at their pre-apply version.
    pub applied: Vec<String>,
    /// Packages still at their pre-apply version (not applied).
    pub not_applied: Vec<String>,
}

impl UbuntuApplyCheck {
    /// True when every planned package was applied; only then may the
    /// operation be recorded as successfully applied.
    pub fn complete(&self) -> bool {
        self.not_applied.is_empty()
    }
}

/// Compares the plan with a fresh `apt list --upgradable` taken after the
/// operation: a planned package still listed with the installed version
/// it had when offered (`offered` items) was not applied.
pub fn verify_ubuntu_applied(
    plan: &ApplyPlan,
    offered: &[UpdateItem],
    after: &[UpgradablePackage],
) -> UbuntuApplyCheck {
    let mut check = UbuntuApplyCheck::default();
    for name in &plan.ubuntu_packages {
        let id = format!("ubuntu:{name}");
        let before = offered
            .iter()
            .find(|i| i.id == id)
            .and_then(|i| i.entry.installed.as_deref());
        let still_old = after
            .iter()
            .any(|p| p.name == *name && before.is_none_or(|b| p.installed == b));
        if still_old {
            check.not_applied.push(name.clone());
        } else {
            check.applied.push(name.clone());
        }
    }
    check
}

/// Validates an apply request against the currently offered items;
/// `ubuntu` carries the discovery facts of the Ubuntu offer.
pub fn validate_apply(
    req: &ApplyUpdates,
    offered: &[UpdateItem],
    ubuntu: &UbuntuOffer,
) -> Result<ApplyPlan, ApplyError> {
    let selected: BTreeSet<&str> = req.items.iter().map(String::as_str).collect();
    if selected.is_empty() {
        return Err(ApplyError::Empty);
    }
    let mut plan = ApplyPlan {
        items: selected.iter().map(|s| (*s).to_owned()).collect(),
        ubuntu_packages: Vec::new(),
        ubuntu_all: false,
        ubuntu_include_phased: ubuntu.include_phased,
        ubuntu_kept_back: Vec::new(),
        opnsense_firmware: false,
        opnsense_major: None,
        guest_bundle: false,
        vopnsense_release: false,
        disruptive: false,
        expected_interruption_secs: 0,
        backup_first: false,
        guest_snapshot_first: false,
    };
    for id in &selected {
        let it = offered
            .iter()
            .find(|i| i.id == *id)
            .ok_or_else(|| ApplyError::UnknownItem((*id).to_owned()))?;
        let kind =
            UpdateKind::of_id(id).ok_or_else(|| ApplyError::UnknownItem((*id).to_owned()))?;
        if !it.requires_approval {
            return Err(ApplyError::Automatic((*id).to_owned()));
        }
        if it.entry.compatible == Some(false) {
            return Err(ApplyError::Incompatible((*id).to_owned()));
        }
        if kind == UpdateKind::OpnsenseMajorUpgrade && it.entry.compatible != Some(true) {
            // A major upgrade must be listed in the matrix first.
            return Err(ApplyError::Incompatible((*id).to_owned()));
        }
        plan.disruptive |= it.disruptive;
        plan.expected_interruption_secs = plan
            .expected_interruption_secs
            .saturating_add(it.expected_interruption_secs.unwrap_or(0));
        match kind {
            UpdateKind::UbuntuPackage => {
                plan.ubuntu_packages
                    .push(id.trim_start_matches("ubuntu:").to_owned());
            }
            UpdateKind::OpnsenseFirmware => plan.opnsense_firmware = true,
            UpdateKind::OpnsenseMajorUpgrade => plan.opnsense_major = it.entry.available.clone(),
            UpdateKind::GuestBundle => plan.guest_bundle = true,
            UpdateKind::VopnsenseRelease => plan.vopnsense_release = true,
            UpdateKind::IdsRules | UpdateKind::AvSignatures => {
                return Err(ApplyError::Automatic((*id).to_owned()));
            }
        }
    }
    if plan.disruptive
        && req.confirmation.as_deref().map(str::trim) != Some(DISRUPTIVE_CONFIRMATION)
    {
        return Err(ApplyError::ConfirmationRequired);
    }
    let offered_ubuntu = offered
        .iter()
        .filter(|i| i.id.starts_with("ubuntu:"))
        .count();
    plan.ubuntu_kept_back = plan
        .ubuntu_packages
        .iter()
        .filter(|n| ubuntu.kept_back.contains(n))
        .cloned()
        .collect();
    plan.ubuntu_all = !plan.ubuntu_packages.is_empty()
        && plan.ubuntu_packages.len() == offered_ubuntu
        && plan.ubuntu_kept_back.is_empty();
    let guest_change = plan.opnsense_firmware || plan.opnsense_major.is_some() || plan.guest_bundle;
    plan.backup_first = plan.disruptive || guest_change || plan.vopnsense_release;
    plan.guest_snapshot_first = plan.opnsense_firmware || plan.opnsense_major.is_some();
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::versions::QualificationStatus;

    fn now() -> UtcTimestamp {
        UtcTimestamp::from_secs(1_800_000_000)
    }

    fn matrix() -> Vec<QualificationRecord> {
        let r = |v: &str, s| QualificationRecord {
            opnsense: v.into(),
            freebsd: "15.0".into(),
            squid: "7.1".into(),
            suricata: "8.0.2".into(),
            clamav: "1.5.1".into(),
            c_icap: "0.6.3".into(),
            guest_bundle: "0.1.0".into(),
            status: s,
        };
        vec![
            r("26.7.1", QualificationStatus::Qualified),
            r("26.7.2", QualificationStatus::FunctionallyVerified),
        ]
    }

    #[test]
    fn ubuntu_classification() {
        let c = classify_ubuntu_package("linux-image-7.0.0-48-generic");
        assert!(c.disruptive);
        assert_eq!(c.expected_interruption_secs, Some(HOST_REBOOT_SECS));
        assert_eq!(c.approval, ApprovalRequirement::TypedConfirmation);
        let c = classify_ubuntu_package("qemu-system-x86");
        assert!(c.disruptive && c.virtualization);
        assert_eq!(c.expected_interruption_secs, Some(VM_RESTART_SECS));
        let c = classify_ubuntu_package("amd64-microcode");
        assert!(c.disruptive && !c.virtualization);
        let c = classify_ubuntu_package("tzdata");
        assert!(!c.disruptive);
        assert_eq!(c.approval, ApprovalRequirement::Approval);
        assert!(classify_ubuntu_package("libc6").disruptive);
        assert!(!classify_ubuntu_package("libc6-dev").disruptive);
    }

    #[test]
    fn kinds_and_ids() {
        for (id, k) in [
            ("ubuntu:openssl", UpdateKind::UbuntuPackage),
            ("opnsense:firmware", UpdateKind::OpnsenseFirmware),
            ("opnsense:major", UpdateKind::OpnsenseMajorUpgrade),
            ("ids:rules", UpdateKind::IdsRules),
            ("av:signatures", UpdateKind::AvSignatures),
            ("guest:bundle", UpdateKind::GuestBundle),
            ("vopnsense:release", UpdateKind::VopnsenseRelease),
        ] {
            assert_eq!(UpdateKind::of_id(id), Some(k));
            let c = classify_kind(k);
            assert_eq!(c.kind, k);
        }
        assert_eq!(UpdateKind::of_id("ubuntu:-bad;rm"), None);
        assert_eq!(UpdateKind::of_id("x"), None);
        assert_eq!(
            classify_kind(UpdateKind::IdsRules).approval,
            ApprovalRequirement::Automatic
        );
        assert_eq!(
            classify_kind(UpdateKind::AvSignatures).approval,
            ApprovalRequirement::Automatic
        );
        assert_eq!(
            classify_kind(UpdateKind::VopnsenseRelease).approval,
            ApprovalRequirement::Approval
        );
        assert_eq!(
            classify_kind(UpdateKind::GuestBundle).approval,
            ApprovalRequirement::TypedConfirmation
        );
    }

    fn offered() -> Vec<UpdateItem> {
        let pkgs =
            apt::parse_apt_list_upgradable(include_str!("../testdata/apt_list_upgradable.txt"))
                .unwrap();
        let mut items = ubuntu_items(&pkgs, &["tzdata".to_owned()], false, now());
        assert!(!items.iter().any(|i| i.id == "ubuntu:tzdata"));
        let fw = opnsense::parse_firmware_status(include_str!(
            "../testdata/opnsense_firmware_status.json"
        ))
        .unwrap();
        let m = matrix();
        items.extend(firmware_items(&fw, &m, Some(&m[0]), now()));
        items.extend(component_item(
            UpdateKind::IdsRules,
            Some("r1".into()),
            Some("r2".into()),
            None,
            now(),
        ));
        items.extend(component_item(
            UpdateKind::AvSignatures,
            Some("27000".into()),
            Some("27001".into()),
            None,
            now(),
        ));
        items.extend(component_item(
            UpdateKind::GuestBundle,
            Some("0.1.0".into()),
            Some("0.1.1".into()),
            Some(true),
            now(),
        ));
        items.extend(component_item(
            UpdateKind::VopnsenseRelease,
            Some("0.1.0".into()),
            Some("0.2.0".into()),
            Some(false),
            now(),
        ));
        assert!(component_item(UpdateKind::UbuntuPackage, None, None, None, now()).is_none());
        items
    }

    #[test]
    fn items_from_discovery() {
        let items = offered();
        let fw = items.iter().find(|i| i.id == "opnsense:firmware").unwrap();
        assert!(fw.disruptive && fw.requires_approval);
        assert_eq!(fw.expected_interruption_secs, Some(GUEST_REBOOT_SECS));
        assert_eq!(fw.entry.compatible, Some(true));
        assert!(fw.entry.qualified);
        let rules = items.iter().find(|i| i.id == "ids:rules").unwrap();
        assert!(!rules.requires_approval && !rules.disruptive);
        let tz = ubuntu_items(
            &apt::parse_apt_list_upgradable(include_str!("../testdata/apt_list_upgradable.txt"))
                .unwrap(),
            &["tzdata".to_owned()],
            true,
            now(),
        );
        assert!(tz.iter().any(|i| i.id == "ubuntu:tzdata"));
    }

    #[test]
    fn firmware_classification_variants() {
        let mut fw = opnsense::parse_firmware_status(include_str!(
            "../testdata/opnsense_firmware_status.json"
        ))
        .unwrap();
        fw.needs_reboot = false;
        let c = classify_firmware(&fw);
        assert_eq!(c.expected_interruption_secs, Some(SERVICE_RESTART_SECS));
        fw.packages.retain(|p| p.name == "curl");
        assert!(!classify_firmware(&fw).disruptive);
        fw.packages.push(opnsense::FirmwarePackage {
            name: "curl".into(),
            action: opnsense::PackageAction::Downgrade,
            current: Some("2".into()),
            new: Some("1".into()),
        });
        let items = firmware_items(&fw, &matrix(), None, now());
        assert_eq!(items[0].entry.compatible, Some(false));
        let major = opnsense::parse_firmware_status(include_str!(
            "../testdata/opnsense_firmware_status_major.json"
        ))
        .unwrap();
        let items = firmware_items(&major, &matrix(), None, now());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "opnsense:major");
        assert_eq!(items[0].entry.compatible, Some(false));
    }

    #[test]
    fn apply_validation() {
        let items = offered();
        let req = |ids: &[&str], conf: Option<&str>| ApplyUpdates {
            items: ids.iter().map(|s| (*s).to_owned()).collect(),
            confirmation: conf.map(Into::into),
        };
        // No kept-back packages in this offer.
        let u = UbuntuOffer::default();
        assert_eq!(
            validate_apply(&req(&[], None), &items, &u),
            Err(ApplyError::Empty)
        );
        assert_eq!(
            validate_apply(&req(&["ubuntu:nope"], None), &items, &u),
            Err(ApplyError::UnknownItem("ubuntu:nope".into()))
        );
        assert_eq!(
            validate_apply(&req(&["ids:rules"], None), &items, &u),
            Err(ApplyError::Automatic("ids:rules".into()))
        );
        assert_eq!(
            validate_apply(&req(&["vopnsense:release"], None), &items, &u),
            Err(ApplyError::Incompatible("vopnsense:release".into()))
        );
        assert_eq!(
            validate_apply(&req(&["ubuntu:libvirt0"], None), &items, &u),
            Err(ApplyError::ConfirmationRequired)
        );
        assert_eq!(
            validate_apply(&req(&["ubuntu:libvirt0"], Some("yes")), &items, &u),
            Err(ApplyError::ConfirmationRequired)
        );

        let p = validate_apply(&req(&["ubuntu:openssl"], None), &items, &u).unwrap();
        assert!(!p.disruptive && !p.ubuntu_all && !p.backup_first);
        assert_eq!(
            p.host_ops(),
            vec![PrivOp::InstallPackages {
                names: vec!["openssl".into()]
            }]
        );

        let ubuntu: Vec<&str> = items
            .iter()
            .filter(|i| i.id.starts_with("ubuntu:"))
            .map(|i| i.id.as_str())
            .collect();
        let p = validate_apply(&req(&ubuntu, Some(DISRUPTIVE_CONFIRMATION)), &items, &u).unwrap();
        assert!(p.ubuntu_all && p.disruptive && p.backup_first && !p.guest_snapshot_first);
        assert_eq!(
            p.host_ops(),
            vec![PrivOp::AptUpgrade {
                mode: AptMode::Safe,
                phased: false
            }]
        );
        let phased = UbuntuOffer {
            include_phased: true,
            kept_back: vec![],
        };
        let p = validate_apply(
            &req(&ubuntu, Some(DISRUPTIVE_CONFIRMATION)),
            &items,
            &phased,
        )
        .unwrap();
        assert!(p.ubuntu_include_phased);
        assert_eq!(
            p.host_ops(),
            vec![PrivOp::AptUpgrade {
                mode: AptMode::Safe,
                phased: true
            }]
        );

        let p = validate_apply(
            &req(
                &["opnsense:firmware", "guest:bundle"],
                Some(DISRUPTIVE_CONFIRMATION),
            ),
            &items,
            &u,
        )
        .unwrap();
        assert!(p.opnsense_firmware && p.guest_bundle && p.guest_snapshot_first && p.backup_first);
        assert_eq!(
            p.expected_interruption_secs,
            GUEST_REBOOT_SECS + SERVICE_RESTART_SECS
        );
        assert!(p.host_ops().is_empty());

        // Major upgrade: rejected unless the matrix lists it.
        let major = opnsense::parse_firmware_status(include_str!(
            "../testdata/opnsense_firmware_status_major.json"
        ))
        .unwrap();
        let mut m = matrix();
        let mut items2 = firmware_items(&major, &m, None, now());
        assert!(matches!(
            validate_apply(
                &req(&["opnsense:major"], Some(DISRUPTIVE_CONFIRMATION)),
                &items2,
                &u
            ),
            Err(ApplyError::Incompatible(_))
        ));
        items2[0].entry.compatible = None;
        assert!(matches!(
            validate_apply(
                &req(&["opnsense:major"], Some(DISRUPTIVE_CONFIRMATION)),
                &items2,
                &u
            ),
            Err(ApplyError::Incompatible(_))
        ));
        m[1].opnsense = "27.1".into();
        let items2 = firmware_items(&major, &m, None, now());
        let p = validate_apply(
            &req(&["opnsense:major"], Some(DISRUPTIVE_CONFIRMATION)),
            &items2,
            &u,
        )
        .unwrap();
        assert_eq!(p.opnsense_major.as_deref(), Some("27.1"));
        assert!(p.guest_snapshot_first);

        // A malformed id that is "offered" is still refused.
        let mut odd = items.clone();
        odd[0].id = "weird".into();
        assert!(matches!(
            validate_apply(&req(&["weird"], None), &odd, &u),
            Err(ApplyError::UnknownItem(_))
        ));
        // A rules item wrongly flagged as approval-required is still automatic.
        let mut odd = items.clone();
        for i in &mut odd {
            i.requires_approval = true;
        }
        assert!(matches!(
            validate_apply(&req(&["av:signatures"], None), &odd, &u),
            Err(ApplyError::Automatic(_))
        ));
        let p = validate_apply(
            &req(&["vopnsense:release"], None),
            &{
                let mut v = items.clone();
                for i in &mut v {
                    if i.id == "vopnsense:release" {
                        i.entry.compatible = Some(true);
                    }
                }
                v
            },
            &u,
        )
        .unwrap();
        assert!(p.vopnsense_release && p.backup_first && !p.disruptive);
    }

    #[test]
    fn kept_back_packages_are_installed_by_name_and_verified() {
        let pkgs =
            apt::parse_apt_list_upgradable(include_str!("../testdata/apt_list_upgradable.txt"))
                .unwrap();
        let sim = apt::parse_apt_simulation(include_str!("../testdata/apt_simulate_upgrade.txt"))
            .unwrap();
        let items = ubuntu_items(&pkgs, &sim.phased_deferred, false, now());
        let offer = UbuntuOffer {
            include_phased: false,
            kept_back: sim.kept_back.clone(),
        };
        let ids: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
        assert!(ids.contains(&"ubuntu:linux-image-generic".to_owned()));
        let req = ApplyUpdates {
            items: ids,
            confirmation: Some(DISRUPTIVE_CONFIRMATION.into()),
        };
        let p = validate_apply(&req, &items, &offer).unwrap();
        assert!(
            !p.ubuntu_all,
            "kept-back package selected: apt-get upgrade would skip it"
        );
        assert_eq!(p.ubuntu_kept_back, vec!["linux-image-generic"]);
        match p.host_ops().as_slice() {
            [PrivOp::InstallPackages { names }] => {
                assert_eq!(names.len(), items.len());
                assert!(names.contains(&"linux-image-generic".to_owned()));
            }
            other => panic!("unexpected ops {other:?}"),
        }
        // Post-apply: linux-image-generic still at the old version.
        let after: Vec<apt::UpgradablePackage> = pkgs
            .iter()
            .filter(|x| x.name == "linux-image-generic" || x.name == "tzdata")
            .cloned()
            .collect();
        let c = verify_ubuntu_applied(&p, &items, &after);
        assert!(!c.complete());
        assert_eq!(c.not_applied, vec!["linux-image-generic"]);
        assert_eq!(c.applied.len(), items.len() - 1);
        // A package listed again but from a newer installed version was applied.
        let mut newer = after.clone();
        for x in &mut newer {
            x.installed = "999".into();
        }
        assert!(verify_ubuntu_applied(&p, &items, &newer).complete());
        assert!(verify_ubuntu_applied(&p, &items, &[]).complete());
    }
}
