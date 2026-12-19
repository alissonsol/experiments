//! Requirements: PRE-002, DEV-001, PRE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4256c6e7-8f3d-4072-bc8a-c30d485eb297
//!
//! Prerequisite evaluation (PRE-002): every required package is classified
//! as ok, update available, missing, broken, below its minimum version or
//! unavailable from the configured repositories; host conditions (the OS
//! gate, libvirt and systemd-networkd state) are added. The report states
//! whether activation is blocked and produces the operator-approved install
//! plan as [`PrivOp::InstallPackages`] (plus [`PrivOp::ServiceControl`] ops
//! for services).
//!
//! Candidate versions come from the local apt lists (`apt-cache policy`),
//! so an unreachable update server never fails this evaluation; it only
//! makes candidates stale or unknown (PRE-002: a temporary update-server
//! failure does not disable an existing qualified installation).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{
    HostAdvisory, HostAdvisoryLevel, PrerequisiteItem, PrerequisiteReport as ApiPrerequisiteReport,
};
use vop_contracts::privileged::{PrivOp, ServiceAction};

use crate::os::{CheckStatus, HostGate};
use crate::packages::{AptPolicy, InstalledPackage, RequiredPackage, compare_versions};
use crate::services::ServiceReadiness;

/// State of one required package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum PackageState {
    /// Installed and current.
    Ok,
    /// Installed; a newer candidate exists (non-blocking).
    UpdateAvailable,
    /// Not installed; installable.
    Missing,
    /// Present but not fully installed (dpkg status not `ii`).
    Broken,
    /// Installed below the required minimum.
    BelowMinimum {
        /// Required minimum.
        minimum: String,
    },
    /// Not installed and no candidate in the configured repositories.
    Unavailable,
}

impl PackageState {
    /// The requirement is met.
    pub fn satisfied(&self) -> bool {
        matches!(self, Self::Ok | Self::UpdateAvailable)
    }
}

/// Evaluation of one required package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageCheck {
    /// Package.
    pub name: String,
    /// The requirement blocks activation when unmet.
    pub blocking: bool,
    /// State.
    pub state: PackageState,
    /// Installed version.
    pub installed: Option<String>,
    /// Candidate version.
    pub candidate: Option<String>,
    /// Why vOPNsense needs it.
    pub purpose: String,
}

impl PackageCheck {
    /// Unmet and blocking.
    pub fn blocks(&self) -> bool {
        self.blocking && !self.state.satisfied()
    }

    /// Operator-facing explanation with the remedy.
    pub fn message(&self) -> String {
        let inst = self.installed.as_deref().unwrap_or("none");
        let cand = self.candidate.as_deref().unwrap_or("unknown");
        match &self.state {
            PackageState::Ok => format!("{} {inst} is installed", self.name),
            PackageState::UpdateAvailable => {
                format!("{} {inst} is installed; {cand} is available", self.name)
            }
            PackageState::Missing => format!(
                "{} is not installed (candidate {cand}); approve the installation",
                self.name
            ),
            PackageState::Broken => format!(
                "{} {inst} is not fully installed; approve the reinstallation",
                self.name
            ),
            PackageState::BelowMinimum { minimum } => {
                format!(
                    "{} {inst} is older than the required {minimum} (candidate {cand}); approve the update",
                    self.name
                )
            }
            PackageState::Unavailable => format!(
                "{} has no candidate in the local package lists; approve the installation (the package lists are refreshed first); if it stays unavailable, enable the Ubuntu main and universe repositories",
                self.name
            ),
        }
    }
}

/// A non-package condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    /// Stable identifier (`gate.kvm_device`, `service.libvirt`, ...).
    pub id: String,
    /// Blocks activation.
    pub blocking: bool,
    /// What is wrong.
    pub message: String,
    /// What to do.
    pub remedy: String,
    /// Privileged operations that fix it after approval.
    pub remedy_ops: Vec<PrivOp>,
}

/// Inputs of [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrereqInputs<'a> {
    /// Required packages.
    pub required: &'a [RequiredPackage],
    /// dpkg database (`None` when dpkg-query failed).
    pub installed: Option<&'a BTreeMap<String, InstalledPackage>>,
    /// apt candidates (`None` when apt-cache failed).
    pub candidates: Option<&'a BTreeMap<String, AptPolicy>>,
    /// OS gate.
    pub gate: Option<&'a HostGate>,
    /// Service state (`None` when systemctl failed).
    pub services: Option<&'a ServiceReadiness>,
}

/// Options of the install plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanOptions {
    /// Also install missing non-blocking packages.
    pub include_optional: bool,
    /// Also update installed required packages with a newer candidate.
    pub include_updates: bool,
    /// Also include packages without a candidate in the local apt lists
    /// (default `true`): the privileged `InstallPackages` op refreshes the
    /// package lists (`apt-get update`) before installing, so stale or
    /// empty lists on a fresh host do not prevent the PRE-002 workflow.
    pub include_unavailable: bool,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            include_optional: false,
            include_updates: false,
            include_unavailable: true,
        }
    }
}

/// Prerequisite report (PRE-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrerequisiteReport {
    /// Package checks, in the order of the requirement list.
    pub packages: Vec<PackageCheck>,
    /// Other conditions.
    pub conditions: Vec<Condition>,
    /// Candidate versions were available.
    pub candidates_known: bool,
    /// Evaluation notes (e.g. apt-cache unavailable).
    pub notes: Vec<String>,
}

fn package_state(
    req: &RequiredPackage,
    inst: Option<&InstalledPackage>,
    cand: Option<&str>,
    candidates_known: bool,
) -> PackageState {
    match inst {
        Some(p) if p.is_installed() => {
            if let Some(min) = &req.min_version
                && compare_versions(&p.version, min) == Ordering::Less
            {
                return PackageState::BelowMinimum {
                    minimum: min.clone(),
                };
            }
            match cand {
                Some(c) if compare_versions(c, &p.version) == Ordering::Greater => {
                    PackageState::UpdateAvailable
                }
                _ => PackageState::Ok,
            }
        }
        Some(p) if p.is_broken() => PackageState::Broken,
        _ if cand.is_none() && candidates_known => PackageState::Unavailable,
        _ => PackageState::Missing,
    }
}

/// Evaluates prerequisites. Pure.
pub fn evaluate(i: &PrereqInputs<'_>) -> PrerequisiteReport {
    let mut notes = Vec::new();
    let empty = BTreeMap::new();
    let installed = i.installed.unwrap_or_else(|| {
        notes.push(
            "the dpkg database could not be read; every package is reported as missing".into(),
        );
        &empty
    });
    let no_cands = BTreeMap::new();
    let candidates_known = i.candidates.is_some();
    let candidates = i.candidates.unwrap_or_else(|| {
        notes.push(
            "apt candidate versions are unknown (apt-cache failed); updates cannot be assessed"
                .into(),
        );
        &no_cands
    });
    let packages = i
        .required
        .iter()
        .map(|req| {
            let inst = installed.get(&req.name);
            let cand = candidates
                .get(&req.name)
                .and_then(|p| p.candidate.as_deref());
            let installed_version = inst
                .filter(|p| p.is_installed() || p.is_broken())
                .map(|p| p.version.clone());
            PackageCheck {
                state: package_state(req, inst, cand, candidates_known),
                name: req.name.clone(),
                blocking: req.blocking,
                installed: installed_version,
                candidate: cand.map(str::to_owned),
                purpose: req.purpose.clone(),
            }
        })
        .collect();

    let mut conditions = Vec::new();
    if let Some(gate) = i.gate {
        for c in gate.checks.iter().filter(|c| c.status != CheckStatus::Pass) {
            conditions.push(Condition {
                id: format!(
                    "gate.{}",
                    serde_json::to_value(c.id)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default()
                ),
                blocking: true,
                message: c.detail.clone(),
                remedy: c.remedy.clone(),
                remedy_ops: Vec::new(),
            });
        }
    }
    match i.services {
        Some(s) => {
            if s.libvirt_installed && !s.libvirt_active {
                // `libvirtd.service` or the modular `virtqemud.socket`; both
                // are on the helper's ServiceControl allowlist.
                let ops: Vec<PrivOp> = [ServiceAction::Enable, ServiceAction::Restart]
                    .into_iter()
                    .map(|action| PrivOp::ServiceControl {
                        unit: s.libvirt_unit.clone(),
                        action,
                    })
                    .filter(|op| op.validate().is_ok())
                    .collect();
                conditions.push(Condition {
                    id: "service.libvirt".into(),
                    blocking: true,
                    message: format!("libvirt is installed but {} is not active", s.libvirt_unit),
                    remedy: format!("approve enabling and starting {}", s.libvirt_unit),
                    remedy_ops: ops,
                });
            }
            if s.networkd_masked {
                conditions.push(Condition {
                    id: "service.networkd_masked".into(),
                    blocking: true,
                    message: "systemd-networkd is masked; the host bridges cannot be configured".into(),
                    remedy: "unmask systemd-networkd (systemctl unmask systemd-networkd.service) and re-run the check".into(),
                    remedy_ops: Vec::new(),
                });
            } else if !s.networkd_active {
                conditions.push(Condition {
                    id: "service.networkd".into(),
                    blocking: false,
                    message: "systemd-networkd is not active; activation enables and starts it for the vOPNsense bridges, and deactivation turns it off again".into(),
                    remedy: "nothing to do: activation does it (Install missing prerequisites enables and starts it now)".into(),
                    remedy_ops: [ServiceAction::Enable, ServiceAction::Restart]
                        .into_iter()
                        .map(|action| PrivOp::ServiceControl {
                            unit: "systemd-networkd.service".into(),
                            action,
                        })
                        .collect(),
                });
            }
        }
        None => notes.push("systemd unit state could not be read".into()),
    }
    PrerequisiteReport {
        packages,
        conditions,
        candidates_known,
        notes,
    }
}

impl PrerequisiteReport {
    /// Activation is blocked (PRE-002).
    pub fn blocks_activation(&self) -> bool {
        self.packages.iter().any(PackageCheck::blocks) || self.conditions.iter().any(|c| c.blocking)
    }

    /// Operator-facing reasons that block activation.
    pub fn blocking_reasons(&self) -> Vec<String> {
        self.packages
            .iter()
            .filter(|p| p.blocks())
            .map(PackageCheck::message)
            .chain(
                self.conditions
                    .iter()
                    .filter(|c| c.blocking)
                    .map(|c| format!("{}; {}", c.message, c.remedy)),
            )
            .collect()
    }

    /// Packages that are not installed (missing, broken or unavailable).
    pub fn missing(&self) -> Vec<&PackageCheck> {
        self.packages
            .iter()
            .filter(|p| {
                matches!(
                    p.state,
                    PackageState::Missing | PackageState::Broken | PackageState::Unavailable
                )
            })
            .collect()
    }

    /// Installed packages that are older than required or than the
    /// candidate.
    pub fn outdated(&self) -> Vec<&PackageCheck> {
        self.packages
            .iter()
            .filter(|p| {
                matches!(
                    p.state,
                    PackageState::UpdateAvailable | PackageState::BelowMinimum { .. }
                )
            })
            .collect()
    }

    /// Packages that are fine.
    pub fn ok(&self) -> Vec<&PackageCheck> {
        self.packages
            .iter()
            .filter(|p| p.state.satisfied())
            .collect()
    }

    /// The package install/update operation for approval, or `None` when
    /// nothing installable is needed. Unavailable packages are included
    /// unless [`PlanOptions::include_unavailable`] is false: the helper
    /// refreshes the package lists before installing.
    pub fn install_plan(&self, opts: PlanOptions) -> Option<PrivOp> {
        let names: Vec<String> = self
            .packages
            .iter()
            .filter(|p| {
                let wanted = p.blocking || opts.include_optional;
                match p.state {
                    PackageState::Missing
                    | PackageState::Broken
                    | PackageState::BelowMinimum { .. } => wanted,
                    PackageState::Unavailable => wanted && opts.include_unavailable,
                    PackageState::UpdateAvailable => opts.include_updates && wanted,
                    PackageState::Ok => false,
                }
            })
            .map(|p| p.name.clone())
            .collect();
        if names.is_empty() {
            return None;
        }
        let op = PrivOp::InstallPackages { names };
        op.validate().is_ok().then_some(op)
    }

    /// Service operations that remedy conditions.
    pub fn service_plan(&self) -> Vec<PrivOp> {
        self.conditions
            .iter()
            .flat_map(|c| c.remedy_ops.iter().cloned())
            .collect()
    }

    /// API view (`GET /host/prerequisites`): package items as observed,
    /// blocking conditions as text, non-blocking conditions as note
    /// advisories (their remedy as text; the remedy operations stay
    /// internal) and the evaluation notes.
    pub fn to_api(&self) -> ApiPrerequisiteReport {
        ApiPrerequisiteReport {
            items: self
                .packages
                .iter()
                .map(|p| PrerequisiteItem {
                    package: p.name.clone(),
                    installed: p.installed.clone(),
                    candidate: p.candidate.clone(),
                    satisfied: p.state.satisfied(),
                })
                .collect(),
            conditions: self
                .conditions
                .iter()
                .filter(|c| c.blocking)
                .map(|c| format!("{}; {}", c.message, c.remedy))
                .collect(),
            advisories: self
                .conditions
                .iter()
                .filter(|c| !c.blocking)
                .map(|c| HostAdvisory {
                    id: c.id.clone(),
                    level: HostAdvisoryLevel::Note,
                    req: "PRE-002".into(),
                    subject: None,
                    message: c.message.clone(),
                    remedy: (!c.remedy.is_empty()).then(|| c.remedy.clone()),
                    ack_required: false,
                })
                .collect(),
            notes: self.notes.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::VirtExtension;
    use crate::os::{GateInputs, evaluate_gate, parse_os_release};
    use crate::packages::{parse_apt_policy, parse_dpkg_query, required_packages};
    use crate::services::{evaluate_services, parse_systemctl_show};

    fn gate(ok: bool) -> HostGate {
        evaluate_gate(&GateInputs {
            os_release: Ok(parse_os_release(include_str!(
                "../tests/fixtures/os-release.ubuntu-26.04"
            ))),
            arch: Some("x86_64".into()),
            cpu_virt: Some(VirtExtension::Vmx),
            dev_kvm: ok,
            kvm_modules: vec!["kvm_intel".into()],
        })
    }

    fn ready_services() -> ServiceReadiness {
        ServiceReadiness {
            libvirt_active: true,
            libvirt_installed: true,
            libvirt_unit: "libvirtd.service".into(),
            networkd_active: true,
            networkd_masked: false,
            network_manager_active: false,
        }
    }

    #[test]
    fn fresh_server() {
        let req = required_packages();
        let inst = parse_dpkg_query(include_str!("../tests/fixtures/dpkg-query.fresh-server"));
        let cand = parse_apt_policy(include_str!(
            "../tests/fixtures/apt-cache-policy.fresh-server"
        ));
        let svc = ServiceReadiness {
            libvirt_installed: false,
            libvirt_active: false,
            networkd_active: false,
            ..ready_services()
        };
        let g = gate(true);
        let r = evaluate(&PrereqInputs {
            required: &req,
            installed: Some(&inst),
            candidates: Some(&cand),
            gate: Some(&g),
            services: Some(&svc),
        });
        let st = |n: &str| {
            r.packages
                .iter()
                .find(|p| p.name == n)
                .unwrap()
                .state
                .clone()
        };
        assert_eq!(st("qemu-system-x86"), PackageState::Missing);
        assert_eq!(st("qemu-utils"), PackageState::UpdateAvailable);
        assert_eq!(
            st("ovmf"),
            PackageState::Missing,
            "rc (config files only) is not installed"
        );
        assert_eq!(st("ppp"), PackageState::Broken);
        assert_eq!(
            st("dnsmasq-base"),
            PackageState::Broken,
            "iH: half-installed"
        );
        assert_eq!(
            st("libvirt-clients"),
            PackageState::Broken,
            "iiR: reinst-required"
        );
        assert_eq!(
            st("libvirt-daemon-system"),
            PackageState::Broken,
            "iF: half-configured"
        );
        assert_eq!(st("zstd"), PackageState::UpdateAvailable);
        assert_eq!(st("bridge-utils"), PackageState::Missing);
        assert_eq!(st("libwebkit2gtk-4.1-0"), PackageState::Unavailable);
        assert_eq!(st("ethtool"), PackageState::Ok);
        assert!(r.blocks_activation());
        let missing: Vec<_> = r.missing().iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            missing,
            vec![
                "qemu-system-x86",
                "libvirt-daemon-system",
                "libvirt-clients",
                "ovmf",
                "dnsmasq-base",
                "ppp",
                "bridge-utils",
                "libwebkit2gtk-4.1-0",
                "pkexec"
            ]
        );
        assert_eq!(r.outdated().len(), 2);
        assert_eq!(
            r.ok().len(),
            8,
            "ok list includes the two packages with updates"
        );
        let plan = r.install_plan(PlanOptions::default()).unwrap();
        assert_eq!(
            plan,
            PrivOp::InstallPackages {
                names: vec![
                    "qemu-system-x86",
                    "libvirt-daemon-system",
                    "libvirt-clients",
                    "dnsmasq-base",
                    "ppp",
                    "pkexec"
                ]
                .into_iter()
                .map(String::from)
                .collect()
            }
        );
        plan.validate_admission(&[]).unwrap();
        let all = PlanOptions {
            include_optional: true,
            include_updates: true,
            ..PlanOptions::default()
        };
        let PrivOp::InstallPackages { names } = r.install_plan(all).unwrap() else {
            panic!()
        };
        assert!(
            names.contains(&"bridge-utils".into())
                && names.contains(&"zstd".into())
                && names.contains(&"qemu-utils".into())
                && names.contains(&"ovmf".into()),
            "optional ovmf is installed on request"
        );
        assert!(
            names.contains(&"libwebkit2gtk-4.1-0".into()),
            "unavailable: the helper refreshes the lists first"
        );
        let PrivOp::InstallPackages { names } = r
            .install_plan(PlanOptions {
                include_unavailable: false,
                ..all
            })
            .unwrap()
        else {
            panic!()
        };
        assert!(!names.contains(&"libwebkit2gtk-4.1-0".into()));
        // networkd inactive is a non-blocking condition with an enable and
        // a start op: enabling alone starts nothing before the next boot
        assert_eq!(r.conditions.len(), 1);
        assert!(!r.conditions[0].blocking);
        assert_eq!(
            r.service_plan(),
            [ServiceAction::Enable, ServiceAction::Restart].map(|action| {
                PrivOp::ServiceControl {
                    unit: "systemd-networkd.service".into(),
                    action,
                }
            })
        );
        let reasons = r.blocking_reasons();
        assert_eq!(
            reasons.len(),
            6,
            "missing ovmf does not block with BIOS boot"
        );
        assert!(
            reasons
                .iter()
                .any(|m| m.contains("ppp 2.5.2-1+1.2 is not fully installed"))
        );
        let api = r.to_api();
        assert_eq!(api.items.len(), 17);
        assert!(api.conditions.is_empty());
        assert!(!api.satisfied());
        assert_eq!(api.missing().len(), 9);
        // The non-blocking networkd condition is a note advisory with its
        // remedy as text; the enable operation stays internal.
        assert_eq!(api.advisories.len(), 1);
        let a = &api.advisories[0];
        assert_eq!(a.id, "service.networkd");
        assert_eq!(a.level, HostAdvisoryLevel::Note);
        assert_eq!(a.req, "PRE-002");
        assert_eq!(
            a.remedy.as_deref(),
            Some(
                "nothing to do: activation does it (Install missing prerequisites enables and starts it now)"
            )
        );
        assert!(!a.ack_required);
        assert_eq!(api.notes, r.notes);
    }

    #[test]
    fn ready_host() {
        let req = required_packages();
        let inst = parse_dpkg_query(include_str!("../tests/fixtures/dpkg-query.ready"));
        let svc = ready_services();
        let g = gate(true);
        let r = evaluate(&PrereqInputs {
            required: &req,
            installed: Some(&inst),
            candidates: None,
            gate: Some(&g),
            services: Some(&svc),
        });
        assert!(!r.blocks_activation(), "{:?}", r.blocking_reasons());
        assert!(!r.candidates_known);
        assert_eq!(r.notes.len(), 1);
        assert!(
            r.install_plan(PlanOptions {
                include_optional: true,
                include_updates: true,
                include_unavailable: true
            })
            .is_none()
        );
        let api = r.to_api();
        assert!(api.satisfied());
        assert!(api.advisories.is_empty());
        // The evaluation notes (here: no apt candidates) reach the API.
        assert_eq!(api.notes, r.notes);
        assert_eq!(api.notes.len(), 1);
        assert!(
            r.packages
                .iter()
                .all(|p| p.message().contains("is installed"))
        );
    }

    #[test]
    fn gate_minimum_and_services() {
        let mut req = required_packages();
        req[0].min_version = Some("1:11.0".into());
        let inst = parse_dpkg_query(include_str!("../tests/fixtures/dpkg-query.ready"));
        let cand = parse_apt_policy(
            "qemu-system-x86:\n  Installed: 1:10.2.1+ds-1ubuntu3.4\n  Candidate: 1:11.0.0-1\n",
        );
        let svc = ServiceReadiness {
            libvirt_active: false,
            networkd_masked: true,
            ..ready_services()
        };
        let g = gate(false);
        let r = evaluate(&PrereqInputs {
            required: &req,
            installed: Some(&inst),
            candidates: Some(&cand),
            gate: Some(&g),
            services: Some(&svc),
        });
        assert_eq!(
            r.packages[0].state,
            PackageState::BelowMinimum {
                minimum: "1:11.0".into()
            }
        );
        assert!(
            r.packages[0]
                .message()
                .contains("older than the required 1:11.0")
        );
        // known candidates but package absent from apt-cache output → Unavailable never for installed ones
        assert!(
            r.packages
                .iter()
                .skip(1)
                .all(|p| p.state == PackageState::Ok)
        );
        let ids: Vec<_> = r.conditions.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "gate.kvm_device",
                "service.libvirt",
                "service.networkd_masked"
            ]
        );
        assert!(r.conditions.iter().all(|c| c.blocking));
        assert_eq!(
            r.service_plan(),
            vec![
                PrivOp::ServiceControl {
                    unit: "libvirtd.service".into(),
                    action: ServiceAction::Enable
                },
                PrivOp::ServiceControl {
                    unit: "libvirtd.service".into(),
                    action: ServiceAction::Restart
                },
            ]
        );
        for op in r.service_plan() {
            op.validate().unwrap();
        }
        assert_eq!(
            r.install_plan(PlanOptions::default()),
            Some(PrivOp::InstallPackages {
                names: vec!["qemu-system-x86".into()]
            })
        );
        let api = r.to_api();
        assert_eq!(api.conditions.len(), 3);
        assert!(
            api.advisories.is_empty(),
            "blocking conditions are no advisories"
        );
        assert!(!api.satisfied());
    }

    #[test]
    fn modular_libvirt_and_missing_inputs() {
        let req = required_packages();
        let svc = evaluate_services(&parse_systemctl_show(
            "Id=virtqemud.socket\nLoadState=loaded\nActiveState=inactive\n\nId=systemd-networkd.service\nLoadState=loaded\nActiveState=active\n",
        ));
        let r = evaluate(&PrereqInputs {
            required: &req,
            installed: None,
            candidates: None,
            gate: None,
            services: Some(&svc),
        });
        assert_eq!(r.notes.len(), 2);
        assert!(r.packages.iter().all(|p| p.state == PackageState::Missing));
        let lv = r
            .conditions
            .iter()
            .find(|c| c.id == "service.libvirt")
            .unwrap();
        assert!(lv.message.contains("virtqemud.socket"));
        assert_eq!(
            lv.remedy_ops,
            vec![
                PrivOp::ServiceControl {
                    unit: "virtqemud.socket".into(),
                    action: ServiceAction::Enable
                },
                PrivOp::ServiceControl {
                    unit: "virtqemud.socket".into(),
                    action: ServiceAction::Restart
                },
            ]
        );
        let bogus = ServiceReadiness {
            libvirt_active: false,
            libvirt_unit: "not a unit".into(),
            ..svc.clone()
        };
        let r = evaluate(&PrereqInputs {
            required: &req,
            installed: None,
            candidates: None,
            gate: None,
            services: Some(&bogus),
        });
        assert!(
            r.conditions
                .iter()
                .find(|c| c.id == "service.libvirt")
                .unwrap()
                .remedy_ops
                .is_empty()
        );
        let r = evaluate(&PrereqInputs {
            required: &req,
            installed: None,
            candidates: None,
            gate: None,
            services: None,
        });
        assert!(r.notes.iter().any(|n| n.contains("systemd unit state")));
        assert!(r.conditions.is_empty());
        // a single broken package message and unavailable message
        let pc = PackageCheck {
            name: "x".into(),
            blocking: false,
            state: PackageState::Unavailable,
            installed: None,
            candidate: None,
            purpose: String::new(),
        };
        assert!(pc.message().contains("refreshed first") && !pc.blocks());
        // a blocking unavailable package on a host with stale lists is planned
        let blocking = PrerequisiteReport {
            packages: vec![PackageCheck {
                name: "qemu-system-x86".into(),
                blocking: true,
                ..pc.clone()
            }],
            conditions: Vec::new(),
            candidates_known: true,
            notes: Vec::new(),
        };
        assert!(blocking.blocks_activation());
        assert_eq!(
            blocking.install_plan(PlanOptions::default()),
            Some(PrivOp::InstallPackages {
                names: vec!["qemu-system-x86".into()]
            })
        );
        assert_eq!(
            blocking.install_plan(PlanOptions {
                include_unavailable: false,
                ..PlanOptions::default()
            }),
            None
        );
        let pc = PackageCheck {
            state: PackageState::Missing,
            ..pc
        };
        assert!(pc.message().contains("candidate unknown"));
        let pc = PackageCheck {
            state: PackageState::UpdateAvailable,
            installed: Some("1".into()),
            candidate: Some("2".into()),
            ..pc
        };
        assert_eq!(pc.message(), "x 1 is installed; 2 is available");
    }
}
