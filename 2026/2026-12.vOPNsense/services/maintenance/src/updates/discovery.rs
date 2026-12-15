//! Requirements: UPD-001, PRE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fc02cd-baa0-442e-bbb0-ba54a93122a9
//! Host-side update discovery: runs `apt list --upgradable` and the
//! `apt-get -s upgrade` simulation through a [`CommandRunner`] (fixed argv,
//! unprivileged; `apt-get update` itself is the privileged `AptUpdate`
//! operation run before), applies the release guard and assembles the
//! `GET /updates` report. Source failures become `check_failed` inventory
//! entries rather than errors (UPD-001).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{UpdateItem, UpdatesReport};
use vop_domain::UtcTimestamp;
use vop_domain::versions::VersionInventoryEntry;

use super::apt::{
    AptSimulation, UbuntuRelease, UpgradablePackage, check_simulation_release,
    check_upgradable_release, parse_apt_list_upgradable, parse_apt_simulation,
};
use super::{UbuntuOffer, ubuntu_items};
use crate::error::{MaintenanceError, MaintenanceResult};
use crate::sys::{CommandRunner, CommandSpec};
use crate::versions::record_check_failure;

/// Timeout of the apt queries.
pub const APT_TIMEOUT: Duration = Duration::from_secs(300);

/// `apt list --upgradable`.
pub fn apt_list_command() -> CommandSpec {
    CommandSpec::new("/usr/bin/apt", &["list", "--upgradable"], APT_TIMEOUT)
}

/// `apt-get -s upgrade` (simulation; no lock, no root needed). With
/// `include_phased`, phased updates are included in the simulation.
pub fn apt_simulate_command(include_phased: bool) -> CommandSpec {
    let mut args = vec!["-s", "-q", "-o", "Debug::NoLocking=1"];
    if include_phased {
        args.extend(["-o", "APT::Get::Always-Include-Phased-Updates=true"]);
    }
    args.push("upgrade");
    CommandSpec::new("/usr/bin/apt-get", &args, APT_TIMEOUT)
}

/// Result of the Ubuntu discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbuntuDiscovery {
    /// Upgradable packages.
    pub upgradable: Vec<UpgradablePackage>,
    /// Simulation of `apt-get upgrade`.
    pub simulation: AptSimulation,
    /// Items offered for approval.
    pub items: Vec<UpdateItem>,
    /// Phased updates were included in the offer.
    pub include_phased: bool,
}

impl UbuntuDiscovery {
    /// Discovery facts that [`super::validate_apply`] carries into the
    /// plan (kept-back packages and the phasing choice of this offer).
    pub fn offer(&self) -> UbuntuOffer {
        UbuntuOffer {
            include_phased: self.include_phased,
            kept_back: self.simulation.kept_back.clone(),
        }
    }
}

async fn run_ok(runner: &dyn CommandRunner, spec: &CommandSpec) -> MaintenanceResult<String> {
    let out = runner.run(spec).await?;
    if out.success() {
        Ok(out.stdout)
    } else {
        Err(MaintenanceError::Command {
            program: spec.program.clone(),
            detail: format!(
                "exit {:?}: {}",
                out.status,
                out.stderr.lines().last().unwrap_or_default()
            ),
        })
    }
}

/// Discovers Ubuntu updates. Fails with [`MaintenanceError::ReleaseUpgrade`]
/// if anything would come from another release.
pub async fn discover_ubuntu(
    runner: &dyn CommandRunner,
    release: &UbuntuRelease,
    include_phased: bool,
    now: UtcTimestamp,
) -> MaintenanceResult<UbuntuDiscovery> {
    let list = run_ok(runner, &apt_list_command()).await?;
    let upgradable = parse_apt_list_upgradable(&list)?;
    check_upgradable_release(release, &upgradable)?;
    let sim_text = run_ok(runner, &apt_simulate_command(include_phased)).await?;
    let simulation = parse_apt_simulation(&sim_text)?;
    check_simulation_release(release, &simulation)?;
    let items = ubuntu_items(
        &upgradable,
        &simulation.phased_deferred,
        include_phased,
        now,
    );
    Ok(UbuntuDiscovery {
        upgradable,
        simulation,
        items,
        include_phased,
    })
}

/// Outcome of one discovery source.
#[derive(Debug, Clone, PartialEq)]
pub enum SourceOutcome {
    /// Items and inventory entries.
    Ok {
        /// Items offered.
        items: Vec<UpdateItem>,
    },
    /// Source failed; the previous inventory entry for `component` is kept
    /// with status `check_failed`.
    Failed {
        /// Component.
        component: String,
        /// Source label.
        source: String,
        /// Error text.
        error: String,
    },
}

/// Assembles the updates report and the inventory rows to persist from
/// all source outcomes. `previous` is the persisted inventory.
pub fn assemble_report(
    outcomes: &[SourceOutcome],
    previous: &[VersionInventoryEntry],
    now: UtcTimestamp,
) -> (UpdatesReport, Vec<VersionInventoryEntry>) {
    let mut items = Vec::new();
    let mut inventory = Vec::new();
    for o in outcomes {
        match o {
            SourceOutcome::Ok { items: its } => {
                for i in its {
                    inventory.push(i.entry.clone());
                    items.push(i.clone());
                }
            }
            SourceOutcome::Failed {
                component,
                source,
                error,
            } => {
                let prev = previous.iter().find(|p| &p.component == component);
                inventory.push(record_check_failure(prev, component, source, error, now));
            }
        }
    }
    items.sort_by(|a, b| a.id.cmp(&b.id));
    inventory.sort_by(|a, b| a.component.cmp(&b.component));
    (
        UpdatesReport {
            checked_at: Some(now),
            items,
        },
        inventory,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{CommandOutput, FakeCommandRunner};
    use vop_domain::versions::CheckStatus;

    const LIST: &str = include_str!("../testdata/apt_list_upgradable.txt");
    const SIM: &str = include_str!("../testdata/apt_simulate_upgrade.txt");
    const SIM_REL: &str = include_str!("../testdata/apt_simulate_release_upgrade.txt");

    fn argv(spec: &CommandSpec) -> Vec<String> {
        spec.argv()
    }

    fn fake(list: &str, sim: &str, phased: bool) -> FakeCommandRunner {
        let f = FakeCommandRunner::new();
        let l = argv(&apt_list_command());
        let s = argv(&apt_simulate_command(phased));
        f.answer(&l.iter().map(String::as_str).collect::<Vec<_>>(), list);
        f.answer(&s.iter().map(String::as_str).collect::<Vec<_>>(), sim);
        f
    }

    #[tokio::test]
    async fn discovers_ubuntu_updates() {
        let f = fake(LIST, SIM, false);
        let d = discover_ubuntu(&f, &UbuntuRelease::default(), false, UtcTimestamp(1))
            .await
            .unwrap();
        assert_eq!(d.upgradable.len(), 7);
        assert_eq!(d.items.len(), 6, "tzdata deferred by phasing");
        assert_eq!(
            d.offer(),
            UbuntuOffer {
                include_phased: false,
                kept_back: vec!["linux-image-generic".into()]
            }
        );
        let calls = f.calls();
        assert_eq!(calls[0], vec!["/usr/bin/apt", "list", "--upgradable"]);
        assert_eq!(calls[1].last().map(String::as_str), Some("upgrade"));
        assert!(
            calls
                .iter()
                .all(|c| !c.iter().any(|a| a.contains("release-upgrade")))
        );
    }

    #[tokio::test]
    async fn phased_included() {
        let f = fake(LIST, SIM, true);
        let d = discover_ubuntu(&f, &UbuntuRelease::default(), true, UtcTimestamp(1))
            .await
            .unwrap();
        assert_eq!(d.items.len(), 7);
        assert!(d.offer().include_phased);
        assert!(f.calls()[1].contains(&"APT::Get::Always-Include-Phased-Updates=true".to_owned()));
    }

    #[tokio::test]
    async fn rejects_release_upgrade_and_failures() {
        let f = fake(LIST, SIM_REL, false);
        let e = discover_ubuntu(&f, &UbuntuRelease::default(), false, UtcTimestamp(1))
            .await
            .unwrap_err();
        assert!(matches!(e, MaintenanceError::ReleaseUpgrade(_)));

        let f = FakeCommandRunner::new();
        let l = argv(&apt_list_command());
        f.push(
            &l.iter().map(String::as_str).collect::<Vec<_>>(),
            Ok(CommandOutput {
                status: Some(100),
                stdout: String::new(),
                stderr: "E: lock\nE: failed".into(),
            }),
        );
        let e = discover_ubuntu(&f, &UbuntuRelease::default(), false, UtcTimestamp(1))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("E: failed"), "{e}");
        // No answer configured at all.
        let f = FakeCommandRunner::new();
        assert!(
            discover_ubuntu(&f, &UbuntuRelease::default(), false, UtcTimestamp(1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn report_assembly_keeps_failures() {
        let f = fake(LIST, SIM, false);
        let d = discover_ubuntu(&f, &UbuntuRelease::default(), false, UtcTimestamp(5))
            .await
            .unwrap();
        let prev = vec![VersionInventoryEntry {
            component: "opnsense".into(),
            installed: Some("26.7.1".into()),
            available: None,
            compatible: Some(true),
            qualified: true,
            checked_at: UtcTimestamp(1),
            source: "opnsense-firmware".into(),
            status: CheckStatus::Ok,
        }];
        let (report, inv) = assemble_report(
            &[
                SourceOutcome::Ok { items: d.items },
                SourceOutcome::Failed {
                    component: "opnsense".into(),
                    source: "opnsense-firmware".into(),
                    error: "mirror unreachable".into(),
                },
            ],
            &prev,
            UtcTimestamp(9),
        );
        assert_eq!(report.checked_at, Some(UtcTimestamp(9)));
        assert_eq!(report.items.len(), 6);
        assert!(report.items.windows(2).all(|w| w[0].id <= w[1].id));
        let opn = inv.iter().find(|e| e.component == "opnsense").unwrap();
        assert_eq!(
            opn.status,
            CheckStatus::CheckFailed {
                error: "mirror unreachable".into(),
                last_success: Some(UtcTimestamp(1))
            }
        );
        assert_eq!(opn.installed.as_deref(), Some("26.7.1"));
        assert_eq!(inv.len(), 7);
    }
}
