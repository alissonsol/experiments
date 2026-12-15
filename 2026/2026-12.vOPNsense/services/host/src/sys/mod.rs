//! Requirements: PRE-001, DEV-001, VM-002, NET-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429ff80a-729c-414d-b97e-fa385e8f9fa1
//!
//! Real side-effect adapters (excluded from unit-test coverage; exercised
//! by smoke tests on the build host and by the integration harness):
//!
//! * [`RootFileSource`]: reads under a filesystem root (`/` in production);
//! * [`TokioCommandRunner`]: `tokio::process` with a fixed argv, a cleared
//!   environment, no stdin and a timeout;
//! * [`StatvfsStats`] for `statvfs(3)`;
//! * [`EthtoolNicProbe`] for the `ETHTOOL_GPERMADDR` ioctl.

mod command;
mod ethtool;
mod files;
mod statvfs;

use std::sync::Arc;

pub use command::TokioCommandRunner;
pub use ethtool::EthtoolNicProbe;
pub use files::RootFileSource;
pub use statvfs::StatvfsStats;

use crate::discovery::HostDeps;

/// Production adapters rooted at `/`.
pub fn real_deps() -> HostDeps {
    HostDeps {
        files: Arc::new(RootFileSource::new("/")),
        commands: Arc::new(TokioCommandRunner::new()),
        fs_stats: Arc::new(StatvfsStats),
        nic_probe: Arc::new(EthtoolNicProbe),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{HostDiscovery, InventoryRequest};
    use vop_domain::UtcTimestamp;

    /// Read-only smoke test against the build host (no hypervisor CLIs are
    /// run). `cargo test -p vop-host -- --ignored real_host_smoke`.
    #[tokio::test]
    #[ignore = "reads the real host; run manually"]
    async fn real_host_smoke() {
        let d = HostDiscovery::new(real_deps());
        let gate = d.gate().await;
        let inv = d
            .inventory(&InventoryRequest {
                collected_at: UtcTimestamp::now(),
                runtime_root: Some("/var/lib".into()),
                hypervisors: None,
                link_modes: true,
            })
            .await;
        println!("gate: {:?}", gate.reasons());
        println!("errors: {:?}", inv.errors);
        println!(
            "cpu: {:?}",
            inv.cpu
                .as_ref()
                .map(|c| (&c.model_name, c.cores, c.threads))
        );
        for n in &inv.nics {
            println!(
                "nic {} {:?} {:?} {:?} {:?}",
                n.name,
                n.kind,
                n.identity.as_ref().map(|i| i.stable_id()),
                n.max_link_speed_mbps,
                n.notes
            );
        }
        let pre = d.prerequisites(&crate::packages::required_packages()).await;
        println!(
            "prereq blocks: {} {:?}",
            pre.blocks_activation(),
            pre.blocking_reasons()
        );
        assert!(inv.cpu.is_some() && inv.memory.is_some());
    }
}
