//! Requirements: NET-002, VM-004, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42dd76af-94da-45d2-8a37-acffd2fd0446
//!
//! The lifecycle facts and actions the configuration pipeline needs
//! (`config_security::ports::LifecycleHooks`):
//!
//! * the kernel names of the WAN/LAN NICs, resolved by stable identity
//!   (NET-002) the last time the lifecycle looked at the inventory
//!   (startup, activation, rediscovery), for the configured identities
//!   only;
//! * the guest `vtnet0`/`vtnet1` MACs of the managed domain (the fail-open
//!   profile reuses them as the gateway identity, design 13.3);
//! * redefinition of the domain with new resources (VM-004).

use super::{support, vm};
use crate::app::{AppContext, AppState};
use crate::areas::config_security::ports::LifecycleHooks;
use async_trait::async_trait;
use std::sync::{Arc, Weak};
use vop_domain::config::DesiredConfig;
use vop_domain::ids::Actor;
use vop_domain::network::MacAddr;
use vop_network::HostNics;
use vop_virt::domain_xml::NicMacs;

/// The lifecycle hooks over a weak application reference.
#[derive(Debug)]
pub struct Hooks {
    ctx: Weak<AppContext>,
}

/// Installs the hooks into the configuration area.
pub fn install(ctx: &AppState) {
    ctx.areas
        .config_security
        .set_lifecycle_hooks(Arc::new(Hooks {
            ctx: Arc::downgrade(ctx),
        }));
}

/// Identity key of the role NICs of `cfg`.
pub fn nic_key(cfg: &DesiredConfig) -> Option<(String, String)> {
    Some((
        cfg.interfaces.wan.as_ref()?.stable_id(),
        cfg.interfaces.lan.as_ref()?.stable_id(),
    ))
}

#[async_trait]
impl LifecycleHooks for Hooks {
    fn host_nics(&self, cfg: &DesiredConfig) -> Option<HostNics> {
        let ctx = self.ctx.upgrade()?;
        let key = nic_key(cfg)?;
        ctx.areas.lifecycle.cached_nics(&key)
    }

    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)> {
        let ctx = self.ctx.upgrade()?;
        let id = vm::identity(&ctx)?;
        let wan = support::current_config(&ctx).and_then(|c| c.wan.mac);
        let m = NicMacs::generated(id.uuid, wan);
        Some((m.wan, m.lan))
    }

    async fn define_vm(&self, _actor: &Actor, cfg: &DesiredConfig) -> Result<(), String> {
        let ctx = self.ctx.upgrade().ok_or("the controller is stopping")?;
        let id = vm::identity(&ctx).ok_or("the VM is not defined")?;
        let root = ctx.runtime_root().ok_or("no runtime root")?;
        // Activation has already checked and created these disks before boot.
        if !super::admin_path::checked_by_running_activation(&ctx, cfg) {
            crate::areas::proxy_ca_cache::cache::validate_cache_allocation(&ctx, cfg)?;
        }
        // The definition names the cache disk: without its file the next
        // start of the VM fails. Growth waits for that start (bring_up).
        ctx.areas
            .lifecycle
            .ports(&ctx)
            .provisioner
            .ensure_disks(root.path(), &cfg.resources, true, Arc::new(|_| {}))
            .await?;
        vm::define_domain(&ctx, root.path(), id, &cfg.resources, cfg.wan.mac)
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes;
    use crate::areas::lifecycle::store::VmRecord;

    #[tokio::test]
    async fn facts_and_redefinition() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(&dir.path().join("state")).expect("fake");
        let ctx = app.ctx.clone();
        let _f = fakes::install(&ctx).await.expect("fakes");
        install(&ctx);
        let h = Hooks {
            ctx: Arc::downgrade(&ctx),
        };
        let cfg = crate::testkit::valid_config();
        // Nothing resolved or defined yet.
        assert!(h.host_nics(&cfg).is_none());
        assert!(h.guest_macs().is_none());
        assert!(
            h.define_vm(&crate::testkit::operator(), &cfg)
                .await
                .is_err()
        );
        let nics = support::host_nics(&ctx, &cfg).await.expect("nics");
        assert_eq!(h.host_nics(&cfg), Some(nics));
        let mut other = cfg.clone();
        other.interfaces.lan = None;
        assert!(h.host_nics(&other).is_none(), "no LAN identity");
        // A defined VM: MACs and redefinition.
        let id = vop_virt::domain_xml::DomainIdentity::generate(uuid::Uuid::new_v4());
        ctx.areas
            .lifecycle
            .store(&ctx)
            .update(|p| {
                p.vm = Some(VmRecord {
                    uuid: id.uuid,
                    install_id: id.install_id,
                })
            })
            .expect("store");
        let (wan, lan) = h.guest_macs().expect("macs");
        assert_ne!(wan, lan);
        assert!(
            h.define_vm(&crate::testkit::operator(), &cfg)
                .await
                .is_err(),
            "no runtime root"
        );
        let probe = Arc::new(vop_storage::fsprobe::FakeFsProbe::ext4(
            dir.path(),
            u64::MAX / 4,
        ));
        let policy = vop_storage::RootPolicy::new(None, None, 0);
        let root =
            vop_storage::RuntimeRoot::initialize_new_with(dir.path().join("root"), probe, policy)
                .expect("root");
        ctx.set_runtime_root(root);
        h.define_vm(&crate::testkit::operator(), &cfg)
            .await
            .expect("define");
        h.define_vm(&crate::testkit::operator(), &cfg)
            .await
            .expect("update in place");
        drop(ctx);
        drop(app);
        assert!(h.guest_macs().is_none(), "controller gone");
        assert!(h.host_nics(&cfg).is_none());
        assert!(
            h.define_vm(&crate::testkit::operator(), &cfg)
                .await
                .is_err()
        );
    }
}
