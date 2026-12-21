//! Requirements: APP-006, MON-001, NET-002, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b8cc38-b028-4580-b9a5-e46a3213037e
//!
//! Capability verification owned by the lifecycle area (design 4.4 "verify
//! capabilities", 7.1): the capability set follows the applied
//! configuration, and each capability is verified from what the area
//! observes (libvirt, the guestd heartbeat and `/v1/health`, the VM links,
//! the role NICs, the fallback profile). The state service derives
//! `Operational` only when every enabled mandatory capability is verified
//! within its freshness window, so a stale or failed input degrades the
//! state by itself.

use crate::app::AppState;
use crate::areas::proxy_ca_cache::cache;
use vop_contracts::guest::{GuestHealth, GuestServiceName as S};
use vop_domain::capability::{CapStatus, Capability, CapabilityId as C};
use vop_domain::config::DesiredConfig;
use vop_domain::policy::FailurePolicy;

/// Capabilities verified by the lifecycle area, with (enabled, mandatory)
/// for `cfg`.
pub fn owned(cfg: &DesiredConfig) -> Vec<(C, bool, bool)> {
    let v6 = cfg.protected_networks().iter().any(|n| n.v6.is_some());
    let fail_open = cfg.failure.policy == FailurePolicy::FailOpen;
    vec![
        (C::Hypervisor, true, true),
        (C::Vm, true, true),
        (C::GuestAgent, true, true),
        (C::Management, true, true),
        (C::Wan, true, true),
        (C::Lan, true, true),
        (C::Firewall, true, true),
        (C::Routing4, true, true),
        (C::Routing6, v6, true),
        (C::Nat4, true, true),
        (C::Dhcp4, true, true),
        (C::Dhcp6Ra, v6, true),
        (C::Dns, true, true),
        (C::Vlan, !cfg.vlans.is_empty(), true),
        (C::IdsNetwork, true, true),
        (C::IdsPayload, true, true),
        (C::Proxy, true, true),
        (C::TlsInspection, true, true),
        (C::Icap, true, true),
        (C::Antivirus, true, true),
        (
            C::Cache,
            cfg.cache.enabled,
            cfg.cache.enabled && cfg.cache.mandatory,
        ),
        // FAIL-001: a selected fail-open path is mandatory, so the state is
        // Operational only once the fallback profile passed validation.
        (C::Fallback, fail_open, fail_open),
    ]
}

fn configure(c: &mut Capability, enabled: bool, mandatory: bool) {
    c.enabled = enabled;
    c.mandatory = enabled && mandatory;
    if !enabled {
        c.mark(CapStatus::Disabled, "Disabled by configuration");
    } else if c.status == CapStatus::Disabled {
        c.mark(CapStatus::Unknown, "Awaiting verification");
    }
}

/// Registers the owned capabilities for `cfg`. A capability already
/// registered keeps its verification and only takes the new enablement.
pub fn register(ctx: &AppState, cfg: &DesiredConfig) {
    for (id, enabled, mandatory) in owned(cfg) {
        if ctx.state.capability(id).is_some() {
            ctx.state
                .update_capability(id, |c| configure(c, enabled, mandatory));
        } else {
            ctx.state
                .register_capability(Capability::unknown(id, enabled, mandatory));
        }
    }
}

/// Records one verification result (ignored for unregistered or disabled
/// capabilities).
pub fn mark(ctx: &AppState, id: C, ok: bool, detail: &str) {
    let now = ctx.clock.now();
    ctx.state.update_capability(id, |c| {
        if c.status == CapStatus::Disabled {
            return;
        }
        if ok {
            c.mark_verified(now, detail);
        } else {
            c.mark(CapStatus::Failed, detail);
        }
    });
}

/// Records the guestd heartbeat.
pub fn heartbeat(ctx: &AppState, ok: bool) {
    let d = if ok {
        "guestd answers over the management link"
    } else {
        "guestd does not answer"
    };
    mark(ctx, C::GuestAgent, ok, d);
    mark(ctx, C::Management, ok, d);
}

fn running(h: &GuestHealth, names: &[S]) -> bool {
    names.iter().all(|n| h.is_running(*n))
}

fn detail(ok: bool, what: &str) -> String {
    if ok {
        format!("{what} running")
    } else {
        format!("{what} not running")
    }
}

/// Verifies the guest capabilities from `/v1/health`. `links_up` is the
/// state of the VM's WAN/LAN links (forwarding capabilities need them).
pub fn from_guest_health(ctx: &AppState, h: &GuestHealth, links_up: bool) {
    let pf = h.pf_enabled && h.is_running(S::Pf);
    mark(
        ctx,
        C::Firewall,
        pf,
        if pf { "pf enabled" } else { "pf disabled" },
    );
    let fwd = pf && links_up;
    let fwd_detail = if !links_up {
        "VM forwarding links are down"
    } else if pf {
        "pf enabled, links up"
    } else {
        "pf disabled"
    };
    for id in [C::Routing4, C::Routing6, C::Nat4, C::Vlan] {
        mark(ctx, id, fwd, fwd_detail);
    }
    let dhcp = h.is_running(S::Dhcp);
    mark(ctx, C::Dhcp4, dhcp, &detail(dhcp, "DHCP"));
    mark(ctx, C::Dhcp6Ra, dhcp, &detail(dhcp, "DHCPv6/RA"));
    let dns = h.is_running(S::Unbound);
    mark(ctx, C::Dns, dns, &detail(dns, "Unbound"));
    let checks: [(C, &[S], &str); 6] = [
        (C::IdsNetwork, &[S::SuricataNetwork], "network Suricata"),
        (
            C::IdsPayload,
            &[S::SuricataPayload, S::Icapd],
            "payload Suricata",
        ),
        (C::Proxy, &[S::Squid], "Squid"),
        (
            C::TlsInspection,
            &[S::Squid, S::Icapd],
            "Squid and vop-icapd",
        ),
        (C::Icap, &[S::Icapd, S::CIcap], "vop-icapd and c-icap"),
        (C::Antivirus, &[S::Clamd, S::CIcap], "clamd and c-icap"),
    ];
    for (id, names, what) in checks {
        let ok = running(h, names);
        mark(ctx, id, ok, &detail(ok, what));
    }
    let mounted = cache::observe_guest_disks(ctx, Some(h)).is_some();
    // A live apply can change this preference without restarting the VM.
    // The cache gate only affects Operational. In particular, never feed
    // a store failure into the proxy/inspection outage path.
    let mut needs_mount = false;
    if let Some((_, cfg)) = super::support::applied(ctx) {
        needs_mount = cfg.resources.cache_disk.get() > 0;
        ctx.state.update_capability(C::Cache, |c| {
            configure(c, cfg.cache.enabled, cfg.cache.mandatory)
        });
    }
    let (ok, why) = cache_check(h, needs_mount && !mounted, cache::admission_blocked(ctx));
    mark(ctx, C::Cache, ok, why);
}

fn cache_check(h: &GuestHealth, missing_disk: bool, admission_blocked: bool) -> (bool, &str) {
    if !h.is_running(S::Squid) {
        return (false, "Squid is not running");
    }
    if missing_disk {
        return (
            false,
            "Dedicated cache filesystem unverified. Check the disk and VM restart.",
        );
    }
    if admission_blocked {
        return (
            false,
            "Cache admission suspended or awaiting guest confirmation",
        );
    }
    match h.services.iter().find(|s| s.name == S::SquidCache) {
        Some(s) if !s.detail.is_empty() => (s.running, s.detail.as_str()),
        Some(s) => (
            s.running,
            if s.running {
                "Cache store verified"
            } else {
                "Cache store check failed"
            },
        ),
        None => (
            false,
            "Cache storage probe unavailable. Update the guest agent.",
        ),
    }
}

/// The guest stopped answering: every guest-derived capability is failed.
pub fn guest_lost(ctx: &AppState, why: &str) {
    cache::observe_guest_disks(ctx, None);
    heartbeat(ctx, false);
    for id in [
        C::Firewall,
        C::Routing4,
        C::Routing6,
        C::Nat4,
        C::Vlan,
        C::Dhcp4,
        C::Dhcp6Ra,
        C::Dns,
        C::IdsNetwork,
        C::IdsPayload,
        C::Proxy,
        C::TlsInspection,
        C::Icap,
        C::Antivirus,
        C::Cache,
    ] {
        mark(ctx, id, false, why);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes::healthy_guest;

    #[test]
    fn enabled_cache_is_required_by_default_and_squid_alone_is_insufficient() {
        let mut cfg = crate::testkit::valid_config();
        let requirement =
            |cfg: &DesiredConfig| owned(cfg).into_iter().find(|r| r.0 == C::Cache).unwrap();
        assert_eq!(requirement(&cfg), (C::Cache, true, true));
        cfg.cache.enabled = false;
        assert_eq!(requirement(&cfg), (C::Cache, false, false));
        cfg.cache.enabled = true;
        cfg.cache.mandatory = false;
        assert_eq!(requirement(&cfg), (C::Cache, true, false));
        let mut h = healthy_guest();
        assert!(cache_check(&h, false, false).0);
        assert!(!cache_check(&h, true, false).0);
        assert!(!cache_check(&h, false, true).0);
        let store = h
            .services
            .iter_mut()
            .find(|s| s.name == S::SquidCache)
            .expect("healthy guest includes the store");
        store.running = false;
        store.detail = "store unavailable".into();
        assert_eq!(cache_check(&h, false, false), (false, "store unavailable"));
        h.services.retain(|s| s.name != S::SquidCache);
        assert!(!cache_check(&h, false, false).0);
        assert!(h.is_running(S::Squid));
    }

    #[tokio::test]
    async fn register_verify_and_lose() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let mut cfg = crate::testkit::valid_config();
        register(ctx, &cfg);
        assert_eq!(ctx.state.capability(C::Vlan).map(|c| c.enabled), Some(true));
        cfg.vlans.clear();
        register(ctx, &cfg);
        assert_eq!(
            ctx.state.capability(C::Vlan).map(|c| c.status),
            Some(CapStatus::Disabled)
        );
        mark(ctx, C::Vlan, true, "ignored while disabled");
        assert_eq!(
            ctx.state.capability(C::Vlan).map(|c| c.status),
            Some(CapStatus::Disabled)
        );
        cfg.vlans = crate::testkit::valid_config().vlans;
        register(ctx, &cfg);
        assert_eq!(
            ctx.state.capability(C::Vlan).map(|c| c.status),
            Some(CapStatus::Unknown)
        );
        heartbeat(ctx, true);
        let h = healthy_guest();
        from_guest_health(ctx, &h, true);
        for id in [
            C::Firewall,
            C::Routing4,
            C::Proxy,
            C::Antivirus,
            C::Dns,
            C::Cache,
        ] {
            assert_eq!(
                ctx.state.capability(id).map(|c| c.status),
                Some(CapStatus::Verified),
                "{id:?}"
            );
        }
        from_guest_health(ctx, &h, false);
        assert_eq!(
            ctx.state.capability(C::Routing4).map(|c| c.status),
            Some(CapStatus::Failed)
        );
        let mut down = h.clone();
        down.pf_enabled = false;
        from_guest_health(ctx, &down, true);
        assert!(
            ctx.state
                .capability(C::Routing4)
                .map(|c| c.detail)
                .unwrap_or_default()
                .contains("pf disabled")
        );
        guest_lost(ctx, "gone");
        assert_eq!(
            ctx.state.capability(C::GuestAgent).map(|c| c.status),
            Some(CapStatus::Failed)
        );
        assert_eq!(
            ctx.state.capability(C::Proxy).map(|c| c.status),
            Some(CapStatus::Failed)
        );
    }
}
