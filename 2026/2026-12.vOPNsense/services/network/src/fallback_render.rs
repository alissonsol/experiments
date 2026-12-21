//! Requirements: FAIL-004, FAIL-005, FAIL-003, NET-003, NET-005, NET-006, NET-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4252ad9b-46b4-4e19-8da9-162541bc42dd
//!
//! Fail-open fallback profile (design 13.3): every file the host needs to
//! take over routing when the VM fails, pre-rendered from the desired
//! configuration and the latest guest lease snapshot, with SHA-256
//! checksums. The files use the profile-directory layout that
//! `vopnsense-privileged` validates and applies
//! (`FallbackActivate{profile_id}` / `FallbackDeactivate`, see
//! [`crate::helper_profile`]). The helper's order is fixed; the
//! [`ActivationStep`] / [`DeactivationStep`] lists describe it for the
//! controller, the GUI and the tests. The controller regenerates the
//! profile on every config apply and every 60 s; an unchanged input
//! renders a byte-identical profile with the same `profile_id`.
//!
//! The profile contains no secret: the PPPoE password is referenced by its
//! [`SecretRef`]; the controller writes it into the profile directory
//! (`pppoe.secret`, 0600) with
//! [`crate::sys::ProfileStore::write_pppoe_secret`] before activation.

use crate::dnsmasq::render_dnsmasq;
use crate::error::{NetworkError, Result};
use crate::files::{RenderedFile, manifest, sha256_hex};
use crate::helper_profile::{
    BRIDGE_NFT_FILE, BRIDGE_RESTORE_NFT_FILE, EXPORTED_LEASES_FILE, HelperProfile, NFT_FILE,
    PPPOE_SECRET_FILE, PROFILE_JSON, ROUTE_GUARD_NFT_FILE, helper_profile, map_networkd,
};
use crate::lan::render_lan_networkd;
use crate::model::{
    BR_LAN, BR_WAN, DNSMASQ_CONF_PATH, DNSMASQ_LEASEFILE, DNSMASQ_PIDFILE, DNSMASQ_UNIT, HostNics,
    PPP_OPTIONS_PATH, PPP_UNIT, protected_nets, wan_ifaces,
};
use crate::nft::{
    NftFamily, NftTable, TABLE_FALLBACK, bridge_table_fallback, bridge_table_with_client,
    fallback_table, route_guard, route_guard_off,
};
use crate::sysctl::{
    SysctlSetting, fallback_activation, fallback_deactivation, fallback_sysctl_limitations,
};
use crate::wan::{render_wan_networkd, wan_identity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use vop_contracts::guest::Leases;
use vop_contracts::privileged::{PrivOp, validate_ident};
use vop_domain::capability::CapabilityId;
use vop_domain::config::{DesiredConfig, V6Addressing, WanMode};
use vop_domain::network::MacAddr;
use vop_domain::{RevisionId, SecretRef, UtcTimestamp};

/// Verification deadline after activation (design 13.3: ≤ t0+30 s).
pub const VERIFY_DEADLINE_SECS: u32 = 30;

/// Protections absent while failed open (design 13.3 entry event).
pub const ABSENT_PROTECTIONS: [CapabilityId; 6] = [
    CapabilityId::IdsNetwork,
    CapabilityId::IdsPayload,
    CapabilityId::TlsInspection,
    CapabilityId::Antivirus,
    CapabilityId::Proxy,
    CapabilityId::Cache,
];

/// Host facts the profile depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackContext {
    /// Physical NIC names.
    pub nics: HostNics,
    /// Guest vtnet0 MAC (the libvirt WAN NIC MAC).
    pub guest_wan_mac: MacAddr,
    /// Guest vtnet1 MAC.
    pub guest_lan_mac: MacAddr,
    /// Host veth of the probe namespace, if used (normal bridge table).
    pub probe_port: Option<String>,
    /// Render time (lease expiry filter; not part of the checksum).
    pub now: UtcTimestamp,
}

/// A post-activation check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "check", rename_all = "snake_case")]
pub enum VerifyCheck {
    /// The WAN interface has an address of the configured family.
    WanAddress {
        /// Interface.
        iface: String,
    },
    /// The upstream gateway answers (ARP/ND or PPP LCP).
    UpstreamGateway {
        /// Interface.
        iface: String,
    },
    /// A gateway address is present.
    LanAddress {
        /// Interface.
        iface: String,
        /// Address.
        addr: IpAddr,
    },
    /// A unit is active.
    UnitActive {
        /// Unit.
        unit: String,
    },
}

/// One activation step (design 13.3 timeline).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum ActivationStep {
    /// Remove the VM taps from the bridges if present.
    DetachVmTaps {
        /// Taps.
        taps: Vec<String>,
    },
    /// Load nft tables atomically, in order: the fallback table, the
    /// fail-open bridge variant, then the removal of the route guard
    /// (`inet vopnsense_failclosed`), so nothing routes before the
    /// fallback policy exists.
    LoadNft {
        /// Tables.
        tables: Vec<NftTable>,
    },
    /// Record the current values of `keys` (read from `/proc/sys`) in the
    /// helper's fallback state, before [`ActivationStep::ApplySysctls`]
    /// changes them. [`DeactivationStep::RevertSysctls`] restores exactly
    /// these values, so host forwarding that was on before (libvirt NAT,
    /// containers, other routing) stays on after fail-open (NET-010). A key
    /// that does not exist yet (e.g. a VLAN device created later) is
    /// recorded as absent.
    CaptureSysctls {
        /// Keys, in activation order.
        keys: Vec<String>,
    },
    /// Apply sysctls.
    ApplySysctls {
        /// Settings.
        settings: Vec<SysctlSetting>,
    },
    /// Install profile files at their install paths.
    InstallFiles {
        /// Profile-relative paths.
        rel_paths: Vec<String>,
    },
    /// Set an interface MAC.
    SetMac {
        /// Interface.
        iface: String,
        /// MAC.
        mac: MacAddr,
    },
    /// `networkctl reload`.
    ReloadNetworkd,
    /// `networkctl reconfigure <ifaces>`.
    Reconfigure {
        /// Interfaces.
        ifaces: Vec<String>,
    },
    /// Gratuitous ARP / unsolicited NA for the gateway addresses.
    AnnounceGateway {
        /// Interface.
        iface: String,
        /// Addresses known at render time (tracked IPv6 prefixes are
        /// announced by the helper once assigned).
        addrs: Vec<IpAddr>,
    },
    /// The controller resolves the secret and writes the password into the
    /// profile directory before `FallbackActivate`
    /// ([`crate::sys::ProfileStore::write_pppoe_secret`]); the helper reads
    /// it and renders its root-only pppd options file.
    WritePppoeSecret {
        /// Destination, relative to the profile directory.
        path: PathBuf,
        /// Secret reference.
        secret: SecretRef,
    },
    /// Start a transient unit with a fixed argv.
    StartUnit {
        /// Unit name.
        unit: String,
        /// argv.
        argv: Vec<String>,
    },
    /// Verify within the deadline.
    Verify {
        /// Deadline in seconds from activation start.
        deadline_secs: u32,
        /// Checks.
        checks: Vec<VerifyCheck>,
    },
}

/// One deactivation step (design 13.3 exit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum DeactivationStep {
    /// Stop a transient unit; optionally keep its lease file for import
    /// into the guest (`guestd /v1/leases/import`).
    StopUnit {
        /// Unit.
        unit: String,
        /// Where the helper exports the final leases, relative to the
        /// profile directory (`dnsmasq.leases.final`).
        export_leases: Option<PathBuf>,
    },
    /// Remove files.
    RemoveFiles {
        /// Absolute paths.
        paths: Vec<PathBuf>,
    },
    /// Delete links created for the fallback.
    DeleteLinks {
        /// Interfaces.
        names: Vec<String>,
    },
    /// Remove the gateway addresses added at activation from these
    /// interfaces.
    FlushAddresses {
        /// Interfaces.
        ifaces: Vec<String>,
    },
    /// Restore the MAC recorded at activation.
    RestoreMac {
        /// Interfaces.
        ifaces: Vec<String>,
    },
    /// `networkctl reload`.
    ReloadNetworkd,
    /// Restore the values recorded by [`ActivationStep::CaptureSysctls`]
    /// for each key of `defaults`, in this order. `defaults` (value `0`)
    /// is used only for a key without a recorded value (capture lost, e.g.
    /// helper state wiped) and for keys recorded as absent whose interface
    /// still exists.
    RevertSysctls {
        /// Keys in revert order with their last-resort values.
        defaults: Vec<SysctlSetting>,
    },
    /// Load nft tables, in order: normal bridge confinement, the route
    /// guard (before the fallback table goes, so there is no unguarded
    /// moment), fallback removal.
    LoadNft {
        /// Tables.
        tables: Vec<NftTable>,
    },
}

/// The pre-rendered fail-open profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackProfile {
    /// Identifier `r<revision>-<12 hex of the manifest hash>`.
    pub profile_id: String,
    /// Configuration revision.
    pub revision: RevisionId,
    /// Render time.
    pub generated_at: UtcTimestamp,
    /// `profile.json` as the helper reads it (also in [`Self::files`]).
    pub helper: HelperProfile,
    /// Every file of the profile directory at its helper-layout path
    /// (`profile.json`, nft rulesets, dnsmasq, networkd drop-ins and VLAN
    /// files).
    pub files: Vec<RenderedFile>,
    /// `rel_path -> sha256`.
    pub checksums: BTreeMap<String, String>,
    /// SHA-256 of the manifest (sorted `sha256  rel_path` lines).
    pub manifest_sha256: String,
    /// Activation steps.
    pub activation: Vec<ActivationStep>,
    /// Deactivation steps.
    pub deactivation: Vec<DeactivationStep>,
    /// Protections absent while failed open.
    pub absent_protections: Vec<CapabilityId>,
    /// Disclosed limitations of this profile.
    pub limitations: Vec<String>,
}

impl FallbackProfile {
    /// File by profile-relative path.
    pub fn file(&self, rel_path: &str) -> Option<&RenderedFile> {
        self.files.iter().find(|f| f.rel_path == rel_path)
    }

    /// Recomputes every checksum and the manifest hash.
    pub fn verify_checksums(&self) -> Result<()> {
        if self.checksums.len() != self.files.len() {
            return Err(NetworkError::Checksum("file list".into()));
        }
        for f in &self.files {
            if self.checksums.get(&f.rel_path) != Some(&f.sha256()) {
                return Err(NetworkError::Checksum(f.rel_path.clone()));
            }
        }
        if sha256_hex(manifest(&self.files).as_bytes()) != self.manifest_sha256 {
            return Err(NetworkError::Checksum("manifest".into()));
        }
        Ok(())
    }

    /// The `sha256sum`-style manifest.
    pub fn manifest(&self) -> String {
        manifest(&self.files)
    }

    /// True if the rendered content differs from `other` (the render time
    /// is ignored).
    pub fn content_differs(&self, other: &FallbackProfile) -> bool {
        self.manifest_sha256 != other.manifest_sha256
    }

    /// The privileged activation operation.
    pub fn activate_op(&self) -> PrivOp {
        PrivOp::FallbackActivate {
            profile_id: self.profile_id.clone(),
        }
    }
}

fn push_unique(v: &mut Vec<String>, items: impl IntoIterator<Item = String>) {
    for i in items {
        if !v.contains(&i) {
            v.push(i);
        }
    }
}

fn nft_file(rel: &str, t: &NftTable) -> RenderedFile {
    RenderedFile::new(rel, None, 0o600, t.ruleset.clone())
}

/// Renders the fallback profile.
pub fn render_fallback_profile(
    cfg: &DesiredConfig,
    leases: &Leases,
    ctx: &FallbackContext,
) -> Result<FallbackProfile> {
    let wan_mac = cfg.wan.mac.unwrap_or(ctx.guest_wan_mac);
    let lan_mac = ctx.guest_lan_mac;
    let wan = wan_ifaces(cfg);
    let nets = protected_nets(cfg);
    // The role NICs must be known: the normal bridge table restored at
    // deactivation names them.
    let _ = HostNics::new(ctx.nics.wan.clone(), ctx.nics.lan.clone())?;
    if cfg.interfaces.wan.is_none() || cfg.interfaces.lan.is_none() {
        return Err(NetworkError::MissingRole(if cfg.interfaces.wan.is_none() {
            "wan"
        } else {
            "lan"
        }));
    }
    let mut limitations: Vec<String> = vec![
        "inspection (network and payload IDS/IPS, TLS inspection, antivirus, proxy, cache) is absent while failed open".into(),
        "explicit-proxy clients may be unavailable until the proxy returns (Q89-A)".into(),
        "existing connections may reset on entry and exit".into(),
    ];

    // networkd: bridge drop-ins and VLAN/PPPoE link files.
    let id = wan_identity(cfg, leases, wan_mac);
    push_unique(&mut limitations, id.limitations.clone());
    let mut lim = Vec::new();
    let mut rendered = render_wan_networkd(cfg, &id, wan_mac, &mut lim)?;
    rendered.extend(render_lan_networkd(cfg, lan_mac, &mut lim)?);
    push_unique(&mut limitations, lim);
    let networkd = map_networkd(&rendered)?;
    if nets.iter().any(|n| {
        matches!(
            n.net.v6.as_ref().map(|v| &v.addressing),
            Some(V6Addressing::Track { .. })
        )
    }) {
        push_unique(
            &mut limitations,
            ["tracked IPv6 prefixes use ::1 as the fallback gateway address; the router link-local address (EUI-64 of the guest MAC) is preserved".to_owned()],
        );
    }
    push_unique(&mut limitations, fallback_sysctl_limitations(cfg));

    let dns = render_dnsmasq(cfg, leases, ctx.now)?;
    push_unique(&mut limitations, dns.limitations.clone());

    // nft.
    let bridge_fb = bridge_table_fallback()?;
    let fb = fallback_table(cfg)?;
    let fb_remove = NftTable::removal(NftFamily::Inet, TABLE_FALLBACK)?;
    let bridge_normal = bridge_table_with_client(
        &ctx.nics,
        ctx.probe_port.as_deref(),
        cfg.lan.host_ipv4.is_some(),
    )?;
    let guard = route_guard()?;
    let guard_remove = route_guard_off()?;

    // profile.json in the helper's schema.
    let sysctls = fallback_activation(cfg)?;
    let helper = helper_profile(cfg, wan_mac, lan_mac, sysctls.clone())?;
    let mut helper_json = serde_json::to_string_pretty(&helper)
        .map_err(|e| NetworkError::invalid("profile.json", e.to_string()))?;
    helper_json.push('\n');

    let mut files: Vec<RenderedFile> = vec![
        RenderedFile::new(PROFILE_JSON, None, 0o600, helper_json),
        nft_file(NFT_FILE, &fb),
        nft_file(BRIDGE_NFT_FILE, &bridge_fb),
        nft_file(BRIDGE_RESTORE_NFT_FILE, &bridge_normal),
        nft_file(ROUTE_GUARD_NFT_FILE, &guard),
        dns.conf.clone(),
        dns.leases.clone(),
    ];
    files.extend(networkd.iter().cloned());

    // Activation steps, in the helper's order (`FallbackActivate`).
    let mut activation = Vec::new();
    if let WanMode::Pppoe { secret, .. } = &cfg.wan.mode4 {
        activation.push(ActivationStep::WritePppoeSecret {
            path: PathBuf::from(PPPOE_SECRET_FILE),
            secret: secret.clone(),
        });
    }
    activation.extend([
        ActivationStep::CaptureSysctls {
            keys: sysctls.iter().map(|s| s.key.clone()).collect(),
        },
        ActivationStep::DetachVmTaps {
            taps: helper.vm_taps.clone(),
        },
        ActivationStep::LoadNft {
            tables: vec![fb, bridge_fb, guard_remove],
        },
        ActivationStep::SetMac {
            iface: BR_WAN.into(),
            mac: wan_mac,
        },
        ActivationStep::SetMac {
            iface: BR_LAN.into(),
            mac: lan_mac,
        },
        ActivationStep::InstallFiles {
            rel_paths: networkd.iter().map(|f| f.rel_path.clone()).collect(),
        },
        ActivationStep::ReloadNetworkd,
    ]);
    let mut checks = vec![
        VerifyCheck::WanAddress {
            iface: wan.l3.clone(),
        },
        VerifyCheck::UpstreamGateway {
            iface: wan.l3.clone(),
        },
    ];
    for n in &nets {
        let addrs: Vec<IpAddr> = helper
            .addresses
            .iter()
            .filter(|a| a.iface == n.host_if)
            .map(|a| a.cidr.addr())
            .collect();
        checks.extend(addrs.iter().map(|a| VerifyCheck::LanAddress {
            iface: n.host_if.clone(),
            addr: *a,
        }));
        activation.push(ActivationStep::AnnounceGateway {
            iface: n.host_if.clone(),
            addrs,
        });
    }
    activation.push(ActivationStep::StartUnit {
        unit: DNSMASQ_UNIT.into(),
        argv: vec![
            "dnsmasq".into(),
            "--keep-in-foreground".into(),
            format!("--conf-file={DNSMASQ_CONF_PATH}"),
            format!("--dhcp-leasefile={DNSMASQ_LEASEFILE}"),
            format!("--pid-file={DNSMASQ_PIDFILE}"),
        ],
    });
    checks.push(VerifyCheck::UnitActive {
        unit: DNSMASQ_UNIT.into(),
    });
    if wan.pppoe {
        activation.push(ActivationStep::StartUnit {
            unit: PPP_UNIT.into(),
            argv: vec![
                "pppd".into(),
                "file".into(),
                PPP_OPTIONS_PATH.into(),
                "nodetach".into(),
            ],
        });
        checks.push(VerifyCheck::UnitActive {
            unit: PPP_UNIT.into(),
        });
    } else {
        activation.push(ActivationStep::Reconfigure {
            ifaces: vec![BR_WAN.into()],
        });
    }
    activation.push(ActivationStep::ApplySysctls { settings: sysctls });
    activation.push(ActivationStep::Verify {
        deadline_secs: VERIFY_DEADLINE_SECS,
        checks,
    });

    // Deactivation steps, in the helper's order (`FallbackDeactivate`).
    let mut deactivation = vec![DeactivationStep::StopUnit {
        unit: DNSMASQ_UNIT.into(),
        export_leases: Some(PathBuf::from(EXPORTED_LEASES_FILE)),
    }];
    if wan.pppoe {
        deactivation.push(DeactivationStep::StopUnit {
            unit: PPP_UNIT.into(),
            export_leases: None,
        });
    }
    let mut addr_ifaces = Vec::new();
    push_unique(
        &mut addr_ifaces,
        helper.addresses.iter().map(|a| a.iface.clone()),
    );
    deactivation.push(DeactivationStep::FlushAddresses {
        ifaces: addr_ifaces,
    });
    deactivation.push(DeactivationStep::RestoreMac {
        ifaces: vec![BR_WAN.into(), BR_LAN.into()],
    });
    deactivation.push(DeactivationStep::RemoveFiles {
        paths: networkd
            .iter()
            .filter_map(|f| f.install_path.clone())
            .collect(),
    });
    deactivation.push(DeactivationStep::ReloadNetworkd);
    let mut links: Vec<String> = nets
        .iter()
        .filter(|n| n.vlan.is_some())
        .map(|n| n.host_if.clone())
        .collect();
    if wan.link != BR_WAN {
        links.push(wan.link.clone());
    }
    deactivation.push(DeactivationStep::DeleteLinks { names: links });
    deactivation.push(DeactivationStep::LoadNft {
        tables: vec![bridge_normal, guard, fb_remove],
    });
    deactivation.push(DeactivationStep::RevertSysctls {
        defaults: fallback_deactivation(cfg, &BTreeMap::new())?,
    });

    let checksums: BTreeMap<String, String> = files
        .iter()
        .map(|f| (f.rel_path.clone(), f.sha256()))
        .collect();
    if checksums.len() != files.len() {
        return Err(NetworkError::invalid("profile", "duplicate file path"));
    }
    let manifest_sha256 = sha256_hex(manifest(&files).as_bytes());
    let profile_id = format!(
        "r{}-{}",
        cfg.revision.0,
        manifest_sha256.get(..12).unwrap_or_default()
    );
    validate_ident("profile_id", &profile_id)
        .map_err(|e| NetworkError::invalid("profile_id", e.to_string()))?;
    Ok(FallbackProfile {
        profile_id,
        revision: cfg.revision,
        generated_at: ctx.now,
        helper,
        files,
        checksums,
        manifest_sha256,
        activation,
        deactivation,
        absent_protections: ABSENT_PROTECTIONS.to_vec(),
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networkd::UnitFile;
    use crate::test_fixtures::{
        NOW, dual_stack, guest_lan_mac, guest_wan_mac, leases, pppoe, static_wan,
    };

    pub(crate) fn ctx() -> FallbackContext {
        FallbackContext {
            nics: HostNics::new("enp1s0", "enp2s0").expect("nics"),
            guest_wan_mac: guest_wan_mac(),
            guest_lan_mac: guest_lan_mac(),
            probe_port: Some("vop-probe".into()),
            now: NOW,
        }
    }

    #[test]
    fn dual_stack_profile() {
        let p = render_fallback_profile(&dual_stack(), &leases(), &ctx()).expect("profile");
        p.verify_checksums().expect("checksums");
        assert!(p.profile_id.starts_with("r42-"));
        validate_ident("profile_id", &p.profile_id).expect("ident");
        assert!(p.activate_op().validate().is_ok());
        assert_eq!(p.absent_protections.len(), 6);
        // Every nft table in the steps passes the privileged grammar.
        for s in &p.activation {
            if let ActivationStep::LoadNft { tables } = s {
                tables.iter().for_each(|t| t.validate().expect("valid"));
                assert!(tables.iter().all(|t| t.priv_op().validate().is_ok()));
            }
            if let ActivationStep::ApplySysctls { settings } = s {
                assert!(settings.iter().all(|x| x.priv_op().validate().is_ok()));
            }
        }
        // Gateway identity: MACs and addresses.
        assert!(p.activation.contains(&ActivationStep::SetMac {
            iface: "br-lan".into(),
            mac: guest_lan_mac()
        }));
        let dropin = "networkd/90-vopnsense-br-lan.network.d/50-vopnsense-fallback.conf";
        let br = UnitFile::parse(&p.file(dropin).expect("br-lan").content).expect("parse");
        assert_eq!(br.get("Link", "MACAddress"), Some("52:54:00:aa:00:02"));
        assert!(
            br.sections_named("Match").is_empty(),
            "drop-ins never change the match"
        );
        // Helper layout: no competing bridge .network files.
        assert!(p.file("networkd/90-vopnsense-br-lan.network").is_none());
        assert!(
            p.file("networkd/90-vopnsense-fallback-br-lan.20.netdev")
                .is_some()
        );
        let json: crate::helper_profile::HelperProfile =
            serde_json::from_str(&p.file("profile.json").expect("profile.json").content)
                .expect("helper json");
        assert_eq!(json, p.helper);
        assert_eq!(
            json.sysctls.first().map(|s| s.key.as_str()),
            Some("net.ipv4.ip_forward")
        );
        for f in [
            "nftables.nft",
            "bridge.nft",
            "bridge-restore.nft",
            "failclosed.nft",
            "dnsmasq.conf",
            "dnsmasq.leases",
        ] {
            assert!(p.file(f).is_some(), "{f}");
        }
        // The route guard goes only once the fallback policy is loaded and
        // returns before the fallback table is removed.
        assert_eq!(
            p.file("failclosed.nft").expect("route guard").content,
            route_guard().expect("guard").ruleset
        );
        let names = |tables: &[NftTable]| -> Vec<(String, bool)> {
            tables
                .iter()
                .map(|t| (t.name.clone(), t.ruleset.contains("chain")))
                .collect()
        };
        let load = p.activation.iter().find_map(|s| match s {
            ActivationStep::LoadNft { tables } => Some(names(tables)),
            _ => None,
        });
        assert_eq!(
            load,
            Some(vec![
                ("vopnsense_fallback".to_owned(), true),
                ("vopnsense_bridge".to_owned(), true),
                ("vopnsense_failclosed".to_owned(), false),
            ])
        );
        let unload = p.deactivation.iter().find_map(|s| match s {
            DeactivationStep::LoadNft { tables } => Some(names(tables)),
            _ => None,
        });
        assert_eq!(
            unload,
            Some(vec![
                ("vopnsense_bridge".to_owned(), true),
                ("vopnsense_failclosed".to_owned(), true),
                ("vopnsense_fallback".to_owned(), false),
            ])
        );
        assert!(
            p.file("nftables.nft")
                .expect("nft")
                .content
                .contains("table inet vopnsense_fallback")
        );
        assert!(
            !p.file("dnsmasq.conf")
                .expect("conf")
                .content
                .contains("leasefile")
        );
        // Secret-free.
        let json = serde_json::to_string(&p).expect("json");
        assert!(!json.contains("password"));
        // Deterministic and lease-sensitive.
        let again = render_fallback_profile(
            &dual_stack(),
            &leases(),
            &FallbackContext {
                now: NOW.plus_secs(1),
                ..ctx()
            },
        )
        .expect("again");
        assert!(!p.content_differs(&again));
        assert_eq!(p.profile_id, again.profile_id);
        let mut l = leases();
        l.dhcp4.truncate(1);
        let other = render_fallback_profile(&dual_stack(), &l, &ctx()).expect("other");
        assert!(p.content_differs(&other));
        assert_ne!(p.profile_id, other.profile_id);
        // Sysctls are captured right before they are changed and reverted
        // to the captured values (defaults are only a last resort).
        let cap = p
            .activation
            .iter()
            .position(|s| matches!(s, ActivationStep::CaptureSysctls { .. }))
            .expect("capture");
        let apply = p
            .activation
            .iter()
            .position(|s| matches!(s, ActivationStep::ApplySysctls { .. }))
            .expect("apply");
        assert!(cap < apply);
        let (ActivationStep::CaptureSysctls { keys }, ActivationStep::ApplySysctls { settings }) =
            (&p.activation[cap], &p.activation[apply])
        else {
            panic!("steps")
        };
        assert_eq!(
            keys,
            &settings.iter().map(|s| s.key.clone()).collect::<Vec<_>>()
        );
        let Some(DeactivationStep::RevertSysctls { defaults }) = p
            .deactivation
            .iter()
            .find(|s| matches!(s, DeactivationStep::RevertSysctls { .. }))
        else {
            panic!("revert")
        };
        let mut rev: Vec<String> = defaults.iter().map(|s| s.key.clone()).collect();
        rev.reverse();
        assert_eq!(&rev, keys, "every captured key is reverted");
        // IPv6 is routed in fail-open: force_forwarding per interface.
        assert!(
            keys.iter()
                .any(|k| k == "net.ipv6.conf.br-lan.20.force_forwarding")
        );
        assert!(
            !p.limitations
                .iter()
                .any(|l| l.contains("IPv6 is not routed"))
        );
        // Taps match the virtualization crate's names.
        assert_eq!(
            p.activation[1],
            ActivationStep::DetachVmTaps {
                taps: vec!["vop-wan".into(), "vop-lan".into()]
            }
        );
        // Deactivation removes the VLAN devices and restores normal files.
        assert!(p.deactivation.contains(&DeactivationStep::DeleteLinks {
            names: vec!["br-lan.20".into(), "br-lan.30".into()]
        }));
        assert!(p.manifest().lines().count() == p.files.len());
    }

    #[test]
    fn pppoe_and_static_profiles() {
        let p = render_fallback_profile(&pppoe(), &leases(), &ctx()).expect("pppoe");
        assert!(
            p.file("networkd/90-vopnsense-fallback-vop-ppp0.network")
                .is_some()
        );
        assert!(
            matches!(&p.helper.wan, crate::helper_profile::HelperWan::Pppoe { nic: Some(n), .. } if n == "br-wan.7")
        );
        assert!(p.activation.iter().any(|s| matches!(s, ActivationStep::WritePppoeSecret { secret, .. } if secret.as_str() == "wan-pppoe")));
        assert!(p.deactivation.contains(&DeactivationStep::DeleteLinks {
            names: vec!["br-lan.20".into(), "br-lan.30".into(), "br-wan.7".into()]
        }));
        let fb = p.file("nftables.nft").expect("nft");
        assert!(fb.content.contains("maxseg size set rt mtu"));
        let s = render_fallback_profile(&static_wan(), &leases(), &ctx()).expect("static");
        let br = UnitFile::parse(
            &s.file("networkd/90-vopnsense-br-wan.network.d/50-vopnsense-fallback.conf")
                .expect("br-wan")
                .content,
        )
        .expect("p");
        assert_eq!(
            br.get("Link", "MACAddress"),
            Some("02:aa:bb:cc:dd:01"),
            "configured WAN MAC wins"
        );
        assert!(s.activation.iter().any(
            |x| matches!(x, ActivationStep::AnnounceGateway { addrs, .. } if addrs.len() == 2)
        ));
    }

    #[test]
    fn checksum_tampering_detected() {
        let mut p = render_fallback_profile(&dual_stack(), &leases(), &ctx()).expect("profile");
        p.files[0].content.push('x');
        assert!(matches!(
            p.verify_checksums(),
            Err(NetworkError::Checksum(_))
        ));
        let mut p = render_fallback_profile(&dual_stack(), &leases(), &ctx()).expect("profile");
        p.manifest_sha256 = "0".repeat(64);
        assert!(p.verify_checksums().is_err());
        p.checksums.clear();
        assert!(p.verify_checksums().is_err());
        let mut c = dual_stack();
        c.interfaces.wan = None;
        assert!(render_fallback_profile(&c, &leases(), &ctx()).is_err());
        let mut c = dual_stack();
        c.interfaces.lan = None;
        assert!(render_fallback_profile(&c, &leases(), &ctx()).is_err());
    }
}
