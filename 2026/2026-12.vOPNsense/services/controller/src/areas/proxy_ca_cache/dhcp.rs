//! Requirements: PRX-003, PRX-006, CERT-004, NET-004, NET-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a4ae91-1430-4a9e-81c3-f85e8ef47f7b
//!
//! Discover DHCPv4 clients on protected networks. Only the selected
//! network, MAC and address cross the trust boundary on authorization.

use super::{applied_config, clients, conflict, store, unavailable};
use crate::api::extract::{Json, Operator};
use crate::app::AppState;
use crate::error::ApiResult;
use axum::extract::State;
use axum::response::Response;
use std::collections::BTreeMap;
use vop_contracts::api::{
    AuthorizeClientRequest, AuthorizeDhcpClients, DhcpClient, DhcpClientKey, DhcpClientList,
};
use vop_contracts::guest::{Lease4, Leases};
use vop_domain::UtcTimestamp;
use vop_domain::config::{DesiredConfig, NetCfg};
use vop_domain::enrollment::ClientKind;
use vop_domain::network::v4_usable_host;
use vop_domain::validation::is_valid_hostname;

const MAX_SELECTED: usize = 128;
// Two GUI refresh intervals. A stale snapshot can contain unexpired
// addresses that have already been released and reassigned.
const MAX_SNAPSHOT_AGE_MS: u64 = 60_000;

struct Snapshot {
    leases: Leases,
    cfg: DesiredConfig,
    clients: BTreeMap<DhcpClientKey, DhcpClient>,
}

/// Read the guest on both GET and POST. A GUI selection is never proof of
/// an active lease, and a disconnected guest cannot authorize a device.
async fn snapshot(ctx: &AppState) -> ApiResult<Snapshot> {
    let guest = ctx
        .ports
        .guest
        .client()
        .map_err(|_| unavailable("Connect the guest agent to discover DHCP clients."))?;
    let leases = guest.leases().await.map_err(|_| {
        unavailable("Could not read DHCP leases from the guest. Refresh and try again.")
    })?;
    if !ctx.ports.guest.is_current(&guest) {
        return Err(unavailable(
            "The guest connection changed. Refresh the DHCP client list.",
        ));
    }
    let now = ctx.clock.now();
    if now.millis_since(leases.collected_at).unsigned_abs() > MAX_SNAPSHOT_AGE_MS {
        return Err(unavailable(
            "The DHCP snapshot is out of date. Check the appliance clock and refresh.",
        ));
    }
    let cfg = applied_config(ctx)?;
    let bindings = store::list(&ctx.db)?;
    let clients = discover(&cfg, &leases, &bindings, now);
    Ok(Snapshot {
        leases,
        cfg,
        clients,
    })
}

fn eligible(cfg: &DesiredConfig, net: &NetCfg, lease: &Lease4) -> bool {
    let ip = lease.ip;
    net.dhcp4.as_ref().is_some_and(|d| d.enabled)
        && net.v4.is_some_and(|v4| v4_usable_host(&v4, ip))
        && net.gw4 != Some(ip)
        && cfg.lan.host_ipv4 != Some(ip)
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
        && lease.mac.is_valid_unicast()
}

fn reserved(net: &NetCfg, key: &DhcpClientKey) -> bool {
    net.reservations
        .iter()
        .any(|r| r.mac == key.mac && r.ip == key.ip)
}

fn discover(
    cfg: &DesiredConfig,
    leases: &Leases,
    bindings: &[store::Record],
    now: UtcTimestamp,
) -> BTreeMap<DhcpClientKey, DhcpClient> {
    // Collapse duplicate reports of the same renewal before checking for
    // ambiguous MAC or IP claims. The same MAC on another VLAN is distinct.
    let mut active = BTreeMap::new();
    let mut by_mac = BTreeMap::new();
    let mut by_ip = BTreeMap::new();
    for lease in leases.active4(now.max(leases.collected_at)) {
        let Some(net) = cfg.network(&lease.network) else {
            continue;
        };
        if !eligible(cfg, net, lease) {
            continue;
        }
        let key = DhcpClientKey {
            network: net.name.clone(),
            mac: lease.mac,
            ip: lease.ip,
        };
        let (_, latest) = active.entry(key).or_insert_with(|| {
            *by_mac.entry((&net.name, lease.mac)).or_insert(0) += 1;
            *by_ip.entry(lease.ip).or_insert(0) += 1;
            (net, lease)
        });
        if latest.expires_at < lease.expires_at {
            *latest = lease;
        }
    }

    let mut rows = BTreeMap::new();
    for (key, (net, lease)) in active {
        let needs_reservation = !net.managed_network && !reserved(net, &key);
        let guest_maps = leases
            .static_maps
            .iter()
            .filter(|map| map.network == net.name)
            .map(|map| &map.reservation);
        let blocked = if by_mac[&(&net.name, key.mac)] > 1 || by_ip[&key.ip] > 1 {
            Some("Multiple active leases claim this MAC or IPv4 address.")
        } else if bindings.iter().filter_map(|(_, b)| b.as_ref()).any(|b| {
            (b.network_id == net.name && b.mac == key.mac) || b.dhcp4_reservation == Some(key.ip)
        }) {
            Some("This MAC or IPv4 address is already bound to a client.")
        } else if net
            .reservations
            .iter()
            .chain(guest_maps)
            .any(|r| (r.mac == key.mac) != (r.ip == key.ip))
        {
            Some("A DHCP reservation assigns this MAC or IPv4 address to another device.")
        } else {
            None
        };
        let hostname = lease
            .hostname
            .as_ref()
            .filter(|name| name.len() <= clients::MAX_NAME_LEN && is_valid_hostname(name))
            .cloned();
        rows.insert(
            key,
            DhcpClient {
                network: net.name.clone(),
                mac: lease.mac,
                ip: lease.ip,
                hostname,
                expires_at: lease.expires_at,
                needs_reservation,
                blocked_reason: blocked.map(str::to_owned),
            },
        );
    }
    rows
}

/// `GET /clients/dhcp` is read-only, even for immediately eligible clients.
pub(super) async fn list(State(ctx): State<AppState>) -> ApiResult<axum::Json<DhcpClientList>> {
    let snapshot = snapshot(&ctx).await?;
    let mut clients: Vec<_> = snapshot.clients.into_values().collect();
    clients.sort_by(|a, b| (&a.network, a.ip).cmp(&(&b.network, b.ip)));
    Ok(axum::Json(DhcpClientList {
        collected_at: snapshot.leases.collected_at,
        clients,
    }))
}

/// `POST /clients/dhcp` starts enrollment. Each client still needs its
/// individual trust probe before it can join the interception tables.
pub(super) async fn authorize(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<AuthorizeDhcpClients>,
) -> ApiResult<Response> {
    if !(1..=MAX_SELECTED).contains(&req.clients.len()) {
        return Err(clients::validation(format!(
            "Select 1 to {MAX_SELECTED} DHCP clients."
        )));
    }
    let mut snapshot = snapshot(&ctx).await?;
    let now = ctx.clock.now();
    let mut rows = Vec::with_capacity(req.clients.len());
    for key in req.clients {
        let lease = snapshot
            .clients
            .remove(&key)
            .filter(|l| l.expires_at > now)
            .ok_or_else(|| {
                conflict("A lease changed, expired or was selected twice. Refresh DHCP clients.")
            })?;
        if let Some(reason) = lease.blocked_reason {
            return Err(conflict(reason));
        }
        if lease.needs_reservation {
            return Err(conflict(format!(
                "Apply a matching DHCP reservation for {} on {} first.",
                key.ip, key.network
            )));
        }
        let net = snapshot
            .cfg
            .network(&key.network)
            .ok_or_else(|| conflict("The selected network is no longer protected."))?;
        let request = AuthorizeClientRequest {
            display_name: lease.hostname.unwrap_or_else(|| key.ip.to_string()),
            kind: if net.managed_network {
                ClientKind::ManagedNetworkMember
            } else {
                ClientKind::Device
            },
            mac: key.mac,
            dhcp4_reservation: reserved(net, &key).then_some(key.ip),
            network: key.network,
            duid: None,
            enroll: true,
        };
        rows.push(clients::authorized_binding(&snapshot.cfg, request, now)?);
    }
    clients::authorize_all(&ctx, op, &rows, Some(&snapshot.leases))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use vop_contracts::guest::StaticMap;
    use vop_domain::config::{Reservation, VlanCfg};
    use vop_domain::network::MacAddr;

    fn lease(mac: u8, ip: u8) -> Lease4 {
        Lease4 {
            network: "LAN".into(),
            mac: MacAddr([2, 0, 0, 0, 0, mac]),
            ip: Ipv4Addr::new(192, 168, 1, ip),
            hostname: Some("laptop".into()),
            client_id: None,
            expires_at: UtcTimestamp(100),
        }
    }

    #[test]
    fn only_valid_current_clients_of_dhcp_networks_are_offered() {
        let mut cfg = DesiredConfig::default();
        cfg.lan.host_ipv4 = Some(Ipv4Addr::new(192, 168, 1, 2));
        let mut leases = Leases {
            collected_at: UtcTimestamp(10),
            dhcp4: vec![
                lease(1, 0),
                lease(1, 1),
                lease(1, 2),
                lease(1, 255),
                Lease4 {
                    network: "WAN".into(),
                    ..lease(1, 102)
                },
                Lease4 {
                    ip: Ipv4Addr::LOCALHOST,
                    ..lease(1, 103)
                },
                Lease4 {
                    mac: MacAddr([0; 6]),
                    ..lease(1, 104)
                },
                Lease4 {
                    mac: MacAddr([0xff; 6]),
                    ..lease(1, 105)
                },
                Lease4 {
                    expires_at: UtcTimestamp(10),
                    ..lease(1, 106)
                },
                lease(1, 107),
                Lease4 {
                    hostname: Some("<input>".into()),
                    expires_at: UtcTimestamp(101),
                    ..lease(1, 107)
                },
            ],
            ..Leases::default()
        };
        let rows = discover(&cfg, &leases, &[], UtcTimestamp(9));
        assert_eq!(rows.len(), 1);
        let row = rows.values().next().expect("renewal");
        assert_eq!(row.expires_at, UtcTimestamp(101));
        assert!(row.hostname.is_none() && row.blocked_reason.is_none());
        assert!(row.needs_reservation);
        assert!(discover(&cfg, &leases, &[], UtcTimestamp(101)).is_empty());
        leases.dhcp4 = vec![lease(1, 100)];
        cfg.lan.untagged.as_mut().expect("LAN").dhcp4 = None;
        assert!(discover(&cfg, &leases, &[], UtcTimestamp(9)).is_empty());
    }

    #[test]
    fn conflicting_leases_or_mappings_are_blocked_even_on_managed_vlans() {
        let mut cfg = DesiredConfig::default();
        cfg.lan.untagged = None;
        cfg.vlans.push(VlanCfg {
            id: 20,
            net: NetCfg {
                name: "Office".into(),
                managed_network: true,
                ..NetCfg::default()
            },
        });
        let mut leases = Leases {
            dhcp4: vec![
                lease(1, 100),
                lease(1, 101),
                lease(2, 101),
                lease(3, 103),
                lease(4, 104),
            ],
            static_maps: vec![StaticMap {
                network: "Office".into(),
                reservation: Reservation {
                    mac: lease(3, 102).mac,
                    ip: lease(3, 102).ip,
                    duid: None,
                    ipv6: None,
                    hostname: None,
                },
            }],
            ..Leases::default()
        };
        for l in &mut leases.dhcp4 {
            l.network = "Office".into();
        }
        let rows = discover(&cfg, &leases, &[], UtcTimestamp(1));
        assert_eq!(rows.len(), 5);
        for row in rows.values() {
            assert!(!row.needs_reservation);
            assert_eq!(row.blocked_reason.is_none(), row.mac == lease(4, 104).mac);
        }
    }
}
