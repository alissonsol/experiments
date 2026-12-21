//! Requirements: NET-004, NET-010, FAIL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423af032-a9ba-4273-87b7-1cb2418b8986
//!
//! Ubuntu is a client of the untagged guest LAN. NetworkManager retains
//! the independent Wi-Fi connection. Only the approved topology record
//! enables the veth, and only successful checks through it enable the
//! preferred route. Losing the veth also discards its DNS and both routes.

use super::{OpContext, host_client_link, hostnet, nft, status};
use crate::{commands, error::OpError};
use ipnet::Ipv4Net;
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::net::{TcpSocket, UdpSocket};
use vop_contracts::names::{HOST_CLIENT, HOST_CLIENT_PEER, TAP_LAN};
use vop_contracts::privileged::HostLanClient;

const PRIMARY: u32 = 50;
const PROBE: u32 = 32_760;
const LIMIT: Duration = Duration::from_secs(3);

fn check_links(links: &[Value], client: &HostLanClient, owned: bool) -> Result<(), OpError> {
    let subnet = Ipv4Net::new(client.address, client.prefix_len)
        .map_err(|e| OpError::Invalid(e.to_string()))?;
    for link in links {
        let name = link["ifname"].as_str().unwrap_or_default();
        if matches!(name, HOST_CLIENT | HOST_CLIENT_PEER) {
            if !owned {
                return Err(OpError::Refused(format!("interface {name} already exists")));
            }
            continue;
        }
        for addr in link["addr_info"].as_array().into_iter().flatten() {
            if addr["family"] != "inet" {
                continue;
            }
            let ip = addr["local"]
                .as_str()
                .and_then(|v| v.parse::<Ipv4Addr>().ok());
            let len = addr["prefixlen"]
                .as_u64()
                .and_then(|v| u8::try_from(v).ok());
            let Some(other) = ip.zip(len).and_then(|(ip, len)| Ipv4Net::new(ip, len).ok()) else {
                return Err(OpError::Invalid(
                    "cannot verify Ubuntu IPv4 addresses".into(),
                ));
            };
            if subnet.contains(&other.addr()) || other.contains(&client.address) {
                return Err(OpError::Refused(format!(
                    "Ubuntu LAN client subnet overlaps the existing network on {name}"
                )));
            }
        }
    }
    Ok(())
}

pub(super) async fn preflight(ctx: &OpContext, client: &HostLanClient) -> Result<(), OpError> {
    client
        .validate()
        .map_err(|e| OpError::Invalid(e.to_string()))?;
    let links = ctx
        .run(
            commands::ip_json(&["addr", "show"]).with_timeout(LIMIT),
            &[],
        )
        .await?;
    let links: Vec<Value> = serde_json::from_slice(&links.stdout)
        .map_err(|e| OpError::Invalid(format!("host address inventory: {e}")))?;
    check_links(
        &links,
        client,
        ctx.cfg.paths.run_dir.join("host-client-link").is_file(),
    )?;
    ctx.run(
        commands::systemctl_is_active("systemd-resolved.service").with_timeout(LIMIT),
        &[],
    )
    .await?;
    Ok(())
}

fn desired(ctx: &OpContext) -> Option<HostLanClient> {
    let client = hostnet::host_client(ctx)?;
    let paths = &ctx.cfg.paths;
    if !nft::guard_released(ctx)
        || paths.fallback_state_file().exists()
        || !paths
            .host_path(Path::new("/sys/class/net"))
            .join(TAP_LAN)
            .exists()
        || !paths
            .nft_dir
            .join(format!("{}.nft", nft::BOOT_GUARD_TABLE))
            .is_file()
    {
        return None;
    }
    Some(client)
}

#[derive(Default)]
pub(crate) struct Monitor {
    last: Option<HostLanClient>,
    failures: u8,
    preferred: Option<bool>,
}

fn has_route(routes: &[Value], client: &HostLanClient, metric: u32) -> bool {
    routes.iter().any(|r| {
        r["dev"] == HOST_CLIENT
            && r["gateway"] == client.gateway.to_string()
            && r["metric"] == metric
    })
}

async fn defaults(ctx: &OpContext) -> Result<Vec<Value>, OpError> {
    let out = ctx
        .run(commands::ip_route_default(false).with_timeout(LIMIT), &[])
        .await?;
    serde_json::from_slice(&out.stdout).map_err(|e| OpError::Failed(format!("default routes: {e}")))
}

// An SO_BINDTODEVICE socket cannot accidentally certify the Wi-Fi route.
async fn internet(client: &HostLanClient, ip: Ipv4Addr) -> std::io::Result<()> {
    let socket = TcpSocket::new_v4()?;
    socket.bind_device(Some(HOST_CLIENT.as_bytes()))?;
    socket.bind(SocketAddr::from((client.address, 0)))?;
    socket.connect(SocketAddr::from((ip, 443))).await?;
    Ok(())
}

// Query the VM directly, without changing host DNS until the probe succeeds.
async fn dns(client: &HostLanClient) -> std::io::Result<bool> {
    let socket = UdpSocket::bind((client.address, 0)).await?;
    socket.connect((client.gateway, 53)).await?;
    let mut query =
        *b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    query[..2].copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..2]);
    socket.send(&query).await?;
    let mut reply = [0; 512];
    let n = socket.recv(&mut reply).await?;
    Ok(n > query.len()
        && reply[..2] == query[..2]
        && reply[2] & 0x80 != 0
        && reply[3] & 0x0f == 0
        && reply[6..8] != [0, 0]
        && reply[12..query.len()] == query[12..])
}

pub(crate) async fn probe(client: &HostLanClient) -> bool {
    let check = async {
        let web = async {
            // Public connectivity checks use TCP handshakes only.
            let mut a = Box::pin(internet(client, Ipv4Addr::new(1, 1, 1, 1)));
            let mut b = Box::pin(internet(client, Ipv4Addr::new(8, 8, 8, 8)));
            tokio::select! {
                r = &mut a => r.is_ok() || b.await.is_ok(),
                r = &mut b => r.is_ok() || a.await.is_ok(),
            }
        };
        let (dns, web) = tokio::join!(dns(client), web);
        dns.unwrap_or(false) && web
    };
    tokio::time::timeout(LIMIT, check).await.unwrap_or(false)
}

impl Monitor {
    /// Called under the network lock. No saved Wi-Fi, LAN or WAN route
    /// is modified. Keep a separate low-priority route for bound probes.
    pub(crate) async fn prepare(
        &mut self,
        ctx: &OpContext,
    ) -> Result<Option<HostLanClient>, OpError> {
        let Some(client) = desired(ctx) else {
            *self = Self::default();
            host_client_link::remove(ctx).await?;
            return Ok(None);
        };
        client
            .validate()
            .map_err(|e| OpError::Invalid(e.to_string()))?;
        if !status::table_loaded(ctx, "inet", nft::ROUTE_GUARD_TABLE).await?
            || status::table_loaded(ctx, "bridge", nft::BOOT_GUARD_TABLE).await?
        {
            host_client_link::remove(ctx).await?;
            *self = Self::default();
            return Ok(None);
        }
        if self.last != Some(client) {
            preflight(ctx, &client).await?;
            *self = Self {
                last: Some(client),
                ..Self::default()
            };
        }
        host_client_link::ensure(ctx, &client).await?;
        let routes = defaults(ctx).await?;
        if !has_route(&routes, &client, PROBE) {
            ctx.run(commands::host_default(client.gateway, PROBE, true), &[])
                .await?;
        }
        Ok(Some(client))
    }

    fn prefer(&mut self, healthy: bool, current: bool) -> bool {
        self.failures = if healthy {
            0
        } else {
            self.failures.saturating_add(1)
        };
        healthy || (current && self.failures < 2)
    }

    pub(crate) async fn finish(
        &mut self,
        ctx: &OpContext,
        client: HostLanClient,
        healthy: bool,
    ) -> Result<(), OpError> {
        // An apply or restore can finish while the probe is in flight.
        if desired(ctx) != Some(client) {
            return Ok(());
        }
        let routes = defaults(ctx).await?;
        if !has_route(&routes, &client, PROBE) {
            return Ok(());
        }
        let current = has_route(&routes, &client, PRIMARY);
        let prefer = self.prefer(healthy, current);
        if prefer {
            if !current || self.preferred != Some(true) {
                ctx.run(
                    commands::host_dns("dns", Some(&client.gateway.to_string())),
                    &[],
                )
                .await?;
                ctx.run(commands::host_dns("domain", Some("~.")), &[])
                    .await?;
            }
            if !current {
                ctx.run(commands::host_default(client.gateway, PRIMARY, true), &[])
                    .await?;
            }
        } else {
            if current {
                ctx.run(commands::host_default(client.gateway, PRIMARY, false), &[])
                    .await?;
            }
            if current || self.preferred != Some(false) {
                ctx.run(commands::host_dns("revert", None), &[]).await?;
            }
        }
        if self.preferred != Some(prefer) || current != prefer {
            tracing::info!(preferred = prefer, gateway = %client.gateway, "Ubuntu LAN client route");
        }
        self.preferred = Some(prefer);
        Ok(())
    }

    pub(crate) async fn reset(&mut self, ctx: &OpContext) {
        *self = Self::default();
        if let Err(e) = host_client_link::remove(ctx).await {
            tracing::warn!(error = %e, "could not remove Ubuntu LAN client");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CommandOutput, FakeExecutor, Helper, HelperConfig, HelperPaths,
        neighbor::RecordingAnnouncer, ops::StaticAccounts,
    };
    use serde_json::json;
    use std::{fs, sync::Arc};
    use vop_contracts::privileged::ApprovalKey;
    use vop_domain::units::UtcTimestamp;

    fn spec() -> HostLanClient {
        HostLanClient {
            address: Ipv4Addr::new(10, 10, 10, 2),
            gateway: Ipv4Addr::new(10, 10, 10, 1),
            prefix_len: 24,
        }
    }

    #[test]
    fn overlap_and_foreign_link_are_refused() {
        let nic = |ip: &str, prefix: u8| json!({"ifname":"wifi","addr_info":[{"family":"inet","local":ip,"prefixlen":prefix}]});
        assert!(check_links(&[nic("192.168.2.187", 24)], &spec(), false).is_ok());
        for n in [
            nic("10.10.10.99", 25),
            nic("10.0.1.1", 8),
            json!({"ifname":HOST_CLIENT_PEER}),
        ] {
            assert!(check_links(&[n], &spec(), false).is_err());
        }
        assert!(check_links(&[json!({"ifname":HOST_CLIENT})], &spec(), true).is_ok());
    }

    #[test]
    fn host_routes_survive_an_isolated_miss_then_recover_after_failure() {
        let mut m = Monitor::default();
        assert!(!m.prefer(false, false));
        assert!(m.prefer(true, false));
        assert!(m.prefer(false, true));
        assert!(!m.prefer(false, true));
        assert!(m.prefer(true, false));
        let routes = [
            json!({"dev":"wlp6s0","metric":600,"gateway":"192.168.2.1"}),
            json!({"dev":HOST_CLIENT,"metric":PROBE,"gateway":"10.10.10.1"}),
        ];
        assert!(!has_route(&routes, &spec(), PRIMARY));
        assert!(has_route(&routes, &spec(), PROBE));
        assert!(
            commands::host_default(spec().gateway, PRIMARY, false)
                .display()
                .contains("del default via 10.10.10.1 dev vop-host metric 50")
        );
    }

    #[tokio::test]
    async fn promotion_and_withdrawal_affect_only_the_approved_interface() {
        let root = tempfile::tempdir().expect("root");
        std::fs::set_permissions(
            root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("private test root");
        let paths = HelperPaths::under(root.path());
        let exec = Arc::new(FakeExecutor::new());
        let cfg = HelperConfig::new(1, ApprovalKey::new(vec![1; 32]).expect("key"), paths);
        let helper = Helper::new(
            cfg,
            exec.clone(),
            Arc::new(RecordingAnnouncer::new()),
            Arc::new(StaticAccounts::default()),
            Arc::new(|| UtcTimestamp::from_millis(1)),
        )
        .expect("helper");
        let ctx = helper.context();
        let paths = &ctx.cfg.paths;
        let mut m = Monitor::default();
        assert_eq!(m.prepare(ctx).await.expect("off"), None);
        fs::write(
            paths.topology_file(),
            json!({"wan_nic":"enp4s0","lan_nic":"enp3s0","host_client":spec()}).to_string(),
        )
        .expect("topology");
        fs::create_dir_all(root.path().join("sys/class/net/vop-lan")).expect("tap");
        fs::create_dir_all(&paths.nft_dir).expect("nft");
        fs::write(
            paths.nft_dir.join(format!("{}.nft", nft::BOOT_GUARD_TABLE)),
            "boot",
        )
        .expect("guard");
        assert_eq!(m.prepare(ctx).await.expect("booting"), None);
        assert!(exec.argvs().is_empty());
        crate::safedir::ensure_private_dir(&paths.run_dir, 0o700).expect("runtime");
        fs::write(paths.guard_released_file(), "released\n").expect("released");
        let list = [commands::IP, "-j", "-4", "route", "show", "default"];
        let wifi = json!({"dev":"wlp6s0","metric":600,"gateway":"192.168.2.1"});
        let probe = json!({"dev":HOST_CLIENT,"metric":PROBE,"gateway":"10.10.10.1"});
        let primary = json!({"dev":HOST_CLIENT,"metric":PRIMARY,"gateway":"10.10.10.1"});
        exec.once(&list, CommandOutput::ok(json!([wifi, probe]).to_string()));
        exec.on(
            &list,
            CommandOutput::ok(json!([primary, wifi, probe]).to_string()),
        );
        m.finish(ctx, spec(), true).await.expect("promote");
        m.finish(ctx, spec(), false).await.expect("single miss");
        m.finish(ctx, spec(), false).await.expect("withdraw");
        let calls = exec
            .calls()
            .into_iter()
            .map(|c| c.display())
            .collect::<Vec<_>>();
        assert_eq!(
            calls,
            [
                "/usr/sbin/ip -j -4 route show default",
                "/usr/bin/resolvectl dns vop-host 10.10.10.1",
                "/usr/bin/resolvectl domain vop-host ~.",
                "/usr/sbin/ip -4 route add default via 10.10.10.1 dev vop-host metric 50",
                "/usr/sbin/ip -j -4 route show default",
                "/usr/sbin/ip -j -4 route show default",
                "/usr/sbin/ip -4 route del default via 10.10.10.1 dev vop-host metric 50",
                "/usr/bin/resolvectl revert vop-host"
            ]
        );
        exec.clear_calls();
        fs::write(paths.fallback_state_file(), "{}").expect("fallback");
        m.finish(ctx, spec(), true)
            .await
            .expect("ignore late probe");
        assert!(exec.argvs().is_empty());
    }
}
