//! Requirements: APP-002, NET-007, NET-010, FAIL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42283bf2-f782-46b5-8949-bb38a1fbd3a8
//!
//! The runtime host LAN port is a client of the guest, never a router.
//! Install isolation before creating the pair and remove it last. Neither
//! the veth nor these tables survive a reboot. The default route and DNS
//! are a separate decision made only after checking guest health.

use super::{OpContext, nft};
use crate::{commands, error::OpError, exec::CommandSpec, fsutil::read_text_no_follow};
use serde_json::Value;
use vop_contracts::names::{BRIDGE_LAN, HOST_CLIENT, HOST_CLIENT_PEER, TAP_LAN};
use vop_contracts::privileged::HostLanClient;
use vop_domain::network::MacAddr;

const TABLE: &str = "vopnsense_host_client";
const MARKER: &str = "host-client-link";

fn removal() -> String {
    format!(
        "table bridge {TABLE} {{\n}}\ndelete table bridge {TABLE}\n\
             table inet {TABLE} {{\n}}\ndelete table inet {TABLE}\n"
    )
}

// A fresh install must fail if either name is taken. On reconciliation
// replace both owned tables atomically, including after a firewall reload.
fn isolation(fresh: bool) -> String {
    let prepare = if fresh {
        format!("create table bridge {TABLE}\ncreate table inet {TABLE}\n")
    } else {
        removal()
    };
    format!(
        r#"{prepare}table bridge {TABLE} {{
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{HOST_CLIENT_PEER}" oifname "{TAP_LAN}" ether type {{ ip, arp }} accept
        iifname "{TAP_LAN}" oifname "{HOST_CLIENT_PEER}" ether type {{ ip, arp }} accept
        iifname "{HOST_CLIENT_PEER}" drop
        oifname "{HOST_CLIENT_PEER}" drop
    }}
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "{HOST_CLIENT_PEER}" drop
    }}
    chain output {{
        type filter hook output priority filter; policy accept;
        oifname "{HOST_CLIENT_PEER}" drop
    }}
}}
table inet {TABLE} {{
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{HOST_CLIENT}" drop
        oifname "{HOST_CLIENT}" drop
    }}
}}
"#
    )
}

fn owner(ctx: &OpContext) -> Result<Option<MacAddr>, OpError> {
    let path = ctx.cfg.paths.run_dir.join(MARKER);
    let text = match read_text_no_follow(&path, 64) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(OpError::io(&path, e)),
    };
    crate::safedir::check_private_tree(&ctx.cfg.paths.run_dir)
        .map_err(|e| OpError::io(&path, e))?;
    text.trim()
        .parse::<MacAddr>()
        .ok()
        .filter(|mac| mac.is_valid_unicast() && mac.is_locally_administered())
        .map(Some)
        .ok_or_else(|| OpError::Refused("invalid host LAN client owner".into()))
}

async fn read(ctx: &OpContext, spec: CommandSpec) -> Result<Vec<Value>, OpError> {
    let out = ctx.run(spec, &[]).await?;
    serde_json::from_slice(&out.stdout)
        .map_err(|e| OpError::Failed(format!("invalid host client network state: {e}")))
}

fn links() -> CommandSpec {
    commands::ip_json(&["-d", "addr", "show"])
}

/// Both veth ends must be in this namespace (local peers have a link
/// name, remote peers only a link_index). A private, random MAC ties the
/// pair to this boot even after interruption before setting the alias.
fn pair(rows: &[Value], mac: Option<MacAddr>) -> Result<Option<(&Value, &Value)>, OpError> {
    let find = |name| rows.iter().find(|row| row["ifname"] == name);
    match (find(HOST_CLIENT), find(HOST_CLIENT_PEER)) {
        (None, None) => Ok(None),
        (Some(host), Some(peer))
            if mac.is_some_and(|m| host["address"] == m.to_string())
                && (host["ifalias"].is_null()
                    || host["ifalias"] == commands::HOST_CLIENT_ALIAS)
                && host["linkinfo"]["info_kind"] == "veth"
                && peer["linkinfo"]["info_kind"] == "veth"
                && host["link"] == HOST_CLIENT_PEER
                && peer["link"] == HOST_CLIENT =>
        {
            Ok(Some((host, peer)))
        }
        _ => Err(OpError::Refused(format!(
            "{HOST_CLIENT} and {HOST_CLIENT_PEER} are not an owned veth pair"
        ))),
    }
}

fn flags_include(row: &Value, flag: &str) -> bool {
    row["flags"]
        .as_array()
        .is_some_and(|flags| flags.iter().any(|f| f == flag))
}

fn check_vlan(rows: &[Value]) -> Result<(), OpError> {
    if let [port] = rows
        && port["ifname"] == HOST_CLIENT_PEER
        && let Some([vlan]) = port["vlans"].as_array().map(Vec::as_slice)
        && vlan["vlan"] == 1
        && flags_include(vlan, "PVID")
        && flags_include(vlan, "Egress Untagged")
    {
        return Ok(());
    }
    Err(OpError::Refused(format!(
        "{HOST_CLIENT_PEER} must carry only untagged VLAN 1"
    )))
}

fn configured(host: &Value, peer: &Value, spec: &HostLanClient) -> bool {
    host["ifalias"] == commands::HOST_CLIENT_ALIAS
        && host["master"].is_null()
        && peer["master"] == BRIDGE_LAN
        && [host, peer]
            .into_iter()
            .all(|port| flags_include(port, "UP"))
        && matches!(host["addr_info"].as_array().map(Vec::as_slice), Some([addr])
            if addr["family"] == "inet" && addr["local"] == spec.address.to_string()
            && addr["prefixlen"] == spec.prefix_len && addr["noprefixroute"] == true)
        && peer["addr_info"].as_array().is_some_and(Vec::is_empty)
}

async fn configure(
    ctx: &OpContext,
    spec: &HostLanClient,
    mac: MacAddr,
    create: bool,
) -> Result<(), OpError> {
    if create {
        ctx.run(commands::host_client_create(mac), &[]).await?;
        for command in commands::host_client_setup() {
            ctx.run(command, &[]).await?;
        }
    }
    check_vlan(&read(ctx, commands::host_client_vlans()).await?)?;
    if create {
        for name in [HOST_CLIENT_PEER, HOST_CLIENT] {
            ctx.run(commands::ip_link_state(name, true), &[]).await?;
        }
        ctx.run(commands::host_client_address(spec), &[]).await?;
        if !pair(&read(ctx, links()).await?, Some(mac))?
            .is_some_and(|(host, peer)| configured(host, peer, spec))
        {
            return Err(OpError::Failed(
                "host LAN address or link verification failed".into(),
            ));
        }
    }

    // The /32 makes the guest a valid next hop, without a connected route
    // that would let Ubuntu ARP for every address on the untagged LAN.
    let gateway = format!("{}/32", spec.gateway);
    let routes = commands::ip_json(&["-4", "route", "show", "exact", &gateway]);
    match read(ctx, routes).await?.as_slice() {
        [] => {
            ctx.run(commands::host_client_gateway(spec), &[]).await?;
        }
        [route]
            if route["dev"] == HOST_CLIENT
                && route["scope"] == "link"
                && route["prefsrc"] == spec.address.to_string()
                && route["gateway"].is_null() => {}
        _ => {
            return Err(OpError::Refused(format!(
                "conflicting host route to {gateway}"
            )));
        }
    }
    Ok(())
}

pub(super) async fn ensure(ctx: &OpContext, spec: &HostLanClient) -> Result<(), OpError> {
    spec.validate()
        .map_err(|e| OpError::Invalid(e.to_string()))?;
    let marker = owner(ctx)?;
    let rows = read(ctx, links()).await?;
    let existing = pair(&rows, marker)?;
    if existing.is_some_and(|(host, peer)| !configured(host, peer, spec)) {
        return Err(OpError::Refused(
            "unexpected host LAN settings, remove the owned client first".into(),
        ));
    }
    for row in &rows {
        if row["ifname"] != HOST_CLIENT
            && let Some(addrs) = row["addr_info"].as_array()
            && addrs.iter().any(|a| {
                a["local"] == spec.address.to_string() || a["local"] == spec.gateway.to_string()
            })
        {
            return Err(OpError::Refused(
                "LAN client address or gateway already assigned locally".into(),
            ));
        }
    }
    // A port can still list a PVID when the bridge does not enforce it.
    if !rows.iter().any(|row| {
        row["ifname"] == BRIDGE_LAN
            && row["linkinfo"]["info_kind"] == "bridge"
            && row["linkinfo"]["info_data"]["vlan_filtering"] == 1
    }) {
        return Err(OpError::Refused(format!(
            "{BRIDGE_LAN} must be a VLAN-filtering bridge"
        )));
    }
    let run = &ctx.cfg.paths.run_dir;
    crate::safedir::ensure_private_dir(run, 0o700).map_err(|e| OpError::io(run, e))?;
    nft::check_and_load(ctx, TABLE, &isolation(marker.is_none())).await?;
    let mac = match marker {
        Some(mac) => mac,
        None => {
            let mac = MacAddr::local_from_seed(uuid::Uuid::new_v4().as_bytes());
            if let Err(e) = ctx.write_file(&run.join(MARKER), mac.to_string().as_bytes(), 0o600) {
                nft::check_and_load(ctx, TABLE, &removal()).await?;
                return Err(e);
            }
            mac
        }
    };
    let result = configure(ctx, spec, mac, existing.is_none()).await;
    if result.is_err() && existing.is_none() {
        remove(ctx).await?;
    }
    result
}

pub(super) async fn remove(ctx: &OpContext) -> Result<(), OpError> {
    let Some(mac) = owner(ctx)? else {
        return Ok(());
    };
    if pair(&read(ctx, links()).await?, Some(mac))?.is_some() {
        ctx.run(commands::host_client_delete(), &["delete"]).await?;
    }
    nft::check_and_load(ctx, TABLE, &removal()).await?;
    ctx.remove_file(&ctx.cfg.paths.run_dir.join(MARKER))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CommandOutput, FakeExecutor, Helper, HelperConfig, HelperPaths,
        neighbor::RecordingAnnouncer, ops::StaticAccounts,
    };
    use commands::{BRIDGE, IP, NFT};
    use serde_json::json;
    use std::sync::Arc;
    use vop_contracts::privileged::ApprovalKey;
    use vop_domain::units::UtcTimestamp;

    const MAC: &str = "02:00:00:00:00:04";
    const LINKS: &[&str] = &[IP, "-j", "-d", "addr", "show"];
    const ROUTES: &[&str] = &[IP, "-j", "-4", "route", "show", "exact", "10.10.10.1/32"];

    fn fixture(marked: bool) -> (tempfile::TempDir, OpContext, Arc<FakeExecutor>) {
        let dir = tempfile::tempdir().expect("temp");
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("private test root");
        let paths = HelperPaths::under(dir.path());
        if marked {
            crate::safedir::ensure_private_dir(&paths.run_dir, 0o700).expect("run");
            std::fs::write(paths.run_dir.join(MARKER), MAC).expect("mark");
        }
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
        (dir, helper.context().clone(), exec)
    }

    fn spec() -> HostLanClient {
        HostLanClient {
            address: [10, 10, 10, 2].into(),
            gateway: [10, 10, 10, 1].into(),
            prefix_len: 24,
        }
    }

    fn bridge(filtering: u8) -> Value {
        json!({"ifname":BRIDGE_LAN, "linkinfo":{"info_kind":"bridge",
            "info_data":{"vlan_filtering":filtering}}})
    }

    fn bare_bridge() -> CommandOutput {
        CommandOutput::ok(json!([bridge(1)]).to_string())
    }

    fn ready() -> Value {
        json!([
            {"ifname": HOST_CLIENT, "address": MAC, "link": HOST_CLIENT_PEER,
             "ifalias": commands::HOST_CLIENT_ALIAS, "linkinfo":{"info_kind":"veth"},
             "flags":["UP"], "addr_info":[{"local":"10.10.10.2","family":"inet","prefixlen":24,"noprefixroute":true}]},
            {"ifname": HOST_CLIENT_PEER, "link": HOST_CLIENT, "linkinfo":{"info_kind":"veth"},
             "flags":["UP"], "master":"br-lan","addr_info":[]},
            bridge(1)
        ])
    }

    fn vlans(exec: &FakeExecutor) {
        exec.on(&[BRIDGE, "-j"], CommandOutput::ok(
            r#"[{"ifname":"vop-host-lan","vlans":[{"vlan":1,"flags":["PVID","Egress Untagged"]}]}]"#,
        ));
    }

    #[test]
    fn guards_are_scoped_to_the_pair_and_only_allow_guest_arp_and_ipv4() {
        let guards = isolation(true);
        assert!(
            guards.starts_with("create table bridge vopnsense_host_client\ncreate table inet ")
        );
        assert_eq!(guards.matches("} accept").count(), 2);
        for (a, b) in [(HOST_CLIENT_PEER, TAP_LAN), (TAP_LAN, HOST_CLIENT_PEER)] {
            assert!(guards.contains(&format!(
                r#"iifname "{a}" oifname "{b}" ether type {{ ip, arp }} accept"#
            )));
        }
        for name in [HOST_CLIENT_PEER, HOST_CLIENT] {
            for dir in ["iifname", "oifname"] {
                assert!(guards.contains(&format!(r#"{dir} "{name}" drop"#)));
            }
        }
        assert!(isolation(false).starts_with(&removal()));
    }

    #[tokio::test]
    async fn checks_guards_before_creation_and_never_changes_default_route() {
        let (_dir, ctx, exec) = fixture(true);
        exec.once(LINKS, bare_bridge());
        exec.on(LINKS, CommandOutput::ok(ready().to_string()));
        exec.once(ROUTES, CommandOutput::ok("[]"));
        exec.on(
            ROUTES,
            CommandOutput::ok(r#"[{"dev":"vop-host","scope":"link","prefsrc":"10.10.10.2"}]"#),
        );
        vlans(&exec);
        ensure(&ctx, &spec()).await.expect("create");
        let calls: Vec<_> = exec.calls().iter().map(CommandSpec::display).collect();
        assert!(calls[1].starts_with("/usr/sbin/nft -c -f "));
        assert!(calls[2].starts_with("/usr/sbin/nft -f "));
        assert!(calls[3].ends_with(
            "link add name vop-host address 02:00:00:00:00:04 type veth peer name vop-host-lan"
        ));
        assert!(calls[4].contains("alias vopnsense-host-client"));
        assert!(calls[5].contains("master br-lan"));
        assert!(calls[6].ends_with("vlan add dev vop-host-lan vid 1 pvid untagged"));
        assert!(
            calls
                .iter()
                .any(|s| s.ends_with("addr add 10.10.10.2/24 dev vop-host noprefixroute"))
        );
        assert!(
            calls
                .last()
                .expect("route")
                .ends_with("route add 10.10.10.1/32 dev vop-host scope link src 10.10.10.2")
        );
        assert!(calls.iter().all(|s| !s.contains("default")));
        exec.clear_calls();
        ensure(&ctx, &spec()).await.expect("no duplicate setup");
        assert!(
            exec.calls()
                .iter()
                .all(|c| c.program == NFT || c.args[0] == "-j")
        );
        exec.clear_calls();
        remove(&ctx).await.expect("remove");
        let calls = exec.calls();
        assert_eq!(calls[1], commands::host_client_delete());
        assert_eq!(calls[2].program, NFT);
        assert_eq!(owner(&ctx).expect("marker"), None);
        exec.clear_calls();
        remove(&ctx).await.expect("absent");
        assert!(exec.calls().is_empty());
    }

    #[tokio::test]
    async fn refuses_collisions_missing_peers_and_foreign_links() {
        let (_dir, ctx, exec) = fixture(false);
        exec.once(LINKS, CommandOutput::ok(ready().to_string()));
        exec.once(
            LINKS,
            CommandOutput::ok(r#"[{"ifname":"eth0","addr_info":[{"local":"10.10.10.2"}]}]"#),
        );
        exec.once(LINKS, CommandOutput::ok(json!([bridge(0)]).to_string()));
        for _ in 0..3 {
            assert!(matches!(
                ensure(&ctx, &spec()).await,
                Err(OpError::Refused(_))
            ));
        }
        assert_eq!(exec.calls().len(), 3);
        let (_dir, ctx, exec) = fixture(true);
        for (index, key, value) in [
            (0, "ifalias", "other"),
            (0, "address", "02:00:00:00:00:01"),
            (1, "link", "other"),
            (0, "ifname", "other"),
        ] {
            let mut foreign = ready();
            foreign[index][key] = json!(value);
            exec.once(LINKS, CommandOutput::ok(foreign.to_string()));
            assert!(matches!(remove(&ctx).await, Err(OpError::Refused(_))));
        }
        assert!(exec.calls().iter().all(|c| c == &links()));
    }

    #[tokio::test]
    async fn staging_failure_cleans_only_new_resources_and_never_exposes_bad_vlan() {
        let (_dir, ctx, exec) = fixture(false);
        exec.on(LINKS, bare_bridge());
        exec.once(&[NFT, "-c"], CommandOutput::fail(1, "conflict"));
        assert!(ensure(&ctx, &spec()).await.is_err());
        assert_eq!(exec.calls().len(), 2);
        exec.on(&[IP, "link", "add"], CommandOutput::fail(1, "failed"));
        assert!(ensure(&ctx, &spec()).await.is_err());
        assert_eq!(owner(&ctx).expect("rolled back"), None);
        assert!(!exec.calls().contains(&commands::host_client_delete()));

        let (_dir, ctx, exec) = fixture(true);
        exec.once(LINKS, bare_bridge());
        exec.on(LINKS, CommandOutput::ok(ready().to_string()));
        exec.on(&[BRIDGE, "-j"], CommandOutput::ok(r#"[{"ifname":"vop-host-lan","vlans":[{"vlan":1,"flags":["PVID","Egress Untagged"]},{"vlan":2}]}]"#));
        assert!(matches!(
            ensure(&ctx, &spec()).await,
            Err(OpError::Refused(_))
        ));
        assert!(exec.calls().contains(&commands::host_client_delete()));
        assert!(
            !exec
                .calls()
                .contains(&commands::ip_link_state(HOST_CLIENT, true))
        );
    }

    #[tokio::test]
    async fn rejects_unexpected_address_and_never_replaces_an_existing_route() {
        let (_dir, ctx, exec) = fixture(true);
        let mut wrong = ready();
        wrong[0]["addr_info"][0]["prefixlen"] = json!(25);
        exec.once(LINKS, CommandOutput::ok(wrong.to_string()));
        exec.on(LINKS, CommandOutput::ok(ready().to_string()));
        exec.on(ROUTES, CommandOutput::ok(r#"[{"dev":"vpn0"}]"#));
        vlans(&exec);
        assert!(matches!(
            ensure(&ctx, &spec()).await,
            Err(OpError::Refused(_))
        ));
        assert_eq!(exec.calls().len(), 1);
        assert!(matches!(
            ensure(&ctx, &spec()).await,
            Err(OpError::Refused(_))
        ));
        assert!(
            !exec
                .calls()
                .contains(&commands::host_client_gateway(&spec()))
        );
        assert!(!exec.calls().contains(&commands::host_client_delete()));
    }
}
