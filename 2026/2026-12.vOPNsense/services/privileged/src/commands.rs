//! Requirements: APP-002, PRE-002, UPD-002, NET-010, FAIL-004, VM-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424ca411-83d9-4411-bf95-b5966bd555a0
//!
//! Fixed argv builders for every external program the helper runs. Each
//! function returns a [`CommandSpec`] with an absolute program path; the
//! variable parts are already validated by the caller (contract validation
//! plus [`crate::allowlist`]). No function ever produces a shell string.

use crate::exec::{APT_TIMEOUT, CommandSpec};
use std::path::Path;
use std::time::Duration;
use vop_contracts::names::{BRIDGE_LAN, HOST_CLIENT, HOST_CLIENT_PEER};
use vop_contracts::privileged::{AptMode, ForeignVmKind, ServiceAction, sysctl_proc_path};
use vop_domain::network::MacAddr;

/// `systemd-run`.
pub const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// `systemctl`.
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// `apt-get`.
pub const APT_GET: &str = "/usr/bin/apt-get";
/// `apt`.
pub const APT: &str = "/usr/bin/apt";
/// `ip` (iproute2).
pub const IP: &str = "/usr/sbin/ip";
/// `bridge` (iproute2).
pub const BRIDGE: &str = "/usr/sbin/bridge";
/// `nft`.
pub const NFT: &str = "/usr/sbin/nft";
/// `sysctl`.
pub const SYSCTL: &str = "/usr/sbin/sysctl";
/// `networkctl`.
pub const NETWORKCTL: &str = "/usr/bin/networkctl";
/// `nmcli`.
pub const NMCLI: &str = "/usr/bin/nmcli";
/// netplan.
pub const NETPLAN: &str = "/usr/sbin/netplan";
/// `virsh`.
pub const VIRSH: &str = "/usr/bin/virsh";
/// `VBoxManage`.
pub const VBOXMANAGE: &str = "/usr/bin/VBoxManage";
/// `vmrun`.
pub const VMRUN: &str = "/usr/bin/vmrun";
/// `lxc` (snap).
pub const LXC: &str = "/snap/bin/lxc";
/// `multipass` (snap).
pub const MULTIPASS: &str = "/snap/bin/multipass";
/// `incus`.
pub const INCUS: &str = "/usr/bin/incus";
/// `runuser`.
pub const RUNUSER: &str = "/usr/sbin/runuser";
/// `dnsmasq`.
pub const DNSMASQ: &str = "/usr/sbin/dnsmasq";
/// `pppd`.
pub const PPPD: &str = "/usr/sbin/pppd";
/// `udevadm`.
pub const UDEVADM: &str = "/usr/bin/udevadm";

/// Transient unit of the fallback dnsmasq (design 13.3).
pub const FALLBACK_DNSMASQ_UNIT: &str = "vopnsense-fallback-dnsmasq";
/// Transient unit of the fallback pppd.
pub const FALLBACK_PPPD_UNIT: &str = "vopnsense-fallback-pppd";

fn p(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn apt_unit_prefix(unit: &str) -> Vec<String> {
    vec![
        format!("--unit={unit}"),
        "--wait".into(),
        "--pipe".into(),
        "--collect".into(),
        "--quiet".into(),
        "--setenv=DEBIAN_FRONTEND=noninteractive".into(),
        "--".into(),
        APT_GET.into(),
    ]
}

const DPKG_CONF_OPTS: [&str; 4] = [
    "-o",
    "Dpkg::Options::=--force-confdef",
    "-o",
    "Dpkg::Options::=--force-confold",
];

/// `systemd-run --unit=<unit> --wait --pipe ... -- apt-get -y ... install
/// --no-install-recommends <names>` (PRE-002).
pub fn apt_install(unit: &str, names: &[String]) -> CommandSpec {
    let mut args = apt_unit_prefix(unit);
    args.push("-y".into());
    args.extend(DPKG_CONF_OPTS.iter().map(|s| (*s).to_owned()));
    args.push("install".into());
    args.push("--no-install-recommends".into());
    args.extend(names.iter().cloned());
    CommandSpec::new(SYSTEMD_RUN, args).with_timeout(APT_TIMEOUT)
}

/// `systemd-run --unit=<unit> ... -- apt-get -q update`.
pub fn apt_update(unit: &str) -> CommandSpec {
    let mut args = apt_unit_prefix(unit);
    args.push("-q".into());
    args.push("update".into());
    CommandSpec::new(SYSTEMD_RUN, args).with_timeout(APT_TIMEOUT)
}

/// `systemd-run --unit=<unit> ... -- apt-get -y -o
/// APT::Get::Always-Include-Phased-Updates=<phased> ... upgrade|dist-upgrade`
/// (UPD-002). `dist-upgrade` stays within the configured release; the
/// sources are never changed and `do-release-upgrade` is never run.
pub fn apt_upgrade(unit: &str, mode: AptMode, phased: bool) -> CommandSpec {
    let mut args = apt_unit_prefix(unit);
    args.push("-y".into());
    args.push("-o".into());
    args.push(format!("APT::Get::Always-Include-Phased-Updates={phased}"));
    args.extend(DPKG_CONF_OPTS.iter().map(|s| (*s).to_owned()));
    args.push(
        match mode {
            AptMode::Safe => "upgrade",
            AptMode::Full => "dist-upgrade",
        }
        .into(),
    );
    CommandSpec::new(SYSTEMD_RUN, args).with_timeout(APT_TIMEOUT)
}

/// `apt list --upgradable` with a C locale.
pub fn apt_list_upgradable() -> CommandSpec {
    CommandSpec::new(APT, ["list", "--upgradable"])
        .with_env("LANG", "C")
        .with_env("LC_ALL", "C")
        .with_timeout(Duration::from_secs(300))
}

/// `ip -j <args...>` (JSON output) used by the capture.
pub fn ip_json(args: &[&str]) -> CommandSpec {
    let mut v = vec!["-j".to_owned()];
    v.extend(args.iter().map(|s| (*s).to_owned()));
    CommandSpec::new(IP, v)
}

/// `nft list ruleset`.
pub fn nft_list_ruleset() -> CommandSpec {
    CommandSpec::new(NFT, ["list", "ruleset"])
}

/// `nft -c -f <file>` (check only).
pub fn nft_check(file: &Path) -> CommandSpec {
    CommandSpec::new(NFT, ["-c".into(), "-f".into(), p(file)])
}

/// `nft -f <file>` (atomic apply).
pub fn nft_apply(file: &Path) -> CommandSpec {
    CommandSpec::new(NFT, ["-f".into(), p(file)])
}

/// `nft list table <family> <table>` (exit status 0 when it is loaded).
pub fn nft_list_table(family: &str, table: &str) -> CommandSpec {
    CommandSpec::new(NFT, ["list", "table", family, table])
}

/// `ip -j addr show dev <iface>`.
pub fn ip_addr_show(iface: &str) -> CommandSpec {
    CommandSpec::new(IP, ["-j", "addr", "show", "dev", iface])
}

/// `ip -j -4|-6 route show default`.
pub fn ip_route_default(v6: bool) -> CommandSpec {
    CommandSpec::new(
        IP,
        [
            "-j",
            if v6 { "-6" } else { "-4" },
            "route",
            "show",
            "default",
        ],
    )
}

/// Use the guest for host IPv4 traffic only after its bound link probe
/// succeeds. The lower-priority route keeps bound probes working over an
/// outage. Neither operation replaces or removes a NetworkManager route.
pub(crate) fn host_default(gateway: std::net::Ipv4Addr, metric: u32, add: bool) -> CommandSpec {
    CommandSpec::new(
        IP,
        [
            "-4",
            "route",
            if add { "add" } else { "del" },
            "default",
            "via",
            &gateway.to_string(),
            "dev",
            HOST_CLIENT,
            "metric",
            &metric.to_string(),
        ],
    )
    .with_timeout(Duration::from_secs(2))
}

/// Per-link DNS settings disappear with the runtime veth.
pub(crate) fn host_dns(setting: &str, value: Option<&str>) -> CommandSpec {
    let mut args = vec![setting, HOST_CLIENT];
    args.extend(value);
    CommandSpec::new("/usr/bin/resolvectl", args).with_timeout(Duration::from_secs(2))
}

/// `systemctl is-active -- <unit>` (prints the state; non-zero unless
/// active).
pub fn systemctl_is_active(unit: &str) -> CommandSpec {
    CommandSpec::new(SYSTEMCTL, ["--no-ask-password", "is-active", "--", unit])
}

/// `systemctl is-enabled -- <unit>` (prints the unit file state; non-zero
/// for a disabled, masked or missing unit).
pub fn systemctl_is_enabled(unit: &str) -> CommandSpec {
    CommandSpec::new(SYSTEMCTL, ["--no-ask-password", "is-enabled", "--", unit])
}

/// `udevadm info --query=property /sys/class/net/<iface>` (udev
/// properties such as `ID_PATH`, which networkd's `Path=` matches).
pub fn udevadm_net_properties(iface: &str) -> CommandSpec {
    CommandSpec::new(
        UDEVADM,
        [
            "info".to_owned(),
            "--query=property".into(),
            format!("/sys/class/net/{iface}"),
        ],
    )
}

/// `nft delete table <family> <table>`.
pub fn nft_delete_table(family: &str, table: &str) -> CommandSpec {
    CommandSpec::new(NFT, ["delete", "table", family, table])
}

/// Per-interface sysctl subtrees: `<prefix>.<iface>.<leaf>`, where the
/// interface name may itself contain dots (VLAN devices `br-lan.20`).
const IFACE_SYSCTL_PREFIXES: [&str; 4] = [
    "net.ipv4.conf.",
    "net.ipv6.conf.",
    "net.ipv4.neigh.",
    "net.ipv6.neigh.",
];

/// Converts a dotted sysctl key into the slash form understood by procps
/// `sysctl` without any dot/slash swapping: `net.ipv6.conf.br-lan.20.forwarding`
/// becomes `net/ipv6/conf/br-lan.20/forwarding` (procps only swaps when the
/// first separator is a dot, which would turn the VLAN device into a
/// directory `br-lan/20`). Allowlisted keys use the contract mapping
/// ([`sysctl_proc_path`], the single definition of the dotted VLAN key
/// spelling); other keys read by the capture use the same rule lexically.
pub fn sysctl_path(key: &str) -> String {
    if let Ok(p) = sysctl_proc_path(key)
        && let Ok(rel) = p.strip_prefix("/proc/sys")
    {
        return rel.to_string_lossy().into_owned();
    }
    for prefix in IFACE_SYSCTL_PREFIXES {
        if let Some(rest) = key.strip_prefix(prefix)
            && let Some((iface, leaf)) = rest.rsplit_once('.')
            && !iface.is_empty()
        {
            return format!(
                "{}/{iface}/{leaf}",
                prefix.trim_end_matches('.').replace('.', "/")
            );
        }
    }
    key.replace('.', "/")
}

/// `sysctl -e -n <key/in/slash/form>` (read; unknown keys print nothing).
pub fn sysctl_read(key: &str) -> CommandSpec {
    CommandSpec::new(SYSCTL, ["-e".to_owned(), "-n".to_owned(), sysctl_path(key)])
}

/// `sysctl -w <key/in/slash/form>=<value>`.
pub fn sysctl_write(key: &str, value: &str) -> CommandSpec {
    CommandSpec::new(
        SYSCTL,
        ["-w".to_owned(), format!("{}={value}", sysctl_path(key))],
    )
    .with_timeout(Duration::from_secs(5))
}

/// Netplan generates files in several locations below /run, read-only in
/// the helper's ProtectSystem=strict namespace. Use a transient service
/// with fixed arguments and no caller-controlled environment or paths.
pub fn netplan_generate() -> CommandSpec {
    CommandSpec::new(
        SYSTEMD_RUN,
        [
            "--wait",
            "--pipe",
            "--collect",
            "--quiet",
            "--property=RuntimeMaxSec=60s",
            "--",
            NETPLAN,
            "generate",
        ],
    )
}

/// `networkctl reload`.
pub fn networkctl_reload() -> CommandSpec {
    CommandSpec::new(NETWORKCTL, ["reload"]).with_timeout(Duration::from_secs(15))
}

/// `networkctl reconfigure <ifaces...>`.
pub fn networkctl_reconfigure(ifaces: &[String]) -> CommandSpec {
    let mut v = vec!["reconfigure".to_owned()];
    v.extend(ifaces.iter().cloned());
    CommandSpec::new(NETWORKCTL, v).with_timeout(Duration::from_secs(15))
}

/// `networkctl delete <ifaces...>` (removes netdevs such as bridges).
pub fn networkctl_delete(ifaces: &[&str]) -> CommandSpec {
    let mut v = vec!["delete".to_owned()];
    v.extend(ifaces.iter().map(|s| (*s).to_owned()));
    CommandSpec::new(NETWORKCTL, v).with_timeout(Duration::from_secs(15))
}

/// Only for the two appliance bridges if networkd cannot remove them.
pub fn ip_delete_bridge(bridge: &str) -> CommandSpec {
    CommandSpec::new(IP, ["link", "delete", "dev", bridge, "type", "bridge"])
        .with_timeout(Duration::from_secs(5))
}

/// Active connections by UUID and device. No connection names or secrets.
pub fn nmcli_active_connections() -> CommandSpec {
    CommandSpec::new(
        NMCLI,
        [
            "-t",
            "--fields",
            "UUID,TYPE,DEVICE",
            "connection",
            "show",
            "--active",
        ],
    )
}

/// Reconnect one previously active wired profile on a released role NIC.
/// Unlike `device connect`, this cannot invent a new DHCP profile.
pub fn nmcli_connection_up(id: uuid::Uuid, nic: &str) -> CommandSpec {
    CommandSpec::new(
        NMCLI,
        [
            "--wait",
            "10",
            "connection",
            "up",
            "uuid",
            &id.to_string(),
            "ifname",
            nic,
        ],
    )
    .with_timeout(Duration::from_secs(15))
}

/// `nmcli general reload conf`.
pub fn nmcli_reload_conf() -> CommandSpec {
    CommandSpec::new(NMCLI, ["general", "reload", "conf"]).with_timeout(Duration::from_secs(15))
}

/// `nmcli general reload`: NetworkManager re-reads its configuration
/// (`NetworkManager.conf`, `conf.d`) and DNS settings, like SIGHUP. It
/// does not reload connection profiles from disk; that is
/// [`nmcli_connection_reload`] (NetworkManager(8)).
pub fn nmcli_reload() -> CommandSpec {
    CommandSpec::new(NMCLI, ["general", "reload"]).with_timeout(Duration::from_secs(15))
}

/// `nmcli connection reload`: NetworkManager re-reads every connection
/// profile from disk (`/etc/NetworkManager/system-connections`, the
/// netplan-generated `/run/NetworkManager/system-connections`); profiles
/// are never reloaded automatically.
pub fn nmcli_connection_reload() -> CommandSpec {
    CommandSpec::new(NMCLI, ["connection", "reload"]).with_timeout(Duration::from_secs(15))
}

/// `nmcli -g GENERAL.STATE device show <iface>`: the device state as
/// `<number> (<name>)`, e.g. `10 (unmanaged)`. Exits 8 when NetworkManager
/// is not running and 10 when it does not know the device.
pub fn nmcli_device_state(iface: &str) -> CommandSpec {
    CommandSpec::new(NMCLI, ["-g", "GENERAL.STATE", "device", "show", iface])
}

/// `ip -j link show dev <iface>`.
pub fn ip_link_show(iface: &str) -> CommandSpec {
    CommandSpec::new(IP, ["-j", "link", "show", "dev", iface])
}

/// `ip link set dev <iface> up|down`.
pub fn ip_link_state(iface: &str, up: bool) -> CommandSpec {
    CommandSpec::new(
        IP,
        ["link", "set", "dev", iface, if up { "up" } else { "down" }],
    )
}

/// `ip link set dev <iface> address <mac>`.
pub fn ip_link_address(iface: &str, mac: MacAddr) -> CommandSpec {
    CommandSpec::new(
        IP,
        [
            "link".into(),
            "set".into(),
            "dev".into(),
            iface.into(),
            "address".into(),
            mac.to_string(),
        ],
    )
}

/// `ip link set dev <iface> nomaster`.
pub fn ip_link_nomaster(iface: &str) -> CommandSpec {
    CommandSpec::new(IP, ["link", "set", "dev", iface, "nomaster"])
}

/// `ip link set dev <iface> master <bridge>`.
pub fn ip_link_master(iface: &str, bridge: &str) -> CommandSpec {
    CommandSpec::new(IP, ["link", "set", "dev", iface, "master", bridge])
}

/// Link alias readable by both the helper and offline recovery.
pub const HOST_CLIENT_ALIAS: &str = "vopnsense-host-client";

/// Set the helper's private ownership cookie (a local unicast MAC) at
/// creation. Linux applies IFLA_IFALIAS on a subsequent link update.
pub fn host_client_create(mac: MacAddr) -> CommandSpec {
    CommandSpec::new(
        IP,
        [
            "link",
            "add",
            "name",
            HOST_CLIENT,
            "address",
            &mac.to_string(),
            "type",
            "veth",
            "peer",
            "name",
            HOST_CLIENT_PEER,
        ],
    )
}

/// Both ends stay down until the bridge VLAN membership is checked.
pub fn host_client_setup() -> [CommandSpec; 3] {
    [
        CommandSpec::new(
            IP,
            [
                "link",
                "set",
                "dev",
                HOST_CLIENT,
                "alias",
                HOST_CLIENT_ALIAS,
                "addrgenmode",
                "none",
            ],
        ),
        CommandSpec::new(
            IP,
            [
                "link",
                "set",
                "dev",
                HOST_CLIENT_PEER,
                "master",
                BRIDGE_LAN,
                "addrgenmode",
                "none",
            ],
        ),
        CommandSpec::new(
            BRIDGE,
            [
                "vlan",
                "add",
                "dev",
                HOST_CLIENT_PEER,
                "vid",
                "1",
                "pvid",
                "untagged",
            ],
        ),
    ]
}

/// Read the complete VLAN membership of the client port.
pub fn host_client_vlans() -> CommandSpec {
    CommandSpec::new(BRIDGE, ["-j", "vlan", "show", "dev", HOST_CLIENT_PEER])
}

/// Never install a connected route covering the rest of the LAN.
pub fn host_client_address(spec: &vop_contracts::privileged::HostLanClient) -> CommandSpec {
    CommandSpec::new(
        IP,
        [
            "-4",
            "addr",
            "add",
            &format!("{}/{}", spec.address, spec.prefix_len),
            "dev",
            HOST_CLIENT,
            "noprefixroute",
        ],
    )
}

/// Only the appliance is on-link. Never replace another route.
pub fn host_client_gateway(spec: &vop_contracts::privileged::HostLanClient) -> CommandSpec {
    CommandSpec::new(
        IP,
        [
            "-4",
            "route",
            "add",
            &format!("{}/32", spec.gateway),
            "dev",
            HOST_CLIENT,
            "scope",
            "link",
            "src",
            &spec.address.to_string(),
        ],
    )
}

/// Deleting the owned endpoint also removes the peer and its routes.
pub fn host_client_delete() -> CommandSpec {
    CommandSpec::new(IP, ["link", "delete", "dev", HOST_CLIENT, "type", "veth"])
}

/// `ip addr replace <cidr> dev <iface> [nodad]` (`nodad` for IPv6 only).
pub fn ip_addr_replace(cidr: &ipnet::IpNet, iface: &str) -> CommandSpec {
    let mut v = vec![
        "addr".to_owned(),
        "replace".into(),
        cidr.to_string(),
        "dev".into(),
        iface.into(),
    ];
    if matches!(cidr, ipnet::IpNet::V6(_)) {
        v.push("nodad".into());
    }
    CommandSpec::new(IP, v)
}

/// `ip addr del <cidr> dev <iface>`.
pub fn ip_addr_del(cidr: &ipnet::IpNet, iface: &str) -> CommandSpec {
    CommandSpec::new(
        IP,
        [
            "addr".into(),
            "del".into(),
            cidr.to_string(),
            "dev".into(),
            iface.into(),
        ],
    )
}

/// `systemctl --no-ask-password <action> -- <unit>`.
pub fn systemctl_action(action: ServiceAction, unit: &str) -> CommandSpec {
    let a = match action {
        ServiceAction::Enable => "enable",
        ServiceAction::Disable => "disable",
        ServiceAction::Restart => "restart",
    };
    CommandSpec::new(SYSTEMCTL, ["--no-ask-password", a, "--", unit])
}

/// `systemctl --no-ask-password disable --now -- <unit>`.
pub fn systemctl_disable_now(unit: &str) -> CommandSpec {
    CommandSpec::new(
        SYSTEMCTL,
        ["--no-ask-password", "disable", "--now", "--", unit],
    )
}

/// `systemctl --no-ask-password start -- <unit>`.
pub fn systemctl_start(unit: &str) -> CommandSpec {
    CommandSpec::new(SYSTEMCTL, ["--no-ask-password", "start", "--", unit])
}

/// `systemctl --no-ask-password stop -- <unit>`.
pub fn systemctl_stop(unit: &str) -> CommandSpec {
    CommandSpec::new(SYSTEMCTL, ["--no-ask-password", "stop", "--", unit])
}

/// `systemctl --no-ask-password reset-failed -- <unit>`.
pub fn systemctl_reset_failed(unit: &str) -> CommandSpec {
    CommandSpec::new(SYSTEMCTL, ["--no-ask-password", "reset-failed", "--", unit])
}

/// `systemctl --no-ask-password daemon-reload`.
pub fn systemctl_daemon_reload() -> CommandSpec {
    CommandSpec::new(SYSTEMCTL, ["--no-ask-password", "daemon-reload"])
}

/// `dnsmasq --test --conf-file=<file>`: syntax check only, nothing starts.
pub fn dnsmasq_test(conf: &Path) -> CommandSpec {
    CommandSpec::new(
        DNSMASQ,
        ["--test".into(), format!("--conf-file={}", p(conf))],
    )
}

/// `pppd --version`: the PPPoE client is installed and runs.
pub fn pppd_version() -> CommandSpec {
    CommandSpec::new(PPPD, ["--version"])
}

/// Fallback dnsmasq as transient unit `vopnsense-fallback-dnsmasq`.
pub fn fallback_dnsmasq(conf: &Path, leases: &Path, pid: &Path) -> CommandSpec {
    CommandSpec::new(
        SYSTEMD_RUN,
        [
            format!("--unit={FALLBACK_DNSMASQ_UNIT}"),
            "--collect".into(),
            "--quiet".into(),
            "--property=Restart=on-failure".into(),
            "--".into(),
            DNSMASQ.into(),
            "--keep-in-foreground".into(),
            format!("--conf-file={}", p(conf)),
            format!("--dhcp-leasefile={}", p(leases)),
            format!("--pid-file={}", p(pid)),
        ],
    )
}

/// Fallback pppd (PPPoE WAN) as transient unit `vopnsense-fallback-pppd`;
/// the credentials are in the root-only options file.
pub fn fallback_pppd(options: &Path) -> CommandSpec {
    CommandSpec::new(
        SYSTEMD_RUN,
        [
            format!("--unit={FALLBACK_PPPD_UNIT}"),
            "--collect".into(),
            "--quiet".into(),
            "--".into(),
            PPPD.into(),
            "file".into(),
            p(options),
            "nodetach".into(),
        ],
    )
}

/// Graceful shutdown of one foreign VM (VM-002): never forced, never
/// deleting. `owner_uid` is the UID of `owner` (for the per-user session
/// runtime directory); `project` selects the LXD/Incus project
/// (`stop --project <p> <id>`).
pub fn shutdown_foreign_vm(
    kind: ForeignVmKind,
    id: &str,
    uri: Option<&str>,
    owner: Option<(&str, u32)>,
    project: Option<&str>,
) -> CommandSpec {
    let stop = |id: &str| -> Vec<String> {
        let mut v = vec!["stop".to_owned()];
        if let Some(p) = project {
            v.push("--project".into());
            v.push(p.into());
        }
        v.push(id.into());
        v
    };
    let (program, args): (&'static str, Vec<String>) = match kind {
        ForeignVmKind::Libvirt => (
            VIRSH,
            vec![
                "-c".into(),
                uri.unwrap_or("qemu:///system").into(),
                "shutdown".into(),
                "--domain".into(),
                id.into(),
            ],
        ),
        ForeignVmKind::Virtualbox => (
            VBOXMANAGE,
            vec!["controlvm".into(), id.into(), "acpipowerbutton".into()],
        ),
        ForeignVmKind::Vmware => (
            VMRUN,
            vec![
                "-T".into(),
                "ws".into(),
                "stop".into(),
                id.into(),
                "soft".into(),
            ],
        ),
        ForeignVmKind::Lxd => (LXC, stop(id)),
        ForeignVmKind::Multipass => (MULTIPASS, vec!["stop".into(), id.into()]),
        ForeignVmKind::Incus => (INCUS, stop(id)),
    };
    match owner {
        Some((user, uid)) => {
            let mut v = vec![
                "-u".to_owned(),
                user.to_owned(),
                "--".into(),
                program.to_owned(),
            ];
            v.extend(args);
            CommandSpec::new(RUNUSER, v)
                .with_env("XDG_RUNTIME_DIR", &format!("/run/user/{uid}"))
                .with_timeout(Duration::from_secs(60))
        }
        None => CommandSpec::new(program, args).with_timeout(Duration::from_secs(60)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_argv() {
        let names = vec!["qemu-utils".to_owned()];
        assert_eq!(
            apt_install("vopnsense-apt-r1", &names).argv(),
            vec![
                SYSTEMD_RUN,
                "--unit=vopnsense-apt-r1",
                "--wait",
                "--pipe",
                "--collect",
                "--quiet",
                "--setenv=DEBIAN_FRONTEND=noninteractive",
                "--",
                APT_GET,
                "-y",
                "-o",
                "Dpkg::Options::=--force-confdef",
                "-o",
                "Dpkg::Options::=--force-confold",
                "install",
                "--no-install-recommends",
                "qemu-utils"
            ]
        );
        let up = apt_upgrade("u", AptMode::Full, true).argv();
        assert!(up.contains(&"APT::Get::Always-Include-Phased-Updates=true".to_owned()));
        assert_eq!(up.last().map(String::as_str), Some("dist-upgrade"));
        let up = apt_upgrade("u", AptMode::Safe, false).argv();
        assert!(up.contains(&"APT::Get::Always-Include-Phased-Updates=false".to_owned()));
        assert_eq!(up.last().map(String::as_str), Some("upgrade"));
        assert_eq!(
            apt_update("u").argv().last().map(String::as_str),
            Some("update")
        );
        assert_eq!(
            apt_list_upgradable().argv(),
            vec![APT, "list", "--upgradable"]
        );
    }

    #[test]
    fn foreign_vm_argv() {
        assert_eq!(
            shutdown_foreign_vm(
                ForeignVmKind::Libvirt,
                "win11",
                Some("qemu:///system"),
                None,
                None
            )
            .argv(),
            vec![
                VIRSH,
                "-c",
                "qemu:///system",
                "shutdown",
                "--domain",
                "win11"
            ]
        );
        let s = shutdown_foreign_vm(
            ForeignVmKind::Libvirt,
            "x",
            Some("qemu:///session"),
            Some(("alice", 1001)),
            None,
        );
        assert_eq!(
            s.argv(),
            vec![
                RUNUSER,
                "-u",
                "alice",
                "--",
                VIRSH,
                "-c",
                "qemu:///session",
                "shutdown",
                "--domain",
                "x"
            ]
        );
        assert_eq!(
            s.env,
            vec![("XDG_RUNTIME_DIR".to_owned(), "/run/user/1001".to_owned())]
        );
        assert_eq!(
            shutdown_foreign_vm(ForeignVmKind::Virtualbox, "vb", None, None, None).argv(),
            vec![VBOXMANAGE, "controlvm", "vb", "acpipowerbutton"]
        );
        assert_eq!(
            shutdown_foreign_vm(ForeignVmKind::Vmware, "/home/a/x.vmx", None, None, None).argv(),
            vec![VMRUN, "-T", "ws", "stop", "/home/a/x.vmx", "soft"]
        );
        assert_eq!(
            shutdown_foreign_vm(ForeignVmKind::Lxd, "c1", None, None, None).argv(),
            vec![LXC, "stop", "c1"]
        );
        assert_eq!(
            shutdown_foreign_vm(ForeignVmKind::Lxd, "c1", None, None, Some("ci")).argv(),
            vec![LXC, "stop", "--project", "ci", "c1"]
        );
        assert_eq!(
            shutdown_foreign_vm(ForeignVmKind::Incus, "v", None, None, Some("default")).argv(),
            vec![INCUS, "stop", "--project", "default", "v"]
        );
        assert_eq!(
            shutdown_foreign_vm(ForeignVmKind::Multipass, "m", None, None, None).argv(),
            vec![MULTIPASS, "stop", "m"]
        );
    }

    #[test]
    fn misc_argv() {
        let net: ipnet::IpNet = "fd00::1/64".parse().expect("net");
        assert_eq!(
            ip_addr_replace(&net, "br-lan")
                .argv()
                .last()
                .map(String::as_str),
            Some("nodad")
        );
        let net4: ipnet::IpNet = "10.0.0.1/24".parse().expect("net");
        assert_eq!(
            ip_addr_replace(&net4, "br-lan").argv(),
            vec![IP, "addr", "replace", "10.0.0.1/24", "dev", "br-lan"]
        );
        assert_eq!(ip_addr_del(&net4, "br-lan").argv()[2], "del");
        assert_eq!(
            systemctl_action(ServiceAction::Restart, "libvirtd").argv(),
            vec![SYSTEMCTL, "--no-ask-password", "restart", "--", "libvirtd"]
        );
        assert_eq!(
            systemctl_action(ServiceAction::Enable, "u").argv()[2],
            "enable"
        );
        assert_eq!(
            systemctl_action(ServiceAction::Disable, "u").argv()[2],
            "disable"
        );
        assert_eq!(sysctl_write("a.b", "1").argv(), vec![SYSCTL, "-w", "a/b=1"]);
        assert_eq!(
            sysctl_write("net.ipv6.conf.br-lan.20.forwarding", "1").argv(),
            vec![SYSCTL, "-w", "net/ipv6/conf/br-lan.20/forwarding=1"]
        );
        assert_eq!(
            sysctl_read("net.ipv6.conf.br-lan.20.forwarding").argv(),
            vec![SYSCTL, "-e", "-n", "net/ipv6/conf/br-lan.20/forwarding"]
        );
        assert_eq!(
            sysctl_path("net.ipv6.conf.br-wan.forwarding"),
            "net/ipv6/conf/br-wan/forwarding"
        );
        assert_eq!(sysctl_path("net.ipv4.ip_forward"), "net/ipv4/ip_forward");
        assert_eq!(
            sysctl_path("net.bridge.bridge-nf-call-iptables"),
            "net/bridge/bridge-nf-call-iptables"
        );
        assert_eq!(
            sysctl_path("net.ipv6.conf.forwarding"),
            "net/ipv6/conf/forwarding"
        );
        assert_eq!(
            sysctl_path("net.ipv6.conf.br-lan.4094.force_forwarding"),
            "net/ipv6/conf/br-lan.4094/force_forwarding"
        );
        assert_eq!(
            sysctl_path("net.ipv6.conf.default.forwarding"),
            "net/ipv6/conf/default/forwarding"
        );
        assert_eq!(nft_delete_table("inet", "vopnsense_x").argv().len(), 5);
        assert_eq!(
            nft_list_table("bridge", "t").argv(),
            vec![NFT, "list", "table", "bridge", "t"]
        );
        assert_eq!(
            ip_addr_show("br-wan").argv(),
            vec![IP, "-j", "addr", "show", "dev", "br-wan"]
        );
        assert_eq!(
            ip_route_default(true).argv(),
            vec![IP, "-j", "-6", "route", "show", "default"]
        );
        assert_eq!(ip_route_default(false).argv()[2], "-4");
        assert_eq!(
            systemctl_is_active("u.service").argv(),
            vec![
                SYSTEMCTL,
                "--no-ask-password",
                "is-active",
                "--",
                "u.service"
            ]
        );
        assert_eq!(
            udevadm_net_properties("enp1s0").argv(),
            vec![UDEVADM, "info", "--query=property", "/sys/class/net/enp1s0"]
        );
        assert_eq!(
            networkctl_delete(&["br-wan"]).argv(),
            vec![NETWORKCTL, "delete", "br-wan"]
        );
    }
}
