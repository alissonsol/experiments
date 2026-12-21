//! Requirements: PRE-001, NET-001, NET-002, QUAL-001, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d5a62e-9062-4ab4-946b-1ba0d91a24dd
//!
//! Network interface inventory:
//!
//! * enumeration of `/sys/class/net` with the classification rules of
//!   design 9 (`device/` present and not under `/devices/virtual/` means
//!   physical; `wireless/` or `phy80211` means Wi-Fi; no `device/` means
//!   virtual, refined into loopback, bridge, bond, tun/tap, VLAN);
//! * PCI path from the sysfs device path and the stable identity
//!   `pci:<domain:bus:dev.fn>+<permaddr>` (NET-002) from the permanent MAC
//!   read through [`NicProbe`] (`ETHTOOL_GPERMADDR`, real adapter in
//!   [`crate::sys::EthtoolNicProbe`]);
//! * MTU, operstate, carrier, speed, duplex and counters from sysfs;
//! * parsers for `ip -j addr`, `ip -j route`, `ethtool <if>` (supported
//!   link modes), `ethtool -k <if>` (offloads and which are `[fixed]`),
//!   `ethtool --show-priv-flags <if>` (driver private flags) and
//!   `ethtool -i <if>` (NIC firmware version) output;
//! * the master (bridge, bond) and lower devices of an interface from the
//!   sysfs adjacency links.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use vop_contracts::api::NicInfo;
use vop_domain::network::{MacAddr, NicIdentity, NicKind};

use crate::source::{FileSource, link_basename, read_number, read_trimmed, udev_property};

/// `ARPHRD_ETHER`.
const ARPHRD_ETHER: u32 = 1;
/// `ARPHRD_LOOPBACK`.
const ARPHRD_LOOPBACK: u32 = 772;

/// Reads the permanent (factory) MAC address of an interface.
pub trait NicProbe: Send + Sync {
    /// `Ok(None)` when the driver reports no permanent address (virtual
    /// interfaces report an all-zero address, which is mapped to `None`).
    fn permanent_mac(&self, ifname: &str) -> io::Result<Option<MacAddr>>;
}

/// In-memory [`NicProbe`]: interfaces without an entry return `Ok(None)`;
/// entries mapped to `Err` simulate ioctl failures.
#[derive(Debug, Default)]
pub struct FakeNicProbe {
    map: Mutex<BTreeMap<String, Result<MacAddr, io::ErrorKind>>>,
}

impl FakeNicProbe {
    /// Empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the permanent MAC of `ifname`.
    pub fn with(self, ifname: &str, mac: MacAddr) -> Self {
        if let Ok(mut m) = self.map.lock() {
            m.insert(ifname.to_owned(), Ok(mac));
        }
        self
    }

    /// Makes the lookup of `ifname` fail.
    pub fn failing(self, ifname: &str, kind: io::ErrorKind) -> Self {
        if let Ok(mut m) = self.map.lock() {
            m.insert(ifname.to_owned(), Err(kind));
        }
        self
    }
}

impl NicProbe for FakeNicProbe {
    fn permanent_mac(&self, ifname: &str) -> io::Result<Option<MacAddr>> {
        let entry = self.map.lock().ok().and_then(|m| m.get(ifname).cloned());
        match entry {
            Some(Ok(mac)) if mac.is_zero() => Ok(None),
            Some(Ok(mac)) => Ok(Some(mac)),
            Some(Err(kind)) => Err(io::Error::new(kind, "injected ethtool failure")),
            None => Ok(None),
        }
    }
}

/// Bus a physical NIC is attached through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NicBus {
    /// PCI / PCIe function.
    Pci,
    /// USB adapter (behind a PCI USB controller).
    Usb,
    /// Platform or other bus.
    Other,
    /// Virtual interface (no bus).
    None,
}

/// Refinement of virtual interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualKind {
    /// Loopback.
    Loopback,
    /// Linux bridge.
    Bridge,
    /// Bond.
    Bond,
    /// tun/tap.
    TunTap,
    /// 802.1Q VLAN.
    Vlan,
    /// Other software interface (veth, wireguard, dummy, ...).
    Other,
}

/// How the permanent MAC was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermMacSource {
    /// `ETHTOOL_GPERMADDR`.
    Ethtool,
    /// `permaddr` reported by `ip -j addr` (address was changed).
    Iproute,
    /// `addr_assign_type` is 0 (`NET_ADDR_PERM`): the current address is
    /// the permanent one.
    SysfsPermanent,
}

/// One configured address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfAddress {
    /// Address.
    pub address: IpAddr,
    /// Prefix length.
    pub prefix_len: u8,
    /// Scope (`global`, `link`, `host`).
    pub scope: String,
    /// Dynamically assigned (DHCP/SLAAC).
    pub dynamic: bool,
}

impl IfAddress {
    /// `address/prefix`.
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.address, self.prefix_len)
    }
}

/// Interface counters from `statistics/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NicCounters {
    /// Received bytes.
    pub rx_bytes: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Transmit errors.
    pub tx_errors: u64,
    /// Receive drops.
    pub rx_dropped: u64,
    /// Transmit drops.
    pub tx_dropped: u64,
}

/// A host network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostNic {
    /// Kernel name.
    pub name: String,
    /// Interface index.
    pub ifindex: Option<u32>,
    /// Classification.
    pub kind: NicKind,
    /// Refinement for virtual interfaces.
    pub virtual_kind: Option<VirtualKind>,
    /// Attachment bus.
    pub bus: NicBus,
    /// PCI function (`0000:03:00.0`); for USB NICs, the USB controller.
    pub pci_path: Option<String>,
    /// USB interface (`2-1:1.0`) for USB NICs.
    pub usb_port: Option<String>,
    /// Kernel driver.
    pub driver: Option<String>,
    /// PCI vendor ID (`0x10ec`).
    pub vendor_id: Option<String>,
    /// PCI device ID (`0x8125`).
    pub device_id: Option<String>,
    /// Current MAC.
    pub mac: Option<MacAddr>,
    /// Permanent MAC.
    pub perm_mac: Option<MacAddr>,
    /// Source of `perm_mac`.
    pub perm_mac_source: Option<PermMacSource>,
    /// Stable identity (NET-002); only for PCI Ethernet/Wi-Fi NICs with a
    /// known permanent MAC.
    pub identity: Option<NicIdentity>,
    /// MTU.
    pub mtu: Option<u32>,
    /// `operstate` (`up`, `down`, `unknown`, ...).
    pub operstate: Option<String>,
    /// Carrier (unknown while administratively down).
    pub carrier: Option<bool>,
    /// Negotiated speed (Mbit/s).
    pub speed_mbps: Option<u32>,
    /// Duplex (`full`, `half`).
    pub duplex: Option<String>,
    /// Supported link modes (`1000baseT/Full`, ...), best effort.
    pub supported_link_modes: Vec<String>,
    /// Highest speed among the supported link modes (Mbit/s).
    pub max_link_speed_mbps: Option<u32>,
    /// Configured addresses.
    pub addresses: Vec<IfAddress>,
    /// Carries a default route.
    pub default_route: bool,
    /// IPv4 default specifically, unknown when its route query failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_ipv4_route: Option<bool>,
    /// IOMMU group.
    pub iommu_group: Option<u32>,
    /// SR-IOV total VFs.
    pub sriov_total_vfs: Option<u32>,
    /// PCI subsystem vendor ID (`0x1458`), identifying the board vendor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem_vendor_id: Option<String>,
    /// PCI subsystem device ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem_device_id: Option<String>,
    /// Vendor name from the udev hardware database
    /// (`ID_VENDOR_FROM_DATABASE`), best effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_name: Option<String>,
    /// Model name from the udev hardware database
    /// (`ID_MODEL_FROM_DATABASE`), best effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_name: Option<String>,
    /// Offload features (`ethtool -k`), best effort: feature → enabled.
    /// Only [`RELEVANT_OFFLOADS`] are kept.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offloads: BTreeMap<String, bool>,
    /// Offloads of [`RELEVANT_OFFLOADS`] that the driver reports as
    /// `[fixed]` (cannot be changed), best effort.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fixed_offloads: BTreeSet<String>,
    /// Driver private flags (`ethtool --show-priv-flags`), best effort:
    /// flag → on. Empty when the driver defines none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub private_flags: BTreeMap<String, bool>,
    /// NIC firmware version (`ethtool -i`, `firmware-version:`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_version: Option<String>,
    /// Bridge, bond or VRF this interface is a port of
    /// (`/sys/class/net/<if>/master`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master: Option<String>,
    /// Lower devices (`/sys/class/net/<if>/lower_*`): the ports of a
    /// bridge or bond, the parent of a VLAN.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lower: Vec<String>,
    /// systemd-networkd `.network` file configuring the interface
    /// (`networkctl list`; filled by the inventory only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub networkd_file: Option<String>,
    /// NetworkManager device state (`nmcli device`; filled by the
    /// inventory only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nm_state: Option<String>,
    /// Active NetworkManager connection on the interface (filled by the
    /// inventory only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nm_connection: Option<String>,
    /// Counters.
    pub counters: Option<NicCounters>,
    /// Discovery notes and limitations.
    pub notes: Vec<String>,
}

impl HostNic {
    /// Local evidence for an IPv4 route, without probing the upstream.
    pub(crate) fn has_ipv4_uplink(&self) -> bool {
        self.default_ipv4_route == Some(true)
            && self.carrier == Some(true)
            && (self.kind != NicKind::Wireless || self.operstate.as_deref() == Some("up"))
            && self.addresses.iter().any(|a| {
                a.scope == "global" && matches!(a.address, IpAddr::V4(ip)
                    if !ip.is_loopback() && !ip.is_link_local() && matches!(ip.octets()[0], 1..=223))
            })
    }

    /// Physical (has a backing device).
    pub fn is_physical(&self) -> bool {
        matches!(
            self.kind,
            NicKind::Ethernet | NicKind::Wireless | NicKind::Other
        ) && self.bus != NicBus::None
    }

    /// Wired Ethernet with a stable identity: eligible for WAN/LAN roles.
    pub fn eligible_for_role(&self) -> bool {
        self.kind == NicKind::Ethernet && self.identity.is_some()
    }

    /// API view (physical NICs only). NICs without a stable identity get an
    /// identity with an empty PCI path; consumers check
    /// [`NicIdentity::pci_path_well_formed`].
    pub fn to_api(&self, role: Option<String>) -> Option<NicInfo> {
        if !self.is_physical() {
            return None;
        }
        let identity = self.identity.clone().unwrap_or_else(|| NicIdentity {
            pci_path: String::new(),
            perm_mac: self.perm_mac.or(self.mac).unwrap_or_default(),
            name: self.name.clone(),
            kind: self.kind,
        });
        Some(NicInfo {
            identity,
            driver: self.driver.clone().unwrap_or_default(),
            carrier: self.carrier,
            speed_mbps: self.speed_mbps,
            addresses: self.addresses.iter().map(IfAddress::cidr).collect(),
            default_route: self.default_route,
            iommu_group: self.iommu_group,
            sriov: self.sriov_total_vfs.is_some_and(|n| n > 0),
            role,
            master: self.master.clone(),
            networkd_file: self.networkd_file.clone(),
            nm_state: self.nm_state.clone(),
            nm_connection: self.nm_connection.clone(),
        })
    }
}

/// True for a PCI address `dddd:bb:dd.f`.
pub fn is_pci_bdf(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 12
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b':',
            10 => *c == b'.',
            11 => (b'0'..=b'7').contains(c),
            _ => c.is_ascii_hexdigit(),
        })
}

/// Attachment derived from the `/sys/class/net/<if>` link target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePath {
    /// Bus.
    pub bus: NicBus,
    /// Last PCI function on the path.
    pub pci_path: Option<String>,
    /// USB interface for USB NICs.
    pub usb_port: Option<String>,
}

/// Classifies a sysfs device path such as
/// `../../devices/pci0000:00/0000:00:1c.0/0000:03:00.0/net/enp3s0`.
pub fn classify_device_path(target: &str) -> DevicePath {
    let segs: Vec<&str> = target
        .split('/')
        .filter(|s| !s.is_empty() && *s != "..")
        .collect();
    if segs.contains(&"virtual") {
        return DevicePath {
            bus: NicBus::None,
            pci_path: None,
            usb_port: None,
        };
    }
    let end = segs.iter().position(|s| *s == "net").unwrap_or(segs.len());
    let segs = &segs[..end];
    let last_pci = segs.iter().rposition(|s| is_pci_bdf(s));
    let pci_path = last_pci.map(|i| segs[i].to_lowercase());
    let after = last_pci.map_or(segs, |i| &segs[i + 1..]);
    if after.iter().any(|s| s.starts_with("usb")) {
        let usb_port = after
            .iter()
            .rev()
            .find(|s| s.contains(':'))
            .map(|s| (*s).to_owned());
        return DevicePath {
            bus: NicBus::Usb,
            pci_path,
            usb_port,
        };
    }
    match pci_path {
        Some(p) if after.is_empty() => DevicePath {
            bus: NicBus::Pci,
            pci_path: Some(p),
            usb_port: None,
        },
        p => DevicePath {
            bus: NicBus::Other,
            pci_path: p,
            usb_port: None,
        },
    }
}

/// Speed in Mbit/s encoded in an ethtool link mode name
/// (`2500baseT/Full` → 2500).
pub fn link_mode_speed(mode: &str) -> Option<u32> {
    let digits: String = mode.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() || !mode[digits.len()..].starts_with("base") {
        return None;
    }
    digits.parse().ok()
}

/// Reads the sysfs view of every interface. Addresses, default routes and
/// link modes are merged later by [`apply_ip_addr`], [`apply_default_routes`]
/// and [`apply_ethtool`].
pub fn read_sysfs_nics(files: &dyn FileSource, probe: &dyn NicProbe) -> io::Result<Vec<HostNic>> {
    let mut out = Vec::new();
    for name in files.read_dir("/sys/class/net")? {
        if name == "bonding_masters" {
            continue;
        }
        out.push(read_one(files, probe, &name));
    }
    Ok(out)
}

fn read_one(files: &dyn FileSource, probe: &dyn NicProbe, name: &str) -> HostNic {
    let base = format!("/sys/class/net/{name}");
    let at = |rel: &str| format!("{base}/{rel}");
    let link_target = files.read_link(&base).unwrap_or_default();
    let has_device = files.exists(&at("device"));
    let path = if has_device {
        classify_device_path(&link_target)
    } else {
        DevicePath {
            bus: NicBus::None,
            pci_path: None,
            usb_port: None,
        }
    };
    let arp_type: Option<u32> = read_number(files, &at("type"));
    let wireless = files.exists(&at("wireless")) || files.exists(&at("phy80211"));
    let (kind, virtual_kind) = if arp_type == Some(ARPHRD_LOOPBACK) || name == "lo" {
        (NicKind::Virtual, Some(VirtualKind::Loopback))
    } else if path.bus == NicBus::None {
        let vk = if files.exists(&at("bridge")) {
            VirtualKind::Bridge
        } else if files.exists(&at("bonding")) {
            VirtualKind::Bond
        } else if files.exists(&at("tun_flags")) {
            VirtualKind::TunTap
        } else if files.exists(&format!("/proc/net/vlan/{name}")) {
            VirtualKind::Vlan
        } else {
            VirtualKind::Other
        };
        (NicKind::Virtual, Some(vk))
    } else if wireless {
        (NicKind::Wireless, None)
    } else if arp_type == Some(ARPHRD_ETHER) {
        (NicKind::Ethernet, None)
    } else {
        (NicKind::Other, None)
    };

    let mut notes = Vec::new();
    let mac = read_trimmed(files, &at("address"))
        .and_then(|s| s.parse::<MacAddr>().ok())
        .filter(|m| !m.is_zero());
    let (mut perm_mac, mut perm_mac_source) = (None, None);
    if kind != NicKind::Virtual {
        match probe.permanent_mac(name) {
            Ok(Some(m)) => {
                perm_mac = Some(m);
                perm_mac_source = Some(PermMacSource::Ethtool);
            }
            Ok(None) => {}
            Err(e) => notes.push(format!("permanent MAC unavailable through ethtool: {e}")),
        }
        if perm_mac.is_none() && read_number::<u8>(files, &at("addr_assign_type")) == Some(0) {
            perm_mac = mac;
            perm_mac_source = mac.map(|_| PermMacSource::SysfsPermanent);
        }
    }
    let speed_mbps = read_trimmed(files, &at("speed"))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|s| *s > 0 && *s < i64::from(u32::MAX))
        .and_then(|s| u32::try_from(s).ok());
    let duplex = read_trimmed(files, &at("duplex")).filter(|d| d == "full" || d == "half");
    let counters = files.exists(&at("statistics")).then(|| {
        let c = |n: &str| read_number::<u64>(files, &at(&format!("statistics/{n}"))).unwrap_or(0);
        NicCounters {
            rx_bytes: c("rx_bytes"),
            tx_bytes: c("tx_bytes"),
            rx_packets: c("rx_packets"),
            tx_packets: c("tx_packets"),
            rx_errors: c("rx_errors"),
            tx_errors: c("tx_errors"),
            rx_dropped: c("rx_dropped"),
            tx_dropped: c("tx_dropped"),
        }
    });
    let ifindex: Option<u32> = read_number(files, &at("ifindex"));
    let hwdb = if has_device {
        ifindex
            .and_then(|i| files.read_to_string(&format!("/run/udev/data/n{i}")).ok())
            .map(|t| parse_udev_hwdb(&t))
    } else {
        None
    };
    let mut nic = HostNic {
        name: name.to_owned(),
        ifindex,
        kind,
        virtual_kind,
        bus: path.bus,
        pci_path: path.pci_path,
        usb_port: path.usb_port,
        driver: if has_device {
            link_basename(files, &at("device/driver"))
        } else {
            None
        },
        vendor_id: if path.bus == NicBus::Pci {
            read_trimmed(files, &at("device/vendor"))
        } else {
            None
        },
        device_id: if path.bus == NicBus::Pci {
            read_trimmed(files, &at("device/device"))
        } else {
            None
        },
        mac,
        perm_mac,
        perm_mac_source,
        identity: None,
        mtu: read_number(files, &at("mtu")),
        operstate: read_trimmed(files, &at("operstate")),
        carrier: read_number::<u8>(files, &at("carrier")).map(|c| c != 0),
        speed_mbps,
        duplex,
        supported_link_modes: Vec::new(),
        max_link_speed_mbps: None,
        addresses: Vec::new(),
        default_route: false,
        default_ipv4_route: None,
        iommu_group: if has_device {
            link_basename(files, &at("device/iommu_group")).and_then(|g| g.parse().ok())
        } else {
            None
        },
        sriov_total_vfs: if has_device {
            read_number(files, &at("device/sriov_totalvfs"))
        } else {
            None
        },
        subsystem_vendor_id: if path.bus == NicBus::Pci {
            read_trimmed(files, &at("device/subsystem_vendor"))
        } else {
            None
        },
        subsystem_device_id: if path.bus == NicBus::Pci {
            read_trimmed(files, &at("device/subsystem_device"))
        } else {
            None
        },
        vendor_name: hwdb.as_ref().and_then(|h| h.vendor.clone()),
        model_name: hwdb.and_then(|h| h.model),
        offloads: BTreeMap::new(),
        fixed_offloads: BTreeSet::new(),
        private_flags: BTreeMap::new(),
        firmware_version: None,
        master: link_basename(files, &at("master")),
        lower: files
            .read_dir(&base)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|e| e.strip_prefix("lower_").map(str::to_owned))
            .filter(|l| !l.is_empty())
            .collect(),
        networkd_file: None,
        nm_state: None,
        nm_connection: None,
        counters,
        notes,
    };
    if nic.bus == NicBus::Usb {
        nic.notes
            .push("USB adapter: no stable PCI identity; not eligible for the WAN/LAN roles".into());
    }
    refresh_identity(&mut nic);
    nic
}

/// Vendor/model names from a udev database record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdevHwdb {
    /// `ID_VENDOR_FROM_DATABASE`.
    pub vendor: Option<String>,
    /// `ID_MODEL_FROM_DATABASE`.
    pub model: Option<String>,
}

/// Parses a udev database record (`/run/udev/data/n<ifindex>`, lines
/// `E:KEY=value`) for the hardware database names.
pub fn parse_udev_hwdb(text: &str) -> UdevHwdb {
    UdevHwdb {
        vendor: udev_property(text, "ID_VENDOR_FROM_DATABASE"),
        model: udev_property(text, "ID_MODEL_FROM_DATABASE"),
    }
}

/// Recomputes [`HostNic::identity`] from the current fields.
pub fn refresh_identity(nic: &mut HostNic) {
    nic.identity = match (&nic.pci_path, nic.perm_mac) {
        (Some(p), Some(m))
            if nic.bus == NicBus::Pci
                && matches!(nic.kind, NicKind::Ethernet | NicKind::Wireless)
                && m.is_valid_unicast() =>
        {
            Some(NicIdentity {
                pci_path: p.clone(),
                perm_mac: m,
                name: nic.name.clone(),
                kind: nic.kind,
            })
        }
        _ => None,
    };
}

/// Error parsing iproute2 or ethtool output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cannot parse {what}: {message}")]
pub struct NicParseError {
    /// Which output.
    pub what: &'static str,
    /// Parser message.
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct IpLinkJson {
    ifname: Option<String>,
    #[serde(default)]
    permaddr: Option<String>,
    #[serde(default)]
    addr_info: Vec<AddrInfoJson>,
}

#[derive(Debug, Deserialize)]
struct AddrInfoJson {
    local: Option<String>,
    prefixlen: Option<u8>,
    scope: Option<String>,
    #[serde(default)]
    dynamic: bool,
}

/// Addresses and `permaddr` of one interface from `ip -j addr`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpAddrEntry {
    /// Addresses.
    pub addresses: Vec<IfAddress>,
    /// `permaddr` (only present when the current MAC was changed).
    pub permaddr: Option<MacAddr>,
}

/// Parses `ip -j addr show` output, keyed by interface name.
pub fn parse_ip_addr_json(text: &str) -> Result<BTreeMap<String, IpAddrEntry>, NicParseError> {
    let links: Vec<IpLinkJson> = serde_json::from_str(text.trim()).map_err(|e| NicParseError {
        what: "ip -j addr",
        message: e.to_string(),
    })?;
    let mut out = BTreeMap::new();
    for l in links {
        let Some(name) = l.ifname else { continue };
        let addresses = l
            .addr_info
            .into_iter()
            .filter_map(|a| {
                Some(IfAddress {
                    address: a.local?.parse().ok()?,
                    prefix_len: a.prefixlen?,
                    scope: a.scope.unwrap_or_else(|| "global".into()),
                    dynamic: a.dynamic,
                })
            })
            .collect();
        let permaddr = l.permaddr.and_then(|p| p.parse().ok());
        out.insert(
            name,
            IpAddrEntry {
                addresses,
                permaddr,
            },
        );
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct RouteJson {
    dst: Option<String>,
    dev: Option<String>,
}

/// Interfaces carrying a default route, from `ip -j route show default`
/// (IPv4 or IPv6).
pub fn parse_default_route_devs(text: &str) -> Result<Vec<String>, NicParseError> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let routes: Vec<RouteJson> = serde_json::from_str(text).map_err(|e| NicParseError {
        what: "ip -j route",
        message: e.to_string(),
    })?;
    let mut devs: Vec<String> = routes
        .into_iter()
        .filter(|r| r.dst.as_deref().is_none_or(|d| d == "default"))
        .filter_map(|r| r.dev)
        .collect();
    devs.sort();
    devs.dedup();
    Ok(devs)
}

/// Fields of `ethtool <if>` output used by the inventory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EthtoolInfo {
    /// Supported link modes.
    pub supported_link_modes: Vec<String>,
    /// Advertised link modes.
    pub advertised_link_modes: Vec<String>,
    /// Speed (Mbit/s).
    pub speed_mbps: Option<u32>,
    /// Duplex (lowercase).
    pub duplex: Option<String>,
    /// Link detected.
    pub link_detected: Option<bool>,
}

/// Parses `ethtool <ifname>` text output (`Settings for ...`). Continuation
/// lines (indented, without `:`) extend the previous key.
pub fn parse_ethtool(text: &str) -> Result<EthtoolInfo, NicParseError> {
    if !text.contains("Settings for ") {
        return Err(NicParseError {
            what: "ethtool",
            message: "no \"Settings for\" header".into(),
        });
    }
    let mut kv: Vec<(String, String)> = Vec::new();
    for line in text
        .lines()
        .skip_while(|l| !l.starts_with("Settings for "))
        .skip(1)
    {
        match line.split_once(':') {
            Some((k, v)) => kv.push((k.trim().to_owned(), v.trim().to_owned())),
            None => {
                if let Some(last) = kv.last_mut() {
                    last.1.push(' ');
                    last.1.push_str(line.trim());
                }
            }
        }
    }
    let get = |k: &str| kv.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    let modes = |k: &str| -> Vec<String> {
        get(k)
            .filter(|v| !v.starts_with("Not reported"))
            .map(|v| v.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default()
    };
    Ok(EthtoolInfo {
        supported_link_modes: modes("Supported link modes"),
        advertised_link_modes: modes("Advertised link modes"),
        speed_mbps: get("Speed")
            .and_then(|s| s.strip_suffix("Mb/s"))
            .and_then(|s| s.parse().ok()),
        duplex: get("Duplex")
            .filter(|d| !d.starts_with("Unknown"))
            .map(|d| {
                d.split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_lowercase()
            }),
        link_detected: get("Link detected").map(|v| v == "yes"),
    })
}

/// Offload features recorded in the inventory and the qualification
/// profile (QUAL-001): checksum, segmentation, receive coalescing, VLAN
/// and flow-steering offloads that change the forwarding data path, and
/// hardware VLAN filtering (`rx-vlan-filter`, which can hide frames of
/// VLANs not configured on the NIC; HW-02).
pub const RELEVANT_OFFLOADS: [&str; 13] = [
    "rx-checksumming",
    "tx-checksumming",
    "scatter-gather",
    "tcp-segmentation-offload",
    "generic-segmentation-offload",
    "generic-receive-offload",
    "large-receive-offload",
    "rx-vlan-offload",
    "tx-vlan-offload",
    "ntuple-filters",
    "receive-hashing",
    "rx-gro-hw",
    "rx-vlan-filter",
];

/// Parses `ethtool -k <ifname>` (`Features for ...:` then `name: on|off
/// [fixed]`), keeping [`RELEVANT_OFFLOADS`].
pub fn parse_ethtool_features(text: &str) -> Result<BTreeMap<String, bool>, NicParseError> {
    if !text.lines().any(|l| l.starts_with("Features for ")) {
        return Err(NicParseError {
            what: "ethtool -k",
            message: "no \"Features for\" header".into(),
        });
    }
    Ok(text
        .lines()
        .skip_while(|l| !l.starts_with("Features for "))
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter_map(|(k, v)| {
            let k = k.trim();
            let on = match v.split_whitespace().next() {
                Some("on") => true,
                Some("off") => false,
                _ => return None,
            };
            RELEVANT_OFFLOADS.contains(&k).then(|| (k.to_owned(), on))
        })
        .collect())
}

/// The [`RELEVANT_OFFLOADS`] that `ethtool -k` reports as `[fixed]` (the
/// driver does not let them change), whatever their value.
pub fn parse_fixed_features(text: &str) -> BTreeSet<String> {
    text.lines()
        .skip_while(|l| !l.starts_with("Features for "))
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, v)| RELEVANT_OFFLOADS.contains(&k.trim()) && v.contains("[fixed]"))
        .map(|(k, _)| k.trim().to_owned())
        .collect()
}

/// Parses `ethtool --show-priv-flags <ifname>` (`Private flags for ...:`
/// then `name<padding>: on|off`). `No private flags defined` (older
/// ethtool) is an empty map.
pub fn parse_ethtool_priv_flags(text: &str) -> Result<BTreeMap<String, bool>, NicParseError> {
    if text.contains("No private flags defined") {
        return Ok(BTreeMap::new());
    }
    if !text.lines().any(|l| l.starts_with("Private flags for ")) {
        return Err(NicParseError {
            what: "ethtool --show-priv-flags",
            message: "no \"Private flags for\" header".into(),
        });
    }
    Ok(text
        .lines()
        .skip_while(|l| !l.starts_with("Private flags for "))
        .skip(1)
        .filter_map(|l| l.rsplit_once(':'))
        .filter_map(|(k, v)| {
            let on = match v.trim() {
                "on" => true,
                "off" => false,
                _ => return None,
            };
            let k = k.trim();
            (!k.is_empty()).then(|| (k.to_owned(), on))
        })
        .collect())
}

/// The `firmware-version:` value of `ethtool -i <ifname>`; `None` when
/// absent or empty.
pub fn parse_ethtool_driver_info(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("firmware-version:"))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Compact `name=on,name=off` rendering of a flag map (qualification
/// profile value of offloads and private flags).
pub fn flags_summary(flags: &BTreeMap<String, bool>) -> String {
    flags
        .iter()
        .map(|(k, v)| format!("{k}={}", if *v { "on" } else { "off" }))
        .collect::<Vec<_>>()
        .join(",")
}

/// Compact `name=on,name=off` rendering of offloads (qualification
/// profile value).
pub fn offloads_summary(offloads: &BTreeMap<String, bool>) -> String {
    flags_summary(offloads)
}

/// Merges `ip -j addr` results (addresses; `permaddr` when ethtool gave no
/// permanent MAC).
pub fn apply_ip_addr(nics: &mut [HostNic], entries: &BTreeMap<String, IpAddrEntry>) {
    for nic in nics.iter_mut() {
        let Some(e) = entries.get(&nic.name) else {
            continue;
        };
        nic.addresses = e.addresses.clone();
        if nic.kind != NicKind::Virtual
            && nic.perm_mac_source != Some(PermMacSource::Ethtool)
            && let Some(p) = e.permaddr
        {
            nic.perm_mac = Some(p);
            nic.perm_mac_source = Some(PermMacSource::Iproute);
            refresh_identity(nic);
        }
    }
}

/// Marks interfaces carrying a default route.
pub fn apply_default_routes(nics: &mut [HostNic], devs: &[String]) {
    for nic in nics.iter_mut() {
        nic.default_route = devs.contains(&nic.name);
    }
}

/// Merges ethtool results into one NIC.
pub fn apply_ethtool(nic: &mut HostNic, info: &EthtoolInfo) {
    nic.supported_link_modes = info.supported_link_modes.clone();
    nic.max_link_speed_mbps = info
        .supported_link_modes
        .iter()
        .filter_map(|m| link_mode_speed(m))
        .max();
    if nic.speed_mbps.is_none() {
        nic.speed_mbps = info.speed_mbps;
    }
    if nic.duplex.is_none() {
        nic.duplex = info.duplex.clone();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::source::FakeFiles;

    pub(crate) fn mac(s: &str) -> MacAddr {
        s.parse().unwrap()
    }

    /// A realistic appliance modelled on the MS-A2: a Realtek and an Intel
    /// I226-V 2.5G port, a dual-port Intel X710 (SFP+) with a changed MAC
    /// on port 1, Wi-Fi, a USB NIC, loopback, a libvirt bridge with a tap
    /// port, a VLAN and a bond.
    pub(crate) fn appliance_files() -> FakeFiles {
        let mut f = FakeFiles::new().file("/sys/class/net/bonding_masters", "\n");
        let phys = [
            (
                "enp3s0",
                "../../devices/pci0000:00/0000:00:03.1/0000:03:00.0/net/enp3s0",
                "r8169",
                "38:05:25:36:a6:85",
                "0",
                "-1",
                "unknown",
                "down",
                "",
                "18",
                "0x10ec",
                "0x8125",
            ),
            (
                "enp4s0",
                "../../devices/pci0000:00/0000:00:03.2/0000:04:00.0/net/enp4s0",
                "igc",
                "38:05:25:36:a6:86",
                "0",
                "1000",
                "full",
                "up",
                "1",
                "19",
                "0x8086",
                "0x125c",
            ),
            (
                "enp5s0f0np0",
                "../../devices/pci0000:00/0000:00:02.1/0000:05:00.0/net/enp5s0f0np0",
                "i40e",
                "b8:ce:f6:10:20:30",
                "0",
                "10000",
                "full",
                "up",
                "1",
                "20",
                "0x8086",
                "0x1572",
            ),
            (
                "enp5s0f1np1",
                "../../devices/pci0000:00/0000:00:02.1/0000:05:00.1/net/enp5s0f1np1",
                "i40e",
                "02:11:22:33:44:55",
                "3",
                "-1",
                "unknown",
                "down",
                "0",
                "20",
                "0x8086",
                "0x1572",
            ),
            (
                "wlp6s0",
                "../../devices/pci0000:00/0000:00:02.2/0000:06:00.0/net/wlp6s0",
                "mt7921e",
                "90:7a:be:e7:b6:03",
                "0",
                "",
                "",
                "down",
                "0",
                "21",
                "0x14c3",
                "0x0616",
            ),
            (
                "enx001122334455",
                "../../devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/net/enx001122334455",
                "r8152",
                "00:11:22:33:44:55",
                "0",
                "100",
                "full",
                "up",
                "1",
                "",
                "",
                "",
            ),
        ];
        for (
            i,
            (
                name,
                target,
                driver,
                addr,
                assign,
                speed,
                duplex,
                oper,
                carrier,
                group,
                vendor,
                device,
            ),
        ) in phys.iter().enumerate()
        {
            let b = format!("/sys/class/net/{name}");
            f = f
                .link(&b, target)
                .dir(&format!("{b}/device"))
                .link(
                    &format!("{b}/device/driver"),
                    &format!("../../../../bus/pci/drivers/{driver}"),
                )
                .file(&format!("{b}/address"), format!("{addr}\n"))
                .file(&format!("{b}/addr_assign_type"), format!("{assign}\n"))
                .file(&format!("{b}/type"), "1\n")
                .file(&format!("{b}/ifindex"), format!("{}\n", i + 2))
                .file(&format!("{b}/mtu"), "1500\n")
                .file(&format!("{b}/operstate"), format!("{oper}\n"))
                .file(&format!("{b}/statistics/rx_bytes"), "123456789\n")
                .file(&format!("{b}/statistics/tx_bytes"), "987654\n")
                .file(&format!("{b}/statistics/rx_errors"), "2\n");
            if !speed.is_empty() {
                f = f.file(&format!("{b}/speed"), format!("{speed}\n"));
            } else {
                f = f.error(&format!("{b}/speed"), io::ErrorKind::InvalidInput);
            }
            if !duplex.is_empty() {
                f = f.file(&format!("{b}/duplex"), format!("{duplex}\n"));
            }
            if !carrier.is_empty() {
                f = f.file(&format!("{b}/carrier"), format!("{carrier}\n"));
            }
            if !group.is_empty() {
                f = f.link(
                    &format!("{b}/device/iommu_group"),
                    &format!("../../../../kernel/iommu_groups/{group}"),
                );
            }
            if !vendor.is_empty() {
                f = f
                    .file(&format!("{b}/device/vendor"), format!("{vendor}\n"))
                    .file(&format!("{b}/device/device"), format!("{device}\n"));
            }
        }
        f = f
            .file("/sys/class/net/enp3s0/device/subsystem_vendor", "0x1462\n")
            .file("/sys/class/net/enp3s0/device/subsystem_device", "0x7d78\n")
            .file(
                "/run/udev/data/n2",
                include_str!("../tests/fixtures/udev-data.enp3s0"),
            )
            .file("/sys/class/net/enp5s0f0np0/device/sriov_totalvfs", "8\n")
            .dir("/sys/class/net/wlp6s0/wireless")
            .link("/sys/class/net/wlp6s0/phy80211", "../../../ieee80211/phy0");
        // virtual interfaces
        f = f
            .link("/sys/class/net/lo", "../../devices/virtual/net/lo")
            .file("/sys/class/net/lo/type", "772\n")
            .file("/sys/class/net/lo/address", "00:00:00:00:00:00\n")
            .file("/sys/class/net/lo/mtu", "65536\n")
            .link("/sys/class/net/virbr0", "../../devices/virtual/net/virbr0")
            .file("/sys/class/net/virbr0/type", "1\n")
            .file("/sys/class/net/virbr0/address", "52:54:00:aa:bb:cc\n")
            .file("/sys/class/net/virbr0/addr_assign_type", "3\n")
            .dir("/sys/class/net/virbr0/bridge")
            .link("/sys/class/net/vnet0", "../../devices/virtual/net/vnet0")
            .file("/sys/class/net/vnet0/type", "1\n")
            .file("/sys/class/net/vnet0/tun_flags", "0x5002\n")
            .link("/sys/class/net/vnet0/master", "../virbr0")
            .link("/sys/class/net/virbr0/lower_vnet0", "../vnet0")
            .link(
                "/sys/class/net/enp4s0.20",
                "../../devices/virtual/net/enp4s0.20",
            )
            .file("/sys/class/net/enp4s0.20/type", "1\n")
            .link("/sys/class/net/enp4s0.20/lower_enp4s0", "../enp4s0")
            .file("/proc/net/vlan/enp4s0.20", "enp4s0.20  VID: 20\n")
            .link("/sys/class/net/bond0", "../../devices/virtual/net/bond0")
            .dir("/sys/class/net/bond0/bonding")
            .link("/sys/class/net/veth1", "../../devices/virtual/net/veth1")
            .file("/sys/class/net/veth1/type", "1\n");
        f
    }

    pub(crate) fn appliance_probe() -> FakeNicProbe {
        FakeNicProbe::new()
            .with("enp3s0", mac("38:05:25:36:a6:85"))
            .with("enp4s0", mac("38:05:25:36:a6:86"))
            .with("enp5s0f0np0", mac("b8:ce:f6:10:20:30"))
            .with("enp5s0f1np1", MacAddr::default())
            .with("wlp6s0", mac("90:7a:be:e7:b6:03"))
            .failing("enx001122334455", io::ErrorKind::PermissionDenied)
    }

    fn by_name<'a>(n: &'a [HostNic], name: &str) -> &'a HostNic {
        n.iter().find(|x| x.name == name).unwrap()
    }

    #[test]
    fn classifies_sysfs() {
        let nics = read_sysfs_nics(&appliance_files(), &appliance_probe()).unwrap();
        assert_eq!(nics.len(), 12);
        let e3 = by_name(&nics, "enp3s0");
        assert_eq!((e3.kind, e3.bus), (NicKind::Ethernet, NicBus::Pci));
        assert_eq!(e3.pci_path.as_deref(), Some("0000:03:00.0"));
        assert_eq!(e3.driver.as_deref(), Some("r8169"));
        assert_eq!(
            (e3.vendor_id.as_deref(), e3.device_id.as_deref()),
            (Some("0x10ec"), Some("0x8125"))
        );
        assert_eq!(e3.speed_mbps, None);
        assert_eq!(e3.duplex, None);
        assert_eq!(e3.carrier, None);
        assert_eq!(e3.iommu_group, Some(18));
        assert_eq!(
            e3.identity.as_ref().unwrap().stable_id(),
            "pci:0000:03:00.0+38:05:25:36:a6:85"
        );
        assert!(e3.eligible_for_role() && e3.is_physical());
        assert_eq!(e3.counters.unwrap().rx_errors, 2);
        let e4 = by_name(&nics, "enp4s0");
        assert_eq!(
            (e4.speed_mbps, e4.duplex.as_deref(), e4.carrier),
            (Some(1000), Some("full"), Some(true))
        );
        let m0 = by_name(&nics, "enp5s0f0np0");
        assert_eq!(m0.sriov_total_vfs, Some(8));
        // port 1: ethtool reports zeros and the address was set → no permanent MAC yet
        let m1 = by_name(&nics, "enp5s0f1np1");
        assert_eq!((m1.perm_mac, m1.identity.as_ref()), (None, None));
        assert!(!m1.eligible_for_role());
        let w = by_name(&nics, "wlp6s0");
        assert_eq!(w.kind, NicKind::Wireless);
        assert!(w.identity.is_some() && !w.eligible_for_role());
        let usb = by_name(&nics, "enx001122334455");
        assert_eq!(usb.bus, NicBus::Usb);
        assert_eq!(usb.usb_port.as_deref(), Some("2-1:1.0"));
        assert_eq!(usb.pci_path.as_deref(), Some("0000:00:14.0"));
        assert_eq!(usb.perm_mac_source, Some(PermMacSource::SysfsPermanent));
        assert!(usb.identity.is_none());
        assert_eq!(usb.notes.len(), 2, "{:?}", usb.notes);
        let virt: Vec<_> = nics
            .iter()
            .filter(|n| n.kind == NicKind::Virtual)
            .map(|n| (n.name.as_str(), n.virtual_kind.unwrap()))
            .collect();
        assert_eq!(
            virt,
            vec![
                ("bond0", VirtualKind::Bond),
                ("enp4s0.20", VirtualKind::Vlan),
                ("lo", VirtualKind::Loopback),
                ("veth1", VirtualKind::Other),
                ("virbr0", VirtualKind::Bridge),
                ("vnet0", VirtualKind::TunTap)
            ]
        );
        // adjacency: the tap is a port of virbr0, the VLAN sits on enp4s0
        assert_eq!(by_name(&nics, "vnet0").master.as_deref(), Some("virbr0"));
        assert_eq!(by_name(&nics, "virbr0").lower, vec!["vnet0"]);
        assert_eq!(by_name(&nics, "enp4s0.20").lower, vec!["enp4s0"]);
        assert!(e3.master.is_none() && e3.lower.is_empty());
        let lo = by_name(&nics, "lo");
        assert_eq!((lo.mac, lo.perm_mac, lo.mtu), (None, None, Some(65536)));
        assert!(lo.to_api(None).is_none());
        assert!(read_sysfs_nics(&FakeFiles::new(), &FakeNicProbe::new()).is_err());
    }

    #[test]
    fn device_paths() {
        assert_eq!(
            classify_device_path("../../devices/pci0000:00/0000:00:1C.0/0000:03:00.0/net/x"),
            DevicePath {
                bus: NicBus::Pci,
                pci_path: Some("0000:03:00.0".into()),
                usb_port: None
            }
        );
        assert_eq!(
            classify_device_path("../../devices/virtual/net/br0").bus,
            NicBus::None
        );
        let p = classify_device_path("../../devices/platform/soc/30be0000.ethernet/net/eth0");
        assert_eq!((p.bus, p.pci_path), (NicBus::Other, None));
        let p = classify_device_path("../../devices/pci0000:00/0000:00:1d.0/virtio1/net/eth0");
        assert_eq!(
            (p.bus, p.pci_path.as_deref()),
            (NicBus::Other, Some("0000:00:1d.0"))
        );
        assert!(
            is_pci_bdf("0000:05:00.1") && !is_pci_bdf("0000:05:00.8") && !is_pci_bdf("pci0000:00")
        );
    }

    #[test]
    fn link_mode_speeds() {
        assert_eq!(link_mode_speed("2500baseT/Full"), Some(2500));
        assert_eq!(link_mode_speed("100000baseCR4/Full"), Some(100_000));
        assert_eq!(link_mode_speed("Autoneg"), None);
        assert_eq!(link_mode_speed("10x/Full"), None);
    }

    #[test]
    fn ip_addr_json() {
        let m = parse_ip_addr_json(include_str!("../tests/fixtures/ip-addr.json")).unwrap();
        let e4 = &m["enp4s0"];
        let cidrs: Vec<_> = e4.addresses.iter().map(IfAddress::cidr).collect();
        assert_eq!(
            cidrs,
            vec![
                "192.168.7.204/24",
                "fd64:e54e:56bb:8063:3a05:25ff:fe36:a686/64",
                "fe80::3a05:25ff:fe36:a686/64"
            ]
        );
        assert!(e4.addresses[0].dynamic);
        assert_eq!(e4.addresses[2].scope, "link");
        assert_eq!(m["enp5s0f1np1"].permaddr, Some(mac("b8:ce:f6:10:20:31")));
        assert!(m["enp3s0"].addresses.is_empty());
        assert!(parse_ip_addr_json("not json").is_err());
        assert!(parse_ip_addr_json("[{}]").unwrap().is_empty());
    }

    #[test]
    fn default_routes() {
        let v4 = parse_default_route_devs(include_str!("../tests/fixtures/ip-route-default.json"))
            .unwrap();
        assert_eq!(v4, vec!["enp4s0"]);
        assert!(parse_default_route_devs("").unwrap().is_empty());
        assert!(parse_default_route_devs("[]").unwrap().is_empty());
        assert!(parse_default_route_devs("{").is_err());
        let v =
            parse_default_route_devs(r#"[{"dst":"10.0.0.0/8","dev":"x"},{"dev":"y"}]"#).unwrap();
        assert_eq!(v, vec!["y"]);
    }

    #[test]
    fn ethtool_text() {
        let e = parse_ethtool(include_str!("../tests/fixtures/ethtool.enp3s0")).unwrap();
        assert_eq!(
            e.supported_link_modes,
            vec![
                "10baseT/Half",
                "10baseT/Full",
                "100baseT/Half",
                "100baseT/Full",
                "1000baseT/Full",
                "2500baseT/Full"
            ]
        );
        assert_eq!(e.advertised_link_modes.len(), 6);
        assert_eq!(
            (e.speed_mbps, e.duplex.as_deref(), e.link_detected),
            (None, None, Some(false))
        );
        let up = parse_ethtool(include_str!("../tests/fixtures/ethtool.enp5s0f0np0")).unwrap();
        assert_eq!(
            (up.speed_mbps, up.duplex.as_deref(), up.link_detected),
            (Some(10000), Some("full"), Some(true))
        );
        assert!(
            up.supported_link_modes
                .contains(&"10000baseSR/Full".to_owned())
        );
        let lo = parse_ethtool(
            "netlink error: Operation not permitted\nSettings for lo:\n\tLink detected: yes\n",
        )
        .unwrap();
        assert!(lo.supported_link_modes.is_empty());
        assert!(parse_ethtool("no such device").is_err());
    }

    #[test]
    fn ethtool_features_and_hwdb() {
        let k = parse_ethtool_features(include_str!("../tests/fixtures/ethtool-k.enp3s0")).unwrap();
        assert_eq!(k.len(), RELEVANT_OFFLOADS.len());
        assert!(k["rx-checksumming"]);
        assert!(
            !k["generic-segmentation-offload"],
            "[requested on] is still off"
        );
        assert!(!k["large-receive-offload"]);
        assert!(
            !k.contains_key("tx-checksum-ipv4") && !k.contains_key("highdma"),
            "sub-features and irrelevant ones dropped"
        );
        let summary = offloads_summary(&k);
        assert!(
            summary.starts_with("generic-receive-offload=on,generic-segmentation-offload=off,")
        );
        let m = parse_ethtool_features(include_str!("../tests/fixtures/ethtool-k.enp5s0f0np0"))
            .unwrap();
        assert!(m["tcp-segmentation-offload"] && m["receive-hashing"]);
        assert!(m["rx-vlan-filter"], "X710 filters VLANs in hardware");
        // [fixed]: only relevant features are kept, whatever their value
        let fixed = parse_fixed_features(include_str!("../tests/fixtures/ethtool-k.enp5s0f0np0"));
        assert_eq!(
            fixed.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["large-receive-offload", "rx-gro-hw", "rx-vlan-filter"]
        );
        let fixed3 = parse_fixed_features(include_str!("../tests/fixtures/ethtool-k.enp3s0"));
        assert!(fixed3.contains("rx-vlan-filter") && !k["rx-vlan-filter"]);
        assert!(!fixed3.contains("vlan-challenged"));
        assert!(parse_fixed_features("rx-vlan-filter: on [fixed]\n").is_empty());
        assert!(parse_ethtool_features("netlink error: no device matches name\n").is_err());
        assert!(
            parse_ethtool_features("Features for x:\nrx-checksumming: maybe\n")
                .unwrap()
                .is_empty()
        );

        let h = parse_udev_hwdb(include_str!("../tests/fixtures/udev-data.enp3s0"));
        assert_eq!(h.vendor.as_deref(), Some("Realtek Semiconductor Co., Ltd."));
        assert_eq!(h.model.as_deref(), Some("RTL8125 2.5GbE Controller"));
        assert_eq!(
            parse_udev_hwdb("E:ID_MODEL_FROM_DATABASE=\nE:ID_VENDOR_FROM_DATABASE_X=y\n"),
            UdevHwdb::default()
        );
        let nics = read_sysfs_nics(&appliance_files(), &appliance_probe()).unwrap();
        let e3 = by_name(&nics, "enp3s0");
        assert_eq!(e3.model_name.as_deref(), Some("RTL8125 2.5GbE Controller"));
        assert_eq!(
            (
                e3.subsystem_vendor_id.as_deref(),
                e3.subsystem_device_id.as_deref()
            ),
            (Some("0x1462"), Some("0x7d78"))
        );
        assert!(
            by_name(&nics, "enp4s0").model_name.is_none(),
            "no udev record"
        );
        assert!(by_name(&nics, "lo").model_name.is_none());
    }

    #[test]
    fn private_flags_and_driver_info() {
        let f = parse_ethtool_priv_flags(include_str!(
            "../tests/fixtures/ethtool-priv-flags.enp5s0f0np0"
        ))
        .unwrap();
        assert_eq!(f.len(), 15);
        assert_eq!(f.get("disable-fw-lldp"), Some(&false));
        assert_eq!(f.get("flow-director-atr"), Some(&true));
        assert_eq!(f.get("vf-true-promisc-support"), Some(&false));
        let igc =
            parse_ethtool_priv_flags(include_str!("../tests/fixtures/ethtool-priv-flags.enp4s0"))
                .unwrap();
        assert_eq!(
            flags_summary(&igc),
            "legacy-rx=off,reverse-tsn-txq-prio=off"
        );
        assert!(
            parse_ethtool_priv_flags("Private flags for x:\nNo private flags defined\n")
                .unwrap()
                .is_empty()
        );
        assert!(parse_ethtool_priv_flags("netlink error: Operation not supported\n").is_err());
        assert!(
            parse_ethtool_priv_flags("Private flags for x:\nodd: maybe\n: on\n")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse_ethtool_driver_info(include_str!("../tests/fixtures/ethtool-i.enp5s0f0np0"))
                .as_deref(),
            Some("9.20 0x8000d8c5 1.3602.0")
        );
        assert_eq!(
            parse_ethtool_driver_info(include_str!("../tests/fixtures/ethtool-i.enp3s0"))
                .as_deref(),
            Some("rtl8125b-2_0.0.2 07/13/20")
        );
        assert_eq!(
            parse_ethtool_driver_info("driver: x\nfirmware-version: \n"),
            None
        );
    }

    #[test]
    fn merges() {
        let mut nics = read_sysfs_nics(&appliance_files(), &appliance_probe()).unwrap();
        let addrs = parse_ip_addr_json(include_str!("../tests/fixtures/ip-addr.json")).unwrap();
        apply_ip_addr(&mut nics, &addrs);
        apply_default_routes(&mut nics, &["enp4s0".to_owned()]);
        let m1 = by_name(&nics, "enp5s0f1np1");
        assert_eq!(m1.perm_mac_source, Some(PermMacSource::Iproute));
        assert_eq!(
            m1.identity.as_ref().unwrap().stable_id(),
            "pci:0000:05:00.1+b8:ce:f6:10:20:31"
        );
        let e4 = by_name(&nics, "enp4s0");
        assert!(e4.default_route);
        let api = e4.to_api(Some("wan".into())).unwrap();
        assert_eq!(api.addresses[0], "192.168.7.204/24");
        assert_eq!(
            (api.driver.as_str(), api.role.as_deref(), api.sriov),
            ("igc", Some("wan"), false)
        );
        let i = nics.iter().position(|n| n.name == "enp3s0").unwrap();
        let info = parse_ethtool(include_str!("../tests/fixtures/ethtool.enp3s0")).unwrap();
        apply_ethtool(&mut nics[i], &info);
        assert_eq!(nics[i].max_link_speed_mbps, Some(2500));
        let mut one = by_name(&nics, "enp5s0f0np0").clone();
        one.speed_mbps = None;
        one.duplex = None;
        apply_ethtool(
            &mut one,
            &parse_ethtool(include_str!("../tests/fixtures/ethtool.enp5s0f0np0")).unwrap(),
        );
        assert_eq!(
            (
                one.speed_mbps,
                one.duplex.as_deref(),
                one.max_link_speed_mbps
            ),
            (Some(10000), Some("full"), Some(10000))
        );
        assert!(one.to_api(None).unwrap().sriov);
        let usb = by_name(&nics, "enx001122334455").to_api(None).unwrap();
        assert_eq!(usb.identity.pci_path, "");
        assert!(!usb.identity.pci_path_well_formed());
    }
}
