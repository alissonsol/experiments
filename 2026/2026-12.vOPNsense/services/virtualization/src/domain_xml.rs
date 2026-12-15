//! Requirements: VM-001, VM-004, VM-005, NET-009, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d14a65-7475-48d2-a0d3-4052b4859140
//! libvirt domain and management-network XML (design 10.1, 12.1).
//!
//! [`render_domain_xml`] produces the complete definition of the managed
//! `vOPNsense` domain: fixed UUID plus `vop:identity` metadata (VM-001), q35 +
//! KVM + `host-passthrough` CPU, optional vCPU pinning and hugepages, UEFI
//! OVMF with persistent NVRAM, virtio-blk system and cache disks
//! (`cache=none`, `io=native`, discard), three virtio/vhost multiqueue NICs
//! (`br-wan`, `br-lan`, network `vopnsense-mgmt`), a serial console on a Unix
//! socket, `on_crash`/`on_poweroff=destroy`, an `i6300esb` watchdog with
//! `action=none` and `memballoon none`.
//!
//! [`parse_domain_xml`] reads a `virsh dumpxml` document back for adoption
//! checks and diagnostics. [`render_mgmt_network_xml`] renders the isolated
//! management network (no `<forward>`), and [`parse_network_xml`] reads one
//! back.

use crate::error::{VirtError, VirtResult};
use quick_xml::Reader;
use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use vop_domain::config::{MgmtCfg, VmResources};
use vop_domain::network::MacAddr;

/// Display name of the managed domain (VM-001). Identity never relies on it.
pub const DOMAIN_NAME: &str = "vOPNsense";
/// XML namespace of the identity metadata.
pub const METADATA_NS: &str = "urn:vopnsense";
/// Prefix used for the identity metadata element.
pub const METADATA_PREFIX: &str = "vop";
/// Name of the isolated libvirt management network.
pub const MGMT_NETWORK_NAME: &str = "vopnsense-mgmt";
/// Host bridge of the management network (`vop_contracts::names`).
pub const MGMT_BRIDGE: &str = vop_contracts::names::BRIDGE_MGMT;
/// WAN host bridge (`vop_contracts::names`).
pub const WAN_BRIDGE: &str = vop_contracts::names::BRIDGE_WAN;
/// LAN (VLAN trunk) host bridge (`vop_contracts::names`).
pub const LAN_BRIDGE: &str = vop_contracts::names::BRIDGE_LAN;
/// Host tap names of the WAN, LAN and management NICs (`vtnet0`..`vtnet2`
/// in the guest): the single definitions in `vop_contracts::names`, shared
/// with `vop-network`.
pub use vop_contracts::names::{TAP_LAN, TAP_MGMT, TAP_WAN};
/// Serial console socket (design 10.1).
pub const CONSOLE_SOCKET: &str = "/run/vopnsense/console.sock";
/// Ubuntu 26.04 OVMF firmware code (4 MiB, read-only pflash).
pub const OVMF_CODE_4M: &str = "/usr/share/OVMF/OVMF_CODE_4M.fd";
/// Ubuntu 26.04 OVMF variable store template (copied into the NVRAM file).
pub const OVMF_VARS_4M: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
/// Maximum vCPUs accepted by the renderer.
pub const MAX_VCPUS: u32 = 255;

/// Durable identity of the managed domain (VM-001): the libvirt UUID and the
/// runtime-root installation UUID, both recorded in the metadata element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DomainIdentity {
    /// libvirt domain UUID, generated once and stored in the database.
    pub uuid: Uuid,
    /// Runtime root / installation UUID.
    pub install_id: Uuid,
}

impl DomainIdentity {
    /// Generates a new identity for installation `install_id`.
    pub fn generate(install_id: Uuid) -> Self {
        DomainIdentity {
            uuid: Uuid::new_v4(),
            install_id,
        }
    }
}

/// Link state of a virtual NIC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkState {
    /// Carrier up.
    Up,
    /// Carrier down (administratively).
    Down,
}

impl LinkState {
    /// libvirt spelling (`up` / `down`).
    pub fn as_str(self) -> &'static str {
        match self {
            LinkState::Up => "up",
            LinkState::Down => "down",
        }
    }

    /// Parses `up` / `down`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "up" => Some(LinkState::Up),
            "down" => Some(LinkState::Down),
            _ => None,
        }
    }
}

/// Disk and NVRAM paths of the domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskPaths {
    /// qcow2 system disk (`vda`).
    pub system: PathBuf,
    /// Preallocated raw cache disk (`vdb`).
    pub cache: PathBuf,
    /// Persistent UEFI variable store.
    pub nvram: PathBuf,
}

impl DiskPaths {
    /// The standard layout below the runtime root: `vm/system.qcow2`,
    /// `cache/cache.raw`, `vm/nvram.fd`.
    pub fn under_runtime_root(root: &Path) -> Self {
        DiskPaths {
            system: root.join("vm").join("system.qcow2"),
            cache: root.join("cache").join("cache.raw"),
            nvram: root.join("vm").join("nvram.fd"),
        }
    }
}

/// UEFI firmware paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwarePaths {
    /// Read-only code image.
    pub code: PathBuf,
    /// Variable store template.
    pub vars_template: PathBuf,
}

impl Default for FirmwarePaths {
    /// The Ubuntu 26.04 `ovmf` package paths.
    fn default() -> Self {
        FirmwarePaths {
            code: PathBuf::from(OVMF_CODE_4M),
            vars_template: PathBuf::from(OVMF_VARS_4M),
        }
    }
}

/// Boot firmware of the domain.
///
/// The OPNsense nano image (the only unattended image kind, FG-01) is an
/// MBR disk with a BSD label and no EFI system partition (checked on the
/// 26.7 nano image: one `a5` slice from sector 0, no GPT, no ESP), so OVMF
/// finds nothing to boot and stops in its boot manager. It boots with the
/// default q35 BIOS (SeaBIOS), which [`DomainSpec::standard`] selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootFirmware {
    /// Legacy BIOS (SeaBIOS, libvirt's default; no `<loader>`/`<nvram>`).
    Bios,
    /// UEFI OVMF with a persistent NVRAM file (`DiskPaths::nvram`), for an
    /// image with an EFI system partition.
    Uefi(FirmwarePaths),
}

/// MAC addresses of the three NICs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NicMacs {
    /// WAN (`vtnet0`).
    pub wan: MacAddr,
    /// LAN trunk (`vtnet1`).
    pub lan: MacAddr,
    /// Management (`vtnet2`).
    pub mgmt: MacAddr,
}

impl NicMacs {
    /// Locally administered MACs derived from the domain UUID; the WAN MAC is
    /// replaced by `wan_override` when the operator configured one.
    pub fn generated(uuid: Uuid, wan_override: Option<MacAddr>) -> Self {
        let seed =
            |role: &str| MacAddr::local_from_seed(format!("vopnsense:{uuid}:{role}").as_bytes());
        NicMacs {
            wan: wan_override.unwrap_or_else(|| seed("wan")),
            lan: seed("lan"),
            mgmt: seed("mgmt"),
        }
    }
}

/// Everything needed to render the domain definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    /// Identity (UUID + metadata).
    pub identity: DomainIdentity,
    /// Approved resources (vCPU, memory, pinning, hugepages, cache disk size).
    pub resources: VmResources,
    /// Disk and NVRAM paths.
    pub disks: DiskPaths,
    /// Boot firmware (BIOS for the nano image).
    pub firmware: BootFirmware,
    /// NIC MACs.
    pub macs: NicMacs,
    /// Serial console socket.
    pub console_socket: PathBuf,
    /// Link state of the WAN and LAN NICs when the domain starts. The
    /// controller keeps them `Down` until the guest is verified healthy
    /// (design 4.4, 13.3); the management NIC is always up.
    pub initial_links: LinkState,
}

impl DomainSpec {
    /// A spec with the standard paths below `runtime_root`, Ubuntu OVMF
    /// paths, generated MACs, the standard console socket and WAN/LAN links
    /// down at start.
    pub fn standard(
        identity: DomainIdentity,
        resources: VmResources,
        runtime_root: &Path,
        wan_mac: Option<MacAddr>,
    ) -> Self {
        DomainSpec {
            identity,
            resources,
            disks: DiskPaths::under_runtime_root(runtime_root),
            firmware: BootFirmware::Bios,
            macs: NicMacs::generated(identity.uuid, wan_mac),
            console_socket: PathBuf::from(CONSOLE_SOCKET),
            initial_links: LinkState::Down,
        }
    }

    /// True if the cache disk (`vdb`) is attached (cache size > 0).
    pub fn has_cache_disk(&self) -> bool {
        self.resources.cache_disk.get() > 0
    }

    /// Checks every value that ends up in the XML.
    pub fn validate(&self) -> VirtResult<()> {
        if self.identity.uuid.is_nil() {
            return Err(VirtError::invalid("uuid", "nil UUID"));
        }
        if self.identity.install_id.is_nil() {
            return Err(VirtError::invalid("install_id", "nil UUID"));
        }
        let r = &self.resources;
        if r.vcpus == 0 || r.vcpus > MAX_VCPUS {
            return Err(VirtError::invalid(
                "vcpus",
                format!("{} not in 1..={MAX_VCPUS}", r.vcpus),
            ));
        }
        if r.memory.get() < ONE_GIB || !r.memory.get().is_multiple_of(1024) {
            return Err(VirtError::invalid(
                "memory",
                "must be at least 1 GiB and a multiple of 1 KiB",
            ));
        }
        if !r.cpu_pinning.is_empty() {
            if r.cpu_pinning.len() != r.vcpus as usize {
                return Err(VirtError::invalid(
                    "cpu_pinning",
                    "needs exactly one host CPU per vCPU",
                ));
            }
            let mut seen = r.cpu_pinning.clone();
            seen.sort_unstable();
            seen.dedup();
            if seen.len() != r.cpu_pinning.len() {
                return Err(VirtError::invalid(
                    "cpu_pinning",
                    "host CPUs must be distinct",
                ));
            }
        }
        let mut paths = vec![
            ("disks.system", &self.disks.system),
            ("disks.cache", &self.disks.cache),
            ("console_socket", &self.console_socket),
        ];
        if let BootFirmware::Uefi(fw) = &self.firmware {
            paths.extend([
                ("disks.nvram", &self.disks.nvram),
                ("firmware.code", &fw.code),
                ("firmware.vars_template", &fw.vars_template),
            ]);
        }
        for (field, p) in paths {
            let s = p
                .to_str()
                .ok_or_else(|| VirtError::invalid(field, "path is not UTF-8"))?;
            crate::command::validate_abs_path(field, s)?;
        }
        let macs = [self.macs.wan, self.macs.lan, self.macs.mgmt];
        for m in macs {
            if !m.is_valid_unicast() {
                return Err(VirtError::invalid(
                    "macs",
                    format!("{m} is not a unicast address"),
                ));
            }
        }
        if macs[0] == macs[1] || macs[0] == macs[2] || macs[1] == macs[2] {
            return Err(VirtError::invalid("macs", "NIC MACs must be distinct"));
        }
        Ok(())
    }
}

const ONE_GIB: u64 = 1024 * 1024 * 1024;

/// Minimal XML writer wrapper producing 2-space indented output.
struct Xml {
    w: Writer<Vec<u8>>,
}

type Attrs<'a> = &'a [(&'a str, &'a str)];

impl Xml {
    fn new() -> Self {
        Xml {
            w: Writer::new_with_indent(Vec::new(), b' ', 2),
        }
    }

    fn tag<'a>(name: &'a str, attrs: Attrs<'_>) -> BytesStart<'a> {
        let mut s = BytesStart::new(name);
        for (k, v) in attrs {
            s.push_attribute((*k, *v));
        }
        s
    }

    fn start(&mut self, name: &str, attrs: Attrs<'_>) -> VirtResult<()> {
        self.w
            .write_event(Event::Start(Self::tag(name, attrs)))
            .map_err(xml_io)
    }

    fn end(&mut self, name: &str) -> VirtResult<()> {
        self.w
            .write_event(Event::End(BytesEnd::new(name)))
            .map_err(xml_io)
    }

    fn empty(&mut self, name: &str, attrs: Attrs<'_>) -> VirtResult<()> {
        self.w
            .write_event(Event::Empty(Self::tag(name, attrs)))
            .map_err(xml_io)
    }

    fn text(&mut self, name: &str, attrs: Attrs<'_>, text: &str) -> VirtResult<()> {
        self.start(name, attrs)?;
        self.w
            .write_event(Event::Text(BytesText::new(text)))
            .map_err(xml_io)?;
        self.end(name)
    }

    fn finish(self) -> VirtResult<String> {
        let mut s =
            String::from_utf8(self.w.into_inner()).map_err(|e| VirtError::Xml(e.to_string()))?;
        s.push('\n');
        Ok(s)
    }
}

fn xml_io(e: std::io::Error) -> VirtError {
    VirtError::Xml(e.to_string())
}

fn path_str(p: &Path) -> &str {
    // Validated as UTF-8 by DomainSpec::validate.
    p.to_str().unwrap_or_default()
}

/// Renders the libvirt domain XML of design 10.1. The spec is validated
/// first; the output is deterministic for a given spec.
pub fn render_domain_xml(spec: &DomainSpec) -> VirtResult<String> {
    spec.validate()?;
    let r = &spec.resources;
    let uuid = spec.identity.uuid.to_string();
    let install = spec.identity.install_id.to_string();
    let mem_kib = (r.memory.get() / 1024).to_string();
    let vcpus = r.vcpus.to_string();
    let queues = r.nic_queues().to_string();
    let xmlns_attr = format!("xmlns:{METADATA_PREFIX}");
    let identity_el = format!("{METADATA_PREFIX}:identity");

    let mut x = Xml::new();
    x.start("domain", &[("type", "kvm")])?;
    x.text("name", &[], DOMAIN_NAME)?;
    x.text("uuid", &[], &uuid)?;
    x.text("title", &[], "vOPNsense firewall appliance")?;
    x.text(
        "description",
        &[],
        "Managed by vOPNsense. Changes outside the vOPNsense controller are overwritten.",
    )?;
    x.start("metadata", &[])?;
    x.empty(
        &identity_el,
        &[
            (&xmlns_attr, METADATA_NS),
            ("id", &uuid),
            ("install", &install),
        ],
    )?;
    x.end("metadata")?;
    x.text("memory", &[("unit", "KiB")], &mem_kib)?;
    x.text("currentMemory", &[("unit", "KiB")], &mem_kib)?;
    if r.hugepages {
        x.start("memoryBacking", &[])?;
        x.empty("hugepages", &[])?;
        x.end("memoryBacking")?;
    }
    x.text("vcpu", &[("placement", "static")], &vcpus)?;
    if !r.cpu_pinning.is_empty() {
        x.start("cputune", &[])?;
        for (i, cpu) in r.cpu_pinning.iter().enumerate() {
            x.empty(
                "vcpupin",
                &[("vcpu", &i.to_string()), ("cpuset", &cpu.to_string())],
            )?;
        }
        x.end("cputune")?;
    }
    x.start("os", &[])?;
    x.text("type", &[("arch", "x86_64"), ("machine", "q35")], "hvm")?;
    if let BootFirmware::Uefi(fw) = &spec.firmware {
        x.text(
            "loader",
            &[("readonly", "yes"), ("secure", "no"), ("type", "pflash")],
            path_str(&fw.code),
        )?;
        x.text(
            "nvram",
            &[("template", path_str(&fw.vars_template))],
            path_str(&spec.disks.nvram),
        )?;
    }
    x.empty("boot", &[("dev", "hd")])?;
    x.end("os")?;
    x.start("features", &[])?;
    x.empty("acpi", &[])?;
    x.empty("apic", &[])?;
    x.end("features")?;
    x.empty(
        "cpu",
        &[
            ("mode", "host-passthrough"),
            ("check", "none"),
            ("migratable", "off"),
        ],
    )?;
    x.empty("clock", &[("offset", "utc")])?;
    x.text("on_poweroff", &[], "destroy")?;
    x.text("on_reboot", &[], "restart")?;
    x.text("on_crash", &[], "destroy")?;
    x.start("pm", &[])?;
    x.empty("suspend-to-mem", &[("enabled", "no")])?;
    x.empty("suspend-to-disk", &[("enabled", "no")])?;
    x.end("pm")?;

    x.start("devices", &[])?;
    disk(&mut x, "qcow2", path_str(&spec.disks.system), "vda")?;
    if spec.has_cache_disk() {
        disk(&mut x, "raw", path_str(&spec.disks.cache), "vdb")?;
    }
    let links = spec.initial_links.as_str();
    nic(
        &mut x,
        NicSource::Bridge(WAN_BRIDGE),
        spec.macs.wan,
        TAP_WAN,
        &queues,
        links,
    )?;
    nic(
        &mut x,
        NicSource::Bridge(LAN_BRIDGE),
        spec.macs.lan,
        TAP_LAN,
        &queues,
        links,
    )?;
    nic(
        &mut x,
        NicSource::Network(MGMT_NETWORK_NAME),
        spec.macs.mgmt,
        TAP_MGMT,
        &queues,
        "up",
    )?;
    let console = path_str(&spec.console_socket);
    x.start("serial", &[("type", "unix")])?;
    x.empty("source", &[("mode", "bind"), ("path", console)])?;
    x.empty("target", &[("type", "isa-serial"), ("port", "0")])?;
    x.end("serial")?;
    x.start("console", &[("type", "unix")])?;
    x.empty("source", &[("mode", "bind"), ("path", console)])?;
    x.empty("target", &[("type", "serial"), ("port", "0")])?;
    x.end("console")?;
    x.empty("watchdog", &[("model", "i6300esb"), ("action", "none")])?;
    x.empty("memballoon", &[("model", "none")])?;
    x.end("devices")?;
    x.end("domain")?;
    x.finish()
}

fn disk(x: &mut Xml, format: &str, path: &str, target: &str) -> VirtResult<()> {
    x.start("disk", &[("type", "file"), ("device", "disk")])?;
    x.empty(
        "driver",
        &[
            ("name", "qemu"),
            ("type", format),
            ("cache", "none"),
            ("io", "native"),
            ("discard", "unmap"),
        ],
    )?;
    x.empty("source", &[("file", path)])?;
    x.empty("target", &[("dev", target), ("bus", "virtio")])?;
    x.end("disk")
}

enum NicSource<'a> {
    Bridge(&'a str),
    Network(&'a str),
}

fn nic(
    x: &mut Xml,
    src: NicSource<'_>,
    mac: MacAddr,
    tap: &str,
    queues: &str,
    link: &str,
) -> VirtResult<()> {
    let mac = mac.to_string();
    match src {
        NicSource::Bridge(b) => {
            x.start("interface", &[("type", "bridge")])?;
            x.empty("mac", &[("address", &mac)])?;
            x.empty("source", &[("bridge", b)])?;
        }
        NicSource::Network(n) => {
            x.start("interface", &[("type", "network")])?;
            x.empty("mac", &[("address", &mac)])?;
            x.empty("source", &[("network", n)])?;
        }
    }
    x.empty("target", &[("dev", tap)])?;
    x.empty("model", &[("type", "virtio")])?;
    x.empty("driver", &[("name", "vhost"), ("queues", queues)])?;
    x.empty("link", &[("state", link)])?;
    x.end("interface")
}

// ------------------------------------------------------------------ parsing

/// `vop:identity` metadata found in a domain definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityMetadata {
    /// `id` attribute (expected to equal the domain UUID).
    pub id: String,
    /// `install` attribute (expected to equal the installation UUID).
    pub install: String,
}

impl IdentityMetadata {
    /// True if both attributes match `identity`.
    pub fn matches(&self, identity: &DomainIdentity) -> bool {
        Uuid::parse_str(&self.id).ok() == Some(identity.uuid)
            && Uuid::parse_str(&self.install).ok() == Some(identity.install_id)
    }
}

/// One `<interface>` of a parsed domain.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedInterface {
    /// `type` attribute (`bridge`, `network`, ...).
    pub kind: String,
    /// Bridge or network name.
    pub source: Option<String>,
    /// MAC address.
    pub mac: Option<String>,
    /// Host tap name.
    pub target: Option<String>,
    /// NIC model.
    pub model: Option<String>,
    /// Driver name (`vhost`).
    pub driver: Option<String>,
    /// Queue count.
    pub queues: Option<u32>,
    /// Link state (`None` = libvirt default, up).
    pub link: Option<LinkState>,
}

/// One `<disk>` of a parsed domain.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedDisk {
    /// Target device (`vda`).
    pub target: Option<String>,
    /// Bus.
    pub bus: Option<String>,
    /// Source file.
    pub source: Option<String>,
    /// Image format.
    pub format: Option<String>,
    /// Cache mode.
    pub cache: Option<String>,
    /// I/O mode.
    pub io: Option<String>,
    /// Discard mode.
    pub discard: Option<String>,
}

/// Fields of a domain definition relevant to adoption and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedDomain {
    /// Domain type (`kvm`, `qemu`).
    pub domain_type: Option<String>,
    /// Name.
    pub name: Option<String>,
    /// UUID.
    pub uuid: Option<Uuid>,
    /// `vop:identity` metadata if present.
    pub identity: Option<IdentityMetadata>,
    /// Memory (KiB, as reported).
    pub memory_kib: Option<u64>,
    /// vCPUs.
    pub vcpus: Option<u32>,
    /// Pinned host CPUs per vCPU index.
    pub vcpu_pins: Vec<(u32, String)>,
    /// Machine type.
    pub machine: Option<String>,
    /// CPU mode.
    pub cpu_mode: Option<String>,
    /// Firmware code path.
    pub loader: Option<String>,
    /// NVRAM path.
    pub nvram: Option<String>,
    /// `on_poweroff`.
    pub on_poweroff: Option<String>,
    /// `on_reboot`.
    pub on_reboot: Option<String>,
    /// `on_crash`.
    pub on_crash: Option<String>,
    /// Disks.
    pub disks: Vec<ParsedDisk>,
    /// NICs.
    pub interfaces: Vec<ParsedInterface>,
    /// Serial console socket path.
    pub console_socket: Option<String>,
    /// Watchdog `(model, action)`.
    pub watchdog: Option<(String, String)>,
    /// Memballoon model.
    pub memballoon: Option<String>,
    /// Hugepages backing requested.
    pub hugepages: bool,
}

impl ParsedDomain {
    /// Interface attached to bridge or network `source`.
    pub fn interface_on(&self, source: &str) -> Option<&ParsedInterface> {
        self.interfaces
            .iter()
            .find(|i| i.source.as_deref() == Some(source))
    }
}

fn attrs_of(e: &BytesStart<'_>) -> VirtResult<Vec<(String, String)>> {
    let mut out = Vec::new();
    for a in e.attributes() {
        let a = a.map_err(|err| VirtError::Xml(err.to_string()))?;
        let v = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|err| VirtError::Xml(err.to_string()))?;
        out.push((a.key.as_ref().to_owned(), v.into_owned()));
    }
    Ok(out)
}

fn get<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn get_owned(attrs: &[(String, String)], key: &str) -> Option<String> {
    get(attrs, key).map(str::to_owned)
}

/// Element visitor: `on_element(path, name, attrs, is_empty)` and
/// `on_text(path, text)` where `path` holds the open element names
/// (qualified names), outermost first.
fn walk(
    xml: &str,
    mut on_element: impl FnMut(&[String], &str, &[(String, String)]) -> VirtResult<()>,
    mut on_text: impl FnMut(&[String], &str),
) -> VirtResult<()> {
    let mut reader = Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let mut text = String::new();
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| VirtError::Xml(e.to_string()))?;
        match ev {
            Event::Start(e) => {
                let name = e.name().as_ref().to_owned();
                let attrs = attrs_of(&e)?;
                on_element(&path, &name, &attrs)?;
                path.push(name);
                text.clear();
            }
            Event::Empty(e) => {
                let name = e.name().as_ref().to_owned();
                let attrs = attrs_of(&e)?;
                on_element(&path, &name, &attrs)?;
            }
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::CData(t) => text.push_str(&t.into_inner()),
            Event::GeneralRef(r) => {
                let name: &str = &r;
                let resolved = match name {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => r.resolve_char_ref().ok().flatten(),
                };
                match resolved {
                    Some(c) => text.push(c),
                    None => return Err(VirtError::Xml(format!("unknown entity &{name};"))),
                }
            }
            Event::End(_) => {
                if !text.trim().is_empty() {
                    on_text(&path, text.trim());
                }
                text.clear();
                path.pop();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !path.is_empty() {
        return Err(VirtError::Xml(format!(
            "unclosed element <{}>",
            path.join("/")
        )));
    }
    Ok(())
}

fn is_path(path: &[String], expected: &[&str]) -> bool {
    path.len() == expected.len() && path.iter().zip(expected).all(|(a, b)| a == b)
}

/// Parses a domain definition (`virsh dumpxml` output or our own rendering).
pub fn parse_domain_xml(xml: &str) -> VirtResult<ParsedDomain> {
    let mut d = ParsedDomain::default();
    let mut saw_domain = false;
    let mut cur_if: Option<ParsedInterface> = None;
    let mut cur_disk: Option<ParsedDisk> = None;
    let mut pending: Vec<(Kind, String)> = Vec::new();

    #[derive(Clone, Copy)]
    enum Kind {
        Name,
        Uuid,
        Memory,
        Vcpu,
        Loader,
        Nvram,
        OnPoweroff,
        OnReboot,
        OnCrash,
    }

    // Interfaces and disks are flushed when the next one (or the end of the
    // document) is reached: a new `<interface>`/`<disk>` start closes the
    // previous one because they never nest.
    let mut interfaces: Vec<ParsedInterface> = Vec::new();
    let mut disks: Vec<ParsedDisk> = Vec::new();

    walk(
        xml,
        |path, name, attrs| {
            if path.is_empty() {
                if name != "domain" {
                    return Err(VirtError::Xml(format!(
                        "root element is <{name}>, expected <domain>"
                    )));
                }
                saw_domain = true;
                d.domain_type = get_owned(attrs, "type");
                return Ok(());
            }
            let p: Vec<&str> = path.iter().map(String::as_str).collect();
            match (p.as_slice(), name) {
                (["domain", "metadata"], qn) => {
                    let (prefix, local) = match qn.split_once(':') {
                        Some((pf, l)) => (Some(pf), l),
                        None => (None, qn),
                    };
                    let ns_attr = match prefix {
                        Some(pf) => get(attrs, &format!("xmlns:{pf}")),
                        None => get(attrs, "xmlns"),
                    };
                    if local == "identity" && ns_attr == Some(METADATA_NS) {
                        d.identity = Some(IdentityMetadata {
                            id: get_owned(attrs, "id").unwrap_or_default(),
                            install: get_owned(attrs, "install").unwrap_or_default(),
                        });
                    }
                }
                (["domain", "memoryBacking"], "hugepages") => d.hugepages = true,
                (["domain", "cputune"], "vcpupin") => {
                    if let (Some(v), Some(c)) = (get(attrs, "vcpu"), get(attrs, "cpuset")) {
                        let v = v
                            .parse()
                            .map_err(|_| VirtError::parse("domain XML", "bad vcpupin vcpu"))?;
                        d.vcpu_pins.push((v, c.to_owned()));
                    }
                }
                (["domain", "os"], "type") => d.machine = get_owned(attrs, "machine"),
                (["domain"], "cpu") => d.cpu_mode = get_owned(attrs, "mode"),
                (["domain", "devices"], "disk") => {
                    if let Some(prev) = cur_disk.take() {
                        disks.push(prev);
                    }
                    cur_disk = Some(ParsedDisk::default());
                }
                (["domain", "devices", "disk"], child) => {
                    if let Some(dk) = cur_disk.as_mut() {
                        match child {
                            "driver" => {
                                dk.format = get_owned(attrs, "type");
                                dk.cache = get_owned(attrs, "cache");
                                dk.io = get_owned(attrs, "io");
                                dk.discard = get_owned(attrs, "discard");
                            }
                            "source" => {
                                dk.source =
                                    get_owned(attrs, "file").or_else(|| get_owned(attrs, "dev"))
                            }
                            "target" => {
                                dk.target = get_owned(attrs, "dev");
                                dk.bus = get_owned(attrs, "bus");
                            }
                            _ => {}
                        }
                    }
                }
                (["domain", "devices"], "interface") => {
                    if let Some(prev) = cur_if.take() {
                        interfaces.push(prev);
                    }
                    cur_if = Some(ParsedInterface {
                        kind: get_owned(attrs, "type").unwrap_or_default(),
                        ..ParsedInterface::default()
                    });
                }
                (["domain", "devices", "interface"], child) => {
                    if let Some(i) = cur_if.as_mut() {
                        match child {
                            "mac" => i.mac = get_owned(attrs, "address"),
                            "source" => {
                                i.source = get_owned(attrs, "bridge")
                                    .or_else(|| get_owned(attrs, "network"));
                            }
                            "target" => i.target = get_owned(attrs, "dev"),
                            "model" => i.model = get_owned(attrs, "type"),
                            "driver" => {
                                i.driver = get_owned(attrs, "name");
                                i.queues = get(attrs, "queues").and_then(|q| q.parse().ok());
                            }
                            "link" => i.link = get(attrs, "state").and_then(LinkState::parse),
                            _ => {}
                        }
                    }
                }
                (["domain", "devices", "serial"], "source") => {
                    if d.console_socket.is_none() {
                        d.console_socket = get_owned(attrs, "path");
                    }
                }
                (["domain", "devices"], "watchdog") => {
                    d.watchdog = Some((
                        get_owned(attrs, "model").unwrap_or_default(),
                        get_owned(attrs, "action").unwrap_or_else(|| "reset".into()),
                    ));
                }
                (["domain", "devices"], "memballoon") => d.memballoon = get_owned(attrs, "model"),
                _ => {}
            }
            Ok(())
        },
        |path, text| {
            let kind = if is_path(path, &["domain", "name"]) {
                Some(Kind::Name)
            } else if is_path(path, &["domain", "uuid"]) {
                Some(Kind::Uuid)
            } else if is_path(path, &["domain", "memory"]) {
                Some(Kind::Memory)
            } else if is_path(path, &["domain", "vcpu"]) {
                Some(Kind::Vcpu)
            } else if is_path(path, &["domain", "os", "loader"]) {
                Some(Kind::Loader)
            } else if is_path(path, &["domain", "os", "nvram"]) {
                Some(Kind::Nvram)
            } else if is_path(path, &["domain", "on_poweroff"]) {
                Some(Kind::OnPoweroff)
            } else if is_path(path, &["domain", "on_reboot"]) {
                Some(Kind::OnReboot)
            } else if is_path(path, &["domain", "on_crash"]) {
                Some(Kind::OnCrash)
            } else {
                None
            };
            if let Some(k) = kind {
                pending.push((k, text.to_owned()));
            }
        },
    )?;
    if !saw_domain {
        return Err(VirtError::Xml("no <domain> element".into()));
    }
    if let Some(i) = cur_if.take() {
        interfaces.push(i);
    }
    if let Some(dk) = cur_disk.take() {
        disks.push(dk);
    }
    d.interfaces = interfaces;
    d.disks = disks;
    for (k, t) in pending {
        match k {
            Kind::Name => d.name = Some(t),
            Kind::Uuid => {
                d.uuid = Some(
                    Uuid::parse_str(&t)
                        .map_err(|e| VirtError::parse("domain XML uuid", e.to_string()))?,
                );
            }
            Kind::Memory => {
                d.memory_kib = Some(
                    t.parse()
                        .map_err(|_| VirtError::parse("domain XML", "bad <memory>"))?,
                );
            }
            Kind::Vcpu => {
                d.vcpus = Some(
                    t.parse()
                        .map_err(|_| VirtError::parse("domain XML", "bad <vcpu>"))?,
                )
            }
            Kind::Loader => d.loader = Some(t),
            Kind::Nvram => d.nvram = Some(t),
            Kind::OnPoweroff => d.on_poweroff = Some(t),
            Kind::OnReboot => d.on_reboot = Some(t),
            Kind::OnCrash => d.on_crash = Some(t),
        }
    }
    Ok(d)
}

// ------------------------------------------------------------ mgmt network

/// The isolated management network (design 1.2, 12.1; NET-009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MgmtNetworkSpec {
    /// libvirt network name.
    pub name: String,
    /// Host bridge.
    pub bridge: String,
    /// Host IPv4 address on the bridge.
    pub host4: Ipv4Addr,
    /// IPv4 prefix length (always 30).
    pub prefix4: u8,
    /// Optional host IPv6 address and prefix length (/64 ULA).
    pub host6: Option<(Ipv6Addr, u8)>,
}

impl MgmtNetworkSpec {
    /// Builds the network from the approved management configuration. The
    /// subnet must be a /30 with the host on one usable address and the guest
    /// on the other.
    pub fn from_mgmt_cfg(cfg: &MgmtCfg) -> VirtResult<Self> {
        let prefix = cfg.v4.prefix_len();
        if prefix != 30 {
            return Err(VirtError::invalid(
                "mgmt.v4",
                format!("must be a /30, got /{prefix}"),
            ));
        }
        let net = u32::from(cfg.v4.network());
        let usable = [
            Ipv4Addr::from(net.wrapping_add(1)),
            Ipv4Addr::from(net.wrapping_add(2)),
        ];
        if !usable.contains(&cfg.host4) || !usable.contains(&cfg.guest4) || cfg.host4 == cfg.guest4
        {
            return Err(VirtError::invalid(
                "mgmt",
                format!(
                    "host {} and guest {} must be the two usable addresses of {}",
                    cfg.host4, cfg.guest4, cfg.v4
                ),
            ));
        }
        let host6 = match cfg.v6 {
            None => None,
            Some(n) => {
                if n.prefix_len() != 64 {
                    return Err(VirtError::invalid("mgmt.v6", "must be a /64"));
                }
                let base = u128::from(n.network());
                Some((Ipv6Addr::from(base.wrapping_add(1)), 64))
            }
        };
        Ok(MgmtNetworkSpec {
            name: MGMT_NETWORK_NAME.to_owned(),
            bridge: MGMT_BRIDGE.to_owned(),
            host4: cfg.host4,
            prefix4: prefix,
            host6,
        })
    }
}

impl MgmtNetworkSpec {
    /// True if `existing` is a vOPNsense management network that may be
    /// compared with and replaced by this spec: same name and bridge, no
    /// `<forward>`.
    pub fn is_ours(&self, existing: &ParsedNetwork) -> bool {
        existing.is_isolated()
            && existing.bridge.as_deref() == Some(self.bridge.as_str())
            && existing.name.as_deref().is_none_or(|n| n == self.name)
    }

    /// Differences between `existing` and this spec (empty when the network
    /// is exactly as approved): addresses and prefixes, DHCP, DNS.
    pub fn differences(&self, existing: &ParsedNetwork) -> Vec<String> {
        let mut out = Vec::new();
        let mut want: Vec<(IpAddr, u8)> = vec![(IpAddr::V4(self.host4), self.prefix4)];
        if let Some((a, p)) = self.host6 {
            want.push((IpAddr::V6(a), p));
        }
        let mut have = Vec::new();
        for ip in &existing.ips {
            match ip_entry(ip) {
                Some(e) => have.push(e),
                None => out.push(format!("unreadable <ip> element {:?}", ip.address)),
            }
            if ip.dhcp {
                out.push(format!(
                    "DHCP is enabled on {}",
                    ip.address.as_deref().unwrap_or("?")
                ));
            }
        }
        want.sort();
        have.sort();
        if want != have {
            let fmt = |v: &[(IpAddr, u8)]| {
                v.iter()
                    .map(|(a, p)| format!("{a}/{p}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push(format!(
                "addresses are [{}], approved [{}]",
                fmt(&have),
                fmt(&want)
            ));
        }
        if !existing.dns_disabled {
            out.push("libvirt DNS service is enabled".into());
        }
        out
    }
}

fn ip_entry(ip: &ParsedNetworkIp) -> Option<(IpAddr, u8)> {
    let addr: IpAddr = ip.address.as_deref()?.parse().ok()?;
    let prefix = match (&ip.prefix, &ip.netmask) {
        (Some(p), _) => p.parse().ok()?,
        (None, Some(m)) => {
            let m: Ipv4Addr = m.parse().ok()?;
            let bits = u32::from(m);
            if bits.leading_ones() + bits.trailing_zeros() != 32 {
                return None;
            }
            u8::try_from(bits.leading_ones()).ok()?
        }
        (None, None) => match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        },
    };
    Some((addr, prefix))
}

fn netmask4(prefix: u8) -> Ipv4Addr {
    let bits = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    };
    Ipv4Addr::from(bits)
}

/// Renders the isolated management network: no `<forward>` element (libvirt
/// isolated mode: no routing, no NAT), no DHCP (the guest address is static),
/// `<dns enable='no'/>` (libvirt would otherwise run a dnsmasq resolver and,
/// with IPv6, router advertisements on the link), STP off.
pub fn render_mgmt_network_xml(spec: &MgmtNetworkSpec) -> VirtResult<String> {
    crate::command::validate_arg("mgmt.name", &spec.name)?;
    crate::command::validate_arg("mgmt.bridge", &spec.bridge)?;
    if spec.bridge.len() > 15 {
        return Err(VirtError::invalid("mgmt.bridge", "longer than IFNAMSIZ-1"));
    }
    let mut x = Xml::new();
    x.start("network", &[])?;
    x.text("name", &[], &spec.name)?;
    x.empty(
        "bridge",
        &[("name", &spec.bridge), ("stp", "off"), ("delay", "0")],
    )?;
    x.empty("dns", &[("enable", "no")])?;
    x.empty(
        "ip",
        &[
            ("family", "ipv4"),
            ("address", &spec.host4.to_string()),
            ("netmask", &netmask4(spec.prefix4).to_string()),
        ],
    )?;
    if let Some((a, p)) = spec.host6 {
        x.empty(
            "ip",
            &[
                ("family", "ipv6"),
                ("address", &a.to_string()),
                ("prefix", &p.to_string()),
            ],
        )?;
    }
    x.end("network")?;
    x.finish()
}

/// An `<ip>` element of a parsed network.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedNetworkIp {
    /// `family` attribute (absent = ipv4).
    pub family: Option<String>,
    /// Address.
    pub address: Option<String>,
    /// Netmask (IPv4).
    pub netmask: Option<String>,
    /// Prefix (IPv6, or IPv4 written with prefix).
    pub prefix: Option<String>,
    /// A `<dhcp>` element is present.
    pub dhcp: bool,
}

/// Fields of a libvirt network definition.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedNetwork {
    /// Name.
    pub name: Option<String>,
    /// Bridge.
    pub bridge: Option<String>,
    /// `<forward mode=...>` if present (`Some("")` for a bare `<forward/>`,
    /// which libvirt treats as NAT).
    pub forward: Option<String>,
    /// IP elements.
    pub ips: Vec<ParsedNetworkIp>,
    /// `<dns enable='no'/>` is present (libvirt runs no DNS/RA service).
    pub dns_disabled: bool,
}

impl ParsedNetwork {
    /// True if the network neither routes nor NATs (no `<forward>`).
    pub fn is_isolated(&self) -> bool {
        self.forward.is_none()
    }
}

/// Parses a network definition (`virsh net-dumpxml`).
pub fn parse_network_xml(xml: &str) -> VirtResult<ParsedNetwork> {
    let mut n = ParsedNetwork::default();
    let mut saw = false;
    let mut name = None;
    walk(
        xml,
        |path, el, attrs| {
            let p: Vec<&str> = path.iter().map(String::as_str).collect();
            match (p.as_slice(), el) {
                ([], "network") => saw = true,
                ([], other) => {
                    return Err(VirtError::Xml(format!(
                        "root element is <{other}>, expected <network>"
                    )));
                }
                (["network"], "bridge") => n.bridge = get_owned(attrs, "name"),
                (["network"], "dns") => {
                    n.dns_disabled = get_owned(attrs, "enable").as_deref() == Some("no")
                }
                (["network"], "forward") => {
                    n.forward = Some(get_owned(attrs, "mode").unwrap_or_default())
                }
                (["network"], "ip") => n.ips.push(ParsedNetworkIp {
                    family: get_owned(attrs, "family"),
                    address: get_owned(attrs, "address"),
                    netmask: get_owned(attrs, "netmask"),
                    prefix: get_owned(attrs, "prefix"),
                    dhcp: false,
                }),
                (["network", "ip"], "dhcp") => {
                    if let Some(ip) = n.ips.last_mut() {
                        ip.dhcp = true;
                    }
                }
                _ => {}
            }
            Ok(())
        },
        |path, text| {
            if is_path(path, &["network", "name"]) {
                name = Some(text.to_owned());
            }
        },
    )?;
    if !saw {
        return Err(VirtError::Xml("no <network> element".into()));
    }
    n.name = name;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::units::Bytes;

    pub(crate) fn fixed_identity() -> DomainIdentity {
        DomainIdentity {
            uuid: Uuid::parse_str("6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b").expect("uuid"),
            install_id: Uuid::parse_str("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d").expect("uuid"),
        }
    }

    fn spec() -> DomainSpec {
        let resources = VmResources {
            vcpus: 4,
            memory: Bytes::from_gib(8),
            system_disk: Bytes::from_gib(40),
            cache_disk: Bytes::from_gib(100),
            cpu_pinning: Vec::new(),
            hugepages: false,
        };
        let mut s = DomainSpec::standard(
            fixed_identity(),
            resources,
            Path::new("/srv/vopnsense"),
            Some("02:00:00:aa:bb:01".parse().expect("mac")),
        );
        s.macs.lan = "52:54:00:12:34:02".parse().expect("mac");
        s.macs.mgmt = "52:54:00:12:34:03".parse().expect("mac");
        s
    }

    const GOLDEN_DEFAULT: &str = include_str!("testdata/golden/domain_default.xml");
    const GOLDEN_PINNED: &str = include_str!("testdata/golden/domain_pinned_hugepages.xml");
    const GOLDEN_MGMT: &str = include_str!("testdata/golden/mgmt_network.xml");
    const GOLDEN_MGMT6: &str = include_str!("testdata/golden/mgmt_network_v6.xml");
    const DUMPXML: &str = include_str!("testdata/virsh/dumpxml_vopnsense.xml");
    const DUMPXML_FOREIGN: &str = include_str!("testdata/virsh/dumpxml_foreign_same_name.xml");

    /// Compares with a checked-in golden file; `VOP_UPDATE_GOLDEN=1`
    /// rewrites it instead (then review the diff).
    fn check_golden(name: &str, expected: &str, actual: &str) {
        if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src/testdata/golden")
                .join(name);
            std::fs::write(path, actual).expect("write golden");
            return;
        }
        assert_eq!(actual, expected, "golden {name} differs");
    }

    #[test]
    fn golden_default_domain() {
        let xml = render_domain_xml(&spec()).expect("render");
        check_golden("domain_default.xml", GOLDEN_DEFAULT, &xml);
    }

    #[test]
    fn golden_pinned_hugepages() {
        let mut s = spec();
        s.resources.vcpus = 12;
        s.resources.cpu_pinning = (2..14).collect();
        s.resources.hugepages = true;
        s.resources.cache_disk = Bytes::ZERO;
        s.initial_links = LinkState::Up;
        let xml = render_domain_xml(&s).expect("render");
        check_golden("domain_pinned_hugepages.xml", GOLDEN_PINNED, &xml);
        let p = parse_domain_xml(&xml).expect("parse");
        assert!(p.hugepages);
        assert_eq!(p.vcpu_pins.len(), 12);
        assert_eq!(p.vcpu_pins[0], (0, "2".to_owned()));
        assert_eq!(p.disks.len(), 1, "no cache disk when cache size is zero");
        // queues = min(vcpus, 8)
        assert!(p.interfaces.iter().all(|i| i.queues == Some(8)));
        assert!(p.interfaces.iter().all(|i| i.link == Some(LinkState::Up)));
    }

    #[test]
    fn uefi_firmware_renders_loader_and_nvram() {
        let mut s = spec();
        s.firmware = BootFirmware::Uefi(FirmwarePaths::default());
        let p = parse_domain_xml(&render_domain_xml(&s).expect("render")).expect("parse");
        assert_eq!(p.loader.as_deref(), Some(OVMF_CODE_4M));
        assert_eq!(p.nvram.as_deref(), Some("/srv/vopnsense/vm/nvram.fd"));
        s.disks.nvram = PathBuf::from("relative/nvram.fd");
        assert!(
            render_domain_xml(&s).is_err(),
            "UEFI validates the NVRAM path"
        );
        s.firmware = BootFirmware::Bios;
        assert!(
            render_domain_xml(&s).is_ok(),
            "BIOS does not use the NVRAM path"
        );
    }

    #[test]
    fn semantic_round_trip() {
        let s = spec();
        let xml = render_domain_xml(&s).expect("render");
        let p = parse_domain_xml(&xml).expect("parse");
        assert_eq!(p.domain_type.as_deref(), Some("kvm"));
        assert_eq!(p.name.as_deref(), Some(DOMAIN_NAME));
        assert_eq!(p.uuid, Some(s.identity.uuid));
        assert!(p.identity.as_ref().expect("identity").matches(&s.identity));
        assert_eq!(p.memory_kib, Some(8 * 1024 * 1024));
        assert_eq!(p.vcpus, Some(4));
        assert_eq!(p.machine.as_deref(), Some("q35"));
        assert_eq!(p.cpu_mode.as_deref(), Some("host-passthrough"));
        // The nano image is BIOS-only (live 26.7 VM finding): no OVMF.
        assert_eq!(s.firmware, BootFirmware::Bios);
        assert_eq!(p.loader, None);
        assert_eq!(p.nvram, None);
        assert_eq!(p.on_crash.as_deref(), Some("destroy"));
        assert_eq!(p.on_poweroff.as_deref(), Some("destroy"));
        assert_eq!(p.on_reboot.as_deref(), Some("restart"));
        assert_eq!(p.watchdog, Some(("i6300esb".into(), "none".into())));
        assert_eq!(p.memballoon.as_deref(), Some("none"));
        assert_eq!(p.console_socket.as_deref(), Some(CONSOLE_SOCKET));
        assert!(!p.hugepages);
        assert!(p.vcpu_pins.is_empty());

        assert_eq!(p.disks.len(), 2);
        let vda = &p.disks[0];
        assert_eq!(vda.target.as_deref(), Some("vda"));
        assert_eq!(vda.bus.as_deref(), Some("virtio"));
        assert_eq!(vda.format.as_deref(), Some("qcow2"));
        assert_eq!(
            vda.source.as_deref(),
            Some("/srv/vopnsense/vm/system.qcow2")
        );
        let vdb = &p.disks[1];
        assert_eq!(vdb.target.as_deref(), Some("vdb"));
        assert_eq!(vdb.format.as_deref(), Some("raw"));
        assert_eq!(
            vdb.source.as_deref(),
            Some("/srv/vopnsense/cache/cache.raw")
        );
        for d in &p.disks {
            assert_eq!(d.cache.as_deref(), Some("none"));
            assert_eq!(d.io.as_deref(), Some("native"));
            assert_eq!(d.discard.as_deref(), Some("unmap"));
        }

        assert_eq!(p.interfaces.len(), 3);
        let wan = p.interface_on(WAN_BRIDGE).expect("wan");
        assert_eq!(wan.kind, "bridge");
        assert_eq!(wan.mac.as_deref(), Some("02:00:00:aa:bb:01"));
        assert_eq!(wan.target.as_deref(), Some(TAP_WAN));
        assert_eq!(wan.link, Some(LinkState::Down));
        let lan = p.interface_on(LAN_BRIDGE).expect("lan");
        assert_eq!(lan.link, Some(LinkState::Down));
        let mgmt = p.interface_on(MGMT_NETWORK_NAME).expect("mgmt");
        assert_eq!(mgmt.kind, "network");
        assert_eq!(mgmt.link, Some(LinkState::Up));
        for i in &p.interfaces {
            assert_eq!(i.model.as_deref(), Some("virtio"));
            assert_eq!(i.driver.as_deref(), Some("vhost"));
            assert_eq!(i.queues, Some(4));
        }
        // Forbidden content.
        assert!(!xml.contains("<autostart"));
        assert!(!xml.contains("graphics"));
        assert!(!xml.contains("<forward"));
    }

    #[test]
    fn parses_real_dumpxml() {
        let p = parse_domain_xml(DUMPXML).expect("parse");
        assert_eq!(p.name.as_deref(), Some("vOPNsense"));
        assert_eq!(p.uuid, Some(fixed_identity().uuid));
        assert!(
            p.identity
                .as_ref()
                .expect("identity")
                .matches(&fixed_identity())
        );
        assert_eq!(p.interfaces.len(), 3);
        assert_eq!(
            p.interface_on("br-wan")
                .and_then(|i| i.target.clone())
                .as_deref(),
            Some("vop-wan")
        );
        assert_eq!(p.console_socket.as_deref(), Some(CONSOLE_SOCKET));
        assert_eq!(p.disks.len(), 2);
    }

    #[test]
    fn parses_foreign_same_name_without_identity() {
        let p = parse_domain_xml(DUMPXML_FOREIGN).expect("parse");
        assert_eq!(p.name.as_deref(), Some("vOPNsense"));
        assert!(
            p.identity.is_none(),
            "foreign metadata namespace must not be taken as ours"
        );
        assert_eq!(p.domain_type.as_deref(), Some("kvm"));
    }

    #[test]
    fn identity_metadata_variants() {
        let id = fixed_identity();
        let default_ns = format!(
            "<domain type='kvm'><name>x&amp;y</name><metadata><identity xmlns='urn:vopnsense' id='{}' install='{}'/></metadata></domain>",
            id.uuid, id.install_id
        );
        let p = parse_domain_xml(&default_ns).expect("parse");
        assert_eq!(p.name.as_deref(), Some("x&y"));
        assert!(p.identity.expect("id").matches(&id));
        let other_prefix = format!(
            "<domain><metadata><v:identity xmlns:v='urn:vopnsense' id='{}' install='00000000-0000-0000-0000-000000000001'/></metadata></domain>",
            id.uuid
        );
        let p = parse_domain_xml(&other_prefix).expect("parse");
        assert!(!p.identity.expect("id").matches(&id), "install mismatch");
        let missing =
            "<domain><metadata><vop:identity xmlns:vop='urn:other' id='x'/></metadata></domain>";
        assert!(parse_domain_xml(missing).expect("parse").identity.is_none());
    }

    #[test]
    fn parse_errors() {
        assert!(parse_domain_xml("<network/>").is_err());
        assert!(parse_domain_xml("").is_err());
        assert!(parse_domain_xml("<domain><uuid>nope</uuid></domain>").is_err());
        assert!(parse_domain_xml("<domain><memory>x</memory></domain>").is_err());
        assert!(parse_domain_xml("<domain><vcpu>x</vcpu></domain>").is_err());
        assert!(parse_domain_xml("<domain><name>a&bogus;</name></domain>").is_err());
        assert!(parse_domain_xml("<domain><name>a").is_err());
        assert!(
            parse_domain_xml("<domain><cputune><vcpupin vcpu='x' cpuset='1'/></cputune></domain>")
                .is_err()
        );
        let p =
            parse_domain_xml("<domain><name>&#65;<![CDATA[B]]></name></domain>").expect("parse");
        assert_eq!(p.name.as_deref(), Some("AB"));
    }

    #[test]
    fn validation_rejects_bad_specs() {
        let mut s = spec();
        s.resources.vcpus = 0;
        assert!(render_domain_xml(&s).is_err());
        let mut s = spec();
        s.resources.vcpus = 300;
        assert!(s.validate().is_err());
        let mut s = spec();
        s.resources.memory = Bytes::from_mib(512);
        assert!(s.validate().is_err());
        let mut s = spec();
        s.resources.memory = Bytes::new(ONE_GIB + 1);
        assert!(s.validate().is_err());
        let mut s = spec();
        s.resources.cpu_pinning = vec![1, 2];
        assert!(s.validate().is_err());
        let mut s = spec();
        s.resources.cpu_pinning = vec![1, 1, 2, 3];
        assert!(s.validate().is_err());
        let mut s = spec();
        s.disks.system = PathBuf::from("relative.qcow2");
        assert!(s.validate().is_err());
        let mut s = spec();
        s.console_socket = PathBuf::from("/run/../x");
        assert!(s.validate().is_err());
        let mut s = spec();
        s.macs.lan = s.macs.wan;
        assert!(s.validate().is_err());
        let mut s = spec();
        s.macs.mgmt = "01:00:5e:00:00:01".parse().expect("mac");
        assert!(s.validate().is_err());
        let mut s = spec();
        s.identity.uuid = Uuid::nil();
        assert!(s.validate().is_err());
        let mut s = spec();
        s.identity.install_id = Uuid::nil();
        assert!(s.validate().is_err());
    }

    #[test]
    fn generated_macs_are_stable_and_local() {
        let id = fixed_identity();
        let a = NicMacs::generated(id.uuid, None);
        let b = NicMacs::generated(id.uuid, None);
        assert_eq!(a, b);
        for m in [a.wan, a.lan, a.mgmt] {
            assert!(m.is_locally_administered() && m.is_valid_unicast());
        }
        assert_ne!(a.wan, a.lan);
        let o: MacAddr = "00:11:22:33:44:55".parse().expect("mac");
        assert_eq!(NicMacs::generated(id.uuid, Some(o)).wan, o);
        let g = DomainIdentity::generate(id.install_id);
        assert_ne!(g.uuid, id.uuid);
        assert_eq!(g.install_id, id.install_id);
    }

    #[test]
    fn link_state_strings() {
        assert_eq!(LinkState::parse(" up\n"), Some(LinkState::Up));
        assert_eq!(LinkState::parse("down"), Some(LinkState::Down));
        assert_eq!(LinkState::parse("x"), None);
        assert_eq!(LinkState::Down.as_str(), "down");
    }

    fn mgmt_cfg() -> MgmtCfg {
        MgmtCfg::default()
    }

    #[test]
    fn mgmt_network_golden_and_semantics() {
        let spec = MgmtNetworkSpec::from_mgmt_cfg(&mgmt_cfg()).expect("spec");
        let xml = render_mgmt_network_xml(&spec).expect("render");
        check_golden("mgmt_network.xml", GOLDEN_MGMT, &xml);
        let n = parse_network_xml(&xml).expect("parse");
        assert!(n.is_isolated());
        assert_eq!(n.name.as_deref(), Some(MGMT_NETWORK_NAME));
        assert_eq!(n.bridge.as_deref(), Some(MGMT_BRIDGE));
        assert_eq!(n.ips.len(), 1);
        assert_eq!(n.ips[0].address.as_deref(), Some("10.255.253.1"));
        assert_eq!(n.ips[0].netmask.as_deref(), Some("255.255.255.252"));
        assert!(!n.ips[0].dhcp);
        assert!(
            n.dns_disabled,
            "no libvirt dnsmasq/RA on the management link"
        );
        assert!(n.forward.is_none());
        assert!(!xml.contains("<dhcp") && !xml.contains("<forward"));
        assert!(spec.is_ours(&n));
        assert!(
            spec.differences(&n).is_empty(),
            "{:?}",
            spec.differences(&n)
        );
    }

    #[test]
    fn mgmt_network_differences() {
        let spec = MgmtNetworkSpec::from_mgmt_cfg(&mgmt_cfg()).expect("spec");
        // Prefix form, other family spelling: equal.
        let n = parse_network_xml(
            "<network><name>vopnsense-mgmt</name><bridge name='vopmgmt0'/><dns enable='no'/>\
             <ip address='10.255.253.1' prefix='30'/></network>",
        )
        .expect("parse");
        assert!(spec.differences(&n).is_empty());
        // Non-contiguous netmask, missing address, extra v6 without prefix.
        let n = parse_network_xml(
            "<network><bridge name='vopmgmt0'/><dns enable='yes'/>\
             <ip address='10.255.253.1' netmask='255.0.255.0'/><ip netmask='255.255.255.252'/>\
             <ip family='ipv6' address='fd00::1'/></network>",
        )
        .expect("parse");
        assert!(spec.is_ours(&n), "unnamed dumps are compared by bridge");
        let d = spec.differences(&n);
        assert_eq!(
            d.iter().filter(|x| x.contains("unreadable")).count(),
            2,
            "{d:?}"
        );
        assert!(d.iter().any(|x| x.contains("fd00::1/128")));
        assert!(d.iter().any(|x| x.contains("DNS")));
        let other_bridge = parse_network_xml(
            "<network><name>vopnsense-mgmt</name><bridge name='virbr0'/></network>",
        )
        .expect("p");
        assert!(!spec.is_ours(&other_bridge));
        let other_name =
            parse_network_xml("<network><name>default</name><bridge name='vopmgmt0'/></network>")
                .expect("p");
        assert!(!spec.is_ours(&other_name));
        let no_mask =
            parse_network_xml("<network><ip address='10.255.253.1'/></network>").expect("p");
        assert!(
            spec.differences(&no_mask)
                .iter()
                .any(|x| x.contains("10.255.253.1/32"))
        );
    }

    #[test]
    fn mgmt_network_with_v6() {
        let mut cfg = mgmt_cfg();
        cfg.v6 = Some("fd00:5ec:1::/64".parse().expect("net"));
        let spec = MgmtNetworkSpec::from_mgmt_cfg(&cfg).expect("spec");
        assert_eq!(spec.host6, Some(("fd00:5ec:1::1".parse().expect("ip"), 64)));
        let xml = render_mgmt_network_xml(&spec).expect("render");
        check_golden("mgmt_network_v6.xml", GOLDEN_MGMT6, &xml);
        let n = parse_network_xml(&xml).expect("parse");
        assert_eq!(n.ips.len(), 2);
        assert_eq!(n.ips[1].prefix.as_deref(), Some("64"));
        assert!(n.dns_disabled, "no router advertisements from libvirt");
        assert!(spec.differences(&n).is_empty());
    }

    #[test]
    fn mgmt_network_validation() {
        let mut cfg = mgmt_cfg();
        cfg.v4 = "10.255.253.0/29".parse().expect("net");
        assert!(MgmtNetworkSpec::from_mgmt_cfg(&cfg).is_err());
        let mut cfg = mgmt_cfg();
        cfg.host4 = "10.255.253.3".parse().expect("ip");
        assert!(MgmtNetworkSpec::from_mgmt_cfg(&cfg).is_err());
        let mut cfg = mgmt_cfg();
        cfg.guest4 = cfg.host4;
        assert!(MgmtNetworkSpec::from_mgmt_cfg(&cfg).is_err());
        let mut cfg = mgmt_cfg();
        cfg.v6 = Some("fd00::/48".parse().expect("net"));
        assert!(MgmtNetworkSpec::from_mgmt_cfg(&cfg).is_err());
        let mut spec = MgmtNetworkSpec::from_mgmt_cfg(&mgmt_cfg()).expect("spec");
        spec.bridge = "a-very-long-bridge-name".into();
        assert!(render_mgmt_network_xml(&spec).is_err());
        spec.bridge = "-x".into();
        assert!(render_mgmt_network_xml(&spec).is_err());
        assert_eq!(netmask4(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(netmask4(24), Ipv4Addr::new(255, 255, 255, 0));
    }

    #[test]
    fn parse_nat_network() {
        let xml = "<network><name>default</name><forward mode='nat'/><bridge name='virbr0'/><ip address='192.168.122.1' netmask='255.255.255.0'><dhcp><range start='192.168.122.2' end='192.168.122.254'/></dhcp></ip></network>";
        let n = parse_network_xml(xml).expect("parse");
        assert!(!n.is_isolated());
        assert_eq!(n.forward.as_deref(), Some("nat"));
        assert!(n.ips[0].dhcp);
        let bare = parse_network_xml("<network><forward/></network>").expect("parse");
        assert_eq!(bare.forward.as_deref(), Some(""));
        assert!(parse_network_xml("<domain/>").is_err());
        assert!(parse_network_xml("").is_err());
    }

    #[test]
    fn standard_paths() {
        let d = DiskPaths::under_runtime_root(Path::new("/r"));
        assert_eq!(d.system, PathBuf::from("/r/vm/system.qcow2"));
        assert_eq!(d.cache, PathBuf::from("/r/cache/cache.raw"));
        assert_eq!(d.nvram, PathBuf::from("/r/vm/nvram.fd"));
        let f = FirmwarePaths::default();
        assert_eq!(f.code, PathBuf::from(OVMF_CODE_4M));
        assert_eq!(f.vars_template, PathBuf::from(OVMF_VARS_4M));
    }
}
