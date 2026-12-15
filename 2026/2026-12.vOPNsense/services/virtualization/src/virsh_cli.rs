//! Requirements: VM-001, VM-002, VM-005, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423b5b4e-3266-4443-89c0-631087816742
//! Pure `virsh` command construction and output parsing (design D06).
//!
//! Every command runs `/usr/bin/virsh -c qemu:///system <subcommand> ...`
//! with a fixed argv. Domain arguments are UUIDs, never names, so a
//! same-named foreign domain can never be addressed by accident (VM-001).
//! The parsers here are exercised against fixtures of real `virsh` output.

use crate::command::CommandSpec;
use crate::domain_xml::LinkState;
use crate::error::{VirtError, VirtResult};
use crate::hypervisor::DomainState;
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

/// `virsh` binary on Ubuntu 26.04.
pub const VIRSH: &str = "/usr/bin/virsh";
/// The only libvirt URI the controller manages.
pub const LIBVIRT_URI: &str = "qemu:///system";
/// Standard input pseudo-file used by `define` and `net-define`.
pub const STDIN_PATH: &str = "/dev/stdin";
/// Upper bound of an XML document passed to `define`.
pub const MAX_XML_BYTES: usize = 1024 * 1024;

static IFACE_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$").ok());
static NET_NAME_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$").ok());

fn re_ok(re: &Lazy<Option<Regex>>, s: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(s))
}

/// Validates an interface identifier for `domif-setlink`/`domif-getlink`
/// (tap name or MAC address).
pub fn validate_iface(iface: &str) -> VirtResult<()> {
    if re_ok(&IFACE_RE, iface) {
        Ok(())
    } else {
        Err(VirtError::invalid(
            "iface",
            format!("{iface:?} is not a tap name or MAC"),
        ))
    }
}

/// Validates a libvirt network name.
pub fn validate_network_name(name: &str) -> VirtResult<()> {
    if re_ok(&NET_NAME_RE, name) {
        Ok(())
    } else {
        Err(VirtError::invalid(
            "network",
            format!("{name:?} is not a valid network name"),
        ))
    }
}

/// Validates an opaque domain identifier returned by `virsh list --uuid`.
pub fn validate_domain_ref(id: &str) -> VirtResult<()> {
    Uuid::parse_str(id)
        .map(|_| ())
        .map_err(|_| VirtError::invalid("domain", format!("{id:?} is not a UUID")))
}

fn virsh<I, S>(args: I) -> CommandSpec
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut all = vec!["-c".to_owned(), LIBVIRT_URI.to_owned()];
    all.extend(args.into_iter().map(Into::into));
    CommandSpec::new(VIRSH, all)
}

fn check_xml(field: &'static str, xml: &str) -> VirtResult<()> {
    if xml.trim().is_empty() {
        return Err(VirtError::invalid(field, "empty XML"));
    }
    if xml.len() > MAX_XML_BYTES {
        return Err(VirtError::invalid(field, "XML larger than 1 MiB"));
    }
    Ok(())
}

/// `virsh define --validate /dev/stdin` with the XML on stdin.
pub fn define(xml: &str) -> VirtResult<CommandSpec> {
    check_xml("domain xml", xml)?;
    Ok(virsh(["define", "--validate", STDIN_PATH]).with_stdin(xml))
}

/// `virsh undefine --keep-nvram <uuid>` (never deletes disks or NVRAM).
pub fn undefine(uuid: Uuid) -> CommandSpec {
    virsh([
        "undefine".to_owned(),
        "--keep-nvram".to_owned(),
        uuid.to_string(),
    ])
}

/// Validates a domain display name for `domrename`: the same character set
/// as network names (no whitespace, no leading `-`).
pub fn validate_domain_name(name: &str) -> VirtResult<()> {
    if re_ok(&NET_NAME_RE, name) {
        Ok(())
    } else {
        Err(VirtError::invalid(
            "domain name",
            format!("{name:?} is not an accepted domain name"),
        ))
    }
}

/// `virsh domrename <uuid> <new-name>` (inactive domains only).
pub fn domrename(uuid: Uuid, new_name: &str) -> VirtResult<CommandSpec> {
    validate_domain_name(new_name)?;
    Ok(virsh([
        "domrename".to_owned(),
        uuid.to_string(),
        new_name.to_owned(),
    ]))
}

/// `virsh start <uuid>`.
pub fn start(uuid: Uuid) -> CommandSpec {
    virsh(["start".to_owned(), uuid.to_string()])
}

/// `virsh shutdown --mode acpi <uuid>` (graceful ACPI power button).
pub fn shutdown_acpi(uuid: Uuid) -> CommandSpec {
    virsh([
        "shutdown".to_owned(),
        "--mode".to_owned(),
        "acpi".to_owned(),
        uuid.to_string(),
    ])
}

/// `virsh destroy <uuid>` (forced power-off).
pub fn destroy(uuid: Uuid) -> CommandSpec {
    virsh(["destroy".to_owned(), uuid.to_string()])
}

/// `virsh domstate --reason <id>`.
pub fn domstate(id: &str) -> VirtResult<CommandSpec> {
    validate_domain_ref(id)?;
    Ok(virsh(["domstate", "--reason", id]))
}

/// `virsh domif-setlink <uuid> <iface> up|down`.
pub fn domif_setlink(uuid: Uuid, iface: &str, state: LinkState) -> VirtResult<CommandSpec> {
    validate_iface(iface)?;
    Ok(virsh([
        "domif-setlink".to_owned(),
        uuid.to_string(),
        iface.to_owned(),
        state.as_str().to_owned(),
    ]))
}

/// `virsh domif-getlink <uuid> <iface>`.
pub fn domif_getlink(uuid: Uuid, iface: &str) -> VirtResult<CommandSpec> {
    validate_iface(iface)?;
    Ok(virsh([
        "domif-getlink".to_owned(),
        uuid.to_string(),
        iface.to_owned(),
    ]))
}

/// `virsh autostart [--disable] <uuid>`.
pub fn autostart(uuid: Uuid, enabled: bool) -> CommandSpec {
    if enabled {
        virsh(["autostart".to_owned(), uuid.to_string()])
    } else {
        virsh([
            "autostart".to_owned(),
            "--disable".to_owned(),
            uuid.to_string(),
        ])
    }
}

/// `virsh list --all --uuid`.
pub fn list_uuids() -> CommandSpec {
    virsh(["list", "--all", "--uuid"])
}

/// `virsh dumpxml <id>` (no `--security-info`: no secrets are requested).
pub fn dumpxml(id: &str) -> VirtResult<CommandSpec> {
    validate_domain_ref(id)?;
    Ok(virsh(["dumpxml", id]))
}

/// `virsh dominfo <id>`.
pub fn dominfo(id: &str) -> VirtResult<CommandSpec> {
    validate_domain_ref(id)?;
    Ok(virsh(["dominfo", id]))
}

/// `virsh domstats --raw <uuid>` (MON-001).
pub fn domstats(uuid: Uuid) -> CommandSpec {
    virsh(["domstats".to_owned(), "--raw".to_owned(), uuid.to_string()])
}

/// `virsh event --all --loop --timestamp` (all domains: also used to notice
/// foreign VMs starting, VM-003). No timeout: the stream is long-lived.
pub fn event_loop() -> CommandSpec {
    virsh(["event", "--all", "--loop", "--timestamp"]).with_timeout(Duration::MAX)
}

/// `virsh net-define --validate /dev/stdin`.
pub fn net_define(xml: &str) -> VirtResult<CommandSpec> {
    check_xml("network xml", xml)?;
    Ok(virsh(["net-define", "--validate", STDIN_PATH]).with_stdin(xml))
}

/// `virsh net-start <name>`.
pub fn net_start(name: &str) -> VirtResult<CommandSpec> {
    validate_network_name(name)?;
    Ok(virsh(["net-start", name]))
}

/// `virsh net-destroy <name>` (stops the network; keeps the definition).
pub fn net_destroy(name: &str) -> VirtResult<CommandSpec> {
    validate_network_name(name)?;
    Ok(virsh(["net-destroy", name]))
}

/// `virsh net-undefine <name>`.
pub fn net_undefine(name: &str) -> VirtResult<CommandSpec> {
    validate_network_name(name)?;
    Ok(virsh(["net-undefine", name]))
}

/// `virsh net-autostart [--disable] <name>`.
pub fn net_autostart(name: &str, enabled: bool) -> VirtResult<CommandSpec> {
    validate_network_name(name)?;
    Ok(if enabled {
        virsh(["net-autostart", name])
    } else {
        virsh(["net-autostart", "--disable", name])
    })
}

/// `virsh net-info <name>`.
pub fn net_info(name: &str) -> VirtResult<CommandSpec> {
    validate_network_name(name)?;
    Ok(virsh(["net-info", name]))
}

/// `virsh net-dumpxml <name>`.
pub fn net_dumpxml(name: &str) -> VirtResult<CommandSpec> {
    validate_network_name(name)?;
    Ok(virsh(["net-dumpxml", name]))
}

// ------------------------------------------------------------------ parsing

/// Classifies a failed `virsh` invocation: "not found" errors become
/// [`VirtError::DomainNotFound`] / [`VirtError::NetworkNotFound`].
pub fn classify_error(subject: &str, err: VirtError) -> VirtError {
    if let VirtError::CommandFailed { stderr, .. } = &err {
        let s = stderr.to_ascii_lowercase();
        if s.contains("domain not found") || s.contains("failed to get domain") {
            return VirtError::DomainNotFound(subject.to_owned());
        }
        if s.contains("network not found") || s.contains("failed to get network") {
            return VirtError::NetworkNotFound(subject.to_owned());
        }
    }
    err
}

/// Parses `virsh list --all --uuid` (one UUID per line).
pub fn parse_uuid_list(out: &str) -> VirtResult<Vec<Uuid>> {
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            Uuid::parse_str(l)
                .map_err(|e| VirtError::parse("virsh list --uuid", format!("{l:?}: {e}")))
        })
        .collect()
}

/// A row of the `virsh list --all` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRow {
    /// Numeric id of a running domain.
    pub id: Option<u32>,
    /// Name (may contain spaces).
    pub name: String,
    /// State.
    pub state: DomainState,
}

/// Parses the `virsh list --all` table using the header column offsets (names
/// may contain spaces).
pub fn parse_list_table(out: &str) -> VirtResult<Vec<ListRow>> {
    let mut lines = out.lines();
    let header = lines
        .by_ref()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| VirtError::parse("virsh list", "empty output"))?;
    let name_col = header
        .find("Name")
        .ok_or_else(|| VirtError::parse("virsh list", "no Name column"))?;
    let state_col = header
        .find("State")
        .ok_or_else(|| VirtError::parse("virsh list", "no State column"))?;
    if state_col <= name_col {
        return Err(VirtError::parse("virsh list", "unexpected header"));
    }
    let mut rows = Vec::new();
    for line in lines {
        if line.trim().is_empty()
            || line.trim_start().starts_with('-') && line.trim().chars().all(|c| c == '-')
        {
            continue;
        }
        if line.len() < state_col {
            return Err(VirtError::parse(
                "virsh list",
                format!("short row {line:?}"),
            ));
        }
        let id_part = line.get(..name_col).unwrap_or_default().trim();
        let name = line.get(name_col..state_col).unwrap_or_default().trim();
        let state = line.get(state_col..).unwrap_or_default().trim();
        rows.push(ListRow {
            id: id_part.parse().ok(),
            name: name.to_owned(),
            state: DomainState::parse(state),
        });
    }
    Ok(rows)
}

/// Parses `virsh domstate [--reason]` output, e.g. `shut off (destroyed)`.
/// Returns the state and the optional reason.
pub fn parse_domstate(out: &str) -> VirtResult<(DomainState, Option<String>)> {
    let line = out
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| VirtError::parse("virsh domstate", "empty output"))?;
    let (state, reason) = match line.split_once(" (") {
        Some((s, r)) => (s, Some(r.trim_end_matches(')').to_owned())),
        None => (line, None),
    };
    match DomainState::parse(state) {
        DomainState::Unknown => Err(VirtError::parse(
            "virsh domstate",
            format!("unknown state {state:?}"),
        )),
        s => Ok((s, reason)),
    }
}

/// Parses `Key:   value` output (`dominfo`, `net-info`).
pub fn parse_key_values(out: &str) -> BTreeMap<String, String> {
    out.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

fn yes(v: Option<&String>) -> bool {
    matches!(v.map(String::as_str), Some("yes" | "enable" | "enabled"))
}

fn kib(v: Option<&String>) -> Option<u64> {
    v.and_then(|s| s.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

/// `virsh dominfo` output.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DomInfo {
    /// Running id.
    pub id: Option<u32>,
    /// Name.
    pub name: String,
    /// UUID.
    pub uuid: Option<Uuid>,
    /// State.
    pub state: Option<DomainState>,
    /// vCPUs.
    pub vcpus: Option<u32>,
    /// CPU time in seconds.
    pub cpu_time_secs: Option<f64>,
    /// Maximum memory (KiB).
    pub max_memory_kib: Option<u64>,
    /// Used memory (KiB).
    pub used_memory_kib: Option<u64>,
    /// Persistent definition.
    pub persistent: bool,
    /// Autostart enabled.
    pub autostart: bool,
    /// Every key/value pair as printed.
    pub raw: BTreeMap<String, String>,
}

/// Parses `virsh dominfo`.
pub fn parse_dominfo(out: &str) -> VirtResult<DomInfo> {
    let raw = parse_key_values(out);
    let name = raw
        .get("Name")
        .cloned()
        .ok_or_else(|| VirtError::parse("virsh dominfo", "no Name"))?;
    Ok(DomInfo {
        id: raw.get("Id").and_then(|v| v.parse().ok()),
        uuid: raw.get("UUID").and_then(|v| Uuid::parse_str(v).ok()),
        state: raw.get("State").map(|s| DomainState::parse(s)),
        vcpus: raw.get("CPU(s)").and_then(|v| v.parse().ok()),
        cpu_time_secs: raw
            .get("CPU time")
            .and_then(|v| v.trim_end_matches('s').parse().ok()),
        max_memory_kib: kib(raw.get("Max memory")),
        used_memory_kib: kib(raw.get("Used memory")),
        persistent: yes(raw.get("Persistent")),
        autostart: yes(raw.get("Autostart")),
        name,
        raw,
    })
}

/// `virsh net-info` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInfo {
    /// Name.
    pub name: String,
    /// UUID.
    pub uuid: Option<Uuid>,
    /// Active.
    pub active: bool,
    /// Persistent definition.
    pub persistent: bool,
    /// Autostart.
    pub autostart: bool,
    /// Bridge.
    pub bridge: Option<String>,
}

/// Parses `virsh net-info`.
pub fn parse_net_info(out: &str) -> VirtResult<NetworkInfo> {
    let raw = parse_key_values(out);
    let name = raw
        .get("Name")
        .cloned()
        .ok_or_else(|| VirtError::parse("virsh net-info", "no Name"))?;
    Ok(NetworkInfo {
        name,
        uuid: raw.get("UUID").and_then(|v| Uuid::parse_str(v).ok()),
        active: yes(raw.get("Active")),
        persistent: yes(raw.get("Persistent")),
        autostart: yes(raw.get("Autostart")),
        bridge: raw.get("Bridge").filter(|b| !b.is_empty()).cloned(),
    })
}

/// Parses `virsh domif-getlink` output (`<iface> up|down`, older versions
/// print `<iface> default`, which means up).
pub fn parse_getlink(out: &str) -> VirtResult<LinkState> {
    let last = out
        .split_whitespace()
        .last()
        .ok_or_else(|| VirtError::parse("virsh domif-getlink", "empty output"))?;
    match last {
        "default" => Ok(LinkState::Up),
        other => LinkState::parse(other).ok_or_else(|| {
            VirtError::parse(
                "virsh domif-getlink",
                format!("unknown link state {other:?}"),
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_UUID: &str = include_str!("testdata/virsh/list_all_uuid.txt");
    const LIST_TABLE: &str = include_str!("testdata/virsh/list_all.txt");
    const DOMINFO: &str = include_str!("testdata/virsh/dominfo.txt");
    const NETINFO: &str = include_str!("testdata/virsh/net_info.txt");

    fn u() -> Uuid {
        Uuid::parse_str("6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b").expect("uuid")
    }

    #[test]
    fn argv_is_fixed() {
        assert_eq!(
            start(u()).argv(),
            vec![
                VIRSH,
                "-c",
                "qemu:///system",
                "start",
                "6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b"
            ]
        );
        assert_eq!(
            &shutdown_acpi(u()).args[2..5],
            ["shutdown", "--mode", "acpi"]
        );
        assert_eq!(destroy(u()).args[2], "destroy");
        assert_eq!(&undefine(u()).args[2..4], ["undefine", "--keep-nvram"]);
        let d = define("<domain/>").expect("define");
        assert_eq!(&d.args[2..], ["define", "--validate", "/dev/stdin"]);
        assert_eq!(d.stdin.as_deref(), Some(&b"<domain/>"[..]));
        assert!(define("  ").is_err());
        assert!(define(&"x".repeat(MAX_XML_BYTES + 1)).is_err());
        assert_eq!(
            &domif_setlink(u(), "vop-wan", LinkState::Down)
                .expect("ok")
                .args[2..],
            [
                "domif-setlink",
                "6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b",
                "vop-wan",
                "down"
            ]
        );
        assert!(domif_setlink(u(), "-x", LinkState::Up).is_err());
        assert!(domif_setlink(u(), "a b", LinkState::Up).is_err());
        assert!(domif_getlink(u(), "52:54:00:12:34:02").is_ok());
        assert_eq!(
            &autostart(u(), false).args[2..4],
            ["autostart", "--disable"]
        );
        assert_eq!(autostart(u(), true).args.len(), 4);
        assert_eq!(&list_uuids().args[2..], ["list", "--all", "--uuid"]);
        assert!(
            dumpxml("vOPNsense").is_err(),
            "names are never used as references"
        );
        assert!(dumpxml(&u().to_string()).is_ok());
        assert!(dominfo(&u().to_string()).is_ok());
        assert!(domstate("x; rm").is_err());
        assert!(domstate(&u().to_string()).is_ok());
        assert_eq!(&domstats(u()).args[2..4], ["domstats", "--raw"]);
        let ev = event_loop();
        assert_eq!(&ev.args[2..], ["event", "--all", "--loop", "--timestamp"]);
        assert_eq!(ev.timeout, Duration::MAX);
        assert_eq!(
            &net_define("<network/>").expect("ok").args[2..],
            ["net-define", "--validate", "/dev/stdin"]
        );
        assert!(net_define("").is_err());
        assert_eq!(
            &net_start("vopnsense-mgmt").expect("ok").args[2..],
            ["net-start", "vopnsense-mgmt"]
        );
        assert!(net_start("-bad").is_err());
        assert_eq!(net_autostart("n", true).expect("ok").args.len(), 4);
        assert_eq!(net_autostart("n", false).expect("ok").args[3], "--disable");
        assert!(net_info("n").is_ok());
        assert!(net_dumpxml("n/../x").is_err());
        assert_eq!(
            &domrename(u(), "vOPNsense").expect("ok").args[2..],
            [
                "domrename",
                "6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b",
                "vOPNsense"
            ]
        );
        assert!(domrename(u(), "-x").is_err());
        assert!(domrename(u(), "a b").is_err());
        assert_eq!(
            &net_destroy("vopnsense-mgmt").expect("ok").args[2..],
            ["net-destroy", "vopnsense-mgmt"]
        );
        assert_eq!(
            &net_undefine("vopnsense-mgmt").expect("ok").args[2..],
            ["net-undefine", "vopnsense-mgmt"]
        );
        assert!(net_destroy("-x").is_err());
        assert!(net_undefine("a b").is_err());
    }

    #[test]
    fn error_classification() {
        let failed = |s: &str| VirtError::CommandFailed {
            program: VIRSH.into(),
            status: Some(1),
            stderr: s.into(),
        };
        assert!(matches!(
            classify_error("x", failed("error: failed to get domain 'x'")),
            VirtError::DomainNotFound(_)
        ));
        assert!(matches!(
            classify_error(
                "x",
                failed("error: Domain not found: no domain with matching uuid")
            ),
            VirtError::DomainNotFound(_)
        ));
        assert!(matches!(
            classify_error(
                "n",
                failed("error: Network not found: no network with matching name 'n'")
            ),
            VirtError::NetworkNotFound(_)
        ));
        assert!(matches!(
            classify_error("x", failed("other")),
            VirtError::CommandFailed { .. }
        ));
        assert!(matches!(
            classify_error("x", VirtError::Xml("x".into())),
            VirtError::Xml(_)
        ));
    }

    #[test]
    fn uuid_list_fixture() {
        let l = parse_uuid_list(LIST_UUID).expect("parse");
        assert_eq!(l.len(), 3);
        assert_eq!(l[0], u());
        assert!(parse_uuid_list("not-a-uuid\n").is_err());
        assert!(parse_uuid_list("\n\n").expect("empty").is_empty());
    }

    #[test]
    fn list_table_fixture() {
        let rows = parse_list_table(LIST_TABLE).expect("parse");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].id, Some(3));
        assert_eq!(rows[0].name, "vOPNsense");
        assert_eq!(rows[0].state, DomainState::Running);
        assert_eq!(rows[1].name, "win 11 dev");
        assert_eq!(rows[1].state, DomainState::Paused);
        assert_eq!(rows[2].id, None);
        assert_eq!(rows[2].state, DomainState::ShutOff);
        assert!(parse_list_table("").is_err());
        assert!(parse_list_table(" Id Foo\n").is_err());
        assert!(parse_list_table(" Id State Name\n").is_err());
        assert!(parse_list_table(" Id Name State\n x\n").is_err());
        assert!(
            parse_list_table(" Id   Name   State\n")
                .expect("ok")
                .is_empty()
        );
    }

    #[test]
    fn domstate_parsing() {
        assert_eq!(
            parse_domstate("running (booted)\n\n").expect("p"),
            (DomainState::Running, Some("booted".into()))
        );
        assert_eq!(
            parse_domstate("shut off (destroyed)").expect("p").0,
            DomainState::ShutOff
        );
        assert_eq!(
            parse_domstate("in shutdown").expect("p"),
            (DomainState::ShuttingDown, None)
        );
        assert_eq!(
            parse_domstate("paused (ioerror)").expect("p").0,
            DomainState::Paused
        );
        assert!(parse_domstate("").is_err());
        assert!(parse_domstate("exploded").is_err());
    }

    #[test]
    fn dominfo_fixture() {
        let i = parse_dominfo(DOMINFO).expect("parse");
        assert_eq!(i.id, Some(3));
        assert_eq!(i.name, "vOPNsense");
        assert_eq!(i.uuid, Some(u()));
        assert_eq!(i.state, Some(DomainState::Running));
        assert_eq!(i.vcpus, Some(4));
        assert_eq!(i.cpu_time_secs, Some(1234.5));
        assert_eq!(i.max_memory_kib, Some(8_388_608));
        assert_eq!(i.used_memory_kib, Some(8_388_608));
        assert!(i.persistent);
        assert!(!i.autostart);
        assert_eq!(
            i.raw.get("Security model").map(String::as_str),
            Some("apparmor")
        );
        assert!(parse_dominfo("Id: 1\n").is_err());
    }

    #[test]
    fn net_info_fixture() {
        let n = parse_net_info(NETINFO).expect("parse");
        assert_eq!(n.name, "vopnsense-mgmt");
        assert!(n.active && n.persistent && n.autostart);
        assert_eq!(n.bridge.as_deref(), Some("vopmgmt0"));
        assert!(n.uuid.is_some());
        assert!(parse_net_info("").is_err());
        let inactive = parse_net_info("Name: x\nActive: no\nBridge: \n").expect("p");
        assert!(!inactive.active);
        assert_eq!(inactive.bridge, None);
    }

    #[test]
    fn getlink_parsing() {
        assert_eq!(parse_getlink("vop-wan down\n").expect("p"), LinkState::Down);
        assert_eq!(parse_getlink("vop-wan up").expect("p"), LinkState::Up);
        assert_eq!(parse_getlink("vop-wan default").expect("p"), LinkState::Up);
        assert!(parse_getlink("").is_err());
        assert!(parse_getlink("vop-wan sideways").is_err());
    }

    #[test]
    fn name_validators() {
        assert!(validate_iface("vop-wan").is_ok());
        assert!(validate_iface("").is_err());
        assert!(validate_network_name("vopnsense-mgmt").is_ok());
        assert!(validate_network_name("a/b").is_err());
        assert!(validate_domain_ref("x").is_err());
        assert!(crate::command::validate_arg("x", "y").is_ok());
    }
}
