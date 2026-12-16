//! Requirements: PRE-001, NET-001, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426011dd-f358-4e2f-82af-8980f7dc8448
//!
//! Who configures each NIC: systemd-networkd, NetworkManager, or both
//! (HW-05). Activation takes the role NICs from NetworkManager with
//! `90-vopnsense-unmanaged.conf` and gives them to networkd with
//! `00-vopnsense-port-*.network`; the administration NIC must keep its
//! address throughout.
//!
//! Sources, all readable without root:
//!
//! * `networkctl list --json=short --no-pager`: per link the
//!   `AdministrativeState`, `NetworkFile` and `LinkFile`. Run only while
//!   `systemd-networkd.service` is active: the query goes over D-Bus and
//!   could bus-activate a stopped networkd.
//! * `nmcli -g DEVICE,STATE,CONNECTION device status`: per device the
//!   NetworkManager state and active connection. Run only while
//!   `NetworkManager.service` is active.
//! * `/run/systemd/network/zzzz-dracut-default.network`: the initrd's
//!   catch-all (`[Match] Type=!loopback`, `DHCP=yes`). dracut copies it to
//!   `/run` when the kernel command line has no `ip=`; it stays active
//!   after switch-root.
//! * `/etc/NetworkManager/conf.d/*.conf`: a file read after
//!   `90-vopnsense-unmanaged.conf` that assigns `unmanaged-devices=` (not
//!   `+=`) replaces vOPNsense's list, and NetworkManager keeps managing the
//!   role NICs. `/usr/lib` and `/run` conf.d files are read before `/etc`
//!   (NetworkManager.conf(5)) and cannot override it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};

use crate::advisories::advisory;
use crate::nics::{HostNic, NicParseError};
use crate::source::{CommandRunner, CommandSpec, FileSource, tools};

/// The initrd's networkd catch-all.
pub const DRACUT_CATCH_ALL: &str = "/run/systemd/network/zzzz-dracut-default.network";
/// NetworkManager configuration snippets read after the main file.
pub const NM_CONF_D: &str = "/etc/NetworkManager/conf.d";
/// vOPNsense's NetworkManager drop-in (written by the privileged helper).
pub const VOP_NM_CONF: &str = "90-vopnsense-unmanaged.conf";
/// Operator text to drop the initrd's networking.
const DRACUT_REMEDY: &str = "if / is not on network storage: create /etc/dracut.conf.d/90-no-network.conf with `omit_dracutmodules+=\" net-lib systemd-networkd \"` (as /usr/lib/dracut/dracut.conf.d/no-network/10-no-network.conf does), regenerate the initrd (sudo dracut -f) and reboot";

/// Management state of one link.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LinkManagement {
    /// Interface name.
    pub name: String,
    /// networkd `AdministrativeState` (`configured`, `configuring`,
    /// `unmanaged`, ...).
    pub networkd_state: Option<String>,
    /// networkd `.network` file.
    pub networkd_file: Option<String>,
    /// networkd `.link` file.
    pub link_file: Option<String>,
    /// NetworkManager device state (`connected`, `unmanaged`,
    /// `connected (externally)`, ...).
    pub nm_state: Option<String>,
    /// Active NetworkManager connection.
    pub nm_connection: Option<String>,
}

impl LinkManagement {
    /// NetworkManager actively configures the link (connected or
    /// connecting, not only observing it "externally").
    pub fn nm_manages(&self) -> bool {
        self.nm_state.as_deref().is_some_and(|s| {
            (s.starts_with("connected") || s.starts_with("connecting")) && !s.contains("externally")
        })
    }

    /// networkd configures the link with a file other than vOPNsense's.
    pub fn networkd_manages(&self) -> bool {
        matches!(
            self.networkd_state.as_deref(),
            Some("configured" | "configuring")
        ) && self
            .networkd_file
            .as_deref()
            .is_some_and(|f| !is_vopnsense_file(f))
    }
}

/// Network management facts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkManagement {
    /// `networkctl list` ran (networkd active).
    pub networkd_queried: bool,
    /// `nmcli device status` ran (NetworkManager active).
    pub nm_queried: bool,
    /// Per link, by name.
    pub links: BTreeMap<String, LinkManagement>,
    /// The initrd's catch-all `.network` file exists.
    pub initrd_networkd: bool,
    /// `/etc/NetworkManager/conf.d` files that replace vOPNsense's
    /// unmanaged list.
    pub nm_conf_overrides: Vec<String>,
    /// Facts that could not be read.
    pub notes: Vec<String>,
}

/// A file written by vOPNsense (`00-vopnsense-port-*`, `90-vopnsense-*`).
pub fn is_vopnsense_file(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.starts_with("00-vopnsense-") || base.starts_with("90-vopnsense-")
}

#[derive(Debug, Deserialize)]
struct NetworkctlList {
    #[serde(rename = "Interfaces", default)]
    interfaces: Vec<NetworkctlLink>,
}

#[derive(Debug, Deserialize)]
struct NetworkctlLink {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "AdministrativeState")]
    administrative_state: Option<String>,
    #[serde(rename = "NetworkFile")]
    network_file: Option<String>,
    #[serde(rename = "LinkFile")]
    link_file: Option<String>,
}

/// Parses `networkctl list --json=short`. Keys missing in older systemd
/// versions (255 has no `NetworkFile` here) are `None`, never a conflict.
pub fn parse_networkctl_list(text: &str) -> Result<Vec<LinkManagement>, NicParseError> {
    let l: NetworkctlList = serde_json::from_str(text.trim()).map_err(|e| NicParseError {
        what: "networkctl list --json=short",
        message: e.to_string(),
    })?;
    Ok(l.interfaces
        .into_iter()
        .filter_map(|i| {
            Some(LinkManagement {
                name: i.name?,
                networkd_state: i.administrative_state,
                networkd_file: i.network_file.filter(|f| !f.is_empty()),
                link_file: i.link_file.filter(|f| !f.is_empty()),
                ..LinkManagement::default()
            })
        })
        .collect())
}

/// Splits nmcli terse (`-g`) output into fields: `:` separates, `\:` and
/// `\\` are escapes.
pub fn parse_nmcli_terse(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let mut fields = vec![String::new()];
            let mut chars = line.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(n) = chars.next()
                            && let Some(f) = fields.last_mut()
                        {
                            f.push(n);
                        }
                    }
                    ':' => fields.push(String::new()),
                    _ => {
                        if let Some(f) = fields.last_mut() {
                            f.push(c);
                        }
                    }
                }
            }
            fields
        })
        .collect()
}

/// `/etc/NetworkManager/conf.d` files sorting after
/// [`VOP_NM_CONF`] whose `[keyfile]` section assigns `unmanaged-devices=`
/// (a plain assignment replaces the list; `+=` and `-=` do not).
pub fn nm_conf_overrides(files: &dyn FileSource) -> Vec<String> {
    let mut out = Vec::new();
    for name in files.read_dir(NM_CONF_D).unwrap_or_default() {
        if !name.ends_with(".conf") || name.as_str() <= VOP_NM_CONF {
            continue;
        }
        let path = format!("{NM_CONF_D}/{name}");
        let Ok(text) = files.read_to_string(&path) else {
            continue;
        };
        let mut in_keyfile = false;
        let replaces = text.lines().any(|l| {
            let l = l.trim();
            if l.starts_with('[') {
                in_keyfile = l == "[keyfile]";
                return false;
            }
            in_keyfile
                && l.split_once('=')
                    .is_some_and(|(k, _)| k.trim() == "unmanaged-devices")
        });
        if replaces {
            out.push(path);
        }
    }
    out
}

/// Collects the facts. `networkd_active` and `nm_active` come from the
/// unit states and gate the two commands.
pub async fn collect(
    files: &dyn FileSource,
    commands: &dyn CommandRunner,
    networkd_active: bool,
    nm_active: bool,
) -> NetworkManagement {
    let mut m = NetworkManagement {
        initrd_networkd: files.exists(DRACUT_CATCH_ALL),
        nm_conf_overrides: nm_conf_overrides(files),
        ..NetworkManagement::default()
    };
    if networkd_active {
        let spec = CommandSpec::new(tools::NETWORKCTL, &["list", "--json=short", "--no-pager"]);
        match commands.run(&spec).await {
            Ok(o) if o.success() => match parse_networkctl_list(&o.stdout) {
                Ok(links) => {
                    m.networkd_queried = true;
                    for l in links {
                        m.links.insert(l.name.clone(), l);
                    }
                }
                Err(e) => m.notes.push(format!("networkd link state unknown: {e}")),
            },
            Ok(o) => m.notes.push(format!(
                "networkd link state unknown: {}",
                o.error_summary()
            )),
            Err(e) => m.notes.push(format!("networkd link state unknown: {e}")),
        }
    }
    if nm_active {
        let spec = CommandSpec::new(
            tools::NMCLI,
            &["-g", "DEVICE,STATE,CONNECTION", "device", "status"],
        );
        match commands.run(&spec).await {
            Ok(o) if o.success() => {
                m.nm_queried = true;
                for f in parse_nmcli_terse(&o.stdout) {
                    let [dev, state, conn] =
                        [0, 1, 2].map(|i| f.get(i).cloned().unwrap_or_default());
                    if dev.is_empty() {
                        continue;
                    }
                    let l = m
                        .links
                        .entry(dev.clone())
                        .or_insert_with(|| LinkManagement {
                            name: dev,
                            ..LinkManagement::default()
                        });
                    l.nm_state = (!state.is_empty()).then_some(state);
                    l.nm_connection = (!conn.is_empty()).then_some(conn);
                }
            }
            Ok(o) => m.notes.push(format!(
                "NetworkManager device state unknown: {}",
                o.error_summary()
            )),
            Err(e) => m
                .notes
                .push(format!("NetworkManager device state unknown: {e}")),
        }
    }
    m
}

/// Copies the per-link facts into the NIC inventory (the inventory only:
/// [`crate::discovery::HostDiscovery::nics`] stays free of these
/// commands).
pub fn apply_to_nics(m: &NetworkManagement, nics: &mut [HostNic]) {
    for nic in nics.iter_mut() {
        if let Some(l) = m.links.get(&nic.name) {
            nic.networkd_file.clone_from(&l.networkd_file);
            nic.nm_state.clone_from(&l.nm_state);
            nic.nm_connection.clone_from(&l.nm_connection);
        }
    }
}

/// Appends the network management advisories for the physical NICs.
pub fn advisories(m: &NetworkManagement, nics: &[HostNic], out: &mut Vec<HostAdvisory>) {
    use HostAdvisoryLevel::{Note, Warning};
    let mut dracut_in_warning = false;
    for nic in nics.iter().filter(|n| n.is_physical()) {
        let Some(l) = m.links.get(&nic.name) else {
            continue;
        };
        if !(l.nm_manages() && l.networkd_manages()) {
            continue;
        }
        let file = l.networkd_file.clone().unwrap_or_default();
        let conn = l
            .nm_connection
            .as_deref()
            .map(|c| {
                if c.starts_with("netplan-") {
                    format!("connection {c}, generated by netplan")
                } else {
                    format!("connection {c}")
                }
            })
            .unwrap_or_else(|| "no named connection".into());
        let (extra, remedy) = if file == DRACUT_CATCH_ALL {
            dracut_in_warning = true;
            (
                format!(
                    "; {file} is the initrd's catch-all: the initrd also runs DHCP on every NIC, the role NICs included, for a few seconds at boot before the boot guard loads, and after deactivate-and-restore the released NICs are configured by it again"
                ),
                DRACUT_REMEDY.to_owned(),
            )
        } else {
            (
                String::new(),
                format!(
                    "let one of them manage {}: narrow the [Match] of {file} or remove it, or mark {} unmanaged in NetworkManager",
                    nic.name, nic.name
                ),
            )
        };
        out.push(advisory(
            "network.dual_managed",
            Warning,
            "NET-001, NET-010",
            Some(&nic.name),
            format!(
                "{} is configured by both NetworkManager ({conn}) and systemd-networkd ({file}): two DHCP clients and, with a lease from each, two default routes{extra}",
                nic.name
            ),
            Some(remedy),
        ));
    }
    if m.initrd_networkd && !dracut_in_warning {
        out.push(advisory(
            "network.initrd_networkd",
            Note,
            "NET-001, NET-010",
            None,
            format!(
                "the initrd's networkd catch-all {DRACUT_CATCH_ALL} is in place: the initrd runs DHCP on every NIC, the role NICs included, for a few seconds at boot before the boot guard loads, and after deactivate-and-restore the released NICs are configured by it again"
            ),
            Some(DRACUT_REMEDY.to_owned()),
        ));
    }
    for f in &m.nm_conf_overrides {
        out.push(advisory(
            "network.nm_conf_override",
            Warning,
            "NET-001",
            Some(f),
            format!(
                "{f} is read after {VOP_NM_CONF} and assigns unmanaged-devices= (not +=): it replaces the list vOPNsense appends to, so NetworkManager keeps managing the WAN and LAN NICs after activation"
            ),
            Some(format!(
                "change it to unmanaged-devices+= or rename it to sort before {VOP_NM_CONF}"
            )),
        ));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::nics::read_sysfs_nics;
    use crate::nics::tests::{appliance_files, appliance_probe};
    use crate::source::{CommandOutput, FakeCommands, FakeFiles};

    const NETWORKCTL: &str = include_str!("../tests/fixtures/networkctl-list.ms-a2.json");
    const NMCLI: &str = include_str!("../tests/fixtures/nmcli-device.ms-a2");

    pub(crate) fn ms_a2_commands(c: FakeCommands) -> FakeCommands {
        c.ok(
            "/usr/bin/networkctl list --json=short --no-pager",
            NETWORKCTL,
        )
        .ok(
            "/usr/bin/nmcli -g DEVICE,STATE,CONNECTION device status",
            NMCLI,
        )
    }

    pub(crate) fn ms_a2_files(f: FakeFiles) -> FakeFiles {
        f.file(
            DRACUT_CATCH_ALL,
            include_str!("../tests/fixtures/zzzz-dracut-default.network"),
        )
        .file(
            "/etc/NetworkManager/conf.d/default-wifi-powersave-on.conf",
            "[connection]\nwifi.powersave = 3\n",
        )
    }

    fn eval(m: &NetworkManagement) -> Vec<HostAdvisory> {
        let nics = read_sysfs_nics(&appliance_files(), &appliance_probe()).expect("nics");
        let mut out = Vec::new();
        advisories(m, &nics, &mut out);
        out
    }

    #[test]
    fn parses_networkctl_and_nmcli() {
        let l = parse_networkctl_list(NETWORKCTL).expect("json");
        assert_eq!(l.len(), 7);
        let e4 = l.iter().find(|x| x.name == "enp4s0").expect("enp4s0");
        assert_eq!(e4.networkd_state.as_deref(), Some("configured"));
        assert_eq!(e4.networkd_file.as_deref(), Some(DRACUT_CATCH_ALL));
        let lo = l.iter().find(|x| x.name == "lo").expect("lo");
        assert_eq!(
            (lo.networkd_file.as_ref(), lo.networkd_state.as_deref()),
            (None, Some("unmanaged"))
        );
        // systemd 255: no NetworkFile key
        let old = parse_networkctl_list(
            r#"{"Interfaces":[{"Name":"eth0","AdministrativeState":"configured"},{"Index":3}]}"#,
        )
        .expect("json");
        assert_eq!(old.len(), 1);
        assert!(old[0].networkd_file.is_none() && !old[0].networkd_manages());
        assert!(parse_networkctl_list("not json").is_err());

        let t = parse_nmcli_terse(NMCLI);
        assert_eq!(t[0], vec!["enp4s0", "connected", "netplan-enp4s0"]);
        assert_eq!(t[2], vec!["lo", "connected (externally)", "lo"]);
        assert_eq!(
            parse_nmcli_terse("a\\:b:c\\\\d:\n"),
            vec![vec!["a:b".to_owned(), "c\\d".to_owned(), String::new()]]
        );
        assert!(is_vopnsense_file(
            "/etc/systemd/network/00-vopnsense-port-enp3s0.network"
        ));
        assert!(!is_vopnsense_file(DRACUT_CATCH_ALL));
    }

    #[test]
    fn nm_conf_override_detection() {
        let f = FakeFiles::new()
            .file(
                &format!("{NM_CONF_D}/{VOP_NM_CONF}"),
                "[keyfile]\nunmanaged-devices+=interface-name:enp3s0\n",
            )
            .file(
                &format!("{NM_CONF_D}/95-plain.conf"),
                "[main]\nx=1\n[keyfile]\nunmanaged-devices = *,except:type:ethernet\n",
            )
            .file(
                &format!("{NM_CONF_D}/96-append.conf"),
                "[keyfile]\nunmanaged-devices+=interface-name:x\n",
            )
            .file(
                &format!("{NM_CONF_D}/97-other-section.conf"),
                "[device]\nunmanaged-devices=x\n",
            )
            .file(
                &format!("{NM_CONF_D}/10-early.conf"),
                "[keyfile]\nunmanaged-devices=none\n",
            )
            .file(
                &format!("{NM_CONF_D}/99-notconf.txt"),
                "[keyfile]\nunmanaged-devices=x\n",
            );
        assert_eq!(
            nm_conf_overrides(&f),
            vec![format!("{NM_CONF_D}/95-plain.conf")]
        );
        assert!(nm_conf_overrides(&FakeFiles::new()).is_empty());
    }

    #[tokio::test]
    async fn ms_a2_dual_managed_with_dracut_catch_all() {
        let cmds = ms_a2_commands(FakeCommands::new());
        let m = collect(&ms_a2_files(FakeFiles::new()), &cmds, true, true).await;
        assert!(m.networkd_queried && m.nm_queried && m.initrd_networkd);
        assert!(m.notes.is_empty() && m.nm_conf_overrides.is_empty());
        let e4 = &m.links["enp4s0"];
        assert_eq!(e4.nm_connection.as_deref(), Some("netplan-enp4s0"));
        assert!(e4.nm_manages() && e4.networkd_manages());
        // p2p-dev-wlp6s0 exists only in NetworkManager
        assert!(m.links["p2p-dev-wlp6s0"].networkd_state.is_none());
        let a = eval(&m);
        let subjects: Vec<_> = a
            .iter()
            .map(|x| (x.id.as_str(), x.subject.as_deref()))
            .collect();
        assert_eq!(
            subjects,
            vec![
                ("network.dual_managed", Some("enp3s0")),
                ("network.dual_managed", Some("enp4s0"))
            ],
            "the initrd note is folded into the warnings"
        );
        assert!(
            a[1].message
                .contains("connection netplan-enp4s0, generated by netplan")
        );
        assert!(a[1].message.contains("initrd's catch-all"));
        assert!(
            a[1].remedy
                .as_deref()
                .is_some_and(|r| r.contains("dracut -f"))
        );
        let calls = cmds.calls();
        assert_eq!(calls.len(), 2);
        // apply to the inventory NICs
        let mut nics = read_sysfs_nics(&appliance_files(), &appliance_probe()).expect("nics");
        apply_to_nics(&m, &mut nics);
        let n = nics.iter().find(|n| n.name == "enp4s0").expect("enp4s0");
        assert_eq!(n.nm_state.as_deref(), Some("connected"));
        assert_eq!(n.networkd_file.as_deref(), Some(DRACUT_CATCH_ALL));
        let api = n.to_api(None).expect("physical");
        assert_eq!(api.nm_connection.as_deref(), Some("netplan-enp4s0"));
    }

    #[tokio::test]
    async fn gated_commands_and_failures() {
        // Neither daemon active: no command, only the file facts.
        let cmds = ms_a2_commands(FakeCommands::new());
        let m = collect(&ms_a2_files(FakeFiles::new()), &cmds, false, false).await;
        assert!(cmds.calls().is_empty());
        assert!(!m.networkd_queried && !m.nm_queried && m.links.is_empty());
        let a = eval(&m);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].id, "network.initrd_networkd");
        assert_eq!(a[0].level, HostAdvisoryLevel::Note);
        // NetworkManager not running (exit 8) and networkctl missing: notes.
        let cmds = FakeCommands::new().respond(
            "/usr/bin/nmcli -g DEVICE,STATE,CONNECTION device status",
            Ok(CommandOutput::failed(
                8,
                "Error: NetworkManager is not running.",
            )),
        );
        let m = collect(&FakeFiles::new(), &cmds, true, true).await;
        assert_eq!(m.notes.len(), 2, "{:?}", m.notes);
        assert!(m.notes[1].contains("NetworkManager is not running"));
        assert!(eval(&m).is_empty());
        let cmds = FakeCommands::new().ok("/usr/bin/networkctl list --json=short --no-pager", "{");
        let m = collect(&FakeFiles::new(), &cmds, true, false).await;
        assert!(m.notes[0].contains("cannot parse"));
    }

    #[test]
    fn other_file_and_override_advisories() {
        let mut m = NetworkManagement::default();
        m.links.insert(
            "enp3s0".into(),
            LinkManagement {
                name: "enp3s0".into(),
                networkd_state: Some("configured".into()),
                networkd_file: Some("/etc/systemd/network/10-lan.network".into()),
                nm_state: Some("connected".into()),
                nm_connection: Some("Wired".into()),
                ..LinkManagement::default()
            },
        );
        // vOPNsense's own port file is not a conflict
        m.links.insert(
            "enp4s0".into(),
            LinkManagement {
                name: "enp4s0".into(),
                networkd_state: Some("configured".into()),
                networkd_file: Some("/etc/systemd/network/00-vopnsense-port-enp4s0.network".into()),
                nm_state: Some("connected (externally)".into()),
                ..LinkManagement::default()
            },
        );
        m.nm_conf_overrides = vec![format!("{NM_CONF_D}/95-plain.conf")];
        let a = eval(&m);
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["network.dual_managed", "network.nm_conf_override"]
        );
        assert!(
            a[0].remedy
                .as_deref()
                .is_some_and(|r| r.contains("10-lan.network"))
        );
        assert!(a[1].message.contains("keeps managing the WAN and LAN NICs"));
    }
}
