//! Requirements: QUAL-001, APP-002, NET-010, FAIL-004, FAIL-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ce33d4-2b0a-4275-bb81-32cd21bc32ab
//!
//! A stateful stand-in for the host commands the real
//! `vopnsense-privileged` helper runs (`nft`, `ip`, `sysctl`, `udevadm`,
//! `networkctl`, `systemd-run`, `systemctl`). It implements the helper's
//! [`Executor`] port, so the helper's own argument validation, file
//! rendering and admission checks run unchanged while nothing touches the
//! host. The model keeps just enough kernel state to answer the helper's
//! read-back queries consistently: loaded nftables tables, sysctl values,
//! interface addresses, running transient units and the role NICs with
//! their PCI path, permanent MAC and bridge. Tests inject failures by argv
//! prefix ([`HostModel::fail`]).

use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;
use vopnsense_privileged::commands::{
    IP, NETWORKCTL, NFT, NMCLI, SYSCTL, SYSTEMCTL, SYSTEMD_RUN, UDEVADM,
};
use vopnsense_privileged::{CommandOutput, CommandSpec, ExecError, Executor};

/// WAN address handed out by the modelled upstream DHCP server.
pub const WAN_DHCP_ADDR: &str = "198.51.100.10/24";
/// Upstream gateway of the modelled WAN.
pub const WAN_GATEWAY: &str = "198.51.100.1";

/// One physical NIC known to the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelNic {
    /// Kernel name.
    pub name: String,
    /// PCI path (`0000:01:00.0`).
    pub pci: String,
    /// Permanent MAC.
    pub mac: String,
    /// Bridge the NIC is enslaved to.
    pub bridge: String,
}

#[derive(Debug, Default)]
struct State {
    tables: BTreeSet<(String, String)>,
    sysctls: BTreeMap<String, String>,
    addrs: BTreeMap<String, Vec<String>>,
    units: BTreeSet<String>,
    nics: Vec<ModelNic>,
    macs: BTreeMap<String, String>,
    wan_dhcp: bool,
}

#[derive(Debug, Clone)]
struct Fault {
    prefix: Vec<String>,
    output: CommandOutput,
    remaining: Option<usize>,
}

/// The host model (see the module documentation).
#[derive(Debug, Default)]
pub struct HostModel {
    st: Mutex<State>,
    faults: Mutex<Vec<Fault>>,
    calls: Mutex<Vec<Vec<String>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn ok(s: impl Into<String>) -> CommandOutput {
    CommandOutput::ok(s.into().into_bytes())
}

/// A stable locally administered MAC for a virtual device.
fn derived_mac(dev: &str) -> String {
    let h = dev
        .bytes()
        .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
    let b = h.to_be_bytes();
    format!("02:00:{:02x}:{:02x}:{:02x}:{:02x}", b[0], b[1], b[2], b[3])
}

fn unit_name(s: &str) -> String {
    s.trim_end_matches(".service").to_owned()
}

impl HostModel {
    /// A host with the role NICs of `vopnsensed::testkit::valid_config`
    /// (enp1s0 on `br-wan`, enp2s0 on `br-lan`) and forwarding off.
    pub fn new() -> Self {
        let m = HostModel::default();
        lock(&m.st).nics = vec![
            ModelNic {
                name: "enp1s0".into(),
                pci: "0000:01:00.0".into(),
                mac: "00:11:22:33:44:01".into(),
                bridge: "br-wan".into(),
            },
            ModelNic {
                name: "enp2s0".into(),
                pci: "0000:02:00.0".into(),
                mac: "00:11:22:33:44:02".into(),
                bridge: "br-lan".into(),
            },
        ];
        m
    }

    /// Answers every command whose argv (program first) starts with
    /// `prefix` with `output`, `times` times (`None`: always). Faults take
    /// precedence over the model.
    pub fn fail(&self, prefix: &[&str], output: CommandOutput, times: Option<usize>) {
        lock(&self.faults).push(Fault {
            prefix: prefix.iter().map(|s| (*s).to_owned()).collect(),
            output,
            remaining: times,
        });
    }

    /// Removes every injected fault.
    pub fn clear_faults(&self) {
        lock(&self.faults).clear();
    }

    /// Every argv run so far (program first).
    pub fn calls(&self) -> Vec<Vec<String>> {
        lock(&self.calls).clone()
    }

    /// True when the nftables table `family name` is loaded.
    pub fn table_loaded(&self, family: &str, name: &str) -> bool {
        lock(&self.st)
            .tables
            .contains(&(family.to_owned(), name.to_owned()))
    }

    /// Loaded nftables tables (`family name`).
    pub fn tables(&self) -> Vec<String> {
        lock(&self.st)
            .tables
            .iter()
            .map(|(f, n)| format!("{f} {n}"))
            .collect()
    }

    /// True when the transient unit `unit` (without `.service`) runs.
    pub fn unit_running(&self, unit: &str) -> bool {
        lock(&self.st).units.contains(&unit_name(unit))
    }

    /// Current value of a sysctl (slash form as passed to `sysctl`).
    pub fn sysctl(&self, path: &str) -> Option<String> {
        lock(&self.st).sysctls.get(path).cloned()
    }

    /// Addresses configured on `iface`.
    pub fn addresses(&self, iface: &str) -> Vec<String> {
        let st = lock(&self.st);
        let mut v = st.addrs.get(iface).cloned().unwrap_or_default();
        if iface == "br-wan" && st.wan_dhcp {
            v.push(WAN_DHCP_ADDR.to_owned());
        }
        v
    }

    fn fault(&self, argv: &[String]) -> Option<CommandOutput> {
        let mut faults = lock(&self.faults);
        let f = faults.iter_mut().find(|f| {
            f.remaining != Some(0)
                && argv.len() >= f.prefix.len()
                && argv[..f.prefix.len()] == f.prefix[..]
        })?;
        if let Some(n) = f.remaining.as_mut() {
            *n -= 1;
        }
        Some(f.output.clone())
    }

    fn nft(&self, args: &[String]) -> CommandOutput {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match a.as_slice() {
            ["-c", "-f", _] | ["list", "ruleset"] => ok(""),
            ["-f", file] => match std::fs::read_to_string(Path::new(file)) {
                Ok(text) => {
                    self.load_script(&text);
                    ok("")
                }
                Err(e) => CommandOutput::fail(1, format!("{file}: {e}")),
            },
            ["list", "table", family, name] => {
                if self.table_loaded(family, name) {
                    ok(format!("table {family} {name} {{\n}}\n"))
                } else {
                    CommandOutput::fail(1, "Error: No such file or directory")
                }
            }
            ["delete", "table", family, name] => {
                lock(&self.st)
                    .tables
                    .remove(&((*family).to_owned(), (*name).to_owned()));
                ok("")
            }
            _ => ok(""),
        }
    }

    /// Applies the table declarations and deletions of an nft script, in
    /// order.
    fn load_script(&self, text: &str) {
        let mut st = lock(&self.st);
        for line in text.lines() {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["delete", "table", family, name, ..] | ["destroy", "table", family, name, ..] => {
                    st.tables
                        .remove(&((*family).to_owned(), name.trim_end_matches(';').to_owned()));
                }
                ["table", family, name, ..]
                | ["add", "table", family, name, ..]
                | ["create", "table", family, name, ..] => {
                    st.tables.insert((
                        (*family).to_owned(),
                        name.trim_end_matches(['{', ';']).to_owned(),
                    ));
                }
                _ => {}
            }
        }
    }

    fn sysctl_cmd(&self, args: &[String]) -> CommandOutput {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match a.as_slice() {
            ["-w", kv] => match kv.split_once('=') {
                Some((k, v)) => {
                    lock(&self.st).sysctls.insert(k.to_owned(), v.to_owned());
                    ok(format!("{k} = {v}\n"))
                }
                None => CommandOutput::fail(255, "invalid argument"),
            },
            ["-e", "-n", key] => {
                let st = lock(&self.st);
                match st.sysctls.get(*key) {
                    Some(v) => ok(format!("{v}\n")),
                    None => ok("0\n"),
                }
            }
            _ => ok(""),
        }
    }

    fn link_json(&self, dev: &str) -> Option<String> {
        let st = lock(&self.st);
        if let Some(n) = st.nics.iter().find(|n| n.name == dev) {
            return Some(format!(
                r#"[{{"ifname":"{}","address":"{}","permaddr":"{}","master":"{}"}}]"#,
                n.name, n.mac, n.mac, n.bridge
            ));
        }
        if dev.starts_with("br-") || dev.starts_with("vnet") || dev.starts_with("vop") {
            let mac = st
                .macs
                .get(dev)
                .cloned()
                .unwrap_or_else(|| derived_mac(dev));
            return Some(format!(r#"[{{"ifname":"{dev}","address":"{mac}"}}]"#));
        }
        None
    }

    fn addr_json(&self, dev: &str) -> String {
        let items: Vec<String> = self
            .addresses(dev)
            .iter()
            .filter_map(|cidr| {
                let (a, p) = cidr.split_once('/')?;
                Some(format!(
                    r#"{{"local":"{a}","prefixlen":{p},"scope":"global"}}"#
                ))
            })
            .collect();
        format!(
            r#"[{{"ifname":"{dev}","addr_info":[{}]}}]"#,
            items.join(",")
        )
    }

    fn ip(&self, args: &[String]) -> CommandOutput {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        match a.as_slice() {
            ["-j", "link", "show", "dev", dev] => match self.link_json(dev) {
                Some(j) => ok(j),
                None => CommandOutput::fail(1, format!("Device \"{dev}\" does not exist.")),
            },
            ["-j", "addr", "show", "dev", dev] => ok(self.addr_json(dev)),
            ["-j", fam, "route", "show", "default"] => {
                let wan_up = !self.addresses("br-wan").is_empty();
                if wan_up && *fam == "-4" {
                    ok(format!(
                        r#"[{{"dst":"default","gateway":"{WAN_GATEWAY}","dev":"br-wan"}}]"#
                    ))
                } else {
                    ok("[]")
                }
            }
            ["addr", "replace", cidr, "dev", dev, ..] => {
                let mut st = lock(&self.st);
                let v = st.addrs.entry((*dev).to_owned()).or_default();
                if !v.iter().any(|x| x == cidr) {
                    v.push((*cidr).to_owned());
                }
                ok("")
            }
            ["addr", "del", cidr, "dev", dev, ..] => {
                if let Some(v) = lock(&self.st).addrs.get_mut(*dev) {
                    v.retain(|x| x != cidr);
                }
                ok("")
            }
            ["link", "set", "dev", dev, "address", mac] => {
                lock(&self.st)
                    .macs
                    .insert((*dev).to_owned(), (*mac).to_owned());
                ok("")
            }
            ["-j", ..] => ok("[]"),
            _ => ok(""),
        }
    }

    fn udevadm(&self, args: &[String]) -> CommandOutput {
        let dev = args
            .last()
            .and_then(|p| p.strip_prefix("/sys/class/net/"))
            .unwrap_or_default();
        let st = lock(&self.st);
        match st.nics.iter().find(|n| n.name == dev) {
            Some(n) => ok(format!("ID_PATH=pci-{}\nINTERFACE={dev}\n", n.pci)),
            None => CommandOutput::fail(1, "Unknown device"),
        }
    }

    fn systemd_run(&self, args: &[String]) -> CommandOutput {
        let waits = args.iter().any(|a| a == "--wait");
        if let Some(unit) = args.iter().find_map(|a| a.strip_prefix("--unit="))
            && !waits
        {
            lock(&self.st).units.insert(unit_name(unit));
        }
        ok("")
    }

    fn systemctl(&self, args: &[String]) -> CommandOutput {
        let verbs = [
            "is-active",
            "stop",
            "start",
            "restart",
            "reset-failed",
            "enable",
            "disable",
        ];
        let verb = args
            .iter()
            .find(|a| verbs.contains(&a.as_str()))
            .cloned()
            .unwrap_or_default();
        let units: Vec<String> = args
            .iter()
            .filter(|a| !a.starts_with('-') && !verbs.contains(&a.as_str()))
            .map(|a| unit_name(a))
            .collect();
        let mut st = lock(&self.st);
        match verb.as_str() {
            "is-active" => {
                if units.iter().all(|u| st.units.contains(u)) && !units.is_empty() {
                    ok("active\n")
                } else {
                    CommandOutput {
                        status: 3,
                        stdout: b"inactive\n".to_vec(),
                        stderr: Vec::new(),
                    }
                }
            }
            "stop" => {
                for u in &units {
                    st.units.remove(u);
                    if u == vopnsense_privileged::commands::FALLBACK_DNSMASQ_UNIT {
                        st.wan_dhcp = false;
                    }
                }
                ok("")
            }
            _ => ok(""),
        }
    }

    fn networkctl(&self, args: &[String]) -> CommandOutput {
        if args.first().map(String::as_str) == Some("reconfigure")
            && args.iter().any(|a| a == "br-wan")
        {
            lock(&self.st).wan_dhcp = true;
        }
        ok("")
    }
}

#[async_trait]
impl Executor for HostModel {
    async fn run(&self, cmd: &CommandSpec) -> Result<CommandOutput, ExecError> {
        let argv = cmd.argv();
        lock(&self.calls).push(argv.clone());
        if let Some(o) = self.fault(&argv) {
            return Ok(o);
        }
        let args = &cmd.args;
        Ok(match cmd.program {
            p if p == NFT => self.nft(args),
            p if p == SYSCTL => self.sysctl_cmd(args),
            p if p == IP => self.ip(args),
            p if p == UDEVADM => self.udevadm(args),
            p if p == SYSTEMD_RUN => self.systemd_run(args),
            p if p == SYSTEMCTL => self.systemctl(args),
            p if p == NETWORKCTL => self.networkctl(args),
            p if p == NMCLI && args.get(1).is_some_and(|v| v == "GENERAL.STATE") => {
                ok("10 (unmanaged)\n")
            }
            _ => ok(""),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(program: &'static str, args: &[&str]) -> CommandSpec {
        CommandSpec::new(program, args.iter().map(|s| (*s).to_owned()))
    }

    async fn run(m: &HostModel, program: &'static str, args: &[&str]) -> CommandOutput {
        m.run(&spec(program, args)).await.expect("run")
    }

    #[tokio::test]
    async fn nft_tables_follow_scripts() {
        let dir = tempfile::tempdir().expect("tmp");
        let f = dir.path().join("r.nft");
        std::fs::write(
            &f,
            "table bridge vopnsense_boot_guard {\n chain c {\n }\n}\n",
        )
        .expect("w");
        let m = HostModel::new();
        let path = f.to_string_lossy().into_owned();
        assert!(run(&m, NFT, &["-c", "-f", &path]).await.success());
        assert!(
            !run(
                &m,
                NFT,
                &["list", "table", "bridge", "vopnsense_boot_guard"]
            )
            .await
            .success()
        );
        assert!(run(&m, NFT, &["-f", &path]).await.success());
        assert!(m.table_loaded("bridge", "vopnsense_boot_guard"));
        assert!(
            run(
                &m,
                NFT,
                &["list", "table", "bridge", "vopnsense_boot_guard"]
            )
            .await
            .success()
        );
        std::fs::write(&f, "delete table bridge vopnsense_boot_guard\n").expect("w");
        assert!(run(&m, NFT, &["-f", &path]).await.success());
        assert!(m.tables().is_empty());
        assert!(!run(&m, NFT, &["-f", "/nonexistent/x.nft"]).await.success());
        std::fs::write(&f, "add table inet t\n").expect("w");
        run(&m, NFT, &["-f", &path]).await;
        run(&m, NFT, &["delete", "table", "inet", "t"]).await;
        assert!(m.tables().is_empty());
        assert!(run(&m, NFT, &["list", "ruleset"]).await.success());
        assert!(run(&m, NFT, &["flush", "ruleset"]).await.success());
    }

    #[tokio::test]
    async fn links_addresses_units_and_faults() {
        let m = HostModel::new();
        let l = run(&m, IP, &["-j", "link", "show", "dev", "enp1s0"])
            .await
            .stdout_text();
        assert!(
            l.contains("\"master\":\"br-wan\"") && l.contains("00:11:22:33:44:01"),
            "{l}"
        );
        assert!(
            run(&m, IP, &["-j", "link", "show", "dev", "br-lan.20"])
                .await
                .success()
        );
        let br = run(&m, IP, &["-j", "link", "show", "dev", "br-wan"])
            .await
            .stdout_text();
        assert!(br.contains("\"address\":\"02:00:"), "{br}");
        run(
            &m,
            IP,
            &[
                "link",
                "set",
                "dev",
                "br-wan",
                "address",
                "00:11:22:33:44:99",
            ],
        )
        .await;
        assert!(
            run(&m, IP, &["-j", "link", "show", "dev", "br-wan"])
                .await
                .stdout_text()
                .contains("00:11:22:33:44:99")
        );
        assert!(
            !run(&m, IP, &["-j", "link", "show", "dev", "eth9"])
                .await
                .success()
        );
        assert!(
            run(
                &m,
                UDEVADM,
                &["info", "--query=property", "/sys/class/net/enp2s0"]
            )
            .await
            .stdout_text()
            .contains("pci-0000:02:00.0")
        );
        assert!(
            !run(
                &m,
                UDEVADM,
                &["info", "--query=property", "/sys/class/net/x"]
            )
            .await
            .success()
        );
        run(
            &m,
            IP,
            &[
                "addr",
                "replace",
                "192.168.1.1/24",
                "dev",
                "br-lan",
                "nodad",
            ],
        )
        .await;
        run(
            &m,
            IP,
            &["addr", "replace", "192.168.1.1/24", "dev", "br-lan"],
        )
        .await;
        assert_eq!(m.addresses("br-lan"), vec!["192.168.1.1/24"]);
        assert!(
            run(&m, IP, &["-j", "addr", "show", "dev", "br-lan"])
                .await
                .stdout_text()
                .contains("\"prefixlen\":24")
        );
        run(&m, IP, &["addr", "del", "192.168.1.1/24", "dev", "br-lan"]).await;
        assert!(m.addresses("br-lan").is_empty());
        assert_eq!(
            run(&m, IP, &["-j", "-4", "route", "show", "default"])
                .await
                .stdout_text(),
            "[]"
        );
        run(
            &m,
            SYSTEMD_RUN,
            &[
                "--unit=vopnsense-fallback-dnsmasq",
                "--",
                "/usr/sbin/dnsmasq",
            ],
        )
        .await;
        run(&m, NETWORKCTL, &["reconfigure", "br-wan"]).await;
        assert!(m.unit_running("vopnsense-fallback-dnsmasq.service"));
        assert_eq!(m.addresses("br-wan"), vec![WAN_DHCP_ADDR]);
        assert!(
            run(&m, IP, &["-j", "-4", "route", "show", "default"])
                .await
                .stdout_text()
                .contains(WAN_GATEWAY)
        );
        assert_eq!(
            run(&m, IP, &["-j", "-6", "route", "show", "default"])
                .await
                .stdout_text(),
            "[]"
        );
        let active = run(
            &m,
            SYSTEMCTL,
            &[
                "--no-ask-password",
                "is-active",
                "--",
                "vopnsense-fallback-dnsmasq.service",
            ],
        )
        .await;
        assert_eq!(active.stdout_text(), "active\n");
        run(
            &m,
            SYSTEMCTL,
            &[
                "--no-ask-password",
                "stop",
                "--",
                "vopnsense-fallback-dnsmasq.service",
            ],
        )
        .await;
        assert!(!m.unit_running("vopnsense-fallback-dnsmasq"));
        assert!(m.addresses("br-wan").is_empty());
        let inactive = run(
            &m,
            SYSTEMCTL,
            &["--no-ask-password", "is-active", "--", "x.service"],
        )
        .await;
        assert_eq!(inactive.status, 3);
        run(&m, SYSTEMD_RUN, &["--unit=apt", "--wait", "--", "apt-get"]).await;
        assert!(!m.unit_running("apt"));
        assert!(run(&m, SYSTEMCTL, &["restart", "--", "x"]).await.success());
        run(&m, SYSCTL, &["-w", "net/ipv4/ip_forward=1"]).await;
        assert_eq!(m.sysctl("net/ipv4/ip_forward").as_deref(), Some("1"));
        assert_eq!(
            run(&m, SYSCTL, &["-e", "-n", "net/ipv4/ip_forward"])
                .await
                .stdout_text(),
            "1\n"
        );
        assert_eq!(
            run(&m, SYSCTL, &["-e", "-n", "net/x"]).await.stdout_text(),
            "0\n"
        );
        assert!(!run(&m, SYSCTL, &["-w", "novalue"]).await.success());
        assert!(run(&m, SYSCTL, &["-a"]).await.success());
        assert_eq!(
            run(&m, IP, &["-j", "route", "show", "table", "all"])
                .await
                .stdout_text(),
            "[]"
        );
        assert!(
            run(&m, IP, &["link", "set", "dev", "br-wan", "up"])
                .await
                .success()
        );
        assert!(run(&m, "/usr/bin/true", &[]).await.success());
        m.fail(
            &[NETWORKCTL, "reload"],
            CommandOutput::fail(1, "networkd down"),
            Some(1),
        );
        assert!(!run(&m, NETWORKCTL, &["reload"]).await.success());
        assert!(
            run(&m, NETWORKCTL, &["reload"]).await.success(),
            "fault used up"
        );
        m.fail(&[NETWORKCTL], CommandOutput::fail(1, "x"), None);
        assert!(!run(&m, NETWORKCTL, &["reload"]).await.success());
        m.clear_faults();
        assert!(run(&m, NETWORKCTL, &["reload"]).await.success());
        assert!(m.calls().len() > 20);
    }
}
