//! Requirements: VM-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4254fa58-a5e8-4860-9862-d153c4a6174d
//!
//! Parsers for the hypervisor CLIs used by the detectors: `virsh list
//! --all`, `VBoxManage list runningvms`, `vmrun list`, `lxc`/`incus list
//! --format json`, `multipass list --format json` and `loginctl
//! list-users --no-legend`.

use serde::Deserialize;

/// Error parsing CLI output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("cannot parse {what} output: {message}")]
pub struct CliParseError {
    /// Which tool.
    pub what: &'static str,
    /// Detail.
    pub message: String,
}

/// One libvirt domain from `virsh list --all`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirshDomain {
    /// Name.
    pub name: String,
    /// State text (`running`, `paused`, `shut off`, ...).
    pub state: String,
}

impl VirshDomain {
    /// The domain holds a running or paused QEMU process.
    pub fn is_active(&self) -> bool {
        matches!(
            self.state.as_str(),
            "running" | "idle" | "blocked" | "paused" | "in shutdown" | "pmsuspended"
        )
    }
}

const TWO_WORD_STATES: [&str; 2] = ["shut off", "in shutdown"];

/// Parses the `virsh list --all` table.
pub fn parse_virsh_list(text: &str) -> Result<Vec<VirshDomain>, CliParseError> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    match lines.next() {
        Some(h) if h.starts_with("Id") && h.contains("Name") && h.contains("State") => {}
        _ => {
            return Err(CliParseError {
                what: "virsh list",
                message: "missing table header".into(),
            });
        }
    }
    let mut out = Vec::new();
    for line in lines.filter(|l| !l.starts_with("---")) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            return Err(CliParseError {
                what: "virsh list",
                message: format!("short row {line:?}"),
            });
        }
        let last_two = toks[toks.len() - 2..].join(" ");
        let (state, name_end) = if toks.len() >= 4 && TWO_WORD_STATES.contains(&last_two.as_str()) {
            (last_two, toks.len() - 2)
        } else {
            (toks[toks.len() - 1].to_owned(), toks.len() - 1)
        };
        out.push(VirshDomain {
            name: toks[1..name_end].join(" "),
            state,
        });
    }
    Ok(out)
}

/// One VM from `VBoxManage list runningvms` (`"name" {uuid}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VboxVm {
    /// Name.
    pub name: String,
    /// UUID.
    pub uuid: String,
}

/// Parses `VBoxManage list runningvms`.
pub fn parse_vbox_runningvms(text: &str) -> Result<Vec<VboxVm>, CliParseError> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let err = || CliParseError {
                what: "VBoxManage",
                message: format!("unexpected line {l:?}"),
            };
            let rest = l.strip_prefix('"').ok_or_else(err)?;
            let (name, tail) = rest.rsplit_once("\" {").ok_or_else(err)?;
            let uuid = tail.strip_suffix('}').ok_or_else(err)?;
            Ok(VboxVm {
                name: name.to_owned(),
                uuid: uuid.to_owned(),
            })
        })
        .collect()
}

/// Parses `vmrun list` into `.vmx` paths.
pub fn parse_vmrun_list(text: &str) -> Result<Vec<String>, CliParseError> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let header = lines.next().unwrap_or_default();
    let count: usize = header
        .strip_prefix("Total running VMs:")
        .and_then(|n| n.trim().parse().ok())
        .ok_or_else(|| CliParseError {
            what: "vmrun",
            message: format!("unexpected header {header:?}"),
        })?;
    let vms: Vec<String> = lines.map(str::to_owned).collect();
    if vms.len() != count {
        return Err(CliParseError {
            what: "vmrun",
            message: format!("{count} VMs announced, {} listed", vms.len()),
        });
    }
    Ok(vms)
}

#[derive(Debug, Deserialize)]
struct LxdInstance {
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    project: Option<String>,
}

/// An LXD/Incus VM (containers are excluded by the parser).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LxdVm {
    /// Instance name.
    pub name: String,
    /// `Running` or `Frozen`.
    pub status: String,
    /// Project (`default` when absent).
    pub project: String,
}

/// Parses `lxc list --all-projects --format json` (or `incus`) and keeps
/// running or frozen virtual machines only.
pub fn parse_lxd_list(text: &str) -> Result<Vec<LxdVm>, CliParseError> {
    let all: Vec<LxdInstance> = serde_json::from_str(text.trim()).map_err(|e| CliParseError {
        what: "lxc list",
        message: e.to_string(),
    })?;
    Ok(all
        .into_iter()
        .filter(|i| {
            i.kind == "virtual-machine" && matches!(i.status.as_str(), "Running" | "Frozen")
        })
        .map(|i| LxdVm {
            name: i.name,
            status: i.status,
            project: i.project.unwrap_or_else(|| "default".into()),
        })
        .collect())
}

#[derive(Debug, Deserialize)]
struct MultipassList {
    list: Vec<MultipassInstance>,
}

#[derive(Debug, Deserialize)]
struct MultipassInstance {
    name: String,
    state: String,
}

/// Parses `multipass list --format json` and keeps instances that hold a
/// VM process (everything except `Stopped`, `Suspended` and `Deleted`).
pub fn parse_multipass_list(text: &str) -> Result<Vec<(String, String)>, CliParseError> {
    let l: MultipassList = serde_json::from_str(text.trim()).map_err(|e| CliParseError {
        what: "multipass list",
        message: e.to_string(),
    })?;
    Ok(l.list
        .into_iter()
        .filter(|i| !matches!(i.state.as_str(), "Stopped" | "Suspended" | "Deleted"))
        .map(|i| (i.name, i.state))
        .collect())
}

/// Parses `loginctl list-users --no-legend` (`UID USER [LINGER STATE]`).
/// Header and footer lines are tolerated and ignored.
pub fn parse_loginctl_users(text: &str) -> Vec<(u32, String)> {
    let mut out: Vec<(u32, String)> = text
        .lines()
        .filter(|l| !l.trim_end().ends_with("listed."))
        .filter_map(|l| {
            let mut t = l.split_whitespace();
            let uid = t.next()?.parse().ok()?;
            let user = t.next()?.to_owned();
            Some((uid, user))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virsh() {
        let d =
            parse_virsh_list(include_str!("../../tests/fixtures/virsh-list-system.txt")).unwrap();
        let got: Vec<_> = d
            .iter()
            .map(|x| (x.name.as_str(), x.state.as_str(), x.is_active()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("win11", "running", true),
                ("vOPNsense", "running", true),
                ("build server", "paused", true),
                ("old-test", "shut off", false),
                ("going", "in shutdown", true),
            ]
        );
        assert!(
            parse_virsh_list(" Id   Name   State\n--------------------\n\n")
                .unwrap()
                .is_empty()
        );
        assert!(parse_virsh_list("error: failed to connect").is_err());
        assert!(parse_virsh_list(" Id Name State\n 1 x\n").is_err());
    }

    #[test]
    fn vbox() {
        let v = parse_vbox_runningvms(
            "\"Windows 10\" {7c1e2d3f-1111-4222-8333-444455556666}\n\"a\"b\" {x}\n",
        )
        .unwrap();
        assert_eq!(
            v[0],
            VboxVm {
                name: "Windows 10".into(),
                uuid: "7c1e2d3f-1111-4222-8333-444455556666".into()
            }
        );
        assert_eq!(v[1].name, "a\"b");
        assert!(parse_vbox_runningvms("").unwrap().is_empty());
        assert!(parse_vbox_runningvms("garbage").is_err());
        assert!(parse_vbox_runningvms("\"x\" {y").is_err());
        assert!(parse_vbox_runningvms("\"x\" y").is_err());
    }

    #[test]
    fn vmrun() {
        let v = parse_vmrun_list("Total running VMs: 1\n/home/alice/vmware/Win 11/Win 11.vmx\n")
            .unwrap();
        assert_eq!(v, vec!["/home/alice/vmware/Win 11/Win 11.vmx"]);
        assert!(
            parse_vmrun_list("Total running VMs: 0\n")
                .unwrap()
                .is_empty()
        );
        assert!(parse_vmrun_list("Total running VMs: 2\n/a.vmx\n").is_err());
        assert!(parse_vmrun_list("Error: something").is_err());
    }

    #[test]
    fn lxd() {
        let v = parse_lxd_list(include_str!("../../tests/fixtures/lxc-list.json")).unwrap();
        assert_eq!(
            v,
            vec![
                LxdVm {
                    name: "web1".into(),
                    status: "Running".into(),
                    project: "default".into()
                },
                LxdVm {
                    name: "ci-runner".into(),
                    status: "Frozen".into(),
                    project: "ci".into()
                },
            ]
        );
        assert!(parse_lxd_list("[]").unwrap().is_empty());
        assert!(parse_lxd_list("Error: not authorized").is_err());
    }

    #[test]
    fn multipass() {
        let v =
            parse_multipass_list(include_str!("../../tests/fixtures/multipass-list.json")).unwrap();
        assert_eq!(
            v,
            vec![
                ("primary".to_owned(), "Running".to_owned()),
                ("dev".to_owned(), "Starting".to_owned())
            ]
        );
        assert!(parse_multipass_list("{}").is_err());
    }

    #[test]
    fn loginctl() {
        assert_eq!(
            parse_loginctl_users("1000 alice no active\n1001 bob yes lingering\n"),
            vec![(1000, "alice".into()), (1001, "bob".into())]
        );
        assert_eq!(
            parse_loginctl_users(
                " UID USER  LINGER STATE\n1000 alice no active\n\n1 users listed.\n"
            ),
            vec![(1000, "alice".into())]
        );
        assert!(parse_loginctl_users("").is_empty());
    }
}
