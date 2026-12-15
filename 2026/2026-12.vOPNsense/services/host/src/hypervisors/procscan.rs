//! Requirements: VM-002, VM-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429c862b-6207-414e-b6d3-3299757dc92a
//!
//! Process scan of `/proc/*/{status,cmdline,fd}`: finds every running or
//! paused virtual machine monitor process (QEMU, VirtualBox, VMware,
//! Firecracker, cloud-hypervisor, crosvm, and any process holding a KVM VM
//! file descriptor) and attributes it to the hypervisor stack that started
//! it (libvirt system/session, LXD, Incus, Multipass) or to none (raw
//! QEMU). Paused VMs keep their process, so the scan covers them.
//! Containers have no VMM process and are never reported.
//!
//! The scan is only conclusive ([`ScanVisibility`]) when the controller
//! sees every process of the host: `/proc` is mounted without `hidepid` or
//! `subset=pid`, the controller runs in the initial PID namespace (one
//! `NSpid` field, PID 1 visible), and no process entry failed to read for a
//! reason other than the process having exited.
//!
//! Classification uses the executable name (`argv[0]`), the kernel `comm`
//! name (which survives a rewritten `argv[0]`) and, where readable, the
//! open file descriptors (`anon_inode:kvm-vm` marks a KVM VMM whatever its
//! name). Residual limitation: a renamed VMM whose descriptors are not
//! readable by the controller (another user's process without root) and
//! that is not a KVM user (e.g. VirtualBox with its own driver under a
//! different name) is not recognized.

use std::collections::BTreeMap;
use std::io;

use serde::{Deserialize, Serialize};

use crate::source::FileSource;
use crate::storage::MountEntry;

/// One process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcInfo {
    /// PID.
    pub pid: u32,
    /// Parent PID.
    pub ppid: u32,
    /// Real UID.
    pub uid: u32,
    /// `Name` from status (comm, truncated to 15 bytes).
    pub comm: String,
    /// Arguments.
    pub argv: Vec<String>,
    /// Holds a KVM VM descriptor (`anon_inode:kvm-vm`); `false` also when
    /// the descriptors are not readable.
    pub kvm_vm_fd: bool,
}

/// Parsed `/proc/<pid>/status` fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcStatus {
    /// `Name`.
    pub name: String,
    /// `PPid`.
    pub ppid: u32,
    /// Real UID.
    pub uid: u32,
    /// Real GID.
    pub gid: u32,
    /// Supplementary groups.
    pub groups: Vec<u32>,
    /// `NSpid` (one PID per nested PID namespace; `None` when absent).
    pub nspid: Option<Vec<u32>>,
}

/// Parses `/proc/<pid>/status`; `None` when `Name`, `PPid` or `Uid` is
/// missing.
pub fn parse_status_full(text: &str) -> Option<ProcStatus> {
    let mut name = None;
    let mut ppid = None;
    let mut uid = None;
    let mut st = ProcStatus::default();
    let nums = |v: &str| {
        v.split_whitespace()
            .filter_map(|n| n.parse().ok())
            .collect::<Vec<u32>>()
    };
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Name:") {
            name = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|u| u.parse().ok());
        } else if let Some(v) = line.strip_prefix("Gid:") {
            st.gid = v
                .split_whitespace()
                .next()
                .and_then(|u| u.parse().ok())
                .unwrap_or_default();
        } else if let Some(v) = line.strip_prefix("Groups:") {
            st.groups = nums(v);
        } else if let Some(v) = line.strip_prefix("NSpid:") {
            st.nspid = Some(nums(v));
        }
    }
    st.name = name?;
    st.ppid = ppid?;
    st.uid = uid?;
    Some(st)
}

/// Parses `Name`, `PPid` and the real `Uid` from `/proc/<pid>/status`.
pub fn parse_status(text: &str) -> Option<(String, u32, u32)> {
    parse_status_full(text).map(|s| (s.name, s.ppid, s.uid))
}

/// Splits a NUL-separated `cmdline`.
pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

/// The process exited between listing and reading (`ENOENT`, `ESRCH`).
pub fn is_vanished(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// Result of reading `/proc`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcListing {
    /// Readable processes.
    pub procs: Vec<ProcInfo>,
    /// Entries that could not be read for a reason other than the process
    /// having exited (each makes the scan inconclusive).
    pub read_errors: Vec<String>,
}

/// Target prefix of a KVM VM descriptor.
const KVM_VM_FD: &str = "anon_inode:kvm-vm";

/// Best effort: true when one of the process' descriptors is a KVM VM.
/// Unreadable descriptor tables (other users' processes without root) are
/// not errors.
fn holds_kvm_vm(files: &dyn FileSource, pid: u32) -> bool {
    let dir = format!("/proc/{pid}/fd");
    files
        .read_dir(&dir)
        .map(|fds| {
            fds.iter().any(|fd| {
                files
                    .read_link(&format!("{dir}/{fd}"))
                    .is_ok_and(|t| t.starts_with(KVM_VM_FD))
            })
        })
        .unwrap_or(false)
}

/// Reads every process. Processes that exit during the scan are skipped;
/// any other failure is recorded in [`ProcListing::read_errors`].
pub fn read_processes(files: &dyn FileSource) -> io::Result<ProcListing> {
    let mut out = ProcListing::default();
    for entry in files.read_dir("/proc")? {
        let Ok(pid) = entry.parse::<u32>() else {
            continue;
        };
        let status = match files.read_to_string(&format!("/proc/{pid}/status")) {
            Ok(s) => s,
            Err(e) if is_vanished(&e) => continue,
            Err(e) => {
                out.read_errors.push(format!("/proc/{pid}/status: {e}"));
                continue;
            }
        };
        let Some((comm, ppid, uid)) = parse_status(&status) else {
            out.read_errors
                .push(format!("/proc/{pid}/status: malformed"));
            continue;
        };
        let argv = match files.read_bytes(&format!("/proc/{pid}/cmdline")) {
            Ok(b) => parse_cmdline(&b),
            Err(e) if is_vanished(&e) => continue,
            Err(e) => {
                out.read_errors.push(format!("/proc/{pid}/cmdline: {e}"));
                Vec::new()
            }
        };
        // kernel threads (empty cmdline, children of kthreadd) hold no fds
        let kvm_vm_fd = !(argv.is_empty() && (pid == 2 || ppid == 2)) && holds_kvm_vm(files, pid);
        out.procs.push(ProcInfo {
            pid,
            ppid,
            uid,
            comm,
            argv,
            kvm_vm_fd,
        });
    }
    Ok(out)
}

/// `None` when the `/proc` mount shows all processes; otherwise the reason.
pub fn proc_visibility(mounts: &[MountEntry]) -> Option<String> {
    let proc_mount = mounts
        .iter()
        .rev()
        .find(|m| m.mount_point == "/proc" && m.fs_type == "proc");
    match proc_mount {
        None => Some("/proc is not mounted in this mount namespace".into()),
        Some(m) => {
            if m.super_option("subset") == Some("pid") {
                return Some("/proc is mounted with subset=pid".into());
            }
            match m.super_option("hidepid") {
                None | Some("0" | "off") => None,
                Some(v) => Some(format!(
                    "/proc is mounted with hidepid={v}: processes of other users are hidden, so VMs they run cannot be detected"
                )),
            }
        }
    }
}

/// `None` when the controller runs in the initial PID namespace and PID 1
/// is visible; otherwise the reason. A nested namespace (a container or a
/// systemd unit with `PrivatePIDs=yes`) shows only its own processes.
pub fn pid_namespace_visibility(files: &dyn FileSource) -> Option<String> {
    let me = match files.read_to_string("/proc/self/status") {
        Ok(t) => parse_status_full(&t),
        Err(e) => return Some(format!("/proc/self/status unreadable: {e}")),
    };
    match me.and_then(|s| s.nspid) {
        None => {
            return Some(
                "the PID namespace cannot be determined (no NSpid in /proc/self/status)".into(),
            );
        }
        Some(ns) if ns.len() == 1 => {}
        Some(ns) => {
            return Some(format!(
                "the controller runs in a nested PID namespace ({} levels): processes outside it are invisible",
                ns.len()
            ));
        }
    }
    match files.read_to_string("/proc/1/status") {
        Ok(_) => None,
        Err(e) => Some(format!("PID 1 is not visible ({e})")),
    }
}

/// Which stack started a VMM process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum VmmOwner {
    /// libvirt system instance (`qemu:///system`).
    LibvirtSystem,
    /// libvirt session instance (`qemu:///session`, GNOME Boxes).
    LibvirtSession,
    /// LXD VM.
    Lxd,
    /// Incus VM.
    Incus,
    /// Multipass instance.
    Multipass,
    /// VirtualBox VM.
    VirtualBox,
    /// VMware Workstation/Player VM.
    Vmware,
    /// QEMU started directly.
    RawQemu,
    /// Another KVM-based VMM (firecracker, cloud-hypervisor, crosvm).
    OtherVmm(String),
}

/// A VMM process found by the scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmProcess {
    /// PID.
    pub pid: u32,
    /// Owning UID.
    pub uid: u32,
    /// Attribution.
    pub owner: VmmOwner,
    /// VM name (from `-name`, `--comment`, the `.vmx` path, ...; else
    /// `pid <n>`).
    pub name: String,
    /// UUID when visible on the command line.
    pub uuid: Option<String>,
    /// Executable path.
    pub exe: String,
}

fn arg_after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    argv.iter()
        .position(|a| a == flag)
        .and_then(|i| argv.get(i + 1))
        .map(String::as_str)
}

/// Parses a QEMU `-name` value: `guest=NAME,debug-threads=on` or `NAME`
/// (`,,` escapes a comma).
fn qemu_name(value: &str) -> (String, bool) {
    const MARK: char = '\u{1}';
    let escaped = value.replace(",,", &MARK.to_string());
    let parts: Vec<String> = escaped.split(',').map(|p| p.replace(MARK, ",")).collect();
    if let Some(g) = parts.iter().find_map(|p| p.strip_prefix("guest=")) {
        return (g.to_owned(), true);
    }
    (parts.first().cloned().unwrap_or_default(), false)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Executable names of non-QEMU VMMs (`argv[0]` basename or `comm`).
const OTHER_VMMS: [&str; 4] = ["firecracker", "cloud-hypervisor", "crosvm", "lkvm"];

fn is_qemu_name(n: &str) -> bool {
    n.starts_with("qemu-system-") || n == "qemu-kvm"
}

/// Classifies VMM processes by `argv[0]`, `comm` and KVM descriptors.
pub fn classify(procs: &[ProcInfo]) -> Vec<VmProcess> {
    let comm_of: BTreeMap<u32, &str> = procs.iter().map(|p| (p.pid, p.comm.as_str())).collect();
    let mut out = Vec::new();
    for p in procs {
        if p.argv.is_empty() && !p.kvm_vm_fd && (p.pid == 2 || p.ppid == 2 || p.ppid == 0) {
            continue; // kernel thread
        }
        let exe = p.argv.first().cloned().unwrap_or_else(|| p.comm.clone());
        let base = basename(&exe);
        let comm = p.comm.as_str();
        let joined = p.argv.join(" ");
        let parent = comm_of.get(&p.ppid).copied().unwrap_or_default();
        let fallback = || format!("pid {}", p.pid);
        let either = |names: &[&str]| names.contains(&base) || names.contains(&comm);
        let is_qemu = is_qemu_name(base) || is_qemu_name(comm);
        let (owner, name, uuid) = if is_qemu {
            let (name, guest_syntax) = arg_after(&p.argv, "-name")
                .map(qemu_name)
                .unwrap_or_default();
            let uuid = arg_after(&p.argv, "-uuid").map(str::to_owned);
            let owner = if exe.contains("/snap/lxd/")
                || joined.contains("/var/snap/lxd/")
                || joined.contains("/var/lib/lxd/")
            {
                VmmOwner::Lxd
            } else if exe.contains("/incus/") || joined.contains("/var/lib/incus/") {
                VmmOwner::Incus
            } else if exe.contains("/snap/multipass/")
                || joined.contains("/multipassd/")
                || parent == "multipassd"
            {
                VmmOwner::Multipass
            } else if guest_syntax
                || matches!(parent, "libvirtd" | "virtqemud")
                || joined.contains("/libvirt/qemu/")
            {
                if joined.contains("/.config/libvirt/")
                    || joined.contains("/.cache/libvirt/")
                    || joined.contains("/run/user/")
                {
                    VmmOwner::LibvirtSession
                } else {
                    VmmOwner::LibvirtSystem
                }
            } else {
                VmmOwner::RawQemu
            };
            let name = if owner == VmmOwner::Multipass && name.is_empty() {
                joined
                    .split("/instances/")
                    .nth(1)
                    .and_then(|r| r.split('/').next())
                    .map(str::to_owned)
                    .unwrap_or_default()
            } else {
                name
            };
            (owner, name, uuid)
        } else if either(&["VBoxHeadless", "VirtualBoxVM", "VBoxSDL"])
            || (base == "VirtualBox" && p.argv.iter().any(|a| a == "--startvm"))
        {
            let startvm = arg_after(&p.argv, "--startvm").map(str::to_owned);
            let name = arg_after(&p.argv, "--comment")
                .map(str::to_owned)
                .or_else(|| startvm.clone())
                .unwrap_or_default();
            let uuid =
                startvm.filter(|s| s.len() == 36 && s.chars().filter(|c| *c == '-').count() == 4);
            (VmmOwner::VirtualBox, name, uuid)
        } else if either(&["vmware-vmx"]) {
            let vmx = p
                .argv
                .iter()
                .rev()
                .find(|a| a.ends_with(".vmx"))
                .cloned()
                .unwrap_or_default();
            (VmmOwner::Vmware, vmx, None)
        } else if let Some(n) = OTHER_VMMS.iter().find(|n| **n == base || **n == comm) {
            (VmmOwner::OtherVmm((*n).to_owned()), String::new(), None)
        } else if p.kvm_vm_fd {
            // unknown or renamed KVM VMM
            (
                VmmOwner::OtherVmm(format!("{comm} (KVM VM descriptor)")),
                String::new(),
                None,
            )
        } else {
            continue;
        };
        out.push(VmProcess {
            pid: p.pid,
            uid: p.uid,
            owner,
            name: if name.is_empty() { fallback() } else { name },
            uuid,
            exe,
        });
    }
    out
}

/// Parses `/etc/passwd` into UID → user name.
pub fn parse_passwd(text: &str) -> BTreeMap<u32, String> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.get(2)?.parse().ok()?, (*f.first()?).to_owned()))
        })
        .collect()
}

/// Parses `/etc/group` into group name → GID.
pub fn parse_group(text: &str) -> BTreeMap<String, u32> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some(((*f.first()?).to_owned(), f.get(2)?.parse().ok()?))
        })
        .collect()
}

/// Status of the calling process (`/proc/self/status`).
pub fn self_status(files: &dyn FileSource) -> Option<ProcStatus> {
    files
        .read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_status_full(&s))
}

/// Real UID of the calling process from `/proc/self/status`.
pub fn self_uid(files: &dyn FileSource) -> Option<u32> {
    self_status(files).map(|s| s.uid)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::source::FakeFiles;
    use crate::storage::parse_mountinfo;

    pub(crate) const OWN_UUID: &str = "6f1c2a9e-5d4b-4c3a-9b8e-7d6f5e4d3c2b";

    pub(crate) fn status(name: &str, ppid: u32, uid: u32) -> String {
        format!(
            "Name:\t{name}\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t1\nNgid:\t0\nPid:\t1\nPPid:\t{ppid}\nTracerPid:\t0\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\nFDSize:\t64\nGroups:\t{uid}\nNStgid:\t1\nNSpid:\t1\nNSpgid:\t1\nNSsid:\t1\n"
        )
    }

    /// `/proc/self/status` of the controller in the initial PID namespace.
    pub(crate) fn self_status_text(uid: u32, groups: &str) -> String {
        format!(
            "Name:\tvopnsensed\nPPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\nGroups:\t{groups}\nNStgid:\t4242\nNSpid:\t4242\n"
        )
    }

    /// Adds one process to a fake /proc.
    pub(crate) fn add_proc(
        f: FakeFiles,
        pid: u32,
        name: &str,
        ppid: u32,
        uid: u32,
        argv: &[&str],
    ) -> FakeFiles {
        let mut cmd = argv.join("\0");
        if !cmd.is_empty() {
            cmd.push('\0');
        }
        f.file(&format!("/proc/{pid}/status"), status(name, ppid, uid))
            .file(&format!("/proc/{pid}/cmdline"), cmd)
    }

    /// A busy desktop host: libvirt system VM win11, the vOPNsense VM,
    /// a GNOME Boxes session VM, a raw QEMU, an LXD VM, a Multipass
    /// instance, VirtualBox and VMware VMs, a Firecracker microVM, a
    /// container shim, qemu-user emulation and kernel threads.
    pub(crate) fn busy_proc(f: FakeFiles) -> FakeFiles {
        let f = f
            .file("/proc/self/status", self_status_text(1000, "4 24 27 30 46 100 998 1000"))
            .file("/etc/group", "root:x:0:\nadm:x:4:syslog,alice\nlxd:x:998:\nincus-admin:x:997:\nalice:x:1000:\n")
            .file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\nlibvirt-qemu:x:64055:994:Libvirt Qemu,,,:/var/lib/libvirt:/usr/sbin/nologin\nlxd:x:999:100::/var/snap/lxd/common/lxd:/bin/false\nbroken\n")
            .file("/proc/2/status", status("kthreadd", 0, 0))
            .file("/proc/2/cmdline", "")
            .file("/proc/uptime", "1.0 1.0\n");
        let f = add_proc(f, 1, "systemd", 0, 0, &["/sbin/init", "splash"]);
        let f = add_proc(
            f,
            1200,
            "virtqemud",
            1,
            0,
            &["/usr/sbin/virtqemud", "--timeout", "120"],
        );
        let f = add_proc(
            f,
            2101,
            "qemu-system-x86",
            1200,
            64055,
            &[
                "/usr/bin/qemu-system-x86_64",
                "-name",
                "guest=win11,debug-threads=on",
                "-S",
                "-object",
                r#"{"qom-type":"secret","id":"masterKey0","format":"raw","file":"/var/lib/libvirt/qemu/domain-3-win11/master-key.aes"}"#,
                "-machine",
                "pc-q35-10.2,usb=off,vmport=off,dump-guest-core=off,memory-backend=pc.ram,hpet=off,acpi=on",
                "-accel",
                "kvm",
                "-cpu",
                "host,migratable=on",
                "-m",
                "size=8388608k",
                "-uuid",
                "1b2c3d4e-0000-4000-8000-000000000001",
                "-no-user-config",
                "-nodefaults",
            ],
        );
        let f = add_proc(
            f,
            2102,
            "qemu-system-x86",
            1200,
            64055,
            &[
                "/usr/bin/qemu-system-x86_64",
                "-name",
                "guest=vOPNsense,debug-threads=on",
                "-uuid",
                OWN_UUID,
                "-accel",
                "kvm",
            ],
        );
        let f = add_proc(
            f,
            3000,
            "virtqemud",
            1,
            1000,
            &["/usr/sbin/virtqemud", "--timeout=120"],
        );
        let f = add_proc(
            f,
            3001,
            "qemu-system-x86",
            3000,
            1000,
            &[
                "/usr/bin/qemu-system-x86_64",
                "-name",
                "guest=fedora,debug-threads=on",
                "-S",
                "-object",
                r#"{"qom-type":"secret","id":"masterKey0","format":"raw","file":"/home/alice/.config/libvirt/qemu/lib/domain-1-fedora/master-key.aes"}"#,
            ],
        );
        let f = add_proc(
            f,
            4000,
            "qemu-system-x86",
            1,
            1001,
            &[
                "qemu-system-x86_64",
                "-enable-kvm",
                "-m",
                "4096",
                "-drive",
                "file=/home/bob/test.qcow2",
                "-name",
                "test,,vm",
            ],
        );
        let f = add_proc(
            f,
            5000,
            "qemu-system-x86",
            1,
            999,
            &[
                "/snap/lxd/36580/bin/qemu-system-x86_64",
                "-S",
                "-name",
                "web1",
                "-uuid",
                "0a1b2c3d-4e5f-4061-8728-394a5b6c7d8e",
                "-daemonize",
                "-cpu",
                "host,hv_passthrough",
                "-nographic",
                "-readconfig",
                "/var/snap/lxd/common/lxd/logs/web1/qemu.conf",
                "-pidfile",
                "/var/snap/lxd/common/lxd/logs/web1/qemu.pid",
                "-runas",
                "lxd",
            ],
        );
        let f = add_proc(
            f,
            4100,
            "qemu-system-x86",
            1,
            1001,
            &["my-renamed-vm", "-enable-kvm", "-m", "2048"],
        );
        let f = add_proc(
            f,
            4200,
            "vmm-custom",
            1,
            0,
            &["/opt/vmm/bin/vmm-custom", "--vm", "x"],
        )
        .link("/proc/4200/fd/0", "/dev/null")
        .link("/proc/4200/fd/11", "/dev/kvm")
        .link("/proc/4200/fd/12", "anon_inode:kvm-vm");
        // libvirt's daemon holds /dev/kvm while probing: not a VM descriptor
        let f = f
            .link("/proc/1200/fd/9", "/dev/kvm")
            .error("/proc/3000/fd", io::ErrorKind::PermissionDenied);
        let f = add_proc(
            f,
            4900,
            "lxd",
            1,
            0,
            &[
                "lxd",
                "--logfile",
                "/var/snap/lxd/common/lxd/logs/lxd.log",
                "--group",
                "lxd",
            ],
        );
        let f = add_proc(
            f,
            5100,
            "qemu-system-x86",
            1,
            999,
            &[
                "/snap/lxd/36580/bin/qemu-system-x86_64",
                "-S",
                "-name",
                "ci_ci-runner",
                "-uuid",
                "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f",
                "-daemonize",
                "-readconfig",
                "/var/snap/lxd/common/lxd/logs/ci_ci-runner/qemu.conf",
                "-runas",
                "lxd",
            ],
        );
        let f = add_proc(
            f,
            5900,
            "VBoxSVC",
            1,
            1000,
            &["/usr/lib/virtualbox/VBoxSVC", "--auto-shutdown"],
        );
        let f = add_proc(
            f,
            5500,
            "multipassd",
            1,
            0,
            &[
                "/snap/multipass/14535/bin/multipassd",
                "--verbosity",
                "debug",
            ],
        );
        let f = add_proc(
            f,
            5501,
            "qemu-system-x86",
            5500,
            0,
            &[
                "/snap/multipass/14535/usr/bin/qemu-system-x86_64",
                "--enable-kvm",
                "-device",
                "virtio-scsi-pci,id=scsi0",
                "-drive",
                "file=/var/snap/multipass/common/data/multipassd/vault/instances/primary/ubuntu-24.04-server-cloudimg-amd64.img,if=none,format=qcow2,discard=unmap,id=hda",
                "-nographic",
            ],
        );
        let f = add_proc(
            f,
            6000,
            "VBoxHeadless",
            1,
            1000,
            &[
                "/usr/lib/virtualbox/VBoxHeadless",
                "--comment",
                "win10",
                "--startvm",
                "7c1e2d3f-1111-4222-8333-444455556666",
                "--vrde",
                "config",
            ],
        );
        let f = add_proc(
            f,
            6100,
            "vmware-vmx",
            1,
            1000,
            &[
                "/usr/lib/vmware/bin/vmware-vmx",
                "-s",
                "vmx.stdio.keep=TRUE",
                "-#",
                "product=1;name=VMware Workstation;version=17.6.1;buildnumber=24319023;licensename=VMware Workstation;licenseversion=17.0;",
                "-@",
                "duplex=3;msgs=ui",
                "/home/alice/vmware/Win 11/Win 11.vmx",
            ],
        );
        let f = add_proc(
            f,
            6200,
            "firecracker",
            1,
            1001,
            &["/usr/local/bin/firecracker", "--api-sock", "/tmp/fc.sock"],
        );
        let f = add_proc(
            f,
            7000,
            "containerd-shim",
            1,
            0,
            &[
                "/usr/bin/containerd-shim-runc-v2",
                "-namespace",
                "moby",
                "-id",
                "abc",
            ],
        );
        let f = add_proc(
            f,
            7001,
            "qemu-aarch64-st",
            7000,
            0,
            &["/usr/bin/qemu-aarch64-static", "/bin/sh"],
        );
        // processes that exit during the scan: status gone, or cmdline gone
        f.file("/proc/7100/cmdline", "x\0")
            .file("/proc/7300/status", status("ghost", 1, 0))
            .file("/proc/7400/status", status("kworker/0:1", 2, 0))
            .file("/proc/7400/cmdline", "")
    }

    #[test]
    fn status_and_cmdline() {
        assert_eq!(
            parse_status(&status("x", 7, 1000)),
            Some(("x".into(), 7, 1000))
        );
        assert_eq!(parse_status("Name:\tx\n"), None);
        assert_eq!(parse_cmdline(b"a\0b c\0\0"), vec!["a", "b c"]);
        assert!(parse_cmdline(b"").is_empty());
    }

    #[test]
    fn classifies_busy_host() {
        let listing = read_processes(&busy_proc(FakeFiles::new())).unwrap();
        assert!(listing.read_errors.is_empty(), "{:?}", listing.read_errors);
        let procs = listing.procs;
        assert!(procs.iter().find(|p| p.pid == 4200).unwrap().kvm_vm_fd);
        assert!(
            !procs.iter().find(|p| p.pid == 1200).unwrap().kvm_vm_fd,
            "/dev/kvm alone is not a VM"
        );
        assert!(
            !procs.iter().any(|p| p.pid == 7100 || p.pid == 7300),
            "vanished processes are skipped"
        );
        let vms = classify(&procs);
        let got: Vec<(u32, VmmOwner, &str)> = vms
            .iter()
            .map(|v| (v.pid, v.owner.clone(), v.name.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (2101, VmmOwner::LibvirtSystem, "win11"),
                (2102, VmmOwner::LibvirtSystem, "vOPNsense"),
                (3001, VmmOwner::LibvirtSession, "fedora"),
                (4000, VmmOwner::RawQemu, "test,vm"),
                (4100, VmmOwner::RawQemu, "pid 4100"),
                (
                    4200,
                    VmmOwner::OtherVmm("vmm-custom (KVM VM descriptor)".into()),
                    "pid 4200"
                ),
                (5000, VmmOwner::Lxd, "web1"),
                (5100, VmmOwner::Lxd, "ci_ci-runner"),
                (5501, VmmOwner::Multipass, "primary"),
                (6000, VmmOwner::VirtualBox, "win10"),
                (
                    6100,
                    VmmOwner::Vmware,
                    "/home/alice/vmware/Win 11/Win 11.vmx"
                ),
                (6200, VmmOwner::OtherVmm("firecracker".into()), "pid 6200"),
            ]
        );
        assert_eq!(vms[1].uuid.as_deref(), Some(OWN_UUID));
        assert_eq!(
            vms[9].uuid.as_deref(),
            Some("7c1e2d3f-1111-4222-8333-444455556666")
        );
        assert!(read_processes(&FakeFiles::new()).is_err());
    }

    #[test]
    fn classification_edge_cases() {
        let p = |pid, comm: &str, ppid, argv: &[&str]| ProcInfo {
            pid,
            ppid,
            uid: 0,
            comm: comm.into(),
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            kvm_vm_fd: false,
        };
        let procs = vec![
            p(1, "libvirtd", 0, &["/usr/sbin/libvirtd"]),
            p(2, "qemu-kvm", 1, &["/usr/libexec/qemu-kvm", "-m", "1"]),
            p(
                3,
                "qemu-system-x86",
                0,
                &["/opt/incus/bin/qemu-system-x86_64", "-name", "c1"],
            ),
            p(
                4,
                "VirtualBox",
                0,
                &["/usr/lib/virtualbox/VirtualBox", "--startvm", "plain-name"],
            ),
            p(5, "VirtualBox", 0, &["/usr/lib/virtualbox/VirtualBox"]),
            p(6, "qemu-system-x86", 0, &["qemu-system-x86_64", "-name"]),
            p(7, "vmware-vmx", 0, &["/usr/lib/vmware/bin/vmware-vmx"]),
            // renamed argv[0]; comm keeps the executable name
            p(8, "VBoxHeadless", 1, &["win-guest", "--startvm", "w"]),
            p(9, "vmware-vmx", 1, &["vmx-renamed"]),
            p(10, "cloud-hypervis", 1, &["ch"]),
            p(11, "firecracker", 1, &["fc-renamed"]),
            // unreadable cmdline: comm still classifies it
            p(12, "qemu-system-x86", 1, &[]),
            // kernel threads are skipped even with a VMM-like comm
            p(13, "qemu-system-x86", 2, &[]),
            p(14, "kvm-nx-lpage-re", 2, &[]),
        ];
        let v = classify(&procs);
        // pid 10: comm truncated to 15 bytes and renamed argv[0] without a
        // readable KVM descriptor: the documented residual limitation
        let pids: Vec<u32> = v.iter().map(|x| x.pid).collect();
        assert_eq!(pids, vec![2, 3, 4, 6, 7, 8, 9, 11, 12]);
        assert_eq!(
            (v[5].owner.clone(), v[5].name.as_str()),
            (VmmOwner::VirtualBox, "w")
        );
        assert_eq!(v[6].owner, VmmOwner::Vmware);
        assert_eq!(v[7].owner, VmmOwner::OtherVmm("firecracker".into()));
        // parent pid 1 is libvirtd in this table
        assert_eq!(
            (v[8].owner.clone(), v[8].exe.as_str()),
            (VmmOwner::LibvirtSystem, "qemu-system-x86")
        );
        assert_eq!(
            (v[0].owner.clone(), v[0].name.as_str()),
            (VmmOwner::LibvirtSystem, "pid 2")
        );
        assert_eq!(v[1].owner, VmmOwner::Incus);
        assert_eq!(
            (v[2].name.as_str(), v[2].uuid.as_ref()),
            ("plain-name", None)
        );
        assert_eq!(
            (v[3].owner.clone(), v[3].name.as_str()),
            (VmmOwner::RawQemu, "pid 6")
        );
        assert_eq!(v[4].name, "pid 7");
        assert_eq!(qemu_name("a,,b,debug-threads=on"), ("a,b".into(), false));
        assert_eq!(qemu_name("guest=x,,y,process=z"), ("x,y".into(), true));
    }

    #[test]
    fn visibility() {
        let normal = parse_mountinfo("53 48 0:25 / /proc rw,nosuid - proc proc rw\n").unwrap();
        assert_eq!(proc_visibility(&normal), None);
        let off = parse_mountinfo("53 48 0:25 / /proc rw - proc proc rw,hidepid=off\n").unwrap();
        assert_eq!(proc_visibility(&off), None);
        let hidden =
            parse_mountinfo("53 48 0:25 / /proc rw - proc proc rw,hidepid=invisible,gid=4\n")
                .unwrap();
        assert!(
            proc_visibility(&hidden)
                .unwrap()
                .contains("hidepid=invisible")
        );
        assert!(proc_visibility(&[]).unwrap().contains("not mounted"));
        let subset = parse_mountinfo("53 48 0:25 / /proc rw - proc proc rw,subset=pid\n").unwrap();
        assert!(proc_visibility(&subset).unwrap().contains("subset=pid"));
    }

    #[test]
    fn pid_namespace() {
        let root = FakeFiles::new()
            .file("/proc/self/status", self_status_text(998, "998"))
            .file("/proc/1/status", status("systemd", 0, 0));
        assert_eq!(pid_namespace_visibility(&root), None);
        // PrivatePIDs=yes / container: two NSpid fields
        let nested = root.clone().file(
            "/proc/self/status",
            "Name:\tx\nPPid:\t0\nUid:\t998\t998\t998\t998\nNSpid:\t81234\t1\n",
        );
        assert!(
            pid_namespace_visibility(&nested)
                .unwrap()
                .contains("nested PID namespace (2 levels)")
        );
        let no_ns = root.clone().file(
            "/proc/self/status",
            "Name:\tx\nPPid:\t0\nUid:\t998\t998\t998\t998\n",
        );
        assert!(
            pid_namespace_visibility(&no_ns)
                .unwrap()
                .contains("cannot be determined")
        );
        let no_pid1 = FakeFiles::new().file("/proc/self/status", self_status_text(998, ""));
        assert!(
            pid_namespace_visibility(&no_pid1)
                .unwrap()
                .contains("PID 1 is not visible")
        );
        assert!(
            pid_namespace_visibility(&FakeFiles::new())
                .unwrap()
                .contains("unreadable")
        );
    }

    #[test]
    fn read_errors_are_reported() {
        let f = add_proc(FakeFiles::new(), 1, "systemd", 0, 0, &["/sbin/init"])
            .file("/proc/100/status", status("qemu-system-x86", 1, 1001))
            .error("/proc/100/cmdline", io::ErrorKind::PermissionDenied)
            .file("/proc/200/cmdline", "x\0")
            .error("/proc/200/status", io::ErrorKind::PermissionDenied)
            .file("/proc/300/status", "Name:\tbroken\n");
        let l = read_processes(&f).unwrap();
        assert_eq!(l.read_errors.len(), 3, "{:?}", l.read_errors);
        assert!(l.read_errors[0].starts_with("/proc/100/cmdline"));
        assert!(l.read_errors[2].contains("malformed"));
        // the process with the unreadable cmdline is still classified by comm
        let v = classify(&l.procs);
        assert_eq!((v.len(), v[0].pid), (1, 100));
        assert!(is_vanished(&io::Error::from_raw_os_error(libc::ESRCH)));
        assert!(is_vanished(&io::Error::from(io::ErrorKind::NotFound)));
        assert!(!is_vanished(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }

    #[test]
    fn passwd_and_self() {
        let f = busy_proc(FakeFiles::new());
        let users = parse_passwd(&f.read_to_string("/etc/passwd").unwrap());
        assert_eq!(users[&64055], "libvirt-qemu");
        assert_eq!(users.len(), 5);
        assert_eq!(self_uid(&f), Some(1000));
        assert_eq!(self_uid(&FakeFiles::new()), None);
        let me = self_status(&f).unwrap();
        assert_eq!(
            (me.gid, me.groups.len(), me.nspid.clone()),
            (1000, 8, Some(vec![4242]))
        );
        let groups = parse_group(&f.read_to_string("/etc/group").unwrap());
        assert_eq!((groups["lxd"], groups.len()), (998, 5));
        assert!(parse_group("x\n").is_empty());
    }
}
