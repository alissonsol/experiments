//! Requirements: NET-004, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425d7a90-0ced-486b-b0f5-4a8a11639f57
//!
//! Real kernel interfaces for tests that run without root: the test binary
//! re-executes one of its own tests inside a fresh unprivileged user,
//! network and mount namespace (`unshare -Urnm`, util-linux), where it is
//! root over a private network stack that has nothing but its own
//! loopback. There a [`VethLab`] builds a veth pair (`vop0` ↔ `vop1`,
//! optionally with 802.1Q sub-interfaces on the far end) and a sysfs view
//! of that namespace, and [`Responder`]s act as tiny DHCPv4/DHCPv6 servers
//! on the far end through ordinary kernel UDP sockets (so the kernel adds
//! the VLAN tags and resolves the client's link-local address with
//! Neighbor Discovery, as a real server's stack does).
//!
//! The host's interfaces are never touched: every `ip` command runs in the
//! child's own network namespace, which disappears with the child.

use nix::sys::socket::{
    AddressFamily, SockFlag, SockType, SockaddrIn, SockaddrIn6, bind, setsockopt, socket, sockopt,
};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use vop_domain::network::MacAddr;

/// Environment variable naming the test a namespaced child runs.
pub const CHILD_ENV: &str = "VOP_ITEST_NETNS_CHILD";
/// Set to `1` to fail (instead of skip) when user namespaces are disabled.
pub const REQUIRE_ENV: &str = "VOP_ITEST_REQUIRE_NETNS";

/// The probing end of the veth pair.
pub const PROBE_NIC: &str = "vop0";
/// The far end of the veth pair (the "other DHCP server" side).
pub const PEER_NIC: &str = "vop1";

/// Directories searched after `PATH`: `ip` lives in `/usr/sbin`, which a
/// minimal test environment (Bazel's strict action environment) leaves out.
const SYSTEM_DIRS: [&str; 4] = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"];

/// The absolute path of `program` on `PATH` or in [`SYSTEM_DIRS`].
pub fn which(program: &str) -> Option<std::path::PathBuf> {
    if program.contains('/') {
        let p = std::path::PathBuf::from(program);
        return p.is_file().then_some(p);
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(SYSTEM_DIRS.iter().map(std::path::PathBuf::from))
        .map(|d| d.join(program))
        .find(|p| p.is_file())
}

fn tool_path(program: &str) -> std::path::PathBuf {
    which(program).unwrap_or_else(|| std::path::PathBuf::from(program))
}

/// Whether this process is the namespaced child that runs `test`.
pub fn is_child(test: &str) -> bool {
    std::env::var(CHILD_ENV).is_ok_and(|v| v == test)
}

/// Why an unprivileged user+network+mount namespace cannot be created on
/// this host (`None`: it can).
pub fn unavailable() -> Option<String> {
    for tool in ["unshare", "ip", "mount", "true"] {
        if which(tool).is_none() {
            return Some(format!(
                "{tool} not found (util-linux and iproute2 are needed for the namespace tests)"
            ));
        }
    }
    match Command::new(tool_path("unshare"))
        .args(["-Urnm", "--"])
        .arg(tool_path("true"))
        .output()
    {
        Ok(o) if o.status.success() => None,
        Ok(o) => Some(format!(
            "unshare -Urnm failed ({}): {}; unprivileged user namespaces are disabled \
             (kernel.unprivileged_userns_clone, user.max_user_namespaces or an AppArmor \
             userns restriction)",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Some(format!("cannot run unshare (util-linux): {e}")),
    }
}

/// How long a namespaced child may run before it is killed (the tests
/// themselves take a few seconds; a hung child must not block the run).
pub const CHILD_DEADLINE: Duration = Duration::from_secs(120);

/// Runs the test `test` of the current test binary in a new namespace and
/// returns its output (killed and reported after [`CHILD_DEADLINE`]).
pub fn run_in_namespace(test: &str) -> Result<Output, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current test binary: {e}"))?;
    let mut cmd = Command::new(tool_path("unshare"));
    cmd.arg("-Urnm")
        .arg("--")
        .arg(exe)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, test);
    run_with_deadline(cmd, CHILD_DEADLINE)
}

/// Collects a child's pipe on its own thread (so neither pipe can fill up
/// and stall the child while the other is read).
fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    })
}

/// Runs `cmd` with captured output; kills it (by its PID) when it is still
/// running after `deadline` and fails with whatever it printed.
pub fn run_with_deadline(mut cmd: Command, deadline: Duration) -> Result<Output, String> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if start.elapsed() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program}: {e}"));
            }
        }
    };
    let stdout = out.join().unwrap_or_default();
    let stderr = err.join().unwrap_or_default();
    match status {
        Some(status) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        None => Err(format!(
            "{program} (pid {}) did not finish within {deadline:?} and was killed:\n--- stdout\n{}\n--- stderr\n{}",
            child.id(),
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        )),
    }
}

/// Reports a skipped namespaced test on the process's real stderr: the
/// test harness captures `eprintln!` of passing tests, which would hide the
/// skip from the `cargo test` output and its log.
fn report_skip(out: &mut dyn Write, test: &str, why: &str) {
    let _ = writeln!(out, "SKIPPED (NET-004 namespace test) {test}: {why}");
}

/// Parent side of a namespaced test: runs `test` in a new namespace and
/// panics with the child's output when it fails. Returns `false` (after
/// reporting why on stderr, outside the harness's output capture) when the
/// host has no unprivileged user namespaces, unless [`REQUIRE_ENV`] is `1`.
pub fn run_child_or_skip(test: &str) -> bool {
    if let Some(why) = unavailable() {
        assert!(
            std::env::var(REQUIRE_ENV).as_deref() != Ok("1"),
            "{REQUIRE_ENV}=1 but {why}"
        );
        report_skip(&mut std::io::stderr().lock(), test, &why);
        return false;
    }
    let out = match run_in_namespace(test) {
        Ok(o) => o,
        Err(e) => panic!("{test}: {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "{test} failed in its namespace ({}):\n--- stdout\n{stdout}\n--- stderr\n{stderr}",
        out.status
    );
    // The child must really have run the test (and not filtered it out).
    assert!(
        stdout.contains("1 passed"),
        "{test} did not run in its namespace:\n{stdout}\n{stderr}"
    );
    true
}

/// Runs a fixed command and fails with its stderr.
pub fn sh(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(tool_path(program))
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {}: {} {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// One segment of the far end: the device (`vop1` or `vop1.<vid>`) with
/// its DHCP server addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// VLAN ID (`None`: untagged, on `vop1` itself).
    pub vlan: Option<u16>,
    /// Device name.
    pub dev: String,
    /// IPv4 address of the server (/24).
    pub v4: Ipv4Addr,
    /// Link-local IPv6 address of the server.
    pub v6: Ipv6Addr,
}

/// The veth pair inside the namespace.
#[derive(Debug, Clone)]
pub struct VethLab {
    /// Segments of the far end.
    pub segments: Vec<Segment>,
    /// MAC address of the far end (also of its VLAN sub-interfaces).
    pub peer_mac: MacAddr,
    /// MAC address of the probing end.
    pub probe_mac: MacAddr,
}

fn read_mac(dev: &str) -> Result<MacAddr, String> {
    let p = format!("/sys/class/net/{dev}/address");
    std::fs::read_to_string(&p)
        .map_err(|e| format!("{p}: {e}"))?
        .trim()
        .parse()
        .map_err(|e| format!("{p}: {e}"))
}

impl VethLab {
    /// Builds the lab: sysfs of this namespace on `/sys`, loopback up,
    /// `vop0` (IPv6 disabled, so the kernel never answers for the probe's
    /// link-local address: only the prober can) ↔ `vop1` (untagged
    /// `192.0.2.1/24`, `fe80::1`) and one `vop1.<vid>` per entry of
    /// `vlans` (`198.51.<vid>.1/24`, `fe80::<vid>`). Must run in the
    /// namespaced child.
    pub fn setup(vlans: &[u16]) -> Result<Self, String> {
        if !nix::unistd::geteuid().is_root() {
            return Err("VethLab::setup must run inside the user namespace".into());
        }
        // sysfs shows the network devices of the namespace that mounted it.
        sh("mount", &["-t", "sysfs", "sysfs", "/sys"])?;
        sh("ip", &["link", "set", "lo", "up"])?;
        sh(
            "ip",
            &[
                "link", "add", PROBE_NIC, "type", "veth", "peer", "name", PEER_NIC,
            ],
        )?;
        std::fs::write(
            format!("/proc/sys/net/ipv6/conf/{PROBE_NIC}/disable_ipv6"),
            "1",
        )
        .map_err(|e| format!("disable IPv6 on {PROBE_NIC}: {e}"))?;
        let mut segments = vec![Segment {
            vlan: None,
            dev: PEER_NIC.to_owned(),
            v4: Ipv4Addr::new(192, 0, 2, 1),
            v6: "fe80::1".parse().map_err(|_| "fe80::1")?,
        }];
        for &vid in vlans {
            let third = u8::try_from(vid % 250).map_err(|_| "vid")?;
            segments.push(Segment {
                vlan: Some(vid),
                dev: format!("{PEER_NIC}.{vid}"),
                v4: Ipv4Addr::new(198, 51, third, 1),
                v6: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, vid),
            });
        }
        for s in &segments {
            if let Some(vid) = s.vlan {
                let id = vid.to_string();
                sh(
                    "ip",
                    &[
                        "link", "add", "link", PEER_NIC, "name", &s.dev, "type", "vlan", "id", &id,
                    ],
                )?;
            }
            // Only the static link-local address below (no DAD, no
            // generated address), so the server's source address is known
            // and usable at once.
            sh("ip", &["link", "set", &s.dev, "addrgenmode", "none"])?;
            sh(
                "ip",
                &["addr", "add", &format!("{}/24", s.v4), "dev", &s.dev],
            )?;
            sh(
                "ip",
                &[
                    "addr",
                    "add",
                    &format!("{}/64", s.v6),
                    "dev",
                    &s.dev,
                    "nodad",
                ],
            )?;
        }
        sh("ip", &["link", "set", PROBE_NIC, "up"])?;
        for s in &segments {
            sh("ip", &["link", "set", &s.dev, "up"])?;
        }
        Ok(VethLab {
            segments,
            peer_mac: read_mac(PEER_NIC)?,
            probe_mac: read_mac(PROBE_NIC)?,
        })
    }

    /// The segment of `vlan`.
    pub fn segment(&self, vlan: Option<u16>) -> Option<&Segment> {
        self.segments.iter().find(|s| s.vlan == vlan)
    }
}

/// Moves the child into a private root file system: a tmpfs owned by the
/// namespace's root with the real `/proc`, `/sys` (this namespace's view)
/// and `/dev` bound in and an empty sticky `/tmp`. The privileged helper
/// refuses state directories with an ancestor owned by anyone but root or
/// itself, and in a user namespace the host's `/` belongs to the overflow
/// uid. Run it after the last external command ([`VethLab::setup`]): the
/// host's programs are not visible afterwards.
pub fn private_root() -> Result<(), String> {
    const NEW_ROOT: &str = "/tmp";
    sh(
        "mount",
        &["-t", "tmpfs", "-o", "mode=0755", "vop-itest-root", NEW_ROOT],
    )?;
    for (dir, mode) in [
        ("proc", 0o555),
        ("sys", 0o555),
        ("dev", 0o755),
        ("tmp", 0o1777),
    ] {
        let p = format!("{NEW_ROOT}/{dir}");
        std::fs::create_dir(&p).map_err(|e| format!("{p}: {e}"))?;
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(mode))
            .map_err(|e| format!("{p}: {e}"))?;
        if dir != "tmp" {
            sh("mount", &["--rbind", &format!("/{dir}"), &p])?;
        }
    }
    nix::unistd::chroot(NEW_ROOT).map_err(|e| format!("chroot {NEW_ROOT}: {e}"))?;
    std::env::set_current_dir("/").map_err(|e| format!("chdir /: {e}"))?;
    Ok(())
}

/// A DHCP server stand-in bound to one device; stops when dropped.
#[derive(Debug)]
pub struct Responder {
    stop: Arc<AtomicBool>,
    seen: Arc<AtomicUsize>,
    handle: Option<JoinHandle<()>>,
}

fn device_socket(family: AddressFamily, dev: &str) -> Result<OwnedFd, String> {
    let fd = socket(family, SockType::Datagram, SockFlag::SOCK_CLOEXEC, None)
        .map_err(|e| format!("socket: {e}"))?;
    setsockopt(&fd, sockopt::ReuseAddr, &true).map_err(|e| format!("SO_REUSEADDR: {e}"))?;
    setsockopt(&fd, sockopt::BindToDevice, &OsString::from(dev))
        .map_err(|e| format!("SO_BINDTODEVICE {dev}: {e}"))?;
    Ok(fd)
}

/// `ff02::1:2` (All_DHCP_Relay_Agents_and_Servers).
const ALL_DHCP6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

impl Responder {
    /// A DHCPv4 server on `dev` (`0.0.0.0:67`) that answers every
    /// DHCPDISCOVER with a broadcast DHCPOFFER of `offer` from `server`
    /// (server identifier option 54).
    pub fn dhcp4(dev: &str, server: Ipv4Addr, offer: Ipv4Addr) -> Result<Self, String> {
        let fd = device_socket(AddressFamily::Inet, dev)?;
        setsockopt(&fd, sockopt::Broadcast, &true).map_err(|e| format!("SO_BROADCAST: {e}"))?;
        bind(fd.as_raw_fd(), &SockaddrIn::new(0, 0, 0, 0, 67))
            .map_err(|e| format!("bind 0.0.0.0:67 on {dev}: {e}"))?;
        let sock = UdpSocket::from(fd);
        Self::spawn(sock, move |sock, req, _from| {
            let reply = offer4(req, server, offer)?;
            sock.send_to(&reply, (Ipv4Addr::BROADCAST, 68)).ok()
        })
    }

    /// A DHCPv6 server on `dev` (`[::]:547`, member of `ff02::1:2`) that
    /// answers every Solicit with an ADVERTISE (server DUID-LL of
    /// `server_mac`) sent to the client's link-local address, which the
    /// kernel resolves with Neighbor Discovery first.
    pub fn dhcp6(dev: &str, server_mac: MacAddr) -> Result<Self, String> {
        let ifindex =
            nix::net::if_::if_nametoindex(dev).map_err(|e| format!("ifindex {dev}: {e}"))?;
        let fd = device_socket(AddressFamily::Inet6, dev)?;
        bind(
            fd.as_raw_fd(),
            &SockaddrIn6::from(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 547, 0, 0)),
        )
        .map_err(|e| format!("bind [::]:547 on {dev}: {e}"))?;
        let sock = UdpSocket::from(fd);
        sock.join_multicast_v6(&ALL_DHCP6, ifindex)
            .map_err(|e| format!("join ff02::1:2 on {dev}: {e}"))?;
        Self::spawn(sock, move |sock, req, from| {
            let reply = advertise6(req, server_mac)?;
            let SocketAddr::V6(from) = from else {
                return None;
            };
            let to = SocketAddrV6::new(*from.ip(), 546, 0, ifindex);
            sock.send_to(&reply, to).ok()
        })
    }

    fn spawn(
        sock: UdpSocket,
        answer: impl Fn(&UdpSocket, &[u8], SocketAddr) -> Option<usize> + Send + 'static,
    ) -> Result<Self, String> {
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .map_err(|e| format!("read timeout: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(AtomicUsize::new(0));
        let (s, n) = (stop.clone(), seen.clone());
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while !s.load(Ordering::SeqCst) {
                if let Ok((len, from)) = sock.recv_from(&mut buf)
                    && answer(&sock, &buf[..len], from).is_some()
                {
                    n.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        Ok(Responder {
            stop,
            seen,
            handle: Some(handle),
        })
    }

    /// How many requests were answered.
    pub fn answered(&self) -> usize {
        self.seen.load(Ordering::SeqCst)
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const DHCP_MAGIC: [u8; 4] = [99, 130, 83, 99];

/// DHCPOFFER for a DHCPDISCOVER `req` (`None` for anything else).
pub fn offer4(req: &[u8], server: Ipv4Addr, offer: Ipv4Addr) -> Option<Vec<u8>> {
    if req.len() < 244 || req[0] != 1 || req[236..240] != DHCP_MAGIC {
        return None;
    }
    // Message type option must say DISCOVER.
    let mut i = 240;
    let mut discover = false;
    while i + 1 < req.len() && req[i] != 255 {
        if req[i] == 0 {
            i += 1;
            continue;
        }
        let len = usize::from(req[i + 1]);
        if req[i] == 53 && len == 1 && req.get(i + 2) == Some(&1) {
            discover = true;
        }
        i += 2 + len;
    }
    if !discover {
        return None;
    }
    let mut r = vec![0u8; 236];
    r[0] = 2; // BOOTREPLY
    r[1] = 1;
    r[2] = 6;
    r[4..8].copy_from_slice(&req[4..8]); // xid
    r[10..12].copy_from_slice(&req[10..12]); // flags
    r[16..20].copy_from_slice(&offer.octets()); // yiaddr
    r[20..24].copy_from_slice(&server.octets()); // siaddr
    r[28..44].copy_from_slice(&req[28..44]); // chaddr
    r.extend_from_slice(&DHCP_MAGIC);
    r.extend_from_slice(&[53, 1, 2]); // DHCPOFFER
    r.extend_from_slice(&[54, 4]);
    r.extend_from_slice(&server.octets());
    r.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
    r.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10]); // 3600 s
    r.push(255);
    r.resize(300, 0);
    Some(r)
}

/// ADVERTISE for a Solicit `req` (`None` for anything else): same
/// transaction ID, the client identifier echoed, server DUID-LL.
pub fn advertise6(req: &[u8], server_mac: MacAddr) -> Option<Vec<u8>> {
    if req.len() < 4 || req[0] != 1 {
        return None;
    }
    let mut r = vec![2, req[1], req[2], req[3]];
    let mut i = 4;
    while i + 4 <= req.len() {
        let code = u16::from_be_bytes([req[i], req[i + 1]]);
        let len = usize::from(u16::from_be_bytes([req[i + 2], req[i + 3]]));
        let opt = req.get(i..i + 4 + len)?;
        if code == 1 {
            r.extend_from_slice(opt);
        }
        i += 4 + len;
    }
    r.extend_from_slice(&[0, 2, 0, 10, 0, 3, 0, 1]);
    r.extend_from_slice(&server_mac.0);
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_answers_discover_only() {
        let mut d = vec![0u8; 240];
        d[0] = 1;
        d[4..8].copy_from_slice(&[1, 2, 3, 4]);
        d[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        d[236..240].copy_from_slice(&DHCP_MAGIC);
        d.extend_from_slice(&[0, 53, 1, 1, 255]);
        let o = offer4(
            &d,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 50),
        )
        .expect("offer");
        assert_eq!(o[0], 2);
        assert_eq!(&o[4..8], &[1, 2, 3, 4]);
        assert_eq!(&o[240..243], &[53, 1, 2]);
        assert_eq!(&o[243..249], &[54, 4, 192, 0, 2, 1]);
        // a REQUEST is not answered
        let n = d.len();
        d[n - 2] = 3;
        assert!(offer4(&d, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST).is_none());
        assert!(offer4(&[1, 2, 3], Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST).is_none());
    }

    #[test]
    fn advertise_echoes_txid_and_client_id() {
        let mac = MacAddr([2, 0, 0, 0, 0, 2]);
        let mut s = vec![1, 9, 8, 7];
        s.extend_from_slice(&[0, 1, 0, 2, 0xaa, 0xbb]); // client id
        s.extend_from_slice(&[0, 8, 0, 2, 0, 0]); // elapsed time
        let a = advertise6(&s, mac).expect("advertise");
        assert_eq!(&a[..4], &[2, 9, 8, 7]);
        assert_eq!(&a[4..10], &[0, 1, 0, 2, 0xaa, 0xbb]);
        assert_eq!(&a[10..18], &[0, 2, 0, 10, 0, 3, 0, 1]);
        assert_eq!(&a[18..], &mac.0);
        assert!(advertise6(&[2, 0, 0, 0], mac).is_none());
        // truncated option
        assert!(advertise6(&[1, 0, 0, 0, 0, 1, 0, 9, 0], mac).is_none());
    }

    #[test]
    fn child_detection_and_setup_guard() {
        assert!(!is_child("definitely-not-this-test"));
        if !nix::unistd::geteuid().is_root() {
            assert!(VethLab::setup(&[]).is_err());
        }
        assert!(sh("true", &[]).is_ok());
        assert!(sh("false", &[]).is_err());
        assert!(sh("/nonexistent/program", &[]).is_err());
        assert!(which("sh").is_some());
        assert!(which("/bin/sh").is_some());
        assert!(which("/nonexistent/program").is_none());
        assert!(which("vop-no-such-tool").is_none());
    }

    #[test]
    fn deadline_kills_a_hung_child_and_keeps_its_output() {
        let mut quick = Command::new(tool_path("sh"));
        quick.args(["-c", "echo out; echo err >&2; exit 3"]);
        let o = run_with_deadline(quick, Duration::from_secs(30)).expect("quick");
        assert_eq!(o.status.code(), Some(3));
        assert_eq!(o.stdout, b"out\n");
        assert_eq!(o.stderr, b"err\n");
        let mut hung = Command::new(tool_path("sh"));
        hung.args(["-c", "echo started; exec sleep 30"]);
        let started = Instant::now();
        let e = run_with_deadline(hung, Duration::from_millis(300)).expect_err("killed");
        assert!(started.elapsed() < Duration::from_secs(20), "{e}");
        assert!(
            e.contains("did not finish within 300ms and was killed"),
            "{e}"
        );
        assert!(e.contains("started"), "{e}");
        let e = run_with_deadline(Command::new("/nonexistent/program"), Duration::from_secs(1))
            .expect_err("missing");
        assert!(e.contains("/nonexistent/program"), "{e}");
        let mut line = Vec::new();
        report_skip(&mut line, "a_test", "a reason");
        assert_eq!(line, b"SKIPPED (NET-004 namespace test) a_test: a reason\n");
    }
}
