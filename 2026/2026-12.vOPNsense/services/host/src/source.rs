//! Requirements: PRE-001, DEV-001, VM-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e43fa3-9df7-4248-b1e9-109275659baa
//!
//! Side-effect boundaries of host discovery:
//!
//! * [`FileSource`]: every read of `/proc`, `/sys`, `/etc` and `/dev`
//!   presence checks. The real implementation ([`crate::sys::RootFileSource`])
//!   resolves absolute paths under a filesystem root; [`FakeFiles`] is an
//!   in-memory map for tests.
//! * [`CommandRunner`]: every external command, described by a
//!   [`CommandSpec`] with an absolute program path from [`tools`] and a fixed
//!   argument vector (never a shell string). The real implementation is
//!   [`crate::sys::TokioCommandRunner`]; [`FakeCommands`] replays canned
//!   outputs and records the calls.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;

/// Absolute paths of the external tools discovery may run. Only these
/// programs are accepted by [`CommandSpec::validate`].
pub mod tools {
    /// libvirt client.
    pub const VIRSH: &str = "/usr/bin/virsh";
    /// VirtualBox CLI.
    pub const VBOXMANAGE: &str = "/usr/bin/VBoxManage";
    /// VMware Workstation CLI.
    pub const VMRUN: &str = "/usr/bin/vmrun";
    /// LXD client from the snap. `/usr/sbin/lxc` on Ubuntu is the
    /// `lxd-installer` stub that *installs* LXD when run, so it is never used.
    pub const LXC: &str = "/snap/bin/lxc";
    /// Incus client (Debian/Ubuntu package).
    pub const INCUS: &str = "/usr/bin/incus";
    /// Multipass client (snap).
    pub const MULTIPASS: &str = "/snap/bin/multipass";
    /// dpkg database query.
    pub const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
    /// apt candidate versions (local cache only, no network).
    pub const APT_CACHE: &str = "/usr/bin/apt-cache";
    /// systemd unit state.
    pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
    /// iproute2.
    pub const IP: &str = "/usr/bin/ip";
    /// ethtool (link modes; uses ethtool netlink internally).
    pub const ETHTOOL: &str = "/usr/sbin/ethtool";
    /// systemd-logind sessions.
    pub const LOGINCTL: &str = "/usr/bin/loginctl";
    /// uname (architecture fallback).
    pub const UNAME: &str = "/usr/bin/uname";
    /// systemd-networkd link state (`networkctl list --json=short`). Run
    /// only while networkd is active: the query goes over D-Bus and could
    /// otherwise bus-activate a stopped networkd.
    pub const NETWORKCTL: &str = "/usr/bin/networkctl";
    /// NetworkManager CLI (device and connection state, read-only `-g`
    /// queries). Run only while NetworkManager is active.
    pub const NMCLI: &str = "/usr/bin/nmcli";
    /// D-Bus property reads (`busctl --auto-start=no get-property`). Run
    /// only while the target service is active, so nothing is started.
    pub const BUSCTL: &str = "/usr/bin/busctl";

    /// Every program discovery may execute.
    pub const ALL: [&str; 16] = [
        VIRSH, VBOXMANAGE, VMRUN, LXC, INCUS, MULTIPASS, DPKG_QUERY, APT_CACHE, SYSTEMCTL, IP,
        ETHTOOL, LOGINCTL, UNAME, NETWORKCTL, NMCLI, BUSCTL,
    ];
}

/// Default timeout of a discovery command.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
/// Maximum number of arguments of one command.
pub const MAX_ARGS: usize = 64;
/// Maximum length of one argument.
pub const MAX_ARG_LEN: usize = 512;

/// Read-only access to host files (absolute paths such as `/proc/cpuinfo`).
pub trait FileSource: Send + Sync {
    /// Reads a whole file as bytes.
    fn read_bytes(&self, path: &str) -> io::Result<Vec<u8>>;

    /// Reads a whole file as UTF-8 text (invalid sequences replaced).
    fn read_to_string(&self, path: &str) -> io::Result<String> {
        self.read_bytes(path)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    /// True if the path exists (following symlinks is not required).
    fn exists(&self, path: &str) -> bool;

    /// Sorted names of the entries of a directory.
    fn read_dir(&self, path: &str) -> io::Result<Vec<String>>;

    /// Target of a symbolic link, as stored in the link.
    fn read_link(&self, path: &str) -> io::Result<String>;
}

/// Reads a file and trims surrounding whitespace; `None` on any error or
/// when the trimmed text is empty.
pub fn read_trimmed(files: &dyn FileSource, path: &str) -> Option<String> {
    files
        .read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Reads a file holding one integer.
pub fn read_number<T: std::str::FromStr>(files: &dyn FileSource, path: &str) -> Option<T> {
    read_trimmed(files, path).and_then(|s| s.parse().ok())
}

/// Value of an `E:KEY=value` property in a udev database record
/// (`/run/udev/data/<id>`); `None` when absent or empty.
pub fn udev_property(text: &str, key: &str) -> Option<String> {
    text.lines()
        .find_map(|l| {
            l.strip_prefix("E:")
                .and_then(|kv| kv.strip_prefix(key))
                .and_then(|v| v.strip_prefix('='))
        })
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// Last path component of a symbolic link target.
pub fn link_basename(files: &dyn FileSource, path: &str) -> Option<String> {
    files
        .read_link(path)
        .ok()
        .and_then(|t| {
            t.trim_end_matches('/')
                .rsplit('/')
                .next()
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
}

/// In-memory [`FileSource`] for tests: files, symbolic links, explicit
/// directories and injected errors. Parent directories are implied.
#[derive(Debug, Default, Clone)]
pub struct FakeFiles {
    files: BTreeMap<String, Vec<u8>>,
    links: BTreeMap<String, String>,
    dirs: BTreeSet<String>,
    errors: BTreeMap<String, io::ErrorKind>,
}

impl FakeFiles {
    /// Empty file tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a text file (replacing an injected error for `path`).
    pub fn file(mut self, path: &str, content: impl AsRef<[u8]>) -> Self {
        self.errors.remove(path);
        self.files
            .insert(path.to_owned(), content.as_ref().to_vec());
        self
    }

    /// Adds a symbolic link.
    pub fn link(mut self, path: &str, target: &str) -> Self {
        self.links.insert(path.to_owned(), target.to_owned());
        self
    }

    /// Adds an (empty) directory.
    pub fn dir(mut self, path: &str) -> Self {
        self.dirs.insert(path.trim_end_matches('/').to_owned());
        self
    }

    /// Makes every access to `path` fail with `kind`.
    pub fn error(mut self, path: &str, kind: io::ErrorKind) -> Self {
        self.errors.insert(path.to_owned(), kind);
        self
    }

    /// Adds a file in place.
    pub fn insert_file(&mut self, path: &str, content: impl AsRef<[u8]>) {
        self.files
            .insert(path.to_owned(), content.as_ref().to_vec());
    }

    fn check_error(&self, path: &str) -> io::Result<()> {
        match self.errors.get(path) {
            Some(kind) => Err(io::Error::new(*kind, format!("injected error for {path}"))),
            None => Ok(()),
        }
    }

    fn is_implied_dir(&self, path: &str) -> bool {
        let prefix = format!("{}/", path.trim_end_matches('/'));
        self.dirs.contains(path.trim_end_matches('/'))
            || self.files.keys().any(|k| k.starts_with(&prefix))
            || self.links.keys().any(|k| k.starts_with(&prefix))
            || self.dirs.iter().any(|k| k.starts_with(&prefix))
    }
}

fn not_found(path: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("{path}: not found"))
}

impl FileSource for FakeFiles {
    fn read_bytes(&self, path: &str) -> io::Result<Vec<u8>> {
        self.check_error(path)?;
        self.files.get(path).cloned().ok_or_else(|| not_found(path))
    }

    fn exists(&self, path: &str) -> bool {
        !self.errors.contains_key(path)
            && (self.files.contains_key(path)
                || self.links.contains_key(path)
                || self.is_implied_dir(path))
    }

    fn read_dir(&self, path: &str) -> io::Result<Vec<String>> {
        self.check_error(path)?;
        if !self.is_implied_dir(path) {
            return Err(not_found(path));
        }
        let prefix = format!("{}/", path.trim_end_matches('/'));
        let names: BTreeSet<String> = self
            .files
            .keys()
            .chain(self.links.keys())
            .chain(self.dirs.iter())
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter_map(|rest| rest.split('/').next())
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(names.into_iter().collect())
    }

    fn read_link(&self, path: &str) -> io::Result<String> {
        self.check_error(path)?;
        self.links.get(path).cloned().ok_or_else(|| not_found(path))
    }
}

/// One external command: absolute program path plus fixed arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Absolute program path (one of [`tools::ALL`]).
    pub program: String,
    /// Arguments, each passed as one argv element.
    pub args: Vec<String>,
    /// Kill the command after this long.
    pub timeout: Duration,
}

impl CommandSpec {
    /// Builds a command with the default timeout.
    pub fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }

    /// `program arg1 arg2 ...` (display only; never executed by a shell).
    pub fn display(&self) -> String {
        std::iter::once(self.program.as_str())
            .chain(self.args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Checks that the program is an allowed absolute path and that the
    /// arguments are bounded and free of NUL bytes.
    pub fn validate(&self) -> Result<(), CommandError> {
        if !tools::ALL.contains(&self.program.as_str()) {
            return Err(CommandError::InvalidCommand(format!(
                "program {:?} is not allowed",
                self.program
            )));
        }
        if self.args.len() > MAX_ARGS {
            return Err(CommandError::InvalidCommand("too many arguments".into()));
        }
        if let Some(bad) = self
            .args
            .iter()
            .find(|a| a.len() > MAX_ARG_LEN || a.contains('\0'))
        {
            return Err(CommandError::InvalidCommand(format!(
                "argument rejected: {:?}",
                truncate(bad, 40)
            )));
        }
        Ok(())
    }
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Captured result of a finished command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandOutput {
    /// Exit code (`None` when killed by a signal).
    pub status: Option<i32>,
    /// Standard output (lossy UTF-8).
    pub stdout: String,
    /// Standard error (lossy UTF-8).
    pub stderr: String,
}

impl CommandOutput {
    /// Successful output with the given stdout.
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Failed output with an exit code and stderr.
    pub fn failed(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            status: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    /// Exit code 0.
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }

    /// First non-empty line of stderr (or stdout), for error reports.
    pub fn error_summary(&self) -> String {
        self.stderr
            .lines()
            .chain(self.stdout.lines())
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(|l| truncate(l, 200))
            .unwrap_or_else(|| match self.status {
                Some(c) => format!("exit code {c}"),
                None => "terminated by a signal".to_owned(),
            })
    }
}

/// Failure to run a command at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    /// The program does not exist.
    #[error("{0} is not installed")]
    NotFound(String),
    /// The program did not finish in time.
    #[error("{program} timed out after {secs} s")]
    Timeout {
        /// Program.
        program: String,
        /// Timeout in seconds.
        secs: u64,
    },
    /// Spawning or waiting failed.
    #[error("{program}: {message}")]
    Io {
        /// Program.
        program: String,
        /// OS error text.
        message: String,
    },
    /// Program or arguments rejected before execution.
    #[error("command rejected: {0}")]
    InvalidCommand(String),
}

/// Runs external commands with fixed argv.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Runs the command to completion (or timeout).
    async fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, CommandError>;
}

/// Replays canned outputs keyed by [`CommandSpec::display`] and records
/// every call. Unknown commands fail with [`CommandError::NotFound`].
#[derive(Debug, Default)]
pub struct FakeCommands {
    responses: BTreeMap<String, Result<CommandOutput, CommandError>>,
    calls: Mutex<Vec<CommandSpec>>,
}

impl FakeCommands {
    /// No canned responses.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a successful output for `argv` (`program arg ...`).
    pub fn ok(self, argv: &str, stdout: impl Into<String>) -> Self {
        self.respond(argv, Ok(CommandOutput::ok(stdout)))
    }

    /// Registers an arbitrary result for `argv`.
    pub fn respond(mut self, argv: &str, result: Result<CommandOutput, CommandError>) -> Self {
        self.responses.insert(argv.to_owned(), result);
        self
    }

    /// Commands run so far, as display strings.
    pub fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .map(|c| c.iter().map(CommandSpec::display).collect())
            .unwrap_or_default()
    }
}

#[async_trait]
impl CommandRunner for FakeCommands {
    async fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, CommandError> {
        spec.validate()?;
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(spec.clone());
        }
        self.responses
            .get(&spec.display())
            .cloned()
            .unwrap_or_else(|| Err(CommandError::NotFound(spec.program.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_files_tree() {
        let f = FakeFiles::new()
            .file("/a/b/c", "x\n")
            .link("/a/l", "../../x/y/")
            .dir("/a/empty")
            .error("/a/denied", io::ErrorKind::PermissionDenied);
        assert_eq!(f.read_dir("/a").unwrap(), vec!["b", "empty", "l"]);
        assert_eq!(f.read_dir("/a/").unwrap(), vec!["b", "empty", "l"]);
        assert!(f.read_dir("/a/empty").unwrap().is_empty());
        assert!(f.read_dir("/nope").is_err());
        assert!(
            f.exists("/a/b") && f.exists("/a/b/c") && f.exists("/a/l") && !f.exists("/a/denied")
        );
        assert_eq!(read_trimmed(&f, "/a/b/c").as_deref(), Some("x"));
        assert_eq!(link_basename(&f, "/a/l").as_deref(), Some("y"));
        assert_eq!(
            f.read_bytes("/a/denied").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            f.read_dir("/a/denied").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(f.read_link("/a/b/c").is_err());
        assert_eq!(read_number::<u32>(&f, "/a/b/c"), None);
        let mut g = f.clone();
        g.insert_file("/n", "42");
        assert_eq!(read_number::<u32>(&g, "/n"), Some(42));
    }

    #[test]
    fn command_spec_validation() {
        assert!(
            CommandSpec::new(tools::IP, &["-j", "addr"])
                .validate()
                .is_ok()
        );
        assert!(CommandSpec::new("ip", &[]).validate().is_err());
        assert!(
            CommandSpec::new("/bin/sh", &["-c", "x"])
                .validate()
                .is_err()
        );
        assert!(CommandSpec::new(tools::IP, &["a\0b"]).validate().is_err());
        let long = "a".repeat(MAX_ARG_LEN + 1);
        assert!(
            CommandSpec::new(tools::IP, &[long.as_str()])
                .validate()
                .is_err()
        );
        let many = vec!["a"; MAX_ARGS + 1];
        assert!(CommandSpec::new(tools::IP, &many).validate().is_err());
        assert_eq!(
            CommandSpec::new(tools::IP, &["-j", "addr"]).display(),
            "/usr/bin/ip -j addr"
        );
    }

    #[test]
    fn output_summary() {
        assert_eq!(
            CommandOutput::failed(1, "\n  error: denied\nmore").error_summary(),
            "error: denied"
        );
        assert_eq!(CommandOutput::failed(3, "").error_summary(), "exit code 3");
        let sig = CommandOutput {
            status: None,
            ..Default::default()
        };
        assert_eq!(sig.error_summary(), "terminated by a signal");
        assert!(CommandOutput::ok("x").success());
    }

    #[tokio::test]
    async fn fake_commands_replay() {
        let f = FakeCommands::new().ok("/usr/bin/ip -j addr", "[]").respond(
            "/usr/bin/uname -m",
            Err(CommandError::Timeout {
                program: "uname".into(),
                secs: 1,
            }),
        );
        assert_eq!(
            f.run(&CommandSpec::new(tools::IP, &["-j", "addr"]))
                .await
                .unwrap()
                .stdout,
            "[]"
        );
        assert!(matches!(
            f.run(&CommandSpec::new(tools::UNAME, &["-m"])).await,
            Err(CommandError::Timeout { .. })
        ));
        assert!(matches!(
            f.run(&CommandSpec::new(tools::VIRSH, &[])).await,
            Err(CommandError::NotFound(_))
        ));
        assert!(matches!(
            f.run(&CommandSpec::new("/bin/sh", &[])).await,
            Err(CommandError::InvalidCommand(_))
        ));
        assert_eq!(f.calls().len(), 3);
    }
}
