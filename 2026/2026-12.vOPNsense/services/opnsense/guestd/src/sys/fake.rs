//! Requirements: QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4234a4c9-98a1-4219-a7c7-49dc830a163f
//!
//! In-memory fakes of the side-effect traits, used by unit and integration
//! tests (and usable by other crates' tests): a scripted [`FakeRunner`]
//! that records every argv, a settable [`FakeClock`], a [`FakeHost`] and a
//! scripted [`FakeIcapd`].

use super::{
    Clock, Cmd, CmdOutput, CommandRunner, ControlRequest, ControlResponse, HostOps, IcapdControl,
    SysError,
};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use vop_contracts::guest::DiskUse;
use vop_domain::units::{Bytes, UtcTimestamp};

/// Scripted response of the fake runner.
#[derive(Debug, Clone)]
pub enum FakeReply {
    /// Return this output.
    Output(CmdOutput),
    /// Fail with a timeout.
    Timeout,
    /// Fail to start: the program does not exist (`ENOENT`).
    NotFound,
}

type Rule = (Vec<String>, Vec<FakeReply>);

/// Fake command runner: replies are matched by argv prefix (program plus
/// leading arguments); the most recently added matching rule wins. A rule
/// with several replies returns them in order and then repeats the last.
#[derive(Debug, Default)]
pub struct FakeRunner {
    rules: Mutex<Vec<Rule>>,
    calls: Mutex<Vec<Cmd>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl FakeRunner {
    /// Empty runner: every command exits 127.
    pub fn new() -> FakeRunner {
        FakeRunner::default()
    }

    /// Adds a rule matching `prefix` (program first) answering `out`.
    pub fn on(&self, prefix: &[&str], out: CmdOutput) -> &Self {
        self.on_seq(prefix, vec![FakeReply::Output(out)])
    }

    /// Adds a rule with a sequence of replies.
    pub fn on_seq(&self, prefix: &[&str], replies: Vec<FakeReply>) -> &Self {
        lock(&self.rules).push((prefix.iter().map(|s| (*s).to_owned()).collect(), replies));
        self
    }

    /// Every executed command so far.
    pub fn calls(&self) -> Vec<Cmd> {
        lock(&self.calls).clone()
    }

    /// Executed commands rendered as `program arg ...`.
    pub fn call_lines(&self) -> Vec<String> {
        self.calls().iter().map(Cmd::display).collect()
    }

    /// Clears the recorded calls.
    pub fn clear_calls(&self) {
        lock(&self.calls).clear();
    }
}

#[async_trait]
impl CommandRunner for FakeRunner {
    async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError> {
        lock(&self.calls).push(cmd.clone());
        let argv: Vec<&str> = std::iter::once(cmd.program.as_str())
            .chain(cmd.args.iter().map(String::as_str))
            .collect();
        let mut rules = lock(&self.rules);
        let hit = rules.iter_mut().rev().find(|(prefix, _)| {
            prefix.len() <= argv.len() && prefix.iter().zip(&argv).all(|(a, b)| a == b)
        });
        let reply = match hit {
            None => return Ok(CmdOutput::failed(127, "fake: no rule")),
            Some((_, replies)) => {
                if replies.len() > 1 {
                    replies.remove(0)
                } else {
                    replies
                        .first()
                        .cloned()
                        .unwrap_or(FakeReply::Output(CmdOutput::ok("")))
                }
            }
        };
        match reply {
            FakeReply::Output(o) => Ok(o),
            FakeReply::Timeout => Err(SysError::Timeout {
                program: cmd.program.clone(),
                secs: cmd.timeout.as_secs(),
            }),
            FakeReply::NotFound => Err(SysError::Spawn {
                program: cmd.program.clone(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            }),
        }
    }
}

/// Settable clock.
#[derive(Debug, Default)]
pub struct FakeClock(AtomicI64);

impl FakeClock {
    /// Clock at `ms` milliseconds since the epoch.
    pub fn at(ms: i64) -> FakeClock {
        FakeClock(AtomicI64::new(ms))
    }

    /// Sets the time.
    pub fn set(&self, ms: i64) {
        self.0.store(ms, Ordering::SeqCst);
    }

    /// Advances the time.
    pub fn advance_secs(&self, s: i64) {
        self.0.fetch_add(s * 1000, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp(self.0.load(Ordering::SeqCst))
    }
}

/// A recorded chown: path, user, group.
pub type ChownCall = (PathBuf, Option<String>, Option<String>);

/// Fake host: configured disk use per mount; records chown calls.
#[derive(Debug, Default)]
pub struct FakeHost {
    disks: Mutex<BTreeMap<PathBuf, (u64, u64)>>,
    chowns: Mutex<Vec<ChownCall>>,
    unknown: Mutex<Vec<String>>,
}

impl FakeHost {
    /// Sets the disk use of a mount.
    pub fn set_disk(&self, mount: &str, total: u64, used: u64) {
        lock(&self.disks).insert(PathBuf::from(mount), (total, used));
    }

    /// Makes `chown` fail with [`SysError::UnknownPrincipal`] for `name`.
    pub fn forget_principal(&self, name: &str) {
        lock(&self.unknown).push(name.to_owned());
    }

    /// Recorded chown calls.
    pub fn chowns(&self) -> Vec<(PathBuf, Option<String>, Option<String>)> {
        lock(&self.chowns).clone()
    }
}

impl HostOps for FakeHost {
    fn disk_use(&self, mount: &Path) -> Result<DiskUse, SysError> {
        lock(&self.disks)
            .get(mount)
            .map(|(t, u)| DiskUse {
                mount: mount.display().to_string(),
                total: Bytes(*t),
                used: Bytes(*u),
            })
            .ok_or_else(|| SysError::Io {
                path: mount.display().to_string(),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            })
    }

    fn chown(&self, path: &Path, user: Option<&str>, group: Option<&str>) -> Result<(), SysError> {
        if let Some(n) = [user, group]
            .into_iter()
            .flatten()
            .find(|n| lock(&self.unknown).iter().any(|u| u == n))
        {
            return Err(SysError::UnknownPrincipal(n.to_owned()));
        }
        lock(&self.chowns).push((
            path.to_path_buf(),
            user.map(str::to_owned),
            group.map(str::to_owned),
        ));
        Ok(())
    }
}

/// Fake `vop-icapd` control socket: replies by `METHOD path`.
#[derive(Debug, Default)]
pub struct FakeIcapd {
    replies: Mutex<BTreeMap<String, ControlResponse>>,
    failures: Mutex<BTreeMap<String, String>>,
    calls: Mutex<Vec<ControlRequest>>,
}

impl FakeIcapd {
    /// Sets the reply for `method path`.
    pub fn reply(&self, method: &str, path: &str, status: u16, body: &str) {
        lock(&self.replies).insert(
            format!("{method} {path}"),
            ControlResponse {
                status,
                body: body.as_bytes().to_vec(),
            },
        );
    }

    /// Makes `method path` fail after the connect (a [`SysError::Peer`],
    /// e.g. icapd reset the connection while validating).
    pub fn fail_after_connect(&self, method: &str, path: &str, msg: &str) {
        lock(&self.failures).insert(format!("{method} {path}"), msg.to_owned());
    }

    /// Recorded requests.
    pub fn calls(&self) -> Vec<ControlRequest> {
        lock(&self.calls).clone()
    }
}

#[async_trait]
impl IcapdControl for FakeIcapd {
    async fn call(&self, req: ControlRequest) -> Result<ControlResponse, SysError> {
        let key = format!("{} {}", req.method, req.path);
        lock(&self.calls).push(req);
        if let Some(msg) = lock(&self.failures).get(&key) {
            return Err(SysError::Peer(format!("fake icapd: {msg}")));
        }
        lock(&self.replies)
            .get(&key)
            .cloned()
            .ok_or_else(|| SysError::NotRunning("fake icapd: connection refused".into()))
    }
}
