//! Requirements: VM-001, VM-002, VM-003, VM-005, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42523ad2-33e9-4d2c-bfaa-b82a6a1af3e7
//! In-memory fakes for tests of this crate and of the controller
//! (`tests/integration`): [`FakeHypervisor`] implements [`Hypervisor`] with
//! libvirt-like semantics (UUID/name uniqueness, state checks, events), and
//! [`ScriptedRunner`] implements [`CommandRunner`] from a script of expected
//! argv and canned outputs.
//!
//! These types are part of the public API on purpose (not `cfg(test)`), so
//! integration tests of other crates can drive the virtualization layer
//! without libvirt.

use crate::command::{CommandOutput, CommandRunner, CommandSpec, LineStream};
use crate::domain_xml::{
    CONSOLE_SOCKET, LinkState, ParsedDomain, parse_domain_xml, parse_network_xml,
};
use crate::error::{VirtError, VirtResult};
use crate::events::{DomainEventKind, EventStream, LifecycleEvent, LifecycleKind};
use crate::hypervisor::{
    ConfirmableAction, DomainState, DomainSummary, Hypervisor, OperatorConfirmation,
    ShutdownOutcome, StopAuthorization,
};
use crate::stats::DomStats;
use crate::virsh_cli::{DomInfo, NetworkInfo};
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::mpsc;
use uuid::Uuid;
use vop_domain::units::UtcTimestamp;

/// One domain held by [`FakeHypervisor`].
#[derive(Debug, Clone)]
pub struct FakeDomain {
    /// Definition as last defined.
    pub xml: String,
    /// Parsed definition.
    pub parsed: ParsedDomain,
    /// Name.
    pub name: String,
    /// State.
    pub state: DomainState,
    /// Live link state by tap name (and MAC).
    pub links: BTreeMap<String, LinkState>,
    /// Autostart flag.
    pub autostart: bool,
    /// Number of `start` calls.
    pub starts: u32,
}

#[derive(Debug, Clone)]
struct FakeNetwork {
    xml: String,
    bridge: Option<String>,
    active: bool,
    autostart: bool,
}

#[derive(Debug)]
struct State {
    domains: BTreeMap<Uuid, FakeDomain>,
    networks: BTreeMap<String, FakeNetwork>,
    subscribers: Vec<mpsc::Sender<LifecycleEvent>>,
    calls: Vec<String>,
    failures: HashMap<String, VecDeque<String>>,
    acpi_honored: bool,
    stats: BTreeMap<Uuid, DomStats>,
}

/// In-memory hypervisor.
#[derive(Debug, Clone)]
pub struct FakeHypervisor {
    inner: Arc<Mutex<State>>,
}

impl Default for FakeHypervisor {
    fn default() -> Self {
        Self::new()
    }
}

fn link_key_targets(parsed: &ParsedDomain) -> BTreeMap<String, LinkState> {
    let mut m = BTreeMap::new();
    for i in &parsed.interfaces {
        let st = i.link.unwrap_or(LinkState::Up);
        if let Some(t) = &i.target {
            m.insert(t.clone(), st);
        }
        if let Some(mac) = &i.mac {
            m.insert(mac.clone(), st);
        }
    }
    m
}

impl FakeHypervisor {
    /// Empty hypervisor; guests honor ACPI shutdown.
    pub fn new() -> Self {
        FakeHypervisor {
            inner: Arc::new(Mutex::new(State {
                domains: BTreeMap::new(),
                networks: BTreeMap::new(),
                subscribers: Vec::new(),
                calls: Vec::new(),
                failures: HashMap::new(),
                acpi_honored: true,
                stats: BTreeMap::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn enter(&self, op: &str, detail: String) -> VirtResult<MutexGuard<'_, State>> {
        let mut s = self.lock();
        s.calls.push(if detail.is_empty() {
            op.to_owned()
        } else {
            format!("{op} {detail}")
        });
        if let Some(q) = s.failures.get_mut(op)
            && let Some(msg) = q.pop_front()
        {
            return Err(VirtError::Injected(msg));
        }
        Ok(s)
    }

    fn emit_locked(s: &mut State, domain: &str, kind: LifecycleKind, detail: &str) {
        let ev = LifecycleEvent {
            at: Some(UtcTimestamp::now()),
            domain: domain.to_owned(),
            kind: DomainEventKind::Lifecycle {
                kind,
                detail: detail.to_owned(),
            },
        };
        Self::send_locked(s, ev);
    }

    fn send_locked(s: &mut State, ev: LifecycleEvent) {
        s.subscribers.retain(|tx| !tx.is_closed());
        for tx in &s.subscribers {
            // A full subscriber loses the event, as a slow libvirt client would.
            let _ = tx.try_send(ev.clone());
        }
    }

    /// Makes the next `count` calls of `op` (method name, e.g. `start`) fail.
    pub fn fail_next(&self, op: &str, count: usize, message: &str) {
        let mut s = self.lock();
        let q = s.failures.entry(op.to_owned()).or_default();
        for _ in 0..count {
            q.push_back(message.to_owned());
        }
    }

    /// Whether guests react to ACPI shutdown (default true).
    pub fn set_acpi_honored(&self, honored: bool) {
        self.lock().acpi_honored = honored;
    }

    /// Recorded calls (`"start <uuid>"`, ...).
    pub fn calls(&self) -> Vec<String> {
        self.lock().calls.clone()
    }

    /// Clears the call log.
    pub fn clear_calls(&self) {
        self.lock().calls.clear();
    }

    /// Snapshot of a domain.
    pub fn domain(&self, uuid: Uuid) -> Option<FakeDomain> {
        self.lock().domains.get(&uuid).cloned()
    }

    /// Adds a foreign domain without identity metadata (VM-001/VM-002 tests).
    pub fn add_foreign_domain(&self, name: &str, uuid: Uuid, state: DomainState) {
        let xml = format!("<domain type='kvm'><name>{name}</name><uuid>{uuid}</uuid></domain>");
        let parsed = parse_domain_xml(&xml).unwrap_or_default();
        self.lock().domains.insert(
            uuid,
            FakeDomain {
                xml,
                parsed,
                name: name.to_owned(),
                state,
                links: BTreeMap::new(),
                autostart: false,
                starts: 0,
            },
        );
    }

    /// Forces a domain state without emitting events.
    pub fn set_state(&self, uuid: Uuid, state: DomainState) {
        if let Some(d) = self.lock().domains.get_mut(&uuid) {
            d.state = state;
        }
    }

    /// Simulates a guest crash: the domain shuts off (`on_crash=destroy`) and
    /// `Crashed Panicked` + `Stopped Crashed` are emitted (only the second
    /// maps to a lifecycle transition).
    pub fn inject_crash(&self, uuid: Uuid) {
        let mut s = self.lock();
        let Some(d) = s.domains.get_mut(&uuid) else {
            return;
        };
        d.state = DomainState::ShutOff;
        let name = d.name.clone();
        Self::emit_locked(&mut s, &name, LifecycleKind::Crashed, "Panicked");
        Self::emit_locked(&mut s, &name, LifecycleKind::Stopped, "Crashed");
    }

    /// Emits an arbitrary event to all subscribers.
    pub fn emit(&self, event: LifecycleEvent) {
        let mut s = self.lock();
        Self::send_locked(&mut s, event);
    }

    /// Sets the statistics returned by `domstats`.
    pub fn set_domstats(&self, uuid: Uuid, stats: DomStats) {
        self.lock().stats.insert(uuid, stats);
    }

    fn not_found(uuid: Uuid) -> VirtError {
        VirtError::DomainNotFound(uuid.to_string())
    }
}

#[async_trait]
impl Hypervisor for FakeHypervisor {
    async fn define_domain(&self, xml: &str) -> VirtResult<()> {
        let parsed = parse_domain_xml(xml)?;
        let name = parsed
            .name
            .clone()
            .ok_or_else(|| VirtError::invalid("xml", "no <name>"))?;
        let uuid = parsed
            .uuid
            .ok_or_else(|| VirtError::invalid("xml", "no <uuid>"))?;
        let mut s = self.enter("define_domain", uuid.to_string())?;
        if let Some((other, _)) = s
            .domains
            .iter()
            .find(|(u, d)| d.name == name && **u != uuid)
        {
            return Err(VirtError::CommandFailed {
                program: "fake".into(),
                status: Some(1),
                stderr: format!(
                    "operation failed: domain '{name}' already exists with uuid {other}"
                ),
            });
        }
        let links = link_key_targets(&parsed);
        match s.domains.get_mut(&uuid) {
            Some(d) => {
                if d.name != name {
                    return Err(VirtError::CommandFailed {
                        program: "fake".into(),
                        status: Some(1),
                        stderr: format!("domain '{}' already exists with uuid {uuid}", d.name),
                    });
                }
                d.xml = xml.to_owned();
                d.parsed = parsed;
                if !d.state.is_active() {
                    d.links = links;
                }
            }
            None => {
                s.domains.insert(
                    uuid,
                    FakeDomain {
                        xml: xml.to_owned(),
                        parsed,
                        name: name.clone(),
                        state: DomainState::ShutOff,
                        links,
                        autostart: false,
                        starts: 0,
                    },
                );
            }
        }
        Self::emit_locked(&mut s, &name, LifecycleKind::Defined, "Added");
        Ok(())
    }

    async fn rename_domain(&self, uuid: Uuid, new_name: &str) -> VirtResult<()> {
        crate::virsh_cli::validate_domain_name(new_name)?;
        let mut s = self.enter("rename_domain", format!("{uuid} {new_name}"))?;
        if s.domains
            .iter()
            .any(|(u, d)| d.name == new_name && *u != uuid)
        {
            return Err(VirtError::CommandFailed {
                program: "fake".into(),
                status: Some(1),
                stderr: format!("operation failed: domain with name '{new_name}' already exists"),
            });
        }
        let d = s
            .domains
            .get_mut(&uuid)
            .ok_or_else(|| Self::not_found(uuid))?;
        if d.state.is_active() {
            return Err(VirtError::CommandFailed {
                program: "fake".into(),
                status: Some(1),
                stderr: "Requested operation is not valid: cannot rename active domain".into(),
            });
        }
        let old = std::mem::replace(&mut d.name, new_name.to_owned());
        d.xml = d.xml.replacen(
            &format!("<name>{old}</name>"),
            &format!("<name>{new_name}</name>"),
            1,
        );
        d.parsed.name = Some(new_name.to_owned());
        Self::emit_locked(&mut s, new_name, LifecycleKind::Defined, "Renamed");
        Ok(())
    }

    async fn undefine_domain(
        &self,
        uuid: Uuid,
        confirmation: &OperatorConfirmation,
    ) -> VirtResult<()> {
        confirmation.require(ConfirmableAction::Undefine)?;
        let mut s = self.enter(
            "undefine_domain",
            format!("{uuid} by {}", confirmation.actor()),
        )?;
        let d = s.domains.get(&uuid).ok_or_else(|| Self::not_found(uuid))?;
        if d.state.is_active() {
            return Err(VirtError::invalid(
                "domain",
                "refusing to undefine an active domain",
            ));
        }
        let name = d.name.clone();
        s.domains.remove(&uuid);
        Self::emit_locked(&mut s, &name, LifecycleKind::Undefined, "Removed");
        Ok(())
    }

    async fn start(&self, uuid: Uuid) -> VirtResult<()> {
        let mut s = self.enter("start", uuid.to_string())?;
        let d = s
            .domains
            .get_mut(&uuid)
            .ok_or_else(|| Self::not_found(uuid))?;
        if d.state.is_active() {
            return Err(VirtError::CommandFailed {
                program: "fake".into(),
                status: Some(1),
                stderr: "Requested operation is not valid: domain is already running".into(),
            });
        }
        d.state = DomainState::Running;
        d.starts += 1;
        d.links = link_key_targets(&d.parsed);
        let name = d.name.clone();
        Self::emit_locked(&mut s, &name, LifecycleKind::Started, "Booted");
        Ok(())
    }

    async fn shutdown_graceful(
        &self,
        uuid: Uuid,
        timeout: Duration,
    ) -> VirtResult<ShutdownOutcome> {
        let mut s = self.enter(
            "shutdown_graceful",
            format!("{uuid} {}s", timeout.as_secs()),
        )?;
        let honored = s.acpi_honored;
        let d = s
            .domains
            .get_mut(&uuid)
            .ok_or_else(|| Self::not_found(uuid))?;
        if !d.state.is_active() {
            return Ok(ShutdownOutcome::AlreadyStopped);
        }
        if !honored {
            return Ok(ShutdownOutcome::TimedOut);
        }
        d.state = DomainState::ShutOff;
        let name = d.name.clone();
        Self::emit_locked(&mut s, &name, LifecycleKind::Shutdown, "Finished");
        Self::emit_locked(&mut s, &name, LifecycleKind::Stopped, "Shutdown");
        Ok(ShutdownOutcome::Stopped)
    }

    async fn destroy(&self, uuid: Uuid, authorization: &StopAuthorization) -> VirtResult<()> {
        authorization.check_force_stop()?;
        let who = match authorization {
            StopAuthorization::Operator(c) => format!("operator:{}", c.actor()),
            StopAuthorization::AutomaticRecovery { attempt } => format!("recovery:{attempt}"),
        };
        let mut s = self.enter("destroy", format!("{uuid} {who}"))?;
        let d = s
            .domains
            .get_mut(&uuid)
            .ok_or_else(|| Self::not_found(uuid))?;
        if !d.state.is_active() {
            return Err(VirtError::CommandFailed {
                program: "fake".into(),
                status: Some(1),
                stderr: "Requested operation is not valid: domain is not running".into(),
            });
        }
        d.state = DomainState::ShutOff;
        let name = d.name.clone();
        Self::emit_locked(&mut s, &name, LifecycleKind::Stopped, "Destroyed");
        Ok(())
    }

    async fn domain_state(&self, uuid: Uuid) -> VirtResult<DomainState> {
        let s = self.enter("domain_state", uuid.to_string())?;
        s.domains
            .get(&uuid)
            .map(|d| d.state)
            .ok_or_else(|| Self::not_found(uuid))
    }

    async fn set_link_state(&self, uuid: Uuid, iface: &str, state: LinkState) -> VirtResult<()> {
        crate::virsh_cli::validate_iface(iface)?;
        let mut s = self.enter(
            "set_link_state",
            format!("{uuid} {iface} {}", state.as_str()),
        )?;
        let d = s
            .domains
            .get_mut(&uuid)
            .ok_or_else(|| Self::not_found(uuid))?;
        if !d.state.is_active() {
            return Err(VirtError::invalid("domain", "domain is not running"));
        }
        let iface_def = d
            .parsed
            .interfaces
            .iter()
            .find(|i| i.target.as_deref() == Some(iface) || i.mac.as_deref() == Some(iface))
            .cloned()
            .ok_or_else(|| VirtError::invalid("iface", format!("no interface {iface}")))?;
        for key in [iface_def.target, iface_def.mac].into_iter().flatten() {
            d.links.insert(key, state);
        }
        Ok(())
    }

    async fn link_state(&self, uuid: Uuid, iface: &str) -> VirtResult<LinkState> {
        let s = self.enter("link_state", format!("{uuid} {iface}"))?;
        let d = s.domains.get(&uuid).ok_or_else(|| Self::not_found(uuid))?;
        d.links
            .get(iface)
            .copied()
            .ok_or_else(|| VirtError::invalid("iface", format!("no interface {iface}")))
    }

    async fn set_autostart(&self, uuid: Uuid, enabled: bool) -> VirtResult<()> {
        let mut s = self.enter("set_autostart", format!("{uuid} {enabled}"))?;
        let d = s
            .domains
            .get_mut(&uuid)
            .ok_or_else(|| Self::not_found(uuid))?;
        d.autostart = enabled;
        Ok(())
    }

    async fn list_all_domains(&self) -> VirtResult<Vec<DomainSummary>> {
        let s = self.enter("list_all_domains", String::new())?;
        Ok(s.domains
            .iter()
            .map(|(u, d)| DomainSummary {
                name: d.name.clone(),
                uuid: *u,
                state: d.state,
                identity: d.parsed.identity.clone(),
            })
            .collect())
    }

    async fn domain_xml(&self, uuid: Uuid) -> VirtResult<String> {
        let s = self.enter("domain_xml", uuid.to_string())?;
        s.domains
            .get(&uuid)
            .map(|d| d.xml.clone())
            .ok_or_else(|| Self::not_found(uuid))
    }

    async fn dominfo(&self, uuid: Uuid) -> VirtResult<DomInfo> {
        let s = self.enter("dominfo", uuid.to_string())?;
        let d = s.domains.get(&uuid).ok_or_else(|| Self::not_found(uuid))?;
        Ok(DomInfo {
            id: None,
            name: d.name.clone(),
            uuid: Some(uuid),
            state: Some(d.state),
            vcpus: d.parsed.vcpus,
            cpu_time_secs: None,
            max_memory_kib: d.parsed.memory_kib,
            used_memory_kib: d.parsed.memory_kib,
            persistent: true,
            autostart: d.autostart,
            raw: BTreeMap::new(),
        })
    }

    async fn domstats(&self, uuid: Uuid) -> VirtResult<DomStats> {
        let s = self.enter("domstats", uuid.to_string())?;
        let d = s.domains.get(&uuid).ok_or_else(|| Self::not_found(uuid))?;
        Ok(s.stats.get(&uuid).cloned().unwrap_or_else(|| DomStats {
            domain: d.name.clone(),
            state: Some(d.state),
            vcpu_current: d.parsed.vcpus,
            ..DomStats::default()
        }))
    }

    async fn define_network(&self, xml: &str) -> VirtResult<()> {
        let parsed = parse_network_xml(xml)?;
        let name = parsed
            .name
            .clone()
            .ok_or_else(|| VirtError::invalid("xml", "no <name>"))?;
        let mut s = self.enter("define_network", name.clone())?;
        let entry = s.networks.entry(name).or_insert(FakeNetwork {
            xml: String::new(),
            bridge: None,
            active: false,
            autostart: false,
        });
        entry.xml = xml.to_owned();
        entry.bridge = parsed.bridge;
        Ok(())
    }

    async fn start_network(&self, name: &str) -> VirtResult<()> {
        let mut s = self.enter("start_network", name.to_owned())?;
        let n = s
            .networks
            .get_mut(name)
            .ok_or_else(|| VirtError::NetworkNotFound(name.to_owned()))?;
        if n.active {
            return Err(VirtError::invalid("network", "network is already active"));
        }
        n.active = true;
        Ok(())
    }

    async fn stop_network(&self, name: &str) -> VirtResult<()> {
        let mut s = self.enter("stop_network", name.to_owned())?;
        let n = s
            .networks
            .get_mut(name)
            .ok_or_else(|| VirtError::NetworkNotFound(name.to_owned()))?;
        if !n.active {
            return Err(VirtError::invalid("network", "network is not active"));
        }
        n.active = false;
        Ok(())
    }

    async fn undefine_network(&self, name: &str) -> VirtResult<()> {
        let mut s = self.enter("undefine_network", name.to_owned())?;
        match s.networks.get(name) {
            None => Err(VirtError::NetworkNotFound(name.to_owned())),
            Some(n) if n.active => Err(VirtError::invalid(
                "network",
                "refusing to undefine an active network in the fake",
            )),
            Some(_) => {
                s.networks.remove(name);
                Ok(())
            }
        }
    }

    async fn set_network_autostart(&self, name: &str, enabled: bool) -> VirtResult<()> {
        let mut s = self.enter("set_network_autostart", format!("{name} {enabled}"))?;
        let n = s
            .networks
            .get_mut(name)
            .ok_or_else(|| VirtError::NetworkNotFound(name.to_owned()))?;
        n.autostart = enabled;
        Ok(())
    }

    async fn network_info(&self, name: &str) -> VirtResult<Option<NetworkInfo>> {
        let s = self.enter("network_info", name.to_owned())?;
        Ok(s.networks.get(name).map(|n| NetworkInfo {
            name: name.to_owned(),
            uuid: None,
            active: n.active,
            persistent: true,
            autostart: n.autostart,
            bridge: n.bridge.clone(),
        }))
    }

    async fn network_xml(&self, name: &str) -> VirtResult<String> {
        let s = self.enter("network_xml", name.to_owned())?;
        s.networks
            .get(name)
            .map(|n| n.xml.clone())
            .ok_or_else(|| VirtError::NetworkNotFound(name.to_owned()))
    }

    async fn events(&self) -> VirtResult<EventStream> {
        let mut s = self.enter("events", String::new())?;
        let (tx, rx) = mpsc::channel(256);
        s.subscribers.push(tx);
        Ok(EventStream::new(rx))
    }

    fn console_socket_path(&self) -> PathBuf {
        PathBuf::from(CONSOLE_SOCKET)
    }
}

// ----------------------------------------------------------- ScriptedRunner

/// One scripted command: expected argv (program + args) and the response.
#[derive(Debug, Clone)]
pub struct ScriptStep {
    /// Expected argv (program first).
    pub argv: Vec<String>,
    /// Expected stdin, if any is to be checked.
    pub stdin: Option<Vec<u8>>,
    /// Canned response.
    pub response: ScriptResponse,
}

/// Response of a scripted command.
#[derive(Debug, Clone)]
pub enum ScriptResponse {
    /// Finished with this output.
    Output(CommandOutput),
    /// Could not be spawned.
    SpawnError(String),
    /// Streaming command: these lines, then end of stream.
    Lines(Vec<String>),
}

/// [`CommandRunner`] that checks each call against a script, in order.
#[derive(Debug, Clone, Default)]
pub struct ScriptedRunner {
    steps: Arc<Mutex<VecDeque<ScriptStep>>>,
    seen: Arc<Mutex<Vec<CommandSpec>>>,
}

impl ScriptedRunner {
    /// Empty script.
    pub fn new() -> Self {
        Self::default()
    }

    /// Expects `argv` and answers with `output`.
    pub fn expect(&self, argv: &[&str], output: CommandOutput) -> &Self {
        self.push(argv, None, ScriptResponse::Output(output))
    }

    /// Expects `argv` with stdin `input` and answers with `output`.
    pub fn expect_stdin(&self, argv: &[&str], input: &[u8], output: CommandOutput) -> &Self {
        self.push(argv, Some(input.to_vec()), ScriptResponse::Output(output))
    }

    /// Expects `argv` and fails to spawn it.
    pub fn expect_spawn_error(&self, argv: &[&str], reason: &str) -> &Self {
        self.push(argv, None, ScriptResponse::SpawnError(reason.to_owned()))
    }

    /// Expects a streaming `argv` producing `lines`.
    pub fn expect_lines(&self, argv: &[&str], lines: &[&str]) -> &Self {
        self.push(
            argv,
            None,
            ScriptResponse::Lines(lines.iter().map(|l| (*l).to_owned()).collect()),
        )
    }

    fn push(&self, argv: &[&str], stdin: Option<Vec<u8>>, response: ScriptResponse) -> &Self {
        self.steps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(ScriptStep {
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                stdin,
                response,
            });
        self
    }

    /// Commands seen so far.
    pub fn seen(&self) -> Vec<CommandSpec> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Number of script steps not yet consumed.
    pub fn remaining(&self) -> usize {
        self.steps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn next(&self, spec: &CommandSpec) -> VirtResult<ScriptResponse> {
        self.seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(spec.clone());
        let step = self
            .steps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .ok_or_else(|| VirtError::Injected(format!("unexpected command {}", spec.display())))?;
        let argv: Vec<String> = spec.argv().iter().map(|s| (*s).to_owned()).collect();
        if argv != step.argv {
            return Err(VirtError::Injected(format!(
                "expected {:?}, got {:?}",
                step.argv, argv
            )));
        }
        if let Some(expected) = &step.stdin
            && spec.stdin.as_ref() != Some(expected)
        {
            return Err(VirtError::Injected("stdin mismatch".into()));
        }
        Ok(step.response)
    }
}

#[async_trait]
impl CommandRunner for ScriptedRunner {
    async fn run(&self, spec: &CommandSpec) -> VirtResult<CommandOutput> {
        match self.next(spec)? {
            ScriptResponse::Output(o) => Ok(o),
            ScriptResponse::SpawnError(r) => Err(VirtError::CommandSpawn {
                program: spec.program.clone(),
                reason: r,
            }),
            ScriptResponse::Lines(l) => Ok(CommandOutput::ok(l.join("\n"))),
        }
    }

    async fn stream_lines(&self, spec: &CommandSpec) -> VirtResult<LineStream> {
        match self.next(spec)? {
            ScriptResponse::Lines(lines) => {
                let (tx, rx) = mpsc::channel(lines.len().max(1));
                for l in lines {
                    let _ = tx.try_send(l);
                }
                Ok(LineStream::new(rx))
            }
            ScriptResponse::Output(o) => {
                let (tx, rx) = mpsc::channel(1024);
                for l in o.stdout.lines() {
                    let _ = tx.try_send(l.to_owned());
                }
                Ok(LineStream::new(rx))
            }
            ScriptResponse::SpawnError(r) => Err(VirtError::CommandSpawn {
                program: spec.program.clone(),
                reason: r,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain_xml::{DomainIdentity, DomainSpec, render_domain_xml};
    use crate::events::ObservedTransition;
    use std::path::Path;
    use vop_domain::config::VmResources;

    async fn managed() -> (FakeHypervisor, Uuid) {
        let hv = FakeHypervisor::new();
        let id = DomainIdentity::generate(Uuid::new_v4());
        let xml = render_domain_xml(&DomainSpec::standard(
            id,
            VmResources::default(),
            Path::new("/r"),
            None,
        ))
        .expect("xml");
        hv.define_domain(&xml).await.expect("define");
        (hv, id.uuid)
    }

    #[tokio::test]
    async fn lifecycle_and_events() {
        let (hv, uuid) = managed().await;
        let mut ev = hv.events().await.expect("events");
        assert_eq!(
            hv.domain_state(uuid).await.expect("state"),
            DomainState::ShutOff
        );
        hv.start(uuid).await.expect("start");
        assert!(hv.start(uuid).await.is_err(), "already running");
        assert_eq!(
            ev.next().await.and_then(|e| e.transition()),
            Some(ObservedTransition::Started)
        );
        assert_eq!(
            hv.link_state(uuid, "vop-wan").await.expect("link"),
            LinkState::Down
        );
        hv.set_link_state(uuid, "vop-wan", LinkState::Up)
            .await
            .expect("up");
        assert_eq!(
            hv.link_state(uuid, "vop-wan").await.expect("link"),
            LinkState::Up
        );
        assert!(
            hv.set_link_state(uuid, "nope0", LinkState::Up)
                .await
                .is_err()
        );
        assert!(hv.link_state(uuid, "nope0").await.is_err());

        hv.set_acpi_honored(false);
        assert_eq!(
            hv.shutdown_graceful(uuid, Duration::from_secs(1))
                .await
                .expect("sd"),
            ShutdownOutcome::TimedOut
        );
        hv.set_acpi_honored(true);
        assert_eq!(
            hv.shutdown_graceful(uuid, Duration::from_secs(1))
                .await
                .expect("sd"),
            ShutdownOutcome::Stopped
        );
        assert_eq!(
            hv.shutdown_graceful(uuid, Duration::from_secs(1))
                .await
                .expect("sd"),
            ShutdownOutcome::AlreadyStopped
        );
        assert!(
            hv.set_link_state(uuid, "vop-wan", LinkState::Up)
                .await
                .is_err(),
            "not running"
        );
        let auth = StopAuthorization::AutomaticRecovery { attempt: 1 };
        assert!(hv.destroy(uuid, &auth).await.is_err(), "not running");
        hv.start(uuid).await.expect("start");
        hv.destroy(uuid, &auth).await.expect("destroy");
        hv.start(uuid).await.expect("start");
        hv.inject_crash(uuid);
        assert_eq!(
            hv.domain_state(uuid).await.expect("state"),
            DomainState::ShutOff
        );
        assert_eq!(hv.domain(uuid).expect("d").starts, 3);
        let mut transitions = Vec::new();
        while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(10), ev.next()).await {
            transitions.push(e.transition());
        }
        assert!(transitions.contains(&Some(ObservedTransition::Stopped { crashed: true })));
        assert!(
            hv.calls()
                .iter()
                .any(|c| c.starts_with("destroy") && c.ends_with("recovery:1"))
        );
        hv.clear_calls();
        assert!(hv.calls().is_empty());
    }

    #[tokio::test]
    async fn identity_rules_and_failures() {
        let (hv, uuid) = managed().await;
        let xml = hv.domain_xml(uuid).await.expect("xml");
        // Redefine with same UUID/name is an update.
        hv.define_domain(&xml).await.expect("update");
        // Same name, other UUID: rejected like libvirt does.
        let other = xml.replace(&uuid.to_string(), &Uuid::new_v4().to_string());
        assert!(hv.define_domain(&other).await.is_err());
        // Same UUID, other name: rejected.
        let renamed = xml.replace("<name>vOPNsense</name>", "<name>other</name>");
        assert!(hv.define_domain(&renamed).await.is_err());
        assert!(
            hv.define_domain("<domain><name>x</name></domain>")
                .await
                .is_err()
        );
        assert!(
            hv.define_domain("<domain><uuid>6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b</uuid></domain>")
                .await
                .is_err()
        );

        let foreign = Uuid::new_v4();
        hv.add_foreign_domain("win11", foreign, DomainState::Paused);
        let all = hv.list_all_domains().await.expect("list");
        assert_eq!(all.len(), 2);
        assert!(
            all.iter()
                .any(|d| d.uuid == foreign && d.identity.is_none())
        );
        hv.set_state(foreign, DomainState::Running);
        assert_eq!(
            hv.domain_state(foreign).await.expect("s"),
            DomainState::Running
        );

        hv.fail_next("start", 1, "boom");
        assert!(matches!(hv.start(uuid).await, Err(VirtError::Injected(_))));
        hv.start(uuid).await.expect("second start works");
        let conf =
            OperatorConfirmation::verify("op", ConfirmableAction::Undefine, "undefine vOPNsense")
                .expect("c");
        assert!(hv.undefine_domain(uuid, &conf).await.is_err(), "active");
        assert!(
            hv.destroy(uuid, &StopAuthorization::Operator(conf.clone()))
                .await
                .is_err(),
            "an undefine confirmation does not authorize a forced stop"
        );
        let force = OperatorConfirmation::verify(
            "op",
            ConfirmableAction::ForceStop,
            "force-stop vOPNsense",
        )
        .expect("c");
        assert!(
            hv.undefine_domain(uuid, &force).await.is_err(),
            "wrong action"
        );
        hv.destroy(uuid, &StopAuthorization::Operator(force))
            .await
            .expect("destroy");
        hv.set_autostart(uuid, true).await.expect("autostart");
        let info = hv.dominfo(uuid).await.expect("info");
        assert!(info.autostart);
        assert_eq!(info.vcpus, Some(4));
        let st = hv.domstats(uuid).await.expect("stats");
        assert_eq!(st.state, Some(DomainState::ShutOff));
        hv.set_domstats(
            uuid,
            DomStats {
                domain: "custom".into(),
                ..DomStats::default()
            },
        );
        assert_eq!(hv.domstats(uuid).await.expect("stats").domain, "custom");
        hv.undefine_domain(uuid, &conf).await.expect("undefine");
        let missing = uuid;
        assert!(matches!(
            hv.domain_state(missing).await,
            Err(VirtError::DomainNotFound(_))
        ));
        assert!(hv.start(missing).await.is_err());
        assert!(hv.domain_xml(missing).await.is_err());
        assert!(hv.dominfo(missing).await.is_err());
        assert!(hv.domstats(missing).await.is_err());
        assert!(hv.set_autostart(missing, false).await.is_err());
        assert!(hv.shutdown_graceful(missing, Duration::ZERO).await.is_err());
        assert!(
            hv.destroy(
                missing,
                &StopAuthorization::AutomaticRecovery { attempt: 1 }
            )
            .await
            .is_err()
        );
        assert!(hv.undefine_domain(missing, &conf).await.is_err());
        assert!(hv.link_state(missing, "x").await.is_err());
        assert!(
            hv.set_link_state(missing, "x", LinkState::Up)
                .await
                .is_err()
        );
        hv.inject_crash(missing); // no-op
        hv.set_state(missing, DomainState::Running); // no-op
        assert_eq!(hv.console_socket_path(), PathBuf::from(CONSOLE_SOCKET));
        hv.emit(LifecycleEvent {
            at: None,
            domain: "x".into(),
            kind: DomainEventKind::Reboot,
        });
    }

    #[tokio::test]
    async fn networks() {
        let hv = FakeHypervisor::default();
        assert!(hv.network_info("n").await.expect("info").is_none());
        assert!(hv.start_network("n").await.is_err());
        assert!(hv.set_network_autostart("n", true).await.is_err());
        assert!(hv.network_xml("n").await.is_err());
        assert!(hv.define_network("<network/>").await.is_err());
        hv.define_network("<network><name>n</name><bridge name='b0'/></network>")
            .await
            .expect("def");
        hv.start_network("n").await.expect("start");
        assert!(hv.start_network("n").await.is_err());
        let i = hv.network_info("n").await.expect("info").expect("some");
        assert_eq!(i.bridge.as_deref(), Some("b0"));
        assert!(hv.undefine_network("n").await.is_err(), "active");
        hv.stop_network("n").await.expect("stop");
        assert!(hv.stop_network("n").await.is_err(), "not active");
        hv.undefine_network("n").await.expect("undefine");
        assert!(hv.undefine_network("n").await.is_err());
        assert!(hv.stop_network("n").await.is_err());
    }

    #[tokio::test]
    async fn rename_rules() {
        let (hv, uuid) = managed().await;
        hv.add_foreign_domain("taken", Uuid::new_v4(), DomainState::ShutOff);
        assert!(
            hv.rename_domain(uuid, "taken").await.is_err(),
            "name in use"
        );
        assert!(hv.rename_domain(uuid, "bad name").await.is_err());
        assert!(hv.rename_domain(Uuid::new_v4(), "x").await.is_err());
        hv.rename_domain(uuid, "old").await.expect("rename");
        let d = hv.domain(uuid).expect("d");
        assert_eq!(d.name, "old");
        assert!(d.xml.contains("<name>old</name>"));
        hv.start(uuid).await.expect("start");
        assert!(hv.rename_domain(uuid, "vOPNsense").await.is_err(), "active");
    }

    #[tokio::test]
    async fn scripted_runner() {
        let r = ScriptedRunner::new();
        r.expect(&["/bin/a", "x"], CommandOutput::ok("out"))
            .expect_stdin(&["/bin/b"], b"in", CommandOutput::ok(""))
            .expect_spawn_error(&["/bin/c"], "nope")
            .expect_lines(&["/bin/d"], &["l1", "l2"])
            .expect(&["/bin/e"], CommandOutput::ok("s1\ns2"))
            .expect_spawn_error(&["/bin/f"], "nope")
            .expect_lines(&["/bin/g"], &["a", "b"])
            .expect_stdin(&["/bin/h"], b"want", CommandOutput::ok(""));
        assert_eq!(r.remaining(), 8);
        assert_eq!(
            r.run(&CommandSpec::new("/bin/a", ["x"]))
                .await
                .expect("a")
                .stdout,
            "out"
        );
        assert!(
            r.run(&CommandSpec::new("/bin/b", Vec::<String>::new()).with_stdin("in"))
                .await
                .is_ok()
        );
        assert!(matches!(
            r.run(&CommandSpec::new("/bin/c", Vec::<String>::new()))
                .await,
            Err(VirtError::CommandSpawn { .. })
        ));
        let mut s = r
            .stream_lines(&CommandSpec::new("/bin/d", Vec::<String>::new()))
            .await
            .expect("d");
        assert_eq!(s.next_line().await.as_deref(), Some("l1"));
        let mut s = r
            .stream_lines(&CommandSpec::new("/bin/e", Vec::<String>::new()))
            .await
            .expect("e");
        assert_eq!(s.next_line().await.as_deref(), Some("s1"));
        assert!(
            r.stream_lines(&CommandSpec::new("/bin/f", Vec::<String>::new()))
                .await
                .is_err()
        );
        assert_eq!(
            r.run(&CommandSpec::new("/bin/g", Vec::<String>::new()))
                .await
                .expect("g")
                .stdout,
            "a\nb"
        );
        assert!(
            r.run(&CommandSpec::new("/bin/h", Vec::<String>::new()).with_stdin("other"))
                .await
                .is_err()
        );
        assert!(
            r.run(&CommandSpec::new("/bin/z", Vec::<String>::new()))
                .await
                .is_err(),
            "script exhausted"
        );
        r.expect(&["/bin/y"], CommandOutput::ok(""));
        assert!(
            r.run(&CommandSpec::new("/bin/x", Vec::<String>::new()))
                .await
                .is_err(),
            "argv mismatch"
        );
        assert_eq!(r.seen().len(), 10);
    }
}
