//! Requirements: VM-003, VM-005, FAIL-001, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42eeb252-2b63-45e2-90f9-ed0b08f53462
//! Typed libvirt domain events parsed from `virsh event --all --loop
//! --timestamp` (design D06, 13.1: "libvirt lifecycle events, immediate VM
//! failure").
//!
//! Line format (virsh `virshEventPrint`, with `--timestamp`):
//!
//! ```text
//! 2026-12-13 10:15:42.123+0000: event 'lifecycle' for domain 'vOPNsense': Stopped Crashed
//! 2026-12-13 10:15:43.001+0000: event 'reboot' for domain 'vOPNsense'
//! 2026-12-13 10:15:44.500+0000: event 'watchdog' for domain 'vOPNsense': none
//! ```

use crate::error::VirtError;
use crate::error::VirtResult;
use once_cell::sync::Lazy;
use regex::Regex;
use time::OffsetDateTime;
use time::macros::format_description;
use tokio::sync::mpsc;
use vop_domain::units::UtcTimestamp;

/// Lifecycle event type (`virDomainEventType`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LifecycleKind {
    /// Defined or updated.
    Defined,
    /// Undefined.
    Undefined,
    /// Started.
    Started,
    /// Paused.
    Suspended,
    /// Unpaused.
    Resumed,
    /// Stopped (detail says why).
    Stopped,
    /// Guest shutdown sequence (detail: `Finished`, `On guest request`, ...).
    Shutdown,
    /// Guest power-management suspend.
    PmSuspended,
    /// Guest crashed (panic device).
    Crashed,
    /// Unknown event string.
    Other(String),
}

impl LifecycleKind {
    fn parse(s: &str) -> Self {
        match s {
            "Defined" => LifecycleKind::Defined,
            "Undefined" => LifecycleKind::Undefined,
            "Started" => LifecycleKind::Started,
            "Suspended" => LifecycleKind::Suspended,
            "Resumed" => LifecycleKind::Resumed,
            "Stopped" => LifecycleKind::Stopped,
            "Shutdown" => LifecycleKind::Shutdown,
            "PMSuspended" => LifecycleKind::PmSuspended,
            "Crashed" => LifecycleKind::Crashed,
            other => LifecycleKind::Other(other.to_owned()),
        }
    }
}

/// Kind of a domain event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainEventKind {
    /// `lifecycle` with its event type and detail string (e.g. `Stopped`,
    /// `Destroyed`).
    Lifecycle {
        /// Event type.
        kind: LifecycleKind,
        /// Detail as printed by virsh (`Booted`, `Crashed`, `Failed`, ...).
        detail: String,
    },
    /// Guest reboot.
    Reboot,
    /// Watchdog fired; payload is the configured action (`none`).
    Watchdog {
        /// Action string.
        action: String,
    },
    /// Any other event (`io-error`, `device-removed`, `agent-lifecycle`,
    /// ...) kept verbatim.
    Other {
        /// Event name.
        name: String,
        /// Remainder of the line.
        detail: String,
    },
}

/// One event observed on the libvirt event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleEvent {
    /// libvirt timestamp (`None` if the line had none).
    pub at: Option<UtcTimestamp>,
    /// Domain name as printed (display only; never used as identity).
    pub domain: String,
    /// What happened.
    pub kind: DomainEventKind,
}

/// Simplified meaning of an event for the lifecycle state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservedTransition {
    /// The domain started running.
    Started,
    /// The domain stopped. `crashed` is true for `Stopped Crashed/Failed`.
    /// (`Crashed *` alone is not a stop: it is emitted while the domain is
    /// still active, before `Stopped Crashed`.)
    Stopped {
        /// Crash or failure reported by libvirt.
        crashed: bool,
    },
    /// The domain was paused.
    Paused,
    /// The domain resumed.
    Resumed,
    /// The guest watchdog expired (reported only, action `none`).
    WatchdogFired,
    /// The guest rebooted itself.
    Rebooted,
}

impl LifecycleEvent {
    /// Maps the event onto the transitions the controller reacts to; `None`
    /// for informational events (define, undefine, shutdown-in-progress, ...).
    pub fn transition(&self) -> Option<ObservedTransition> {
        match &self.kind {
            DomainEventKind::Lifecycle { kind, detail } => match kind {
                LifecycleKind::Started => Some(ObservedTransition::Started),
                LifecycleKind::Stopped => Some(ObservedTransition::Stopped {
                    crashed: matches!(detail.as_str(), "Crashed" | "Failed"),
                }),
                // A guest panic is reported while the domain still exists;
                // the stop itself follows as `Stopped Crashed` (on_crash =
                // destroy), which is the transition the lifecycle reacts to.
                LifecycleKind::Crashed => None,
                LifecycleKind::Suspended | LifecycleKind::PmSuspended => {
                    Some(ObservedTransition::Paused)
                }
                LifecycleKind::Resumed => Some(ObservedTransition::Resumed),
                _ => None,
            },
            DomainEventKind::Reboot => Some(ObservedTransition::Rebooted),
            DomainEventKind::Watchdog { .. } => Some(ObservedTransition::WatchdogFired),
            DomainEventKind::Other { .. } => None,
        }
    }
}

static LINE_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(
        r"^(?:(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}[+-]\d{4}): )?event '(?P<name>[A-Za-z0-9_-]+)' for domain '(?P<dom>.*?)'(?:: (?P<rest>.*))?$",
    )
    .ok()
});

fn parse_ts(ts: &str) -> Option<UtcTimestamp> {
    let fmt = format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:3][offset_hour sign:mandatory][offset_minute]"
    );
    OffsetDateTime::parse(ts, fmt)
        .ok()
        .map(UtcTimestamp::from_datetime)
}

/// Parses one line of `virsh event --loop --timestamp` output. Returns
/// `None` for lines that are not domain events (blank lines, `events
/// received: N`, network events).
pub fn parse_event_line(line: &str) -> Option<LifecycleEvent> {
    let caps = LINE_RE.as_ref()?.captures(line.trim_end())?;
    let name = caps.name("name")?.as_str();
    let domain = caps.name("dom")?.as_str().to_owned();
    let rest = caps
        .name("rest")
        .map(|m| m.as_str().trim())
        .unwrap_or_default();
    let at = caps.name("ts").and_then(|m| parse_ts(m.as_str()));
    let kind = match name {
        "lifecycle" => {
            let (k, d) = rest.split_once(' ').unwrap_or((rest, ""));
            DomainEventKind::Lifecycle {
                kind: LifecycleKind::parse(k),
                detail: d.trim().to_owned(),
            }
        }
        "reboot" => DomainEventKind::Reboot,
        "watchdog" => DomainEventKind::Watchdog {
            action: rest.to_owned(),
        },
        other => DomainEventKind::Other {
            name: other.to_owned(),
            detail: rest.to_owned(),
        },
    };
    Some(LifecycleEvent { at, domain, kind })
}

/// Parses a whole captured event log (fixtures, diagnostics).
pub fn parse_event_log(text: &str) -> Vec<LifecycleEvent> {
    text.lines().filter_map(parse_event_line).collect()
}

/// Stream of hypervisor events. Ends when the underlying event source stops
/// (e.g. libvirtd restarted); the controller then re-subscribes and
/// re-reads the domain state.
#[derive(Debug)]
pub struct EventStream {
    rx: mpsc::Receiver<LifecycleEvent>,
}

impl EventStream {
    /// Wraps a receiver.
    pub fn new(rx: mpsc::Receiver<LifecycleEvent>) -> Self {
        EventStream { rx }
    }

    /// Next event; `None` when the stream ended.
    pub async fn next(&mut self) -> Option<LifecycleEvent> {
        self.rx.recv().await
    }
}

/// Spawns a task that turns a line stream into an [`EventStream`]. Unparsed
/// lines are skipped.
pub fn spawn_line_parser(mut lines: crate::command::LineStream) -> VirtResult<EventStream> {
    let (tx, rx) = mpsc::channel(256);
    let handle = tokio::runtime::Handle::try_current()
        .map_err(|e| VirtError::invalid("runtime", format!("no tokio runtime: {e}")))?;
    handle.spawn(async move {
        while let Some(line) = lines.next_line().await {
            if let Some(ev) = parse_event_line(&line)
                && tx.send(ev).await.is_err()
            {
                break;
            }
        }
    });
    Ok(EventStream::new(rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = include_str!("testdata/virsh/event_loop.txt");

    #[test]
    fn parses_fixture() {
        let evs = parse_event_log(LOG);
        assert_eq!(evs.len(), 11);
        let first = &evs[0];
        assert_eq!(first.domain, "vOPNsense");
        assert_eq!(
            first.kind,
            DomainEventKind::Lifecycle {
                kind: LifecycleKind::Defined,
                detail: "Updated".into()
            }
        );
        assert_eq!(
            first.at.map(|t| t.to_rfc3339()).as_deref(),
            Some("2026-12-13T10:15:40.120Z")
        );
        assert_eq!(first.transition(), None);
        assert_eq!(evs[1].transition(), Some(ObservedTransition::Started));
        assert_eq!(evs[2].transition(), Some(ObservedTransition::WatchdogFired));
        assert_eq!(evs[3].transition(), Some(ObservedTransition::Rebooted));
        assert_eq!(
            evs[4].transition(),
            None,
            "Crashed Panicked precedes the stop"
        );
        assert_eq!(
            evs[5].transition(),
            Some(ObservedTransition::Stopped { crashed: true })
        );
        assert_eq!(
            evs[6].transition(),
            None,
            "Shutdown Finished is informational"
        );
        assert_eq!(
            evs[7].transition(),
            Some(ObservedTransition::Stopped { crashed: false })
        );
        assert_eq!(evs[8].transition(), Some(ObservedTransition::Paused));
        assert_eq!(evs[9].transition(), Some(ObservedTransition::Resumed));
        assert!(matches!(&evs[10].kind, DomainEventKind::Other { name, .. } if name == "io-error"));
        assert_eq!(evs[10].transition(), None);
        assert_eq!(evs[8].domain, "win 11 'dev'");
    }

    #[test]
    fn line_variants() {
        let e = parse_event_line("event 'lifecycle' for domain 'x': Started Booted").expect("ev");
        assert_eq!(e.at, None);
        let e = parse_event_line("event 'lifecycle' for domain 'x': Weird").expect("ev");
        assert_eq!(
            e.kind,
            DomainEventKind::Lifecycle {
                kind: LifecycleKind::Other("Weird".into()),
                detail: String::new()
            }
        );
        for (s, k) in [
            ("Undefined Removed", LifecycleKind::Undefined),
            ("PMSuspended Memory", LifecycleKind::PmSuspended),
        ] {
            let e =
                parse_event_line(&format!("event 'lifecycle' for domain 'x': {s}")).expect("ev");
            assert!(matches!(e.kind, DomainEventKind::Lifecycle { kind, .. } if kind == k));
        }
        let pm =
            parse_event_line("event 'lifecycle' for domain 'x': PMSuspended Memory").expect("ev");
        assert_eq!(pm.transition(), Some(ObservedTransition::Paused));
        assert!(parse_event_line("events received: 4").is_none());
        assert!(parse_event_line("").is_none());
        assert!(parse_event_line("event 'lifecycle' for network 'default': Started").is_none());
        // Malformed timestamp: the line still parses, without a time.
        let e = parse_event_line("2026-13-99 99:99:99.000+0000: event 'reboot' for domain 'x'")
            .expect("ev");
        assert_eq!(e.at, None);
    }

    #[tokio::test]
    async fn line_parser_task() {
        let (tx, rx) = mpsc::channel(8);
        let mut s = spawn_line_parser(crate::command::LineStream::new(rx)).expect("spawn");
        tx.send("garbage".into()).await.ok();
        tx.send("event 'reboot' for domain 'vOPNsense'".into())
            .await
            .ok();
        drop(tx);
        let ev = s.next().await.expect("event");
        assert_eq!(ev.kind, DomainEventKind::Reboot);
        assert!(s.next().await.is_none());
    }

    #[test]
    fn line_parser_needs_runtime() {
        let (_tx, rx) = mpsc::channel(1);
        assert!(spawn_line_parser(crate::command::LineStream::new(rx)).is_err());
    }
}
