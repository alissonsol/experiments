//! Requirements: SEC-004, SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4255f895-40dc-431d-9e6a-99ff31e86b57
//!
//! IDS rule exceptions (SEC-004, design 14.2): per-scope suppressions and
//! rate thresholds rendered into Suricata's `threshold.config`, and rule
//! disables fed to [`crate::approvals`]. Every exception keeps its author,
//! time and reason (the domain [`Exception`] record) and the compiled
//! result reports the outcome to store back.
//!
//! Only exceptions whose control is [`ControlKind::IdsRule`] are compiled
//! here; any other control is listed in
//! [`CompiledExceptions::other_controls`] and has no effect on IDS output.
//! An IDS exception only ever affects the one signature it names: it can
//! never emit `gen_id 0`/`sig_id 0` (all signatures), never suppress for
//! `any`/`/0` (that would be a disable in disguise), and a disable needs an
//! explicit whole-address-space scope.
//!
//! Value grammar (the `value` field of the exception):
//!
//! ```text
//! [disable:][<source>:]sid:<sid>[@by_src|@by_dst|@by_either][;limit=<count>/<seconds>]
//! ```
//!
//! * `sid:2013028` with an IP/network/client scope suppresses the
//!   signature for those addresses whichever side of the alert they are on
//!   (`track by_either`, the default, so response-direction signatures
//!   such as `to_client`/`file_data` are suppressed too);
//! * `sid:2013028@by_src` / `@by_dst` restricts the match to one side;
//! * `sid:2013028;limit=1/60` is an explicitly **global** noise-control
//!   exception: Suricata thresholds cannot be restricted to addresses, so
//!   `limit=` is only accepted with the whole-address-space scope
//!   (`0.0.0.0/0` or `::/0`) and emits only a `threshold ... type limit`
//!   line (track `by_src` unless `@by_dst` is given); with any narrower
//!   scope it is rejected ([`ExceptionError::LimitNotGlobal`]);
//! * `disable:sid:2013028` (scope `0.0.0.0/0` or `::/0`) disables the rule;
//! * `<source>` (e.g. `et_open`) disambiguates a SID present in several
//!   sources.

use crate::inventory::{Inventory, RuleKey};
use crate::net::Cidr;
use crate::rules::RuleOrigin;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use vop_domain::ids::{ClientId, ExceptionId};
use vop_domain::policy::{ControlKind, Exception, ExceptionScope};
use vop_domain::units::UtcTimestamp;

/// Suricata `track` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Track {
    /// `by_src`.
    BySrc,
    /// `by_dst`.
    ByDst,
    /// `by_either` (suppressions only).
    ByEither,
}

impl Track {
    /// Keyword.
    pub fn as_str(self) -> &'static str {
        match self {
            Track::BySrc => "by_src",
            Track::ByDst => "by_dst",
            Track::ByEither => "by_either",
        }
    }
}

/// Parsed exception value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdsExceptionValue {
    /// Disable instead of suppress.
    pub disable: bool,
    /// Optional source qualifier.
    pub source: Option<RuleOrigin>,
    /// Signature ID.
    pub sid: u32,
    /// Explicit tracking (`None`: `by_either` for a suppression, `by_src`
    /// for a limit).
    pub track: Option<Track>,
    /// Optional `(count, seconds)` threshold of type `limit` (global).
    pub limit: Option<(u32, u32)>,
}

/// Exception compilation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum ExceptionError {
    /// Author or reason missing (SEC-004 requires both).
    #[error("author and reason are required")]
    MissingAudit,
    /// The value does not follow the grammar.
    #[error("invalid IDS exception value {0:?}")]
    InvalidValue(String),
    /// The SID is not in the inventory.
    #[error("sid {0} is not in the rule inventory")]
    UnknownSid(u32),
    /// The SID exists in several sources and no source was given.
    #[error("sid {0} exists in several sources; qualify it with a source")]
    AmbiguousSid(u32),
    /// IDS exceptions need an address scope, not a domain.
    #[error("IDS exceptions need an IP, network or client scope")]
    NotAddressScope,
    /// The client has no known address.
    #[error("client {0} has no known address")]
    NoClientAddresses(ClientId),
    /// A suppression for every address.
    #[error("a suppression for the whole address space is a disable; use disable: explicitly")]
    TooBroad,
    /// A disable with a partial scope.
    #[error("disable requires the scope 0.0.0.0/0 or ::/0")]
    DisableNeedsGlobalScope,
    /// A rate limit with a partial scope: Suricata thresholds apply to
    /// every host, so a scoped limit would silently reduce visibility for
    /// the whole network.
    #[error("limit= applies to every host; it requires the scope 0.0.0.0/0 or ::/0")]
    LimitNotGlobal,
}

fn parse_err(v: &str) -> ExceptionError {
    ExceptionError::InvalidValue(v.to_owned())
}

/// Parses an IDS exception value.
pub fn parse_value(value: &str) -> Result<IdsExceptionValue, ExceptionError> {
    let v = value.trim();
    let (main, limit) = match v.split_once(";limit=") {
        Some((m, l)) => {
            let (c, s) = l.split_once('/').ok_or_else(|| parse_err(value))?;
            let c: u32 = c.trim().parse().map_err(|_| parse_err(value))?;
            let s: u32 = s.trim().parse().map_err(|_| parse_err(value))?;
            if c == 0 || s == 0 {
                return Err(parse_err(value));
            }
            (m, Some((c, s)))
        }
        None => (v, None),
    };
    let (main, track) = match main.split_once('@') {
        Some((m, "by_src")) => (m, Some(Track::BySrc)),
        Some((m, "by_dst")) => (m, Some(Track::ByDst)),
        Some((m, "by_either")) => (m, Some(Track::ByEither)),
        Some(_) => return Err(parse_err(value)),
        None => (main, None),
    };
    let mut tokens: Vec<&str> = main.split(':').collect();
    let disable = tokens.first() == Some(&"disable");
    if disable {
        tokens.remove(0);
    }
    let source = match tokens.as_slice() {
        [src, "sid", _] => Some(src.parse::<RuleOrigin>().map_err(|_| parse_err(value))?),
        ["sid", _] => None,
        _ => return Err(parse_err(value)),
    };
    let sid: u32 = tokens
        .last()
        .and_then(|t| t.parse().ok())
        .filter(|s| *s > 0)
        .ok_or_else(|| parse_err(value))?;
    if (disable && (limit.is_some() || track.is_some()))
        || (limit.is_some() && track == Some(Track::ByEither))
    {
        return Err(parse_err(value));
    }
    Ok(IdsExceptionValue {
        disable,
        source,
        sid,
        track,
        limit,
    })
}

/// One `suppress` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    /// Exception.
    pub exception_id: ExceptionId,
    /// Generator ID.
    pub gen_id: u32,
    /// Signature ID.
    pub sig_id: u32,
    /// Tracking.
    pub track: Track,
    /// Address or network.
    pub target: Cidr,
}

/// One `threshold ... type limit` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Threshold {
    /// Exception.
    pub exception_id: ExceptionId,
    /// Generator ID.
    pub gen_id: u32,
    /// Signature ID.
    pub sig_id: u32,
    /// Tracking.
    pub track: Track,
    /// Count.
    pub count: u32,
    /// Seconds.
    pub seconds: u32,
}

/// Effect of an applied exception.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExceptionEffect {
    /// Suppressed for the listed targets.
    Suppressed {
        /// Signature.
        sid: u32,
        /// Targets.
        targets: Vec<Cidr>,
    },
    /// Rule disabled.
    Disabled {
        /// Rules.
        rules: Vec<RuleKey>,
    },
    /// Global rate limit (every host).
    RateLimited {
        /// Signature.
        sid: u32,
        /// Count.
        count: u32,
        /// Seconds.
        seconds: u32,
    },
}

/// An applied exception with the outcome text to record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedException {
    /// Exception.
    pub id: ExceptionId,
    /// Author (copied for the audit view).
    pub author: String,
    /// Creation time.
    pub created_at: UtcTimestamp,
    /// Reason.
    pub reason: String,
    /// Effect.
    pub effect: ExceptionEffect,
    /// Outcome text for `exception.outcome`.
    pub outcome: String,
}

/// A rejected exception.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedException {
    /// Exception.
    pub id: ExceptionId,
    /// Why.
    pub error: ExceptionError,
}

/// Compiled IDS exceptions.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CompiledExceptions {
    /// Suppressions.
    pub suppressions: Vec<Suppression>,
    /// Thresholds.
    pub thresholds: Vec<Threshold>,
    /// Disabled rules.
    pub disabled: BTreeSet<RuleKey>,
    /// Applied exceptions.
    pub applied: Vec<AppliedException>,
    /// Rejected exceptions.
    pub rejected: Vec<RejectedException>,
    /// Exceptions for other controls (untouched here).
    pub other_controls: Vec<ExceptionId>,
    /// IDS exceptions not active at compile time.
    pub inactive: Vec<ExceptionId>,
}

fn targets(
    scope: &ExceptionScope,
    client_addrs: &dyn Fn(&ClientId) -> Vec<IpAddr>,
) -> Result<Vec<Cidr>, ExceptionError> {
    match scope {
        ExceptionScope::Domain { .. } => Err(ExceptionError::NotAddressScope),
        ExceptionScope::Ip { addr } => Ok(vec![Cidr::host(*addr)]),
        ExceptionScope::Network { cidr } => cidr
            .to_string()
            .parse::<Cidr>()
            .map(|c| vec![c])
            .map_err(|_| ExceptionError::NotAddressScope),
        ExceptionScope::Client { client_id } => {
            let mut v: Vec<Cidr> = client_addrs(client_id)
                .into_iter()
                .map(Cidr::host)
                .collect();
            v.sort();
            v.dedup();
            if v.is_empty() {
                Err(ExceptionError::NoClientAddresses(*client_id))
            } else {
                Ok(v)
            }
        }
    }
}

fn compile_one(
    e: &Exception,
    inv: &Inventory,
    by_sid: &BTreeMap<u32, Vec<RuleKey>>,
    client_addrs: &dyn Fn(&ClientId) -> Vec<IpAddr>,
    out: &mut CompiledExceptions,
) -> Result<(), ExceptionError> {
    if e.author.trim().is_empty() || e.reason.trim().is_empty() {
        return Err(ExceptionError::MissingAudit);
    }
    let v = parse_value(&e.value)?;
    let keys: Vec<RuleKey> = match &v.source {
        Some(src) => {
            let k = RuleKey::new(src.clone(), v.sid);
            if inv.get(&k).is_none() {
                return Err(ExceptionError::UnknownSid(v.sid));
            }
            vec![k]
        }
        None => by_sid.get(&v.sid).cloned().unwrap_or_default(),
    };
    let gen_id = match keys.as_slice() {
        [] => return Err(ExceptionError::UnknownSid(v.sid)),
        [k] => inv.get(k).map_or(1, |r| r.gid),
        _ => return Err(ExceptionError::AmbiguousSid(v.sid)),
    };
    let tg = targets(&e.scope, client_addrs)?;
    let applied = |effect: ExceptionEffect, outcome: String| AppliedException {
        id: e.id,
        author: e.author.clone(),
        created_at: e.created_at,
        reason: e.reason.clone(),
        effect,
        outcome,
    };
    if v.disable {
        if !tg.iter().all(Cidr::is_everything) {
            return Err(ExceptionError::DisableNeedsGlobalScope);
        }
        out.disabled.extend(keys.iter().cloned());
        let names: Vec<String> = keys.iter().map(ToString::to_string).collect();
        out.applied.push(applied(
            ExceptionEffect::Disabled { rules: keys },
            format!("rule {} disabled", names.join(", ")),
        ));
        return Ok(());
    }
    let global = tg.iter().all(Cidr::is_everything);
    if let Some((count, seconds)) = v.limit {
        if !global {
            return Err(ExceptionError::LimitNotGlobal);
        }
        let track = v.track.unwrap_or(Track::BySrc);
        out.thresholds.push(Threshold {
            exception_id: e.id,
            gen_id,
            sig_id: v.sid,
            track,
            count,
            seconds,
        });
        out.applied.push(applied(
            ExceptionEffect::RateLimited { sid: v.sid, count, seconds },
            format!(
                "sid {} limited to {count} alert(s) per {seconds} s, {}, for every host (global noise control)",
                v.sid,
                track.as_str()
            ),
        ));
        return Ok(());
    }
    if tg.iter().any(Cidr::is_everything) {
        return Err(ExceptionError::TooBroad);
    }
    let track = v.track.unwrap_or(Track::ByEither);
    for t in &tg {
        out.suppressions.push(Suppression {
            exception_id: e.id,
            gen_id,
            sig_id: v.sid,
            track,
            target: *t,
        });
    }
    let list: Vec<String> = tg.iter().map(ToString::to_string).collect();
    let outcome = format!(
        "sid {} suppressed {} for {}",
        v.sid,
        track.as_str(),
        list.join(", ")
    );
    out.applied.push(applied(
        ExceptionEffect::Suppressed {
            sid: v.sid,
            targets: tg,
        },
        outcome,
    ));
    Ok(())
}

/// Compiles every exception active at `now`. `client_addrs` resolves a
/// client scope to its currently bound addresses.
pub fn compile(
    exceptions: &[Exception],
    now: UtcTimestamp,
    inv: &Inventory,
    client_addrs: &dyn Fn(&ClientId) -> Vec<IpAddr>,
) -> CompiledExceptions {
    let mut out = CompiledExceptions::default();
    let by_sid = inv.sid_index();
    for e in exceptions {
        if e.control != ControlKind::IdsRule {
            out.other_controls.push(e.id);
            continue;
        }
        if !e.is_active(now) {
            out.inactive.push(e.id);
            continue;
        }
        if let Err(error) = compile_one(e, inv, &by_sid, client_addrs, &mut out) {
            out.rejected.push(RejectedException { id: e.id, error });
        }
    }
    out
}

fn sanitize_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Renders `threshold.config`. Lines are grouped per exception and
/// preceded by an audit comment (id, author, time, reason).
pub fn render_threshold_config(c: &CompiledExceptions) -> String {
    let mut s = String::from(
        "# Requirements: SEC-004\n# vOPNsense IDS exceptions (threshold.config). Generated by vop-filtering; do not edit.\n",
    );
    for a in &c.applied {
        let sup: Vec<&Suppression> = c
            .suppressions
            .iter()
            .filter(|x| x.exception_id == a.id)
            .collect();
        let thr: Vec<&Threshold> = c
            .thresholds
            .iter()
            .filter(|x| x.exception_id == a.id)
            .collect();
        if sup.is_empty() && thr.is_empty() {
            continue;
        }
        let _ = writeln!(
            s,
            "\n# exception {} by {} at {}: {}",
            a.id,
            sanitize_comment(&a.author),
            a.created_at.to_rfc3339(),
            sanitize_comment(&a.reason)
        );
        for x in sup {
            let _ = writeln!(
                s,
                "suppress gen_id {}, sig_id {}, track {}, ip {}",
                x.gen_id,
                x.sig_id,
                x.track.as_str(),
                x.target
            );
        }
        for x in thr {
            let _ = writeln!(
                s,
                "threshold gen_id {}, sig_id {}, type limit, track {}, count {}, seconds {}",
                x.gen_id,
                x.sig_id,
                x.track.as_str(),
                x.count,
                x.seconds
            );
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{inv_rule, ts};
    use vop_domain::units::UtcTimestamp;

    fn exc(scope: ExceptionScope, control: ControlKind, value: &str) -> Exception {
        Exception {
            id: ExceptionId::new(),
            scope,
            control,
            value: value.into(),
            author: "op".into(),
            created_at: ts(),
            expires_at: None,
            reason: "noisy scanner".into(),
            outcome: None,
        }
    }

    fn net(s: &str) -> ExceptionScope {
        ExceptionScope::Network {
            cidr: s.parse().expect("net"),
        }
    }

    #[test]
    fn value_grammar() {
        let v = parse_value("sid:5").expect("v");
        assert_eq!(
            v,
            IdsExceptionValue {
                disable: false,
                source: None,
                sid: 5,
                track: None,
                limit: None
            }
        );
        let v = parse_value("disable:et_open:sid:7").expect("v");
        assert!(v.disable);
        assert_eq!(v.source, Some(RuleOrigin::EtOpen));
        let v = parse_value("sid:9@by_dst;limit=2/60").expect("v");
        assert_eq!((v.track, v.limit), (Some(Track::ByDst), Some((2, 60))));
        assert_eq!(
            parse_value("sid:9@by_either").expect("v").track,
            Some(Track::ByEither)
        );
        assert_eq!(
            parse_value("sid:9@by_src").expect("v").track,
            Some(Track::BySrc)
        );
        for bad in [
            "",
            "sid:",
            "sid:0",
            "sid:x",
            "foo:bar:sid:1",
            "sid:1@by_any",
            "sid:1;limit=0/5",
            "sid:1;limit=2",
            "sid:1;limit=a/5",
            "sid:1;limit=1/b",
            "disable:sid:1;limit=1/1",
            "sid:1:2",
            "gid:1",
            "disable:sid:1@by_src",
            "sid:1@by_either;limit=1/1",
        ] {
            assert!(parse_value(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn compiles_suppressions_disables_and_rejections() {
        let inv = Inventory::build(
            vec![
                inv_rule(RuleOrigin::EtOpen, 100, 1, "a", None),
                inv_rule(RuleOrigin::EtOpen, 200, 1, "b", None),
                inv_rule(RuleOrigin::EtOpen, 300, 1, "c", None),
                inv_rule(RuleOrigin::AbuseChSslbl, 300, 1, "c2", None),
            ],
            ts(),
        );
        let client = ClientId::new();
        let unknown_client = ClientId::new();
        let resolver = move |c: &ClientId| -> Vec<IpAddr> {
            if *c == client {
                vec![
                    "192.168.1.20".parse().expect("ip"),
                    "2001:db8::20".parse().expect("ip"),
                    "192.168.1.20".parse().expect("ip"),
                ]
            } else {
                vec![]
            }
        };
        let mut expired = exc(net("10.0.0.0/8"), ControlKind::IdsRule, "sid:100");
        expired.expires_at = Some(UtcTimestamp(ts().0 - 1));
        let mut no_reason = exc(net("10.0.0.0/8"), ControlKind::IdsRule, "sid:100");
        no_reason.reason = " ".into();
        let list = vec![
            exc(net("192.168.20.0/24"), ControlKind::IdsRule, "sid:100"),
            exc(
                ExceptionScope::Ip {
                    addr: "203.0.113.9".parse().expect("ip"),
                },
                ControlKind::IdsRule,
                "sid:100@by_dst",
            ),
            exc(
                ExceptionScope::Client { client_id: client },
                ControlKind::IdsRule,
                "sid:200",
            ),
            exc(
                net("0.0.0.0/0"),
                ControlKind::IdsRule,
                "disable:et_open:sid:300",
            ),
            exc(net("0.0.0.0/0"), ControlKind::Fw, "sid:100"),
            exc(net("10.0.0.0/8"), ControlKind::Av, "disable:sid:100"),
            expired,
            no_reason,
            exc(net("0.0.0.0/0"), ControlKind::IdsRule, "sid:100"),
            exc(net("10.0.0.0/8"), ControlKind::IdsRule, "disable:sid:100"),
            exc(net("10.0.0.0/8"), ControlKind::IdsRule, "sid:300"),
            exc(net("10.0.0.0/8"), ControlKind::IdsRule, "sid:999"),
            exc(net("10.0.0.0/8"), ControlKind::IdsRule, "vop_test:sid:100"),
            exc(
                ExceptionScope::Domain {
                    name: "example.org".into(),
                },
                ControlKind::IdsRule,
                "sid:100",
            ),
            exc(
                ExceptionScope::Client {
                    client_id: unknown_client,
                },
                ControlKind::IdsRule,
                "sid:100",
            ),
            exc(net("10.0.0.0/8"), ControlKind::IdsRule, "nonsense"),
            // A scoped limit would apply to every host: rejected.
            exc(
                net("192.168.20.0/24"),
                ControlKind::IdsRule,
                "sid:100;limit=1/60",
            ),
            // The explicitly global noise-control form is accepted.
            exc(net("::/0"), ControlKind::IdsRule, "sid:200;limit=1/60"),
        ];
        let c = compile(&list, ts(), &inv, &resolver);
        assert_eq!(c.other_controls, vec![list[4].id, list[5].id]);
        assert_eq!(c.inactive, vec![list[6].id]);
        assert_eq!(c.disabled, [RuleKey::new(RuleOrigin::EtOpen, 300)].into());
        assert_eq!(c.suppressions.len(), 4);
        assert_eq!(c.thresholds.len(), 1);
        assert_eq!(c.applied.len(), 5);
        let errs: Vec<ExceptionError> = c.rejected.iter().map(|r| r.error.clone()).collect();
        assert_eq!(
            errs,
            vec![
                ExceptionError::MissingAudit,
                ExceptionError::TooBroad,
                ExceptionError::DisableNeedsGlobalScope,
                ExceptionError::AmbiguousSid(300),
                ExceptionError::UnknownSid(999),
                ExceptionError::UnknownSid(100),
                ExceptionError::NotAddressScope,
                ExceptionError::NoClientAddresses(unknown_client),
                ExceptionError::InvalidValue("nonsense".into()),
                ExceptionError::LimitNotGlobal,
            ]
        );
        assert!(c.applied[3].outcome.contains("disabled"));
        assert!(
            c.applied[4]
                .outcome
                .contains("for every host (global noise control)")
        );
        assert_eq!(
            c.applied[4].effect,
            ExceptionEffect::RateLimited {
                sid: 200,
                count: 1,
                seconds: 60
            }
        );
        for s in &c.suppressions {
            assert!(s.sig_id != 0 && s.gen_id != 0 && !s.target.is_everything());
        }

        let text = render_threshold_config(&c);
        assert!(
            text.contains("suppress gen_id 1, sig_id 100, track by_either, ip 192.168.20.0/24\n")
        );
        assert!(text.contains("suppress gen_id 1, sig_id 100, track by_dst, ip 203.0.113.9/32\n"));
        assert!(
            text.contains("suppress gen_id 1, sig_id 200, track by_either, ip 192.168.1.20/32\n")
        );
        assert!(
            text.contains("suppress gen_id 1, sig_id 200, track by_either, ip 2001:db8::20/128\n")
        );
        assert!(text.contains(
            "threshold gen_id 1, sig_id 200, type limit, track by_src, count 1, seconds 60\n"
        ));
        assert!(
            !text.contains("threshold gen_id 1, sig_id 100"),
            "scoped limit rejected"
        );
        assert!(text.contains("by op at 2026-12-13T10:15:42"));
        assert!(
            !text.contains("sig_id 300"),
            "disables are not suppressions"
        );
        assert!(!text.contains("sig_id 0"));
        for e in errs {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn comments_are_single_line() {
        let inv = Inventory::build(vec![inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None)], ts());
        let mut e = exc(net("10.1.0.0/16"), ControlKind::IdsRule, "sid:1");
        e.reason = "line1\nsuppress gen_id 0, sig_id 0".into();
        let c = compile(&[e], ts(), &inv, &|_| vec![]);
        let text = render_threshold_config(&c);
        assert!(!text.lines().any(|l| l.starts_with("suppress gen_id 0")));
        assert_eq!(Track::ByDst.as_str(), "by_dst");
        assert_eq!(Track::ByEither.as_str(), "by_either");
    }
}
