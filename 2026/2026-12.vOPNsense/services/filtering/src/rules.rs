//! Requirements: SEC-001, SEC-002, SEC-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4247155a-071a-4990-bd82-f06f2af26ac0
//!
//! Suricata rule parser for inventory metadata (design 14.2): action,
//! header, `msg`, `sid`, `gid`, `rev`, `classtype`, `priority`, `metadata`
//! and `reference`. The parser is robust to multi-option rules, escaped
//! semicolons and quotes, rules continued over several lines with a
//! trailing backslash, and commented-out (disabled) rules as shipped by
//! ET Open. Each rule is tagged with its [`RuleOrigin`] (ET Open, abuse.ch
//! SSLBL/URLhaus/ThreatFox, the vOPNsense test signatures, or a custom
//! source).
//!
//! The parser keeps every option's raw text so a rule can be re-emitted
//! with a changed action and extra metadata ([`ParsedRule::render_with`]),
//! which the payload rule renderer uses.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;
use vop_domain::config::RuleSource;

/// Where a rule comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum RuleOrigin {
    /// Emerging Threats Open.
    EtOpen,
    /// abuse.ch SSL Blacklist.
    AbuseChSslbl,
    /// abuse.ch URLhaus.
    AbuseChUrlhaus,
    /// abuse.ch ThreatFox.
    AbuseChThreatfox,
    /// vOPNsense benign test signatures (`tests/fixtures/suricata/vop-test.rules`).
    VopTest,
    /// Another local source; the name is limited to `[a-z0-9_-]`.
    Custom(String),
}

/// Error for an unknown origin key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown rule origin {0:?}")]
pub struct UnknownOrigin(pub String);

impl RuleOrigin {
    /// Stable key used in the inventory, in `ids_rule_policy.source` and in
    /// the `vop_source` rule metadata: `et_open`, `abuse_ch_sslbl`,
    /// `abuse_ch_urlhaus`, `abuse_ch_threatfox`, `vop_test`, `custom_<name>`.
    pub fn key(&self) -> String {
        match self {
            RuleOrigin::EtOpen => "et_open".into(),
            RuleOrigin::AbuseChSslbl => "abuse_ch_sslbl".into(),
            RuleOrigin::AbuseChUrlhaus => "abuse_ch_urlhaus".into(),
            RuleOrigin::AbuseChThreatfox => "abuse_ch_threatfox".into(),
            RuleOrigin::VopTest => "vop_test".into(),
            RuleOrigin::Custom(n) => format!("custom_{n}"),
        }
    }

    /// Builds a custom origin, sanitising the name to `[a-z0-9_-]`.
    pub fn custom(name: &str) -> RuleOrigin {
        let n: String = name
            .chars()
            .map(|c| c.to_ascii_lowercase())
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        RuleOrigin::Custom(if n.is_empty() { "local".into() } else { n })
    }

    /// The configured rule source this origin belongs to, if any.
    pub fn to_domain(&self) -> Option<RuleSource> {
        match self {
            RuleOrigin::EtOpen => Some(RuleSource::EtOpen),
            RuleOrigin::AbuseChSslbl => Some(RuleSource::AbuseChSslbl),
            RuleOrigin::AbuseChUrlhaus => Some(RuleSource::AbuseChUrlhaus),
            RuleOrigin::AbuseChThreatfox => Some(RuleSource::AbuseChThreatfox),
            RuleOrigin::VopTest | RuleOrigin::Custom(_) => None,
        }
    }

    /// Origin of a configured rule source.
    pub fn from_domain(s: RuleSource) -> RuleOrigin {
        match s {
            RuleSource::EtOpen => RuleOrigin::EtOpen,
            RuleSource::AbuseChSslbl => RuleOrigin::AbuseChSslbl,
            RuleSource::AbuseChUrlhaus => RuleOrigin::AbuseChUrlhaus,
            RuleSource::AbuseChThreatfox => RuleOrigin::AbuseChThreatfox,
        }
    }

    /// Classifies a rule by the file (delivery channel) it came from.
    ///
    /// Only the file name decides the origin: a file that is not one of the
    /// known source files is [`RuleOrigin::Custom`] whatever its rules'
    /// messages say, so a local rule whose `msg` starts with `ET ` can never
    /// pose as an ET Open rule (and inherit an ET approval).
    pub fn classify(file_name: &str) -> RuleOrigin {
        let base = file_name
            .rsplit('/')
            .next()
            .unwrap_or(file_name)
            .to_ascii_lowercase();
        let stem = base.strip_suffix(".rules").unwrap_or(&base);
        if stem.starts_with("emerging")
            || stem.starts_with("et-open")
            || stem.starts_with("et_open")
            || crate::ids_policy::source_files(RuleSource::EtOpen).contains(&base.as_str())
        {
            return RuleOrigin::EtOpen;
        }
        if stem.contains("sslblacklist")
            || stem.contains("sslipblacklist")
            || stem.contains("sslbl")
        {
            return RuleOrigin::AbuseChSslbl;
        }
        if stem.contains("urlhaus") {
            return RuleOrigin::AbuseChUrlhaus;
        }
        if stem.contains("threatfox") {
            return RuleOrigin::AbuseChThreatfox;
        }
        if stem == "vop-test" || stem == "vop_test" {
            return RuleOrigin::VopTest;
        }
        RuleOrigin::custom(stem)
    }

    /// Best-effort origin guess from a rule message, for labelling events
    /// whose rule is not in the inventory. Never used for policy decisions.
    pub fn guess_from_msg(msg: &str) -> Option<RuleOrigin> {
        if msg.starts_with("ET ") {
            Some(RuleOrigin::EtOpen)
        } else if msg.starts_with("SSLBL") || msg.contains("SSL Fingerprint Blacklist") {
            Some(RuleOrigin::AbuseChSslbl)
        } else if msg.starts_with("URLhaus") {
            Some(RuleOrigin::AbuseChUrlhaus)
        } else if msg.starts_with("ThreatFox") {
            Some(RuleOrigin::AbuseChThreatfox)
        } else if msg.starts_with("VOPNSENSE TEST") {
            Some(RuleOrigin::VopTest)
        } else {
            None
        }
    }
}

impl fmt::Display for RuleOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key())
    }
}

impl FromStr for RuleOrigin {
    type Err = UnknownOrigin;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "et_open" => RuleOrigin::EtOpen,
            "abuse_ch_sslbl" => RuleOrigin::AbuseChSslbl,
            "abuse_ch_urlhaus" => RuleOrigin::AbuseChUrlhaus,
            "abuse_ch_threatfox" => RuleOrigin::AbuseChThreatfox,
            "vop_test" => RuleOrigin::VopTest,
            other => match other.strip_prefix("custom_") {
                Some(n)
                    if !n.is_empty()
                        && n.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                        }) =>
                {
                    RuleOrigin::Custom(n.to_owned())
                }
                _ => return Err(UnknownOrigin(s.to_owned())),
            },
        })
    }
}

impl TryFrom<String> for RuleOrigin {
    type Error = UnknownOrigin;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<RuleOrigin> for String {
    fn from(o: RuleOrigin) -> String {
        o.key()
    }
}

/// Rule action keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// `alert`.
    Alert,
    /// `drop`.
    Drop,
    /// `reject`.
    Reject,
    /// `rejectsrc`.
    Rejectsrc,
    /// `rejectdst`.
    Rejectdst,
    /// `rejectboth`.
    Rejectboth,
    /// `pass`.
    Pass,
    /// `config`.
    Config,
}

impl RuleAction {
    /// Keyword as written in a rule.
    pub fn keyword(self) -> &'static str {
        match self {
            RuleAction::Alert => "alert",
            RuleAction::Drop => "drop",
            RuleAction::Reject => "reject",
            RuleAction::Rejectsrc => "rejectsrc",
            RuleAction::Rejectdst => "rejectdst",
            RuleAction::Rejectboth => "rejectboth",
            RuleAction::Pass => "pass",
            RuleAction::Config => "config",
        }
    }

    /// True for actions that stop traffic in IPS mode.
    pub fn is_blocking(self) -> bool {
        matches!(
            self,
            RuleAction::Drop
                | RuleAction::Reject
                | RuleAction::Rejectsrc
                | RuleAction::Rejectdst
                | RuleAction::Rejectboth
        )
    }

    fn parse(s: &str) -> Option<RuleAction> {
        Some(match s {
            "alert" => RuleAction::Alert,
            "drop" => RuleAction::Drop,
            "reject" => RuleAction::Reject,
            "rejectsrc" => RuleAction::Rejectsrc,
            "rejectdst" => RuleAction::Rejectdst,
            "rejectboth" => RuleAction::Rejectboth,
            "pass" => RuleAction::Pass,
            "config" => RuleAction::Config,
            _ => return None,
        })
    }
}

/// Rule header (`proto src sport dir dst dport`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHeader {
    /// Protocol (`tcp`, `http`, `tls`, `ip`, ...).
    pub proto: String,
    /// Source address expression.
    pub src: String,
    /// Source port expression.
    pub src_port: String,
    /// Direction (`->`, `<>`, `=>`).
    pub direction: String,
    /// Destination address expression.
    pub dst: String,
    /// Destination port expression.
    pub dst_port: String,
}

impl fmt::Display for RuleHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {} {} {}",
            self.proto, self.src, self.src_port, self.direction, self.dst, self.dst_port
        )
    }
}

/// One rule option as written (`name` or `name:value`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOption {
    /// Keyword.
    pub name: String,
    /// Raw value (escapes kept), if any.
    pub value: Option<String>,
}

impl fmt::Display for RuleOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.value {
            Some(v) => write!(f, "{}:{}", self.name, v),
            None => f.write_str(&self.name),
        }
    }
}

/// A `reference:` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReference {
    /// Reference system (`url`, `cve`, `md5`, ...).
    pub system: String,
    /// Identifier.
    pub id: String,
}

/// A parsed rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedRule {
    /// False when the rule is commented out in the file.
    pub enabled: bool,
    /// Action keyword.
    pub action: RuleAction,
    /// Header.
    pub header: RuleHeader,
    /// Every option in order.
    pub options: Vec<RuleOption>,
    /// Unquoted, unescaped message.
    pub msg: Option<String>,
    /// Signature ID.
    pub sid: u32,
    /// Generator ID (default 1).
    pub gid: u32,
    /// Revision (0 when absent).
    pub rev: u32,
    /// Classtype.
    pub classtype: Option<String>,
    /// Priority override.
    pub priority: Option<u8>,
    /// Metadata key/value pairs.
    pub metadata: Vec<(String, String)>,
    /// References.
    pub references: Vec<RuleReference>,
    /// 1-based line number of the first line of the rule.
    pub line: usize,
}

/// Why a rule line was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleParseError {
    /// Unknown action keyword.
    #[error("unknown action {0:?}")]
    Action(String),
    /// The header does not have 6 elements after the action.
    #[error("malformed header {0:?}")]
    Header(String),
    /// Missing or unbalanced option parentheses.
    #[error("missing or unbalanced option list")]
    Options,
    /// No `sid` option or an invalid number.
    #[error("missing or invalid sid")]
    Sid,
    /// An invalid numeric option.
    #[error("invalid value for {0}")]
    Number(&'static str),
}

/// A rejected line in a rule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineError {
    /// 1-based line number.
    pub line: usize,
    /// Error.
    pub error: RuleParseError,
}

/// Result of parsing a rule file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFile {
    /// File name (as given).
    pub file_name: String,
    /// Parsed rules with their origin.
    pub rules: Vec<(RuleOrigin, ParsedRule)>,
    /// Lines that look like active rules but failed to parse.
    pub errors: Vec<LineError>,
}

/// Splits `s` at unescaped `;` outside double quotes.
fn split_options(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    let mut quoted = false;
    for c in s.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' => {
                cur.push(c);
                escaped = true;
            }
            '"' => {
                cur.push(c);
                quoted = !quoted;
            }
            ';' if !quoted => {
                let t = cur.trim();
                if !t.is_empty() {
                    out.push(t.to_owned());
                }
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_owned());
    }
    out
}

/// Splits a header at whitespace outside `[...]` groups.
fn split_header(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    for c in s.chars() {
        match c {
            '[' => {
                depth += 1;
                cur.push(c);
            }
            ']' => {
                depth = depth.saturating_sub(1);
                cur.push(c);
            }
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Removes surrounding quotes and Suricata escapes.
pub fn unquote(v: &str) -> String {
    let t = v.trim();
    let inner = t
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t);
    let mut out = String::with_capacity(inner.len());
    let mut escaped = false;
    for c in inner.chars() {
        if escaped {
            out.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_u32(v: Option<&str>, what: &'static str) -> Result<u32, RuleParseError> {
    v.map(str::trim)
        .and_then(|x| x.parse::<u32>().ok())
        .ok_or(RuleParseError::Number(what))
}

/// Parses one rule (without a leading `#`).
pub fn parse_rule(text: &str, line: usize) -> Result<ParsedRule, RuleParseError> {
    let text = text.trim();
    let open = text.find('(').ok_or(RuleParseError::Options)?;
    let body = text[open + 1..].trim_end();
    let body = body.strip_suffix(')').ok_or(RuleParseError::Options)?;
    let head = split_header(&text[..open]);
    let action_word = head.first().map(String::as_str).unwrap_or_default();
    let action = RuleAction::parse(action_word)
        .ok_or_else(|| RuleParseError::Action(action_word.to_owned()))?;
    if head.len() != 7 || !matches!(head[4].as_str(), "->" | "<>" | "=>") {
        return Err(RuleParseError::Header(text[..open].trim().to_owned()));
    }
    let header = RuleHeader {
        proto: head[1].clone(),
        src: head[2].clone(),
        src_port: head[3].clone(),
        direction: head[4].clone(),
        dst: head[5].clone(),
        dst_port: head[6].clone(),
    };
    let mut rule = ParsedRule {
        enabled: true,
        action,
        header,
        options: Vec::new(),
        msg: None,
        sid: 0,
        gid: 1,
        rev: 0,
        classtype: None,
        priority: None,
        metadata: Vec::new(),
        references: Vec::new(),
        line,
    };
    let mut have_sid = false;
    for raw in split_options(body) {
        let (name, value) = match find_unescaped(&raw, ':') {
            Some(i) => (
                raw[..i].trim().to_owned(),
                Some(raw[i + 1..].trim().to_owned()),
            ),
            None => (raw.trim().to_owned(), None),
        };
        let v = value.as_deref();
        match name.as_str() {
            "msg" => rule.msg = v.map(unquote),
            "sid" => {
                rule.sid = parse_u32(v, "sid").map_err(|_| RuleParseError::Sid)?;
                have_sid = true;
            }
            "gid" => rule.gid = parse_u32(v, "gid")?,
            "rev" => rule.rev = parse_u32(v, "rev")?,
            "classtype" => {
                rule.classtype = v.map(|x| x.trim().to_owned()).filter(|x| !x.is_empty())
            }
            "priority" => {
                rule.priority = Some(
                    v.and_then(|x| x.trim().parse::<u8>().ok())
                        .ok_or(RuleParseError::Number("priority"))?,
                )
            }
            "metadata" => {
                for item in v.unwrap_or_default().split(',') {
                    let item = item.trim();
                    if item.is_empty() {
                        continue;
                    }
                    let (k, val) = item.split_once(char::is_whitespace).unwrap_or((item, ""));
                    rule.metadata
                        .push((k.trim().to_owned(), val.trim().to_owned()));
                }
            }
            "reference" => {
                let r = v.unwrap_or_default();
                let (sys, id) = r.split_once(',').unwrap_or((r, ""));
                rule.references.push(RuleReference {
                    system: sys.trim().to_owned(),
                    id: id.trim().to_owned(),
                });
            }
            _ => {}
        }
        rule.options.push(RuleOption { name, value });
    }
    if !have_sid || rule.sid == 0 {
        return Err(RuleParseError::Sid);
    }
    Ok(rule)
}

fn find_unescaped(s: &str, needle: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == needle {
            return Some(i);
        }
    }
    None
}

/// True if the (uncommented) text plausibly starts a rule.
fn looks_like_rule(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    RuleAction::parse(first).is_some() && text.contains('(')
}

/// Parses a rule file. Commented rules are returned with `enabled =
/// false`; comments that are not rules are skipped; malformed active
/// rules are reported in [`RuleFile::errors`] without stopping the parse.
pub fn parse_rules(text: &str, file_name: &str) -> RuleFile {
    let mut out = RuleFile {
        file_name: file_name.to_owned(),
        rules: Vec::new(),
        errors: Vec::new(),
    };
    let mut pending = String::new();
    let mut start = 0usize;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if pending.is_empty() {
            start = line_no;
        }
        if let Some(cont) = line.strip_suffix('\\') {
            pending.push_str(cont);
            continue;
        }
        pending.push_str(line);
        let full = std::mem::take(&mut pending);
        let trimmed = full.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (enabled, body) = match trimmed.strip_prefix('#') {
            Some(rest) => (false, rest.trim_start_matches('#').trim()),
            None => (true, trimmed),
        };
        if !looks_like_rule(body) {
            if enabled {
                out.errors.push(LineError {
                    line: start,
                    error: RuleParseError::Action(
                        body.split_whitespace()
                            .next()
                            .unwrap_or_default()
                            .to_owned(),
                    ),
                });
            }
            continue;
        }
        match parse_rule(body, start) {
            Ok(mut r) => {
                r.enabled = enabled;
                let origin = RuleOrigin::classify(file_name);
                out.rules.push((origin, r));
            }
            Err(error) => {
                if enabled {
                    out.errors.push(LineError { line: start, error });
                }
            }
        }
    }
    out
}

/// Options that describe a rule rather than its detection logic.
const DESCRIPTIVE_OPTIONS: [&str; 7] = [
    "msg",
    "sid",
    "rev",
    "gid",
    "classtype",
    "metadata",
    "reference",
];

impl ParsedRule {
    /// SHA-256 (hex) of the detection logic: header plus every option
    /// except `msg`, `sid`, `rev`, `gid`, `classtype`, `metadata` and
    /// `reference`. Equal hashes mean equal matching behaviour.
    pub fn body_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.header.to_string().as_bytes());
        for o in self
            .options
            .iter()
            .filter(|o| !DESCRIPTIVE_OPTIONS.contains(&o.name.as_str()))
        {
            h.update(b"\x00");
            h.update(o.to_string().as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// First metadata value for `key`.
    pub fn metadata_value(&self, key: &str) -> Option<&str> {
        self.metadata
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// True if the rule carries metadata keys reserved for the controller
    /// (prefix [`RESERVED_METADATA_PREFIX`]). Such pairs are never trusted:
    /// [`ParsedRule::render_with`] strips them.
    pub fn has_reserved_metadata(&self) -> bool {
        self.metadata.iter().any(|(k, _)| is_reserved_key(k))
    }

    /// Re-emits the rule on one line with `action` and extra metadata
    /// pairs appended to the first `metadata` option (or inserted before
    /// `sid` when the rule has none). Keys and values must be
    /// `[A-Za-z0-9_.-]`; anything else is replaced by `_`.
    ///
    /// Every metadata pair already in the rule whose key starts with
    /// `vop_` (case-insensitive) is removed first, so a rule file can
    /// never pre-tag itself with `vop_action drop` or forge `vop_source`
    /// (SEC-002): the only `vop_*` pairs in the output are the
    /// controller's. A `metadata` option left empty is dropped.
    pub fn render_with(&self, action: RuleAction, extra_metadata: &[(&str, &str)]) -> String {
        let clean = |s: &str| -> String {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect()
        };
        let extra: Vec<String> = extra_metadata
            .iter()
            .map(|(k, v)| format!("{} {}", clean(k), clean(v)))
            .collect();
        let mut opts: Vec<String> = Vec::with_capacity(self.options.len() + 1);
        let mut added = extra.is_empty();
        let has_metadata = self.options.iter().any(|o| o.name == "metadata");
        for o in &self.options {
            if o.name == "metadata" {
                let mut items: Vec<String> = o
                    .value
                    .as_deref()
                    .unwrap_or_default()
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .filter(|item| {
                        !is_reserved_key(item.split_whitespace().next().unwrap_or_default())
                    })
                    .map(str::to_owned)
                    .collect();
                if !added {
                    items.extend(extra.iter().cloned());
                    added = true;
                }
                if !items.is_empty() {
                    opts.push(format!("metadata:{}", items.join(", ")));
                }
                continue;
            }
            if !added && !has_metadata && o.name == "sid" {
                opts.push(format!("metadata:{}", extra.join(", ")));
                added = true;
            }
            opts.push(o.to_string());
        }
        if !added {
            opts.push(format!("metadata:{}", extra.join(", ")));
        }
        format!(
            "{} {} ({};)",
            action.keyword(),
            self.header,
            opts.join("; ")
        )
    }
}

/// Metadata key prefix reserved for controller-written pairs
/// (`vop_action`, `vop_source`).
pub const RESERVED_METADATA_PREFIX: &str = "vop_";

fn is_reserved_key(k: &str) -> bool {
    k.len() >= RESERVED_METADATA_PREFIX.len()
        && k.as_bytes()[..RESERVED_METADATA_PREFIX.len()]
            .eq_ignore_ascii_case(RESERVED_METADATA_PREFIX.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ET: &str = r#"# Emerging Threats
#
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET POLICY curl User-Agent Outbound"; flow:established,to_server; http.user_agent; content:"curl/"; startswith; classtype:attempted-recon; sid:2013028; rev:7; metadata:created_at 2011_06_14, updated_at 2024_03_01;)
#alert tcp $HOME_NET any -> $EXTERNAL_NET 25 (msg:"ET SMTP disabled rule"; flow:to_server,established; content:"MAIL FROM"; classtype:policy-violation; sid:2000001; rev:3;)
alert dns $HOME_NET any -> any any (msg:"ET DNS Query \"evil\;test\" domain"; dns.query; content:"evil|3b|test"; reference:url,example.org/a; reference:cve,2024-0001; classtype:trojan-activity; priority:1; sid:2049999; rev:2;)
alert tcp [10.0.0.0/8, 192.168.0.0/16] any -> $EXTERNAL_NET [80, 443] (msg:"ET multi \
line rule"; flow:established; content:"x"; sid:2050000; rev:1;)
this is garbage
alert tcp any any -> any any (msg:"no sid"; content:"x";)
"#;

    #[test]
    fn parses_et_style_rules() {
        let f = parse_rules(ET, "emerging-policy.rules");
        assert_eq!(f.rules.len(), 4, "{:?}", f.errors);
        let (o, r) = &f.rules[0];
        assert_eq!(*o, RuleOrigin::EtOpen);
        assert!(r.enabled);
        assert_eq!(r.action, RuleAction::Alert);
        assert_eq!(r.header.proto, "http");
        assert_eq!(r.header.src, "$HOME_NET");
        assert_eq!(r.header.direction, "->");
        assert_eq!(r.msg.as_deref(), Some("ET POLICY curl User-Agent Outbound"));
        assert_eq!((r.sid, r.rev, r.gid), (2013028, 7, 1));
        assert_eq!(r.classtype.as_deref(), Some("attempted-recon"));
        assert_eq!(r.metadata_value("updated_at"), Some("2024_03_01"));
        assert_eq!(r.metadata_value("nope"), None);
        assert_eq!(r.line, 3);

        let (_, disabled) = &f.rules[1];
        assert!(!disabled.enabled);
        assert_eq!(disabled.sid, 2000001);

        let (_, esc) = &f.rules[2];
        assert_eq!(
            esc.msg.as_deref(),
            Some("ET DNS Query \"evil;test\" domain")
        );
        assert_eq!(esc.priority, Some(1));
        assert_eq!(esc.references.len(), 2);
        assert_eq!(
            esc.references[0],
            RuleReference {
                system: "url".into(),
                id: "example.org/a".into()
            }
        );
        assert_eq!(esc.references[1].system, "cve");

        let (_, multi) = &f.rules[3];
        assert_eq!(multi.sid, 2050000);
        assert_eq!(multi.header.src, "[10.0.0.0/8, 192.168.0.0/16]");
        assert_eq!(multi.header.dst_port, "[80, 443]");
        assert_eq!(multi.msg.as_deref(), Some("ET multi line rule"));
        assert_eq!(multi.line, 6);

        assert_eq!(f.errors.len(), 2);
        assert_eq!(f.errors[0].line, 8);
        assert_eq!(f.errors[1].error, RuleParseError::Sid);
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(
            parse_rule("alert tcp any any -> any any", 1),
            Err(RuleParseError::Options)
        );
        assert_eq!(
            parse_rule("alert tcp any any -> any any (sid:1;", 1),
            Err(RuleParseError::Options)
        );
        assert!(matches!(
            parse_rule("bogus tcp any any -> any any (sid:1;)", 1),
            Err(RuleParseError::Action(_))
        ));
        assert!(matches!(
            parse_rule("alert tcp any any any any (sid:1;)", 1),
            Err(RuleParseError::Header(_))
        ));
        assert!(matches!(
            parse_rule("alert tcp any any >> any any (sid:1;)", 1),
            Err(RuleParseError::Header(_))
        ));
        assert_eq!(
            parse_rule("alert tcp any any -> any any (sid:x;)", 1),
            Err(RuleParseError::Sid)
        );
        assert_eq!(
            parse_rule("alert tcp any any -> any any (sid:0;)", 1),
            Err(RuleParseError::Sid)
        );
        assert_eq!(
            parse_rule("alert tcp any any -> any any (sid:1; rev:x;)", 1),
            Err(RuleParseError::Number("rev"))
        );
        assert_eq!(
            parse_rule("alert tcp any any -> any any (sid:1; gid:;)", 1),
            Err(RuleParseError::Number("gid"))
        );
        assert_eq!(
            parse_rule("alert tcp any any -> any any (sid:1; priority:999;)", 1),
            Err(RuleParseError::Number("priority"))
        );
        assert!(RuleParseError::Sid.to_string().contains("sid"));
    }

    #[test]
    fn actions_and_ips_semantics() {
        for a in [
            "alert",
            "drop",
            "reject",
            "rejectsrc",
            "rejectdst",
            "rejectboth",
            "pass",
            "config",
        ] {
            let r = parse_rule(
                &format!("{a} ip any any <> any any (sid:5; rev:2; gid:3;)"),
                1,
            )
            .expect("parse");
            assert_eq!(r.action.keyword(), a);
            assert_eq!(r.gid, 3);
        }
        assert!(RuleAction::Drop.is_blocking());
        assert!(RuleAction::Rejectboth.is_blocking());
        assert!(!RuleAction::Alert.is_blocking());
        assert!(!RuleAction::Pass.is_blocking());
    }

    #[test]
    fn origin_classification() {
        for f in crate::ids_policy::source_files(RuleSource::EtOpen) {
            assert_eq!(RuleOrigin::classify(f), RuleOrigin::EtOpen, "{f}");
        }
        assert_eq!(
            RuleOrigin::classify("rules/emerging-malware.rules"),
            RuleOrigin::EtOpen
        );
        assert_eq!(
            RuleOrigin::classify("abuse.ch.sslblacklist.rules"),
            RuleOrigin::AbuseChSslbl
        );
        assert_eq!(
            RuleOrigin::classify("abuse.ch.sslipblacklist.rules"),
            RuleOrigin::AbuseChSslbl
        );
        assert_eq!(
            RuleOrigin::classify("abuse.ch.urlhaus.rules"),
            RuleOrigin::AbuseChUrlhaus
        );
        assert_eq!(
            RuleOrigin::classify("threatfox_suricata.rules"),
            RuleOrigin::AbuseChThreatfox
        );
        assert_eq!(RuleOrigin::classify("vop-test.rules"), RuleOrigin::VopTest);
        assert_eq!(
            RuleOrigin::classify("My Local.rules"),
            RuleOrigin::Custom("my_local".into())
        );
        // Message text never decides the origin of an inventory rule.
        let f = parse_rules(
            r#"alert tcp any any -> any any (msg:"ET FOO"; sid:5; rev:99;)"#,
            "local.rules",
        );
        assert_eq!(f.rules[0].0, RuleOrigin::Custom("local".into()));
        assert_eq!(
            RuleOrigin::guess_from_msg("ET FOO"),
            Some(RuleOrigin::EtOpen)
        );
        assert_eq!(
            RuleOrigin::guess_from_msg("SSLBL: Malicious cert"),
            Some(RuleOrigin::AbuseChSslbl)
        );
        assert_eq!(
            RuleOrigin::guess_from_msg("URLhaus Known malware"),
            Some(RuleOrigin::AbuseChUrlhaus)
        );
        assert_eq!(
            RuleOrigin::guess_from_msg("ThreatFox botnet C2"),
            Some(RuleOrigin::AbuseChThreatfox)
        );
        assert_eq!(
            RuleOrigin::guess_from_msg("VOPNSENSE TEST a"),
            Some(RuleOrigin::VopTest)
        );
        assert_eq!(RuleOrigin::guess_from_msg("local"), None);
        assert_eq!(RuleOrigin::custom("??"), RuleOrigin::Custom("__".into()));
        assert_eq!(RuleOrigin::custom(""), RuleOrigin::Custom("local".into()));
    }

    #[test]
    fn origin_keys_round_trip() {
        let all = [
            RuleOrigin::EtOpen,
            RuleOrigin::AbuseChSslbl,
            RuleOrigin::AbuseChUrlhaus,
            RuleOrigin::AbuseChThreatfox,
            RuleOrigin::VopTest,
            RuleOrigin::Custom("lab-1".into()),
        ];
        for o in &all {
            let back: RuleOrigin = o.key().parse().expect("parse");
            assert_eq!(&back, o);
            assert_eq!(o.to_string(), o.key());
            let json = serde_json::to_string(o).expect("ser");
            assert_eq!(serde_json::from_str::<RuleOrigin>(&json).expect("de"), *o);
            if let Some(d) = o.to_domain() {
                assert_eq!(RuleOrigin::from_domain(d), *o);
            }
        }
        assert!("custom_".parse::<RuleOrigin>().is_err());
        assert!("custom_A".parse::<RuleOrigin>().is_err());
        assert!("weird".parse::<RuleOrigin>().is_err());
        assert!(UnknownOrigin("x".into()).to_string().contains("x"));
    }

    #[test]
    fn body_hash_ignores_descriptive_options() {
        let a = parse_rule(
            r#"alert tcp any any -> any any (msg:"a"; content:"x"; sid:1; rev:1; classtype:a;)"#,
            1,
        )
        .expect("a");
        let b = parse_rule(
            r#"alert tcp any any -> any any (msg:"b"; content:"x"; sid:1; rev:9; metadata:k v;)"#,
            1,
        )
        .expect("b");
        let c = parse_rule(
            r#"alert tcp any any -> any any (msg:"a"; content:"y"; sid:1; rev:1;)"#,
            1,
        )
        .expect("c");
        assert_eq!(a.body_hash(), b.body_hash());
        assert_ne!(a.body_hash(), c.body_hash());
    }

    #[test]
    fn render_with_metadata() {
        let with_meta = parse_rule(
            r#"drop http any any -> any any (msg:"x\;y"; content:"a"; metadata:former_category POLICY; sid:7; rev:2;)"#,
            1,
        )
        .expect("parse");
        let out = with_meta.render_with(
            RuleAction::Alert,
            &[("vop_action", "drop"), ("vop_source", "et_open")],
        );
        assert_eq!(
            out,
            r#"alert http any any -> any any (msg:"x\;y"; content:"a"; metadata:former_category POLICY, vop_action drop, vop_source et_open; sid:7; rev:2;)"#
        );
        let reparsed = parse_rule(&out, 1).expect("reparse");
        assert_eq!(reparsed.metadata_value("vop_action"), Some("drop"));
        assert_eq!(reparsed.body_hash(), with_meta.body_hash());

        let meta_last = parse_rule(
            r#"alert tcp any any -> any any (msg:"m"; sid:9; rev:1; metadata:a b;)"#,
            1,
        )
        .expect("parse");
        assert_eq!(
            meta_last.render_with(RuleAction::Alert, &[("k", "v")]),
            r#"alert tcp any any -> any any (msg:"m"; sid:9; rev:1; metadata:a b, k v;)"#
        );
        let no_meta = parse_rule(
            r#"alert tcp any any -> any any (msg:"m"; sid:8; rev:1;)"#,
            1,
        )
        .expect("parse");
        assert_eq!(
            no_meta.render_with(RuleAction::Alert, &[("vop_action", "a b")]),
            r#"alert tcp any any -> any any (msg:"m"; metadata:vop_action a_b; sid:8; rev:1;)"#
        );
        assert_eq!(
            no_meta.render_with(RuleAction::Drop, &[]),
            r#"drop tcp any any -> any any (msg:"m"; sid:8; rev:1;)"#
        );
        let mut odd = no_meta.clone();
        odd.options.retain(|o| o.name != "sid");
        assert!(
            odd.render_with(RuleAction::Alert, &[("k", "v")])
                .ends_with("rev:1; metadata:k v;)")
        );
        let mut empty_meta = no_meta.clone();
        empty_meta.options.insert(
            0,
            RuleOption {
                name: "metadata".into(),
                value: None,
            },
        );
        assert!(
            empty_meta
                .render_with(RuleAction::Alert, &[("k", "v")])
                .contains("(metadata:k v; msg")
        );
    }

    #[test]
    fn render_with_strips_reserved_metadata() {
        let forged = parse_rule(
            r#"alert http any any -> any any (msg:"x"; content:"a"; metadata:vop_action drop, former_category X, VOP_SOURCE et_open; metadata:vop_x y; sid:7; rev:2;)"#,
            1,
        )
        .expect("parse");
        assert!(forged.has_reserved_metadata());
        let out = forged.render_with(
            RuleAction::Alert,
            &[("vop_action", "alert"), ("vop_source", "custom_local")],
        );
        assert_eq!(
            out,
            r#"alert http any any -> any any (msg:"x"; content:"a"; metadata:former_category X, vop_action alert, vop_source custom_local; sid:7; rev:2;)"#
        );
        let back = parse_rule(&out, 1).expect("reparse");
        let vop: Vec<&(String, String)> = back
            .metadata
            .iter()
            .filter(|(k, _)| k.starts_with("vop_"))
            .collect();
        assert_eq!(vop.len(), 2);
        assert_eq!(back.metadata_value("vop_action"), Some("alert"));

        let only_forged = parse_rule(
            r#"alert tcp any any -> any any (msg:"x"; metadata:vop_action drop; sid:8; rev:1;)"#,
            1,
        )
        .expect("parse");
        assert_eq!(
            only_forged.render_with(RuleAction::Alert, &[]),
            r#"alert tcp any any -> any any (msg:"x"; sid:8; rev:1;)"#
        );
        assert!(
            !parse_rule(r#"alert tcp any any -> any any (sid:9; metadata:vo x;)"#, 1)
                .expect("p")
                .has_reserved_metadata()
        );
    }

    #[test]
    fn unquote_handles_escapes() {
        assert_eq!(unquote(r#""a\"b\\c\;d""#), r#"a"b\c;d"#);
        assert_eq!(unquote("plain"), "plain");
    }
}
