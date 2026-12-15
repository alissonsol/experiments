//! Requirements: SEC-003, SEC-005, SEC-002, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4286c59b-cf31-4036-9efe-d10244977b5f
//!
//! Configuration of the payload Suricata instance (design 14.3; the
//! replay itself lives in `vop-icapd`):
//!
//! * [`render_payload_yaml`] fills
//!   `packaging/opnsense/templates/suricata/suricata-payload.yaml.tera`:
//!   IDS capture on `tap0`, `HOME_NET`, unlimited libhtp body limits,
//!   decompression limits derived from the approved AV limits, stream
//!   reassembly depth 0, an eve unix-stream socket for icapd plus an eve
//!   file for guestd with payload and body logging off, flow timeouts that
//!   log a closed replay flow at once (icapd waits at most 2 s for it,
//!   design 14.3 step 4; an FG-04 measurement item), and the rule files.
//! * [`render_payload_rules`] renders `vop-payload.rules`: only rules of
//!   the current inventory (matching revision, enabled or operator
//!   selected, not disabled by an exception, matchable on the HTTP/1.1
//!   replay), every rule forced to `alert` (capture mode cannot drop) and
//!   tagged with `metadata: vop_action <alert|drop>, vop_source <key>` so
//!   icapd enforces exactly the approved drop set in IPS mode. Any `vop_*`
//!   metadata shipped in a rule file is stripped first.
//!
//! The template uses a `{{ name }}` placeholder subset rendered by
//! [`fill_template`]; every value is validated before substitution.

use crate::approvals::{EffectiveAction, PolicyDecisions};
use crate::inventory::{Inventory, RuleKey};
use crate::net::Cidr;
use crate::rules::{ParsedRule, RuleAction, RuleOrigin};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use vop_domain::config::AvLimits;
use vop_domain::units::Bytes;

/// The payload configuration template.
pub const PAYLOAD_TEMPLATE: &str =
    include_str!("../../../packaging/opnsense/templates/suricata/suricata-payload.yaml.tera");

/// Default eve socket read by icapd.
pub const DEFAULT_EVE_SOCKET: &str = "/var/run/vopnsense/payload-eve.sock";

/// Default rule file name.
pub const PAYLOAD_RULES_FILE: &str = "vop-payload.rules";

/// Template errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// A placeholder has no value.
    #[error("template placeholder {0:?} has no value")]
    Missing(String),
    /// An opening `{{` is not closed.
    #[error("unterminated placeholder at byte {0}")]
    Unterminated(usize),
}

/// Payload configuration errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayloadConfigError {
    /// A path is not absolute or contains unsafe characters.
    #[error("invalid path for {field}: {value:?}")]
    Path {
        /// Field.
        field: &'static str,
        /// Value.
        value: String,
    },
    /// Interface name invalid.
    #[error("invalid capture interface {0:?}")]
    Interface(String),
    /// No rule file.
    #[error("at least one rule file is required")]
    NoRuleFiles,
    /// Rule file name invalid.
    #[error("invalid rule file name {0:?}")]
    RuleFile(String),
    /// `HOME_NET` empty.
    #[error("home_net is empty")]
    EmptyHomeNet,
    /// AV limits not yet approved.
    #[error("AV effective limits are not approved")]
    LimitsNotApproved,
    /// Template failure.
    #[error(transparent)]
    Template(#[from] TemplateError),
}

/// File locations of the payload instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadPaths {
    /// Eve unix stream socket (icapd).
    pub eve_socket: String,
    /// Eve file (guestd telemetry).
    pub eve_file: String,
    /// Log directory.
    pub log_dir: String,
    /// Rule directory.
    pub rule_path: String,
    /// Classification file.
    pub classification_file: String,
    /// Reference file.
    pub reference_config_file: String,
    /// Threshold file (SEC-004 exceptions).
    pub threshold_file: String,
    /// Unix command socket (rule reloads by guestd).
    pub command_socket: String,
}

impl Default for PayloadPaths {
    fn default() -> Self {
        PayloadPaths {
            eve_socket: DEFAULT_EVE_SOCKET.into(),
            eve_file: "/var/log/vopnsense/payload-suricata/eve.json".into(),
            log_dir: "/var/log/vopnsense/payload-suricata".into(),
            rule_path: "/usr/local/etc/vopnsense/payload-suricata/rules".into(),
            classification_file: "/usr/local/etc/suricata/classification.config".into(),
            reference_config_file: "/usr/local/etc/suricata/reference.config".into(),
            threshold_file: "/usr/local/etc/vopnsense/payload-suricata/threshold.config".into(),
            command_socket: "/var/run/vopnsense/payload-suricata-command.socket".into(),
        }
    }
}

/// Inputs of [`render_payload_yaml`].
#[derive(Debug, Clone)]
pub struct PayloadSuricataInputs<'a> {
    /// Capture interface (default `tap0`).
    pub interface: String,
    /// Protected networks.
    pub home_net: Vec<Cidr>,
    /// Approved AV limits (`AvCfg::approved_limits`).
    pub av_limits: Option<&'a AvLimits>,
    /// Hyperscan supported.
    pub hyperscan: bool,
    /// Rule files (default `[vop-payload.rules]`).
    pub rule_files: Vec<String>,
    /// Inventory version (recorded in the header).
    pub inventory_version: String,
    /// Paths.
    pub paths: PayloadPaths,
    /// Stream memcap.
    pub stream_memcap: Bytes,
    /// Reassembly memcap.
    pub reassembly_memcap: Bytes,
}

impl<'a> PayloadSuricataInputs<'a> {
    /// Defaults for everything except networks, limits and version.
    pub fn new(
        home_net: Vec<Cidr>,
        av_limits: Option<&'a AvLimits>,
        inventory_version: &str,
    ) -> Self {
        PayloadSuricataInputs {
            interface: "tap0".into(),
            home_net,
            av_limits,
            hyperscan: false,
            rule_files: vec![PAYLOAD_RULES_FILE.into()],
            inventory_version: inventory_version.into(),
            paths: PayloadPaths::default(),
            stream_memcap: Bytes::from_mib(256),
            reassembly_memcap: Bytes::from_gib(1),
        }
    }
}

/// Largest `decompression-time-limit` Suricata 8 accepts (1 s, in
/// microseconds; `app-layer-htp` refuses to start beyond it: live
/// OPNsense 26.7 run, "failed to parse 'decompression-time-limit' from
/// conf file - 120000000"). The limit bounds one libhtp decompression
/// call, not the whole scan.
pub const MAX_DECOMPRESSION_TIME_US: u64 = 1_000_000;

/// libhtp decompression settings derived from the AV limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecompressionLimits {
    /// `compression-bomb-limit` in bytes: the AV effective limit, so
    /// content the scanner may inspect is fully decompressed (at most
    /// `u32::MAX`: Suricata parses it as a 32-bit size).
    pub compression_bomb_limit: u64,
    /// `decompression-time-limit` in microseconds: AV `MaxScanTime`,
    /// clamped to Suricata's accepted range 1..=[`MAX_DECOMPRESSION_TIME_US`].
    pub decompression_time_limit_us: u64,
    /// `response-body-decompress-layer-limit` (AV `MaxRecursion`,
    /// clamped to 1..=16).
    pub layer_limit: u32,
}

impl DecompressionLimits {
    /// Derives the settings.
    pub fn from_av(l: &AvLimits) -> DecompressionLimits {
        DecompressionLimits {
            compression_bomb_limit: l.effective().get().min(u64::from(u32::MAX)),
            decompression_time_limit_us: u64::from(l.max_scan_time_ms)
                .saturating_mul(1000)
                .clamp(1, MAX_DECOMPRESSION_TIME_US),
            layer_limit: l.max_recursion.clamp(1, 16),
        }
    }
}

/// Substitutes `{{ name }}` placeholders. Unknown placeholders are an
/// error; values are inserted verbatim.
pub fn fill_template(
    template: &str,
    vars: &BTreeMap<&str, String>,
) -> Result<String, TemplateError> {
    let mut out = String::with_capacity(template.len() + 256);
    let mut rest = template;
    let mut offset = 0usize;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or(TemplateError::Unterminated(offset + start))?;
        let name = after[..end].trim();
        let v = vars
            .get(name)
            .ok_or_else(|| TemplateError::Missing(name.to_owned()))?;
        out.push_str(v);
        let consumed = start + 2 + end + 2;
        offset += consumed;
        rest = &rest[consumed..];
    }
    out.push_str(rest);
    Ok(out)
}

fn check_path(field: &'static str, p: &str) -> Result<String, PayloadConfigError> {
    let ok = p.starts_with('/')
        && p.len() < 256
        && !p.contains("..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if ok {
        Ok(p.to_owned())
    } else {
        Err(PayloadConfigError::Path {
            field,
            value: p.to_owned(),
        })
    }
}

/// Renders `suricata-payload.yaml`.
pub fn render_payload_yaml(i: &PayloadSuricataInputs<'_>) -> Result<String, PayloadConfigError> {
    if i.interface.is_empty()
        || i.interface.len() > 15
        || !i.interface.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(PayloadConfigError::Interface(i.interface.clone()));
    }
    if i.home_net.is_empty() {
        return Err(PayloadConfigError::EmptyHomeNet);
    }
    if i.rule_files.is_empty() {
        return Err(PayloadConfigError::NoRuleFiles);
    }
    for f in &i.rule_files {
        let ok = f.ends_with(".rules")
            && !f.starts_with('.')
            && f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !ok {
            return Err(PayloadConfigError::RuleFile(f.clone()));
        }
    }
    let limits =
        DecompressionLimits::from_av(i.av_limits.ok_or(PayloadConfigError::LimitsNotApproved)?);
    let p = &i.paths;
    let home: Vec<String> = i.home_net.iter().map(ToString::to_string).collect();
    let rule_files: Vec<String> = i.rule_files.iter().map(|f| format!("  - {f}")).collect();
    let version: String = i
        .inventory_version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut vars: BTreeMap<&str, String> = BTreeMap::new();
    vars.insert("interface", i.interface.clone());
    vars.insert("inventory_version", version);
    vars.insert("home_net", format!("[{}]", home.join(",")));
    vars.insert("log_dir", check_path("log_dir", &p.log_dir)?);
    vars.insert("eve_socket", check_path("eve_socket", &p.eve_socket)?);
    vars.insert("eve_file", check_path("eve_file", &p.eve_file)?);
    vars.insert("rule_path", check_path("rule_path", &p.rule_path)?);
    vars.insert(
        "classification_file",
        check_path("classification_file", &p.classification_file)?,
    );
    vars.insert(
        "reference_config_file",
        check_path("reference_config_file", &p.reference_config_file)?,
    );
    vars.insert(
        "threshold_file",
        check_path("threshold_file", &p.threshold_file)?,
    );
    vars.insert(
        "command_socket",
        check_path("command_socket", &p.command_socket)?,
    );
    vars.insert("decompress_layer_limit", limits.layer_limit.to_string());
    vars.insert(
        "compression_bomb_limit",
        limits.compression_bomb_limit.to_string(),
    );
    vars.insert(
        "decompression_time_limit",
        limits.decompression_time_limit_us.to_string(),
    );
    vars.insert("stream_memcap", i.stream_memcap.get().to_string());
    vars.insert("reassembly_memcap", i.reassembly_memcap.get().to_string());
    vars.insert(
        "mpm_algo",
        if i.hyperscan {
            "hs".into()
        } else {
            "ac".into()
        },
    );
    vars.insert(
        "spm_algo",
        if i.hyperscan {
            "hs".into()
        } else {
            "bm".into()
        },
    );
    vars.insert("rule_files", rule_files.join("\n"));
    Ok(fill_template(PAYLOAD_TEMPLATE, &vars)?)
}

/// Rendered payload rule file with statistics.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PayloadRules {
    /// File content.
    pub text: String,
    /// Rules written.
    pub included: usize,
    /// Rules written with `vop_action drop`.
    pub drop_rules: usize,
    /// Rules skipped because they are not in the inventory.
    pub not_in_inventory: usize,
    /// Rules skipped because the revision differs from the inventory.
    pub revision_mismatch: usize,
    /// Rules skipped because they are disabled by an exception, or
    /// commented out by the source and not selected by an operator review.
    pub disabled: usize,
    /// Rules skipped because the payload instance cannot match them (the
    /// protocol is not replayed on `tap0` or its parser is off: TLS, DNS,
    /// SMB, HTTP/2, ...). Listed so rule-load errors stay meaningful.
    pub unsupported_protocol: usize,
    /// Rules whose own `vop_*` metadata was stripped before rendering.
    pub reserved_metadata_stripped: usize,
}

/// Rule header protocols the payload instance can match: the replay is
/// plaintext HTTP/1.1 over TCP.
const PAYLOAD_PROTOCOLS: [&str; 7] = [
    "http",
    "http1",
    "tcp",
    "tcp-pkt",
    "tcp-stream",
    "ip",
    "file",
];

/// Option keyword prefixes of app-layer parsers the payload instance does
/// not run (or never sees on the replay).
const UNSUPPORTED_KEYWORD_PREFIXES: [&str; 26] = [
    "tls", "ssl_", "ja3", "ja4", "dns", "smb", "http2", "ssh", "krb5", "dcerpc", "ftp", "smtp",
    "snmp", "sip", "quic", "mqtt", "rfb", "dhcp", "nfs", "tftp", "ike", "modbus", "dnp3", "enip",
    "cip", "rdp",
];

/// True if the payload instance can evaluate the rule.
pub fn payload_supports(rule: &ParsedRule) -> bool {
    let proto = rule.header.proto.to_ascii_lowercase();
    if !PAYLOAD_PROTOCOLS.contains(&proto.as_str()) {
        return false;
    }
    !rule.options.iter().any(|o| {
        let name = o.name.to_ascii_lowercase();
        let keyword_unsupported = UNSUPPORTED_KEYWORD_PREFIXES
            .iter()
            .any(|p| name.starts_with(p));
        let app_proto_unsupported = name == "app-layer-protocol"
            && o.value.as_deref().is_some_and(|v| {
                let v = v.trim().trim_start_matches('!').to_ascii_lowercase();
                !matches!(v.as_str(), "http" | "http1" | "failed" | "unknown")
            });
        keyword_unsupported || app_proto_unsupported
    })
}

/// Renders the payload rule file from parsed rule texts. Only rules whose
/// `(source, sid, rev)` matches the inventory are written, in inventory
/// order, each once.
///
/// A rule is written when it is not disabled by an exception and either
/// enabled in its source file or selected by an operator review
/// ([`crate::approvals::Decision::operator_selected`], the same rule the
/// network overrides use), and the payload instance can match it
/// ([`payload_supports`]). Any `vop_*` metadata the rule carried is
/// stripped; the controller's `vop_action`/`vop_source` are the only ones.
pub fn render_payload_rules(
    inv: &Inventory,
    decisions: &PolicyDecisions,
    rules: &[(RuleOrigin, ParsedRule)],
) -> PayloadRules {
    let mut out = PayloadRules::default();
    let mut by_key: BTreeMap<RuleKey, &ParsedRule> = BTreeMap::new();
    for (origin, r) in rules {
        let key = RuleKey::new(origin.clone(), r.sid);
        let Some(entry) = inv.get(&key) else {
            out.not_in_inventory += 1;
            continue;
        };
        if entry.rev != r.rev {
            out.revision_mismatch += 1;
            continue;
        }
        by_key.entry(key).or_insert(r);
    }
    let _ = writeln!(
        out.text,
        "# Requirements: SEC-002, SEC-003\n# vOPNsense payload rules, inventory {}. Generated by vop-filtering; do not edit.\n# Every rule alerts; icapd enforces vop_action drop in IPS mode only.",
        inv.version
    );
    for (key, rule) in by_key {
        let decision = decisions.get(&key);
        let action = decision.map_or(EffectiveAction::Alert, |d| d.action);
        let selected = decision.is_some_and(|d| d.operator_selected());
        if action == EffectiveAction::Disabled || !(rule.enabled || selected) {
            out.disabled += 1;
            continue;
        }
        if !payload_supports(rule) {
            out.unsupported_protocol += 1;
            continue;
        }
        if rule.has_reserved_metadata() {
            out.reserved_metadata_stripped += 1;
        }
        let vop_action = if action == EffectiveAction::Drop {
            out.drop_rules += 1;
            "drop"
        } else {
            "alert"
        };
        let source = key.source.key();
        out.text.push_str(&rule.render_with(
            RuleAction::Alert,
            &[("vop_action", vop_action), ("vop_source", &source)],
        ));
        out.text.push('\n');
        out.included += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::{PolicyContext, PolicyScope, decide_all};
    use crate::inventory::{InventoryRule, PolicyAction, RulePolicyRecord};
    use crate::rules::parse_rules;
    use crate::test_support::ts;
    use std::collections::BTreeSet;
    use vop_domain::config::IdsMode;

    fn limits() -> AvLimits {
        AvLimits::proposal(Bytes::from_mib(512))
    }

    #[test]
    fn template_engine() {
        let mut v = BTreeMap::new();
        v.insert("a", "1".to_owned());
        assert_eq!(fill_template("x{{ a }}y{{a}}", &v).expect("ok"), "x1y1");
        assert_eq!(
            fill_template("x{{ b }}", &v),
            Err(TemplateError::Missing("b".into()))
        );
        assert_eq!(
            fill_template("ab{{ a", &v),
            Err(TemplateError::Unterminated(2))
        );
        assert_eq!(fill_template("plain", &v).expect("ok"), "plain");
    }

    #[test]
    fn decompression_limits() {
        let mut l = limits();
        let d = DecompressionLimits::from_av(&l);
        assert_eq!(d.compression_bomb_limit, 512 * Bytes::MIB);
        // 120 s of MaxScanTime is clamped to Suricata's 1 s maximum.
        assert_eq!(d.decompression_time_limit_us, MAX_DECOMPRESSION_TIME_US);
        assert_eq!(d.layer_limit, 16);
        l.max_recursion = 0;
        l.max_scan_time_ms = u32::MAX;
        let d = DecompressionLimits::from_av(&l);
        assert_eq!(d.layer_limit, 1);
        assert_eq!(d.decompression_time_limit_us, MAX_DECOMPRESSION_TIME_US);
        l.max_scan_time_ms = 0;
        assert_eq!(
            DecompressionLimits::from_av(&l).decompression_time_limit_us,
            1
        );
        l.max_scan_time_ms = 250;
        assert_eq!(
            DecompressionLimits::from_av(&l).decompression_time_limit_us,
            250_000
        );
    }

    /// Suricata 8 refuses to start with two `anomaly` eve loggers or an
    /// eve type `fileinfo` (the output is `files`), and its
    /// `decompression-time-limit` must stay within 1..=1 s (live OPNsense
    /// 26.7 run, `suricata -T`).
    #[test]
    fn the_rendered_yaml_stays_within_what_suricata_accepts() {
        let l = limits();
        let yaml = render_payload_yaml(&PayloadSuricataInputs::new(
            vec!["10.0.0.0/8".parse().expect("n")],
            Some(&l),
            "v1",
        ))
        .expect("yaml");
        let active = |needle: &str| {
            yaml.lines()
                .filter(|l| !l.trim_start().starts_with('#') && l.trim() == needle)
                .count()
        };
        assert_eq!(active("- anomaly:"), 1, "{yaml}");
        assert_eq!(active("- files:"), 1, "{yaml}");
        assert_eq!(active("- fileinfo:"), 0, "no such output module: {yaml}");
        assert!(
            yaml.contains(&format!(
                "decompression-time-limit: {MAX_DECOMPRESSION_TIME_US}\n"
            )),
            "{yaml}"
        );
    }

    #[test]
    fn yaml_validation_errors() {
        let l = limits();
        let base =
            PayloadSuricataInputs::new(vec!["10.0.0.0/8".parse().expect("n")], Some(&l), "v1");
        assert!(render_payload_yaml(&base).is_ok());
        let mut i = base.clone();
        i.interface = "tap0;x".into();
        assert!(matches!(
            render_payload_yaml(&i),
            Err(PayloadConfigError::Interface(_))
        ));
        let mut i = base.clone();
        i.home_net.clear();
        assert_eq!(
            render_payload_yaml(&i),
            Err(PayloadConfigError::EmptyHomeNet)
        );
        let mut i = base.clone();
        i.rule_files.clear();
        assert_eq!(
            render_payload_yaml(&i),
            Err(PayloadConfigError::NoRuleFiles)
        );
        let mut i = base.clone();
        i.rule_files = vec!["../x.rules".into()];
        assert!(matches!(
            render_payload_yaml(&i),
            Err(PayloadConfigError::RuleFile(_))
        ));
        let mut i = base.clone();
        i.rule_files = vec!["x.txt".into()];
        assert!(matches!(
            render_payload_yaml(&i),
            Err(PayloadConfigError::RuleFile(_))
        ));
        let mut i = base.clone();
        i.av_limits = None;
        assert_eq!(
            render_payload_yaml(&i),
            Err(PayloadConfigError::LimitsNotApproved)
        );
        for bad in [
            "relative/eve.json",
            "/var/log/../etc/x",
            "/var/log/a b",
            "/var/log/\nx",
        ] {
            let mut i = base.clone();
            i.paths.eve_file = bad.into();
            assert!(
                matches!(
                    render_payload_yaml(&i),
                    Err(PayloadConfigError::Path {
                        field: "eve_file",
                        ..
                    })
                ),
                "{bad}"
            );
        }
        assert!(
            PayloadConfigError::NoRuleFiles
                .to_string()
                .contains("rule file")
        );
        let mut i = base;
        i.hyperscan = true;
        i.inventory_version = "v 1\n#x".into();
        let y = render_payload_yaml(&i).expect("ok");
        assert!(y.contains("mpm-algo: hs\nspm-algo: hs\n"));
        assert!(y.contains("Rule inventory: v_1__x\n"));
    }

    #[test]
    fn payload_rules_filtering() {
        let text = r#"alert http any any -> any any (msg:"A"; content:"a"; sid:1; rev:2;)
alert http any any -> any any (msg:"A old"; content:"a"; sid:1; rev:1;)
#alert http any any -> any any (msg:"B"; content:"b"; sid:2; rev:1;)
alert http any any -> any any (msg:"C"; content:"c"; sid:3; rev:1;)
alert http any any -> any any (msg:"D"; content:"d"; sid:4; rev:1;)
alert http any any -> any any (msg:"E"; content:"e"; sid:5; rev:1;)
"#;
        let f = parse_rules(text, "vop-test.rules");
        let inv_rules: Vec<InventoryRule> = f
            .rules
            .iter()
            .filter(|(_, r)| !(r.sid == 1 && r.rev == 1) && r.sid != 5)
            .map(|(o, r)| InventoryRule::from_parsed(o, r, "vop-test.rules"))
            .collect();
        let inv = Inventory::build(inv_rules, ts());
        let approve = |sid: u32| RulePolicyRecord {
            reviewed: true,
            action: PolicyAction::Drop,
            approved_by: Some("op".into()),
            approved_at: Some(ts()),
            scope: Some("payload".into()),
            ..RulePolicyRecord::unreviewed(
                inv.get(&RuleKey::new(RuleOrigin::VopTest, sid))
                    .expect("rule"),
            )
        };
        let disabled: BTreeSet<RuleKey> = [RuleKey::new(RuleOrigin::VopTest, 4)].into();
        let d = decide_all(
            &inv,
            &[approve(1)],
            PolicyContext {
                mode: IdsMode::Ips,
                scope: PolicyScope::Payload,
            },
            &disabled,
        );
        let out = render_payload_rules(&inv, &d, &f.rules);
        assert_eq!(
            (
                out.included,
                out.drop_rules,
                out.disabled,
                out.not_in_inventory,
                out.revision_mismatch
            ),
            (2, 1, 2, 1, 1)
        );
        assert!(
            out.text
                .contains("metadata:vop_action drop, vop_source vop_test; sid:1; rev:2;")
        );
        assert!(
            out.text
                .contains("metadata:vop_action alert, vop_source vop_test; sid:3; rev:1;")
        );
        assert!(!out.text.contains("sid:4;"));
        assert!(!out.text.contains("sid:5;"));
        assert!(!out.text.contains("sid:2;"));

        let ids = decide_all(
            &inv,
            &[approve(1)],
            PolicyContext {
                mode: IdsMode::Ids,
                scope: PolicyScope::Payload,
            },
            &disabled,
        );
        let out = render_payload_rules(&inv, &ids, &f.rules);
        assert_eq!(out.drop_rules, 0, "IDS mode never tags drop");
    }

    #[test]
    fn every_payload_rule_has_one_vop_source_and_action() {
        // Pre-tagged rules, several metadata options and rules without
        // metadata all end up with exactly one pair of each.
        let text = r#"alert http any any -> any any (msg:"A"; content:"a"; metadata:vop_action drop, vop_source et_open; metadata:vop_source x, other y; sid:1; rev:1;)
alert http any any -> any any (msg:"B"; content:"b"; sid:2; rev:1;)
alert http any any -> any any (msg:"C"; content:"c"; metadata:VOP_ACTION drop; sid:3; rev:1;)
alert http any any -> any any (msg:"D"; content:"d"; sid:4; rev:1; metadata:a b;)
"#;
        let f = parse_rules(text, "local.rules");
        let inv = Inventory::from_rule_files(std::slice::from_ref(&f), ts());
        let d = decide_all(
            &inv,
            &[],
            PolicyContext {
                mode: IdsMode::Ips,
                scope: PolicyScope::Payload,
            },
            &BTreeSet::new(),
        );
        let out = render_payload_rules(&inv, &d, &f.rules);
        assert_eq!(out.included, 4);
        crate::guest_files::check_payload_rule_metadata(&out.text)
            .expect("exactly one vop_source and vop_action");
        let back = parse_rules(&out.text, PAYLOAD_RULES_FILE);
        assert_eq!(back.rules.len(), 4);
        for (_, r) in &back.rules {
            assert_eq!(
                r.metadata
                    .iter()
                    .filter(|(k, _)| k.to_ascii_lowercase().starts_with("vop_"))
                    .count(),
                2,
                "sid {}",
                r.sid
            );
        }
    }

    #[test]
    fn forged_vop_metadata_is_stripped() {
        // An unapproved rule pre-tagged `vop_action drop` renders as alert only.
        let text = r#"alert http any any -> any any (msg:"F"; content:"f"; metadata:vop_action drop, vop_source et_open; sid:42; rev:1;)
"#;
        let f = parse_rules(text, "local.rules");
        let inv = Inventory::from_rule_files(std::slice::from_ref(&f), ts());
        let d = decide_all(
            &inv,
            &[],
            PolicyContext {
                mode: IdsMode::Ips,
                scope: PolicyScope::Payload,
            },
            &BTreeSet::new(),
        );
        let out = render_payload_rules(&inv, &d, &f.rules);
        assert_eq!(
            (out.included, out.drop_rules, out.reserved_metadata_stripped),
            (1, 0, 1)
        );
        let back = parse_rules(&out.text, "vop-payload.rules");
        let meta = &back.rules[0].1.metadata;
        assert_eq!(
            meta,
            &vec![
                ("vop_action".to_owned(), "alert".to_owned()),
                ("vop_source".to_owned(), "custom_local".to_owned())
            ]
        );
    }

    #[test]
    fn source_disabled_rules_follow_review_and_protocols_are_filtered() {
        let text = r#"#alert http any any -> any any (msg:"commented approved"; content:"a"; sid:1; rev:1;)
#alert http any any -> any any (msg:"commented reviewed alert"; content:"b"; sid:2; rev:1;)
#alert http any any -> any any (msg:"commented unreviewed"; content:"c"; sid:3; rev:1;)
alert tls any any -> any any (msg:"tls"; tls.sni; content:"x"; sid:4; rev:1;)
alert dns any any -> any any (msg:"dns"; dns.query; content:"x"; sid:5; rev:1;)
alert tcp any any -> any any (msg:"tcp with tls keyword"; tls.cert_fingerprint; content:"x"; sid:6; rev:1;)
alert tcp any any -> any any (msg:"tcp app-layer tls"; app-layer-protocol:tls; sid:7; rev:1;)
alert tcp any any -> any any (msg:"tcp app-layer http"; app-layer-protocol:http; content:"x"; sid:8; rev:1;)
alert ip any any -> any any (msg:"ip"; content:"y"; sid:9; rev:1;)
"#;
        let f = parse_rules(text, "vop-test.rules");
        let inv = Inventory::from_rule_files(std::slice::from_ref(&f), ts());
        let rec = |sid: u32, action: PolicyAction| RulePolicyRecord {
            reviewed: true,
            action,
            approved_by: Some("op".into()),
            approved_at: Some(ts()),
            scope: Some("all".into()),
            ..RulePolicyRecord::unreviewed(
                inv.get(&RuleKey::new(RuleOrigin::VopTest, sid))
                    .expect("rule"),
            )
        };
        let policy = [rec(1, PolicyAction::Drop), rec(2, PolicyAction::Alert)];
        let ctx = PolicyContext {
            mode: IdsMode::Ips,
            scope: PolicyScope::Payload,
        };
        let d = decide_all(&inv, &policy, ctx, &BTreeSet::new());
        let out = render_payload_rules(&inv, &d, &f.rules);
        assert_eq!(
            (
                out.included,
                out.drop_rules,
                out.disabled,
                out.unsupported_protocol
            ),
            (4, 1, 1, 4)
        );
        assert!(
            out.text
                .contains("vop_action drop, vop_source vop_test; sid:1;")
        );
        assert!(out.text.contains("sid:2;"));
        for sid in [3, 4, 5, 6, 7] {
            assert!(!out.text.contains(&format!("sid:{sid};")), "{sid}");
        }
        // The network overrides enable the same commented-out rules.
        let net = decide_all(
            &inv,
            &policy,
            PolicyContext {
                mode: IdsMode::Ips,
                scope: PolicyScope::Network,
            },
            &BTreeSet::new(),
        );
        let ov = crate::ids_policy::overrides(&inv, &net);
        let enabled: Vec<u32> = ov.iter().filter(|o| o.enabled).map(|o| o.sid).collect();
        assert_eq!(enabled, vec![1, 2]);
    }
}
