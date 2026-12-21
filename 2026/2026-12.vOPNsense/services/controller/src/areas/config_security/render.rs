//! Requirements: CFG-001, NET-007, NET-010, PRX-002, PRX-005, SEC-001, SEC-002, SEC-003, SEC-004, CACHE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bfa377-d5ff-489e-8d55-ac67e23fb9b5
//!
//! Pure rendering of one configuration revision into everything the apply
//! pipeline delivers (design 7.3 step 4, 11.4, 12.4, 14.1-14.2, 15.1-15.2,
//! 18.2):
//!
//! * the stable [`InterfaceMap`] (kept from the previous revision);
//! * the merged firewall [`RuleSet`]: `vop-network` base policy, the
//!   `vop-proxy` interception and enrollment page rules;
//! * the vOPNsense-owned `config.xml` sections of `vop-opnsense` plus the
//!   `OPNsense/IDS` section (`vop-filtering`) and the `OPNsense/proxy`
//!   model (`vop-proxy`), with their `configctl` reloads;
//! * the allowlisted guest files: Squid include, SNI list and Unbound
//!   overrides (`vop-proxy`), the cache include and signed-URL list
//!   (`vop-cache`), Suricata thresholds, payload configuration and rules
//!   (`vop-filtering`) and the icapd drop policy;
//! * the host topology spec (privileged `ApplyHostTopology`).
//!
//! A producer whose inputs are missing (an unapproved exclusion policy, no
//! registered inspection CA, unknown cache store size, no rule texts for
//! the payload instance) is skipped and the reason is listed in
//! [`Rendered::notes`]; nothing is dropped silently. Without a rule
//! inventory the network IDS still runs: the `OPNsense/IDS` section is
//! rendered alert-only (IDS mode, no overrides, no drops) until a rule
//! inventory has been received and reviewed. Errors of a producer whose
//! inputs are present fail the render.
//!
//! Every delivered section and file has its own digest; [`select_reloads`]
//! keeps only the `configctl` actions the changed sections need, so an
//! unchanged re-delivery bounces nothing (NET-010, UPD-004).

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use vop_contracts::guest::{
    ConfigApply, ConfigctlAction, GuestFileTarget, GuestFileWrite, XmlSection,
};
use vop_contracts::pfrules::RuleSet;
use vop_contracts::privileged::HostTopologySpec;
use vop_domain::config::DesiredConfig;
use vop_domain::config::{AvLimits, IdsMode, V6Addressing};
use vop_domain::ids::{ClientId, RevisionId};
use vop_domain::policy::ControlKind;
use vop_domain::policy::Exception;
use vop_domain::secret::Secret;
use vop_domain::units::UtcTimestamp;
use vop_filtering::approvals::{PolicyContext, PolicyDecisions, PolicyScope, decide_all};
use vop_filtering::exceptions::{CompiledExceptions, compile, render_threshold_config};
use vop_filtering::ids_policy::{IdsPolicyInputs, OPNSENSE_IDS_MODEL_VERSION, render_ids_section};
use vop_filtering::inventory::{Inventory, RulePolicyRecord};
use vop_filtering::net::Cidr;
use vop_filtering::payload_suricata::{
    PayloadPaths, PayloadSuricataInputs, render_payload_rules, render_payload_yaml,
};
use vop_filtering::rules::{ParsedRule, RuleOrigin};
use vop_network::HostNics;
use vop_opnsense::InterfaceMap;
use vop_opnsense::compat::{
    CICAP_TEMPLATE, CLAMAV_TEMPLATE, IDS_TEMPLATE, PROXY_TEMPLATE, ReleaseCapabilities,
    model_apply, proxy_apply,
};
use vop_opnsense::config_xml::{
    ExtraFingerprint, RenderContext, RenderedSections, render_sections,
};

/// Certificate refid of the OPNsense web GUI certificate written by the
/// bootstrap document (the lifecycle area uses the same value).
pub const DEFAULT_WEBGUI_CERTREF: &str = "vopwebgui0001";

/// Rendering failure (shown to operators as a validation issue or a
/// failed step).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{producer}: {reason}")]
pub struct RenderFailure {
    /// Producer (`interfaces`, `firewall`, `ids`, ...).
    pub producer: &'static str,
    /// Reason.
    pub reason: String,
}

fn fail(producer: &'static str, e: impl std::fmt::Display) -> RenderFailure {
    RenderFailure {
        producer,
        reason: e.to_string(),
    }
}

/// IDS inputs of a render (not versioned with the configuration).
#[derive(Debug, Clone, Default)]
pub struct IdsSnapshot {
    /// Current rule inventory.
    pub inventory: Option<Inventory>,
    /// `ids_rule_policy` rows.
    pub policy: Vec<RulePolicyRecord>,
    /// Stored exceptions (every control).
    pub exceptions: Vec<Exception>,
    /// Parsed rules of the last rule update (payload rule file).
    pub rules: Vec<(RuleOrigin, ParsedRule)>,
    /// Bound addresses per client (client-scoped exceptions).
    pub client_addrs: BTreeMap<ClientId, Vec<IpAddr>>,
}

/// External facts of a render.
#[derive(Debug, Clone)]
pub struct RenderFacts {
    /// Release capabilities of the guest.
    pub caps: &'static ReleaseCapabilities,
    /// Web GUI certificate refid.
    pub webgui_certref: String,
    /// Refid of the inspection CA in the guest (`OPNsense/proxy` model).
    pub ca_refid: Option<String>,
    /// PPPoE password, when the WAN uses PPPoE.
    pub pppoe_password: Option<Secret<String>>,
    /// Current kernel names of the role NICs.
    pub host_nics: Option<HostNics>,
    /// Squid store size in MB (`None` until guestd reported its disk).
    pub cache_dir_mb: Option<u64>,
    /// IDS inputs.
    pub ids: IdsSnapshot,
    /// Whether the guest CPU supports Hyperscan (`None`: not reported;
    /// the portable `ac` matcher is used).
    pub hyperscan: Option<bool>,
    /// Delegated IPv6 prefix (DHCPv6-PD) of tracked protected networks
    /// (`None`: not known; their IPv6 subnets are missing from
    /// `HOME_NET`).
    pub delegated_v6: Option<Cidr>,
    /// Render time.
    pub now: UtcTimestamp,
}

/// XPath of the IDS model section.
pub const IDS_XPATH: &str = "OPNsense/IDS";
/// The proxy model section (references the signing CA `refid`).
pub const PROXY_XPATH: &str = "OPNsense/proxy";
/// The os-clamav model section.
pub const CLAMAV_XPATH: &str = vop_malware::clamd_conf::CLAMAV_XPATH;
/// The os-c-icap model section.
pub const CICAP_XPATH: &str = vop_malware::cicap_conf::CICAP_XPATH;

/// Guest files of the IDS producers (network thresholds, payload
/// instance, icapd drop policy).
pub const IDS_FILE_TARGETS: [GuestFileTarget; 5] = [
    GuestFileTarget::SuricataThreshold,
    GuestFileTarget::PayloadSuricataThreshold,
    GuestFileTarget::PayloadSuricataYaml,
    GuestFileTarget::PayloadSuricataRules,
    GuestFileTarget::IcapdDropPolicy,
];

/// `icapd.toml` (`GuestFileTarget::IcapdConfig`): the keys the controller
/// owns (payload IDS/IPS mode, the approved clamd limits, the effective
/// AV limit and the cache object ceiling, the Squid ports and the payload
/// Suricata `HOME_NET`). [`render`] adds the enrollment probe hostname
/// only when it differs from the default shared by guestd and vop-icapd.
/// Without it the `vop_icapd` rc script never starts (`required_files`)
/// and Squid's mandatory RESPMOD chain fails (live OPNsense 26.7 finding).
///
/// `[squid]`: `explicit_port` (explicit vs intercepted treatment by
/// Squid's listening port) follows `DesiredConfig.proxy`, `purge_addr` is
/// the include's loopback manager listener
/// ([`vop_proxy::squid_conf::MANAGER_PORT`]). `[replay] home_net` lets
/// icapd check that its synthetic placeholder ranges stay outside the
/// payload Suricata's `HOME_NET`. `[hold] window` is the configured
/// tail-hold window (`proxy.hold_window`).
pub fn icapd_toml(
    mode: IdsMode,
    limits: &AvLimits,
    cache_max_object: u64,
    proxy: &vop_domain::config::ProxyCfg,
    home_net: &[String],
) -> String {
    let mode = match mode {
        IdsMode::Ids => "ids",
        IdsMode::Ips => "ips",
    };
    // CIDR text only (digits, hex, '.', ':', '/'): nothing to escape.
    let home: Vec<String> = home_net
        .iter()
        .filter(|n| {
            !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':' | b'/'))
        })
        .map(|n| format!("\"{n}\""))
        .collect();
    format!(
        "# vop-icapd configuration, rendered by vOPNsense (unlisted keys keep their defaults).\n\
         mode = \"{mode}\"\n\
         \n\
         [limits]\n\
         effective_av_limit = {effective}\n\
         max_request_body = {effective}\n\
         cache_max_object = {cache_max_object}\n\
         \n\
         [clamav]\n\
         stream_max_length = {sml}\n\
         max_scan_size = {mss}\n\
         max_file_size = {mfs}\n\
         max_recursion = {mr}\n\
         max_files = {mf}\n\
         max_embedded_pe = {mpe}\n\
         max_scan_time_ms = {mst}\n\
         \n\
         [squid]\n\
         purge_addr = \"127.0.0.1:{manager}\"\n\
         explicit_port = {explicit}\n\
         \n\
         [replay]\n\
         home_net = [{home}]\n\
         \n\
         [hold]\n\
         window = {hold}\n",
        effective = limits.effective().get(),
        sml = limits.stream_max_length.get(),
        mss = limits.max_scan_size.get(),
        mfs = limits.max_file_size.get(),
        mr = limits.max_recursion,
        mf = limits.max_files,
        mpe = limits.max_embedded_pe.get(),
        mst = limits.max_scan_time_ms,
        manager = vop_proxy::squid_conf::MANAGER_PORT,
        explicit = proxy.explicit_port,
        home = home.join(", "),
        hold = proxy.hold_window.get(),
    )
}

fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
        h.update([0]);
    }
    hex::encode(h.finalize())
}

/// Digest over a digest map (order-independent, stable).
pub fn digest_of_map(m: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    for (k, v) in m {
        h.update(k.as_bytes());
        h.update([0]);
        h.update(v.as_bytes());
        h.update([0]);
    }
    hex::encode(h.finalize())
}

/// Keys whose digest in `target` differs from `base`, plus keys only in
/// `base`. Without a base (or with an empty one, written before per-key
/// digests existed) every key of `target` is changed.
pub fn changed_keys(
    target: &BTreeMap<String, String>,
    base: Option<&BTreeMap<String, String>>,
) -> BTreeSet<String> {
    match base {
        Some(b) if !b.is_empty() => target
            .iter()
            .filter(|(k, v)| b.get(*k) != Some(*v))
            .map(|(k, _)| k.clone())
            .chain(b.keys().filter(|k| !target.contains_key(*k)).cloned())
            .collect(),
        _ => target.keys().cloned().collect(),
    }
}

/// True if a `configctl` action is needed after the sections `changed`
/// were written. Unknown actions run whenever anything changed.
pub fn reload_needed(a: &ConfigctlAction, map: &InterfaceMap, changed: &BTreeSet<String>) -> bool {
    let has = |x: &str| changed.contains(x);
    let any_iface =
        changed.iter().any(|x| x.starts_with("interfaces/")) || has("vlans") || has("ppps");
    let routing = has("gateways") || has("staticroutes");
    // OPNsense writes the addresses of the proxy's interfaces into
    // `squid.conf` (`http_port <address>:<port>`), so a protected interface
    // that changed needs a new template and a restart even when the proxy
    // model did not change.
    let proxy = has(PROXY_XPATH)
        || std::iter::once(&map.lan.key)
            .chain(map.vlans.iter().map(|v| &v.iface.key))
            .any(|k| has(&format!("interfaces/{k}")));
    match (a.service.as_str(), a.action.as_str()) {
        ("interface", "reconfigure") => a.args.first().is_some_and(|k| {
            has(&format!("interfaces/{k}"))
                || (has("ppps") && *k == map.wan.key)
                || (has("vlans") && map.vlans.iter().any(|v| v.iface.key == *k))
        }),
        ("interface", "vlan") => has("vlans"),
        ("interface", "routes") => any_iface || routing,
        ("filter", _) => {
            any_iface
                || routing
                || changed.iter().any(|x| {
                    x.starts_with("filter/")
                        || x.starts_with("nat/")
                        || x == "OPNsense/Firewall/Alias"
                })
        }
        ("unbound", _) => any_iface || has("unbound") || has("OPNsense/unboundplus"),
        ("dhcpd" | "dhcpd6" | "kea" | "dnsmasq", _) => {
            any_iface || has("dhcpd") || has("dhcpdv6") || has("dnsmasq") || has("OPNsense/Kea")
        }
        ("webgui", _) => changed.iter().any(|x| x.starts_with("system/")),
        // Model templates render with their service (see `model_apply`).
        ("template", "reload") => match a.args.first().map(String::as_str) {
            Some(PROXY_TEMPLATE) => proxy,
            Some(IDS_TEMPLATE) => has(IDS_XPATH),
            Some(CLAMAV_TEMPLATE) => has(CLAMAV_XPATH),
            Some(CICAP_TEMPLATE) => has(CICAP_XPATH) || has(CLAMAV_XPATH),
            _ => !changed.is_empty(),
        },
        ("ids", _) => has(IDS_XPATH),
        ("proxy", _) => proxy,
        ("clamav", _) => has(CLAMAV_XPATH),
        // c-icap's virus_scan service talks to clamd: a clamd restart
        // drops its connections, so c-icap follows.
        ("cicap", _) => has(CICAP_XPATH) || has(CLAMAV_XPATH),
        _ => !changed.is_empty(),
    }
}

/// The actions of `full` the `changed` sections need, in order.
pub fn select_reloads(
    full: &[ConfigctlAction],
    map: &InterfaceMap,
    changed: &BTreeSet<String>,
) -> Vec<ConfigctlAction> {
    full.iter()
        .filter(|a| reload_needed(a, map, changed))
        .cloned()
        .collect()
}

/// Everything rendered for one revision.
#[derive(Debug, Clone)]
pub struct Rendered {
    /// Revision.
    pub revision: RevisionId,
    /// Interface map.
    pub map: InterfaceMap,
    /// Merged firewall rules.
    pub rules: RuleSet,
    /// `config.xml` sections (`vop-opnsense` plus IDS and proxy model).
    pub sections: RenderedSections,
    /// Allowlisted guest files, in delivery order.
    pub files: Vec<GuestFileWrite>,
    /// Host bridge topology.
    pub host_spec: Option<HostTopologySpec>,
    /// Skipped producers and warnings.
    pub notes: Vec<String>,
    /// SEC-004 outcome text per applied IDS exception.
    pub exception_outcomes: BTreeMap<String, String>,
}

impl Rendered {
    /// The section body (`POST /v1/config/apply`) without reloads,
    /// refused if a section the contract does not own changed since
    /// `applied`.
    pub fn sections_apply(
        &self,
        applied: Option<&ExtraFingerprint>,
    ) -> Result<ConfigApply, RenderFailure> {
        let mut body = match applied {
            Some(fp) => self
                .sections
                .to_config_apply_checked(fp)
                .map_err(|e| fail("config.xml", e))?,
            None => self
                .sections
                .to_config_apply()
                .map_err(|e| fail("config.xml", e))?,
        };
        body.reloads.clear();
        Ok(body)
    }

    /// The reload body: no sections, every reload in order.
    pub fn reload_apply(&self) -> ConfigApply {
        ConfigApply {
            sections: Vec::new(),
            reloads: self.sections.reloads.clone(),
        }
    }

    /// The previous sections with the reloads that undo the sections of
    /// `replaced` (rollback body; every reload without `replaced`).
    pub fn restore_apply(&self, replaced: Option<&Rendered>) -> Result<ConfigApply, RenderFailure> {
        let mut body = self
            .sections
            .to_config_apply()
            .map_err(|e| fail("config.xml", e))?;
        if let Some(r) = replaced {
            body.reloads = self.reloads_since(Some(&r.section_digests()));
        }
        Ok(body)
    }

    /// Digest of every owned section by xpath.
    pub fn section_digests(&self) -> BTreeMap<String, String> {
        self.sections
            .owned
            .iter()
            .map(|s| {
                (
                    s.xpath.clone(),
                    sha256_hex(&[s.xpath.as_bytes(), s.xml.as_bytes()]),
                )
            })
            .collect()
    }

    /// Digest of every guest file by target name.
    pub fn file_digests(&self) -> BTreeMap<String, String> {
        self.files
            .iter()
            .map(|f| (f.target.as_str().to_owned(), f.sha256.clone()))
            .collect()
    }

    /// Digest of the owned sections (idempotency check).
    pub fn sections_digest(&self) -> String {
        digest_of_map(&self.section_digests())
    }

    /// Digest of the guest files (idempotency check).
    pub fn files_digest(&self) -> String {
        digest_of_map(&self.file_digests())
    }

    /// The reloads needed after delivering this rendering over a guest
    /// whose sections have the digests `base`.
    pub fn reloads_since(&self, base: Option<&BTreeMap<String, String>>) -> Vec<ConfigctlAction> {
        let changed = changed_keys(&self.section_digests(), base);
        select_reloads(&self.sections.reloads, &self.map, &changed)
    }

    /// Targets of the guest files.
    pub fn file_targets(&self) -> BTreeSet<GuestFileTarget> {
        self.files.iter().map(|f| f.target).collect()
    }
}

/// The `vop-network` interface map derived from the guest interface map.
pub fn network_map(cfg: &DesiredConfig, map: &InterfaceMap) -> vop_network::InterfaceMap {
    vop_network::InterfaceMap {
        wan: map.wan.key.clone(),
        mgmt: Some(map.mgmt.key.clone()),
        networks: map
            .protected_assignments(cfg)
            .into_iter()
            .map(|(name, a)| (name, a.key.clone()))
            .collect(),
    }
}

/// The `vop-proxy` firewall topology derived from the guest interface map.
pub fn firewall_topology(
    cfg: &DesiredConfig,
    map: &InterfaceMap,
) -> vop_proxy::topology::FirewallTopology {
    let protected = cfg
        .protected_networks()
        .into_iter()
        .filter_map(|net| {
            map.assignment_for_network(cfg, &net.name).map(|a| {
                vop_proxy::topology::ProtectedInterface::from_net(net, &a.key, &a.device, None)
            })
        })
        .collect();
    vop_proxy::topology::FirewallTopology {
        wan: map.wan.key.clone(),
        mgmt: map.mgmt.key.clone(),
        wan_device: map.wan.device.clone(),
        mgmt_device: map.mgmt.device.clone(),
        protected,
    }
}

/// Network and payload decisions plus compiled exceptions.
struct IdsPolicy<'a> {
    inv: &'a Inventory,
    exceptions: CompiledExceptions,
    network: PolicyDecisions,
    payload: PolicyDecisions,
}

fn ids_policy<'a>(
    cfg: &DesiredConfig,
    ids: &'a IdsSnapshot,
    now: UtcTimestamp,
) -> Option<IdsPolicy<'a>> {
    let inv = ids.inventory.as_ref()?;
    let addrs = |c: &ClientId| ids.client_addrs.get(c).cloned().unwrap_or_default();
    let exceptions = compile(&ids.exceptions, now, inv, &addrs);
    let ctx = |scope| PolicyContext {
        mode: cfg.ids.mode,
        scope,
    };
    let network = decide_all(
        inv,
        &ids.policy,
        ctx(PolicyScope::Network),
        &exceptions.disabled,
    );
    let payload = decide_all(
        inv,
        &ids.policy,
        ctx(PolicyScope::Payload),
        &exceptions.disabled,
    );
    Some(IdsPolicy {
        inv,
        exceptions,
        network,
        payload,
    })
}

/// The `vop-icapd` payload drop policy (approved drop set of the payload
/// instance and the source of every known SID).
pub fn drop_policy_json(p: &PolicyDecisions, inv: &Inventory) -> Result<String, RenderFailure> {
    let drop: Vec<serde_json::Value> = p
        .drop_set()
        .into_iter()
        .map(|k| serde_json::json!({ "source": k.source.key(), "sid": k.sid }))
        .collect();
    let mut sid_sources = BTreeMap::new();
    for (sid, keys) in inv.sid_index() {
        if let [k] = keys.as_slice() {
            sid_sources.insert(sid.to_string(), k.source.key());
        }
    }
    serde_json::to_string(&serde_json::json!({
        "version": inv.version,
        "drop": drop,
        "sid_sources": sid_sources,
    }))
    .map_err(|e| fail("icapd drop policy", e))
}

/// The `OPNsense/clamav` and `OPNsense/cicap` model sections for the
/// approved limits (the effective limit capped by the stock component
/// maxima) and their reloads: clamd first, then c-icap.
pub fn av_sections(
    cfg: &DesiredConfig,
    limits: &vop_domain::config::AvLimits,
) -> Result<(Vec<XmlSection>, Vec<ConfigctlAction>), RenderFailure> {
    use vop_malware::{cicap_conf, clamd_conf, limits as av};
    let maxima = av::ComponentMaxima::stock();
    av::check_limits(limits, &maxima).map_err(|e| fail("antivirus", e))?;
    let clamav = clamd_conf::clamav_section(&cfg.av, &clamd_conf::ClamdSettings::default())
        .map_err(|e| fail("antivirus", e))?;
    let cicap = cicap_conf::cicap_section(
        av::effective_limit(limits, &maxima),
        &cicap_conf::CicapSettings::default(),
    )
    .map_err(|e| fail("antivirus", e))?;
    Ok((
        vec![clamav, cicap],
        [
            (CLAMAV_TEMPLATE, clamd_conf::clamav_reload()),
            (CICAP_TEMPLATE, cicap_conf::cicap_reload()),
        ]
        .into_iter()
        .flat_map(|(t, a)| model_apply(t, &a.service, &a.action))
        .collect(),
    ))
}

fn push_reload(reloads: &mut Vec<ConfigctlAction>, a: ConfigctlAction) {
    if !reloads.contains(&a) {
        reloads.push(a);
    }
}

/// Renders revision `revision` of `cfg`. `map_base` keeps interface keys
/// stable (the map of the same or the previous revision); `tombstone_base`
/// is the map currently applied in the guest (VLAN interfaces it has and
/// the new map lacks are deleted).
///
/// Networks that track a static routed WAN prefix are rendered as the
/// static networks they are ([`vop_network::lan::resolve_static_tracks`]).
pub fn render(
    revision: RevisionId,
    cfg: &DesiredConfig,
    facts: &RenderFacts,
    map_base: Option<&InterfaceMap>,
    tombstone_base: Option<&InterfaceMap>,
) -> Result<Rendered, RenderFailure> {
    let resolved = vop_network::lan::resolve_static_tracks(cfg);
    let cfg = resolved.as_ref();
    let mut notes = Vec::new();
    let map = InterfaceMap::assign(cfg, map_base).map_err(|e| fail("interfaces", e))?;

    // Firewall: base policy + interception/enrollment page.
    let base =
        vop_network::base_policy(cfg, &network_map(cfg, &map)).map_err(|e| fail("firewall", e))?;
    let topo = firewall_topology(cfg, &map);
    let mut files = Vec::new();
    let mut extra_sections: Vec<XmlSection> = Vec::new();
    let mut extra_reloads: Vec<ConfigctlAction> = Vec::new();
    // Antivirus (design 17): the os-clamav and os-c-icap models, restarted
    // before the proxy so Squid's mandatory ICAP chain finds c-icap and
    // clamd running with the approved limits.
    match &cfg.av.approved_limits {
        Some(limits) => {
            let (sections, reloads) = av_sections(cfg, limits)?;
            extra_sections.extend(sections);
            for a in reloads {
                push_reload(&mut extra_reloads, a);
            }
        }
        None => notes.push(
            "antivirus models not rendered: the antivirus limits are not approved (AV-002)"
                .to_owned(),
        ),
    }
    let proxy = if cfg.exclusions.is_approved() {
        let artifacts = vop_proxy::exclusions::ExclusionArtifacts::from_policy(&cfg.exclusions)
            .map_err(|e| fail("exclusions", e))?;
        let params = vop_proxy::interception::InterceptionParams::from_config(
            &cfg.proxy,
            Default::default(),
        );
        let rules = vop_proxy::proxy_rules(&topo, &params, &artifacts, &cfg.enroll_page)
            .map_err(|e| fail("interception", e))?;
        let mut include_params = vop_proxy::squid_conf::SquidIncludeParams::from_config(
            &cfg.proxy,
            &cfg.enrollment.probe_host,
            &topo,
        );
        // The include names the cache include only when it is rendered
        // below: Squid refuses a configuration whose `include` target is
        // missing (live 26.7: a controller without room for a cache store
        // made every proxy reload fail `squid -k parse`).
        if facts.cache_dir_mb.is_none() {
            include_params.cache_include = None;
        }
        let include = vop_proxy::squid_conf::include_file(&include_params, &Default::default())
            .map_err(|e| fail("squid include", e))?;
        files.push(include);
        files.push(
            vop_proxy::squid_conf::noinspect_sni_file(
                &artifacts.sni_domains,
                &artifacts.policy_version,
            )
            .map_err(|e| fail("squid SNI list", e))?,
        );
        let mut overrides = vop_proxy::dns::probe_overrides(&topo, &cfg.enrollment.probe_host)
            .map_err(|e| fail("dns overrides", e))?;
        overrides.extend(
            vop_proxy::dns::enroll_page_overrides(&topo, &cfg.enroll_page.enabled_networks)
                .map_err(|e| fail("dns overrides", e))?,
        );
        files.push(
            vop_proxy::dns::unbound_overrides_file(&overrides)
                .map_err(|e| fail("dns overrides", e))?,
        );
        match &facts.ca_refid {
            Some(refid) => {
                let p = vop_proxy::squid_conf::ProxyModelParams::from_config(
                    &cfg.proxy,
                    map.protected_keys(cfg),
                    refid,
                );
                extra_sections.push(
                    vop_proxy::squid_conf::proxy_model_section(&p, &map.wan.key, &map.mgmt.key)
                        .map_err(|e| fail("proxy model", e))?,
                );
                for a in proxy_apply() {
                    push_reload(&mut extra_reloads, a);
                }
            }
            None => notes.push(
                "proxy model not rendered: no inspection CA is registered in the guest yet"
                    .to_owned(),
            ),
        }
        Some(rules)
    } else {
        notes.push("interception rules not rendered: the no-inspection exclusion policy is not approved (PRX-005)".to_owned());
        None
    };
    let rules = RuleSet::merge(std::iter::once(base).chain(proxy));
    rules.validate().map_err(|e| fail("firewall", e))?;

    // Cache include.
    match facts.cache_dir_mb {
        Some(mb) => {
            let mut input = vop_cache::squid_cache_conf::CacheConfInput::normal(mb);
            input.enabled = cfg.cache.enabled;
            input.max_object = cfg.cache.max_object;
            let (f, warnings) = vop_cache::squid_cache_conf::conf_file(&input)
                .map_err(|e| fail("cache include", e))?;
            notes.extend(warnings.iter().map(|w| format!("cache: {w:?}")));
            files.push(vop_cache::signed_url::signed_url_file());
            files.push(f);
        }
        None => notes.push(
            "cache include not rendered: the guest cache store size is not known yet".to_owned(),
        ),
    }

    // IDS.
    let mut exception_outcomes = BTreeMap::new();
    let home = vop_filtering::net::home_net_from_config(cfg, facts.delegated_v6);
    let icapd_home: Vec<String> = home.iter().map(ToString::to_string).collect();
    let hyperscan = facts.hyperscan.unwrap_or(false);
    if facts.hyperscan.is_none() {
        notes.push("IDS uses the portable pattern matcher: Hyperscan support of the guest CPU is not reported".to_owned());
    }
    if facts.delegated_v6.is_none()
        && cfg.protected_networks().iter().any(|n| {
            n.v6.as_ref()
                .is_some_and(|v| matches!(v.addressing, V6Addressing::Track { .. }))
        })
    {
        notes.push("IDS HOME_NET lacks the IPv6 subnets of tracked networks: the delegated prefix is not known yet".to_owned());
    }
    let interfaces = vec![map.wan.key.clone(), map.lan.key.clone()];
    // vop-icapd blocks payload IDS drops only with a rendered drop policy.
    let mut icapd_mode = IdsMode::Ids;
    match ids_policy(cfg, &facts.ids, facts.now) {
        Some(p) => {
            let section = render_ids_section(&IdsPolicyInputs {
                mode: cfg.ids.mode,
                interfaces,
                home_net: home.clone(),
                hyperscan,
                sources: cfg.ids.sources.clone(),
                inventory: p.inv,
                decisions: &p.network,
                model_version: OPNSENSE_IDS_MODEL_VERSION.into(),
            })
            .map_err(|e| fail("ids", e))?;
            extra_sections.push(section);
            for a in model_apply(IDS_TEMPLATE, "ids", "restart") {
                push_reload(&mut extra_reloads, a);
            }
            for a in &p.exceptions.applied {
                exception_outcomes.insert(a.id.to_string(), a.outcome.clone());
            }
            for r in &p.exceptions.rejected {
                exception_outcomes.insert(r.id.to_string(), format!("rejected: {}", r.error));
            }
            let threshold = render_threshold_config(&p.exceptions);
            let mut payload =
                PayloadSuricataInputs::new(home, cfg.av.approved_limits.as_ref(), &p.inv.version);
            payload.hyperscan = hyperscan;
            match render_payload_yaml(&payload) {
                Ok(yaml) if !facts.ids.rules.is_empty() => {
                    let payload_rules = render_payload_rules(p.inv, &p.payload, &facts.ids.rules);
                    files.extend(
                        vop_filtering::guest_files::ids_guest_files(
                            &PayloadPaths::default(),
                            &threshold,
                            &yaml,
                            &payload_rules,
                        )
                        .map_err(|e| fail("payload suricata", e))?,
                    );
                    files.push(GuestFileWrite::new(
                        GuestFileTarget::IcapdDropPolicy,
                        drop_policy_json(&p.payload, p.inv)?,
                    ));
                    icapd_mode = cfg.ids.mode;
                }
                Ok(_) => {
                    files.push(GuestFileWrite::new(
                        GuestFileTarget::SuricataThreshold,
                        threshold,
                    ));
                    notes.push("payload suricata not rendered: the rule texts of the last rule update are not loaded".to_owned());
                }
                Err(e) => {
                    files.push(GuestFileWrite::new(
                        GuestFileTarget::SuricataThreshold,
                        threshold,
                    ));
                    notes.push(format!("payload suricata not rendered: {e}"));
                }
            }
        }
        None => {
            // No inventory: nothing can have been reviewed, so the network
            // IDS runs alert-only (IDS mode, vendor actions untouched,
            // nothing dropped) and the IDS exceptions wait for the
            // inventory they are checked against.
            let empty = Inventory::build(Vec::new(), facts.now);
            let section = render_ids_section(&IdsPolicyInputs {
                mode: IdsMode::Ids,
                interfaces,
                home_net: home,
                hyperscan,
                sources: cfg.ids.sources.clone(),
                inventory: &empty,
                decisions: &PolicyDecisions::default(),
                model_version: OPNSENSE_IDS_MODEL_VERSION.into(),
            })
            .map_err(|e| fail("ids", e))?;
            extra_sections.push(section);
            for a in model_apply(IDS_TEMPLATE, "ids", "restart") {
                push_reload(&mut extra_reloads, a);
            }
            notes.push(
                "IDS runs alert-only: no rule inventory has been received yet, so no rule can be reviewed for blocking; \
                 payload inspection rules and IDS exceptions wait for the inventory"
                    .to_owned(),
            );
        }
    }
    // vop-icapd (Squid's RESPMOD chain, bypass=off): its configuration
    // carries the approved clamd limits it verifies, so it follows them.
    if let Some(limits) = &cfg.av.approved_limits {
        let mut config = icapd_toml(
            icapd_mode,
            limits,
            cfg.cache.max_object.get(),
            &cfg.proxy,
            &icapd_home,
        );
        let host = &cfg.enrollment.probe_host;
        if host != vop_domain::config::DEFAULT_PROBE_HOST {
            // guestd also reads this key for the probe TLS certificate.
            // It needs a dotted DNS name, and Unbound appends the root
            // dot itself. The DNS alphabet needs no TOML escaping.
            if !vop_domain::validation::is_valid_hostname(host)
                || !host.contains('.')
                || host.ends_with('.')
                || host.parse::<IpAddr>().is_ok()
            {
                return Err(fail(
                    "icapd",
                    "enrollment.probe_host must be a DNS name with at least two labels and no trailing dot",
                ));
            }
            config.push_str(&format!("\n[probe]\nhost = \"{host}\"\n"));
        }
        files.push(GuestFileWrite::new(GuestFileTarget::IcapdConfig, config));
    }
    for e in &facts.ids.exceptions {
        if e.control != ControlKind::IdsRule {
            exception_outcomes.insert(
                e.id.to_string(),
                format!(
                    "not enforced: no producer for the {} control yet",
                    super::exceptions::control_text(e.control)
                ),
            );
        }
    }
    files
        .iter()
        .try_for_each(GuestFileWrite::validate)
        .map_err(|e| fail("guest files", e))?;

    // config.xml sections.
    let rctx = RenderContext {
        cfg,
        map: &map,
        caps: facts.caps,
        dhcp: facts.caps.dhcp_backend(None),
        rules: &rules,
        pppoe_password: facts.pppoe_password.as_ref(),
        webgui_certref: &facts.webgui_certref,
        previous_map: tombstone_base,
    };
    let mut sections = render_sections(&rctx).map_err(|e| fail("config.xml", e))?;
    sections.owned.extend(extra_sections);
    for a in extra_reloads {
        push_reload(&mut sections.reloads, a);
    }

    // Host topology.
    let host_spec = match &facts.host_nics {
        Some(nics) => Some(
            vop_network::HostTopology::from_config(cfg, nics)
                .map_err(|e| fail("host topology", e))?
                .to_spec(cfg.wan.mac),
        ),
        None => {
            notes.push("host topology not rendered: the role NICs are not resolved".to_owned());
            None
        }
    };

    Ok(Rendered {
        revision,
        map,
        rules,
        sections,
        files,
        host_spec,
        notes,
        exception_outcomes,
    })
}

#[cfg(test)]
mod tests;
