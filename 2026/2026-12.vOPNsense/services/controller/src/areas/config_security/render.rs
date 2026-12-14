//! Requirements: CFG-001, NET-007, NET-010, PRX-002, PRX-005, SEC-001, SEC-002, SEC-003, SEC-004, CACHE-002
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
//! A producer whose inputs are missing (no rule inventory yet, an
//! unapproved exclusion policy, no registered inspection CA, unknown
//! cache store size) is skipped and the reason is listed in
//! [`Rendered::notes`]; nothing is dropped silently. Errors of a producer
//! whose inputs are present fail the render.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use vop_contracts::guest::{ConfigApply, ConfigctlAction, GuestFileTarget, GuestFileWrite, XmlSection};
use vop_contracts::pfrules::RuleSet;
use vop_contracts::privileged::HostTopologySpec;
use vop_domain::config::DesiredConfig;
use vop_domain::ids::{ClientId, RevisionId};
use vop_domain::policy::Exception;
use vop_domain::secret::Secret;
use vop_domain::units::UtcTimestamp;
use vop_filtering::approvals::{PolicyContext, PolicyDecisions, PolicyScope, decide_all};
use vop_filtering::exceptions::{CompiledExceptions, compile, render_threshold_config};
use vop_filtering::ids_policy::{IdsPolicyInputs, OPNSENSE_IDS_MODEL_VERSION, render_ids_section};
use vop_filtering::inventory::{Inventory, RulePolicyRecord};
use vop_filtering::payload_suricata::{PayloadPaths, PayloadSuricataInputs, render_payload_rules, render_payload_yaml};
use vop_filtering::rules::{ParsedRule, RuleOrigin};
use vop_opnsense::InterfaceMap;
use vop_opnsense::compat::ReleaseCapabilities;
use vop_opnsense::config_xml::{ExtraFingerprint, RenderContext, RenderedSections, render_sections};
use vop_network::HostNics;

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
    /// Render time.
    pub now: UtcTimestamp,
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
    pub fn sections_apply(&self, applied: Option<&ExtraFingerprint>) -> Result<ConfigApply, RenderFailure> {
        let mut body = match applied {
            Some(fp) => self.sections.to_config_apply_checked(fp).map_err(|e| fail("config.xml", e))?,
            None => self.sections.to_config_apply().map_err(|e| fail("config.xml", e))?,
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

    /// The previous sections with their reloads (rollback body).
    pub fn restore_apply(&self) -> Result<ConfigApply, RenderFailure> {
        self.sections.to_config_apply().map_err(|e| fail("config.xml", e))
    }

    /// Digest of the owned sections (idempotency check).
    pub fn sections_digest(&self) -> String {
        let mut h = Sha256::new();
        for s in &self.sections.owned {
            h.update(s.xpath.as_bytes());
            h.update([0]);
            h.update(s.xml.as_bytes());
            h.update([0]);
        }
        hex::encode(h.finalize())
    }

    /// Digest of the guest files (idempotency check).
    pub fn files_digest(&self) -> String {
        let mut h = Sha256::new();
        for f in &self.files {
            h.update(f.target.as_str().as_bytes());
            h.update([0]);
            h.update(f.sha256.as_bytes());
            h.update([0]);
        }
        hex::encode(h.finalize())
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
pub fn firewall_topology(cfg: &DesiredConfig, map: &InterfaceMap) -> vop_proxy::topology::FirewallTopology {
    let protected = cfg
        .protected_networks()
        .into_iter()
        .filter_map(|net| {
            map.assignment_for_network(cfg, &net.name)
                .map(|a| vop_proxy::topology::ProtectedInterface::from_net(net, &a.key, &a.device, None))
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

fn ids_policy<'a>(cfg: &DesiredConfig, ids: &'a IdsSnapshot, now: UtcTimestamp) -> Option<IdsPolicy<'a>> {
    let inv = ids.inventory.as_ref()?;
    let addrs = |c: &ClientId| ids.client_addrs.get(c).cloned().unwrap_or_default();
    let exceptions = compile(&ids.exceptions, now, inv, &addrs);
    let ctx = |scope| PolicyContext {
        mode: cfg.ids.mode,
        scope,
    };
    let network = decide_all(inv, &ids.policy, ctx(PolicyScope::Network), &exceptions.disabled);
    let payload = decide_all(inv, &ids.policy, ctx(PolicyScope::Payload), &exceptions.disabled);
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

fn push_reload(reloads: &mut Vec<ConfigctlAction>, a: ConfigctlAction) {
    if !reloads.contains(&a) {
        reloads.push(a);
    }
}

/// Renders revision `revision` of `cfg`. `map_base` keeps interface keys
/// stable (the map of the same or the previous revision); `tombstone_base`
/// is the map currently applied in the guest (VLAN interfaces it has and
/// the new map lacks are deleted).
pub fn render(
    revision: RevisionId,
    cfg: &DesiredConfig,
    facts: &RenderFacts,
    map_base: Option<&InterfaceMap>,
    tombstone_base: Option<&InterfaceMap>,
) -> Result<Rendered, RenderFailure> {
    let mut notes = Vec::new();
    let map = InterfaceMap::assign(cfg, map_base).map_err(|e| fail("interfaces", e))?;

    // Firewall: base policy + interception/enrollment page.
    let base = vop_network::base_policy(cfg, &network_map(cfg, &map)).map_err(|e| fail("firewall", e))?;
    let topo = firewall_topology(cfg, &map);
    let mut files = Vec::new();
    let mut extra_sections: Vec<XmlSection> = Vec::new();
    let mut extra_reloads: Vec<ConfigctlAction> = Vec::new();
    let proxy = if cfg.exclusions.is_approved() {
        let artifacts = vop_proxy::exclusions::ExclusionArtifacts::from_policy(&cfg.exclusions)
            .map_err(|e| fail("exclusions", e))?;
        let params = vop_proxy::interception::InterceptionParams::from_config(&cfg.proxy, Default::default());
        let rules = vop_proxy::proxy_rules(&topo, &params, &artifacts, &cfg.enroll_page).map_err(|e| fail("interception", e))?;
        let include = vop_proxy::squid_conf::include_file(
            &vop_proxy::squid_conf::SquidIncludeParams::from_config(&cfg.proxy, &cfg.enrollment.probe_host, &topo),
            &Default::default(),
        )
        .map_err(|e| fail("squid include", e))?;
        files.push(include);
        files.push(
            vop_proxy::squid_conf::noinspect_sni_file(&artifacts.sni_regexes, &artifacts.policy_version)
                .map_err(|e| fail("squid SNI list", e))?,
        );
        let mut overrides = vop_proxy::dns::probe_overrides(&topo, &cfg.enrollment.probe_host).map_err(|e| fail("dns overrides", e))?;
        overrides.extend(
            vop_proxy::dns::enroll_page_overrides(&topo, &cfg.enroll_page.enabled_networks)
                .map_err(|e| fail("dns overrides", e))?,
        );
        files.push(vop_proxy::dns::unbound_overrides_file(&overrides).map_err(|e| fail("dns overrides", e))?);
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
                push_reload(&mut extra_reloads, ConfigctlAction::new("proxy", "reconfigure", &[]));
            }
            None => notes.push("proxy model not rendered: no inspection CA is registered in the guest yet".to_owned()),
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
            let (f, warnings) = vop_cache::squid_cache_conf::conf_file(&input).map_err(|e| fail("cache include", e))?;
            notes.extend(warnings.iter().map(|w| format!("cache: {w:?}")));
            files.push(vop_cache::signed_url::signed_url_file());
            files.push(f);
        }
        None => notes.push("cache include not rendered: the guest cache store size is not known yet".to_owned()),
    }

    // IDS.
    let mut exception_outcomes = BTreeMap::new();
    match ids_policy(cfg, &facts.ids, facts.now) {
        Some(p) => {
            let home = vop_filtering::net::home_net_from_config(cfg, None);
            let section = render_ids_section(&IdsPolicyInputs {
                mode: cfg.ids.mode,
                interfaces: vec![map.wan.key.clone(), map.lan.key.clone()],
                home_net: home.clone(),
                hyperscan: false,
                sources: cfg.ids.sources.clone(),
                inventory: p.inv,
                decisions: &p.network,
                model_version: OPNSENSE_IDS_MODEL_VERSION.into(),
            })
            .map_err(|e| fail("ids", e))?;
            extra_sections.push(section);
            push_reload(&mut extra_reloads, ConfigctlAction::new("ids", "restart", &[]));
            for a in &p.exceptions.applied {
                exception_outcomes.insert(a.id.to_string(), a.outcome.clone());
            }
            for r in &p.exceptions.rejected {
                exception_outcomes.insert(r.id.to_string(), format!("rejected: {}", r.error));
            }
            let threshold = render_threshold_config(&p.exceptions);
            let yaml = render_payload_yaml(&PayloadSuricataInputs::new(
                home,
                cfg.av.approved_limits.as_ref(),
                &p.inv.version,
            ));
            match yaml {
                Ok(yaml) if !facts.ids.rules.is_empty() => {
                    let payload_rules = render_payload_rules(p.inv, &p.payload, &facts.ids.rules);
                    files.extend(
                        vop_filtering::guest_files::ids_guest_files(&PayloadPaths::default(), &threshold, &yaml, &payload_rules)
                            .map_err(|e| fail("payload suricata", e))?,
                    );
                    files.push(GuestFileWrite::new(
                        GuestFileTarget::IcapdDropPolicy,
                        drop_policy_json(&p.payload, p.inv)?,
                    ));
                }
                Ok(_) => {
                    files.push(GuestFileWrite::new(GuestFileTarget::SuricataThreshold, threshold));
                    notes.push("payload suricata not rendered: the rule texts of the last rule update are not loaded".to_owned());
                }
                Err(e) => {
                    files.push(GuestFileWrite::new(GuestFileTarget::SuricataThreshold, threshold));
                    notes.push(format!("payload suricata not rendered: {e}"));
                }
            }
        }
        None => notes.push("IDS policy not rendered: no rule inventory has been received yet".to_owned()),
    }
    files.iter().try_for_each(GuestFileWrite::validate).map_err(|e| fail("guest files", e))?;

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
