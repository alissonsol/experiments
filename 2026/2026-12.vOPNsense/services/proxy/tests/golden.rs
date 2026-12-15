//! Requirements: PRX-001, PRX-002, PRX-005, PRX-006, CERT-002, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42117934-b9e1-47b6-9815-97d307127010
//!
//! Golden tests for the rendered Squid include, SNI list, OPNsense proxy
//! model, interception and enrollment-page rule sets and the Unbound
//! overrides, plus semantic assertions on each. Regenerate the expected
//! files with `UPDATE_GOLDEN=1 cargo test -p vop-proxy --test golden` and
//! review the diff.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use vop_domain::UtcTimestamp;
use vop_domain::config::{EnrollPageCfg, NetCfg, ProxyCfg, RaMode, V6Addressing, V6NetCfg};
use vop_proxy::dns::{enroll_page_overrides, probe_overrides, render_unbound_views};
use vop_proxy::exclusions::{ExclusionArtifacts, ExclusionCatalogue, approve};
use vop_proxy::interception::{
    InterceptionCapabilities, InterceptionParams, Ipv6InterceptForm, interception_rules,
};
use vop_proxy::squid_conf::{
    ProxyModelParams, SquidCapabilities, SquidIncludeParams, TxidVariant, proxy_model_section,
    render_include,
};
use vop_proxy::topology::{FirewallTopology, ProtectedInterface};
use vop_proxy::{enroll_page, pfpreview};

fn golden(name: &str, actual: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, actual).expect("write golden");
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("missing golden {}: {e}", path.display()));
    assert_eq!(
        actual, expected,
        "golden mismatch for {name}; rerun with UPDATE_GOLDEN=1 and review"
    );
}

fn topo() -> FirewallTopology {
    let lan = NetCfg::default();
    let iot = NetCfg {
        name: "IoT".into(),
        v4: Some("192.168.20.0/24".parse().expect("n")),
        gw4: Some("192.168.20.1".parse().expect("a")),
        v6: Some(V6NetCfg {
            addressing: V6Addressing::Static {
                prefix: "fd00:20::/64".parse().expect("p"),
                gateway: "fd00:20::1".parse().expect("g"),
            },
            ra: RaMode::Slaac,
            dhcp6_range: None,
        }),
        ..NetCfg::default()
    };
    FirewallTopology {
        wan: "wan".into(),
        mgmt: "opt9".into(),
        wan_device: "vtnet0".into(),
        mgmt_device: "vtnet2".into(),
        protected: vec![
            ProtectedInterface::from_net(&lan, "lan", "vtnet1", None),
            ProtectedInterface::from_net(&iot, "opt1", "vtnet1_vlan20", None),
        ],
    }
}

fn artifacts() -> ExclusionArtifacts {
    let p = ExclusionCatalogue::default_catalogue()
        .expect("catalogue")
        .proposal();
    ExclusionArtifacts::from_policy(&approve(&p, "admin", UtcTimestamp(1)).expect("approve"))
        .expect("artifacts")
}

/// Non-comment directive lines.
fn directives(conf: &str) -> Vec<&str> {
    conf.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

// `sslcrtd_children` / `sslcrtd_program` are deliberately absent: the
// OPNsense proxy model is their single owner.
const KNOWN_SQUID_DIRECTIVES: [&str; 25] = [
    "external_acl_type",
    "acl",
    "http_access",
    "via",
    "ssl_bump",
    "sslproxy_cert_error",
    "tls_outgoing_options",
    "icap_enable",
    "icap_preview_enable",
    "icap_send_client_ip",
    "icap_client_username_header",
    "request_header_add",
    "adaptation_meta",
    "icap_service",
    "adaptation_service_chain",
    "adaptation_access",
    "request_header_access",
    "logformat",
    "access_log",
    "include",
    "server_persistent_connections",
    "client_persistent_connections",
    "cache",
    "http_port",
    "https_port",
];

fn check_squid_semantics(conf: &str) {
    let lines = directives(conf);
    for l in &lines {
        let kw = l.split_whitespace().next().expect("kw");
        assert!(
            KNOWN_SQUID_DIRECTIVES.contains(&kw),
            "unexpected directive {kw}"
        );
        assert!(
            !l.contains("{{") && !l.contains("{%"),
            "unrendered template: {l}"
        );
    }
    let services: Vec<&str> = lines
        .iter()
        .filter(|l| l.starts_with("icap_service "))
        .map(|l| l.split_whitespace().nth(1).expect("n"))
        .collect();
    assert_eq!(services, vec!["vop_req", "vop_resp", "cicap_av"]);
    assert!(
        lines
            .iter()
            .filter(|l| l.starts_with("icap_service "))
            .all(|l| l.contains("bypass=off"))
    );
    // c-icap on 1344, icapd on 1345, loopback only.
    assert!(lines.iter().any(|l| l.contains("icap://127.0.0.1:1344/")));
    assert!(
        lines
            .iter()
            .filter(|l| l.contains("icap://"))
            .all(|l| l.contains("icap://127.0.0.1:"))
    );
    // ACLs are defined before use.
    let defined: Vec<&str> = lines
        .iter()
        .filter(|l| l.starts_with("acl "))
        .map(|l| l.split_whitespace().nth(1).expect("n"))
        .collect();
    for l in lines
        .iter()
        .filter(|l| l.starts_with("http_access ") || l.starts_with("ssl_bump "))
    {
        for tok in l.split_whitespace().skip(2) {
            let name = tok.trim_start_matches('!');
            assert!(
                ["all", "localhost", "manager"].contains(&name) || defined.contains(&name),
                "undefined acl {name} in {l}"
            );
        }
    }
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.starts_with("sslproxy_cert_error"))
            .count(),
        1
    );
    assert!(lines.contains(&"sslproxy_cert_error deny all"));
    // Every request, CONNECT included, goes to REQMOD (design 14.3 item
    // 6): a CONNECT inside a bumped connection must reach vop-icapd's
    // uninspectable refusal. Only the three connection-setup CONNECTs are
    // marked (vop-icapd answers 204 for those), and each mark is
    // restricted to CONNECT.
    let reqmod: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| l.starts_with("adaptation_access vop_req "))
        .collect();
    assert_eq!(reqmod, vec!["adaptation_access vop_req allow all"]);
    for (meta, acls) in [
        ("X-Vop-Connect-Plain", "vop_connect !vop_tls_client"),
        (
            "X-Vop-Connect-Step1",
            "vop_connect vop_tls_client vop_at_step1",
        ),
        (
            "X-Vop-Connect-Splice",
            "vop_connect vop_tls_client !vop_at_step1 vop_noinspect_sni",
        ),
    ] {
        let want = format!("adaptation_meta {meta} \"1\" {acls}");
        assert!(lines.contains(&want.as_str()), "missing {want}");
    }
    assert!(lines.contains(&"acl vop_tls_client connections_encrypted"));
    assert!(lines.contains(&"acl vop_at_step1 at_step SslBump1"));
    for l in lines.iter().filter(|l| l.starts_with("adaptation_meta ")) {
        for tok in l.split_whitespace().skip(3) {
            let name = tok.trim_start_matches('!');
            assert!(defined.contains(&name), "undefined acl {name} in {l}");
        }
    }
    // The approved exclusions extend os-squid's splice ACL (its ssl_bump
    // rules precede the include, FG-04) with the same type and file.
    let sni = lines
        .iter()
        .find(|l| l.starts_with("acl vop_noinspect_sni "))
        .expect("vop_noinspect_sni");
    let file = sni.split_whitespace().last().expect("file");
    // The splice mark matches the client-requested name only (SNI, else the
    // CONNECT target), never the server certificate's names (live 26.7: a
    // CONNECT inside a bumped connection was marked through the origin
    // certificate's SAN and tunnelled).
    assert_eq!(
        *sni,
        format!("acl vop_noinspect_sni ssl::server_name --client-requested {file}")
    );
    assert!(lines.contains(&format!("acl bump_nobumpsites ssl::server_name {file}").as_str()));
    // Upstream trust: the public roots plus the probe-origin CA.
    assert!(lines.contains(
        &format!(
            "tls_outgoing_options cafile=/usr/local/share/certs/ca-root-nss.crt cafile={} min-version=1.2",
            vop_proxy::squid_conf::PROBE_ORIGIN_CA_PATH
        )
        .as_str()
    ));
    assert!(lines.contains(&"acl vop_connect method CONNECT"));
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("cache_dir") || l.starts_with("refresh_pattern"))
    );
}

fn squid_params() -> SquidIncludeParams {
    SquidIncludeParams::from_config(
        &ProxyCfg::default(),
        vop_domain::config::DEFAULT_PROBE_HOST,
        &topo(),
    )
}

/// The default rendering pins the Squid-generated (unspoofable) txid.
#[test]
fn squid_include_default_master_xaction_variant() {
    let conf = render_include(&squid_params(), &SquidCapabilities::default()).expect("render");
    check_squid_semantics(&conf);
    let lines = directives(&conf);
    assert!(lines.contains(&"adaptation_meta X-Vop-Txid \"%>a-%>p-%master_xaction\""));
    assert!(!lines.iter().any(|l| l.starts_with("request_header_add")));
    golden("50-vopnsense.conf", &conf);
}

#[test]
fn squid_include_request_header_variant() {
    let caps = SquidCapabilities {
        txid: TxidVariant::RequestHeader,
    };
    let conf = render_include(&squid_params(), &caps).expect("render");
    check_squid_semantics(&conf);
    assert!(conf.contains("# WARNING [FG-04]"));
    golden("50-vopnsense.request_header.conf", &conf);
}

/// A request as seen by Squid's `http_access` evaluation.
struct Req<'a> {
    src: IpAddr,
    enrolled: bool,
    localport: u16,
    localip: IpAddr,
    method: &'a str,
    /// Host name of the request (`None` for an IP authority, e.g. the fake
    /// CONNECT of an intercepted TLS connection).
    host: Option<&'a str>,
    dst: IpAddr,
    /// A cache manager request (Squid's predefined `manager` ACL).
    manager: bool,
}

fn in_net(ip: IpAddr, spec: &str) -> bool {
    if let Ok(n) = spec.parse::<ipnet::IpNet>() {
        return n.contains(&ip);
    }
    spec.parse::<IpAddr>().is_ok_and(|a| a == ip)
}

/// Minimal first-match `http_access` evaluator for the ACL types used by
/// the include (and the os-squid tail).
fn http_access(conf: &str, r: &Req) -> Option<(bool, String)> {
    let lines = directives(conf);
    let mut acls: BTreeMap<&str, (&str, Vec<&str>)> = BTreeMap::new();
    for l in lines.iter().filter(|l| l.starts_with("acl ")) {
        let mut t = l.split_whitespace().skip(1);
        let name = t.next().expect("name");
        let ty = t.next().expect("type");
        acls.entry(name)
            .or_insert((ty, Vec::new()))
            .1
            .extend(t.filter(|v| !v.starts_with('-')));
    }
    let matches = |name: &str| -> bool {
        match name {
            "all" => return true,
            // Squid's predefined ACLs.
            "localhost" => return r.src.is_loopback(),
            "manager" => return r.manager,
            _ => {}
        }
        let (ty, vals) = acls
            .get(name)
            .unwrap_or_else(|| panic!("undefined acl {name}"));
        match *ty {
            "external" => r.enrolled,
            "localport" => vals
                .iter()
                .any(|v| v.parse::<u16>().ok() == Some(r.localport)),
            "localip" => vals.iter().any(|v| in_net(r.localip, v)),
            "src" => vals.iter().any(|v| in_net(r.src, v)),
            "dst" => vals.iter().any(|v| in_net(r.dst, v)),
            "method" => vals.contains(&r.method),
            "dstdomain" => r.host.is_some_and(|h| vals.contains(&h)),
            other => panic!("unsupported acl type {other}"),
        }
    };
    for l in lines.iter().filter(|l| l.starts_with("http_access ")) {
        let mut t = l.split_whitespace().skip(1);
        let allow = t.next() == Some("allow");
        if t.all(|a| match a.strip_prefix('!') {
            Some(n) => !matches(n),
            None => matches(a),
        }) {
            return Some((allow, (*l).to_owned()));
        }
    }
    None
}

/// The tail os-squid renders after the pre-auth include for the model
/// (interface-subnet ACL only with `addACLforInterfaceSubnets=1`).
fn os_squid_tail(model_xml: &str, t: &FirewallTopology) -> String {
    let mut out = String::new();
    if model_xml.contains("<addACLforInterfaceSubnets>1</addACLforInterfaceSubnets>") {
        for p in &t.protected {
            for n in
                p.v4.map(|n| n.to_string())
                    .into_iter()
                    .chain(p.v6.map(|n| n.to_string()))
            {
                out.push_str(&format!("acl subnets src {n}\n"));
            }
        }
        out.push_str("http_access allow subnets\n");
    }
    out.push_str("http_access deny all\n");
    out
}

#[test]
fn squid_http_access_semantics() {
    let t = topo();
    let include = render_include(&squid_params(), &SquidCapabilities::default()).expect("r");
    let model = proxy_model_section(
        &ProxyModelParams::from_config(
            &ProxyCfg::default(),
            vec!["lan".into(), "opt1".into()],
            "ab12",
        ),
        "wan",
        "opt9",
    )
    .expect("model");
    let conf = format!("{include}{}", os_squid_tail(&model.xml, &t));
    let client: IpAddr = "192.168.1.10".parse().expect("a");
    let gw: IpAddr = "192.168.1.1".parse().expect("a");
    let origin: IpAddr = "93.184.216.34".parse().expect("a");
    // Intercepted connections: Squid reports the NAT original destination
    // (address and port 80/443) as localip/localport.
    let base = Req {
        src: client,
        enrolled: true,
        localport: 80,
        localip: origin,
        method: "GET",
        host: Some("example.org"),
        dst: origin,
        manager: false,
    };
    let verdict = |r: &Req| http_access(&conf, r).expect("some rule matches");

    // Enrolled clients reach an allow rule (transparent and explicit).
    let (ok, rule) = verdict(&base);
    assert!(ok, "enrolled denied by {rule}");
    assert_eq!(rule, "http_access allow subnets");
    let explicit = Req {
        localport: 3128,
        localip: gw,
        ..base
    };
    assert!(verdict(&explicit).0);

    // Non-enrolled clients are refused by the identity rule, before the
    // DNS-resolving loop guard.
    let anon = Req {
        enrolled: false,
        ..base
    };
    assert_eq!(
        verdict(&anon),
        (false, "http_access deny !vop_enrolled".to_owned())
    );
    let anon_loop = Req {
        enrolled: false,
        dst: "127.0.0.1".parse().expect("a"),
        ..base
    };
    assert_eq!(verdict(&anon_loop).1, "http_access deny !vop_enrolled");

    // Probe of an authorized_unverified client: the fake CONNECT carries
    // only the original destination (gateway IP), no host name.
    let probe_connect = Req {
        enrolled: false,
        localport: 443,
        localip: gw,
        method: "CONNECT",
        host: None,
        dst: gw,
        ..base
    };
    let (ok, rule) = verdict(&probe_connect);
    assert!(ok, "probe CONNECT denied by {rule}");
    // Also if the qualified Squid reports the listening port [FG-04].
    let probe_listen_port = Req {
        localport: 3130,
        ..probe_connect
    };
    assert!(verdict(&probe_listen_port).0);
    assert!(
        rule.contains("vop_probe_dst"),
        "address-based allow: {rule}"
    );
    // The decrypted probe GET.
    let probe_get = Req {
        method: "GET",
        host: Some("enroll-probe.vopnsense.internal"),
        ..probe_connect
    };
    assert!(verdict(&probe_get).0);
    // Any other host over the bumped probe connection is refused.
    let probe_abuse = Req {
        host: Some("example.org"),
        ..probe_get
    };
    assert!(!verdict(&probe_abuse).0);
    // A probe-host request not arriving at a gateway is refused.
    let off_gw = Req {
        localip: origin,
        ..probe_get
    };
    assert!(!verdict(&off_gw).0);

    // Recursion guard for enrolled clients: loopback and gateway addresses.
    for d in ["127.0.0.1", "::1", "192.168.20.1"] {
        let r = Req {
            dst: d.parse().expect("a"),
            ..base
        };
        assert_eq!(
            verdict(&r),
            (false, "http_access deny vop_loop".to_owned()),
            "{d}"
        );
    }

    // Cache manager and PURGE from the guest itself pass before the identity
    // and loop guards (loopback is neither enrolled nor outside vop_loop).
    let local = Req {
        src: "127.0.0.1".parse().expect("a"),
        enrolled: false,
        localport: 3128,
        localip: "127.0.0.1".parse().expect("a"),
        dst: "127.0.0.1".parse().expect("a"),
        host: Some("127.0.0.1"),
        ..base
    };
    let mgr = Req {
        manager: true,
        ..local
    };
    assert_eq!(
        verdict(&mgr),
        (true, "http_access allow localhost manager".to_owned())
    );
    let purge = Req {
        method: "PURGE",
        host: Some("example.org"),
        dst: origin,
        ..local
    };
    assert_eq!(
        verdict(&purge),
        (true, "http_access allow localhost vop_purge".to_owned())
    );
    // Any other source gets neither, enrolled or not.
    let client_purge = Req {
        method: "PURGE",
        ..base
    };
    assert_eq!(
        verdict(&client_purge),
        (false, "http_access deny vop_purge".to_owned())
    );
    let client_mgr = Req {
        manager: true,
        ..base
    };
    assert_eq!(
        verdict(&client_mgr),
        (false, "http_access deny manager".to_owned())
    );
    // Other loopback requests are still refused.
    assert!(
        !verdict(&Req {
            manager: false,
            ..local
        })
        .0
    );

    // Without the interface-subnet ACL nothing would allow enrolled clients.
    let no_subnets = format!("{include}http_access deny all\n");
    assert!(!http_access(&no_subnets, &base).expect("m").0);
}

#[test]
fn noinspect_sni_list() {
    let a = artifacts();
    let file = a.sni_file().expect("sni");
    for l in directives(&file) {
        let name = l.strip_prefix('.').expect("dstdomain form");
        assert!(
            vop_domain::validation::is_valid_hostname(name),
            "each line is a domain: {l}"
        );
    }
    golden("vop_noinspect_sni.txt", &file);
}

#[test]
fn proxy_model() {
    let p = ProxyModelParams::from_config(
        &ProxyCfg::default(),
        vec!["lan".into(), "opt1".into()],
        "64f0c3a1b2d4e",
    );
    let s = proxy_model_section(&p, "wan", "opt9").expect("section");
    // Balanced tags (simple well-formedness check).
    let mut stack = Vec::new();
    for tag in s
        .xml
        .split('<')
        .skip(1)
        .map(|t| t.split('>').next().expect("tag"))
    {
        if let Some(close) = tag.strip_prefix('/') {
            assert_eq!(stack.pop(), Some(close.to_owned()), "unbalanced {close}");
        } else if !tag.ends_with('/') {
            stack.push(tag.to_owned());
        }
    }
    assert!(stack.is_empty());
    golden("proxy-model.xml", &s.xml);
}

#[test]
fn interception_rdr_gateway() {
    let params =
        InterceptionParams::from_config(&ProxyCfg::default(), InterceptionCapabilities::default());
    let r = interception_rules(&topo(), &params, &artifacts()).expect("rules");
    let text = pfpreview::render(&r);
    assert!(text.contains("rdr on lan inet proto tcp from <vop_enrolled4> to !<vop_noinspect_dst4> port 443 -> 127.0.0.1 port 3130"));
    // IPv6 targets the network's gateway address (FreeBSD drops rdr to ::1, live 26.7).
    assert!(text.contains("rdr on opt1 inet6 proto tcp from <vop_enrolled6> to !<vop_noinspect_dst6> port 80 -> fd00:20::1 port 3129"));
    assert!(text.contains(
        "pass quick on opt1 inet6 proto tcp from <vop_enrolled6> to fd00:20::1 port 3130"
    ));
    assert!(text.contains("rdr on lan inet proto tcp from <vop_probe_clients> to (lan) port 443 -> 127.0.0.1 port 3130"));
    golden("interception.rdr.pf", &text);
    golden(
        "interception.rdr.json",
        &serde_json::to_string_pretty(&r).expect("json"),
    );
}

#[test]
fn interception_route_to() {
    let params = InterceptionParams::from_config(
        &ProxyCfg::default(),
        InterceptionCapabilities {
            ipv6: Ipv6InterceptForm::RouteToLoopback,
        },
    );
    let r = interception_rules(&topo(), &params, &artifacts()).expect("rules");
    assert_eq!(r.route_to.len(), 6);
    let text = pfpreview::render(&r);
    assert!(text.contains("pass in quick on lan inet6 proto tcp from <vop_enrolled6> to !<vop_noinspect_dst6> port 443 route-to (lo0 ::1)"));
    golden("interception.route_to.pf", &text);
}

#[test]
fn enroll_page_rules_and_dns() {
    let cfg = EnrollPageCfg {
        enabled_networks: vec!["IoT".into()],
        ..EnrollPageCfg::default()
    };
    let set = enroll_page::enroll_page_rules(&topo(), &cfg).expect("rules");
    golden("enroll-page.pf", &pfpreview::render(&set));
    let t = topo();
    let mut o = probe_overrides(&t, "enroll-probe.vopnsense.internal").expect("probe");
    o.extend(enroll_page_overrides(&t, &cfg.enabled_networks).expect("page"));
    let conf = render_unbound_views(&o).expect("unbound");
    // Zone guard: the whole internal zone is static (NXDOMAIN, no upstream
    // leak) for networks without an override, declared in server: scope.
    let first_view = conf.find("\nview:").expect("view");
    assert!(
        conf[..first_view].contains("\n  local-zone: \"vopnsense.internal.\" static\n"),
        "zone guard must be a server: option"
    );
    // The file ends in server: scope, so later includes are not view options.
    let last_clause = conf
        .lines()
        .rfind(|l| !l.starts_with(' ') && !l.starts_with('#'))
        .expect("clause");
    assert_eq!(last_clause, "server:");
    golden("unbound-overrides.conf", &conf);
}
