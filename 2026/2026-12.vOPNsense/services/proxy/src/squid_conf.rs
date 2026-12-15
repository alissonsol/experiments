//! Requirements: PRX-001, PRX-002, PRX-004, PRX-005, PRX-006, PRX-008, SEC-003, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4264270d-1165-4136-a644-104a676bd470
//!
//! Squid configuration (design 15.1):
//!
//! * [`render_include`] renders `/usr/local/etc/squid/pre-auth/50-vopnsense.conf`
//!   from `packaging/opnsense/templates/squid/50-vopnsense.conf.tera`
//!   (identity ACL helper, SSL bump peek/splice/bump, origin validation,
//!   ICAP chain, transaction id, `logformat vop`). Cache directives are
//!   rendered by `vop-cache` into their own include.
//! * [`render_noinspect_sni`] renders the SNI exclusion list (dstdomain
//!   form) read by the `vop_noinspect_sni` ACL and appended to os-squid's
//!   `bump_nobumpsites` ACL.
//! * [`proxy_model_section`] renders the OPNsense proxy MVC model
//!   (`OPNsense/proxy`) as an [`XmlSection`].
//! * [`Txid`] and [`VopAccessLine`] parse the two transaction-id variants
//!   and the `logformat vop` access-log lines.
//! * [`check_effective_config`] checks the effective Squid configuration
//!   (`squid -k parse` output) for the conflicts with os-squid's own
//!   template that the include cannot rule out by itself ([FG-03]).
//!
//! Include layout (one canonical location per file, each loaded once):
//! os-squid loads [`INCLUDE_PATH`] through its `pre-auth/*.conf` glob, and
//! the include loads the cache include of `vop-cache`
//! ([`CACHE_INCLUDE_PATH`], outside the `pre-auth/` and `post-auth/` globs)
//! once, as its last line. The cache include references the `vop_enrolled`
//! helper defined here, so it must come after this file.
//!
//! `logformat vop` (design 18.5, corrected): field 14 is `%<sh` (reply
//! header bytes sent to the client), not `%>bs`. Squid's logformat has
//! `%<bs` (body bytes received from the next hop) but no `%>bs` code;
//! Squid refuses unknown `%` codes at parse time, so the design's line
//! would stop Squid. The body bytes sent to the client are derived as
//! `%<st - %<sh` ([`VopAccessLine::body_to_client`]).
//!
//! The transaction-id field (12) uses [`TxidVariant::log_code`], the same
//! expression as the ICAP `adaptation_meta X-Vop-Txid`, so the logged id
//! equals the id icapd reports and [`VopAccessLine::trusted_txid`] parses it.

use crate::error::ProxyError;
use crate::topology::{FirewallTopology, iface_token_ok};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use vop_contracts::guest::{GuestFileTarget, GuestFileWrite, XmlSection};
use vop_domain::config::ProxyCfg;
use vop_domain::validation::is_valid_hostname;

/// Template source of the Squid include (packaging tree).
pub const INCLUDE_TEMPLATE: &str =
    include_str!("../../../packaging/opnsense/templates/squid/50-vopnsense.conf.tera");

/// Guest path of the rendered include ([`GuestFileTarget::SquidVopInclude`]).
pub const INCLUDE_PATH: &str = "/usr/local/etc/squid/pre-auth/50-vopnsense.conf";
/// Guest path of the SNI no-inspection regex list
/// ([`GuestFileTarget::SquidNoInspectSni`]).
pub const NOINSPECT_SNI_PATH: &str = "/usr/local/etc/squid/vop_noinspect_sni.txt";
/// Guest path of the cache include rendered by `vop-cache`
/// ([`GuestFileTarget::SquidCacheInclude`],
/// `vop_cache::squid_cache_conf::CONF_PATH`). This is its only location:
/// it lies outside the directories os-squid includes by glob
/// ([`SQUID_GLOB_DIRS`]), so the `include` line at the end of
/// [`INCLUDE_PATH`] is the only place that loads it.
pub const CACHE_INCLUDE_PATH: &str = "/usr/local/etc/squid/vop_cache.conf";
/// Directories whose `*.conf` files os-squid includes by glob.
pub const SQUID_GLOB_DIRS: [&str; 2] = [
    "/usr/local/etc/squid/pre-auth/",
    "/usr/local/etc/squid/post-auth/",
];
/// Squid external ACL helper binary (`vop-guestd aclhelper vop_enrolled`).
pub const ACL_HELPER_PATH: &str = "/usr/local/vopnsense/bin/vop-guestd";
/// Helper name passed to `vop-guestd aclhelper`; guestd's `helper_tables`
/// maps it to the tables `vop_enrolled4` and `vop_enrolled6`.
pub const ENROLLED_HELPER: &str = "vop_enrolled";
/// `concurrency=` of the external ACL helper. guestd's aclhelper speaks
/// the concurrent protocol (`<channel-id> %SRC` in, `<channel-id> OK|ERR`
/// out), the same value as `vop_cache::squid_cache_conf::HELPER_CONCURRENCY`.
pub const HELPER_CONCURRENCY: u32 = 50;
/// Non-intercept loopback port for the cache manager and PURGE
/// (`vop_cache::admin::DEFAULT_MANAGER_PORT`, icapd `[squid] purge_addr`,
/// guestd `[squid] port`): [`vop_domain::config::SQUID_MANAGER_PORT`].
///
/// Port model on OPNsense 26.7 (live finding, FG-04): os-squid binds the
/// explicit listener on each protected interface address and its own
/// transparent listener on `127.0.0.1:<explicit port>` / `[::1]:<explicit
/// port>` (`intercept`). The manager therefore cannot share the explicit
/// port, and the include renders the transparent HTTP listeners of the pf
/// rdr target itself (`127.0.0.1:<transparent HTTP port> intercept`), so
/// Squid's listening port (`%lp`) still tells explicit (3128) from
/// intercepted (3129) requests. os-squid's own loopback intercept listener
/// is never a pf target.
pub const MANAGER_PORT: u16 = vop_domain::config::SQUID_MANAGER_PORT;
/// Certificate and key os-squid writes for SSL inspection (the inspection
/// CA, OPNsense 26.7). The include's IPv6 gateway `https_port` listeners use
/// it like os-squid's own loopback sslbump listener.
pub const BUMP_CERT_PATH: &str = "/var/squid/ssl/ca.pem";
/// Access log written in `logformat vop`.
pub const ACCESS_LOG_PATH: &str = "/var/log/squid/vop_access.log";
/// `vop-icapd` port on loopback.
pub const ICAPD_PORT: u16 = 1345;
/// c-icap port on loopback.
pub const CICAP_PORT: u16 = 1344;
/// c-icap antivirus service name; equal to `vop_malware::cicap_conf::AV_SERVICE_NAME`
/// (`ServiceAlias avscan virus_scan?allow204=on`).
pub const CICAP_SERVICE: &str = "avscan";
/// Request header carrying the transaction id (removed towards origins).
pub const TXID_HEADER: &str = "X-Vop-Txid";
/// Probe-origin CA certificate written by vop-guestd (design 15.5
/// [FG-04] fallback): os-squid's `ssl_bump` rules stare at step 2 and bump
/// at step 3, so Squid connects to the probe's original destination (the
/// network's gateway address, port 443) before it bumps; vop-guestd's
/// probe origin answers there with a leaf of this CA.
pub const PROBE_ORIGIN_CA_PATH: &str = "/usr/local/vopnsense/etc/probe-origin/ca.pem";

/// Never-matching name (`.invalid` is reserved, RFC 6761) written when no
/// SNI exclusion is approved, so the ACL file is never empty.
pub const NOINSPECT_PLACEHOLDER: &str = "vop-noinspect-none.invalid";

/// How Squid passes the transaction id to `vop-icapd` (design 15.1,
/// **[FG-04]**). The variant supported by the qualified Squid is recorded
/// in the compatibility table.
///
/// The default is [`TxidVariant::MasterXaction`]: every field of it is
/// generated by Squid, so a client cannot influence it.
/// [`TxidVariant::RequestHeader`] must not be selected unless FG-04 shows
/// that `%{X-Vop-Txid}>h` in `adaptation_meta` sees the header added by
/// `request_header_add`. In current Squid releases `request_header_add`
/// only applies to the request sent to the next hop (after REQMOD), so
/// the value seen by icapd would be empty or **client-supplied**, and the
/// added header would reach origins despite `request_header_access`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxidVariant {
    /// `request_header_add X-Vop-Txid "%ts.%tu-%lp-%>p"` and
    /// `adaptation_meta X-Vop-Txid "%{X-Vop-Txid}>h"`. Untrusted unless
    /// FG-04 proves otherwise (see the type documentation).
    RequestHeader,
    /// `adaptation_meta X-Vop-Txid "%>a-%>p-%master_xaction"` plus
    /// `X-Squid-Txn` (default; generated entirely by Squid).
    #[default]
    MasterXaction,
}

impl TxidVariant {
    /// The `logformat vop` code of the transaction-id field (field 12).
    ///
    /// It renders exactly the value the ICAP side receives as `X-Vop-Txid`
    /// (`adaptation_meta`), so access-log lines and icapd events correlate
    /// by equal ids and [`VopAccessLine::trusted_txid`] parses the logged
    /// field. Squid's logformat allows literal text between codes inside
    /// one field, so `%>a-%>p-%master_xaction` is one token.
    pub fn log_code(self) -> &'static str {
        match self {
            TxidVariant::RequestHeader => "%{X-Vop-Txid}>h",
            TxidVariant::MasterXaction => "%>a-%>p-%master_xaction",
        }
    }
}

/// Squid features of the qualified release that change the rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SquidCapabilities {
    /// Transaction-id variant.
    pub txid: TxidVariant,
}

/// Parameters of the include (defaults follow design 15.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SquidIncludeParams {
    /// External ACL helper binary.
    pub helper_path: String,
    /// SNI exclusion list (dstdomain form).
    pub noinspect_sni_file: String,
    /// Probe host name.
    pub probe_host: String,
    /// Transparent HTTP port (3129): the include renders its loopback
    /// `intercept` listeners (pf rdr target of port 80).
    pub http_port: u16,
    /// Transparent HTTPS port (probe connections arrive here).
    pub https_port: u16,
    /// Loopback cache manager / PURGE port (`http_port 127.0.0.1:<port>`).
    pub manager_port: u16,
    /// Gateway addresses of every protected network. They are the NAT
    /// original destination (`localip`) of probe connections, which
    /// lets the probe's fake CONNECT pass before `deny !vop_enrolled`, and
    /// are added to the recursion guard. Empty = no probe allow rendered
    /// (the probe cannot complete). Each IPv6 address also gets transparent
    /// HTTP and HTTPS listeners: it is pf's IPv6 rdr target
    /// ([`crate::interception::Ipv6InterceptForm::RdrGateway`]).
    pub gateway_addrs: Vec<IpAddr>,
    /// Origin trust bundle.
    pub tls_cafile: String,
    /// Probe-origin CA certificate (design 15.5 [FG-04] fallback), trusted
    /// for upstream connections in addition to [`Self::tls_cafile`]
    /// (`tls_outgoing_options` loads every `cafile=`). vop-guestd
    /// generates it ([`PROBE_ORIGIN_CA_PATH`]); `None` renders no second
    /// file.
    pub probe_origin_cafile: Option<String>,
    /// `vop-icapd` port.
    pub icapd_port: u16,
    /// c-icap port.
    pub cicap_port: u16,
    /// c-icap antivirus service name.
    pub cicap_service: String,
    /// Access log path.
    pub access_log: String,
    /// Cache include rendered by `vop-cache` (`None` = no include line).
    /// When set it must be [`CACHE_INCLUDE_PATH`], its single canonical
    /// location.
    pub cache_include: Option<String>,
}

impl Default for SquidIncludeParams {
    fn default() -> Self {
        SquidIncludeParams {
            helper_path: ACL_HELPER_PATH.into(),
            noinspect_sni_file: NOINSPECT_SNI_PATH.into(),
            probe_host: vop_domain::config::DEFAULT_PROBE_HOST.into(),
            http_port: 3129,
            https_port: 3130,
            manager_port: MANAGER_PORT,
            gateway_addrs: Vec::new(),
            tls_cafile: "/usr/local/share/certs/ca-root-nss.crt".into(),
            probe_origin_cafile: Some(PROBE_ORIGIN_CA_PATH.into()),
            icapd_port: ICAPD_PORT,
            cicap_port: CICAP_PORT,
            cicap_service: CICAP_SERVICE.into(),
            access_log: ACCESS_LOG_PATH.into(),
            cache_include: Some(CACHE_INCLUDE_PATH.into()),
        }
    }
}

impl SquidIncludeParams {
    /// Defaults with the probe host and HTTPS port of the configuration
    /// and the gateway addresses of the protected networks.
    pub fn from_config(
        proxy: &ProxyCfg,
        probe_host: &str,
        topo: &FirewallTopology,
    ) -> SquidIncludeParams {
        SquidIncludeParams {
            probe_host: probe_host.to_owned(),
            http_port: proxy.transparent_http_port,
            https_port: proxy.transparent_https_port,
            gateway_addrs: topo.gateway_addrs(),
            ..SquidIncludeParams::default()
        }
    }

    /// Rejects values that could inject Squid directives.
    pub fn validate(&self) -> Result<(), ProxyError> {
        for (field, p) in [
            ("helper_path", &self.helper_path),
            ("noinspect_sni_file", &self.noinspect_sni_file),
            ("tls_cafile", &self.tls_cafile),
            ("access_log", &self.access_log),
        ] {
            check_path(field, p)?;
        }
        if let Some(c) = &self.probe_origin_cafile {
            check_path("probe_origin_cafile", c)?;
        }
        if let Some(c) = &self.cache_include {
            check_path("cache_include", c)?;
            if c != GuestFileTarget::SquidCacheInclude.path() {
                return Err(invalid(
                    "cache_include",
                    "the cache include has one canonical location (CACHE_INCLUDE_PATH)",
                ));
            }
        }
        if !is_valid_hostname(&self.probe_host) {
            return Err(invalid("probe_host", "not a host name"));
        }
        if !iface_token_ok(&self.cicap_service) {
            return Err(invalid("cicap_service", "not a service token"));
        }
        for (field, port) in [
            ("http_port", self.http_port),
            ("https_port", self.https_port),
            ("manager_port", self.manager_port),
            ("icapd_port", self.icapd_port),
            ("cicap_port", self.cicap_port),
        ] {
            if port == 0 {
                return Err(invalid(field, "port 0"));
            }
        }
        if [80, 443, self.http_port, self.https_port].contains(&self.manager_port) {
            return Err(invalid(
                "manager_port",
                "collides with an intercepted or intercept listening port",
            ));
        }
        if [80, 443, self.https_port].contains(&self.http_port) {
            return Err(invalid(
                "http_port",
                "collides with an intercepted or the HTTPS intercept port",
            ));
        }
        if self.icapd_port == self.cicap_port {
            return Err(invalid("icapd_port", "same port as c-icap"));
        }
        if self
            .gateway_addrs
            .iter()
            .any(|a| a.is_unspecified() || a.is_loopback() || a.is_multicast())
        {
            return Err(invalid("gateway_addrs", "not a unicast gateway address"));
        }
        Ok(())
    }
}

fn invalid(field: &'static str, reason: &str) -> ProxyError {
    ProxyError::InvalidValue {
        field,
        reason: reason.to_owned(),
    }
}

/// Absolute path made of `[A-Za-z0-9/._-]` without `..`.
fn check_path(field: &'static str, p: &str) -> Result<(), ProxyError> {
    let ok = p.starts_with('/')
        && p.len() <= 255
        && !p.contains("..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(invalid(field, "not a safe absolute path"))
    }
}

/// Renders the Squid include for `/usr/local/etc/squid/pre-auth/50-vopnsense.conf`.
pub fn render_include(
    params: &SquidIncludeParams,
    caps: &SquidCapabilities,
) -> Result<String, ProxyError> {
    params.validate()?;
    let mut tera = tera::Tera::new();
    tera.add_raw_template("50-vopnsense.conf", INCLUDE_TEMPLATE)
        .map_err(|e| ProxyError::Template(e.to_string()))?;
    let mut ctx =
        tera::Context::from_serialize(params).map_err(|e| ProxyError::Template(e.to_string()))?;
    let variant = match caps.txid {
        TxidVariant::RequestHeader => "request_header",
        TxidVariant::MasterXaction => "master_xaction",
    };
    let mut gws = params.gateway_addrs.clone();
    gws.sort();
    gws.dedup();
    // pf's IPv6 rdr target (crate::interception, `RdrGateway`).
    let gws6: Vec<String> = gws
        .iter()
        .filter(|a| a.is_ipv6())
        .map(ToString::to_string)
        .collect();
    let gws: Vec<String> = gws.iter().map(ToString::to_string).collect();
    ctx.insert("has_gateways", &!gws.is_empty());
    ctx.insert("gateway_addrs", &gws);
    ctx.insert("gateway6_addrs", &gws6);
    ctx.insert("bump_cert", BUMP_CERT_PATH);
    ctx.insert("helper_concurrency", &HELPER_CONCURRENCY);
    ctx.insert("txid_variant", variant);
    ctx.insert("txid_log_code", caps.txid.log_code());
    tera.render("50-vopnsense.conf", &ctx)
        .map_err(|e| ProxyError::Template(e.to_string()))
}

/// The rendered include as a ready, validated guest file write for
/// [`GuestFileTarget::SquidVopInclude`] ([`INCLUDE_PATH`]).
pub fn include_file(
    params: &SquidIncludeParams,
    caps: &SquidCapabilities,
) -> Result<GuestFileWrite, ProxyError> {
    crate::guest_file(
        GuestFileTarget::SquidVopInclude,
        render_include(params, caps)?,
    )
}

/// The SNI exclusion list as a ready, validated guest file write for
/// [`GuestFileTarget::SquidNoInspectSni`] ([`NOINSPECT_SNI_PATH`]).
pub fn noinspect_sni_file(
    domains: &[String],
    policy_version: &str,
) -> Result<GuestFileWrite, ProxyError> {
    crate::guest_file(
        GuestFileTarget::SquidNoInspectSni,
        render_noinspect_sni(domains, policy_version)?,
    )
}

/// Renders the SNI exclusion list file: one entry per line in Squid's
/// `dstdomain` form (`.example.com` = the name and every subdomain), as
/// read by the `ssl::server_name` ACLs `vop_noinspect_sni` and
/// `bump_nobumpsites` (os-squid's splice list, which the include extends;
/// design 15.6, FG-04). Entries covered by a listed parent domain are
/// dropped (Squid warns about and ignores such overlaps). An empty list
/// renders [`NOINSPECT_PLACEHOLDER`] so the ACL is never empty.
pub fn render_noinspect_sni(
    domains: &[String],
    policy_version: &str,
) -> Result<String, ProxyError> {
    let mut out = String::from(
        "# vOPNsense approved no-inspection SNI list (PRX-005). Generated; do not edit.\n",
    );
    if policy_version.chars().any(char::is_control) {
        return Err(invalid("policy_version", "control characters"));
    }
    out.push_str(&format!("# policy version: {policy_version}\n"));
    let mut names = std::collections::BTreeSet::new();
    for d in domains {
        let name = d.strip_prefix('.').unwrap_or(d).to_ascii_lowercase();
        if !is_valid_hostname(&name) || !name.contains('.') {
            return Err(invalid("sni_domain", "not a domain name"));
        }
        names.insert(name);
    }
    let covered = |n: &str| {
        names
            .iter()
            .any(|p| p.as_str() != n && n.ends_with(&format!(".{p}")))
    };
    let kept: Vec<&String> = names.iter().filter(|n| !covered(n)).collect();
    if kept.is_empty() {
        out.push_str(NOINSPECT_PLACEHOLDER);
        out.push('\n');
    }
    for n in kept {
        out.push('.');
        out.push_str(n);
        out.push('\n');
    }
    Ok(out)
}

/// Parameters of the OPNsense proxy MVC model (design 15.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyModelParams {
    /// Protected interface keys the proxy listens on (never WAN or mgmt).
    pub interfaces: Vec<String>,
    /// Explicit proxy port (3128).
    pub explicit_port: u16,
    /// Transparent HTTP port (3129). Not part of the os-squid model: the
    /// include renders its listeners ([`MANAGER_PORT`] explains the 26.7
    /// port model); it is only checked here for collisions.
    pub transparent_http_port: u16,
    /// Transparent HTTPS (SSL bump) port (3130).
    pub transparent_https_port: u16,
    /// `refid` of the inspection CA in the OPNsense trust store.
    pub ca_refid: String,
    /// Squid memory cache in MiB.
    pub memory_cache_mib: u64,
    /// `sslcrtd_children` (sole owner: the include renders no sslcrtd
    /// directives).
    pub sslcrtd_children: u32,
    /// Certificate database size in MB (sole owner, see above).
    pub ssl_db_size_mb: u32,
}

impl ProxyModelParams {
    /// Builds the parameters from the proxy configuration.
    pub fn from_config(
        proxy: &ProxyCfg,
        interfaces: Vec<String>,
        ca_refid: &str,
    ) -> ProxyModelParams {
        ProxyModelParams {
            interfaces,
            explicit_port: proxy.explicit_port,
            transparent_http_port: proxy.transparent_http_port,
            transparent_https_port: proxy.transparent_https_port,
            ca_refid: ca_refid.to_owned(),
            memory_cache_mib: proxy.memory_cache.get() / (1024 * 1024),
            sslcrtd_children: 32,
            ssl_db_size_mb: 64,
        }
    }
}

/// `OPNsense/proxy` model body; `{name}` placeholders are replaced with
/// validated values (digits, interface tokens, alphanumeric refid).
///
/// Ownership split with os-squid (single owner per directive):
/// * `general/cache/local/enabled` is `0`: os-squid renders no `cache_dir`
///   of its own; the only store is the one in `vop_cache.conf`
///   (`vop-cache`). `cache_mem` still carries the memory cache size.
/// * `general/logging/enable/storeLog` is `1`: os-squid renders
///   `cache_store_log stdio:/var/log/squid/store.log` after the includes
///   (with `0` it renders `cache_store_log none`, which wins over the
///   include); `vop_cache.conf` renders the same value
///   (`vop_cache::squid_cache_conf::STORE_LOG`).
/// * `forward/icap/enable` is `0`: os-squid renders none of its own
///   `icap_service`/`adaptation_access` lines; the include owns the
///   complete `vop_*` ICAP chain (`icap_enable on`, preview, client IP),
///   so nothing is adapted twice.
const PROXY_MODEL_TEMPLATE: &str = "<proxy>
  <general>
    <enabled>1</enabled>
    <error_pages>opnsense</error_pages>
    <logging>
      <enable>
        <accessLog>1</accessLog>
        <storeLog>1</storeLog>
      </enable>
    </logging>
    <useViaHeader>1</useViaHeader>
    <suppressVersion>1</suppressVersion>
    <forwardedForHandling>delete</forwardedForHandling>
    <cache>
      <local>
        <enabled>0</enabled>
        <cache_mem>{mem}</cache_mem>
      </local>
    </cache>
  </general>
  <forward>
    <interfaces>{ifs}</interfaces>
    <port>{explicit}</port>
    <transparentMode>1</transparentMode>
    <sslbump>1</sslbump>
    <sslbumpport>{https}</sslbumpport>
    <sslurlonly>0</sslurlonly>
    <sslcertificate>{ca}</sslcertificate>
    <ssl_crtd_storage_max_size>{db}</ssl_crtd_storage_max_size>
    <sslcrtd_children>{children}</sslcrtd_children>
    <addACLforInterfaceSubnets>1</addACLforInterfaceSubnets>
    <icap>
      <enable>0</enable>
    </icap>
  </forward>
</proxy>
";

/// Renders the `OPNsense/proxy` section: forward proxy on the protected
/// interfaces, explicit 3128 (os-squid adds its own loopback intercept
/// listener on the same port, see [`MANAGER_PORT`]), transparent HTTPS 3130
/// (`sslbumpport`), SSL
/// inspection with the inspection CA, memory cache size, access log on.
/// os-squid's own ICAP services, on-disk cache and store log are disabled
/// (see the model template above): the include and `vop_cache.conf` own
/// them. Interfaces equal to `wan_key` or `mgmt_key` are rejected
/// (PRX-002: no WAN proxy access).
///
/// `addACLforInterfaceSubnets` is `1` **[FG-03]**: os-squid ends its
/// `http_access` list with `deny all`, and its interface-subnet ACL is the
/// allow rule enrolled clients reach after the vOPNsense pre-auth include
/// (`deny !vop_enrolled` runs first, so only enrolled clients get there).
/// This keeps OPNsense's own post-auth lists in effect.
///
/// This section is the single owner of `sslcrtd_program` /
/// `sslcrtd_children` (os-squid renders them with its plugin-initialised
/// certificate database).
///
/// The field names follow os-squid and are unverified against OPNsense
/// 26.7 **[FG-03]**; [`check_effective_config`] detects at run time when
/// the rendered `squid.conf` does not honour the split.
pub fn proxy_model_section(
    p: &ProxyModelParams,
    wan_key: &str,
    mgmt_key: &str,
) -> Result<XmlSection, ProxyError> {
    if p.interfaces.is_empty() {
        return Err(invalid("interfaces", "no protected interface"));
    }
    for i in &p.interfaces {
        if !iface_token_ok(i) || i == wan_key || i == mgmt_key {
            return Err(invalid(
                "interfaces",
                "WAN, management or malformed interface",
            ));
        }
    }
    if p.ca_refid.is_empty()
        || p.ca_refid.len() > 64
        || !p.ca_refid.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(invalid("ca_refid", "must be alphanumeric"));
    }
    let ports = [
        p.explicit_port,
        p.transparent_http_port,
        p.transparent_https_port,
    ];
    if ports.contains(&0) || ports.contains(&MANAGER_PORT) {
        return Err(invalid(
            "ports",
            "ports must be non-zero and differ from the cache manager port",
        ));
    }
    if p.transparent_http_port == p.explicit_port {
        return Err(invalid(
            "ports",
            "transparent HTTP collides with os-squid's loopback intercept listener on the explicit port",
        ));
    }
    if p.transparent_https_port == p.explicit_port
        || p.transparent_https_port == p.transparent_http_port
    {
        return Err(invalid("ports", "HTTPS port collides"));
    }
    let xml = PROXY_MODEL_TEMPLATE
        .replace("{mem}", &p.memory_cache_mib.to_string())
        .replace("{ifs}", &p.interfaces.join(","))
        .replace("{explicit}", &p.explicit_port.to_string())
        .replace("{https}", &p.transparent_https_port.to_string())
        .replace("{ca}", &p.ca_refid)
        .replace("{db}", &p.ssl_db_size_mb.to_string())
        .replace("{children}", &p.sslcrtd_children.to_string());
    let section = XmlSection {
        xpath: "OPNsense/proxy".into(),
        xml,
    };
    section.validate()?;
    Ok(section)
}

/// A parsed transaction id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "variant", rename_all = "snake_case")]
pub enum Txid {
    /// `%ts.%tu-%lp-%>p`.
    RequestHeader {
        /// Seconds.
        secs: i64,
        /// Milliseconds.
        millis: u16,
        /// Squid local port.
        local_port: u16,
        /// Client source port.
        client_port: u16,
    },
    /// `%>a-%>p-%master_xaction`.
    MasterXaction {
        /// Client address.
        client: IpAddr,
        /// Client source port.
        client_port: u16,
        /// Squid master transaction id.
        xaction: u64,
    },
}

impl Txid {
    /// True when the transaction id may be trusted as the correlation id of
    /// a request from `client`:`client_port`. Only
    /// [`Txid::MasterXaction`] ids qualify, and only when their embedded
    /// client address and port equal the connection's. A
    /// [`Txid::RequestHeader`] id is never trusted: in the Squid releases
    /// known so far its value can be supplied by the client (FG-04).
    pub fn is_trusted_for(&self, client: IpAddr, client_port: u16) -> bool {
        match self {
            Txid::RequestHeader { .. } => false,
            Txid::MasterXaction {
                client: c,
                client_port: p,
                ..
            } => *c == client && *p == client_port,
        }
    }

    /// Parses a transaction id of the given variant.
    pub fn parse(variant: TxidVariant, s: &str) -> Option<Txid> {
        match variant {
            TxidVariant::RequestHeader => {
                let mut it = s.split('-');
                let (ts, lp, cp) = (it.next()?, it.next()?, it.next()?);
                if it.next().is_some() {
                    return None;
                }
                let (secs, ms) = ts.split_once('.')?;
                if ms.is_empty() || ms.len() > 3 {
                    return None;
                }
                Some(Txid::RequestHeader {
                    secs: secs.parse().ok()?,
                    millis: ms.parse().ok()?,
                    local_port: lp.parse().ok()?,
                    client_port: cp.parse().ok()?,
                })
            }
            TxidVariant::MasterXaction => {
                // IPv6 addresses contain ':' but never '-'.
                let mut parts = s.rsplitn(3, '-');
                let x = parts.next()?;
                let cp = parts.next()?;
                let ip = parts.next()?;
                Some(Txid::MasterXaction {
                    client: ip.parse().ok()?,
                    client_port: cp.parse().ok()?,
                    xaction: x.parse().ok()?,
                })
            }
        }
    }
}

/// The `logformat vop` field list after the transaction-id code; Squid
/// knows `%<bs` and `%<sh`, but has no `%>bs` code (see the module
/// documentation).
pub const LOGFORMAT_TAIL: &str = "%<bs %<sh %err_code %ssl::bump_mode %Sh";

/// One `logformat vop` access-log line:
/// `%ts.%03tu %>a %>p %<a %<p %Ss/%03>Hs %<st %>st %rm "%ru" %mt <txid> %<bs %<sh %err_code %ssl::bump_mode %Sh`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VopAccessLine {
    /// Timestamp in milliseconds since the epoch.
    pub ts_ms: i64,
    /// Client address.
    pub client: IpAddr,
    /// Client port.
    pub client_port: u16,
    /// Server address (`None` when Squid did not connect).
    pub server: Option<IpAddr>,
    /// Server port.
    pub server_port: Option<u16>,
    /// Squid result code (`TCP_MISS`, `NONE_NONE`, ...).
    pub squid_status: String,
    /// HTTP status.
    pub http_status: u16,
    /// Bytes sent to the client, headers included (`%<st`).
    pub reply_bytes: u64,
    /// Bytes received from the client, headers included (`%>st`).
    pub request_bytes: u64,
    /// Method.
    pub method: String,
    /// URL (as logged).
    pub url: String,
    /// MIME type.
    pub mime: String,
    /// Raw transaction id field.
    pub txid: String,
    /// Body bytes received from the next hop (`%<bs`; `None` for `-`).
    pub origin_body_bytes: Option<u64>,
    /// Reply header bytes sent to the client (`%<sh`; `None` for `-`).
    pub reply_header_bytes: Option<u64>,
    /// Squid error code (`-` when none).
    pub err_code: String,
    /// SSL bump mode (`-`, `peek`, `splice`, `bump`).
    pub bump_mode: String,
    /// Hierarchy code.
    pub hierarchy: String,
}

fn split_fields(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() {
        if let Some(stripped) = rest.strip_prefix('"') {
            let end = stripped.find('"')?;
            out.push(stripped[..end].to_owned());
            rest = stripped[end + 1..].trim_start();
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            out.push(rest[..end].to_owned());
            rest = rest[end..].trim_start();
        }
    }
    Some(out)
}

fn opt_num<T: std::str::FromStr>(s: &str) -> Option<Option<T>> {
    if s == "-" {
        Some(None)
    } else {
        s.parse().ok().map(Some)
    }
}

impl VopAccessLine {
    /// Parses one line; `None` if it is not a `logformat vop` line.
    pub fn parse(line: &str) -> Option<VopAccessLine> {
        let f = split_fields(line)?;
        if f.len() != 17 {
            return None;
        }
        let (secs, ms) = f[0].split_once('.')?;
        let secs: i64 = secs.parse().ok()?;
        let ms: i64 = ms.parse().ok()?;
        let (status, http) = f[5].split_once('/')?;
        let server = if f[3] == "-" {
            None
        } else {
            Some(f[3].parse().ok()?)
        };
        let num = |s: &str| -> Option<u64> { opt_num::<u64>(s).map(Option::unwrap_or_default) };
        Some(VopAccessLine {
            ts_ms: secs.checked_mul(1000)?.checked_add(ms)?,
            client: f[1].parse().ok()?,
            client_port: f[2].parse().ok()?,
            server,
            server_port: opt_num(&f[4])?,
            squid_status: status.to_owned(),
            http_status: http.parse().ok()?,
            reply_bytes: num(&f[6])?,
            request_bytes: num(&f[7])?,
            method: f[8].clone(),
            url: f[9].clone(),
            mime: f[10].clone(),
            txid: f[11].clone(),
            origin_body_bytes: opt_num(&f[12])?,
            reply_header_bytes: opt_num(&f[13])?,
            err_code: f[14].clone(),
            bump_mode: f[15].clone(),
            hierarchy: f[16].clone(),
        })
    }

    /// The transaction id of this line if it parses as `variant` and is
    /// trusted for the line's client address and port
    /// ([`Txid::is_trusted_for`]); `None` for spoofable or inconsistent ids.
    pub fn trusted_txid(&self, variant: TxidVariant) -> Option<Txid> {
        Txid::parse(variant, &self.txid).filter(|t| t.is_trusted_for(self.client, self.client_port))
    }

    /// Body bytes sent to the client, `%<st - %<sh` (`None` when `%<sh`
    /// was not logged). Includes any chunked transfer-coding framing
    /// Squid added towards the client.
    pub fn body_to_client(&self) -> Option<u64> {
        self.reply_header_bytes
            .map(|h| self.reply_bytes.saturating_sub(h))
    }

    /// True when Squid recorded a client-side TLS accept failure
    /// (`ERR_SECURE_ACCEPT_FAIL`, design 15.3).
    pub fn is_tls_accept_failure(&self) -> bool {
        self.err_code == "ERR_SECURE_ACCEPT_FAIL"
    }

    /// True for a spliced (approved, undecrypted) tunnel.
    pub fn is_spliced(&self) -> bool {
        self.bump_mode == "splice"
    }
}

/// A conflict between the include and the rest of the effective Squid
/// configuration (os-squid's template, other includes) that the include
/// cannot rule out by itself ([FG-03]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectiveSquidIssue {
    /// The include is not part of the configuration (no
    /// `external_acl_type vop_enrolled`): Squid runs without the identity
    /// guard.
    IncludeMissing,
    /// The include is loaded more than once.
    IncludeLoadedTwice {
        /// Occurrences of `external_acl_type vop_enrolled`.
        count: usize,
    },
    /// An `icap_service` other than the `vop_*` chain is configured (e.g.
    /// os-squid's own `request_mod`/`response_mod`): double adaptation.
    ForeignIcapService {
        /// Service name.
        name: String,
    },
    /// The last `icap_enable` is not `on` (a later directive switched the
    /// inspection chain off).
    IcapDisabled,
    /// The manager port is bound more than once, or on a wildcard address
    /// (it would collide with `http_port 127.0.0.1:<port>`).
    ManagerPortConflict {
        /// The conflicting `http_port` arguments.
        line: String,
    },
    /// `logformat vop` is defined more than once (another include or the
    /// os-squid template redefines the format the parsers rely on).
    LogformatRedefined,
    /// The include's loopback transparent HTTP listener
    /// (`http_port 127.0.0.1:<http_port> intercept`, the pf rdr target) is
    /// missing, bound more than once or without `intercept`: enrolled
    /// clients' port 80 would not be intercepted.
    TransparentListenerConflict {
        /// Number of `http_port 127.0.0.1:<http_port> intercept` lines.
        count: usize,
        /// A conflicting `http_port` line, if any.
        line: Option<String>,
    },
    /// An include IPv6 gateway HTTPS listener (`https_port [<gw6>]:<https
    /// port> ...`, pf's IPv6 rdr target) whose options differ from
    /// os-squid's own loopback sslbump listener (`https_port
    /// 127.0.0.1:<https port> ...`): IPv6 clients would get other
    /// client-side TLS settings (certificate, DH, TLS options) than IPv4
    /// clients.
    Ipv6TlsListenerMismatch {
        /// The include's listener (arguments of `https_port`).
        listener: String,
        /// os-squid's loopback sslbump listener (arguments of `https_port`).
        expected: String,
    },
}

impl EffectiveSquidIssue {
    /// One-line operator text (proxy/cache configuration fault).
    pub fn describe(&self) -> String {
        match self {
            EffectiveSquidIssue::IncludeMissing => {
                "the vOPNsense Squid include is not loaded (no identity guard)".into()
            }
            EffectiveSquidIssue::IncludeLoadedTwice { count } => {
                format!("the vOPNsense Squid include is loaded {count} times")
            }
            EffectiveSquidIssue::ForeignIcapService { name } => {
                format!("foreign ICAP service {name:?} configured (double adaptation)")
            }
            EffectiveSquidIssue::IcapDisabled => {
                "the last icap_enable is not on (inspection chain disabled)".into()
            }
            EffectiveSquidIssue::ManagerPortConflict { line } => {
                format!("cache manager port conflict: http_port {line}")
            }
            EffectiveSquidIssue::LogformatRedefined => "logformat vop is redefined".into(),
            EffectiveSquidIssue::TransparentListenerConflict { count, line } => match line {
                Some(l) => format!("transparent HTTP listener conflict: http_port {l}"),
                None => format!("transparent HTTP listener bound {count} times (expected 1)"),
            },
            EffectiveSquidIssue::Ipv6TlsListenerMismatch { listener, expected } => format!(
                "IPv6 transparent HTTPS listener differs from os-squid's sslbump listener: \
                 https_port {listener} (expected the options of https_port {expected})"
            ),
        }
    }
}

/// Directive text of an effective-configuration line: plain lines or
/// `squid -k parse` diagnostics (`...| Processing: <directive>`).
fn effective_directive(line: &str) -> Option<&str> {
    let l = match line.find("Processing: ") {
        Some(i) => &line[i + "Processing: ".len()..],
        None => line,
    };
    let l = l.trim();
    (!l.is_empty() && !l.starts_with('#')).then_some(l)
}

/// Checks the effective Squid configuration — `squid -k parse` output, or
/// `squid.conf` with every include expanded in order — for conflicts with
/// the include rendered from `params`. guestd runs it after every proxy
/// reload or restart (`configctl proxy reload|restart`) together with
/// `vop_cache::squid_cache_conf::check_effective_config`; any issue is an
/// inspection configuration fault. An empty result means no conflict.
pub fn check_effective_config(
    effective: &str,
    params: &SquidIncludeParams,
) -> Vec<EffectiveSquidIssue> {
    const OURS: [&str; 3] = ["vop_req", "vop_resp", "cicap_av"];
    let mut issues = Vec::new();
    let mut helper_defs = 0usize;
    let mut foreign: Vec<String> = Vec::new();
    let mut icap_on: Option<bool> = None;
    let mut logformats = 0usize;
    let manager = format!("127.0.0.1:{}", params.manager_port);
    let port = params.manager_port.to_string();
    let mut manager_binds = 0usize;
    let transparent = format!("127.0.0.1:{}", params.http_port);
    let mut transparent_binds = 0usize;
    let mut transparent_bad: Option<String> = None;
    let bump_loopback = format!("127.0.0.1:{}", params.https_port);
    let bump_v6_suffix = format!("]:{}", params.https_port);
    let mut bump_reference: Option<String> = None;
    let mut bump_gateways: Vec<String> = Vec::new();
    for line in effective.lines().filter_map(effective_directive) {
        let mut it = line.split_whitespace();
        let directive = it.next().unwrap_or_default();
        let first = it.next().unwrap_or_default();
        match directive {
            "external_acl_type" if first == ENROLLED_HELPER => helper_defs += 1,
            "icap_service" if !OURS.contains(&first) => foreign.push(first.to_owned()),
            "icap_enable" => icap_on = Some(first == "on"),
            "logformat" if first == "vop" => logformats += 1,
            // os-squid's loopback sslbump listener and the include's IPv6
            // gateway listeners (every other `[addr]:<https port>`)
            "https_port" if first == bump_loopback => {
                bump_reference.get_or_insert_with(|| arguments(line).to_owned());
            }
            "https_port" if first.ends_with(&bump_v6_suffix) && !first.starts_with("[::1]") => {
                bump_gateways.push(arguments(line).to_owned());
            }
            "http_port" => {
                let wildcard = [
                    port.clone(),
                    format!("0.0.0.0:{port}"),
                    format!("[::]:{port}"),
                ];
                let intercept = line
                    .split_whitespace()
                    .any(|t| matches!(t, "intercept" | "transparent" | "tproxy"));
                if first == transparent {
                    if intercept {
                        transparent_binds += 1;
                    } else {
                        transparent_bad.get_or_insert_with(|| line.to_owned());
                    }
                } else if first == manager {
                    manager_binds += 1;
                    if manager_binds > 1 || intercept {
                        issues.push(EffectiveSquidIssue::ManagerPortConflict {
                            line: line.to_owned(),
                        });
                    }
                } else if wildcard.contains(&first.to_owned()) {
                    issues.push(EffectiveSquidIssue::ManagerPortConflict {
                        line: line.to_owned(),
                    });
                }
            }
            _ => {}
        }
    }
    match helper_defs {
        0 => issues.insert(0, EffectiveSquidIssue::IncludeMissing),
        1 => {}
        n => issues.insert(0, EffectiveSquidIssue::IncludeLoadedTwice { count: n }),
    }
    foreign.sort();
    foreign.dedup();
    issues.extend(
        foreign
            .into_iter()
            .map(|name| EffectiveSquidIssue::ForeignIcapService { name }),
    );
    if icap_on != Some(true) {
        issues.push(EffectiveSquidIssue::IcapDisabled);
    }
    if logformats > 1 {
        issues.push(EffectiveSquidIssue::LogformatRedefined);
    }
    if transparent_binds != 1 || transparent_bad.is_some() {
        issues.push(EffectiveSquidIssue::TransparentListenerConflict {
            count: transparent_binds,
            line: transparent_bad,
        });
    }
    if let Some(expected) = bump_reference {
        let options = |l: &str| -> Vec<String> {
            let mut o: Vec<String> = l.split_whitespace().skip(1).map(str::to_owned).collect();
            o.sort();
            o
        };
        let want = options(&expected);
        issues.extend(
            bump_gateways
                .into_iter()
                .filter(|l| options(l) != want)
                .map(|listener| EffectiveSquidIssue::Ipv6TlsListenerMismatch {
                    listener,
                    expected: expected.clone(),
                }),
        );
    }
    issues
}

/// The arguments of a directive line (the text after the directive name).
fn arguments(line: &str) -> &str {
    line.split_once(char::is_whitespace)
        .map_or("", |(_, rest)| rest.trim())
}

/// [`check_effective_config`] against the include text found on the guest
/// ([`INCLUDE_PATH`]): the manager port is its non-intercept
/// `http_port 127.0.0.1:<port>` line and the transparent HTTP port its
/// `http_port 127.0.0.1:<port> intercept` line (defaults when absent).
/// guestd does not know the controller's [`SquidIncludeParams`]; only
/// these two ports and the HTTPS port of the include's IPv6 gateway
/// `https_port [<addr>]:<port>` lines enter the check.
pub fn check_effective_include(effective: &str, include: &str) -> Vec<EffectiveSquidIssue> {
    let mut params = SquidIncludeParams::default();
    for line in include.lines().filter_map(effective_directive) {
        let mut it = line.split_whitespace();
        let directive = it.next();
        if directive == Some("https_port") {
            if let Some(port) = it
                .next()
                .and_then(|a| a.rsplit_once("]:"))
                .and_then(|(_, p)| p.parse::<u16>().ok())
            {
                params.https_port = port;
            }
            continue;
        }
        if directive != Some("http_port") {
            continue;
        }
        let Some(port) = it
            .next()
            .and_then(|a| a.strip_prefix("127.0.0.1:"))
            .and_then(|p| p.parse::<u16>().ok())
        else {
            continue;
        };
        if it.any(|t| t == "intercept") {
            params.http_port = port;
        } else {
            params.manager_port = port;
        }
    }
    check_effective_config(effective, &params)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::topology::tests::topo;

    fn params() -> SquidIncludeParams {
        SquidIncludeParams::from_config(
            &ProxyCfg::default(),
            vop_domain::config::DEFAULT_PROBE_HOST,
            &topo(),
        )
    }

    #[test]
    fn default_txid_variant_is_master_xaction() {
        assert_eq!(TxidVariant::default(), TxidVariant::MasterXaction);
        assert_eq!(
            SquidCapabilities::default().txid,
            TxidVariant::MasterXaction
        );
        let s = render_include(&params(), &SquidCapabilities::default()).expect("r");
        assert!(!s.contains("request_header_add"));
        assert!(!s.contains("%{X-Vop-Txid}>h"));
        assert!(s.contains("adaptation_meta X-Vop-Txid \"%>a-%>p-%master_xaction\""));
    }

    #[test]
    fn ipv6_gateway_listeners_follow_the_ipv6_gateways_only() {
        let caps = SquidCapabilities::default();
        let mut p = params();
        p.gateway_addrs = vec![
            "192.168.1.1".parse().expect("a"),
            "fd00:20::1".parse().expect("a"),
            "fd00:20::1".parse().expect("a"),
        ];
        let s = render_include(&p, &caps).expect("render");
        assert_eq!(
            s.matches("http_port [fd00:20::1]:3129 intercept\n").count(),
            1
        );
        assert_eq!(s.matches("https_port [").count(), 1);
        assert!(!s.contains("192.168.1.1]:"));
        assert!(!s.contains("http_port 192.168.1.1"));
        p.gateway_addrs = vec!["192.168.1.1".parse().expect("a")];
        let s = render_include(&p, &caps).expect("render");
        assert!(!s.contains("https_port"));
        assert_eq!(s.matches("http_port [").count(), 1, "{s}");
        assert!(s.contains("http_port [::1]:3129 intercept"));
        // the effective-config check still finds the single IPv4 listener
        assert!(
            check_effective_include(&s, &s)
                .iter()
                .all(|i| !matches!(i, EffectiveSquidIssue::TransparentListenerConflict { .. }))
        );
    }

    /// Live 26.7 (run 10) `squid -k parse` lines: os-squid's loopback
    /// sslbump listener and the include's IPv6 gateway listener carry the
    /// same options; a differing gateway listener is a fault.
    #[test]
    fn ipv6_gateway_tls_listener_matches_os_squid_sslbump_listener() {
        let include = render_include(&params(), &SquidCapabilities::default()).expect("r");
        let opts = "intercept ssl-bump cert=/var/squid/ssl/ca.pem dynamic_cert_mem_cache_size=10MB generate-host-certificates=on";
        let os_squid = format!(
            "2026/12/15 19:12:38| Processing: http_port 127.0.0.1:3128 {opts}\n\
             2026/12/15 19:12:38| Processing: https_port 127.0.0.1:3130 {opts}\n\
             2026/12/15 19:12:38| Processing: https_port [::1]:3130 {opts}\n\
             2026/12/15 19:12:38| Processing: icap_enable off\n"
        );
        let effective = format!("{os_squid}{include}");
        assert!(
            check_effective_include(&effective, &include).is_empty(),
            "{:?}",
            check_effective_include(&effective, &include)
        );
        // os-squid's listener gains an option the include does not render.
        let tls_dh = os_squid.replace(
            &format!("https_port 127.0.0.1:3130 {opts}"),
            &format!("https_port 127.0.0.1:3130 {opts} tls-dh=prime256v1:/var/squid/ssl/dh.pem"),
        );
        let issues = check_effective_include(&format!("{tls_dh}{include}"), &include);
        assert_eq!(issues.len(), 1, "{issues:?}");
        let EffectiveSquidIssue::Ipv6TlsListenerMismatch { listener, expected } = &issues[0] else {
            panic!("{issues:?}");
        };
        assert!(listener.starts_with("[fd00:20::1]:3130 "), "{listener}");
        assert!(expected.ends_with("dh.pem"), "{expected}");
        assert!(
            issues[0]
                .describe()
                .contains("IPv6 transparent HTTPS listener")
        );
        // Option order does not matter; another HTTPS port is followed.
        let reordered = include.replace(opts, "ssl-bump intercept cert=/var/squid/ssl/ca.pem generate-host-certificates=on dynamic_cert_mem_cache_size=10MB");
        assert!(check_effective_include(&format!("{os_squid}{reordered}"), &reordered).is_empty());
        let other_port = include.replace("]:3130 ", "]:4443 ");
        let issues = check_effective_include(&format!("{os_squid}{other_port}"), &other_port);
        assert!(
            issues.is_empty(),
            "no os-squid listener on 4443: {issues:?}"
        );
        // Without os-squid's loopback listener there is nothing to compare.
        assert!(check_effective_include(&include, &include).is_empty());
        assert_eq!(arguments("https_port"), "");
    }

    #[test]
    fn include_contains_required_directives() {
        let caps = SquidCapabilities {
            txid: TxidVariant::RequestHeader,
        };
        let s = render_include(&params(), &caps).expect("render");
        for d in [
            "http_port 127.0.0.1:3127",
            "http_port 127.0.0.1:3129 intercept",
            "http_port [::1]:3129 intercept",
            "http_port [fd00:20::1]:3129 intercept",
            "https_port [fd00:20::1]:3130 intercept ssl-bump cert=/var/squid/ssl/ca.pem dynamic_cert_mem_cache_size=10MB generate-host-certificates=on",
            "external_acl_type vop_enrolled concurrency=50 ttl=5 negative_ttl=5 children-max=16 %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper vop_enrolled",
            "acl vop_purge method PURGE",
            "acl vop_transparent localport 80 443 3129 3130",
            "acl vop_tls_intercept localport 443 3130",
            "http_access allow localhost manager",
            "http_access allow localhost vop_purge",
            "http_access deny manager",
            "http_access deny vop_purge",
            "adaptation_meta X-Vop-Orig-Dst \"%>la\" vop_transparent",
            "http_access deny !vop_enrolled",
            "ssl_bump peek step1",
            "ssl_bump splice vop_noinspect_sni",
            "ssl_bump bump all",
            "sslproxy_cert_error deny all",
            "tls_outgoing_options cafile=/usr/local/share/certs/ca-root-nss.crt cafile=/usr/local/vopnsense/etc/probe-origin/ca.pem min-version=1.2",
            "icap_service vop_req reqmod_precache bypass=off on-overload=block icap://127.0.0.1:1345/req",
            "icap_service cicap_av respmod_precache bypass=off on-overload=block icap://127.0.0.1:1344/avscan",
            "adaptation_service_chain vop_resp_chain vop_resp cicap_av",
            "request_header_add X-Vop-Txid \"%ts.%tu-%lp-%>p\" all",
            "adaptation_meta X-Vop-Txid \"%{X-Vop-Txid}>h\"",
            "adaptation_meta X-Vop-Server-IP \"%<a\"",
            "adaptation_meta X-Vop-Client-Port \"%>p\"",
            "adaptation_meta X-Vop-Local-Port \"%lp\"",
            "request_header_access X-Vop-Txid deny all",
            "acl vop_probe_dst localip 192.168.1.1 192.168.20.1 fd00:20::1",
            "acl vop_loop dst 127.0.0.0/8 ::1 192.168.1.1 192.168.20.1 fd00:20::1",
            "http_access allow vop_tls_intercept vop_probe_dst vop_connect",
            "http_access allow vop_tls_intercept vop_probe_dst vop_probe",
            "via on",
            "access_log stdio:/var/log/squid/vop_access.log vop",
            "include /usr/local/etc/squid/vop_cache.conf",
        ] {
            assert!(s.lines().any(|l| l == d), "missing {d}\n{s}");
        }
        assert!(!s.contains("bypass=on"));
        assert!(s.contains("# WARNING [FG-04]"));
        assert!(
            !s.lines()
                .any(|l| !l.starts_with('#') && l.contains("sslcrtd")),
            "sslcrtd is owned by the proxy model"
        );
        assert!(
            !s.contains("cache_dir"),
            "cache directives belong to vop-cache"
        );
        assert!(!s.contains("{{") && !s.contains("{%"));
        // order: deny !enrolled precedes the bump decision.
        let pos = |d: &str| s.find(d).expect("present");
        // Localhost administration precedes the identity and loop guards.
        for admin in [
            "http_access allow localhost manager",
            "http_access allow localhost vop_purge",
            "http_access deny vop_purge",
        ] {
            assert!(
                pos(admin) < pos("http_access deny !vop_enrolled"),
                "{admin}"
            );
            assert!(pos(admin) < pos("http_access deny vop_loop"), "{admin}");
        }
        assert!(pos("acl vop_transparent") < pos("adaptation_meta X-Vop-Orig-Dst"));
        // The original destination is sent only for intercepted ports.
        let orig: Vec<&str> = s.lines().filter(|l| l.contains("X-Vop-Orig-Dst")).collect();
        assert_eq!(orig.len(), 1);
        assert!(orig[0].ends_with(" vop_transparent"));
        assert!(
            !s.contains("localport 3128"),
            "explicit port is never transparent"
        );
        // The cache include is loaded exactly once, as the last directive.
        assert_eq!(s.lines().filter(|l| l.starts_with("include ")).count(), 1);
        assert_eq!(
            s.lines().rfind(|l| !l.starts_with('#')),
            Some("include /usr/local/etc/squid/vop_cache.conf")
        );
        assert!(pos("http_access allow vop_tls_intercept") < pos("http_access deny !vop_enrolled"));
        // Non-enrolled clients are refused before the DNS-resolving loop guard.
        assert!(pos("http_access deny !vop_enrolled") < pos("http_access deny vop_loop"));
        assert!(pos("ssl_bump splice vop_noinspect_sni") < pos("ssl_bump bump all"));
    }

    /// vop-icapd trusts a MasterXaction txid only when the independent
    /// `X-Vop-Client-Port` equals the embedded `%>p`, and tells explicit
    /// from intercepted requests by `X-Vop-Local-Port`: both lines are
    /// rendered for every txid variant and outside any ACL.
    #[test]
    fn client_and_local_port_meta_are_unconditional() {
        for txid in [TxidVariant::MasterXaction, TxidVariant::RequestHeader] {
            let s = render_include(&params(), &SquidCapabilities { txid }).expect("render");
            for want in [
                "adaptation_meta X-Vop-Client-Port \"%>p\"",
                "adaptation_meta X-Vop-Local-Port \"%lp\"",
            ] {
                assert_eq!(
                    s.lines().filter(|l| *l == want).count(),
                    1,
                    "{txid:?}: {want}\n{s}"
                );
            }
            // Before the ICAP services that receive them.
            let pos = |d: &str| s.find(d).expect("present");
            assert!(pos("adaptation_meta X-Vop-Local-Port") < pos("icap_service vop_req"));
        }
    }

    #[test]
    fn include_variants_and_options() {
        let caps = SquidCapabilities {
            txid: TxidVariant::MasterXaction,
        };
        let p = SquidIncludeParams {
            cache_include: None,
            ..SquidIncludeParams::default()
        };
        let s = render_include(&p, &caps).expect("render");
        // Without gateway addresses there is no probe allow.
        assert!(!s.contains("vop_probe_dst"));
        assert!(s.contains("acl vop_loop dst 127.0.0.0/8 ::1\n"));
        assert!(!s.contains("WARNING"));
        assert!(s.contains("adaptation_meta X-Vop-Txid \"%>a-%>p-%master_xaction\""));
        assert!(!s.contains("request_header_add"));
        assert!(!s.contains("include /"));
        assert!(s.contains(" %mt %>a-%>p-%master_xaction %<bs %<sh %err_code"));
        assert!(!s.contains("%>bs"), "Squid has no %>bs logformat code");
        assert!(s.contains(&format!(" %>a-%>p-%master_xaction {LOGFORMAT_TAIL}\n")));
        assert!(s.contains("request_header_access X-Vop-Txid deny all"));
        // Without a probe-origin CA only the public roots are trusted.
        let s = render_include(
            &SquidIncludeParams {
                probe_origin_cafile: None,
                ..p
            },
            &caps,
        )
        .expect("render");
        assert!(s.contains(
            "tls_outgoing_options cafile=/usr/local/share/certs/ca-root-nss.crt min-version=1.2\n"
        ));
    }

    /// Fills the codes of a rendered `logformat vop` line with sample
    /// values, producing the access-log line Squid would write.
    fn sample_access_line(rendered: &str) -> String {
        let lf = rendered
            .lines()
            .find_map(|l| l.strip_prefix("logformat vop "))
            .expect("logformat vop line");
        // Longer codes first so that no code is a prefix of a later one.
        let values = [
            ("%ssl::bump_mode", "bump"),
            ("%master_xaction", "4711"),
            ("%{X-Vop-Txid}>h", "1765612800.120-3130-51234"),
            ("%err_code", "-"),
            ("%03>Hs", "200"),
            ("%03tu", "123"),
            ("%Ss", "TCP_MISS"),
            ("%Sh", "HIER_DIRECT"),
            ("%<bs", "4800"),
            ("%<sh", "320"),
            ("%<st", "5120"),
            ("%>st", "380"),
            ("%<a", "93.184.216.34"),
            ("%<p", "443"),
            ("%>a", "192.168.1.10"),
            ("%>p", "51234"),
            ("%ts", "1765612800"),
            ("%rm", "GET"),
            ("%ru", "https://example.org/"),
            ("%mt", "text/html"),
        ];
        let mut line = lf.to_owned();
        for (code, value) in values {
            line = line.replace(code, value);
        }
        assert!(!line.contains('%'), "unfilled code in {line}");
        line
    }

    #[test]
    fn rendered_logformat_round_trips_through_the_parser() {
        let render = |txid| {
            render_include(&SquidIncludeParams::default(), &SquidCapabilities { txid })
                .expect("render")
        };
        // Default variant: field 12 equals the ICAP X-Vop-Txid value and is
        // trusted for the logged client address and port.
        let s = render(TxidVariant::MasterXaction);
        let meta = format!(
            "adaptation_meta X-Vop-Txid \"{}\"",
            TxidVariant::MasterXaction.log_code()
        );
        assert!(
            s.lines().any(|l| l == meta),
            "log code differs from the ICAP id"
        );
        let a = VopAccessLine::parse(&sample_access_line(&s)).expect("parse");
        assert_eq!(a.txid, "192.168.1.10-51234-4711");
        assert_eq!(
            a.trusted_txid(TxidVariant::MasterXaction),
            Some(Txid::MasterXaction {
                client: "192.168.1.10".parse().expect("ip"),
                client_port: 51234,
                xaction: 4711
            })
        );
        assert_eq!(a.reply_header_bytes, Some(320));
        assert_eq!(a.origin_body_bytes, Some(4800));
        assert_eq!(a.bump_mode, "bump");
        // Request-header variant: parses, but is never trusted.
        let s = render(TxidVariant::RequestHeader);
        let a = VopAccessLine::parse(&sample_access_line(&s)).expect("parse");
        assert!(Txid::parse(TxidVariant::RequestHeader, &a.txid).is_some());
        assert_eq!(a.trusted_txid(TxidVariant::RequestHeader), None);
    }

    #[test]
    fn include_rejects_injection() {
        let bad = [
            SquidIncludeParams {
                helper_path: "/x\nhttp_access allow all".into(),
                ..Default::default()
            },
            SquidIncludeParams {
                helper_path: "relative".into(),
                ..Default::default()
            },
            SquidIncludeParams {
                tls_cafile: "/var/../etc".into(),
                ..Default::default()
            },
            SquidIncludeParams {
                probe_origin_cafile: Some("/a b".into()),
                ..Default::default()
            },
            SquidIncludeParams {
                cache_include: Some("/a b".into()),
                ..Default::default()
            },
            SquidIncludeParams {
                probe_host: "bad host".into(),
                ..Default::default()
            },
            SquidIncludeParams {
                cicap_service: "a/b".into(),
                ..Default::default()
            },
            SquidIncludeParams {
                https_port: 0,
                ..Default::default()
            },
            SquidIncludeParams {
                icapd_port: 1344,
                ..Default::default()
            },
            SquidIncludeParams {
                gateway_addrs: vec!["127.0.0.1".parse().expect("a")],
                ..Default::default()
            },
            SquidIncludeParams {
                cache_include: Some("/usr/local/etc/squid/pre-auth/60-vop_cache.conf".into()),
                ..Default::default()
            },
            SquidIncludeParams {
                manager_port: 3130,
                ..Default::default()
            },
            SquidIncludeParams {
                manager_port: 443,
                ..Default::default()
            },
            SquidIncludeParams {
                manager_port: 0,
                ..Default::default()
            },
            SquidIncludeParams {
                http_port: 0,
                ..Default::default()
            },
            SquidIncludeParams {
                gateway_addrs: vec!["::".parse().expect("a")],
                ..Default::default()
            },
            SquidIncludeParams {
                gateway_addrs: vec!["ff02::1".parse().expect("a")],
                ..Default::default()
            },
        ];
        for p in bad {
            assert!(matches!(
                render_include(&p, &SquidCapabilities::default()),
                Err(ProxyError::InvalidValue { .. })
            ));
        }
        let p = SquidIncludeParams::from_config(&ProxyCfg::default(), "probe.example", &topo());
        assert_eq!(p.https_port, 3130);
        assert_eq!(p.gateway_addrs.len(), 3);
        assert!(
            render_include(&p, &SquidCapabilities::default())
                .expect("r")
                .contains("dstdomain probe.example")
        );
    }

    #[test]
    fn sni_file() {
        let s = render_noinspect_sni(&[], "1").expect("r");
        assert!(s.lines().any(|l| l == NOINSPECT_PLACEHOLDER));
        let s = render_noinspect_sni(
            &[
                "Bank.example".into(),
                ".push.apple.com".into(),
                "courier.push.apple.com".into(),
                "bank.example".into(),
            ],
            "2026.12.1",
        )
        .expect("r");
        assert!(s.ends_with("\n.bank.example\n.push.apple.com\n"), "{s}");
        assert!(!s.contains("courier"), "covered by its parent: {s}");
        assert!(!s.contains(NOINSPECT_PLACEHOLDER));
        for bad in ["a b", "#x", "(", "localhost", "", "."] {
            assert!(render_noinspect_sni(&[bad.into()], "1").is_err(), "{bad}");
        }
        assert!(render_noinspect_sni(&[], "1\n2").is_err());
    }

    #[test]
    fn model_section() {
        let p = ProxyModelParams::from_config(
            &ProxyCfg::default(),
            vec!["lan".into(), "opt1".into()],
            "5f1a2b",
        );
        let s = proxy_model_section(&p, "wan", "opt9").expect("s");
        assert_eq!(s.xpath, "OPNsense/proxy");
        for frag in [
            "<interfaces>lan,opt1</interfaces>",
            "<port>3128</port>",
            "<sslbumpport>3130</sslbumpport>",
            "<sslbump>1</sslbump>",
            "<sslcertificate>5f1a2b</sslcertificate>",
            "<transparentMode>1</transparentMode>",
            "<cache_mem>256</cache_mem>",
            "<addACLforInterfaceSubnets>1</addACLforInterfaceSubnets>",
            "<sslcrtd_children>32</sslcrtd_children>",
            "<ssl_crtd_storage_max_size>64</ssl_crtd_storage_max_size>",
        ] {
            assert!(s.xml.contains(frag), "{frag}");
        }
        // os-squid's own ICAP and disk cache are off (single owner); its store
        // log line matches the cache include (it is rendered after it).
        assert!(
            s.xml
                .contains("<icap>\n      <enable>0</enable>\n    </icap>")
        );
        assert!(s.xml.contains("<local>\n        <enabled>0</enabled>"));
        assert!(s.xml.contains("<storeLog>1</storeLog>"));
        assert!(!s.xml.contains("RequestURL") && !s.xml.contains("ResponseURL"));
        let wan = ProxyModelParams {
            interfaces: vec!["wan".into()],
            ..p.clone()
        };
        assert!(proxy_model_section(&wan, "wan", "opt9").is_err());
        let mgmt = ProxyModelParams {
            interfaces: vec!["opt9".into()],
            ..p.clone()
        };
        assert!(proxy_model_section(&mgmt, "wan", "opt9").is_err());
        assert!(
            proxy_model_section(
                &ProxyModelParams {
                    interfaces: vec![],
                    ..p.clone()
                },
                "wan",
                "opt9"
            )
            .is_err()
        );
        assert!(
            proxy_model_section(
                &ProxyModelParams {
                    ca_refid: "a<b".into(),
                    ..p.clone()
                },
                "wan",
                "opt9"
            )
            .is_err()
        );
        assert!(
            proxy_model_section(
                &ProxyModelParams {
                    transparent_http_port: 3200,
                    ..p.clone()
                },
                "wan",
                "opt9"
            )
            .is_ok(),
            "the transparent HTTP port is no longer derived as explicit + 1"
        );
        for bad in [
            ProxyModelParams {
                transparent_http_port: 3128,
                ..p.clone()
            },
            ProxyModelParams {
                explicit_port: MANAGER_PORT,
                ..p.clone()
            },
        ] {
            assert!(proxy_model_section(&bad, "wan", "opt9").is_err(), "{bad:?}");
        }
        assert!(
            proxy_model_section(
                &ProxyModelParams {
                    transparent_https_port: 3129,
                    ..p.clone()
                },
                "wan",
                "opt9"
            )
            .is_err()
        );
        assert!(
            proxy_model_section(
                &ProxyModelParams {
                    explicit_port: 0,
                    ..p
                },
                "wan",
                "opt9"
            )
            .is_err()
        );
    }

    #[test]
    fn txid_parsers() {
        assert_eq!(
            Txid::parse(TxidVariant::RequestHeader, "1765612800.123-3130-51234"),
            Some(Txid::RequestHeader {
                secs: 1_765_612_800,
                millis: 123,
                local_port: 3130,
                client_port: 51234
            })
        );
        for bad in [
            "1.2-3",
            "1.2-3-4-5",
            "12-3-4",
            "1.-3-4",
            "1.1234-3-4",
            "x.1-2-3",
        ] {
            assert_eq!(Txid::parse(TxidVariant::RequestHeader, bad), None, "{bad}");
        }
        assert_eq!(
            Txid::parse(TxidVariant::MasterXaction, "fd00::10-51234-4711"),
            Some(Txid::MasterXaction {
                client: "fd00::10".parse().expect("a"),
                client_port: 51234,
                xaction: 4711
            })
        );
        assert!(matches!(
            Txid::parse(TxidVariant::MasterXaction, "192.168.1.10-1-2"),
            Some(Txid::MasterXaction { xaction: 2, .. })
        ));
        for bad in ["1-2", "x-1-2", "1.2.3.4-x-2", "1.2.3.4-1-y"] {
            assert_eq!(Txid::parse(TxidVariant::MasterXaction, bad), None, "{bad}");
        }
    }

    #[test]
    fn txid_trust() {
        let c: IpAddr = "192.168.1.10".parse().expect("a");
        let m = Txid::parse(TxidVariant::MasterXaction, "192.168.1.10-51234-7").expect("p");
        assert!(m.is_trusted_for(c, 51234));
        assert!(!m.is_trusted_for(c, 51235));
        assert!(!m.is_trusted_for("192.168.1.11".parse().expect("a"), 51234));
        let h = Txid::parse(TxidVariant::RequestHeader, "1.1-3130-51234").expect("p");
        assert!(
            !h.is_trusted_for(c, 51234),
            "client-suppliable id is never trusted"
        );

        let line = |txid: &str| {
            format!(
                "1765612800.123 192.168.1.10 51234 93.184.216.34 443 TCP_MISS/200 5120 380 GET \"https://example.org/\" text/html {txid} 4800 0 - bump HIER_DIRECT"
            )
        };
        let ok = VopAccessLine::parse(&line("192.168.1.10-51234-99")).expect("p");
        assert_eq!(
            ok.trusted_txid(TxidVariant::MasterXaction),
            Some(Txid::MasterXaction {
                client: c,
                client_port: 51234,
                xaction: 99
            })
        );
        // A forged id naming another client is rejected.
        let forged = VopAccessLine::parse(&line("192.168.1.99-51234-99")).expect("p");
        assert_eq!(forged.trusted_txid(TxidVariant::MasterXaction), None);
        let hdr = VopAccessLine::parse(&line("1765612800.120-3130-51234")).expect("p");
        assert_eq!(hdr.trusted_txid(TxidVariant::RequestHeader), None);
        assert_eq!(hdr.trusted_txid(TxidVariant::MasterXaction), None);
    }

    #[test]
    fn access_lines() {
        let l = "1765612800.123 192.168.1.10 51234 93.184.216.34 443 TCP_MISS/200 5120 380 GET \"https://example.org/a?b\" text/html 1765612800.120-3130-51234 4800 320 - bump HIER_DIRECT";
        let a = VopAccessLine::parse(l).expect("parse");
        assert_eq!(a.ts_ms, 1_765_612_800_123);
        assert_eq!(a.client, "192.168.1.10".parse::<IpAddr>().expect("a"));
        assert_eq!(a.server_port, Some(443));
        assert_eq!(a.http_status, 200);
        assert_eq!(a.url, "https://example.org/a?b");
        assert!(!a.is_tls_accept_failure());
        assert!(!a.is_spliced());
        assert_eq!(a.origin_body_bytes, Some(4800));
        assert_eq!(a.reply_header_bytes, Some(320));
        assert_eq!(a.body_to_client(), Some(4800));
        let f = "1765612801.000 192.168.1.10 51235 - - NONE_NONE/000 0 0 NONE \"error:transaction-end-before-headers\" - - - - ERR_SECURE_ACCEPT_FAIL bump HIER_NONE";
        let a = VopAccessLine::parse(f).expect("parse");
        assert!(a.is_tls_accept_failure());
        assert_eq!(a.server, None);
        assert_eq!(a.server_port, None);
        assert_eq!((a.origin_body_bytes, a.body_to_client()), (None, None));
        let s = "1765612802.5 fd00::10 1 1.1.1.1 443 TCP_TUNNEL/200 10 10 CONNECT \"bank.example:443\" - - 0 0 - splice HIER_DIRECT";
        assert!(VopAccessLine::parse(s).expect("p").is_spliced());
        for bad in [
            "",
            "a b c",
            "x.1 192.168.1.10 1 - - A/1 0 0 G \"u\" - - 0 0 - - H",
            "1.1 192.168.1.10 1 - - A/1 0 0 G \"u - - 0 0 - - H",
            "1.1 192.168.1.10 1 - - A/1 0 0 G \"u\" - - x 0 - - H",
            "1.1 192.168.1.10 1 - - A/1 0 0 G \"u\" - - 0 y - - H",
        ] {
            assert!(VopAccessLine::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn file_writes_target_the_canonical_paths() {
        let f = include_file(&params(), &SquidCapabilities::default()).expect("f");
        assert_eq!(f.target, GuestFileTarget::SquidVopInclude);
        assert_eq!(f.path(), INCLUDE_PATH);
        assert!(f.path().starts_with(SQUID_GLOB_DIRS[0]));
        assert!(
            f.content
                .ends_with(b"include /usr/local/etc/squid/vop_cache.conf\n")
        );
        let n = noinspect_sni_file(&[], "1").expect("n");
        assert_eq!(n.target, GuestFileTarget::SquidNoInspectSni);
        assert_eq!(n.path(), NOINSPECT_SNI_PATH);
        // The local path constants are the contract's paths.
        assert_eq!(
            CACHE_INCLUDE_PATH,
            GuestFileTarget::SquidCacheInclude.path()
        );
        assert!(noinspect_sni_file(&["(".into()], "1").is_err());
        assert!(noinspect_sni_file(&["bank.example".into()], "1").is_ok());
        assert!(
            include_file(
                &SquidIncludeParams {
                    https_port: 0,
                    ..params()
                },
                &SquidCapabilities::default()
            )
            .is_err()
        );
        // The cache include lies outside every glob-included directory, so
        // the include line is the only place that loads it.
        for d in SQUID_GLOB_DIRS {
            assert!(!CACHE_INCLUDE_PATH.starts_with(d));
        }
        assert_eq!(ENROLLED_HELPER, "vop_enrolled");
        assert!(vop_contracts::guest::validate_alias_name(ENROLLED_HELPER).is_ok());
    }

    /// os-squid's listener directives on OPNsense 26.7 (live guest).
    const OS_SQUID_26_7: &str = include_str!("testdata/os-squid-26.7-listeners.conf");

    /// os-squid 26.7 template followed by the pre-auth include and `extra`.
    fn effective(extra: &str) -> String {
        let include = render_include(&params(), &SquidCapabilities::default()).expect("r");
        format!("{OS_SQUID_26_7}{include}{extra}")
    }

    /// The 26.7 port model: os-squid's transparent listener is on
    /// `127.0.0.1:<explicit port>`. The include must neither put the
    /// manager there nor rely on os-squid for the rdr target (3129).
    #[test]
    fn os_squid_26_7_port_model() {
        let p = params();
        assert_eq!(p.manager_port, 3127);
        assert_eq!(p.http_port, 3129);
        let s = render_include(&p, &SquidCapabilities::default()).expect("r");
        for want in [
            "http_port 127.0.0.1:3127",
            "http_port 127.0.0.1:3129 intercept",
            "http_port [::1]:3129 intercept",
        ] {
            assert_eq!(s.lines().filter(|l| *l == want).count(), 1, "{want}\n{s}");
        }
        assert!(
            !s.lines()
                .any(|l| l.starts_with("http_port") && l.contains(":3128"))
        );
        assert_eq!(check_effective_config(&effective(""), &p), vec![]);
        // The pre-26.7 layout (manager on the explicit port, no own
        // intercept listener) collides with os-squid's intercept listener.
        let old = SquidIncludeParams {
            manager_port: 3128,
            ..params()
        };
        let old_include = s
            .replace("http_port 127.0.0.1:3127\n", "http_port 127.0.0.1:3128\n")
            .replace("http_port 127.0.0.1:3129 intercept\n", "")
            .replace("http_port [::1]:3129 intercept\n", "");
        let issues = check_effective_config(&format!("{OS_SQUID_26_7}{old_include}"), &old);
        assert_eq!(
            issues,
            vec![
                EffectiveSquidIssue::ManagerPortConflict {
                    line: OS_SQUID_26_7
                        .lines()
                        .find(|l| l.starts_with("http_port 127.0.0.1:3128 intercept"))
                        .expect("os-squid intercept listener")
                        .into()
                },
                EffectiveSquidIssue::ManagerPortConflict {
                    line: "http_port 127.0.0.1:3128".into()
                },
                EffectiveSquidIssue::TransparentListenerConflict {
                    count: 0,
                    line: None
                },
            ]
        );
        assert!(issues[0].describe().contains("cache manager port conflict"));
        assert!(issues[2].describe().contains("bound 0 times"));
        // The transparent listener without `intercept`.
        let issues = check_effective_config(&effective("http_port 127.0.0.1:3129\n"), &p);
        assert_eq!(
            issues,
            vec![EffectiveSquidIssue::TransparentListenerConflict {
                count: 1,
                line: Some("http_port 127.0.0.1:3129".into())
            }]
        );
        assert!(issues[0].describe().contains("listener conflict"));
        // The manager port with an intercept flag.
        assert_eq!(
            check_effective_config(
                &format!(
                    "{OS_SQUID_26_7}{}",
                    s.replace(
                        "http_port 127.0.0.1:3127\n",
                        "http_port 127.0.0.1:3127 intercept\n"
                    )
                ),
                &p
            ),
            vec![EffectiveSquidIssue::ManagerPortConflict {
                line: "http_port 127.0.0.1:3127 intercept".into()
            }]
        );
        for (issue, text) in [
            (EffectiveSquidIssue::IncludeMissing, "not loaded"),
            (
                EffectiveSquidIssue::IncludeLoadedTwice { count: 2 },
                "2 times",
            ),
            (
                EffectiveSquidIssue::ForeignIcapService { name: "x".into() },
                "foreign ICAP",
            ),
            (EffectiveSquidIssue::IcapDisabled, "icap_enable"),
            (EffectiveSquidIssue::LogformatRedefined, "redefined"),
        ] {
            assert!(issue.describe().contains(text), "{issue:?}");
        }
    }

    #[test]
    fn effective_config_against_the_include_text() {
        let include = render_include(&params(), &SquidCapabilities::default()).expect("r");
        assert_eq!(check_effective_include(&effective(""), &include), vec![]);
        // Ports come from the include text, not the defaults.
        let custom = SquidIncludeParams {
            manager_port: 3999,
            http_port: 3998,
            ..params()
        };
        let text = render_include(&custom, &SquidCapabilities::default()).expect("r");
        let eff = format!("{OS_SQUID_26_7}{text}");
        assert_eq!(check_effective_include(&eff, &text), vec![]);
        assert_eq!(
            check_effective_config(&eff, &params()),
            vec![EffectiveSquidIssue::TransparentListenerConflict {
                count: 0,
                line: None
            }]
        );
        // Include on disk, but not loaded by squid.conf.
        assert_eq!(
            check_effective_include(OS_SQUID_26_7, &include)[0],
            EffectiveSquidIssue::IncludeMissing
        );
    }

    #[test]
    fn port_validation_follows_the_26_7_model() {
        let caps = SquidCapabilities::default();
        for bad in [
            SquidIncludeParams {
                http_port: 443,
                ..params()
            },
            SquidIncludeParams {
                http_port: 3130,
                ..params()
            },
            SquidIncludeParams {
                manager_port: 3129,
                ..params()
            },
        ] {
            assert!(render_include(&bad, &caps).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn effective_config_clean() {
        let p = params();
        assert_eq!(check_effective_config(&effective(""), &p), vec![]);
        let parse_out: String = effective("")
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| format!("2026/12/14 10:00:00| Processing: {l}\n"))
            .collect();
        assert_eq!(check_effective_config(&parse_out, &p), vec![]);
    }

    #[test]
    fn effective_config_conflicts() {
        let p = params();
        // os-squid's own ICAP block rendered next to the vop chain.
        let eff = effective(
            "icap_enable on\nicap_service response_mod respmod_precache routing=on bypass=off icap://127.0.0.1:1344/avscan\nicap_service request_mod reqmod_precache routing=on bypass=off icap://127.0.0.1:1344/req\n",
        );
        assert_eq!(
            check_effective_config(&eff, &p),
            vec![
                EffectiveSquidIssue::ForeignIcapService {
                    name: "request_mod".into()
                },
                EffectiveSquidIssue::ForeignIcapService {
                    name: "response_mod".into()
                },
            ]
        );
        // A later `icap_enable off` switches inspection off.
        assert_eq!(
            check_effective_config(&effective("icap_enable off\n"), &p),
            vec![EffectiveSquidIssue::IcapDisabled]
        );
        // Wildcard or duplicate binding of the manager port.
        assert_eq!(
            check_effective_config(&effective("http_port 3127\nhttp_port 127.0.0.1:3127\n"), &p),
            vec![
                EffectiveSquidIssue::ManagerPortConflict {
                    line: "http_port 3127".into()
                },
                EffectiveSquidIssue::ManagerPortConflict {
                    line: "http_port 127.0.0.1:3127".into()
                },
            ]
        );
        assert_eq!(
            check_effective_config(&effective("http_port [::]:3127 ssl-bump\n"), &p).len(),
            1
        );
        // Loaded twice (e.g. a copy in post-auth/) or not at all.
        let include = render_include(&params(), &SquidCapabilities::default()).expect("r");
        let twice = format!("{include}{include}");
        let issues = check_effective_config(&twice, &p);
        assert_eq!(
            issues[0],
            EffectiveSquidIssue::IncludeLoadedTwice { count: 2 }
        );
        assert!(issues.contains(&EffectiveSquidIssue::LogformatRedefined));
        assert_eq!(
            check_effective_config("http_port 3129\n", &p),
            vec![
                EffectiveSquidIssue::IncludeMissing,
                EffectiveSquidIssue::IcapDisabled,
                EffectiveSquidIssue::TransparentListenerConflict {
                    count: 0,
                    line: None
                },
            ]
        );
        let j = serde_json::to_string(&EffectiveSquidIssue::IcapDisabled).expect("j");
        assert_eq!(j, r#"{"kind":"icap_disabled"}"#);
    }

    /// Every serialized type round-trips through JSON.
    #[test]
    fn serde_round_trips() {
        fn rt<T>(v: &T)
        where
            T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        {
            let j = serde_json::to_string(v).expect("ser");
            assert_eq!(&serde_json::from_str::<T>(&j).expect("de"), v, "{j}");
        }
        rt(&params());
        rt(&SquidIncludeParams::default());
        rt(&SquidCapabilities {
            txid: TxidVariant::RequestHeader,
        });
        rt(&TxidVariant::MasterXaction);
        rt(&ProxyModelParams::from_config(
            &ProxyCfg::default(),
            vec!["lan".into()],
            "vopica1",
        ));
        for t in [
            Txid::parse(TxidVariant::RequestHeader, "1765612800.123-3130-51234"),
            Txid::parse(TxidVariant::MasterXaction, "fd00::10-51234-4711"),
        ] {
            rt(&t.expect("txid"));
        }
        for i in [
            EffectiveSquidIssue::IncludeMissing,
            EffectiveSquidIssue::IncludeLoadedTwice { count: 2 },
            EffectiveSquidIssue::ForeignIcapService { name: "x".into() },
            EffectiveSquidIssue::IcapDisabled,
            EffectiveSquidIssue::ManagerPortConflict { line: "l".into() },
            EffectiveSquidIssue::LogformatRedefined,
            EffectiveSquidIssue::TransparentListenerConflict {
                count: 1,
                line: Some("l".into()),
            },
        ] {
            rt(&i);
        }
        let line = sample_access_line(
            &render_include(&params(), &SquidCapabilities::default()).expect("r"),
        );
        rt(&VopAccessLine::parse(&line).expect("line"));
        assert!(serde_json::from_str::<SquidIncludeParams>("{}").is_err());
        assert!(serde_json::from_str::<EffectiveSquidIssue>(r#"{"kind":"x"}"#).is_err());
    }
}
