//! Requirements: PRE-003, APP-003, NET-003, NET-005, NET-006, NET-008, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423c8ab9-2a60-427b-9d52-214360b94d7b
//!
//! The full initial `/conf/config.xml` written by `first-boot.sh` (design
//! 11.2 step 3a): system identity, the `admins` group, `root` with the new
//! password hash supplied by the caller (bcrypt `$2y$`/`$2b$` or SHA-512
//! crypt `$6$`; the default password is never written), the `vopnsense`
//! API user with its API key and *hashed* secret, the web GUI certificate,
//! loader/sysctl tunables needed by netmap and Suricata on virtio, the
//! optional provisioning package mirror, and every vOPNsense-owned section.
//!
//! The document contains secrets (hashes, the web GUI private key, a PPPoE
//! password if configured) and is returned as a [`Secret`].

use super::xml::El;
use super::{
    RenderContext, RenderError, dhcp, dns, firewall, interfaces, invalid, stable_uuid, system,
};
use base64::Engine;
use vop_domain::{Secret, UtcTimestamp};

/// Privileges of the `vopnsense` API user. `page-all` until the minimal
/// ACL set for firmware, services, IDS and diagnostics is confirmed on the
/// qualified release (FG-08).
pub const API_PRIVILEGES: [&str; 1] = ["page-all"];

/// Loader/sysctl tunables (design 11.2 step 3a): checksum/TSO/LRO offload
/// off on virtio for netmap-based inline Suricata; baseline netmap buffers
/// (FG-07 may tune them).
pub const TUNABLES: [(&str, &str); 4] = [
    ("hw.vtnet.csum_disable", "1"),
    ("hw.vtnet.lro_disable", "1"),
    ("hw.vtnet.tso_disable", "1"),
    ("dev.netmap.buf_num", "163840"),
];

/// Identity material for the initial document.
#[derive(Clone)]
pub struct BootstrapIdentity {
    /// Host name.
    pub hostname: String,
    /// Time zone.
    pub timezone: String,
    /// `root` password hash.
    pub root_password_hash: Secret<String>,
    /// API key of the `vopnsense` user.
    pub api_key: String,
    /// Crypt hash of the API secret (OPNsense stores secrets hashed).
    pub api_secret_hash: Secret<String>,
    /// Web GUI certificate (PEM).
    pub webgui_cert_pem: String,
    /// Web GUI private key (PEM).
    pub webgui_key_pem: Secret<String>,
    /// Provisioning package mirror (`system/firmware/mirror`): the base
    /// URL to which OPNsense appends `/<ABI>/<series>/latest`, i.e.
    /// [`crate::pkgcache::PkgCachePlan::firmware_mirror_url`]. Reset it to
    /// the default after provisioning with
    /// [`crate::api::OpnApiClient::firmware_reset_mirror`].
    pub pkg_mirror: Option<String>,
    /// Revision time.
    pub created_at: UtcTimestamp,
}

impl std::fmt::Debug for BootstrapIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapIdentity")
            .field("hostname", &self.hostname)
            .field("api_key", &self.api_key)
            .field("secrets", &"***")
            .finish_non_exhaustive()
    }
}

/// Checks a crypt-style password hash.
pub fn validate_hash(field: &str, h: &str) -> Result<(), RenderError> {
    let charset_ok = h
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'$'));
    let shape_ok = ((h.starts_with("$2y$") || h.starts_with("$2b$")) && h.len() == 60)
        || (h.starts_with("$6$") && h.len() > 20 && h.len() <= 128);
    if charset_ok && shape_ok {
        Ok(())
    } else {
        Err(invalid(
            field,
            "must be a bcrypt ($2y$/$2b$) or SHA-512 crypt ($6$) hash",
        ))
    }
}

fn validate(id: &BootstrapIdentity) -> Result<(), RenderError> {
    let host_ok = !id.hostname.is_empty()
        && id.hostname.len() <= 63
        && id
            .hostname
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !host_ok {
        return Err(invalid("hostname", "must be 1-63 of [a-z0-9-]"));
    }
    if id.timezone.is_empty()
        || !id
            .timezone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+'))
    {
        return Err(invalid("timezone", "invalid time zone name"));
    }
    validate_hash("root_password_hash", id.root_password_hash.expose())?;
    validate_hash("api_secret_hash", id.api_secret_hash.expose())?;
    if id.api_key.is_empty()
        || id.api_key.len() > 128
        || !id
            .api_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return Err(invalid("api_key", "must be 1-128 base64 characters"));
    }
    if !id.webgui_cert_pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(invalid("webgui_cert_pem", "not a PEM certificate"));
    }
    if !id.webgui_key_pem.expose().contains("PRIVATE KEY-----") {
        return Err(invalid("webgui_key_pem", "not a PEM private key"));
    }
    if let Some(m) = &id.pkg_mirror {
        let ok = url::Url::parse(m).is_ok_and(|u| {
            matches!(u.scheme(), "http" | "https") && u.host().is_some() && u.query().is_none()
        }) && !m.ends_with('/')
            && !m.chars().any(|c| {
                c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '<' | '>' | '&')
            });
        if !ok {
            return Err(invalid(
                "pkg_mirror",
                "must be an http(s) URL without a trailing slash",
            ));
        }
    }
    Ok(())
}

/// Renders the complete initial `config.xml`.
pub fn render_document(
    ctx: &RenderContext<'_>,
    id: &BootstrapIdentity,
) -> Result<Secret<String>, RenderError> {
    validate(id)?;
    ctx.rules
        .validate()
        .map_err(|e| invalid("firewall", e.to_string()))?;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
    let ifs = interfaces::render(ctx)?;
    let dhcp_sections = dhcp::render(ctx)?;
    let (dns_path, dns_el) = dns::render(ctx)?;
    let fw = firewall::render(ctx)?;

    let sysctl = El::new("sysctl").children(TUNABLES.iter().map(|(k, v)| {
        El::new("item")
            .text("tunable", *k)
            .text("value", *v)
            .text("descr", "vop: netmap/Suricata on virtio")
    }));
    let mut vop_user = El::new("user")
        .text("name", "vopnsense")
        .text("descr", "vOPNsense controller API")
        .text("scope", "user")
        .text("groupname", "admins")
        .text("password", "*")
        .text("uid", "2000")
        .text("shell", "/usr/sbin/nologin");
    for p in API_PRIVILEGES {
        vop_user = vop_user.text("priv", p);
    }
    vop_user = vop_user.child(
        El::new("apikeys").child(
            El::new("item")
                .text("key", id.api_key.as_str())
                .text("secret", id.api_secret_hash.expose().as_str()),
        ),
    );
    let mut firmware = El::new("firmware").attr("version", "1.0.1");
    firmware = match &id.pkg_mirror {
        Some(m) => firmware.text("mirror", m.as_str()),
        None => firmware.child(El::new("mirror")),
    };
    let system = El::new("system")
        .text("optimization", "normal")
        .text("hostname", id.hostname.as_str())
        .text("domain", ctx.cfg.dns.local_domain.as_str())
        .text("timezone", id.timezone.as_str())
        .text(
            "timeservers",
            "0.opnsense.pool.ntp.org 1.opnsense.pool.ntp.org",
        )
        .text("dnsallowoverride", "0")
        .text("disablenatreflection", "yes")
        .text("primaryconsole", "serial")
        .text("serialspeed", "115200")
        // Password-protect the console menu: the serial console then
        // always starts at `login:` (root + the stored password), never at
        // an unauthenticated root menu (live 26.7 VM finding).
        .text("disableconsolemenu", "1")
        // "Allow IPv6". OPNsense 26.7 migrates it into
        // `OPNsense/Interfaces/settings/disableipv6` (model migration
        // SET1_0_0), which sets `disableipv6` = 1 when `system/ipv6allow` is
        // absent. Without it the migration that runs after first boot
        // disabled IPv6, so no static IPv6 address reached WAN or LAN (live
        // 26.7, stage 6). Older releases read `ipv6allow` directly.
        .text("ipv6allow", "1")
        .child(
            El::new("group")
                .text("name", "admins")
                .text("description", "System Administrators")
                .text("scope", "system")
                .text("gid", "1999")
                .text("member", "0")
                .text("member", "2000")
                .text("priv", "page-all"),
        )
        .child(
            El::new("user")
                .text("name", "root")
                .text("descr", "System Administrator")
                .text("scope", "system")
                .text("groupname", "admins")
                .text("password", id.root_password_hash.expose().as_str())
                .text("uid", "0"),
        )
        .child(vop_user)
        .text("nextuid", "2001")
        .text("nextgid", "2000")
        .child(system::webgui(ctx))
        .child(system::ssh())
        .child(firmware);

    let mut root = El::new("opnsense")
        .text("theme", "opnsense")
        .child(sysctl)
        .child(system);
    let mut ifaces = El::new("interfaces");
    for (_, el) in &ifs.interfaces {
        ifaces = ifaces.child(el.clone());
    }
    root = root.child(ifaces).child(ifs.vlans.clone());
    for (_, el) in &ifs.routing {
        root = root.child(el.clone());
    }
    let mut opnsense_mvc = El::new("OPNsense").child(El::new("Firewall").child(fw.aliases.clone()));
    for (path, el) in dhcp_sections {
        if path.starts_with("OPNsense/") {
            opnsense_mvc = opnsense_mvc.child(el);
        } else {
            root = root.child(el);
        }
    }
    if dns_path.starts_with("OPNsense/") {
        opnsense_mvc = opnsense_mvc.child(dns_el);
    } else {
        root = root.child(dns_el);
    }
    let mut nat = El::new("nat").child(fw.outbound.clone());
    nat.children.extend(fw.rdr.children.iter().cloned());
    root = root.child(fw.filter.clone()).child(nat).child(opnsense_mvc);
    root = root.child(
        El::new("cert")
            .attr("uuid", stable_uuid("cert", ctx.webgui_certref))
            .text("refid", ctx.webgui_certref)
            .text("descr", "vop: web GUI (mgmt)")
            .text("crt", b64(&id.webgui_cert_pem))
            .text("prv", b64(id.webgui_key_pem.expose())),
    );
    root = root.child(
        El::new("revision")
            .text("username", "vopnsense@bootstrap")
            .text("time", (id.created_at.as_millis() / 1000).to_string())
            .text("description", "vOPNsense initial configuration"),
    );
    Ok(Secret::new(format!(
        "<?xml version=\"1.0\"?>\n{}",
        root.render()
    )))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::testutil::*;
    use super::super::xml::parse;
    use super::*;

    pub fn identity() -> BootstrapIdentity {
        BootstrapIdentity {
            hostname: "vopnsense".into(),
            timezone: "Etc/UTC".into(),
            root_password_hash: Secret::new(format!("$2y$11${}", "a".repeat(53))),
            api_key: "AbCdEf0123456789+/=".into(),
            api_secret_hash: Secret::new(format!("$6$salt${}", "b".repeat(86))),
            webgui_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
                .into(),
            webgui_key_pem: Secret::new(
                "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n".into(),
            ),
            pkg_mirror: Some("http://10.255.253.1:8444/pkgcache".into()),
            created_at: UtcTimestamp(1_765_600_000_000),
        }
    }

    #[test]
    fn golden_full_document() {
        let f = Fixture::new();
        let doc = render_document(&f.ctx(), &identity()).expect("doc");
        golden("config_full.xml", doc.expose());
        let d = parse(doc.expose(), false).expect("well-formed");
        assert_eq!(d.name, "opnsense");
        for p in [
            "system/webgui",
            "system/ssh",
            "interfaces/wan",
            "interfaces/opt1",
            "interfaces/opt3",
            "vlans",
            "dnsmasq",
            "filter",
            "nat/outbound",
            "OPNsense/Firewall/Alias",
            "OPNsense/unboundplus",
            "cert",
            "gateways",
            "sysctl",
        ] {
            assert!(d.path(p).is_some(), "missing {p}");
        }
        let users: Vec<_> = d
            .path("system")
            .expect("s")
            .all("user")
            .map(|u| u.text_at("name").unwrap_or_default().to_owned())
            .collect();
        assert_eq!(users, vec!["root", "vopnsense"]);
        assert_eq!(
            d.text_at("system/disableconsolemenu"),
            Some("1"),
            "console menu is password-protected"
        );
        assert_eq!(
            d.text_at("system/ipv6allow"),
            Some("1"),
            "IPv6 stays enabled through 26.7's Interfaces settings migration"
        );
        let root = d
            .path("system")
            .expect("s")
            .all("user")
            .next()
            .expect("root");
        assert!(
            root.text_at("password")
                .is_some_and(|p| p.starts_with("$2y$"))
        );
        assert!(
            !doc.expose().contains("opnsense</password>"),
            "default password never written"
        );
        assert_eq!(
            d.text_at("system/firmware/mirror"),
            Some("http://10.255.253.1:8444/pkgcache")
        );
        assert_eq!(d.path("nat").expect("nat").all("rule").count(), 2);
        assert!(d.path("system/ssh/enabled").is_none());
        assert_eq!(d.text_at("system/webgui/interfaces"), Some("opt1"));
        assert!(format!("{:?}", identity()).contains("***"));
    }

    #[test]
    fn legacy_document_layout() {
        let f = Fixture::new();
        let caps = crate::compat::lookup("24.7").expect("24.7");
        let mut id = identity();
        id.pkg_mirror = None;
        let ctx = RenderContext {
            caps,
            dhcp: crate::compat::DhcpBackend::Kea,
            ..f.ctx()
        };
        let doc = render_document(&ctx, &id).expect("doc");
        let d = parse(doc.expose(), false).expect("parse");
        assert!(
            d.path("OPNsense/unboundplus").is_some()
                && d.path("OPNsense/Kea/dhcp4").is_some()
                && d.path("dhcpdv6").is_some()
        );
        assert_eq!(d.text_at("system/firmware/mirror"), Some(""));
    }

    #[test]
    fn identity_validation() {
        let f = Fixture::new();
        let ctx = f.ctx();
        type Mutator = Box<dyn Fn(&mut BootstrapIdentity)>;
        let bad: Vec<Mutator> = vec![
            Box::new(|i| i.hostname = "Bad_Host".into()),
            Box::new(|i| i.timezone = "Etc/UTC;rm".into()),
            Box::new(|i| i.root_password_hash = Secret::new("opnsense".into())),
            Box::new(|i| i.api_secret_hash = Secret::new("$6$short".into())),
            Box::new(|i| i.api_key = "bad key".into()),
            Box::new(|i| i.webgui_cert_pem = "x".into()),
            Box::new(|i| i.webgui_key_pem = Secret::new("x".into())),
            Box::new(|i| i.pkg_mirror = Some("ftp://x".into())),
            Box::new(|i| i.pkg_mirror = Some("http://x/pkgcache/".into())),
            Box::new(|i| i.pkg_mirror = Some("http://x/a\"b".into())),
        ];
        for edit in bad {
            let mut id = identity();
            edit(&mut id);
            assert!(render_document(&ctx, &id).is_err());
        }
        let mut id = identity();
        id.root_password_hash = Secret::new(format!("$6$salt${}", "c".repeat(86)));
        render_document(&ctx, &id).expect("sha512 accepted");
        let mut rules = f.rules.clone();
        rules.aliases[0].name = "bad".into();
        assert!(
            render_document(
                &RenderContext {
                    rules: &rules,
                    ..ctx
                },
                &identity()
            )
            .is_err()
        );
    }
}
