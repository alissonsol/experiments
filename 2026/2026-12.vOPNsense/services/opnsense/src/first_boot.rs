//! Requirements: PRE-003, APP-003, NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4265d695-da9d-4d79-b873-34773eddc794
//!
//! Renders `first-boot.sh` (design 11.2 step 3a-d) from
//! `packaging/opnsense/bootstrap/first-boot.sh.tera`, and parses the
//! progress markers the script prints on the console.
//!
//! Every value is validated before rendering and inserted either inside
//! single quotes (characters restricted so no quote can appear) or as
//! base64 inside a quoted here-document, so no input can change the
//! script's syntax. The rendered script carries secrets (the config.xml
//! hashes, the guestd private key) and is returned as a [`Secret`].

use base64::Engine;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use url::Url;
use vop_domain::Secret;

/// The template, shipped in `packaging/opnsense/bootstrap/`.
pub const TEMPLATE: &str = include_str!("../../../packaging/opnsense/bootstrap/first-boot.sh.tera");

/// Install root of the guest bundle on the guest.
pub const INSTALL_ROOT: &str = "/usr/local/vopnsense";

/// Marker prefix of a started step.
pub const MARKER_STEP: &str = "VOP-FB-STEP";
/// Marker prefix of the web GUI certificate fingerprint.
pub const MARKER_WEBGUI: &str = "VOP-FB-WEBGUI-SHA256";
/// Marker prefix of the final result.
pub const MARKER_RESULT: &str = "VOP-FB-RESULT";

/// Prefix length of the IPv4 management subnet (always a /30, design 12.1).
pub const MGMT_PREFIX4: u8 = 30;
/// Prefix length of the optional IPv6 management subnet (a ULA /64).
pub const MGMT_PREFIX6: u8 = 64;

/// Base64 line width inside the script's here-documents.
pub const B64_LINE: usize = 76;

/// Rendering errors.
#[derive(Debug, thiserror::Error)]
pub enum FirstBootError {
    /// An input failed validation.
    #[error("invalid first-boot input {field}: {reason}")]
    Invalid {
        /// Field name.
        field: &'static str,
        /// Reason.
        reason: String,
    },
    /// Template engine failure.
    #[error("first-boot template: {0}")]
    Template(String),
}

fn invalid(field: &'static str, reason: impl Into<String>) -> FirstBootError {
    FirstBootError::Invalid {
        field,
        reason: reason.into(),
    }
}

/// mTLS material installed for `vop-guestd`.
#[derive(Clone)]
pub struct GuestdTls {
    /// Client CA (PEM) that guestd trusts.
    pub ca_pem: String,
    /// guestd server certificate (PEM).
    pub cert_pem: String,
    /// guestd server private key (PEM).
    pub key_pem: Secret<String>,
}

impl std::fmt::Debug for GuestdTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestdTls")
            .field("key_pem", &"***")
            .finish_non_exhaustive()
    }
}

/// Inputs of `first-boot.sh`.
#[derive(Debug, Clone)]
pub struct FirstBootInput {
    /// The full initial config.xml ([`crate::config_xml::document::render_document`]).
    pub config_xml: Secret<String>,
    /// New root password hash (also present in config.xml).
    pub root_password_hash: Secret<String>,
    /// One-shot bundle URL ([`crate::bundle_server::BundleServer::url`]).
    pub bundle_url: Url,
    /// curl `--pinnedpubkey` value (`sha256//<base64>`).
    pub bundle_pin: String,
    /// SHA-256 (hex) of the bundle file.
    pub bundle_sha256: String,
    /// curl `--max-time` for the bundle download, seconds.
    pub bundle_timeout_secs: u32,
    /// guestd mTLS material.
    pub guestd_tls: GuestdTls,
    /// guestd listen address (mgmt IP, port 8443). Its IP is also added on
    /// the management NIC before the bundle download.
    pub guestd_listen: SocketAddr,
    /// Web GUI certificate (PEM) written into config.xml.
    pub webgui_cert_pem: String,
    /// Reboot at the end (always true in production).
    pub reboot: bool,
}

/// A rendered script.
pub struct FirstBootScript {
    text: Secret<String>,
    sha256: [u8; 32],
}

impl std::fmt::Debug for FirstBootScript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirstBootScript")
            .field("len", &self.text.expose().len())
            .field("sha256", &hex::encode(self.sha256))
            .finish()
    }
}

impl FirstBootScript {
    /// Wraps an already rendered script (used by tests and tooling).
    pub fn from_text(text: Secret<String>) -> FirstBootScript {
        let sha256 = Sha256::digest(text.expose().as_bytes()).into();
        FirstBootScript { text, sha256 }
    }

    /// Script text (secret).
    pub fn text(&self) -> &Secret<String> {
        &self.text
    }

    /// Script bytes.
    pub fn bytes(&self) -> &[u8] {
        self.text.expose().as_bytes()
    }

    /// SHA-256 of the script.
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// SHA-256 of the script, hex.
    pub fn sha256_hex(&self) -> String {
        hex::encode(self.sha256)
    }
}

/// Base64 split into lines of [`B64_LINE`] characters.
pub fn b64_lines(data: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = String::with_capacity(b64.len() + b64.len() / B64_LINE + 1);
    for (i, chunk) in b64.as_bytes().chunks(B64_LINE).enumerate() {
        if i > 0 {
            out.push('\n');
        }
        // Base64 output is ASCII.
        out.push_str(&String::from_utf8_lossy(chunk));
    }
    out
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_pem(field: &'static str, pem: &str, label: &str) -> Result<(), FirstBootError> {
    let parsed = ::pem::parse_many(pem).map_err(|e| invalid(field, e.to_string()))?;
    if parsed.is_empty() || !parsed.iter().all(|p| p.tag().ends_with(label)) {
        return Err(invalid(field, format!("expected PEM {label}")));
    }
    Ok(())
}

fn validate(i: &FirstBootInput) -> Result<(), FirstBootError> {
    crate::config_xml::document::validate_hash("root_password_hash", i.root_password_hash.expose())
        .map_err(|e| invalid("root_password_hash", e.to_string()))?;
    let xml = i.config_xml.expose();
    if !xml.trim_start().starts_with("<?xml") || !xml.contains("<opnsense>") {
        return Err(invalid("config_xml", "not an OPNsense config document"));
    }
    if i.bundle_url.scheme() != "https"
        || !matches!(
            i.bundle_url.host(),
            Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))
        )
    {
        return Err(invalid("bundle_url", "must be https to an IP literal"));
    }
    let url_ok = i.bundle_url.as_str().bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'-' | b'_' | b'[' | b']')
    });
    if !url_ok || i.bundle_url.query().is_some() || i.bundle_url.fragment().is_some() {
        return Err(invalid("bundle_url", "unexpected characters"));
    }
    let pin_ok = i.bundle_pin.strip_prefix("sha256//").is_some_and(|b| {
        b.len() == 44
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
            && base64::engine::general_purpose::STANDARD
                .decode(b)
                .is_ok_and(|d| d.len() == 32)
    });
    if !pin_ok {
        return Err(invalid(
            "bundle_pin",
            "must be sha256//<base64 of 32 bytes>",
        ));
    }
    if !is_hex64(&i.bundle_sha256) {
        return Err(invalid("bundle_sha256", "must be 64 lowercase hex digits"));
    }
    if !(10..=86_400).contains(&i.bundle_timeout_secs) {
        return Err(invalid("bundle_timeout_secs", "must be 10..=86400"));
    }
    if i.guestd_listen.ip().is_unspecified() || i.guestd_listen.port() == 0 {
        return Err(invalid(
            "guestd_listen",
            "must be a concrete mgmt address and port",
        ));
    }
    check_pem("guestd_tls.ca_pem", &i.guestd_tls.ca_pem, "CERTIFICATE")?;
    check_pem("guestd_tls.cert_pem", &i.guestd_tls.cert_pem, "CERTIFICATE")?;
    check_pem(
        "guestd_tls.key_pem",
        i.guestd_tls.key_pem.expose(),
        "PRIVATE KEY",
    )?;
    check_pem("webgui_cert_pem", &i.webgui_cert_pem, "CERTIFICATE")?;
    Ok(())
}

/// Validates the inputs and renders the script.
pub fn render(input: &FirstBootInput) -> Result<FirstBootScript, FirstBootError> {
    validate(input)?;
    let xml = input.config_xml.expose().as_bytes();
    let mut ctx = tera::Context::new();
    ctx.insert("config_b64", &b64_lines(xml));
    ctx.insert("config_sha256", &hex::encode(Sha256::digest(xml)));
    ctx.insert("root_hash", input.root_password_hash.expose());
    ctx.insert("bundle_pin", &input.bundle_pin);
    ctx.insert("bundle_url", input.bundle_url.as_str());
    ctx.insert("bundle_sha256", &input.bundle_sha256);
    ctx.insert("bundle_timeout", &input.bundle_timeout_secs);
    ctx.insert("install_root", INSTALL_ROOT);
    ctx.insert(
        "mtls_ca_b64",
        &b64_lines(input.guestd_tls.ca_pem.as_bytes()),
    );
    ctx.insert(
        "mtls_cert_b64",
        &b64_lines(input.guestd_tls.cert_pem.as_bytes()),
    );
    ctx.insert(
        "mtls_key_b64",
        &b64_lines(input.guestd_tls.key_pem.expose().as_bytes()),
    );
    ctx.insert("guestd_listen", &input.guestd_listen.to_string());
    // The factory configuration has no management address: the script adds
    // the guest's own address (guestd's listen IP) on the management NIC
    // before it downloads the bundle.
    let (family, prefix) = if input.guestd_listen.is_ipv4() {
        ("inet", MGMT_PREFIX4)
    } else {
        ("inet6", MGMT_PREFIX6)
    };
    ctx.insert("mgmt_if", crate::config_xml::MGMT_DEV);
    ctx.insert("mgmt_family", family);
    ctx.insert("mgmt_addr", &input.guestd_listen.ip().to_string());
    ctx.insert("mgmt_prefix", &prefix);
    ctx.insert(
        "webgui_cert_b64",
        &b64_lines(input.webgui_cert_pem.as_bytes()),
    );
    ctx.insert("reboot", &input.reboot);
    let text = tera::Tera::one_off(TEMPLATE, &ctx, false)
        .map_err(|e| FirstBootError::Template(e.to_string()))?;
    Ok(FirstBootScript::from_text(Secret::new(text)))
}

/// Final result reported by the script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstBootResult {
    /// All steps completed; the guest reboots.
    Ok,
    /// A step failed.
    Failed {
        /// Step name.
        step: String,
    },
}

/// Markers parsed from the script's console output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirstBootReport {
    /// Steps started, in order.
    pub steps: Vec<String>,
    /// Web GUI certificate SHA-256 (hex) as installed.
    pub webgui_sha256: Option<String>,
    /// Error lines (`VOP-FB-ERROR ...`).
    pub errors: Vec<String>,
    /// Final result, if seen.
    pub result: Option<FirstBootResult>,
}

fn token(s: &str) -> Option<&str> {
    let t = s.split_whitespace().next()?;
    t.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        .then_some(t)
}

/// Parses console output for the script's markers. Unrelated lines are ignored.
pub fn parse_markers(output: &str) -> FirstBootReport {
    let mut r = FirstBootReport::default();
    for line in output.lines() {
        let line = line.trim_matches(|c: char| c == '\r' || c.is_whitespace());
        if let Some(rest) = line
            .strip_prefix(MARKER_STEP)
            .and_then(|r| r.strip_prefix(' '))
        {
            if let Some(t) = token(rest) {
                r.steps.push(t.to_owned());
            }
        } else if let Some(rest) = line
            .strip_prefix(MARKER_WEBGUI)
            .and_then(|r| r.strip_prefix(' '))
        {
            let h = rest.trim();
            if is_hex64(h) {
                r.webgui_sha256 = Some(h.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("VOP-FB-ERROR ") {
            r.errors.push(rest.to_owned());
        } else if let Some(rest) = line
            .strip_prefix(MARKER_RESULT)
            .and_then(|r| r.strip_prefix(' '))
        {
            if rest == "ok" {
                r.result = Some(FirstBootResult::Ok);
            } else if let Some(step) = rest.strip_prefix("fail ").and_then(token) {
                r.result = Some(FirstBootResult::Failed {
                    step: step.to_owned(),
                });
            }
        }
    }
    r
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::x509::SelfSigned;
    use std::net::{IpAddr, Ipv4Addr};

    pub(crate) fn input() -> FirstBootInput {
        let id = SelfSigned::generate_for_test(IpAddr::V4(Ipv4Addr::new(10, 255, 253, 2)));
        FirstBootInput {
            config_xml: Secret::new(
                "<?xml version=\"1.0\"?>\n<opnsense>\n  <theme>opnsense</theme>\n</opnsense>\n"
                    .to_owned(),
            ),
            root_password_hash: Secret::new(format!("$2y$11${}", "a".repeat(53))),
            bundle_url: Url::parse("https://10.255.253.1:8444/bundle/0123abcd").unwrap(),
            bundle_pin: id.curl_pin(),
            bundle_sha256: "ab".repeat(32),
            bundle_timeout_secs: 600,
            guestd_tls: GuestdTls {
                ca_pem: id.cert_pem(),
                cert_pem: id.cert_pem(),
                key_pem: id.key_pem(),
            },
            guestd_listen: "10.255.253.2:8443".parse().unwrap(),
            webgui_cert_pem: id.cert_pem(),
            reboot: true,
        }
    }

    fn sh_n(text: &str) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("first-boot.sh");
        std::fs::write(&p, text).unwrap();
        let out = std::process::Command::new("sh")
            .arg("-n")
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sh -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn decode_heredoc_after(text: &str, opener: &str) -> Vec<u8> {
        let start = text.find(opener).unwrap() + opener.len();
        let rest = &text[start..];
        let rest = &rest[rest.find('\n').unwrap() + 1..];
        let end = rest.find("\nVOP_EOF\n").unwrap();
        let joined: String = rest[..end].lines().collect();
        base64::engine::general_purpose::STANDARD
            .decode(joined)
            .unwrap()
    }

    #[test]
    fn renders_valid_shell_with_embedded_payloads() {
        let i = input();
        let s = render(&i).unwrap();
        let text = s.text().expose();
        sh_n(text);
        assert!(text.starts_with("#!/bin/sh\n"));
        assert_eq!(s.sha256_hex(), hex::encode(Sha256::digest(text.as_bytes())));
        assert_eq!(s.bytes().len(), text.len());
        // config.xml round-trips through the here-document.
        let xml = decode_heredoc_after(text, "> \"${WORK}/config.xml\" <<'VOP_EOF'");
        assert_eq!(xml, i.config_xml.expose().as_bytes());
        assert!(text.contains(&hex::encode(Sha256::digest(&xml))));
        let key = decode_heredoc_after(text, "etc/mtls/server.key <<'VOP_EOF'");
        assert_eq!(key, i.guestd_tls.key_pem.expose().as_bytes());
        // No base64 line exceeds the width; nothing secret appears in clear.
        assert!(text.lines().all(|l| l.len() <= 200));
        assert!(!text.contains("PRIVATE KEY"));
        assert!(text.contains(&format!("--pinnedpubkey '{}'", i.bundle_pin)));
        assert!(text.contains("'https://10.255.253.1:8444/bundle/0123abcd'"));
        assert!(text.contains("listen = \"10.255.253.2:8443\""));
        assert!(text.contains("pw usermod root -H 0"));
        assert!(text.contains("vop_guestd_enable=\"YES\""));
        // vop-icapd: enabled at first boot (live 26.7: nothing else enables it).
        assert!(text.contains("vop_icapd_enable=\"YES\""));
        // The payload Suricata too (live 26.7: never started, "no pidfile").
        assert!(text.contains("vop_payload_suricata_enable=\"YES\""));
        let prc = include_str!("../../../packaging/opnsense/rc.d/vop_payload_suricata");
        assert!(prc.contains("required_files=\"${vop_payload_suricata_config}\""));
        // configtest (run by vop-guestd before every restart, also the
        // first) prepares default-log-dir itself (live 26.7: "The logging
        // directory ... doesn't exist"), with the same path checks.
        assert!(prc.contains(
            "vop_payload_suricata_configtest()\n{\n\tvop_payload_suricata_dirs\n\t\"${suricata_bin}\" -T"
        ));
        let dirs = prc
            .split("vop_payload_suricata_dirs()\n{")
            .nth(1)
            .and_then(|r| r.split("\n}\n").next())
            .expect("dirs function");
        assert!(dirs.contains("must be below /var/log") && dirs.contains("install -d -m 0750"));
        let rc = include_str!("../../../packaging/opnsense/rc.d/vop_icapd");
        assert!(rc.contains("required_files=\"${vop_icapd_config}\""));
        // rc.subr runs the command as `${name}_user` when it is set: daemon(8)
        // must start as root (pidfile in /var/run) and drop to vopicap with -u
        // (live 26.7: "ppidfile /var/run/vop_icapd.pid: Permission denied").
        assert!(!rc.contains("${vop_icapd_user"), "rc.subr _user collision");
        assert!(rc.contains("-u ${vop_icapd_account}"));
        // The replay tap is writable by vopicap (live 26.7: "replay sink:
        // Permission denied").
        assert!(rc.contains("chown root:vopicap \"/dev/${vop_icapd_replay_iface}\""));
        assert!(rc.contains("vop_icapd_replay_device\n\tvop_icapd_configtest"));
        // tap(4) drops written unicast frames for a foreign destination MAC
        // unless the interface is promiscuous; the replay frames carry
        // synthetic MACs (live 26.7: tap0 counted no input packets, every
        // payload inspection ended in a deadline scan-error). Both rc
        // scripts that bring the tap up set promisc.
        assert!(rc.contains("ifconfig \"${vop_icapd_replay_iface}\" -arp promisc up"));
        assert!(prc.contains("ifconfig \"${vop_payload_suricata_iface}\" -arp promisc up"));
        for script in [rc, prc] {
            assert!(
                !script.contains("-arp up"),
                "a tap brought up without promisc"
            );
        }
        // daemon(8) detaches from the caller's output (-f): vop-guestd reads
        // service(8) output to EOF (live 26.7: guest-files hung 120 s).
        for rc in [
            rc,
            include_str!("../../../packaging/opnsense/rc.d/vop_guestd"),
            include_str!("../../../packaging/opnsense/rc.d/vop_payload_suricata"),
        ] {
            assert!(rc.contains("\ncommand_args=\"-f -r -R 5 -S "), "daemon -f");
        }
        // The precmd runs inside run_rc_command: a global `_user` set there
        // replaces rc.subr's own (same su effect).
        for rc in [
            rc,
            include_str!("../../../packaging/opnsense/rc.d/vop_guestd"),
        ] {
            assert!(
                !rc.lines().any(|l| l.trim_start().starts_with("_user=")),
                "rc.subr _user clobbered"
            );
        }
        assert!(text.contains("shutdown -r now"));
        assert!(format!("{s:?}").contains("sha256"));
        assert!(!format!("{:?}", i.guestd_tls).contains("PRIVATE"));
    }

    #[test]
    fn adds_the_management_address_before_the_bundle_download() {
        // Live VM finding: the factory configuration has no address on the
        // management NIC, so the bundle download needs it added first.
        let text = render(&input()).unwrap().text().expose().clone();
        let link = text.find("step mgmt-link").unwrap();
        let fetch = text.find("--pinnedpubkey").unwrap();
        assert!(
            link < fetch,
            "management address must be configured before curl"
        );
        assert!(text.contains("ifconfig vtnet2 inet '10.255.253.2/30' alias"));
        assert!(text.contains("grep -q 'inet 10.255.253.2[ %]'"));
        let mut v6 = input();
        v6.guestd_listen = "[fd00:5::2]:8443".parse().unwrap();
        let text = render(&v6).unwrap().text().expose().clone();
        sh_n(&text);
        assert!(text.contains("ifconfig vtnet2 inet6 'fd00:5::2/64' alias"));
    }

    /// Live 26.7 finding: OPNsense's account sync deletes groups from gid
    /// 2000 up that config.xml does not list; `pw groupadd` without `-g`
    /// picks 2000 (after "admins", 1999).
    #[test]
    fn the_icapd_account_has_fixed_ids_below_2000() {
        let s = render(&input()).unwrap();
        let text = s.text().expose();
        assert!(text.contains("pw groupadd vopicap -g 1990"));
        assert!(text.contains("pw useradd vopicap -u 1990 -g vopicap"));
        assert!(text.contains("pw usermod vopicap -g vopicap"));
        for rc in [
            include_str!("../../../packaging/opnsense/rc.d/vop_guestd"),
            include_str!("../../../packaging/opnsense/rc.d/vop_icapd"),
        ] {
            assert!(rc.contains("pw groupadd vopicap -g 1990"));
            assert!(rc.contains("-u 1990 -g vopicap"));
            assert!(!rc.contains("pw groupadd vopicap ||"));
        }
    }

    #[test]
    fn no_reboot_variant_is_valid_shell() {
        let mut i = input();
        i.reboot = false;
        let s = render(&i).unwrap();
        sh_n(s.text().expose());
        assert!(!s.text().expose().contains("shutdown"));
        assert!(s.text().expose().contains("reboot skipped"));
    }

    #[test]
    fn rejects_unsafe_inputs() {
        type Mutator = Box<dyn Fn(&mut FirstBootInput)>;
        let cases: Vec<(&str, Mutator)> = vec![
            (
                "root_password_hash",
                Box::new(|i| i.root_password_hash = Secret::new("x' ; reboot".into())),
            ),
            (
                "config_xml",
                Box::new(|i| i.config_xml = Secret::new("hello".into())),
            ),
            (
                "bundle_url",
                Box::new(|i| i.bundle_url = Url::parse("http://10.0.0.1/b").unwrap()),
            ),
            (
                "bundle_url",
                Box::new(|i| i.bundle_url = Url::parse("https://host.example/b").unwrap()),
            ),
            (
                "bundle_url",
                Box::new(|i| i.bundle_url = Url::parse("https://10.0.0.1/b'x").unwrap()),
            ),
            (
                "bundle_url",
                Box::new(|i| i.bundle_url = Url::parse("https://10.0.0.1/b?x=1").unwrap()),
            ),
            (
                "bundle_pin",
                Box::new(|i| i.bundle_pin = "sha256//abc".into()),
            ),
            (
                "bundle_pin",
                Box::new(|i| {
                    i.bundle_pin = "md5//aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()
                }),
            ),
            (
                "bundle_sha256",
                Box::new(|i| i.bundle_sha256 = "AB".repeat(32)),
            ),
            (
                "bundle_timeout_secs",
                Box::new(|i| i.bundle_timeout_secs = 1),
            ),
            (
                "guestd_listen",
                Box::new(|i| i.guestd_listen = "0.0.0.0:8443".parse().unwrap()),
            ),
            (
                "guestd_tls.ca_pem",
                Box::new(|i| i.guestd_tls.ca_pem = "nope".into()),
            ),
            (
                "guestd_tls.cert_pem",
                Box::new(|i| i.guestd_tls.cert_pem = i.guestd_tls.key_pem.expose().clone()),
            ),
            (
                "guestd_tls.key_pem",
                Box::new(|i| i.guestd_tls.key_pem = Secret::new(i.guestd_tls.cert_pem.clone())),
            ),
            (
                "webgui_cert_pem",
                Box::new(|i| i.webgui_cert_pem = String::new()),
            ),
        ];
        for (field, mutate) in cases {
            let mut i = input();
            mutate(&mut i);
            match render(&i) {
                Err(FirstBootError::Invalid { field: f, .. }) => assert_eq!(f, field),
                other => panic!("{field}: expected Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn b64_lines_wraps() {
        let s = b64_lines(&[0u8; 200]);
        let lines: Vec<&str> = s.lines().collect();
        assert!(lines.iter().all(|l| l.len() <= B64_LINE));
        assert_eq!(lines[0].len(), B64_LINE);
        assert_eq!(b64_lines(b""), "");
    }

    #[test]
    fn parses_markers() {
        let h = "cd".repeat(32);
        let out = format!(
            "noise\r\nVOP-FB-STEP config\r\nVOP-FB-STEP root-password\r\nVOP-FB-STEP bad$name\r\n\
             VOP-FB-ERROR sha256 mismatch for x\r\nVOP-FB-WEBGUI-SHA256 {h}\r\nVOP-FB-WEBGUI-SHA256 zz\r\nVOP-FB-RESULT ok\r\n"
        );
        let r = parse_markers(&out);
        assert_eq!(r.steps, vec!["config", "root-password"]);
        assert_eq!(r.webgui_sha256.as_deref(), Some(h.as_str()));
        assert_eq!(r.errors, vec!["sha256 mismatch for x"]);
        assert_eq!(r.result, Some(FirstBootResult::Ok));
        let r = parse_markers("VOP-FB-RESULT fail bundle\n");
        assert_eq!(
            r.result,
            Some(FirstBootResult::Failed {
                step: "bundle".into()
            })
        );
        assert_eq!(parse_markers("VOP-FB-RESULT maybe\n").result, None);
    }
}
