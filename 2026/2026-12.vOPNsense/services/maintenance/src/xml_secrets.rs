//! Requirements: CERT-005, DAT-003, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429c702f-e5fa-4775-b274-4353efbe29ba
//! Removal of secret values from configuration XML (the guest OPNsense
//! `config.xml`) before it is stored in a backup (design 5.2 "exports are
//! secret-free by default", design 15: guest config backups strip
//! `ca/prv` unless the CA backup option is chosen).
//!
//! Two scopes:
//! * [`StripScope::CaPrivateKeys`]: only `<prv>` inside `<ca>` entries
//!   (used for passphrase-protected backups without `include_ca_key`);
//! * [`StripScope::AllSecrets`]: the text of every secret element in
//!   [`crate::diagnostics::SECRET_XML_ELEMENTS`] (cert/CA `<prv>`, user
//!   `<password>`, PPPoE passwords, WireGuard keys, RADIUS secrets, PSKs,
//!   API keys...) — used for plaintext backups.
//!
//! Stripping keeps the element (`<prv></prv>`) so the document structure
//! is unchanged. After stripping, the result is verified and the function
//! fails closed if any targeted element still has content (for example a
//! nested element the pattern could not handle).

use once_cell::sync::Lazy;
use regex::{Captures, Regex};

use crate::diagnostics::SECRET_XML_ELEMENTS;
use crate::error::{MaintenanceError, MaintenanceResult};

/// What to strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StripScope {
    /// `<ca>…<prv>…</prv>…</ca>` only.
    CaPrivateKeys,
    /// All secret elements.
    AllSecrets,
}

/// Label recorded for stripped CA private keys.
pub const CA_PRV_LABEL: &str = "ca/prv";

/// Element content: text or CDATA sections.
const CONTENT: &str = r"((?:[^<]+|<!\[CDATA\[.*?\]\]>)*)";

static CA_BLOCK_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(?s)<ca(?:\s[^>]*)?>.*?</ca\s*>").ok());
static PRV_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(&format!(
        r"(?s)<(prv)((?:\s[^>]*)?)>{CONTENT}</\s*(prv)\s*>"
    ))
    .ok()
});
static SECRET_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(&format!(
        r"(?is)<({})((?:\s[^>]*)?)>{CONTENT}</\s*([A-Za-z0-9_.:-]+)\s*>",
        SECRET_XML_ELEMENTS.map(regex::escape).join("|")
    ))
    .ok()
});
static OPEN_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(&format!(
        r"(?i)<({})((?:\s[^>/]*)?)>",
        SECRET_XML_ELEMENTS.map(regex::escape).join("|")
    ))
    .ok()
});

fn unavailable() -> MaintenanceError {
    MaintenanceError::invalid("xml", "secret pattern unavailable")
}

/// Replaces non-empty secret element contents matched by `re`; returns the
/// new text and the lowercase names of the elements stripped.
fn strip_with(re: &Regex, text: &str, names: &mut Vec<String>) -> String {
    re.replace_all(text, |c: &Captures<'_>| {
        let whole = c.get(0).map_or("", |m| m.as_str());
        let open = c.get(1).map_or("", |m| m.as_str());
        let attrs = c.get(2).map_or("", |m| m.as_str());
        let value = c.get(3).map_or("", |m| m.as_str());
        let close = c.get(4).map_or("", |m| m.as_str());
        if !open.eq_ignore_ascii_case(close) || value.trim().is_empty() {
            return whole.to_owned();
        }
        names.push(open.to_ascii_lowercase());
        format!("<{open}{attrs}></{close}>")
    })
    .into_owned()
}

/// Fails if any opening tag of a secret element in `text` is not directly
/// followed by its closing tag.
fn verify_empty(text: &str, only_prv: bool) -> MaintenanceResult<()> {
    let re = OPEN_RE.as_ref().ok_or_else(unavailable)?;
    for c in re.captures_iter(text) {
        let (Some(whole), Some(name)) = (c.get(0), c.get(1)) else {
            continue;
        };
        if only_prv && !name.as_str().eq_ignore_ascii_case("prv") {
            continue;
        }
        let rest = text[whole.end()..].trim_start();
        let closed = rest
            .strip_prefix("</")
            .and_then(|r| r.get(..name.as_str().len()))
            .is_some_and(|n| n.eq_ignore_ascii_case(name.as_str()));
        if !closed {
            return Err(MaintenanceError::invalid(
                "xml",
                format!("secret element <{}> could not be stripped", name.as_str()),
            ));
        }
    }
    Ok(())
}

/// Strips secrets from `xml` according to `scope`. Returns the stripped
/// document and the sorted, deduplicated labels of what was removed
/// (`ca/prv` for CA keys, element names for [`StripScope::AllSecrets`]).
pub fn strip_xml_secrets(
    xml: &[u8],
    scope: StripScope,
) -> MaintenanceResult<(Vec<u8>, Vec<String>)> {
    let text =
        std::str::from_utf8(xml).map_err(|_| MaintenanceError::invalid("xml", "not UTF-8"))?;
    let mut names = Vec::new();
    let out = match scope {
        StripScope::CaPrivateKeys => {
            let block = CA_BLOCK_RE.as_ref().ok_or_else(unavailable)?;
            let prv = PRV_RE.as_ref().ok_or_else(unavailable)?;
            let mut err = None;
            let out = block
                .replace_all(text, |c: &Captures<'_>| {
                    let b = c.get(0).map_or("", |m| m.as_str());
                    let mut n = Vec::new();
                    let s = strip_with(prv, b, &mut n);
                    if !n.is_empty() {
                        names.push(CA_PRV_LABEL.to_owned());
                    }
                    if let Err(e) = verify_empty(&s, true) {
                        err = Some(e);
                    }
                    s
                })
                .into_owned();
            if let Some(e) = err {
                return Err(e);
            }
            out
        }
        StripScope::AllSecrets => {
            let re = SECRET_RE.as_ref().ok_or_else(unavailable)?;
            let out = strip_with(re, text, &mut names);
            verify_empty(&out, false)?;
            out
        }
    };
    names.sort();
    names.dedup();
    Ok((out.into_bytes(), names))
}

/// True for configuration members treated as XML.
pub fn is_xml_member(rel: &str) -> bool {
    rel.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("xml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"<?xml version="1.0"?>
<opnsense>
  <system>
    <user><name>root</name><password>$2y$11$hashhashhash</password></user>
  </system>
  <interfaces><wan><if>pppoe0</if></wan></interfaces>
  <ppps><ppp><username>isp</username><password>pppoe-secret-pw</password></ppp></ppps>
  <ca uuid="5f1c">
    <refid>abc</refid>
    <descr>vOPNsense inspection CA</descr>
    <crt>Q0VSVElGSUNBVEU=</crt>
    <prv>LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2Z0lC</prv>
  </ca>
  <cert uuid="77aa"><descr>web gui</descr><crt>Q0VSVA==</crt><prv><![CDATA[webgui-key-material]]></prv></cert>
  <cache><prv>not-a-ca-block</prv></cache>
  <wireguard><server><privkey>wg-private-key=</privkey></server></wireguard>
  <radius><secret>radius-shared</secret></radius>
  <empty><prv></prv><password/></empty>
</opnsense>
"#;

    #[test]
    fn strips_only_ca_keys() {
        let (out, names) = strip_xml_secrets(CONFIG.as_bytes(), StripScope::CaPrivateKeys).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert_eq!(names, vec![CA_PRV_LABEL]);
        assert!(!s.contains("LS0tLS1CRUdJTiBQUklWQVRF"));
        assert!(s.contains("<prv></prv>\n  </ca>"));
        assert!(
            s.contains("<crt>Q0VSVElGSUNBVEU=</crt>"),
            "certificate kept"
        );
        // Outside <ca>: unchanged in this scope.
        assert!(s.contains("webgui-key-material") && s.contains("pppoe-secret-pw"));
        assert!(s.contains("<cache><prv>not-a-ca-block</prv></cache>"));
    }

    #[test]
    fn strips_all_secrets() {
        let (out, names) = strip_xml_secrets(CONFIG.as_bytes(), StripScope::AllSecrets).unwrap();
        let s = String::from_utf8(out).unwrap();
        for secret in [
            "hashhashhash",
            "pppoe-secret-pw",
            "LS0tLS1CRUdJTiBQUklWQVRF",
            "webgui-key-material",
            "wg-private-key",
            "radius-shared",
            "not-a-ca-block",
        ] {
            assert!(!s.contains(secret), "{secret} left in {s}");
        }
        assert_eq!(names, vec!["password", "privkey", "prv", "secret"]);
        assert!(s.contains("<username>isp</username>") && s.contains("<descr>web gui</descr>"));
        assert!(s.contains("<ca uuid=\"5f1c\">"));
        // Idempotent.
        let (again, n2) = strip_xml_secrets(s.as_bytes(), StripScope::AllSecrets).unwrap();
        assert_eq!(again, s.as_bytes());
        assert!(n2.is_empty());
    }

    #[test]
    fn fails_closed_on_unstrippable_content() {
        let nested = b"<opnsense><ca><prv><x>key</x></prv></ca></opnsense>";
        assert!(strip_xml_secrets(nested, StripScope::CaPrivateKeys).is_err());
        assert!(strip_xml_secrets(nested, StripScope::AllSecrets).is_err());
        let unclosed = b"<opnsense><password>pw";
        assert!(strip_xml_secrets(unclosed, StripScope::AllSecrets).is_err());
        assert!(strip_xml_secrets(b"\xff<x/>", StripScope::AllSecrets).is_err());
        // Nothing to strip.
        let (o, n) = strip_xml_secrets(b"<opnsense/>", StripScope::CaPrivateKeys).unwrap();
        assert_eq!((o.as_slice(), n.len()), (b"<opnsense/>".as_slice(), 0));
    }

    #[test]
    fn xml_members() {
        assert!(is_xml_member("opnsense/config.xml"));
        assert!(is_xml_member("A.XML"));
        assert!(!is_xml_member("revision.toml"));
        assert!(!is_xml_member("xml"));
    }
}
