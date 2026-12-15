//! Requirements: AV-003, AV-004, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4247ae71-0b8b-4145-a0cf-e197a588c865
//!
//! The vOPNsense block page (HTML) that icapd sends with its `403`
//! answers. The page is the shared template
//! `packaging/opnsense/templates/block-page/block-page.html`; vop-guestd
//! installs the same template as c-icap's `virus_scan` `VIRUS_FOUND` page,
//! so a client sees one page whichever component blocked.
//!
//! The page carries the reason, the signature (the approved IPS rule for
//! `ips-blocked`) and the transaction reference (`X-Vop-Txid`, the key of
//! the security event). It never carries the URL (it can hold credentials
//! or tokens) or other request data. Every value is HTML-escaped.

/// The shared block page template.
pub const TEMPLATE: &str =
    include_str!("../../../../packaging/opnsense/templates/block-page/block-page.html");

/// Placeholder names of [`TEMPLATE`].
pub const PLACEHOLDERS: [&str; 3] = ["reason", "signature", "txn_ref"];

/// Longest transaction reference shown.
pub const MAX_TXN_REF: usize = 128;

/// Text shown when no value applies or is known.
pub const NOT_APPLICABLE: &str = "not applicable";

/// What the page shows besides the reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockDetails<'a> {
    /// Signature or rule that caused the block.
    pub signature: Option<&'a str>,
    /// Transaction reference (`X-Vop-Txid`).
    pub txn_ref: Option<&'a str>,
}

/// Replaces every `{{ name }}` of `template` with its value (taken as is).
/// `None` if the template uses a name without a value, or any other
/// template syntax anywhere in it (`{%`, `{#`, a stray `}}`, an
/// unterminated `{{`).
pub fn fill(template: &str, values: &[(&str, &str)]) -> Option<String> {
    if template.contains("{%") || template.contains("{#") {
        return None;
    }
    let mut out = String::with_capacity(template.len() + 256);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        if rest[..start].contains("}}") {
            return None;
        }
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}")?;
        let name = after[..end].trim();
        let (_, value) = values.iter().find(|(n, _)| *n == name)?;
        out.push_str(value);
        rest = &after[end + 2..];
    }
    if rest.contains("}}") {
        return None;
    }
    out.push_str(rest);
    Some(out)
}

/// HTML-escapes `s` (text and attribute context).
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// The transaction reference shown: Squid's `X-Vop-Txid` (client address,
/// port and master transaction) when it is a plain token, else `None`.
pub fn txn_ref(raw: Option<&str>) -> Option<&str> {
    let v = raw?.trim();
    (!v.is_empty()
        && v.len() <= MAX_TXN_REF
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_')))
    .then_some(v)
}

/// Renders the page for `reason` (human text) and `details`.
pub fn render(reason: &str, details: &BlockDetails<'_>) -> String {
    let reason = escape_html(reason);
    let signature = escape_html(details.signature.unwrap_or(NOT_APPLICABLE));
    let txn = escape_html(details.txn_ref.unwrap_or("unavailable"));
    fill(
        TEMPLATE,
        &[
            ("reason", reason.as_str()),
            ("signature", signature.as_str()),
            ("txn_ref", txn.as_str()),
        ],
    )
    // The template is compiled in and covered by the tests; a broken one
    // still yields a block answer.
    .unwrap_or_else(|| format!("Blocked by vOPNsense: {reason} (transaction {txn}).\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_template_uses_exactly_the_known_placeholders() {
        let names: Vec<&str> = TEMPLATE
            .match_indices("{{")
            .map(|(i, _)| {
                let rest = &TEMPLATE[i + 2..];
                rest[..rest.find("}}").unwrap()].trim()
            })
            .collect();
        assert_eq!(names, PLACEHOLDERS);
        // c-icap template format codes start with '%': the shared template
        // must have none of its own.
        assert!(!TEMPLATE.contains('%'));
        assert!(TEMPLATE.starts_with("<!DOCTYPE html>"));
        assert!(TEMPLATE.contains("vop-block-page"));
    }

    #[test]
    fn render_escapes_every_value_and_shows_no_url() {
        let page = render(
            "IPS <drop> & \"quotes\"",
            &BlockDetails {
                signature: Some("et-open:1:2 (<script>)"),
                txn_ref: Some("192.168.1.50-51234-77"),
            },
        );
        assert!(page.contains("IPS &lt;drop&gt; &amp; &quot;quotes&quot;"));
        assert!(page.contains("et-open:1:2 (&lt;script&gt;)"));
        assert!(!page.contains("<script>"));
        assert!(page.contains(">192.168.1.50-51234-77<"));
        assert!(!page.contains("{{"));
        let bare = render("scan error", &BlockDetails::default());
        assert!(bare.contains(NOT_APPLICABLE) && bare.contains("unavailable"));
        assert_eq!(escape_html("a\u{7}b'"), "a b&#39;");
    }

    #[test]
    fn fill_refuses_unknown_names_and_other_syntax() {
        assert_eq!(fill("a {{ x }} b", &[("x", "1")]).as_deref(), Some("a 1 b"));
        assert_eq!(fill("{{x}}{{x}}", &[("x", "%")]).as_deref(), Some("%%"));
        assert_eq!(fill("a {{ y }}", &[("x", "1")]), None);
        assert_eq!(fill("a {{ x", &[("x", "1")]), None);
        assert_eq!(fill("a {% if %}", &[]), None);
        assert_eq!(fill("a }}", &[]), None);
        // Other syntax before or between placeholders is refused too.
        assert_eq!(fill("{% x %} {{ a }}", &[("a", "1")]), None);
        assert_eq!(fill("{# c #}{{ a }}", &[("a", "1")]), None);
        assert_eq!(fill("a }} {{ a }}", &[("a", "1")]), None);
        assert_eq!(fill("{{ a }} }} {{ a }}", &[("a", "1")]), None);
        assert_eq!(fill("plain", &[]).as_deref(), Some("plain"));
    }

    #[test]
    fn only_plain_transaction_references_are_shown() {
        assert_eq!(txn_ref(Some(" 10.0.0.1-4000-7 ")), Some("10.0.0.1-4000-7"));
        assert_eq!(txn_ref(Some("fd00::1-4000-7")), Some("fd00::1-4000-7"));
        assert_eq!(txn_ref(Some("<x>")), None);
        assert_eq!(txn_ref(Some("")), None);
        assert_eq!(txn_ref(Some(&"a".repeat(MAX_TXN_REF + 1))), None);
        assert_eq!(txn_ref(None), None);
    }
}
