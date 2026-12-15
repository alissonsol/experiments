//! Requirements: NET-009, APP-003, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424cb8e9-a7c9-4c36-a770-dfec074c977d
//!
//! `system/webgui` (HTTPS bound to the management interface only, no
//! anti-lockout rule on LAN, no HTTP redirect) and `system/ssh` (disabled:
//! no `<enabled>` element, management interface only should it ever be
//! enabled by an operator).

use super::RenderContext;
use super::xml::El;

/// Web GUI / API section.
pub fn webgui(ctx: &RenderContext<'_>) -> El {
    El::new("webgui")
        .text("protocol", "https")
        .text("ssl-certref", ctx.webgui_certref)
        .text("port", ctx.cfg.mgmt.opnsense_api_port.to_string())
        .text("interfaces", ctx.map.mgmt.key.as_str())
        .text("noantilockout", "1")
        .text("disablehttpredirect", "1")
        .text("session_timeout", "60")
}

/// SSH section: disabled.
pub fn ssh() -> El {
    El::new("ssh")
        .text("group", "admins")
        .text("noauto", "1")
        .text("interfaces", super::MGMT_KEY)
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::xml::parse;
    use super::*;

    #[test]
    fn golden_system_sections() {
        let f = Fixture::new();
        let w = webgui(&f.ctx());
        let s = ssh();
        golden("system.xml", &format!("{}{}", w.render(), s.render()));
        let w = parse(&w.render(), false).expect("webgui");
        assert_eq!(w.text_at("interfaces"), Some("opt1"));
        assert_eq!(w.text_at("port"), Some("443"));
        assert_eq!(w.text_at("noantilockout"), Some("1"));
        let s = parse(&s.render(), false).expect("ssh");
        assert!(s.path("enabled").is_none() && s.path("permitrootlogin").is_none());
    }
}
