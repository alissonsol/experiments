//! Requirements: NET-001, NET-002, NET-010, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42350669-1f37-44cc-8d64-ac198fd46a72
//!
//! Minimal systemd unit-file model used for systemd-networkd `.netdev` and
//! `.network` files: an ordered list of sections with `Key=Value` entries,
//! a deterministic renderer that refuses values that could inject extra
//! lines, and a parser used for semantic checks (parse back what was
//! rendered).

use crate::error::{NetworkError, Result};
use crate::files::GENERATED_HEADER;

/// One `[Section]` with ordered entries (keys may repeat).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Section {
    /// Section name without brackets.
    pub name: String,
    /// Entries in order.
    pub entries: Vec<(String, String)>,
}

impl Section {
    /// Appends `key=value`.
    pub fn set(&mut self, key: &str, value: impl Into<String>) -> &mut Self {
        self.entries.push((key.to_owned(), value.into()));
        self
    }

    /// First value of `key`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of `key`.
    pub fn get_all(&self, key: &str) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// A unit file: header comments and sections.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnitFile {
    /// Comment lines (without `#`) written after the generated header.
    pub comments: Vec<String>,
    /// Sections in order.
    pub sections: Vec<Section>,
}

fn check_token(field: &str, s: &str, allow_space: bool) -> Result<()> {
    if s.chars()
        .any(|c| c.is_control() || (!allow_space && c.is_whitespace()))
    {
        return Err(NetworkError::invalid(
            field,
            "contains control characters or whitespace",
        ));
    }
    Ok(())
}

impl UnitFile {
    /// Creates a file with one descriptive comment line.
    pub fn new(comment: impl Into<String>) -> Self {
        UnitFile {
            comments: vec![comment.into()],
            sections: Vec::new(),
        }
    }

    /// Appends a new section and returns it (sections may repeat, e.g.
    /// `[Address]`, `[BridgeVLAN]`).
    pub fn section(&mut self, name: &str) -> &mut Section {
        self.sections.push(Section {
            name: name.to_owned(),
            entries: Vec::new(),
        });
        let last = self.sections.len() - 1;
        &mut self.sections[last]
    }

    /// Renders the file. Fails if a section name, key or value contains a
    /// line break or control character (no directive injection), or if a
    /// key or section name contains whitespace.
    pub fn render(&self) -> Result<String> {
        let mut out = String::new();
        out.push_str(GENERATED_HEADER);
        out.push('\n');
        for c in &self.comments {
            check_token("comment", c, true)?;
            out.push_str("# ");
            out.push_str(c);
            out.push('\n');
        }
        for s in &self.sections {
            check_token("section", &s.name, false)?;
            out.push('\n');
            out.push('[');
            out.push_str(&s.name);
            out.push_str("]\n");
            for (k, v) in &s.entries {
                check_token("key", k, false)?;
                check_token(k, v, true)?;
                if k.is_empty() || k.contains('=') {
                    return Err(NetworkError::invalid(k.clone(), "invalid key"));
                }
                out.push_str(k);
                out.push('=');
                out.push_str(v);
                out.push('\n');
            }
        }
        Ok(out)
    }

    /// Parses unit-file text (comments and blank lines ignored).
    pub fn parse(text: &str) -> Result<UnitFile> {
        let mut f = UnitFile::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                if let Some(c) = line.strip_prefix("# ")
                    && f.sections.is_empty()
                    && i > 0
                {
                    f.comments.push(c.to_owned());
                }
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                f.section(name);
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(NetworkError::invalid(
                    format!("line {}", i + 1),
                    "expected Key=Value",
                ));
            };
            let Some(sec) = f.sections.last_mut() else {
                return Err(NetworkError::invalid(
                    format!("line {}", i + 1),
                    "entry outside a section",
                ));
            };
            sec.set(k.trim(), v.trim());
        }
        Ok(f)
    }

    /// Every section named `name`.
    pub fn sections_named(&self, name: &str) -> Vec<&Section> {
        self.sections.iter().filter(|s| s.name == name).collect()
    }

    /// First value of `key` in the first section named `section`.
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections_named(section)
            .into_iter()
            .find_map(|s| s.get(key))
    }

    /// Every value of `key` across all sections named `section`.
    pub fn get_all(&self, section: &str, key: &str) -> Vec<&str> {
        self.sections_named(section)
            .into_iter()
            .flat_map(|s| s.get_all(key))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_and_parse_round_trip() {
        let mut u = UnitFile::new("test file");
        u.section("Match").set("Name", "br-wan");
        u.section("Address").set("Address", "192.0.2.1/24");
        u.section("Address")
            .set("Address", "2001:db8::1/64")
            .set("DuplicateAddressDetection", "none");
        let text = u.render().expect("render");
        assert!(text.starts_with(GENERATED_HEADER));
        assert!(text.contains("\n[Match]\nName=br-wan\n"));
        let back = UnitFile::parse(&text).expect("parse");
        assert_eq!(back.comments, vec!["test file".to_owned()]);
        assert_eq!(back.sections, u.sections);
        assert_eq!(back.get("Match", "Name"), Some("br-wan"));
        assert_eq!(
            back.get_all("Address", "Address"),
            vec!["192.0.2.1/24", "2001:db8::1/64"]
        );
        assert_eq!(back.get("Nope", "Name"), None);
        assert_eq!(back.sections_named("Address").len(), 2);
    }

    #[test]
    fn rejects_injection() {
        let mut u = UnitFile::new("x");
        u.section("Network")
            .set("Description", "a\n[Network]\nDHCP=yes");
        assert!(u.render().is_err());
        let mut u = UnitFile::new("x");
        u.section("Net work").set("A", "b");
        assert!(u.render().is_err());
        let mut u = UnitFile::new("x");
        u.section("Network").set("A=B", "b");
        assert!(u.render().is_err());
        let mut u = UnitFile::new("x");
        u.section("Network").set("", "b");
        assert!(u.render().is_err());
        let u = UnitFile::new("bad\ncomment");
        assert!(u.render().is_err());
    }

    #[test]
    fn parse_errors() {
        assert!(UnitFile::parse("Key=Value\n").is_err());
        assert!(UnitFile::parse("[A]\nnot a pair\n").is_err());
        let f = UnitFile::parse("; c\n[A]\nK = V \n").expect("parse");
        assert_eq!(f.get("A", "K"), Some("V"));
    }
}
