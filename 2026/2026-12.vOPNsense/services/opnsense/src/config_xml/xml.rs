//! Requirements: NET-003, NET-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c378b9-15c9-489c-a82d-93ce91b81977
//!
//! Tiny deterministic XML element builder (two-space indentation, escaped
//! text, `<x/>` for empty elements) and a quick-xml based parser used to
//! prove well-formedness and to read rendered documents back in tests and
//! semantic checks.

use quick_xml::events::Event;
use std::fmt::Write as _;

/// An XML element.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct El {
    /// Name.
    pub name: String,
    /// Attributes in order.
    pub attrs: Vec<(String, String)>,
    /// Text content (only for leaf elements).
    pub text: Option<String>,
    /// Child elements.
    pub children: Vec<El>,
}

/// Escapes text and attribute values.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

impl El {
    /// New empty element.
    pub fn new(name: &str) -> El {
        El {
            name: name.to_owned(),
            ..El::default()
        }
    }

    /// Leaf element with text.
    pub fn leaf(name: &str, text: impl Into<String>) -> El {
        El {
            name: name.to_owned(),
            text: Some(text.into()),
            ..El::default()
        }
    }

    /// Adds an attribute.
    pub fn attr(mut self, k: &str, v: impl Into<String>) -> El {
        self.attrs.push((k.to_owned(), v.into()));
        self
    }

    /// Adds a child.
    pub fn child(mut self, c: El) -> El {
        self.children.push(c);
        self
    }

    /// Adds a leaf child.
    pub fn text(self, name: &str, text: impl Into<String>) -> El {
        self.child(El::leaf(name, text))
    }

    /// Adds a leaf child when `Some`.
    pub fn opt(self, name: &str, text: Option<impl Into<String>>) -> El {
        match text {
            Some(t) => self.text(name, t),
            None => self,
        }
    }

    /// Adds `<name>1</name>` when `flag`.
    pub fn flag(self, name: &str, flag: bool) -> El {
        if flag { self.text(name, "1") } else { self }
    }

    /// Adds children.
    pub fn children(mut self, cs: impl IntoIterator<Item = El>) -> El {
        self.children.extend(cs);
        self
    }

    /// Serializes with two-space indentation starting at `depth`.
    pub fn render_at(&self, depth: usize, out: &mut String) {
        let pad = "  ".repeat(depth);
        let _ = write!(out, "{pad}<{}", self.name);
        for (k, v) in &self.attrs {
            let _ = write!(out, " {k}=\"{}\"", escape(v));
        }
        match (&self.text, self.children.is_empty()) {
            (Some(t), true) if !t.is_empty() => {
                let _ = writeln!(out, ">{}</{}>", escape(t), self.name);
            }
            (_, true) => out.push_str("/>\n"),
            (_, false) => {
                out.push_str(">\n");
                for c in &self.children {
                    c.render_at(depth + 1, out);
                }
                let _ = writeln!(out, "{pad}</{}>", self.name);
            }
        }
    }

    /// Serializes the element.
    pub fn render(&self) -> String {
        let mut s = String::new();
        self.render_at(0, &mut s);
        s
    }

    /// First child with `name`.
    pub fn find(&self, name: &str) -> Option<&El> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Follows a `/`-separated path of child names.
    pub fn path(&self, path: &str) -> Option<&El> {
        path.split('/').try_fold(self, |e, p| e.find(p))
    }

    /// Text at a path (empty string for empty elements).
    pub fn text_at(&self, path: &str) -> Option<&str> {
        self.path(path).map(|e| e.text.as_deref().unwrap_or(""))
    }

    /// All children with `name`.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a El> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Attribute value.
    pub fn attr_value(&self, k: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }
}

/// Parse errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("XML not well-formed: {0}")]
pub struct XmlError(pub String);

/// Parses a document or a sequence of sibling elements (wrapped in a
/// synthetic `<root>` when `fragment`) into an [`El`] tree. Rejects DTDs,
/// unknown entities, mismatched or unclosed tags.
pub fn parse(text: &str, fragment: bool) -> Result<El, XmlError> {
    let wrapped;
    let input = if fragment {
        wrapped = format!("<root>{text}</root>");
        wrapped.as_str()
    } else {
        text
    };
    let mut reader = quick_xml::Reader::from_str(input);
    let mut stack: Vec<El> = Vec::new();
    let mut root: Option<El> = None;
    let err = |e: &dyn std::fmt::Display| XmlError(e.to_string());
    let start = |s: &quick_xml::events::BytesStart<'_>| -> Result<El, XmlError> {
        let mut el = El::new(s.name().as_ref());
        for a in s.attributes() {
            let a = a.map_err(|e| err(&e))?;
            let v = a
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .map_err(|e| err(&e))?;
            el.attrs.push((a.key.as_ref().to_owned(), v.into_owned()));
        }
        Ok(el)
    };
    let push_text = |stack: &mut Vec<El>, t: &str| {
        if let Some(top) = stack.last_mut() {
            top.text.get_or_insert_with(String::new).push_str(t);
        }
    };
    loop {
        match reader.read_event().map_err(|e| err(&e))? {
            Event::Start(s) => stack.push(start(&s)?),
            Event::Empty(s) => {
                let el = start(&s)?;
                match stack.last_mut() {
                    Some(top) => top.children.push(el),
                    None if root.is_none() => root = Some(el),
                    None => return Err(XmlError("multiple root elements".into())),
                }
            }
            Event::End(_) => {
                let mut el = stack
                    .pop()
                    .ok_or_else(|| XmlError("unbalanced end tag".into()))?;
                if el.text.as_deref().is_some_and(|t| t.trim().is_empty())
                    && !el.children.is_empty()
                {
                    el.text = None;
                }
                if !el.children.is_empty() {
                    el.text = None;
                }
                match stack.last_mut() {
                    Some(top) => top.children.push(el),
                    None if root.is_none() => root = Some(el),
                    None => return Err(XmlError("multiple root elements".into())),
                }
            }
            Event::Text(t) => push_text(&mut stack, &t.xml10_content()),
            Event::CData(c) => push_text(&mut stack, &c.xml10_content()),
            Event::GeneralRef(r) => {
                let name = r.xml10_content();
                let ch = match r.resolve_char_ref().map_err(|e| err(&e))? {
                    Some(c) => c.to_string(),
                    None => match name.as_ref() {
                        "lt" => "<".into(),
                        "gt" => ">".into(),
                        "amp" => "&".into(),
                        "quot" => "\"".into(),
                        "apos" => "'".into(),
                        other => return Err(XmlError(format!("unknown entity &{other};"))),
                    },
                };
                push_text(&mut stack, &ch);
            }
            Event::DocType(_) => return Err(XmlError("DOCTYPE not allowed".into())),
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(XmlError("unclosed element".into()));
    }
    root.ok_or_else(|| XmlError("no root element".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_render_parse_round_trip() {
        let e = El::new("a")
            .attr("version", "1.0")
            .text("b", "x < y & \"z\"")
            .child(El::new("empty"))
            .opt("none", None::<String>)
            .opt("some", Some("1"))
            .flag("on", true)
            .flag("off", false)
            .children([El::leaf("i", "1"), El::leaf("i", "2")]);
        let s = e.render();
        assert_eq!(
            s,
            "<a version=\"1.0\">\n  <b>x &lt; y &amp; &quot;z&quot;</b>\n  <empty/>\n  <some>1</some>\n  <on>1</on>\n  <i>1</i>\n  <i>2</i>\n</a>\n"
        );
        let back = parse(&s, false).expect("parse");
        assert_eq!(back.text_at("b"), Some("x < y & \"z\""));
        assert_eq!(back.text_at("empty"), Some(""));
        assert_eq!(back.all("i").count(), 2);
        assert_eq!(back.attr_value("version"), Some("1.0"));
        assert!(back.path("b/c").is_none());
        assert_eq!(escape("a\u{1}b'"), "ab&apos;");
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "<a><b></a>",
            "<a>",
            "<a/><b/>",
            "<!DOCTYPE x><x/>",
            "<a>&foo;</a>",
            "",
            "</a>",
            "<a x='1' x='2'/>",
        ] {
            assert!(parse(bad, false).is_err(), "{bad}");
        }
        let f = parse("<rule><a>1</a></rule><rule/>", true).expect("fragment");
        assert_eq!(f.all("rule").count(), 2);
        assert_eq!(
            parse("<a>&#65;&lt;<![CDATA[x]]></a>", false)
                .expect("p")
                .text
                .as_deref(),
            Some("A<x")
        );
    }
}
