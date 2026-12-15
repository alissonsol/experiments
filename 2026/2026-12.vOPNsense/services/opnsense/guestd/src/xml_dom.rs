//! Requirements: PRE-003, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e383dd-a2e4-45d4-a104-f73bffaf67fe
//!
//! A small span-preserving XML DOM over `quick-xml` events. Every element
//! records the byte offsets of its start tag, content and end tag in the
//! source text, so `config_merge` can splice replacements into the
//! original document and keep every other byte unchanged. Only direct text
//! of elements is unescaped (for key lookups such as `<descr>`). DOCTYPE
//! declarations and non-predefined entities are rejected.

use quick_xml::events::Event;
use quick_xml::reader::Reader;

/// Maximum element nesting accepted.
pub const MAX_DEPTH: usize = 128;

/// XML parse and merge errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XmlError {
    /// Syntax error.
    #[error("XML syntax error at byte {pos}: {message}")]
    Syntax {
        /// Byte offset.
        pos: usize,
        /// Message.
        message: String,
    },
    /// DOCTYPE or custom entity.
    #[error("DOCTYPE and custom entities are not allowed")]
    Doctype,
    /// Nesting too deep.
    #[error("XML nesting deeper than {MAX_DEPTH}")]
    TooDeep,
    /// Structural problem (root, shape, ambiguity).
    #[error("{0}")]
    Structure(String),
}

/// One element with source spans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// Tag name.
    pub name: String,
    /// Offset of `<` of the start tag.
    pub start: usize,
    /// Offset after `>` of the end tag (or of the empty tag).
    pub end: usize,
    /// Offset after the start tag's `>`.
    pub inner_start: usize,
    /// Offset of `<` of the end tag (equals `inner_start` for `<x/>`).
    pub inner_end: usize,
    /// `<x/>` form.
    pub self_closing: bool,
    /// Child elements in order.
    pub children: Vec<Element>,
    /// Unescaped direct text (concatenated).
    pub text: String,
}

impl Element {
    /// First child named `name`.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Children named `name`.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Trimmed text of the first child named `name`.
    pub fn child_text(&self, name: &str) -> Option<String> {
        self.child(name).map(|c| c.text.trim().to_owned())
    }

    /// Descendant by a path of child names (first match at each level).
    pub fn find_path(&self, path: &[&str]) -> Option<&Element> {
        path.iter().try_fold(self, |e, seg| e.child(seg))
    }

    /// Number of children named `name`.
    pub fn count_named(&self, name: &str) -> usize {
        self.children.iter().filter(|c| c.name == name).count()
    }
}

fn predefined_entity(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

/// Parses `src` as a sequence of top-level elements (a fragment). Text
/// outside elements must be whitespace. A document is a fragment with one
/// element.
pub fn parse_fragment(src: &str) -> Result<Vec<Element>, XmlError> {
    let mut reader = Reader::from_str(src);
    let cfg = reader.config_mut();
    cfg.trim_text(false);
    cfg.check_end_names = true;
    cfg.expand_empty_elements = false;
    let mut stack: Vec<Element> = Vec::new();
    let mut top: Vec<Element> = Vec::new();
    loop {
        let before = reader.buffer_position() as usize;
        let ev = reader.read_event().map_err(|e| XmlError::Syntax {
            pos: reader.error_position() as usize,
            message: e.to_string(),
        })?;
        let after = reader.buffer_position() as usize;
        match ev {
            Event::Start(s) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(XmlError::TooDeep);
                }
                stack.push(Element {
                    name: s.name().as_ref().to_owned(),
                    start: before,
                    end: after,
                    inner_start: after,
                    inner_end: after,
                    self_closing: false,
                    children: Vec::new(),
                    text: String::new(),
                });
            }
            Event::Empty(s) => {
                let el = Element {
                    name: s.name().as_ref().to_owned(),
                    start: before,
                    end: after,
                    inner_start: after,
                    inner_end: after,
                    self_closing: true,
                    children: Vec::new(),
                    text: String::new(),
                };
                match stack.last_mut() {
                    Some(parent) => parent.children.push(el),
                    None => top.push(el),
                }
            }
            Event::End(_) => {
                let mut el = stack.pop().ok_or_else(|| XmlError::Syntax {
                    pos: before,
                    message: "unexpected end tag".into(),
                })?;
                el.inner_end = before;
                el.end = after;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(el),
                    None => top.push(el),
                }
            }
            Event::Text(t) => {
                let text = t.xml10_content();
                match stack.last_mut() {
                    Some(el) => el.text.push_str(&text),
                    None if text.trim().is_empty() => {}
                    None => {
                        return Err(XmlError::Syntax {
                            pos: before,
                            message: "text outside an element".into(),
                        });
                    }
                }
            }
            Event::GeneralRef(r) => {
                let ch = match r.resolve_char_ref() {
                    Ok(Some(c)) => c,
                    Ok(None) => predefined_entity(&r).ok_or(XmlError::Doctype)?,
                    Err(e) => {
                        return Err(XmlError::Syntax {
                            pos: before,
                            message: e.to_string(),
                        });
                    }
                };
                match stack.last_mut() {
                    Some(el) => el.text.push(ch),
                    None => {
                        return Err(XmlError::Syntax {
                            pos: before,
                            message: "reference outside an element".into(),
                        });
                    }
                }
            }
            Event::CData(c) => match stack.last_mut() {
                Some(el) => el.text.push_str(&c.into_inner()),
                None => {
                    return Err(XmlError::Syntax {
                        pos: before,
                        message: "CDATA outside an element".into(),
                    });
                }
            },
            Event::DocType(_) => return Err(XmlError::Doctype),
            Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
            Event::Eof => break,
        }
    }
    if let Some(open) = stack.last() {
        return Err(XmlError::Syntax {
            pos: open.start,
            message: format!("unclosed element <{}>", open.name),
        });
    }
    Ok(top)
}

/// Parses a document with exactly one root element.
pub fn parse_document(src: &str) -> Result<Element, XmlError> {
    let mut els = parse_fragment(src)?;
    if els.len() != 1 {
        return Err(XmlError::Structure(format!(
            "expected one root element, found {}",
            els.len()
        )));
    }
    Ok(els.remove(0))
}

/// Whitespace between the start of the line holding `pos` and `pos`, if
/// that prefix is all spaces/tabs; else empty.
pub fn line_indent(src: &str, pos: usize) -> &str {
    let line_start = src[..pos].rfind('\n').map_or(0, |i| i + 1);
    let prefix = &src[line_start..pos];
    if prefix.bytes().all(|b| b == b' ' || b == b'\t') {
        prefix
    } else {
        ""
    }
}

/// A splice: replace `src[start..end]` with `text`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    /// Start offset.
    pub start: usize,
    /// End offset (exclusive).
    pub end: usize,
    /// Replacement.
    pub text: String,
}

/// Applies non-overlapping edits. Edits at the same offset keep their
/// order.
pub fn apply_edits(src: &str, mut edits: Vec<Edit>) -> Result<String, XmlError> {
    edits.sort_by_key(|e| (e.start, e.end));
    let mut out =
        String::with_capacity(src.len() + edits.iter().map(|e| e.text.len()).sum::<usize>());
    let mut cursor = 0;
    for e in &edits {
        if e.start < cursor || e.end < e.start || e.end > src.len() {
            return Err(XmlError::Structure(
                "internal error: overlapping edits".into(),
            ));
        }
        out.push_str(&src[cursor..e.start]);
        out.push_str(&e.text);
        cursor = e.end;
    }
    out.push_str(&src[cursor..]);
    Ok(out)
}

/// Re-indents a (possibly multi-line) XML snippet so its continuation
/// lines sit at `indent` plus their relative indentation. Only line breaks
/// between two tags are markup whitespace: a line that continues a text
/// node (an alias `content` list is newline-separated) is kept verbatim,
/// or the indentation would become part of the value (live 26.7 VM: the
/// alias model refused `"          80"` as a port).
pub fn reindent(snippet: &str, indent: &str) -> String {
    let snippet = snippet.trim();
    let mut lines = snippet.split('\n');
    let Some(first) = lines.next() else {
        return String::new();
    };
    // (line, is markup) for every continuation line.
    let mut rest: Vec<(&str, bool)> = Vec::new();
    let mut last = first.trim_end().chars().last();
    for l in lines {
        let t = l.trim();
        let markup = last == Some('>') && (t.is_empty() || t.starts_with('<'));
        rest.push((l, markup));
        if let Some(c) = t.chars().last() {
            last = Some(c);
        }
    }
    let base = rest
        .iter()
        .filter(|(l, m)| *m && !l.trim().is_empty())
        .map(|(l, _)| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let mut out = if rest.first().is_some_and(|(_, m)| !m) {
        first.to_owned()
    } else {
        first.trim_end().to_owned()
    };
    for (i, (l, markup)) in rest.iter().enumerate() {
        out.push('\n');
        if !markup {
            out.push_str(l);
            continue;
        }
        if l.trim().is_empty() {
            continue;
        }
        out.push_str(indent);
        let line = l.get(base..).unwrap_or(l.trim_start());
        // Trailing blanks before a text continuation belong to the text.
        if rest.get(i + 1).is_some_and(|(_, m)| !m) {
            out.push_str(line);
        } else {
            out.push_str(line.trim_end());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_and_text() {
        let src = "<?xml version=\"1.0\"?>\n<!-- c -->\n<a x=\"1\">\n  <b>t&amp;&#65;<![CDATA[<z>]]></b>\n  <c/>\n  <b>2</b>\n</a>\n";
        let a = parse_document(src).expect("parse");
        assert_eq!(a.name, "a");
        assert_eq!(&src[a.start..a.start + 2], "<a");
        assert!(src[..a.end].ends_with("</a>"));
        let b = a.child("b").expect("b");
        assert_eq!(b.text, "t&A<z>");
        assert_eq!(&src[b.start..b.end], "<b>t&amp;&#65;<![CDATA[<z>]]></b>");
        assert_eq!(
            &src[b.inner_start..b.inner_end],
            "t&amp;&#65;<![CDATA[<z>]]>"
        );
        let c = a.child("c").expect("c");
        assert!(c.self_closing);
        assert_eq!(&src[c.start..c.end], "<c/>");
        assert_eq!(a.count_named("b"), 2);
        assert_eq!(
            a.children_named("b").nth(1).map(|e| e.text.as_str()),
            Some("2")
        );
        assert_eq!(a.child_text("b").as_deref(), Some("t&A<z>"));
        assert_eq!(a.find_path(&["c"]).map(|e| e.name.as_str()), Some("c"));
        assert!(a.find_path(&["x"]).is_none());
        assert_eq!(line_indent(src, b.start), "  ");
        assert_eq!(line_indent("x <b>", 2), "");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(matches!(
            parse_document("<!DOCTYPE x [<!ENTITY e 'v'>]><x/>"),
            Err(XmlError::Doctype)
        ));
        assert!(matches!(
            parse_document("<x>&e;</x>"),
            Err(XmlError::Doctype)
        ));
        assert!(matches!(
            parse_document("<x>&#xZZ;</x>"),
            Err(XmlError::Syntax { .. })
        ));
        assert!(matches!(
            parse_document("<x><y></x>"),
            Err(XmlError::Syntax { .. })
        ));
        assert!(matches!(
            parse_document("<x>"),
            Err(XmlError::Syntax { .. })
        ));
        assert!(matches!(
            parse_document("text<x/>"),
            Err(XmlError::Syntax { .. })
        ));
        assert!(matches!(
            parse_document("<x/>&amp;"),
            Err(XmlError::Syntax { .. })
        ));
        assert!(matches!(
            parse_document("<x/><![CDATA[a]]>"),
            Err(XmlError::Syntax { .. })
        ));
        assert!(matches!(
            parse_document("<x/><y/>"),
            Err(XmlError::Structure(_))
        ));
        assert!(matches!(parse_document(""), Err(XmlError::Structure(_))));
        let deep = "<a>".repeat(MAX_DEPTH + 1);
        assert!(matches!(parse_document(&deep), Err(XmlError::TooDeep)));
        assert_eq!(parse_fragment("  <a/>\n<b>x</b>  ").expect("frag").len(), 2);
    }

    #[test]
    fn edits_and_reindent() {
        let s = "0123456789";
        let out = apply_edits(
            s,
            vec![
                Edit {
                    start: 8,
                    end: 10,
                    text: "X".into(),
                },
                Edit {
                    start: 0,
                    end: 0,
                    text: "<".into(),
                },
                Edit {
                    start: 2,
                    end: 4,
                    text: String::new(),
                },
            ],
        )
        .expect("apply");
        assert_eq!(out, "<014567X");
        assert!(
            apply_edits(
                s,
                vec![
                    Edit {
                        start: 0,
                        end: 5,
                        text: String::new()
                    },
                    Edit {
                        start: 3,
                        end: 4,
                        text: String::new()
                    }
                ]
            )
            .is_err()
        );
        assert!(
            apply_edits(
                s,
                vec![Edit {
                    start: 5,
                    end: 11,
                    text: String::new()
                }]
            )
            .is_err()
        );
        assert_eq!(
            reindent("<a>\n    <b/>\n  </a>\n", "    "),
            "<a>\n      <b/>\n    </a>"
        );
        assert_eq!(reindent("<a/>", "  "), "<a/>");
        assert_eq!(reindent("", "  "), "");
        assert_eq!(reindent("<a>\n\n<b/>\n</a>", "  "), "<a>\n\n  <b/>\n  </a>");
        // Text continuation lines are part of the value: never re-indented.
        assert_eq!(
            reindent(
                "<alias>\n    <content>22\n80\n  443</content>\n    <d>x</d>\n  </alias>",
                "      "
            ),
            "<alias>\n        <content>22\n80\n  443</content>\n        <d>x</d>\n      </alias>"
        );
        assert_eq!(
            reindent("<c>a \n\n b</c>", "  "),
            "<c>a \n\n b</c>",
            "blank and trailing blanks inside text are kept"
        );
    }
}
