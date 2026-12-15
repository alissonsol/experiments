//! Requirements: SEC-002, SEC-003, SEC-004, FLT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ff1d15-5eeb-4e8b-a4e8-a7066d7791b9
//!
//! Integration-test helpers: fixture paths, golden-file comparison
//! (`UPDATE_GOLDEN=1` rewrites), a small indentation-based YAML path
//! reader and an XML well-formedness checker used for semantic assertions.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use vop_domain::units::UtcTimestamp;

pub fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn fixture(rel: &str) -> String {
    let p = crate_dir().join("tests/fixtures").join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

pub fn repo_fixture(rel: &str) -> String {
    let p = crate_dir().join("../../tests/fixtures").join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

pub fn golden(name: &str, actual: &str) {
    let p = crate_dir().join("tests/golden").join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&p, actual).expect("write golden");
        return;
    }
    let expected =
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read golden {}: {e}", p.display()));
    assert_eq!(
        actual, expected,
        "golden {name} differs (rerun with UPDATE_GOLDEN=1 after review)"
    );
}

pub fn ts() -> UtcTimestamp {
    UtcTimestamp::parse_rfc3339("2026-12-13T10:15:42Z").expect("ts")
}

/// Reads a block-style YAML document into `path -> values`. List items
/// contribute a `-` path element; quotes are stripped.
pub fn yaml_paths(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut stack: Vec<(usize, String)> = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('%')
            || trimmed == "---"
        {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        while stack.last().is_some_and(|(i, _)| *i >= indent) {
            stack.pop();
        }
        let mut content = trimmed;
        let mut key_indent = indent;
        if let Some(rest) = content.strip_prefix("- ") {
            stack.push((indent, "-".into()));
            content = rest;
            key_indent = indent + 2;
        }
        let path = |stack: &Vec<(usize, String)>, last: Option<&str>| {
            let mut parts: Vec<&str> = stack.iter().map(|(_, k)| k.as_str()).collect();
            if let Some(l) = last {
                parts.push(l);
            }
            parts.join(".")
        };
        let unq = |v: &str| v.trim().trim_matches('"').to_owned();
        if let Some(k) = content.strip_suffix(':') {
            stack.push((key_indent, k.to_owned()));
        } else if let Some((k, v)) = content.split_once(": ") {
            out.entry(path(&stack, Some(k))).or_default().push(unq(v));
        } else {
            out.entry(path(&stack, None))
                .or_default()
                .push(unq(content));
        }
    }
    out
}

/// Checks that `xml` is a single well-formed element tree and returns
/// `path -> text` for leaf elements (path joined with `/`).
pub fn xml_leaves(xml: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut stack: Vec<String> = Vec::new();
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rest = xml.trim();
    let mut roots = 0;
    let mut text = String::new();
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('<') {
            let end = r.find('>').ok_or("unterminated tag")?;
            let tag = &r[..end];
            rest = &r[end + 1..];
            if let Some(name) = tag.strip_prefix('/') {
                let open = stack.pop().ok_or("close without open")?;
                if open != name.trim() {
                    return Err(format!("mismatched </{name}> for <{open}>"));
                }
                let mut p = stack.clone();
                p.push(open);
                out.entry(p.join("/"))
                    .or_default()
                    .push(std::mem::take(&mut text));
            } else {
                let self_closing = tag.ends_with('/');
                let name = tag
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .ok_or("empty tag")?
                    .to_owned();
                if stack.is_empty() {
                    roots += 1;
                }
                text.clear();
                if self_closing {
                    let mut p = stack.clone();
                    p.push(name);
                    out.entry(p.join("/")).or_default().push(String::new());
                } else {
                    stack.push(name);
                }
            }
        } else {
            let end = rest.find('<').unwrap_or(rest.len());
            let t = &rest[..end];
            if stack.is_empty() && !t.trim().is_empty() {
                return Err("text outside the root".into());
            }
            for (i, _) in t.match_indices('&') {
                let ent = &t[i..];
                if !["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]
                    .iter()
                    .any(|e| ent.starts_with(e))
                {
                    return Err("bare ampersand".into());
                }
            }
            text.push_str(t.trim());
            rest = &rest[end..];
        }
    }
    if !stack.is_empty() {
        return Err(format!("unclosed {stack:?}"));
    }
    if roots != 1 {
        return Err(format!("{roots} root elements"));
    }
    Ok(out)
}
