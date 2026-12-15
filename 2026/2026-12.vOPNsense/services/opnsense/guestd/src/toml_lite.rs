//! Requirements: PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fbf133-b58b-4189-ae4d-683f087687ff
//!
//! Minimal TOML reader for `guestd.toml` (the crate has no TOML dependency).
//! Supported subset: comments, `[table]`, `[[array-of-tables]]`,
//! `key = value` with basic (`"..."`) and literal (`'...'`) strings,
//! integers, booleans and (possibly multi-line) arrays of those. Anything
//! else is a parse error with the line number, so typos are not silently
//! ignored.

use std::collections::BTreeMap;

/// A TOML value of the supported subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    /// String.
    Str(String),
    /// Integer.
    Int(i64),
    /// Boolean.
    Bool(bool),
    /// Array.
    Array(Vec<TomlValue>),
}

/// A table: key → value.
pub type TomlTable = BTreeMap<String, TomlValue>;

/// A parsed document. The root table has the name `""`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TomlDoc {
    /// Plain tables by name.
    pub tables: BTreeMap<String, TomlTable>,
    /// Arrays of tables by name.
    pub table_arrays: BTreeMap<String, Vec<TomlTable>>,
}

/// Parse error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {message}")]
pub struct TomlError {
    /// 1-based line.
    pub line: usize,
    /// Message.
    pub message: String,
}

enum Target {
    Table(String),
    ArrayItem(String),
}

fn err(line: usize, message: impl Into<String>) -> TomlError {
    TomlError {
        line,
        message: message.into(),
    }
}

/// Removes a trailing comment (outside strings).
fn strip_comment(s: &str) -> &str {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_basic = false;
            }
            continue;
        }
        if in_literal {
            if c == '\'' {
                in_literal = false;
            }
            continue;
        }
        match c {
            '"' => in_basic = true,
            '\'' => in_literal = true,
            '#' => return &s[..i],
            _ => {}
        }
    }
    s
}

fn bracket_balance(s: &str) -> i32 {
    let mut depth = 0;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for c in s.chars() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_basic = false;
            }
            continue;
        }
        if in_literal {
            if c == '\'' {
                in_literal = false;
            }
            continue;
        }
        match c {
            '"' => in_basic = true,
            '\'' => in_literal = true,
            '[' => depth += 1,
            ']' => depth -= 1,
            _ => {}
        }
    }
    depth
}

fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses one value; returns it and the unparsed remainder.
fn parse_value(s: &str, line: usize) -> Result<(TomlValue, &str), TomlError> {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => return Ok((TomlValue::Str(out), &rest[i + 1..])),
                '\\' => match chars.next().map(|(_, c)| c) {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    other => {
                        return Err(err(
                            line,
                            format!("unsupported escape \\{}", other.unwrap_or(' ')),
                        ));
                    }
                },
                c => out.push(c),
            }
        }
        return Err(err(line, "unterminated string"));
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let end = rest
            .find('\'')
            .ok_or_else(|| err(line, "unterminated literal string"))?;
        return Ok((TomlValue::Str(rest[..end].to_owned()), &rest[end + 1..]));
    }
    if let Some(mut rest) = s.strip_prefix('[') {
        let mut items = Vec::new();
        loop {
            rest = rest.trim_start();
            if let Some(r) = rest.strip_prefix(']') {
                return Ok((TomlValue::Array(items), r));
            }
            let (v, r) = parse_value(rest, line)?;
            items.push(v);
            rest = r.trim_start();
            if let Some(r) = rest.strip_prefix(',') {
                rest = r;
            } else if !rest.starts_with(']') {
                return Err(err(line, "expected ',' or ']' in array"));
            }
        }
    }
    let end = s
        .find(|c: char| c == ',' || c == ']' || c.is_whitespace())
        .unwrap_or(s.len());
    let tok = &s[..end];
    let v = match tok {
        "true" => TomlValue::Bool(true),
        "false" => TomlValue::Bool(false),
        _ => TomlValue::Int(
            tok.replace('_', "")
                .parse::<i64>()
                .map_err(|_| err(line, format!("unsupported value {tok:?}")))?,
        ),
    };
    Ok((v, &s[end..]))
}

impl TomlDoc {
    /// Parses a document.
    pub fn parse(text: &str) -> Result<TomlDoc, TomlError> {
        let mut doc = TomlDoc::default();
        doc.tables.insert(String::new(), TomlTable::new());
        let mut target = Target::Table(String::new());
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let lineno = i + 1;
            let mut logical = strip_comment(lines[i]).trim().to_owned();
            i += 1;
            if logical.is_empty() {
                continue;
            }
            if let Some(name) = logical
                .strip_prefix("[[")
                .and_then(|r| r.strip_suffix("]]"))
            {
                let name = name.trim().to_owned();
                if !valid_key(&name) {
                    return Err(err(lineno, format!("invalid table name {name:?}")));
                }
                doc.table_arrays
                    .entry(name.clone())
                    .or_default()
                    .push(TomlTable::new());
                target = Target::ArrayItem(name);
                continue;
            }
            if let Some(name) = logical.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                let name = name.trim().to_owned();
                if !valid_key(&name) {
                    return Err(err(lineno, format!("invalid table name {name:?}")));
                }
                if doc.tables.contains_key(&name) {
                    return Err(err(lineno, format!("duplicate table [{name}]")));
                }
                doc.tables.insert(name.clone(), TomlTable::new());
                target = Target::Table(name);
                continue;
            }
            let Some(eq) = logical.find('=') else {
                return Err(err(lineno, "expected key = value"));
            };
            // Multi-line arrays: join until brackets balance.
            while bracket_balance(&logical[eq + 1..]) > 0 && i < lines.len() {
                logical.push(' ');
                logical.push_str(strip_comment(lines[i]).trim());
                i += 1;
            }
            let key = logical[..eq].trim().to_owned();
            if !valid_key(&key) {
                return Err(err(lineno, format!("invalid key {key:?}")));
            }
            let (value, rest) = parse_value(&logical[eq + 1..], lineno)?;
            if !rest.trim().is_empty() {
                return Err(err(
                    lineno,
                    format!("trailing characters {:?}", rest.trim()),
                ));
            }
            let table = match &target {
                Target::Table(n) => doc.tables.get_mut(n),
                Target::ArrayItem(n) => doc.table_arrays.get_mut(n).and_then(|v| v.last_mut()),
            }
            .ok_or_else(|| err(lineno, "no current table"))?;
            if table.insert(key.clone(), value).is_some() {
                return Err(err(lineno, format!("duplicate key {key:?}")));
            }
        }
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_supported_subset() {
        let doc = TomlDoc::parse(
            r#"
# comment
bundle_version = "0.1.0" # trailing
[server]
listen = "10.0.0.2:8443"
enabled = true
max = 1_000
neg = -5
lit = 'C:\path#x'
esc = "a\"b\\c\n\t\r"
list = ["a", "b,c", 'd']
multi = [
  "x", # one
  "y",
]
empty = []
[[network]]
name = "LAN"
[[network]]
name = "IOT"
"#,
        )
        .expect("parse");
        assert_eq!(
            doc.tables[""]["bundle_version"],
            TomlValue::Str("0.1.0".into())
        );
        let s = &doc.tables["server"];
        assert_eq!(s["enabled"], TomlValue::Bool(true));
        assert_eq!(s["max"], TomlValue::Int(1000));
        assert_eq!(s["neg"], TomlValue::Int(-5));
        assert_eq!(s["lit"], TomlValue::Str("C:\\path#x".into()));
        assert_eq!(s["esc"], TomlValue::Str("a\"b\\c\n\t\r".into()));
        assert_eq!(
            s["list"],
            TomlValue::Array(vec![
                TomlValue::Str("a".into()),
                TomlValue::Str("b,c".into()),
                TomlValue::Str("d".into())
            ])
        );
        assert_eq!(
            s["multi"],
            TomlValue::Array(vec![TomlValue::Str("x".into()), TomlValue::Str("y".into())])
        );
        assert_eq!(s["empty"], TomlValue::Array(vec![]));
        assert_eq!(doc.table_arrays["network"].len(), 2);
        assert_eq!(
            doc.table_arrays["network"][1]["name"],
            TomlValue::Str("IOT".into())
        );
    }

    #[test]
    fn rejects_errors_with_line_numbers() {
        for (bad, line) in [
            ("x", 1),
            ("\n[a b]", 2),
            ("[[a b]]", 1),
            ("[a]\n[a]", 2),
            ("k = \"open", 1),
            ("k = 'open", 1),
            ("k = 1.5", 1),
            ("k = [1 2]", 1),
            ("k = 1 2", 1),
            ("k = 1\nk = 2", 2),
            ("bad key = 1", 1),
            ("k = \"\\q\"", 1),
        ] {
            let e = TomlDoc::parse(bad).expect_err(bad);
            assert_eq!(e.line, line, "{bad}: {e}");
        }
    }
}
