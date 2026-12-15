//! Requirements: PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4230559d-ba2b-4f38-adae-da9ef97aee2d
//!
//! A strict parser for the TOML subset used by `icapd.toml` (the crate's
//! dependency set has no TOML library): `[table]` headers (one level),
//! `key = value` with basic strings (`"..."` with `\" \\ \n \t \r \uXXXX`
//! escapes), literal strings (`'...'`), integers (decimal, `_` separators,
//! sign), booleans and single-line arrays of those. Comments start with
//! `#` outside strings. The result is a `serde_json::Value` object so the
//! typed configuration is deserialized with serde.

use serde_json::{Map, Value};

/// Parse error with 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {msg}")]
pub struct TomlError {
    /// Line number.
    pub line: usize,
    /// Message.
    pub msg: String,
}

fn err(line: usize, msg: impl Into<String>) -> TomlError {
    TomlError {
        line,
        msg: msg.into(),
    }
}

fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses a document.
pub fn parse(text: &str) -> Result<Value, TomlError> {
    let mut root = Map::new();
    let mut table: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let (name, tail) = rest
                .split_once(']')
                .ok_or_else(|| err(n, "unterminated table header"))?;
            let tail = tail.trim();
            if !(tail.is_empty() || tail.starts_with('#')) {
                return Err(err(n, "text after table header"));
            }
            let name = name.trim();
            if !valid_key(name) {
                return Err(err(n, "invalid table name"));
            }
            if root.contains_key(name) {
                return Err(err(n, format!("duplicate table {name}")));
            }
            root.insert(name.to_owned(), Value::Object(Map::new()));
            table = Some(name.to_owned());
            continue;
        }
        let (key, rest) = line
            .split_once('=')
            .ok_or_else(|| err(n, "expected key = value"))?;
        let key = key.trim();
        if !valid_key(key) {
            return Err(err(n, "invalid key"));
        }
        let mut p = Parser {
            s: rest.trim().as_bytes(),
            pos: 0,
            line: n,
        };
        let value = p.value()?;
        p.skip_ws();
        if p.pos < p.s.len() && p.s[p.pos] != b'#' {
            return Err(err(n, "unexpected text after value"));
        }
        let target = match &table {
            Some(t) => match root.get_mut(t) {
                Some(Value::Object(m)) => m,
                _ => return Err(err(n, "internal table error")),
            },
            None => &mut root,
        };
        if target.contains_key(key) {
            return Err(err(n, format!("duplicate key {key}")));
        }
        target.insert(key.to_owned(), value);
    }
    Ok(Value::Object(root))
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    line: usize,
}

impl Parser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.s.len() && (self.s[self.pos] == b' ' || self.s[self.pos] == b'\t') {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Result<Value, TomlError> {
        self.skip_ws();
        match self.s.get(self.pos) {
            Some(b'"') => self.basic_string().map(Value::String),
            Some(b'\'') => self.literal_string().map(Value::String),
            Some(b'[') => self.array(),
            Some(b't') if self.s[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Value::Bool(true))
            }
            Some(b'f') if self.s[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Value::Bool(false))
            }
            Some(c) if c.is_ascii_digit() || *c == b'-' || *c == b'+' => self.integer(),
            _ => Err(err(self.line, "unsupported or missing value")),
        }
    }

    fn integer(&mut self) -> Result<Value, TomlError> {
        let start = self.pos;
        while self.pos < self.s.len()
            && (self.s[self.pos].is_ascii_alphanumeric() || b"_+-.".contains(&self.s[self.pos]))
        {
            self.pos += 1;
        }
        let txt = std::str::from_utf8(&self.s[start..self.pos])
            .map_err(|_| err(self.line, "invalid integer"))?;
        if txt.contains("__") || txt.ends_with('_') || txt.starts_with('_') {
            return Err(err(self.line, "invalid integer"));
        }
        let clean: String = txt.chars().filter(|c| *c != '_').collect();
        let digits = clean.trim_start_matches(['+', '-']);
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || (digits.len() > 1 && digits.starts_with('0'))
        {
            return Err(err(self.line, "invalid integer"));
        }
        if clean.starts_with('-') {
            clean
                .parse::<i64>()
                .map(Value::from)
                .map_err(|_| err(self.line, "integer out of range"))
        } else {
            digits
                .parse::<u64>()
                .map(Value::from)
                .map_err(|_| err(self.line, "integer out of range"))
        }
    }

    fn basic_string(&mut self) -> Result<String, TomlError> {
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            let c = *self
                .s
                .get(self.pos)
                .ok_or_else(|| err(self.line, "unterminated string"))?;
            self.pos += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self
                        .s
                        .get(self.pos)
                        .ok_or_else(|| err(self.line, "bad escape"))?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'u' => {
                            let hex = self
                                .s
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| err(self.line, "bad \\u escape"))?;
                            let hex = std::str::from_utf8(hex)
                                .map_err(|_| err(self.line, "bad \\u escape"))?;
                            let cp = u32::from_str_radix(hex, 16)
                                .map_err(|_| err(self.line, "bad \\u escape"))?;
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| err(self.line, "bad \\u escape"))?;
                            self.pos += 4;
                            let mut b = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                        }
                        _ => return Err(err(self.line, "bad escape")),
                    }
                }
                c if c < 0x20 && c != b'\t' => {
                    return Err(err(self.line, "control character in string"));
                }
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| err(self.line, "invalid UTF-8"))
    }

    fn literal_string(&mut self) -> Result<String, TomlError> {
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.s.len() && self.s[self.pos] != b'\'' {
            self.pos += 1;
        }
        if self.pos >= self.s.len() {
            return Err(err(self.line, "unterminated string"));
        }
        let v = std::str::from_utf8(&self.s[start..self.pos])
            .map_err(|_| err(self.line, "invalid UTF-8"))?
            .to_owned();
        self.pos += 1;
        Ok(v)
    }

    fn array(&mut self) -> Result<Value, TomlError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            match self.s.get(self.pos) {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                None => return Err(err(self.line, "unterminated array")),
                _ => {}
            }
            items.push(self.value()?);
            self.skip_ws();
            match self.s.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {}
                _ => return Err(err(self.line, "expected , or ]")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn parses_the_subset() {
        let v = parse(
            "# c\nlisten = \"127.0.0.1:1345\" # trailing\nn = 1_000\nneg = -5\nb = true\nf = false\n\n[paths]\nq = '/var/db/q'\nesc = \"a\\\"b\\\\c\\n\\t\\r\\u00e9\"\narr = [\"a\", 1, true, []]\n[empty] # ok\n",
        )
        .unwrap();
        assert_eq!(
            v,
            json!({"listen":"127.0.0.1:1345","n":1000,"neg":-5,"b":true,"f":false,
                   "paths":{"q":"/var/db/q","esc":"a\"b\\c\n\t\r\u{e9}","arr":["a",1,true,[]]},"empty":{}})
        );
    }

    #[test]
    fn rejects_invalid_documents() {
        for (doc, line) in [
            ("[a", 1),
            ("[a] x", 1),
            ("[a b]", 1),
            ("[a]\n[a]", 2),
            ("novalue", 1),
            ("k k = 1", 1),
            ("k = 1\nk = 2", 2),
            ("k = 1 x", 1),
            ("k = nope", 1),
            ("k = 01", 1),
            ("k = 1__0", 1),
            ("k = _1", 1),
            ("k = 1_", 1),
            ("k = 1.5", 1),
            ("k = 99999999999999999999", 1),
            ("k = -99999999999999999999", 1),
            ("k = -", 1),
            ("k = \"abc", 1),
            ("k = \"\\q\"", 1),
            ("k = \"\\", 1),
            ("k = \"\\u12\"", 1),
            ("k = \"\\uzzzz\"", 1),
            ("k = \"\\ud800\"", 1),
            ("k = \"a\u{1}b\"", 1),
            ("k = 'abc", 1),
            ("k = [1, 2", 1),
            ("k = [1 2]", 1),
            ("k =", 1),
        ] {
            let e = parse(doc).unwrap_err();
            assert_eq!(e.line, line, "{doc}: {e}");
        }
    }

    proptest! {
        #[test]
        fn never_panics(doc in "[\\[\\]a-z0-9=\"' _#,\n\\\\-]{0,120}") {
            let _ = parse(&doc);
        }

        #[test]
        fn strings_round_trip(s in "[a-zA-Z0-9 /._:-]{0,40}") {
            let v = parse(&format!("k = \"{s}\"")).unwrap();
            prop_assert_eq!(v, json!({"k": s}));
        }
    }
}
