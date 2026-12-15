//! Requirements: VM-005, LOG-003, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425ebf1d-3260-4f7e-8522-32c4b8c9534c
//! Serial console tail for diagnostics (design 10.3: "console tail").
//!
//! [`ConsoleTail`] is a bounded line buffer fed with raw console bytes. It
//! strips ANSI escape sequences and control characters and redacts values
//! that follow credential-like keywords, so secrets typed or printed on the
//! console never reach the GUI or logs. The socket reader lives in
//! [`crate::sys::console`].

use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::VecDeque;
use vop_contracts::api;

/// Default number of lines kept.
pub const DEFAULT_TAIL_LINES: usize = 500;
/// Longest line kept (longer lines are cut).
pub const MAX_LINE_CHARS: usize = 1024;

static ANSI_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])").ok()
});
static SECRET_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r"(?i)\b(password|passwd|passphrase|secret|token|api[_-]?key|psk)(\s*[:=]\s*)(\S+)")
        .ok()
});

/// Removes escape sequences and control characters, and redacts secrets.
pub fn sanitize_line(raw: &str) -> String {
    let no_ansi = match ANSI_RE.as_ref() {
        Some(re) => re.replace_all(raw, "").into_owned(),
        None => raw.to_owned(),
    };
    let printable: String = no_ansi
        .chars()
        .filter(|c| *c == '\t' || !c.is_control())
        .take(MAX_LINE_CHARS)
        .collect();
    match SECRET_RE.as_ref() {
        Some(re) => re.replace_all(&printable, "$1$2[redacted]").into_owned(),
        None => printable,
    }
}

/// Bounded console tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleTail {
    max_lines: usize,
    lines: VecDeque<String>,
    partial: Vec<u8>,
    truncated: bool,
}

impl Default for ConsoleTail {
    fn default() -> Self {
        Self::new(DEFAULT_TAIL_LINES)
    }
}

impl ConsoleTail {
    /// Buffer keeping at most `max_lines` lines (at least 1).
    pub fn new(max_lines: usize) -> Self {
        ConsoleTail {
            max_lines: max_lines.max(1),
            lines: VecDeque::new(),
            partial: Vec::new(),
            truncated: false,
        }
    }

    fn push_line(&mut self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        let line = sanitize_line(text.trim_end_matches('\r'));
        self.lines.push_back(line);
        while self.lines.len() > self.max_lines {
            self.lines.pop_front();
            self.truncated = true;
        }
    }

    /// Feeds raw console output.
    pub fn push_bytes(&mut self, data: &[u8]) {
        for &b in data {
            if b == b'\n' {
                let line = std::mem::take(&mut self.partial);
                self.push_line(&line);
            } else if self.partial.len() < MAX_LINE_CHARS * 4 {
                self.partial.push(b);
            }
        }
    }

    /// Lines so far (plus the unterminated last line, if any).
    pub fn lines(&self) -> Vec<String> {
        let mut v: Vec<String> = self.lines.iter().cloned().collect();
        if !self.partial.is_empty() {
            v.push(sanitize_line(
                String::from_utf8_lossy(&self.partial).trim_end_matches('\r'),
            ));
        }
        v
    }

    /// API snapshot (`GET /vm/console-tail`).
    pub fn snapshot(&self) -> api::ConsoleTail {
        api::ConsoleTail {
            lines: self.lines(),
            truncated: self.truncated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes() {
        assert_eq!(sanitize_line("\x1b[1;32mOK\x1b[0m done"), "OK done");
        assert_eq!(sanitize_line("a\x07b\tc"), "ab\tc");
        assert_eq!(
            sanitize_line("root password: hunter2 x"),
            "root password: [redacted] x"
        );
        assert_eq!(sanitize_line("API_KEY=abc123"), "API_KEY=[redacted]");
        assert_eq!(sanitize_line("Password:"), "Password:");
        assert_eq!(sanitize_line(&"x".repeat(5000)).len(), MAX_LINE_CHARS);
        assert_eq!(sanitize_line("\x1b]0;title\x07text"), "text");
    }

    #[test]
    fn bounded_tail() {
        let mut t = ConsoleTail::new(2);
        t.push_bytes(b"one\r\ntwo\nthree\npart");
        assert_eq!(t.lines(), vec!["two", "three", "part"]);
        let s = t.snapshot();
        assert!(s.truncated);
        assert_eq!(s.lines.len(), 3);
        t.push_bytes(b"ial\n");
        assert_eq!(t.lines(), vec!["three", "partial"]);
        let mut big = ConsoleTail::default();
        big.push_bytes(&vec![b'a'; MAX_LINE_CHARS * 5]);
        big.push_bytes(b"\n");
        assert_eq!(big.lines()[0].len(), MAX_LINE_CHARS);
        assert!(!big.snapshot().truncated);
        assert_eq!(ConsoleTail::new(0).max_lines, 1);
    }
}
