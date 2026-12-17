//! Requirements: GUI-002, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4231fc1b-1aeb-4954-b593-3180edba54c9
//!
//! Incremental parser for the controller's Server-Sent Events stream
//! (`/api/v1/events/stream`), following the WHATWG event-stream
//! interpretation rules: lines end in CR, LF or CRLF (also split across
//! chunks), `:` starts a comment, `event`/`data`/`id`/`retry` fields, one
//! optional space after the colon, a blank line dispatches, the last event
//! ID persists across messages, and a leading BOM is ignored. Lines are
//! bounded so a misbehaving peer cannot exhaust memory.

/// Longest accepted line or message (bytes).
pub const MAX_LINE: usize = 4 * 1024 * 1024;

/// One dispatched message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseMessage {
    /// Event name (`message` when the stream gave none).
    pub event: String,
    /// Data lines joined with `\n`.
    pub data: String,
    /// Last event ID at dispatch time, if any.
    pub id: Option<String>,
}

/// The stream broke the size bound.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("event stream line or message longer than {MAX_LINE} bytes")]
pub struct SseOverflow;

/// Incremental event-stream parser.
#[derive(Debug, Default)]
pub struct SseParser {
    line: Vec<u8>,
    pending_cr: bool,
    started: bool,
    event: String,
    data: String,
    has_data: bool,
    pending_id: Option<String>,
    last_id: Option<String>,
    retry_ms: Option<u64>,
}

impl SseParser {
    /// A parser for a new connection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resume from the previous connection's last complete event.
    pub(crate) fn resume(last_id: Option<String>) -> Self {
        Self {
            last_id,
            ..Self::default()
        }
    }

    /// The last complete event ID (sent as `Last-Event-ID` on reconnect).
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_id.as_deref()
    }

    /// Reconnection delay requested by the server (`retry:`), in ms.
    pub fn retry_ms(&self) -> Option<u64> {
        self.retry_ms
    }

    /// Feeds bytes; returns the messages completed by them.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<SseMessage>, SseOverflow> {
        let mut out = Vec::new();
        for &b in chunk {
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            match b {
                b'\r' => {
                    self.pending_cr = true;
                    self.end_line(&mut out)?;
                }
                b'\n' => self.end_line(&mut out)?,
                _ => {
                    if self.line.len() >= MAX_LINE {
                        return Err(SseOverflow);
                    }
                    self.line.push(b);
                }
            }
        }
        Ok(out)
    }

    fn end_line(&mut self, out: &mut Vec<SseMessage>) -> Result<(), SseOverflow> {
        let raw = std::mem::take(&mut self.line);
        let mut line = String::from_utf8_lossy(&raw).into_owned();
        if !self.started {
            self.started = true;
            if let Some(rest) = line.strip_prefix('\u{feff}') {
                line = rest.to_owned();
            }
        }
        if line.is_empty() {
            self.dispatch(out);
            return Ok(());
        }
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line.as_str(), ""),
        };
        match field {
            "event" => value.clone_into(&mut self.event),
            "data" => {
                if self.data.len() + value.len() + 1 > MAX_LINE {
                    return Err(SseOverflow);
                }
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            "id" => {
                if !value.contains('\0') {
                    self.pending_id = Some(value.to_owned());
                }
            }
            "retry" if !value.is_empty() && value.bytes().all(|c| c.is_ascii_digit()) => {
                self.retry_ms = value.parse().ok();
            }
            _ => {}
        }
        Ok(())
    }

    fn dispatch(&mut self, out: &mut Vec<SseMessage>) {
        // A disconnect between the id line and the blank line must not
        // advance the cursor past an undelivered event.
        if let Some(id) = self.pending_id.take() {
            self.last_id = (!id.is_empty()).then_some(id);
        }
        let event = std::mem::take(&mut self.event);
        if !self.has_data {
            return;
        }
        self.has_data = false;
        out.push(SseMessage {
            event: if event.is_empty() {
                "message".to_owned()
            } else {
                event
            },
            data: std::mem::take(&mut self.data),
            id: self.last_id.clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(event: &str, data: &str, id: Option<&str>) -> SseMessage {
        SseMessage {
            event: event.into(),
            data: data.into(),
            id: id.map(Into::into),
        }
    }

    #[test]
    fn parses_named_events_with_ids() {
        let mut p = SseParser::new();
        let out = p
            .feed(b"event: state\nid: 7\ndata: {\"type\":\"state\"}\n\nevent: alarm\ndata: {}\n\n")
            .unwrap();
        assert_eq!(
            out,
            vec![
                msg("state", "{\"type\":\"state\"}", Some("7")),
                msg("alarm", "{}", Some("7"))
            ]
        );
        assert_eq!(p.last_event_id(), Some("7"));
    }

    #[test]
    fn joins_data_lines_and_defaults_the_event_name() {
        let mut p = SseParser::new();
        let out = p.feed(b"data: a\ndata:b\ndata\n\n").unwrap();
        assert_eq!(out, vec![msg("message", "a\nb\n", None)]);
    }

    #[test]
    fn handles_all_line_endings_across_chunks() {
        let mut p = SseParser::new();
        let mut out = p.feed(b"event: x\r").unwrap();
        out.extend(p.feed(b"\ndata: 1\r\r").unwrap());
        out.extend(p.feed(b"data: 2\r\n").unwrap());
        out.extend(p.feed(b"\r\n").unwrap());
        assert_eq!(out, vec![msg("x", "1", None), msg("message", "2", None)]);
        // A message split byte by byte.
        let mut q = SseParser::new();
        let mut got = Vec::new();
        for b in b"id: 9\nevent: metric\ndata: {\"v\":1}\n\n" {
            got.extend(q.feed(&[*b]).unwrap());
        }
        assert_eq!(got, vec![msg("metric", "{\"v\":1}", Some("9"))]);
    }

    #[test]
    fn ignores_comments_unknown_fields_and_empty_blocks() {
        let mut p = SseParser::new();
        let out = p
            .feed(b": keepalive\n\nevent: x\n\nfoo: bar\ndata: y\n\n")
            .unwrap();
        // The `event: x` block without data dispatches nothing and resets the name.
        assert_eq!(out, vec![msg("message", "y", None)]);
    }

    #[test]
    fn strips_a_leading_bom_once() {
        let mut p = SseParser::new();
        let out = p
            .feed("\u{feff}data: a\n\n\u{feff}data: b\n\n".as_bytes())
            .unwrap();
        assert_eq!(out.len(), 1, "the second BOM makes an unknown field");
        assert_eq!(out[0].data, "a");
    }

    #[test]
    fn id_and_retry_rules() {
        let mut p = SseParser::new();
        p.feed(b"id: 5\nretry: 2500\n\n").unwrap();
        assert_eq!(p.last_event_id(), Some("5"));
        assert_eq!(p.retry_ms(), Some(2500));
        p.feed(b"id: a\0b\nretry: soon\nretry:\n\n").unwrap();
        assert_eq!(p.last_event_id(), Some("5"), "ids with NUL are ignored");
        assert_eq!(p.retry_ms(), Some(2500), "non-numeric retry is ignored");
        let out = p.feed(b"id\ndata: z\n\n").unwrap();
        assert_eq!(
            out,
            vec![msg("message", "z", None)],
            "an empty id resets it"
        );
    }

    #[test]
    fn bounds_lines_and_messages() {
        let mut p = SseParser::new();
        let long = vec![b'a'; MAX_LINE + 1];
        assert_eq!(p.feed(&long), Err(SseOverflow));
        let mut q = SseParser::new();
        let half = format!("data: {}\n", "b".repeat(MAX_LINE / 2 + 1));
        q.feed(half.as_bytes()).unwrap();
        assert_eq!(q.feed(half.as_bytes()), Err(SseOverflow));
        assert!(SseOverflow.to_string().contains("longer than"));
    }

    #[test]
    fn invalid_utf8_is_replaced() {
        let mut p = SseParser::new();
        let out = p.feed(b"data: \xff\n\n").unwrap();
        assert_eq!(out[0].data, "\u{fffd}");
    }
}
