//! Requirements: SEC-003, AV-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f458ee-63b4-451a-bc44-ea98f8400e3f
//!
//! Chunked transfer coding of ICAP encapsulated bodies (RFC 3507 4.4.2):
//! an incremental, push-based decoder that understands chunk extensions
//! (including the ICAP `ieof` extension of a zero-size preview chunk),
//! enforces line and size limits, and never buffers chunk data; plus the
//! matching encoder.

/// Maximum length of a chunk-size line or trailer line.
pub const MAX_LINE: usize = 4096;
/// Maximum total trailer bytes.
pub const MAX_TRAILER: usize = 16 * 1024;

/// Decoding errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    /// Chunk-size line is not valid.
    #[error("invalid chunk size line")]
    SizeLine,
    /// Chunk size overflows.
    #[error("chunk size too large")]
    TooLarge,
    /// Line longer than [`MAX_LINE`] or trailer longer than [`MAX_TRAILER`].
    #[error("chunk line too long")]
    LineTooLong,
    /// Data not followed by CRLF.
    #[error("missing CRLF after chunk data")]
    MissingCrlf,
    /// Input after the final chunk.
    #[error("data after final chunk")]
    AfterEnd,
}

/// Parsed chunk-size line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    /// Chunk size.
    pub size: u64,
    /// `ieof` extension present.
    pub ieof: bool,
}

/// Parses `size *( ";" ext-name [ "=" ext-val ] )` (without CRLF).
pub fn parse_chunk_size_line(line: &[u8]) -> Result<ChunkHeader, ChunkError> {
    let text = std::str::from_utf8(line).map_err(|_| ChunkError::SizeLine)?;
    let mut parts = text.split(';');
    let size_txt = parts.next().unwrap_or("").trim_end_matches([' ', '\t']);
    if size_txt.is_empty() || !size_txt.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ChunkError::SizeLine);
    }
    let size_txt = size_txt.trim_start_matches('0');
    if size_txt.len() > 15 {
        return Err(ChunkError::TooLarge);
    }
    let size = if size_txt.is_empty() {
        0
    } else {
        u64::from_str_radix(size_txt, 16).map_err(|_| ChunkError::SizeLine)?
    };
    let mut ieof = false;
    for ext in parts {
        let ext = ext.trim_matches([' ', '\t']);
        let name = ext.split('=').next().unwrap_or("").trim();
        if name.is_empty() || !name.bytes().all(super::headers::is_tchar) {
            return Err(ChunkError::SizeLine);
        }
        if name.eq_ignore_ascii_case("ieof") {
            ieof = true;
        }
    }
    Ok(ChunkHeader { size, ieof })
}

/// Event produced by [`ChunkDecoder::feed`].
#[derive(Debug, PartialEq, Eq)]
pub enum ChunkEvent<'a> {
    /// Control bytes consumed; nothing to report.
    None,
    /// A piece of chunk data (borrowed from the input).
    Data(&'a [u8]),
    /// The final chunk and trailer were read.
    End {
        /// `ieof` was present on the final chunk.
        ieof: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Size,
    Data(u64),
    DataCrlf,
    Trailer { ieof: bool },
    Done,
}

/// Incremental chunked decoder.
#[derive(Debug, Clone)]
pub struct ChunkDecoder {
    state: State,
    line: Vec<u8>,
    trailer_bytes: usize,
    max_piece: usize,
}

impl Default for ChunkDecoder {
    fn default() -> Self {
        Self::new(64 * 1024)
    }
}

impl ChunkDecoder {
    /// New decoder returning data pieces of at most `max_piece` bytes.
    pub fn new(max_piece: usize) -> Self {
        ChunkDecoder {
            state: State::Size,
            line: Vec::new(),
            trailer_bytes: 0,
            max_piece: max_piece.max(1),
        }
    }

    /// Resets for a new body (e.g. after a preview).
    pub fn reset(&mut self) {
        self.state = State::Size;
        self.line.clear();
        self.trailer_bytes = 0;
    }

    /// True once the final chunk was decoded.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Takes one line from `buf` into the internal buffer. Returns the
    /// number of bytes consumed and the complete line when available.
    fn take_line(&mut self, buf: &[u8]) -> Result<(usize, Option<Vec<u8>>), ChunkError> {
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => {
                if self.line.len() + i > MAX_LINE {
                    return Err(ChunkError::LineTooLong);
                }
                self.line.extend_from_slice(&buf[..i]);
                let mut line = std::mem::take(&mut self.line);
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                Ok((i + 1, Some(line)))
            }
            None => {
                if self.line.len() + buf.len() > MAX_LINE {
                    return Err(ChunkError::LineTooLong);
                }
                self.line.extend_from_slice(buf);
                Ok((buf.len(), None))
            }
        }
    }

    /// Feeds input; returns `(consumed, event)`. Consumes at least one byte
    /// when `buf` is non-empty and the body is not finished.
    pub fn feed<'a>(&mut self, buf: &'a [u8]) -> Result<(usize, ChunkEvent<'a>), ChunkError> {
        if buf.is_empty() {
            return Ok((0, ChunkEvent::None));
        }
        match self.state {
            State::Size => {
                let (n, line) = self.take_line(buf)?;
                if let Some(line) = line {
                    let h = parse_chunk_size_line(&line)?;
                    self.state = if h.size == 0 {
                        State::Trailer { ieof: h.ieof }
                    } else {
                        State::Data(h.size)
                    };
                }
                Ok((n, ChunkEvent::None))
            }
            State::Data(rem) => {
                let n = usize::try_from(rem)
                    .unwrap_or(usize::MAX)
                    .min(buf.len())
                    .min(self.max_piece);
                let left = rem - n as u64;
                self.state = if left == 0 {
                    State::DataCrlf
                } else {
                    State::Data(left)
                };
                Ok((n, ChunkEvent::Data(&buf[..n])))
            }
            State::DataCrlf => {
                let (n, line) = self.take_line(buf)?;
                if let Some(line) = line {
                    if !line.is_empty() {
                        return Err(ChunkError::MissingCrlf);
                    }
                    self.state = State::Size;
                } else if !self.line.iter().all(|b| *b == b'\r') || self.line.len() > 1 {
                    return Err(ChunkError::MissingCrlf);
                }
                Ok((n, ChunkEvent::None))
            }
            State::Trailer { ieof } => {
                let (n, line) = self.take_line(buf)?;
                self.trailer_bytes += n;
                if self.trailer_bytes > MAX_TRAILER {
                    return Err(ChunkError::LineTooLong);
                }
                match line {
                    Some(l) if l.is_empty() => {
                        self.state = State::Done;
                        Ok((n, ChunkEvent::End { ieof }))
                    }
                    _ => Ok((n, ChunkEvent::None)),
                }
            }
            State::Done => Err(ChunkError::AfterEnd),
        }
    }
}

/// Final (zero) chunk.
pub const LAST_CHUNK: &[u8] = b"0\r\n\r\n";
/// Final chunk with the ICAP `ieof` extension.
pub const LAST_CHUNK_IEOF: &[u8] = b"0; ieof\r\n\r\n";

/// Encodes one chunk (`data` must be non-empty to avoid ending the body).
pub fn encode_chunk(data: &[u8], out: &mut Vec<u8>) {
    if data.is_empty() {
        return;
    }
    out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

/// Encodes a whole body as chunks of at most `piece` bytes plus the final chunk.
pub fn encode_body(data: &[u8], piece: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    for c in data.chunks(piece.max(1)) {
        encode_chunk(c, &mut out);
    }
    out.extend_from_slice(LAST_CHUNK);
    out
}

/// Decodes a complete chunked body held in memory (tests and tools).
/// Returns the data, the `ieof` flag and the number of input bytes used.
pub fn decode_all(input: &[u8], max_piece: usize) -> Result<(Vec<u8>, bool, usize), ChunkError> {
    let mut d = ChunkDecoder::new(max_piece);
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < input.len() {
        let (n, ev) = d.feed(&input[pos..])?;
        pos += n;
        match ev {
            ChunkEvent::Data(x) => out.extend_from_slice(x),
            ChunkEvent::End { ieof } => return Ok((out, ieof, pos)),
            ChunkEvent::None => {}
        }
    }
    Err(ChunkError::MissingCrlf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn size_lines() {
        assert_eq!(
            parse_chunk_size_line(b"1A"),
            Ok(ChunkHeader {
                size: 26,
                ieof: false
            })
        );
        assert_eq!(
            parse_chunk_size_line(b"0; ieof"),
            Ok(ChunkHeader {
                size: 0,
                ieof: true
            })
        );
        assert_eq!(
            parse_chunk_size_line(b"10 ;name=\"v\";x"),
            Ok(ChunkHeader {
                size: 16,
                ieof: false
            })
        );
        assert_eq!(
            parse_chunk_size_line(b"0000000000000000000001"),
            Ok(ChunkHeader {
                size: 1,
                ieof: false
            })
        );
        assert_eq!(parse_chunk_size_line(b""), Err(ChunkError::SizeLine));
        assert_eq!(parse_chunk_size_line(b"zz"), Err(ChunkError::SizeLine));
        assert_eq!(parse_chunk_size_line(b"1;"), Err(ChunkError::SizeLine));
        assert_eq!(parse_chunk_size_line(b"1;a b"), Err(ChunkError::SizeLine));
        assert_eq!(parse_chunk_size_line(b"\xff"), Err(ChunkError::SizeLine));
        assert_eq!(
            parse_chunk_size_line(b"1000000000000000"),
            Err(ChunkError::TooLarge)
        );
    }

    #[test]
    fn decodes_bodies_with_extensions_and_trailers() {
        let input = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0; ieof\r\nX-T: 1\r\n\r\nNEXT";
        let (data, ieof, used) = decode_all(input, 2).unwrap();
        assert_eq!(data, b"hello world");
        assert!(ieof);
        assert_eq!(&input[used..], b"NEXT");
        let (d, ieof, _) = decode_all(b"3\nabc\n0\n\n", 100).unwrap();
        assert_eq!(d, b"abc");
        assert!(!ieof);
    }

    #[test]
    fn byte_by_byte_feeding() {
        let input = encode_body(b"the quick brown fox", 4);
        let mut d = ChunkDecoder::new(3);
        let mut out = Vec::new();
        let mut ended = false;
        for i in 0..input.len() {
            let (n, ev) = d.feed(&input[i..=i]).unwrap();
            assert_eq!(n, 1);
            match ev {
                ChunkEvent::Data(x) => out.extend_from_slice(x),
                ChunkEvent::End { .. } => ended = true,
                ChunkEvent::None => {}
            }
        }
        assert!(ended && d.is_done());
        assert_eq!(out, b"the quick brown fox");
        assert_eq!(d.feed(b"x"), Err(ChunkError::AfterEnd));
        assert_eq!(d.feed(b""), Ok((0, ChunkEvent::None)));
        d.reset();
        assert!(!d.is_done());
        assert_eq!(ChunkDecoder::default().max_piece, 64 * 1024);
    }

    #[test]
    fn errors() {
        assert_eq!(
            decode_all(b"3\r\nabcX\r\n", 10),
            Err(ChunkError::MissingCrlf)
        );
        assert_eq!(decode_all(b"3\r\nabc", 10), Err(ChunkError::MissingCrlf));
        let mut d = ChunkDecoder::new(10);
        assert!(d.feed(b"3\r\n").is_ok());
        assert!(d.feed(b"abc").is_ok());
        assert!(d.feed(b"\r").is_ok());
        assert_eq!(d.feed(b"\r"), Err(ChunkError::MissingCrlf));
        let long = vec![b'1'; MAX_LINE + 1];
        assert_eq!(
            ChunkDecoder::new(1).feed(&long),
            Err(ChunkError::LineTooLong)
        );
        let mut d = ChunkDecoder::new(1);
        let mut l = vec![b'1'; MAX_LINE + 1];
        l.push(b'\n');
        assert!(d.feed(&l[..10]).is_ok());
        assert_eq!(d.feed(&l[10..]), Err(ChunkError::LineTooLong));
        let mut trailer = b"0\r\n".to_vec();
        for _ in 0..(MAX_TRAILER / 10 + 2) {
            trailer.extend_from_slice(b"X-Abc: 1\r\n");
        }
        assert_eq!(decode_all(&trailer, 10), Err(ChunkError::LineTooLong));
        let mut empty = Vec::new();
        encode_chunk(b"", &mut empty);
        assert!(empty.is_empty());
    }

    proptest! {
        #[test]
        fn round_trip(data in proptest::collection::vec(any::<u8>(), 0..2048), piece in 1usize..300, max in 1usize..500) {
            let enc = encode_body(&data, piece);
            let (dec, ieof, used) = decode_all(&enc, max).unwrap();
            prop_assert_eq!(dec, data);
            prop_assert!(!ieof);
            prop_assert_eq!(used, enc.len());
        }

        #[test]
        fn decoder_never_panics(input in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode_all(&input, 7);
        }

        #[test]
        fn size_line_never_panics(input in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = parse_chunk_size_line(&input);
        }
    }
}
