//! Requirements: LOG-001, LOG-003, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42218936-54e5-4d80-9542-8bef727f76dd
//!
//! Line tailer with `(inode, offset)` checkpoints (design 11.5, 19).
//!
//! * Each complete line becomes a [`StreamRecord`] whose `offset` is the
//!   byte offset just after its newline, so a checkpoint names exactly the
//!   lines already delivered and a resume never repeats or skips one.
//! * A partial last line is held until its newline arrives.
//! * Rotation (the path now names a different inode) drains the old file
//!   through the still-open handle, then emits a `Rotated` record and
//!   continues at offset 0 of the new file.
//! * Truncation (same inode, size below the offset) emits `Truncated` and
//!   restarts at offset 0.
//! * Resume: a checkpoint for the current inode continues at its offset; a
//!   checkpoint for another inode (the file was rotated meanwhile) starts
//!   the current file from 0 after a `Rotated` record.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use vop_contracts::guest::{StreamKind, StreamPosition, StreamRecord, StreamSource};

/// Longest line delivered; longer lines are cut and the rest skipped.
pub const MAX_LINE: usize = 1024 * 1024;
/// Bytes read per poll.
pub const READ_CHUNK: usize = 256 * 1024;

/// Tails one file.
#[derive(Debug)]
pub struct FileTailer {
    source: StreamSource,
    path: PathBuf,
    file: Option<File>,
    inode: u64,
    /// Offset of the next unread byte.
    read_offset: u64,
    /// Bytes of an incomplete line.
    partial: Vec<u8>,
    /// Discard bytes until the next newline (after an over-long line).
    skipping: bool,
    resume: Option<StreamPosition>,
}

fn record(
    source: StreamSource,
    inode: u64,
    offset: u64,
    kind: StreamKind,
    payload: String,
) -> StreamRecord {
    StreamRecord {
        source,
        inode,
        offset,
        kind,
        payload,
    }
}

/// The first [`MAX_LINE`] bytes of an over-long line plus a marker.
fn truncated(bytes: &[u8]) -> String {
    let mut line = String::from_utf8_lossy(&bytes[..MAX_LINE.min(bytes.len())]).into_owned();
    line.push_str("…[truncated]");
    line
}

impl FileTailer {
    /// Creates a tailer, optionally resuming from a checkpoint position.
    pub fn new(source: StreamSource, path: &Path, resume: Option<StreamPosition>) -> FileTailer {
        FileTailer {
            source,
            path: path.to_path_buf(),
            file: None,
            inode: 0,
            read_offset: 0,
            partial: Vec::new(),
            skipping: false,
            resume,
        }
    }

    /// Source.
    pub fn source(&self) -> StreamSource {
        self.source
    }

    /// Position of the last delivered line end.
    pub fn position(&self) -> StreamPosition {
        StreamPosition {
            inode: self.inode,
            offset: self.read_offset - self.partial.len() as u64,
        }
    }

    /// Reads up to `max_bytes` from the open file, emitting complete lines.
    fn read_lines(
        &mut self,
        max_bytes: usize,
        out: &mut Vec<StreamRecord>,
    ) -> std::io::Result<usize> {
        let Some(f) = self.file.as_mut() else {
            return Ok(0);
        };
        let mut total = 0;
        let mut buf = vec![0u8; READ_CHUNK.min(max_bytes.max(1))];
        while total < max_bytes {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n;
            let base = self.read_offset;
            self.read_offset += n as u64;
            let mut start = 0;
            for (i, b) in buf[..n].iter().enumerate() {
                if *b != b'\n' {
                    continue;
                }
                let line_end = base + i as u64 + 1;
                if self.skipping {
                    self.skipping = false;
                    start = i + 1;
                    continue;
                }
                self.partial.extend_from_slice(&buf[start..i]);
                let mut line = if self.partial.len() > MAX_LINE {
                    truncated(&self.partial)
                } else {
                    String::from_utf8_lossy(&self.partial).into_owned()
                };
                if line.ends_with('\r') {
                    line.pop();
                }
                self.partial.clear();
                out.push(record(
                    self.source,
                    self.inode,
                    line_end,
                    StreamKind::Data,
                    line,
                ));
                start = i + 1;
            }
            if !self.skipping {
                self.partial.extend_from_slice(&buf[start..n]);
                if self.partial.len() > MAX_LINE {
                    let line = truncated(&self.partial);
                    self.partial.clear();
                    self.skipping = true;
                    out.push(record(
                        self.source,
                        self.inode,
                        self.read_offset,
                        StreamKind::Data,
                        line,
                    ));
                }
            }
        }
        Ok(total)
    }

    fn open_current(&mut self, out: &mut Vec<StreamRecord>) -> std::io::Result<bool> {
        let mut f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let meta = f.metadata()?;
        let ino = meta.ino();
        let mut offset = 0;
        match self.resume.take() {
            Some(p) if p.inode == ino && p.offset <= meta.len() => offset = p.offset,
            Some(p) if p.inode != ino => {
                out.push(record(
                    self.source,
                    ino,
                    0,
                    StreamKind::Rotated,
                    String::new(),
                ));
            }
            Some(_) => {
                out.push(record(
                    self.source,
                    ino,
                    0,
                    StreamKind::Truncated,
                    String::new(),
                ));
            }
            None => {}
        }
        f.seek(SeekFrom::Start(offset))?;
        self.file = Some(f);
        self.inode = ino;
        self.read_offset = offset;
        self.partial.clear();
        self.skipping = false;
        Ok(true)
    }

    /// Polls the file; returns new records (data lines, rotation and
    /// truncation markers). At most `max_bytes` are read per call.
    pub fn poll(&mut self, max_bytes: usize) -> std::io::Result<Vec<StreamRecord>> {
        let mut out = Vec::new();
        if self.file.is_none() && !self.open_current(&mut out)? {
            return Ok(out);
        }
        match std::fs::metadata(&self.path) {
            Ok(meta) if meta.ino() != self.inode => {
                // Rotated: drain the old file, then switch.
                self.read_lines(usize::MAX, &mut out)?;
                self.file = None;
                if self.open_current(&mut out)? {
                    out.push(record(
                        self.source,
                        self.inode,
                        0,
                        StreamKind::Rotated,
                        String::new(),
                    ));
                }
            }
            Ok(meta) if meta.len() < self.read_offset => {
                if let Some(f) = self.file.as_mut() {
                    f.seek(SeekFrom::Start(0))?;
                }
                self.read_offset = 0;
                self.partial.clear();
                self.skipping = false;
                out.push(record(
                    self.source,
                    self.inode,
                    0,
                    StreamKind::Truncated,
                    String::new(),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Rotated away and not yet recreated: keep draining.
            }
            Err(e) => return Err(e),
        }
        self.read_lines(max_bytes, &mut out)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn append(p: &Path, s: &str) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .expect("open");
        f.write_all(s.as_bytes()).expect("write");
    }

    fn data(r: &[StreamRecord]) -> Vec<(String, u64)> {
        r.iter()
            .filter(|r| r.kind == StreamKind::Data)
            .map(|r| (r.payload.clone(), r.offset))
            .collect()
    }

    #[test]
    fn lines_partials_rotation_truncation() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("eve.json");
        let mut t = FileTailer::new(StreamSource::EveNetwork, &p, None);
        assert!(t.poll(1 << 20).expect("missing").is_empty());
        append(&p, "a\nbb\r\nccc");
        let r = t.poll(1 << 20).expect("poll");
        assert_eq!(data(&r), vec![("a".into(), 2), ("bb".into(), 6)]);
        assert_eq!(t.position().offset, 6);
        append(&p, "c\n");
        assert_eq!(
            data(&t.poll(1 << 20).expect("poll")),
            vec![("cccc".into(), 11)]
        );
        let ino1 = t.position().inode;
        // Rotation: more lines in the old file, then a new file.
        append(&p, "tail-old\n");
        std::fs::rename(&p, dir.path().join("eve.json.0")).expect("mv");
        assert_eq!(
            data(&t.poll(1 << 20).expect("poll")),
            vec![("tail-old".into(), 20)]
        );
        append(&p, "new1\n");
        let r = t.poll(1 << 20).expect("poll");
        assert_eq!(
            r.iter().filter(|r| r.kind == StreamKind::Rotated).count(),
            1
        );
        assert_eq!(data(&r), vec![("new1".into(), 5)]);
        assert_ne!(t.position().inode, ino1);
        assert_eq!(t.source(), StreamSource::EveNetwork);
        // Truncation.
        std::fs::write(&p, "").expect("truncate");
        let r = t.poll(1 << 20).expect("poll");
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].kind, StreamKind::Truncated);
        append(&p, "x\n");
        assert_eq!(data(&t.poll(1 << 20).expect("poll")), vec![("x".into(), 2)]);
    }

    #[test]
    fn resume_from_checkpoint() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("access.log");
        append(&p, "one\ntwo\nthree\n");
        let ino = std::fs::metadata(&p).expect("m").ino();
        let mut t = FileTailer::new(
            StreamSource::SquidAccess,
            &p,
            Some(StreamPosition {
                inode: ino,
                offset: 4,
            }),
        );
        assert_eq!(
            data(&t.poll(1 << 20).expect("poll")),
            vec![("two".into(), 8), ("three".into(), 14)]
        );
        // Checkpoint of a rotated-away inode: start over with a marker.
        let mut t = FileTailer::new(
            StreamSource::SquidAccess,
            &p,
            Some(StreamPosition {
                inode: ino + 999,
                offset: 4,
            }),
        );
        let r = t.poll(1 << 20).expect("poll");
        assert_eq!(r[0].kind, StreamKind::Rotated);
        assert_eq!(data(&r).len(), 3);
        // Offset beyond the end of the same inode: truncated meanwhile.
        let mut t = FileTailer::new(
            StreamSource::SquidAccess,
            &p,
            Some(StreamPosition {
                inode: ino,
                offset: 999,
            }),
        );
        let r = t.poll(1 << 20).expect("poll");
        assert_eq!(r[0].kind, StreamKind::Truncated);
        assert_eq!(data(&r).len(), 3);
    }

    #[test]
    fn bounded_reads_and_long_lines() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("big.log");
        let long = "x".repeat(MAX_LINE + 10);
        append(&p, &format!("{long}\nshort\n"));
        let mut t = FileTailer::new(StreamSource::Filterlog, &p, None);
        let mut all = Vec::new();
        for _ in 0..20 {
            all.extend(t.poll(READ_CHUNK).expect("poll"));
        }
        let d = data(&all);
        assert_eq!(d.len(), 2);
        assert!(d[0].0.ends_with("[truncated]"));
        assert_eq!(d[1], ("short".into(), (MAX_LINE + 11 + 6) as u64));
    }
}
