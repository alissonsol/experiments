//! Requirements: SEC-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fe51c2-7a92-482d-a89f-9b711087e0bb
//!
//! Frame sinks for the synthetic flows: the [`FrameSink`] trait (the
//! FreeBSD `tap(4)` writer lives in `sys::tap`), a portable in-memory sink
//! and a pcap file sink (libpcap format, LINKTYPE_ETHERNET) used by tests and
//! for diagnostics, plus a pcap reader to re-parse captures.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;

/// Destination of synthetic Ethernet frames.
pub trait FrameSink: Send + Sync {
    /// Writes one Ethernet frame.
    fn send(&self, frame: &[u8]) -> io::Result<()>;

    /// Writes several frames in order.
    fn send_all(&self, frames: &[Vec<u8>]) -> io::Result<()> {
        for f in frames {
            self.send(f)?;
        }
        Ok(())
    }
}

/// In-memory sink (tests).
#[derive(Debug, Default)]
pub struct MemorySink {
    frames: Mutex<Vec<Vec<u8>>>,
}

impl MemorySink {
    /// New empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot of the frames written so far.
    pub fn frames(&self) -> Vec<Vec<u8>> {
        self.frames.lock().map(|f| f.clone()).unwrap_or_default()
    }
}

impl FrameSink for MemorySink {
    fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.frames
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?
            .push(frame.to_vec());
        Ok(())
    }
}

/// Sink that discards frames (replay disabled).
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl FrameSink for NullSink {
    fn send(&self, _frame: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
const LINKTYPE_ETHERNET: u32 = 1;
const SNAPLEN: u32 = 262_144;

struct PcapState {
    out: BufWriter<File>,
    ts_us: u64,
}

/// pcap file sink. Timestamps start at the creation time and advance by
/// one microsecond per frame so captures sort deterministically.
pub struct PcapSink {
    state: Mutex<PcapState>,
}

impl PcapSink {
    /// Creates (truncates) `path` and writes the global header.
    pub fn create(path: &Path, start_us: u64) -> io::Result<Self> {
        let mut out = BufWriter::new(File::create(path)?);
        out.write_all(&PCAP_MAGIC.to_le_bytes())?;
        out.write_all(&2u16.to_le_bytes())?;
        out.write_all(&4u16.to_le_bytes())?;
        out.write_all(&0i32.to_le_bytes())?;
        out.write_all(&0u32.to_le_bytes())?;
        out.write_all(&SNAPLEN.to_le_bytes())?;
        out.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;
        out.flush()?;
        Ok(PcapSink {
            state: Mutex::new(PcapState {
                out,
                ts_us: start_us,
            }),
        })
    }
}

impl FrameSink for PcapSink {
    fn send(&self, frame: &[u8]) -> io::Result<()> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| io::Error::other("poisoned"))?;
        let len = u32::try_from(frame.len()).map_err(|_| io::Error::other("frame too large"))?;
        let secs = u32::try_from(st.ts_us / 1_000_000).unwrap_or(u32::MAX);
        let usecs = (st.ts_us % 1_000_000) as u32;
        st.ts_us += 1;
        st.out.write_all(&secs.to_le_bytes())?;
        st.out.write_all(&usecs.to_le_bytes())?;
        st.out.write_all(&len.to_le_bytes())?;
        st.out.write_all(&len.to_le_bytes())?;
        st.out.write_all(frame)?;
        st.out.flush()
    }
}

/// Errors reading a pcap file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PcapError {
    /// Bad magic or truncated header.
    #[error("not a little-endian microsecond pcap file")]
    Header,
    /// Record truncated.
    #[error("truncated record")]
    Truncated,
    /// Link type other than Ethernet.
    #[error("unsupported link type {0}")]
    LinkType(u32),
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

/// Parses a pcap file written by [`PcapSink`] into frames.
pub fn read_pcap(bytes: &[u8]) -> Result<Vec<Vec<u8>>, PcapError> {
    if bytes.len() < 24 || u32_at(bytes, 0) != Some(PCAP_MAGIC) {
        return Err(PcapError::Header);
    }
    let lt = u32_at(bytes, 20).ok_or(PcapError::Header)?;
    if lt != LINKTYPE_ETHERNET {
        return Err(PcapError::LinkType(lt));
    }
    let mut pos = 24;
    let mut out = Vec::new();
    while pos < bytes.len() {
        let incl = u32_at(bytes, pos + 8).ok_or(PcapError::Truncated)? as usize;
        let start = pos + 16;
        let frame = bytes.get(start..start + incl).ok_or(PcapError::Truncated)?;
        out.push(frame.to_vec());
        pos = start + incl;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_and_null_sinks() {
        let m = MemorySink::new();
        m.send_all(&[vec![1], vec![2, 3]]).unwrap();
        assert_eq!(m.frames(), vec![vec![1], vec![2, 3]]);
        NullSink.send(&[1]).unwrap();
    }

    #[test]
    fn pcap_round_trip_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.pcap");
        let s = PcapSink::create(&p, 1_999_999).unwrap();
        s.send(&[0xaa; 60]).unwrap();
        s.send(&[0xbb; 70]).unwrap();
        let bytes = std::fs::read(&p).unwrap();
        assert_eq!(
            read_pcap(&bytes).unwrap(),
            vec![vec![0xaa; 60], vec![0xbb; 70]]
        );
        // Second record's timestamp rolled over to the next second.
        assert_eq!(u32_at(&bytes, 24 + 16 + 60), Some(2));
        assert_eq!(read_pcap(&bytes[..10]), Err(PcapError::Header));
        assert_eq!(
            read_pcap(&bytes[..bytes.len() - 1]),
            Err(PcapError::Truncated)
        );
        let mut other = bytes.clone();
        other[20] = 101;
        assert_eq!(read_pcap(&other), Err(PcapError::LinkType(101)));
        assert!(PcapSink::create(&dir.path().join("missing/x.pcap"), 0).is_err());
    }
}
