//! Requirements: SEC-003, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b9db36-2578-416e-aac1-3f8375456449
//!
//! Synthetic replay of decrypted HTTP exchanges to the payload Suricata
//! (design 14.3 step 2–3): the TCP synthesizer, frame sinks, and the flow
//! table that guards 5-tuple uniqueness and maps eve events to
//! transactions.

pub mod flows;
pub mod sink;
pub mod tcp_synth;

use std::fmt;
use std::net::SocketAddr;

pub use flows::{FlowError, FlowLease, FlowObservation, FlowTable};
pub use sink::{FrameSink, MemorySink, NullSink, PcapSink, read_pcap};
pub use tcp_synth::{TcpSynth, flow_key, synthetic_isn};

/// A TCP 5-tuple (protocol is always TCP) oriented client → server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// Client address and source port.
    pub client: SocketAddr,
    /// Server address and port.
    pub server: SocketAddr,
}

impl FlowKey {
    /// The key with client and server swapped.
    pub fn reversed(&self) -> FlowKey {
        FlowKey {
            client: self.server,
            server: self.client,
        }
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tcp {} -> {}", self.client, self.server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_reverse_and_display() {
        let k = FlowKey {
            client: "1.1.1.1:1".parse().unwrap(),
            server: "2.2.2.2:2".parse().unwrap(),
        };
        assert_eq!(k.reversed().reversed(), k);
        assert_eq!(k.to_string(), "tcp 1.1.1.1:1 -> 2.2.2.2:2");
    }
}
