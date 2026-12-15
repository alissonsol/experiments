//! Requirements: NET-004, QUAL-001, APP-001, APP-002, APP-003, APP-004, APP-005, GUI-001, GUI-002, DAT-001, VM-005, FAIL-004, FAIL-005, FAIL-006, SEC-003, AV-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fc55af-053f-4d82-add3-9e63d8878755
//!
//! `vop-itest`: integration tests of the controller with controlled
//! dependencies (design 24.1). The library holds the harness builders the
//! scenarios in `tests/` share:
//!
//! * [`harness`]: the controller (`vopnsensed` library) wired to the fake
//!   hypervisor, the real privileged helper and a fake mTLS guest, served
//!   on its real Unix socket and loopback HTTPS transports;
//! * [`helper`]: the real `vopnsense-privileged` server on a
//!   `SOCK_SEQPACKET` socket in a temporary directory;
//! * [`hostmodel`]: the stateful command executor the helper runs
//!   against instead of the host;
//! * [`guestd`]: the fake `vop-guestd` (`/v1/*` over mutual TLS) and the
//!   lifecycle provisioner that connects to it;
//! * [`http`]: clients of the controller's transports (Unix socket, SSE,
//!   HTTPS);
//! * [`netns`]: real kernel interfaces in an unprivileged user+network
//!   namespace (veth pairs, 802.1Q sub-interfaces, DHCP responders) for
//!   the raw-socket rogue DHCP probe;
//! * [`netwatch`]: an observer of the process's own sockets that proves
//!   no outbound connection leaves the machine;
//! * [`realguest`]: the real `vop-guestd` library server with its own
//!   test doubles, for contract checks of the controller's guest link;
//! * [`icap`]: a scripted Squid-like ICAP client, a fake payload Suricata
//!   and pcap parsing for the `vop-icapd` end-to-end tests.

pub mod guestd;
pub mod harness;
pub mod helper;
pub mod hostmodel;
pub mod http;
pub mod icap;
pub mod netns;
pub mod netwatch;
pub mod realguest;

pub use harness::{Builder, GUEST_UID, Itest, OPERATOR_UID};
