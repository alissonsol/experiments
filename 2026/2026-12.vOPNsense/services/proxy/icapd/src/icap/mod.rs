//! Requirements: SEC-003, AV-003, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426f2f89-15ea-4966-8f27-66d7fb4d2970
//!
//! RFC 3507 ICAP protocol: header blocks, encapsulated HTTP heads, request
//! parsing (`Encapsulated`, `Preview`, `Allow`), chunked bodies with
//! extensions, response heads and the async server.

pub mod chunked;
pub mod headers;
pub mod http;
pub mod parser;
pub mod response;
pub mod server;

pub use headers::Headers;
pub use http::{HttpRequestHead, HttpResponseHead};
pub use parser::{EncapPart, Encapsulated, IcapRequestHead, Method};
pub use response::{IcapResponseHead, ServiceOptions};
pub use server::{
    IcapError, IcapHandler, IcapServer, RespState, ServerLimits, Transaction, serve_connection,
};
