//! Requirements: APP-003, CERT-001, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a4f116-0903-494f-95e9-57247d8c949b
//!
//! rustls configuration builders (ring provider) shared by the admin TLS
//! listener and the mgmt mTLS channel: server configs with or without
//! mandatory client-certificate verification, and client configs that trust
//! exactly one private CA (no system roots).

use crate::error::CertError;
use crate::issue::CertAndKey;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion};
use std::sync::Arc;

/// TLS versions for internal channels (mgmt mTLS): TLS 1.3 only.
pub static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
/// TLS versions for the loopback browser GUI: TLS 1.3 and 1.2.
pub static TLS12_AND_13: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// The `ring` crypto provider.
///
/// `ring` is the only rustls provider in the dependency set (the workspace
/// enables rustls with `ring`, not `aws-lc-rs`); rustls 0.23.48 deprecated
/// the constructor only because it lacks post-quantum key exchange, which
/// these loopback and isolated-mgmt channels do not need.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn roots(ca_der: &[u8]) -> Result<Arc<RootCertStore>, CertError> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec()))?;
    Ok(Arc::new(roots))
}

fn chain_and_key(
    leaf: &CertAndKey,
    ca_der: Option<&[u8]>,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let mut chain = vec![CertificateDer::from(leaf.cert_der.clone())];
    if let Some(ca) = ca_der {
        chain.push(CertificateDer::from(ca.to_vec()));
    }
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key.expose().clone()));
    (chain, key)
}

/// Server config without client authentication (loopback admin HTTPS;
/// authentication happens at the HTTP layer). ALPN: `h2`, `http/1.1`.
pub fn server_config(
    server: &CertAndKey,
    ca_der: &[u8],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>, CertError> {
    let (chain, key) = chain_and_key(server, Some(ca_der));
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Server config that **requires** a client certificate issued by
/// `client_ca_der` (mgmt mTLS, design 11.5).
pub fn server_config_mtls(
    server: &CertAndKey,
    server_ca_der: &[u8],
    client_ca_der: &[u8],
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>, CertError> {
    let verifier = WebPkiClientVerifier::builder_with_provider(roots(client_ca_der)?, provider())
        .build()
        .map_err(|e| CertError::Tls(e.to_string()))?;
    let (chain, key) = chain_and_key(server, Some(server_ca_der));
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Client config trusting only `ca_der`, optionally presenting a client
/// certificate (mTLS).
pub fn client_config(
    ca_der: &[u8],
    client: Option<(&CertAndKey, &[u8])>,
    versions: &[&'static SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>, CertError> {
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(ca_der)?, provider())
        .build()
        .map_err(|e| CertError::Tls(e.to_string()))?;
    let builder = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_webpki_verifier(verifier);
    let mut cfg = match client {
        Some((leaf, issuer)) => {
            let (chain, key) = chain_and_key(leaf, Some(issuer));
            builder.with_client_auth_cert(chain, key)?
        }
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
pub(crate) mod test_support {
    //! In-memory TLS handshake driver.
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
    use std::sync::Arc;

    /// Runs a full handshake plus one application-data round trip between
    /// the two configs over in-memory buffers. Returns the first error.
    pub fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
        name: &str,
    ) -> Result<Vec<u8>, rustls::Error> {
        let sn = ServerName::try_from(name.to_owned())
            .map_err(|_| rustls::Error::General("bad name".into()))?;
        let mut c = ClientConnection::new(client, sn)?;
        let mut s = ServerConnection::new(server)?;
        std::io::Write::write_all(&mut c.writer(), b"ping")
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut got = Vec::new();
        for _ in 0..20 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf)
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
            }
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                s.read_tls(&mut rd)
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf)
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
            }
            let mut rd = buf.as_slice();
            while !rd.is_empty() {
                c.read_tls(&mut rd)
                    .map_err(|e| rustls::Error::General(e.to_string()))?;
                c.process_new_packets()?;
            }
            let mut chunk = [0u8; 64];
            if let Ok(n) = std::io::Read::read(&mut s.reader(), &mut chunk) {
                got.extend_from_slice(&chunk[..n]);
            }
            if !c.is_handshaking() && !s.is_handshaking() && got == b"ping" {
                return Ok(got);
            }
        }
        Err(rustls::Error::General("handshake did not complete".into()))
    }
}
