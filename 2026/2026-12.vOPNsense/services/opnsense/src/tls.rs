//! Requirements: PRE-003, NET-009, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42366bb9-8ad1-4fbb-9909-41249b8f24da
//!
//! rustls client configurations used toward the guest (design 11.2 step 4,
//! 11.5):
//!
//! * [`pinned_client_config`]: the OPNsense web GUI/API certificate is
//!   pinned by the SHA-256 of its DER encoding (no CA, no host name check);
//! * [`mtls_client_config`]: `vop-guestd` is verified against the mgmt CA
//!   (WebPKI path validation, IP SAN) and the controller authenticates with
//!   its client certificate.
//!
//! The `ring` provider is always passed explicitly (the dependency graph
//! enables more than one provider, so no process default is assumed).

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// TLS configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Fingerprint text is not 32 hex bytes.
    #[error("invalid SHA-256 fingerprint {0:?}")]
    Fingerprint(String),
    /// PEM input without the expected item.
    #[error("PEM: {0}")]
    Pem(String),
    /// rustls rejected the configuration.
    #[error("rustls: {0}")]
    Rustls(#[from] rustls::Error),
    /// Verifier construction failed.
    #[error("verifier: {0}")]
    Verifier(String),
}

/// The crypto provider used everywhere in this crate.
pub fn provider() -> Arc<CryptoProvider> {
    // `ring` is the provider selected for the workspace; its post-quantum
    // deprecation note does not apply to these mgmt-network connections.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SHA-256 of a DER certificate.
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// Parses a fingerprint as 64 hex digits, optionally `:`-separated.
pub fn parse_fingerprint(text: &str) -> Result<[u8; 32], TlsError> {
    let clean: String = text.chars().filter(|c| *c != ':').collect();
    let bytes = hex::decode(clean.trim()).map_err(|_| TlsError::Fingerprint(text.to_owned()))?;
    bytes
        .try_into()
        .map_err(|_| TlsError::Fingerprint(text.to_owned()))
}

/// Certificates from PEM text.
pub fn certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::Pem("no certificate".into()));
    }
    Ok(certs)
}

/// Private key from PEM text (PKCS#8, PKCS#1 or SEC1).
pub fn key_from_pem(pem: &str) -> Result<PrivateKeyDer<'static>, TlsError> {
    rustls_pemfile::private_key(&mut pem.as_bytes())
        .map_err(|e| TlsError::Pem(e.to_string()))?
        .ok_or_else(|| TlsError::Pem("no private key".into()))
}

/// Accepts exactly one end-entity certificate by SHA-256; handshake
/// signatures are still verified with the provider's algorithms.
#[derive(Debug)]
pub struct PinnedCertVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl PinnedCertVerifier {
    /// Creates a verifier for `pin`.
    pub fn new(pin: [u8; 32]) -> Self {
        PinnedCertVerifier {
            pin,
            provider: provider(),
        }
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if cert_sha256(end_entity.as_ref()) == self.pin {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Client configuration that trusts exactly the certificate with `pin`.
pub fn pinned_client_config(pin: [u8; 32]) -> Result<ClientConfig, TlsError> {
    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(pin)))
        .with_no_client_auth())
}

/// ALPN protocols the OPNsense API client offers: HTTP/2 first. The guest's
/// lighttpd 1.4.85 (OPNsense 26.7, `server.stream-response-body = 2`)
/// corrupts HTTP/1.x answers larger than 64 KiB, e.g.
/// `/api/core/firmware/info` once a repository is reachable (about 330 KB;
/// live finding). HTTP/1.1 stays as the fallback for servers without h2.
pub const API_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// [`pinned_client_config`] for the OPNsense API client: the same pinned
/// trust, offering [`API_ALPN`] (reqwest speaks HTTP/2 on an `h2`
/// ALPN agreement).
pub fn pinned_api_client_config(pin: [u8; 32]) -> Result<ClientConfig, TlsError> {
    let mut cfg = pinned_client_config(pin)?;
    cfg.alpn_protocols = API_ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

/// mTLS client configuration: server verified against `ca_pem`, client
/// authenticated with `client_cert_pem` / `client_key_pem`.
pub fn mtls_client_config(
    ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<ClientConfig, TlsError> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs_from_pem(ca_pem)? {
        roots.add(c)?;
    }
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|e| TlsError::Verifier(e.to_string()))?;
    Ok(ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_webpki_verifier(verifier)
        .with_client_auth_cert(
            certs_from_pem(client_cert_pem)?,
            key_from_pem(client_key_pem)?,
        )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        let hex64 = "ab".repeat(32);
        assert_eq!(parse_fingerprint(&hex64).expect("hex"), [0xab; 32]);
        let colon = vec!["AB"; 32].join(":");
        assert_eq!(parse_fingerprint(&colon).expect("colon"), [0xab; 32]);
        assert!(parse_fingerprint("abcd").is_err());
        assert!(parse_fingerprint("zz").is_err());
    }

    #[test]
    fn pem_helpers() {
        assert!(certs_from_pem("").is_err());
        assert!(key_from_pem("").is_err());
        let id = crate::x509::SelfSigned::generate_for_test("127.0.0.1".parse().expect("ip"));
        assert_eq!(certs_from_pem(&id.cert_pem()).expect("cert").len(), 1);
        key_from_pem(&id.key_pem().expose().clone()).expect("key");
        let plain = pinned_client_config(id.cert_sha256()).expect("cfg");
        assert!(plain.alpn_protocols.is_empty());
        let api = pinned_api_client_config(id.cert_sha256()).expect("cfg");
        assert_eq!(
            api.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "the API client offers HTTP/2 first"
        );
    }

    #[test]
    fn pinned_verifier_accepts_only_the_pin() {
        let id = crate::x509::SelfSigned::generate_for_test("127.0.0.1".parse().expect("ip"));
        let der = CertificateDer::from(id.cert_der().to_vec());
        let name = ServerName::try_from("10.0.0.1").expect("name");
        let v = PinnedCertVerifier::new(id.cert_sha256());
        assert!(
            v.verify_server_cert(&der, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        let v = PinnedCertVerifier::new([0; 32]);
        assert!(
            v.verify_server_cert(&der, &[], &name, &[], UnixTime::now())
                .is_err()
        );
        assert!(!v.supported_verify_schemes().is_empty());
    }
}
