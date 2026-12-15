//! Requirements: CERT-001, CERT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f58d49-96cd-4689-9966-16638ee76718
//!
//! Public facts extracted from an X.509 certificate (subject, serial,
//! validity, fingerprint, constraints, key usage), as displayed by both GUIs
//! (CERT-002) and checked by the CA validation (CERT-001).

use crate::error::CertError;
use crate::fingerprint::Fingerprint;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use vop_domain::UtcTimestamp;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// Parsed public facts of a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    /// Subject in RFC 4514 style (`CN=..., O=...`).
    pub subject: String,
    /// Issuer in RFC 4514 style.
    pub issuer: String,
    /// Serial number, lowercase hex without separators or leading zero.
    pub serial_hex: String,
    /// Start of validity.
    pub not_before: UtcTimestamp,
    /// End of validity.
    pub not_after: UtcTimestamp,
    /// SHA-256 over the DER bytes, 64 lowercase hex characters.
    pub fp_sha256: String,
    /// basicConstraints CA flag.
    pub is_ca: bool,
    /// basicConstraints present and critical.
    pub basic_constraints_critical: bool,
    /// pathLenConstraint.
    pub path_len: Option<u32>,
    /// keyUsage present and critical.
    pub key_usage_critical: bool,
    /// keyUsage keyCertSign.
    pub key_cert_sign: bool,
    /// keyUsage cRLSign.
    pub crl_sign: bool,
    /// keyUsage digitalSignature.
    pub digital_signature: bool,
    /// An extendedKeyUsage extension is present.
    pub has_eku: bool,
    /// EKU serverAuth.
    pub eku_server_auth: bool,
    /// EKU clientAuth.
    pub eku_client_auth: bool,
    /// subjectKeyIdentifier present.
    pub has_ski: bool,
    /// DNS names of the subjectAltName extension.
    pub san_dns: Vec<String>,
    /// IP addresses of the subjectAltName extension.
    pub san_ip: Vec<std::net::IpAddr>,
    /// Subject equals issuer.
    pub self_issued: bool,
}

impl CertInfo {
    /// The fingerprint as a typed value.
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        Fingerprint::parse(&self.fp_sha256)
    }

    /// `not_before` as a date-time.
    pub fn not_before_dt(&self) -> Result<OffsetDateTime, CertError> {
        self.not_before
            .to_datetime()
            .map_err(|_| CertError::InvalidCertificate("notBefore out of range".into()))
    }

    /// `not_after` as a date-time.
    pub fn not_after_dt(&self) -> Result<OffsetDateTime, CertError> {
        self.not_after
            .to_datetime()
            .map_err(|_| CertError::InvalidCertificate("notAfter out of range".into()))
    }
}

/// Parses a DER certificate, rejecting trailing data.
pub(crate) fn parse_x509(der: &[u8]) -> Result<X509Certificate<'_>, CertError> {
    let (rest, cert) =
        X509Certificate::from_der(der).map_err(|e| CertError::InvalidCertificate(e.to_string()))?;
    if !rest.is_empty() {
        return Err(CertError::InvalidCertificate(
            "trailing data after the certificate".into(),
        ));
    }
    Ok(cert)
}

/// Extracts [`CertInfo`] from DER bytes.
pub fn cert_info(der: &[u8]) -> Result<CertInfo, CertError> {
    let cert = parse_x509(der)?;
    info_of(&cert, der)
}

pub(crate) fn info_of(cert: &X509Certificate<'_>, der: &[u8]) -> Result<CertInfo, CertError> {
    let bad = |e: x509_parser::error::X509Error| CertError::InvalidCertificate(e.to_string());
    let bc = cert.basic_constraints().map_err(bad)?;
    let ku = cert.key_usage().map_err(bad)?;
    let eku = cert.extended_key_usage().map_err(bad)?;
    let san = cert.subject_alternative_name().map_err(bad)?;
    let mut san_dns = Vec::new();
    let mut san_ip = Vec::new();
    if let Some(san) = san {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(d) => san_dns.push((*d).to_owned()),
                GeneralName::IPAddress(bytes) => {
                    if let Ok(a) = <[u8; 4]>::try_from(*bytes) {
                        san_ip.push(std::net::IpAddr::from(a));
                    } else if let Ok(a) = <[u8; 16]>::try_from(*bytes) {
                        san_ip.push(std::net::IpAddr::from(a));
                    }
                }
                _ => {}
            }
        }
    }
    let serial = cert.raw_serial();
    let first_nonzero = serial
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(serial.len().saturating_sub(1));
    let has_ski = cert
        .get_extension_unique(&x509_parser::oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .map_err(bad)?
        .is_some();
    Ok(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial_hex: hex::encode(&serial[first_nonzero.min(serial.len())..]),
        not_before: UtcTimestamp::from_secs(cert.validity().not_before.timestamp()),
        not_after: UtcTimestamp::from_secs(cert.validity().not_after.timestamp()),
        fp_sha256: Fingerprint::of_der(der).hex(),
        is_ca: bc.as_ref().is_some_and(|b| b.value.ca),
        basic_constraints_critical: bc.as_ref().is_some_and(|b| b.critical),
        path_len: bc.as_ref().and_then(|b| b.value.path_len_constraint),
        key_usage_critical: ku.as_ref().is_some_and(|k| k.critical),
        key_cert_sign: ku.as_ref().is_some_and(|k| k.value.key_cert_sign()),
        crl_sign: ku.as_ref().is_some_and(|k| k.value.crl_sign()),
        digital_signature: ku.as_ref().is_some_and(|k| k.value.digital_signature()),
        has_eku: eku.is_some(),
        eku_server_auth: eku.as_ref().is_some_and(|e| e.value.server_auth),
        eku_client_auth: eku.as_ref().is_some_and(|e| e.value.client_auth),
        has_ski,
        san_dns,
        san_ip,
        self_issued: cert.subject().as_raw() == cert.issuer().as_raw(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage_and_trailing_data() {
        assert!(cert_info(b"not a cert").is_err());
        let kp = rcgen::KeyPair::generate().expect("kp");
        let mut params = rcgen::CertificateParams::new(vec![
            "a.example".to_owned(),
            "10.0.0.1".to_owned(),
            "::1".to_owned(),
        ])
        .expect("p");
        params.subject_alt_names.push(rcgen::SanType::URI(
            "https://x.example/".try_into().expect("uri"),
        ));
        let cert = params.self_signed(&kp).expect("cert");
        let info = cert_info(cert.der()).expect("info");
        assert_eq!(info.san_dns, vec!["a.example".to_owned()]);
        assert_eq!(info.san_ip.len(), 2);
        assert!(!info.is_ca);
        assert!(info.self_issued);
        assert!(info.fingerprint().is_some());
        assert!(info.not_before_dt().is_ok() && info.not_after_dt().is_ok());
        let mut der = cert.der().to_vec();
        der.push(0);
        assert!(
            matches!(cert_info(&der), Err(CertError::InvalidCertificate(m)) if m.contains("trailing"))
        );
    }
}
