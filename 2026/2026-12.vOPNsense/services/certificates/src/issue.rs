//! Requirements: CERT-001, APP-003, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42de52c6-458e-42c3-bce7-8e5853c790f5
//!
//! Shared certificate construction: self-signed CA certificates with the
//! inspection-CA profile (critical `CA:TRUE, pathlen:0`, critical
//! `keyCertSign, cRLSign`, SKI, no EKU, 128-bit random serial,
//! `notBefore = now - 1h`) and end-entity certificates signed by such a CA.
//! Used by the inspection CA ([`crate::ca`]) and by the separate admin TLS,
//! mgmt mTLS and probe-origin CAs ([`crate::admin_tls`], [`crate::mtls`]).

use crate::certinfo::{CertInfo, cert_info};
use crate::error::CertError;
use crate::keys::{KeyGenerator, PrivateKeyDer, cert_to_pem, key_to_pem, signing_key};
use crate::leaf_policy::max_leaf_not_after;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyUsagePurpose, NameConstraints,
    SanType, SerialNumber,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::CertificateDer;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};
use vop_domain::Secret;
use vop_domain::config::CaAlgorithm;

/// Backdating of `notBefore` to tolerate client clock skew (design 16.1).
pub const NOT_BEFORE_BACKDATE: Duration = Duration::hours(1);

/// A certificate with its private key. The key is a [`Secret`].
#[derive(Debug, Clone)]
pub struct CertAndKey {
    /// DER certificate.
    pub cert_der: Vec<u8>,
    /// PKCS#8 DER private key.
    pub key: PrivateKeyDer,
}

impl CertAndKey {
    /// PEM certificate.
    pub fn cert_pem(&self) -> String {
        cert_to_pem(&self.cert_der)
    }

    /// PEM private key (still secret).
    pub fn key_pem(&self) -> Secret<String> {
        key_to_pem(&self.key)
    }

    /// Public facts of the certificate.
    pub fn info(&self) -> Result<CertInfo, CertError> {
        cert_info(&self.cert_der)
    }
}

/// Returns a fresh 128-bit random serial with a non-zero leading byte.
pub fn random_serial() -> Result<[u8; 16], CertError> {
    let rng = SystemRandom::new();
    let mut s = [0u8; 16];
    loop {
        rng.fill(&mut s)
            .map_err(|_| CertError::Signing("system RNG failure".into()))?;
        if s[0] != 0 {
            return Ok(s);
        }
    }
}

fn check_dn_text(field: &'static str, s: &str) -> Result<(), CertError> {
    if s.is_empty() || s.len() > 64 || s.chars().any(|c| c.is_control()) {
        return Err(CertError::param(field, "must be 1-64 printable characters"));
    }
    Ok(())
}

/// Builds the parameters of a CA certificate with the inspection-CA profile.
pub(crate) fn ca_params(
    common_name: &str,
    organization: &str,
    validity_days: u32,
    now: OffsetDateTime,
) -> Result<CertificateParams, CertError> {
    check_dn_text("common_name", common_name)?;
    check_dn_text("organization", organization)?;
    if validity_days == 0 || validity_days > 3650 {
        return Err(CertError::param("validity_days", "must be 1-3650 days"));
    }
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn.push(DnType::OrganizationName, organization);
    params.distinguished_name = dn;
    params.serial_number = Some(SerialNumber::from_slice(&random_serial()?));
    params.not_before = now - NOT_BEFORE_BACKDATE;
    params.not_after = now + Duration::days(i64::from(validity_days));
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = Vec::new();
    Ok(params)
}

/// Permitted subtrees of a critical X.509 `nameConstraints` extension for
/// a CA that only ever issues for a few fixed names (admin TLS, probe
/// origin). Limits the blast radius of a leaked CA key that clients trust.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermittedNames {
    /// Permitted DNS names (each also permits its subdomains).
    pub dns_names: Vec<String>,
    /// Permitted single IP addresses (encoded as /32 or /128 subnets).
    pub ip_addresses: Vec<IpAddr>,
}

impl PermittedNames {
    fn to_rcgen(&self) -> Result<NameConstraints, CertError> {
        let mut permitted = Vec::with_capacity(self.dns_names.len() + self.ip_addresses.len());
        for d in &self.dns_names {
            if !valid_dns_name(d) {
                return Err(CertError::param(
                    "name_constraints",
                    format!("invalid DNS name {d:?}"),
                ));
            }
            permitted.push(GeneralSubtree::DnsName(d.clone()));
        }
        for ip in &self.ip_addresses {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                *ip, prefix,
            )));
        }
        if permitted.is_empty() {
            return Err(CertError::param(
                "name_constraints",
                "at least one permitted name is required",
            ));
        }
        Ok(NameConstraints {
            permitted_subtrees: permitted,
            excluded_subtrees: Vec::new(),
        })
    }
}

/// Generates a self-signed CA certificate and key.
pub fn self_signed_ca(
    keygen: &KeyGenerator,
    algorithm: CaAlgorithm,
    common_name: &str,
    organization: &str,
    validity_days: u32,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    let params = ca_params(common_name, organization, validity_days, now)?;
    self_sign(keygen, algorithm, &params)
}

/// [`self_signed_ca`] with a critical `nameConstraints` extension that
/// permits only `permitted`.
pub fn self_signed_constrained_ca(
    keygen: &KeyGenerator,
    algorithm: CaAlgorithm,
    common_name: &str,
    organization: &str,
    validity_days: u32,
    permitted: &PermittedNames,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    let mut params = ca_params(common_name, organization, validity_days, now)?;
    params.name_constraints = Some(permitted.to_rcgen()?);
    self_sign(keygen, algorithm, &params)
}

fn self_sign(
    keygen: &KeyGenerator,
    algorithm: CaAlgorithm,
    params: &CertificateParams,
) -> Result<CertAndKey, CertError> {
    let key = keygen.generate(algorithm)?;
    let kp = signing_key(&key)?;
    let cert = params.self_signed(&kp)?;
    Ok(CertAndKey {
        cert_der: cert.der().to_vec(),
        key,
    })
}

/// Purpose of an end-entity certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafPurpose {
    /// TLS server (`serverAuth`).
    Server,
    /// TLS client (`clientAuth`).
    Client,
}

/// Request for an end-entity certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafRequest {
    /// Subject common name.
    pub common_name: String,
    /// DNS subjectAltNames.
    pub dns_names: Vec<String>,
    /// IP subjectAltNames.
    pub ip_addresses: Vec<IpAddr>,
    /// Purpose (EKU).
    pub purpose: LeafPurpose,
    /// Requested validity; capped at the CA's `notAfter`.
    pub validity_days: u32,
}

fn valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Issues an ECDSA P-256 end-entity certificate signed by `ca`.
///
/// The leaf `notAfter` never exceeds the CA's `notAfter`.
pub fn issue_leaf(
    ca: &CertAndKey,
    req: &LeafRequest,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    check_dn_text("common_name", &req.common_name)?;
    if req.validity_days == 0 || req.validity_days > 3650 {
        return Err(CertError::param("validity_days", "must be 1-3650 days"));
    }
    if req.purpose == LeafPurpose::Server && req.dns_names.is_empty() && req.ip_addresses.is_empty()
    {
        return Err(CertError::param(
            "subject_alt_names",
            "a server certificate needs at least one SAN",
        ));
    }
    let ca_info = ca.info()?;
    if !ca_info.is_ca || !ca_info.key_cert_sign {
        return Err(CertError::param("ca", "the issuer is not a signing CA"));
    }
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, req.common_name.as_str());
    params.distinguished_name = dn;
    for d in &req.dns_names {
        if !valid_dns_name(d) {
            return Err(CertError::param(
                "dns_names",
                format!("invalid DNS name {d:?}"),
            ));
        }
        let ia5 = d
            .clone()
            .try_into()
            .map_err(|_| CertError::param("dns_names", format!("invalid DNS name {d:?}")))?;
        params.subject_alt_names.push(SanType::DnsName(ia5));
    }
    params
        .subject_alt_names
        .extend(req.ip_addresses.iter().copied().map(SanType::IpAddress));
    params.serial_number = Some(SerialNumber::from_slice(&random_serial()?));
    params.not_before = now - NOT_BEFORE_BACKDATE;
    let wanted = now + Duration::days(i64::from(req.validity_days));
    params.not_after = max_leaf_not_after(wanted, ca_info.not_after_dt()?);
    if params.not_after <= now {
        return Err(CertError::param("ca", "the issuing CA has expired"));
    }
    params.is_ca = IsCa::ExplicitNoCa;
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![match req.purpose {
        LeafPurpose::Server => ExtendedKeyUsagePurpose::ServerAuth,
        LeafPurpose::Client => ExtendedKeyUsagePurpose::ClientAuth,
    }];
    let leaf_key = KeyGenerator::ecdsa_only().generate(CaAlgorithm::EcdsaP256)?;
    let leaf_kp = signing_key(&leaf_key)?;
    let ca_kp = signing_key(&ca.key)?;
    let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(ca.cert_der.as_slice()), ca_kp)?;
    let cert = params.signed_by(&leaf_kp, &issuer)?;
    Ok(CertAndKey {
        cert_der: cert.der().to_vec(),
        key: leaf_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ca(now: OffsetDateTime, days: u32) -> CertAndKey {
        self_signed_ca(
            &KeyGenerator::ecdsa_only(),
            CaAlgorithm::EcdsaP256,
            "Test CA",
            "Test",
            days,
            now,
        )
        .expect("ca")
    }

    fn req(purpose: LeafPurpose) -> LeafRequest {
        LeafRequest {
            common_name: "leaf".into(),
            dns_names: vec!["localhost".into()],
            ip_addresses: vec!["127.0.0.1".parse().expect("ip")],
            purpose,
            validity_days: 90,
        }
    }

    #[test]
    fn ca_profile() {
        let now = OffsetDateTime::now_utc();
        let c = ca(now, 30);
        let i = c.info().expect("info");
        assert!(i.is_ca && i.basic_constraints_critical && i.path_len == Some(0));
        assert!(i.key_usage_critical && i.key_cert_sign && i.crl_sign && !i.digital_signature);
        assert!(!i.has_eku && i.has_ski && i.self_issued);
        assert_eq!(i.serial_hex.len(), 32);
        assert_eq!(
            i.not_before.as_millis() / 1000,
            (now - NOT_BEFORE_BACKDATE).unix_timestamp()
        );
        assert!(c.cert_pem().contains("BEGIN CERTIFICATE"));
        assert_eq!(format!("{:?}", c.key_pem()), "***");
    }

    #[test]
    fn parameter_checks() {
        let now = OffsetDateTime::now_utc();
        let g = KeyGenerator::ecdsa_only();
        assert!(self_signed_ca(&g, CaAlgorithm::EcdsaP256, "", "o", 10, now).is_err());
        assert!(self_signed_ca(&g, CaAlgorithm::EcdsaP256, "cn", "o\n", 10, now).is_err());
        assert!(self_signed_ca(&g, CaAlgorithm::EcdsaP256, "cn", "o", 0, now).is_err());
        assert!(self_signed_ca(&g, CaAlgorithm::EcdsaP256, "cn", "o", 3651, now).is_err());
        let c = ca(now, 30);
        let mut r = req(LeafPurpose::Server);
        r.validity_days = 0;
        assert!(issue_leaf(&c, &r, now).is_err());
        let mut r = req(LeafPurpose::Server);
        r.dns_names = vec!["bad name".into()];
        assert!(issue_leaf(&c, &r, now).is_err());
        let mut r = req(LeafPurpose::Server);
        r.dns_names.clear();
        r.ip_addresses.clear();
        assert!(issue_leaf(&c, &r, now).is_err());
        let mut r = req(LeafPurpose::Client);
        r.dns_names.clear();
        r.ip_addresses.clear();
        assert!(issue_leaf(&c, &r, now).is_ok());
        // A leaf cannot sign further leaves.
        let leaf = issue_leaf(&c, &req(LeafPurpose::Server), now).expect("leaf");
        assert!(issue_leaf(&leaf, &req(LeafPurpose::Server), now).is_err());
        // An expired CA cannot issue.
        let old = ca(now - Duration::days(40), 30);
        assert!(issue_leaf(&old, &req(LeafPurpose::Server), now).is_err());
        assert!(
            !valid_dns_name("-a.example") && !valid_dns_name("") && valid_dns_name("a-b.example")
        );
    }

    #[test]
    fn leaves_are_bounded_by_the_ca() {
        let now = OffsetDateTime::now_utc();
        let c = ca(now, 10);
        let mut r = req(LeafPurpose::Server);
        r.validity_days = 400;
        let leaf = issue_leaf(&c, &r, now).expect("leaf");
        let li = leaf.info().expect("li");
        let ci = c.info().expect("ci");
        assert!(li.not_after <= ci.not_after);
        assert!(li.eku_server_auth && !li.eku_client_auth && !li.is_ca);
        assert_eq!(li.issuer, ci.subject);
        let client = issue_leaf(&c, &req(LeafPurpose::Client), now).expect("client");
        assert!(client.info().expect("i").eku_client_auth);
    }
}
