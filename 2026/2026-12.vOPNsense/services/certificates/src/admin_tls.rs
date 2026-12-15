//! Requirements: APP-003, CERT-001, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429e1dc6-fe24-4652-87a0-58da01603b72
//!
//! Loopback admin HTTPS (design 20.1, D18): a separate local admin CA
//! (`ca/admin/`, never the inspection key) and a server certificate for
//! `127.0.0.1`, `::1` and `localhost`, plus the rustls `ServerConfig`
//! for the controller's loopback listener. The login page shows the
//! expected certificate fingerprint ([`AdminTls::server_fingerprint`]).
//!
//! The admin CA is installed into the operator's browser trust store, so it
//! carries a critical `nameConstraints` extension permitting only
//! `localhost`, `127.0.0.1/32` and `::1/128`: a leaked admin CA key cannot
//! be used to impersonate any other site.

use crate::ca::ApplianceIdentity;
use crate::error::CertError;
use crate::fingerprint::Fingerprint;
use crate::issue::{
    CertAndKey, LeafPurpose, LeafRequest, PermittedNames, issue_leaf, self_signed_constrained_ca,
};
use crate::keys::KeyGenerator;
use crate::tls::{TLS12_AND_13, server_config};
use rustls::ServerConfig;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use vop_domain::config::CaAlgorithm;

/// Admin CA validity (10 years).
pub const ADMIN_CA_VALIDITY_DAYS: u32 = 3650;
/// Admin server certificate validity (browser maximum, 397 days).
pub const ADMIN_SERVER_VALIDITY_DAYS: u32 = 397;
/// Reissue the server certificate when fewer days than this remain.
pub const ADMIN_SERVER_RENEW_DAYS: i64 = 30;
/// DNS name in the server certificate.
pub const ADMIN_HOSTNAME: &str = "localhost";

/// Admin CA and loopback server certificate.
#[derive(Debug, Clone)]
pub struct AdminTls {
    /// Local admin CA.
    pub ca: CertAndKey,
    /// Loopback server certificate.
    pub server: CertAndKey,
}

/// Subject `(CN, O)` of the admin CA.
pub fn admin_ca_subject(identity: &ApplianceIdentity) -> (String, String) {
    (
        format!("vOPNsense Local Admin CA ({})", identity.short_id),
        format!("vOPNsense appliance {}", identity.root_uuid_prefix),
    )
}

/// The only names the admin CA may issue for.
pub fn admin_permitted_names() -> PermittedNames {
    PermittedNames {
        dns_names: vec![ADMIN_HOSTNAME.to_owned()],
        ip_addresses: vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
    }
}

fn server_request() -> LeafRequest {
    LeafRequest {
        common_name: ADMIN_HOSTNAME.to_owned(),
        dns_names: vec![ADMIN_HOSTNAME.to_owned()],
        ip_addresses: vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
        purpose: LeafPurpose::Server,
        validity_days: ADMIN_SERVER_VALIDITY_DAYS,
    }
}

impl AdminTls {
    /// Generates a new name-constrained admin CA (ECDSA P-256) and server
    /// certificate.
    pub fn generate(identity: &ApplianceIdentity, now: OffsetDateTime) -> Result<Self, CertError> {
        let (cn, o) = admin_ca_subject(identity);
        let ca = self_signed_constrained_ca(
            &KeyGenerator::ecdsa_only(),
            CaAlgorithm::EcdsaP256,
            &cn,
            &o,
            ADMIN_CA_VALIDITY_DAYS,
            &admin_permitted_names(),
            now,
        )?;
        let server = issue_leaf(&ca, &server_request(), now)?;
        Ok(AdminTls { ca, server })
    }

    /// Issues a fresh server certificate from the existing admin CA.
    pub fn reissue_server(&self, now: OffsetDateTime) -> Result<Self, CertError> {
        Ok(AdminTls {
            ca: self.ca.clone(),
            server: issue_leaf(&self.ca, &server_request(), now)?,
        })
    }

    /// True when the server certificate expires within
    /// [`ADMIN_SERVER_RENEW_DAYS`] (or cannot be parsed).
    pub fn server_needs_reissue(&self, now: OffsetDateTime) -> bool {
        match self.server.info().and_then(|i| i.not_after_dt()) {
            Ok(na) => na - now < Duration::days(ADMIN_SERVER_RENEW_DAYS),
            Err(_) => true,
        }
    }

    /// Fingerprint of the server certificate (shown on the login page).
    pub fn server_fingerprint(&self) -> Fingerprint {
        Fingerprint::of_der(&self.server.cert_der)
    }

    /// Fingerprint of the admin CA (shown by "Trust local admin certificate").
    pub fn ca_fingerprint(&self) -> Fingerprint {
        Fingerprint::of_der(&self.ca.cert_der)
    }

    /// rustls server config for `127.0.0.1:47443` / `[::1]:47443`.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, CertError> {
        server_config(&self.server, &self.ca.cert_der, TLS12_AND_13)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::tests::ident;
    use crate::tls::test_support::handshake;
    use crate::tls::{client_config, server_config};

    #[test]
    fn loopback_certificate() {
        let now = OffsetDateTime::now_utc();
        let a = AdminTls::generate(&ident(), now).expect("admin");
        let si = a.server.info().expect("info");
        assert_eq!(si.san_dns, vec!["localhost".to_owned()]);
        assert_eq!(
            si.san_ip,
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert!(si.eku_server_auth && !si.is_ca);
        let ci = a.ca.info().expect("ca");
        assert!(ci.subject.contains("Local Admin CA (abc)"));
        assert!(!ci.subject.contains("Inspection"));
        assert_ne!(a.server_fingerprint(), a.ca_fingerprint());
        assert!(!a.server_needs_reissue(now));
        assert!(a.server_needs_reissue(now + Duration::days(380)));
        let b = a.reissue_server(now).expect("reissue");
        assert_eq!(b.ca.cert_der, a.ca.cert_der);
        assert_ne!(b.server.cert_der, a.server.cert_der);
        let mut broken = a.clone();
        broken.server.cert_der = vec![1];
        assert!(broken.server_needs_reissue(now));
    }

    #[test]
    fn browser_style_handshake() {
        let now = OffsetDateTime::now_utc();
        let a = AdminTls::generate(&ident(), now).expect("admin");
        let server = a.server_config().expect("server");
        let client = client_config(&a.ca.cert_der, None, TLS12_AND_13).expect("client");
        for name in ["127.0.0.1", "::1", "localhost"] {
            handshake(client.clone(), server.clone(), name).expect(name);
        }
        // a name outside the certificate fails
        assert!(handshake(client, server.clone(), "example.com").is_err());
        // a browser that does not trust the admin CA fails
        let other = AdminTls::generate(&ident(), now).expect("other");
        let untrusting = client_config(&other.ca.cert_der, None, TLS12_AND_13).expect("client");
        assert!(handshake(untrusting, server, "127.0.0.1").is_err());
    }

    #[test]
    fn admin_ca_is_name_constrained() {
        let now = OffsetDateTime::now_utc();
        let a = AdminTls::generate(&ident(), now).expect("admin");
        let (_, cert) = x509_parser::parse_x509_certificate(&a.ca.cert_der).expect("parse");
        let ext = cert
            .extensions()
            .iter()
            .find(|e| e.oid == x509_parser::oid_registry::OID_X509_EXT_NAME_CONSTRAINTS)
            .expect("nameConstraints present");
        assert!(ext.critical);
        // a leaf the (leaked) admin CA mints for another name is rejected
        let client = client_config(&a.ca.cert_der, None, TLS12_AND_13).expect("client");
        for (name, req) in [
            (
                "bank.example",
                LeafRequest {
                    common_name: "bank.example".into(),
                    dns_names: vec!["bank.example".into()],
                    ip_addresses: vec![],
                    purpose: LeafPurpose::Server,
                    validity_days: 30,
                },
            ),
            (
                "10.0.0.1",
                LeafRequest {
                    common_name: "evil".into(),
                    dns_names: vec![],
                    ip_addresses: vec!["10.0.0.1".parse().expect("ip")],
                    purpose: LeafPurpose::Server,
                    validity_days: 30,
                },
            ),
        ] {
            let leaf = issue_leaf(&a.ca, &req, now).expect("leaf");
            let server = server_config(&leaf, &a.ca.cert_der, TLS12_AND_13).expect("server");
            assert!(handshake(client.clone(), server, name).is_err(), "{name}");
        }
        // empty or invalid permitted sets are refused
        let g = KeyGenerator::ecdsa_only();
        assert!(
            self_signed_constrained_ca(
                &g,
                CaAlgorithm::EcdsaP256,
                "CA",
                "O",
                10,
                &PermittedNames::default(),
                now
            )
            .is_err()
        );
        let bad = PermittedNames {
            dns_names: vec!["bad name".into()],
            ip_addresses: vec![],
        };
        assert!(
            self_signed_constrained_ca(&g, CaAlgorithm::EcdsaP256, "CA", "O", 10, &bad, now)
                .is_err()
        );
    }
}
