//! Requirements: APP-003, CERT-001, CERT-004, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420200fe-e714-4d8d-8c14-28df0f5b13c3
//!
//! Management-network mutual TLS (design 11.5) and the probe-origin CA
//! (design 15.5 fallback):
//!
//! * the **mgmt CA** (`ca/mtls/`) issues the `vop-guestd` server
//!   certificate for the guest's mgmt IP and the controller's client
//!   certificate (the client key is held only by the controller);
//! * [`guestd_server_config`] requires a client certificate from the mgmt
//!   CA; [`controller_client_config`] trusts only the mgmt CA and presents
//!   the controller certificate;
//! * the **probe-origin CA** helpers ([`generate_probe_origin_ca`],
//!   [`issue_probe_origin_server`]) are an unused legacy fallback: the
//!   design-15.5 origin on `127.0.0.2:8444` was superseded by vop-guestd's
//!   probe origin on each gateway address, port 443, whose CA and leaf the
//!   guest generates itself (guestd `probe_origin.rs`, live 26.7).
//!
//! All three CAs are ECDSA P-256, distinct from each other and from the
//! inspection CA (CERT-001).

use crate::ca::ApplianceIdentity;
use crate::error::CertError;
use crate::issue::{
    CertAndKey, LeafPurpose, LeafRequest, PermittedNames, issue_leaf, self_signed_ca,
    self_signed_constrained_ca,
};
use crate::keys::KeyGenerator;
use crate::tls::{TLS13_ONLY, client_config, server_config_mtls};
use rustls::{ClientConfig, ServerConfig};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use time::OffsetDateTime;
use vop_domain::config::CaAlgorithm;

/// Mgmt CA validity (10 years).
pub const MGMT_CA_VALIDITY_DAYS: u32 = 3650;
/// Validity of the guestd server and controller client certificates.
pub const MGMT_LEAF_VALIDITY_DAYS: u32 = 825;
/// DNS name in the guestd server certificate (in addition to the IP).
pub const GUESTD_DNS_NAME: &str = "vop-guestd.mgmt.vopnsense.internal";
/// Common name of the controller client certificate.
pub const CONTROLLER_CLIENT_CN: &str = "vopnsensed controller";
/// Probe host name (design 15.5).
pub const PROBE_HOST: &str = "enroll-probe.vopnsense.internal";
/// Address of the probe-origin fallback listener.
pub const PROBE_ORIGIN_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// Probe-origin CA validity.
pub const PROBE_ORIGIN_CA_VALIDITY_DAYS: u32 = 3650;
/// Probe-origin leaf validity.
pub const PROBE_ORIGIN_LEAF_VALIDITY_DAYS: u32 = 397;

/// Generates the mgmt mTLS CA.
pub fn generate_mgmt_ca(
    identity: &ApplianceIdentity,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    self_signed_ca(
        &KeyGenerator::ecdsa_only(),
        CaAlgorithm::EcdsaP256,
        &format!("vOPNsense Management CA ({})", identity.short_id),
        &format!("vOPNsense appliance {}", identity.root_uuid_prefix),
        MGMT_CA_VALIDITY_DAYS,
        now,
    )
}

fn check_unicast(ip: IpAddr) -> Result<(), CertError> {
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(CertError::param("mgmt_ip", "must be a unicast address"));
    }
    Ok(())
}

/// Issues the `vop-guestd` server certificate for the guest mgmt address.
pub fn issue_guestd_server(
    mgmt_ca: &CertAndKey,
    mgmt_ip: IpAddr,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    check_unicast(mgmt_ip)?;
    issue_leaf(
        mgmt_ca,
        &LeafRequest {
            common_name: GUESTD_DNS_NAME.to_owned(),
            dns_names: vec![GUESTD_DNS_NAME.to_owned()],
            ip_addresses: vec![mgmt_ip],
            purpose: LeafPurpose::Server,
            validity_days: MGMT_LEAF_VALIDITY_DAYS,
        },
        now,
    )
}

/// Issues the controller's client certificate.
pub fn issue_controller_client(
    mgmt_ca: &CertAndKey,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    issue_leaf(
        mgmt_ca,
        &LeafRequest {
            common_name: CONTROLLER_CLIENT_CN.to_owned(),
            dns_names: Vec::new(),
            ip_addresses: Vec::new(),
            purpose: LeafPurpose::Client,
            validity_days: MGMT_LEAF_VALIDITY_DAYS,
        },
        now,
    )
}

/// `vop-guestd` server config: TLS 1.3, client certificate from the mgmt
/// CA required.
pub fn guestd_server_config(
    mgmt_ca_der: &[u8],
    server: &CertAndKey,
) -> Result<Arc<ServerConfig>, CertError> {
    server_config_mtls(server, mgmt_ca_der, mgmt_ca_der, TLS13_ONLY)
}

/// Controller client config: trusts only the mgmt CA and presents the
/// controller certificate. Connect with the mgmt IP as server name.
pub fn controller_client_config(
    mgmt_ca_der: &[u8],
    client: &CertAndKey,
) -> Result<Arc<ClientConfig>, CertError> {
    client_config(mgmt_ca_der, Some((client, mgmt_ca_der)), TLS13_ONLY)
}

/// Generates the probe-origin CA (design 15.5 fallback; added to Squid's
/// `tls_outgoing_options cafile`, never to clients). Name-constrained
/// (critical) to [`PROBE_HOST`] and [`PROBE_ORIGIN_ADDR`]`/32`.
pub fn generate_probe_origin_ca(
    identity: &ApplianceIdentity,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    self_signed_constrained_ca(
        &KeyGenerator::ecdsa_only(),
        CaAlgorithm::EcdsaP256,
        &format!("vOPNsense Probe Origin CA ({})", identity.short_id),
        &format!("vOPNsense appliance {}", identity.root_uuid_prefix),
        PROBE_ORIGIN_CA_VALIDITY_DAYS,
        &PermittedNames {
            dns_names: vec![PROBE_HOST.to_owned()],
            ip_addresses: vec![PROBE_ORIGIN_ADDR],
        },
        now,
    )
}

/// Issues the probe-origin server certificate for [`PROBE_HOST`] and
/// [`PROBE_ORIGIN_ADDR`].
pub fn issue_probe_origin_server(
    ca: &CertAndKey,
    now: OffsetDateTime,
) -> Result<CertAndKey, CertError> {
    issue_leaf(
        ca,
        &LeafRequest {
            common_name: PROBE_HOST.to_owned(),
            dns_names: vec![PROBE_HOST.to_owned()],
            ip_addresses: vec![PROBE_ORIGIN_ADDR],
            purpose: LeafPurpose::Server,
            validity_days: PROBE_ORIGIN_LEAF_VALIDITY_DAYS,
        },
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::tests::ident;
    use crate::tls::test_support::handshake;
    use crate::tls::{TLS12_AND_13, server_config};

    struct Pki {
        ca: CertAndKey,
        server: CertAndKey,
        client: CertAndKey,
    }

    fn pki(ip: IpAddr) -> Pki {
        let now = OffsetDateTime::now_utc();
        let ca = generate_mgmt_ca(&ident(), now).expect("ca");
        let server = issue_guestd_server(&ca, ip, now).expect("server");
        let client = issue_controller_client(&ca, now).expect("client");
        Pki { ca, server, client }
    }

    #[test]
    fn certificates() {
        let ip: IpAddr = "192.168.254.2".parse().expect("ip");
        let p = pki(ip);
        let s = p.server.info().expect("s");
        assert_eq!(s.san_ip, vec![ip]);
        assert_eq!(s.san_dns, vec![GUESTD_DNS_NAME.to_owned()]);
        assert!(s.eku_server_auth && !s.eku_client_auth);
        let c = p.client.info().expect("c");
        assert!(c.eku_client_auth && !c.eku_server_auth);
        assert!(p.ca.info().expect("ca").subject.contains("Management CA"));
        let now = OffsetDateTime::now_utc();
        for bad in ["0.0.0.0", "255.255.255.255", "ff02::1", "::"] {
            assert!(
                issue_guestd_server(&p.ca, bad.parse().expect("ip"), now).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn mtls_accept_and_reject() {
        let ip: IpAddr = "192.168.254.2".parse().expect("ip");
        let p = pki(ip);
        let server = guestd_server_config(&p.ca.cert_der, &p.server).expect("server cfg");
        let client = controller_client_config(&p.ca.cert_der, &p.client).expect("client cfg");
        // accept
        assert_eq!(
            handshake(client.clone(), server.clone(), "192.168.254.2").expect("mtls"),
            b"ping"
        );
        handshake(client.clone(), server.clone(), GUESTD_DNS_NAME).expect("dns name");
        // wrong server name
        assert!(handshake(client, server.clone(), "192.168.254.3").is_err());
        // client without certificate
        let anon = client_config(&p.ca.cert_der, None, TLS13_ONLY).expect("anon");
        assert!(handshake(anon, server.clone(), "192.168.254.2").is_err());
        // client certificate from another CA
        let other = pki(ip);
        let foreign = client_config(
            &p.ca.cert_der,
            Some((&other.client, &other.ca.cert_der)),
            TLS13_ONLY,
        )
        .expect("foreign");
        assert!(handshake(foreign, server.clone(), "192.168.254.2").is_err());
        // controller that trusts another CA rejects this guestd
        let wrong_trust = controller_client_config(&other.ca.cert_der, &other.client).expect("cfg");
        assert!(handshake(wrong_trust, server, "192.168.254.2").is_err());
        // a server certificate used as a client certificate is rejected (EKU)
        let misuse = client_config(
            &p.ca.cert_der,
            Some((&p.server, &p.ca.cert_der)),
            TLS13_ONLY,
        )
        .expect("misuse");
        let server = guestd_server_config(&p.ca.cert_der, &p.server).expect("server cfg");
        assert!(handshake(misuse, server, "192.168.254.2").is_err());
    }

    #[test]
    fn probe_origin() {
        let now = OffsetDateTime::now_utc();
        let ca = generate_probe_origin_ca(&ident(), now).expect("ca");
        let leaf = issue_probe_origin_server(&ca, now).expect("leaf");
        let i = leaf.info().expect("i");
        assert_eq!(i.san_dns, vec![PROBE_HOST.to_owned()]);
        assert_eq!(i.san_ip, vec![PROBE_ORIGIN_ADDR]);
        let server = server_config(&leaf, &ca.cert_der, TLS12_AND_13).expect("server");
        let squid_like = client_config(&ca.cert_der, None, TLS12_AND_13).expect("client");
        handshake(squid_like.clone(), server.clone(), PROBE_HOST).expect("probe origin handshake");
        handshake(squid_like.clone(), server, "127.0.0.2").expect("probe origin by address");
        // the probe-origin CA cannot vouch for any other origin
        let evil = issue_leaf(
            &ca,
            &LeafRequest {
                common_name: "origin.example".into(),
                dns_names: vec!["origin.example".into()],
                ip_addresses: vec![],
                purpose: LeafPurpose::Server,
                validity_days: 30,
            },
            now,
        )
        .expect("leaf");
        let evil_server = server_config(&evil, &ca.cert_der, TLS12_AND_13).expect("server");
        assert!(handshake(squid_like, evil_server, "origin.example").is_err());
        let mgmt = generate_mgmt_ca(&ident(), now).expect("mgmt");
        assert_ne!(mgmt.cert_der, ca.cert_der);
    }
}
