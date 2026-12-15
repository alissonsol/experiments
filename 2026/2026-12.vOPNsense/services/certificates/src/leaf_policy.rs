//! Requirements: CERT-001, PRX-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4299a22a-07bb-4f40-abca-283f5e558df8
//!
//! Leaf (origin-mimicking) certificate policy for inspection (design 16.1,
//! FG-04): a leaf minted for an origin must carry a SAN and `serverAuth`,
//! must not be a CA, must be signed by the inspection CA, and its validity
//! must be bounded: `notAfter <= min(origin notAfter, CA notAfter)`.
//!
//! The FG-04 qualification feeds real Squid-minted leaves through
//! [`check_leaf`]; the controller uses [`leaf_not_after_bound`] for its own
//! leaves.

use crate::certinfo::{info_of, parse_x509};
use crate::error::CertError;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// The later of two instants never wins: returns `min(requested, ca_not_after)`.
pub fn max_leaf_not_after(
    requested: OffsetDateTime,
    ca_not_after: OffsetDateTime,
) -> OffsetDateTime {
    requested.min(ca_not_after)
}

/// Upper bound of a leaf's `notAfter` for an origin: `min(origin, CA)`.
pub fn leaf_not_after_bound(
    origin_not_after: OffsetDateTime,
    ca_not_after: OffsetDateTime,
) -> OffsetDateTime {
    origin_not_after.min(ca_not_after)
}

/// One violation of the leaf policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum LeafViolation {
    /// `notAfter` later than the bound (seconds since the epoch).
    ValidityExceedsBound {
        /// Leaf notAfter.
        leaf_not_after: i64,
        /// min(origin, CA) notAfter.
        bound: i64,
    },
    /// `notBefore` earlier than the CA's `notBefore`. Only reported when
    /// [`LeafCheckOptions::require_not_before_within_ca`] is set (Squid's
    /// `sslproxy_cert_adapt setValidBefore`); by default Squid mimics the
    /// origin's `notBefore`, which predates a fresh CA, and clients only
    /// check validity against the current time.
    StartsBeforeCa,
    /// No subjectAltName entry.
    MissingSan,
    /// No `serverAuth` EKU.
    MissingServerAuth,
    /// The leaf claims CA:TRUE.
    IsCa,
    /// Issuer name differs from the CA subject.
    WrongIssuer,
    /// The signature does not verify with the CA key.
    BadSignature,
}

/// Optional, stricter checks of [`check_leaf_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafCheckOptions {
    /// Also require `leaf notBefore >= CA notBefore` (opt in when Squid is
    /// configured with `sslproxy_cert_adapt setValidBefore`).
    pub require_not_before_within_ca: bool,
}

/// Checks a leaf certificate against the policy (design 16.1 / FG-04) with
/// the default options. Returns every violation found (empty = compliant).
/// Errors only for unparseable input.
pub fn check_leaf(
    leaf_der: &[u8],
    origin_not_after: OffsetDateTime,
    ca_der: &[u8],
) -> Result<Vec<LeafViolation>, CertError> {
    check_leaf_with(
        leaf_der,
        origin_not_after,
        ca_der,
        LeafCheckOptions::default(),
    )
}

/// [`check_leaf`] with explicit [`LeafCheckOptions`].
pub fn check_leaf_with(
    leaf_der: &[u8],
    origin_not_after: OffsetDateTime,
    ca_der: &[u8],
    options: LeafCheckOptions,
) -> Result<Vec<LeafViolation>, CertError> {
    let leaf = parse_x509(leaf_der)?;
    let ca = parse_x509(ca_der)?;
    let li = info_of(&leaf, leaf_der)?;
    let ci = info_of(&ca, ca_der)?;
    let mut out = Vec::new();
    let bound = leaf_not_after_bound(origin_not_after, ci.not_after_dt()?);
    let leaf_na = li.not_after_dt()?;
    if leaf_na > bound {
        out.push(LeafViolation::ValidityExceedsBound {
            leaf_not_after: leaf_na.unix_timestamp(),
            bound: bound.unix_timestamp(),
        });
    }
    if options.require_not_before_within_ca && li.not_before < ci.not_before {
        out.push(LeafViolation::StartsBeforeCa);
    }
    if li.san_dns.is_empty() && li.san_ip.is_empty() {
        out.push(LeafViolation::MissingSan);
    }
    if !li.eku_server_auth {
        out.push(LeafViolation::MissingServerAuth);
    }
    if li.is_ca {
        out.push(LeafViolation::IsCa);
    }
    if leaf.issuer().as_raw() != ca.subject().as_raw() {
        out.push(LeafViolation::WrongIssuer);
    }
    if leaf.verify_signature(Some(ca.public_key())).is_err() {
        out.push(LeafViolation::BadSignature);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issue::{LeafPurpose, LeafRequest, issue_leaf, self_signed_ca};
    use crate::keys::KeyGenerator;
    use time::Duration;
    use vop_domain::config::CaAlgorithm;

    #[test]
    fn bounds() {
        let a = OffsetDateTime::UNIX_EPOCH;
        let b = a + Duration::days(1);
        assert_eq!(max_leaf_not_after(b, a), a);
        assert_eq!(max_leaf_not_after(a, b), a);
        assert_eq!(leaf_not_after_bound(b, a), a);
    }

    #[test]
    fn compliant_and_violating_leaves() {
        let now = OffsetDateTime::now_utc();
        let g = KeyGenerator::ecdsa_only();
        let ca = self_signed_ca(&g, CaAlgorithm::EcdsaP256, "CA", "O", 100, now).expect("ca");
        let other = self_signed_ca(&g, CaAlgorithm::EcdsaP256, "Other", "O", 100, now).expect("ca");
        let req = LeafRequest {
            common_name: "origin.example".into(),
            dns_names: vec!["origin.example".into()],
            ip_addresses: vec![],
            purpose: LeafPurpose::Server,
            validity_days: 30,
        };
        let leaf = issue_leaf(&ca, &req, now).expect("leaf");
        let origin_na = now + Duration::days(60);
        assert_eq!(
            check_leaf(&leaf.cert_der, origin_na, &ca.cert_der).expect("check"),
            vec![]
        );

        // Origin expires earlier than the leaf.
        let v = check_leaf(&leaf.cert_der, now + Duration::days(10), &ca.cert_der).expect("check");
        assert!(matches!(
            v.as_slice(),
            [LeafViolation::ValidityExceedsBound { .. }]
        ));

        // Wrong CA: issuer and signature both fail.
        let v = check_leaf(&leaf.cert_der, origin_na, &other.cert_der).expect("check");
        assert!(
            v.contains(&LeafViolation::WrongIssuer) && v.contains(&LeafViolation::BadSignature)
        );

        // A client cert: no SAN, no serverAuth.
        let mut creq = req.clone();
        creq.purpose = LeafPurpose::Client;
        creq.dns_names.clear();
        let client = issue_leaf(&ca, &creq, now).expect("client");
        let v = check_leaf(&client.cert_der, origin_na, &ca.cert_der).expect("check");
        assert!(
            v.contains(&LeafViolation::MissingSan) && v.contains(&LeafViolation::MissingServerAuth)
        );

        // The CA itself as a "leaf".
        let v = check_leaf(&ca.cert_der, origin_na, &ca.cert_der).expect("check");
        assert!(v.contains(&LeafViolation::IsCa));

        // Leaf issued by a CA created later than the "ca" argument's notBefore.
        let late_ca = self_signed_ca(
            &g,
            CaAlgorithm::EcdsaP256,
            "CA",
            "O",
            100,
            now - Duration::days(1),
        )
        .expect("ca");
        let strict = LeafCheckOptions {
            require_not_before_within_ca: true,
        };
        let v =
            check_leaf_with(&leaf.cert_der, origin_na, &late_ca.cert_der, strict).expect("check");
        assert!(!v.contains(&LeafViolation::StartsBeforeCa));
        let future_ca = self_signed_ca(
            &g,
            CaAlgorithm::EcdsaP256,
            "CA",
            "O",
            100,
            now + Duration::days(1),
        )
        .expect("ca");
        // Default policy: notBefore predating the CA is not a violation
        // (Squid mimics the origin's notBefore).
        let v = check_leaf(&leaf.cert_der, origin_na, &future_ca.cert_der).expect("check");
        assert!(!v.contains(&LeafViolation::StartsBeforeCa));
        let v =
            check_leaf_with(&leaf.cert_der, origin_na, &future_ca.cert_der, strict).expect("check");
        assert!(v.contains(&LeafViolation::StartsBeforeCa));

        assert!(check_leaf(b"x", origin_na, &ca.cert_der).is_err());
        let json = serde_json::to_string(&LeafViolation::MissingSan).expect("json");
        assert_eq!(json, r#"{"kind":"missing_san"}"#);
    }
}
