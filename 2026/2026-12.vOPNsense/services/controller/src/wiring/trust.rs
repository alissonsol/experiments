//! Requirements: CERT-001, CERT-002, CERT-005, PRX-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4215fd21-8dc7-40a8-b31e-85b48964aedc
//!
//! The production [`TrustStorePort`]: `PUT /v1/trust/inspection-ca` on
//! `vop-guestd` (design 16.1, 16.4). The update carries every distributed
//! certificate, at most the signing key, and the Squid model apply
//! (`template reload OPNsense/Proxy`, `proxy restart`) while the proxy
//! runs; a stopped proxy reads the files when the pipeline starts it. The
//! signing pair was validated (`vop_certs::ca::validate_pair`) by the CA
//! area before the key left the store; here the contract form is
//! validated, and the answer must show exactly the requested entries.
//! A failed key withdrawal (HTTP 500 from guestd while scrubbing backups)
//! is reported as such; the CA area keeps the distribution pending and
//! retries it.

use std::sync::Weak;

use async_trait::async_trait;
use vop_contracts::guest::{
    GuestServiceName, InspectionCaCert, InspectionCaKey, InspectionTrustResult,
    InspectionTrustUpdate,
};
use vop_opnsense::guest_client::GuestClientError;

use crate::app::AppContext;
use crate::areas::proxy_ca_cache::ca::{TrustStorePort, TrustStoreUpdate};

/// Converts the CA area's update into the guest contract body.
pub fn to_contract(
    update: &TrustStoreUpdate,
    proxy_running: bool,
) -> Result<InspectionTrustUpdate, String> {
    let mut trusted = Vec::with_capacity(update.trusted.len());
    for c in &update.trusted {
        trusted.push(
            InspectionCaCert::new(c.generation, c.cert_pem.clone())
                .map_err(|e| format!("generation {}: {e}", c.generation))?,
        );
    }
    let body = InspectionTrustUpdate {
        trusted,
        signing: update.signing.as_ref().map(|s| InspectionCaKey {
            generation: s.generation,
            key_pem: s.key_pem.expose().clone(),
        }),
        // A restart of a stopped proxy fails its status verification (live
        // 26.7: the first distribution precedes the proxy model).
        reloads: if proxy_running {
            vop_opnsense::compat::proxy_apply().to_vec()
        } else {
            Vec::new()
        },
    };
    body.validate().map_err(|e| e.to_string())?;
    Ok(body)
}

/// Describes a guest error; never includes the request body.
pub fn describe(e: &GuestClientError, withdrawing: bool) -> String {
    match e {
        GuestClientError::Http { status: 500, .. } if withdrawing => {
            "the guest could not finish removing the inspection CA key (backups or derived key files); the removal is retried"
                .to_owned()
        }
        other => other.to_string(),
    }
}

/// Checks the guest's answer against the request.
pub fn check_result(body: &InspectionTrustUpdate, r: &InspectionTrustResult) -> Result<(), String> {
    if !r.apply.applied {
        let failed: Vec<String> = r
            .apply
            .reloads
            .iter()
            .filter(|x| !x.ok)
            .map(|x| x.action.clone())
            .collect();
        return Err(format!(
            "the guest did not apply the trust store (reloads failed: {}){}",
            failed.join(", "),
            if r.apply.rolled_back {
                "; it restored its backup"
            } else {
                ""
            }
        ));
    }
    if !r.status.matches(body) {
        return Err(
            "the guest trust store does not hold the requested CA entries after the update"
                .to_owned(),
        );
    }
    if body.signing.is_none() && !r.status.key_absent() {
        return Err("the guest still holds an inspection CA key".to_owned());
    }
    Ok(())
}

/// `PUT /v1/trust/inspection-ca` over the controller's guest link.
#[derive(Debug, Clone)]
pub struct GuestTrustStore {
    ctx: Weak<AppContext>,
}

impl GuestTrustStore {
    /// A port over `ctx`'s guest link.
    pub fn new(ctx: Weak<AppContext>) -> Self {
        GuestTrustStore { ctx }
    }
}

#[async_trait]
impl TrustStorePort for GuestTrustStore {
    async fn apply(&self, update: &TrustStoreUpdate) -> Result<(), String> {
        let ctx = self
            .ctx
            .upgrade()
            .ok_or_else(|| "the controller is stopping".to_owned())?;
        let client = ctx.ports.guest.client().map_err(|e| e.to_string())?;
        let proxy_running = client.health().await.is_ok_and(|h| {
            h.services
                .iter()
                .any(|s| s.name == GuestServiceName::Squid && s.running)
        });
        let body = to_contract(update, proxy_running)?;
        let r = client
            .set_inspection_trust(&body)
            .await
            .map_err(|e| describe(&e, body.signing.is_none()))?;
        check_result(&body, &r)
    }
}
