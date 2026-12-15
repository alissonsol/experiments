//! Requirements: AV-002, AV-005, AV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c2353b-2756-4762-9394-8fda2a2e2620
//!
//! Facade over `vop-icapd`'s local control socket for the operations that
//! `vop-icapd` owns (design 17.2, 17.3):
//!
//! * `GET /v1/limits` → `POST /v1/limits/probe` on icapd, which probes the
//!   effective AV limits with generated fixtures through its internal clamd
//!   client and returns [`EffectiveLimits`];
//! * `GET /v1/quarantine` → `GET /v1/quarantine`;
//! * `POST /v1/quarantine/{id}/reinspect` → same path;
//! * `DELETE /v1/quarantine/{id}` → same path.
//!
//! Responses are decoded into the contract types, so a malformed answer
//! from icapd is reported instead of forwarded.
//!
//! The limits probe scans incompressible fixtures at limit-1, limit and
//! limit+1 (limits up to 4 GiB) and takes minutes, so it runs with its own
//! timeout ([`DEFAULT_LIMITS_PROBE_TIMEOUT`], `[icapd]
//! limits_probe_timeout_secs`); quarantine calls keep the client default.

use crate::error::GuestdError;
use crate::sys::{ControlRequest, IcapdControl};
use serde::de::DeserializeOwned;
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::guest::{EffectiveLimits, QuarantineList};
use vop_domain::QuarantineId;
use vop_domain::cache::QuarantineItem;

/// icapd control paths.
pub mod icapd_paths {
    /// Limits probe.
    pub const LIMITS_PROBE: &str = "/v1/limits/probe";
    /// Quarantine list.
    pub const QUARANTINE: &str = "/v1/quarantine";
}

/// Default timeout of the limits probe call.
pub const DEFAULT_LIMITS_PROBE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Facade.
pub struct IcapdFacade {
    ctl: Arc<dyn IcapdControl>,
    limits_timeout: Duration,
}

impl std::fmt::Debug for IcapdFacade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IcapdFacade").finish_non_exhaustive()
    }
}

impl IcapdFacade {
    /// Creates the facade (limits probe timeout
    /// [`DEFAULT_LIMITS_PROBE_TIMEOUT`]).
    pub fn new(ctl: Arc<dyn IcapdControl>) -> IcapdFacade {
        IcapdFacade {
            ctl,
            limits_timeout: DEFAULT_LIMITS_PROBE_TIMEOUT,
        }
    }

    /// Sets the limits probe timeout.
    pub fn with_limits_timeout(mut self, timeout: Duration) -> IcapdFacade {
        self.limits_timeout = timeout;
        self
    }

    async fn call(&self, method: &str, path: String) -> Result<Vec<u8>, GuestdError> {
        self.call_with(method, path, None).await
    }

    async fn call_with(
        &self,
        method: &str,
        path: String,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, GuestdError> {
        let resp = self
            .ctl
            .call(ControlRequest {
                method: method.into(),
                path: path.clone(),
                body: None,
                timeout,
            })
            .await
            .map_err(|e| GuestdError::Unavailable(format!("vop-icapd: {e}")))?;
        match resp.status {
            200..=299 => Ok(resp.body),
            404 => Err(GuestdError::NotFound(path)),
            s => Err(GuestdError::Unavailable(format!(
                "vop-icapd {method} {path} returned {s}: {}",
                String::from_utf8_lossy(&resp.body)
                    .chars()
                    .take(200)
                    .collect::<String>()
            ))),
        }
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: String,
    ) -> Result<T, GuestdError> {
        self.json_with(method, path, None).await
    }

    async fn json_with<T: DeserializeOwned>(
        &self,
        method: &str,
        path: String,
        timeout: Option<Duration>,
    ) -> Result<T, GuestdError> {
        let body = self.call_with(method, path, timeout).await?;
        serde_json::from_slice(&body).map_err(|e| GuestdError::parse("vop-icapd response", e))
    }

    /// Runs the effective-limits probe (with the long probe timeout).
    pub async fn limits(&self) -> Result<EffectiveLimits, GuestdError> {
        self.json_with(
            "POST",
            icapd_paths::LIMITS_PROBE.into(),
            Some(self.limits_timeout),
        )
        .await
    }

    /// Lists quarantine items.
    pub async fn quarantine(&self) -> Result<QuarantineList, GuestdError> {
        self.json("GET", icapd_paths::QUARANTINE.into()).await
    }

    /// Starts a reinspection.
    pub async fn reinspect(&self, id: &str) -> Result<QuarantineItem, GuestdError> {
        let id = parse_id(id)?;
        self.json(
            "POST",
            format!("{}/{id}/reinspect", icapd_paths::QUARANTINE),
        )
        .await
    }

    /// Deletes a quarantine item.
    pub async fn delete(&self, id: &str) -> Result<(), GuestdError> {
        let id = parse_id(id)?;
        self.call("DELETE", format!("{}/{id}", icapd_paths::QUARANTINE))
            .await
            .map(|_| ())
    }
}

fn parse_id(id: &str) -> Result<QuarantineId, GuestdError> {
    id.parse()
        .map_err(|_| GuestdError::BadRequest(format!("invalid quarantine id {id:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::fake::FakeIcapd;
    use vop_domain::cache::{QuarantineReason, QuarantineState};
    use vop_domain::config::AvLimits;
    use vop_domain::units::{Bytes, UtcTimestamp};

    #[tokio::test]
    async fn forwards_and_decodes() {
        let fake = Arc::new(FakeIcapd::default());
        let f = IcapdFacade::new(fake.clone());
        assert!(matches!(f.limits().await, Err(GuestdError::Unavailable(_))));
        let l = AvLimits::proposal(Bytes::from_mib(100));
        let eff = EffectiveLimits {
            configured: l.clone(),
            observed: l,
            verified_at: UtcTimestamp(1),
            clamav_version: "1.5".into(),
            signature_version: "27500".into(),
            mismatches: vec![],
            provenance: Default::default(),
            supported_formats: vec![],
        };
        fake.reply(
            "POST",
            "/v1/limits/probe",
            200,
            &serde_json::to_string(&eff).expect("json"),
        );
        assert_eq!(f.limits().await.expect("limits"), eff);
        fake.reply("GET", "/v1/quarantine", 200, "{bad");
        assert!(matches!(
            f.quarantine().await,
            Err(GuestdError::Parse { .. })
        ));
        let list = QuarantineList {
            items: vec![],
            used: Bytes(0),
            quota: Bytes::from_gib(1),
        };
        fake.reply(
            "GET",
            "/v1/quarantine",
            200,
            &serde_json::to_string(&list).expect("json"),
        );
        assert_eq!(f.quarantine().await.expect("q"), list);
        let id = QuarantineId::new();
        let item = QuarantineItem {
            id,
            key_hash: "k".into(),
            sanitized_url: "http://x/a".into(),
            origin_host: "x".into(),
            size: Bytes(1),
            declared_length: None,
            stored_at: UtcTimestamp(1),
            reason: QuarantineReason::KnownOversize,
            state: QuarantineState::Reinspecting,
            last_reinspect_at: None,
            last_outcome: None,
        };
        fake.reply(
            "POST",
            &format!("/v1/quarantine/{id}/reinspect"),
            202,
            &serde_json::to_string(&item).expect("json"),
        );
        assert_eq!(f.reinspect(&id.to_string()).await.expect("re"), item);
        fake.reply("DELETE", &format!("/v1/quarantine/{id}"), 404, "");
        assert!(matches!(
            f.delete(&id.to_string()).await,
            Err(GuestdError::NotFound(_))
        ));
        fake.reply("DELETE", &format!("/v1/quarantine/{id}"), 500, "boom");
        assert!(matches!(
            f.delete(&id.to_string()).await,
            Err(GuestdError::Unavailable(_))
        ));
        fake.reply("DELETE", &format!("/v1/quarantine/{id}"), 204, "");
        f.delete(&id.to_string()).await.expect("delete");
        assert!(matches!(
            f.delete("../etc").await,
            Err(GuestdError::BadRequest(_))
        ));
        let calls = fake.calls();
        assert_eq!(calls.len(), 8);
        assert_eq!(calls[0].timeout, Some(DEFAULT_LIMITS_PROBE_TIMEOUT));
        assert!(
            calls
                .iter()
                .filter(|c| c.path.starts_with("/v1/quarantine"))
                .all(|c| c.timeout.is_none())
        );
        let f2 = IcapdFacade::new(fake.clone()).with_limits_timeout(Duration::from_secs(60));
        f2.limits().await.expect("limits");
        assert_eq!(
            fake.calls().last().and_then(|c| c.timeout),
            Some(Duration::from_secs(60))
        );
        assert!(format!("{f:?}").contains("IcapdFacade"));
    }
}
