//! Requirements: APP-001, FAIL-001, PRX-005, CACHE-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42dd3092-5aaa-40d1-8754-6fc6c63e564d
//!
//! Connections to the guest (design 4.1, 8): the mTLS agent `vop-guestd`
//! and the OPNsense REST API. Both exist only after enrollment, so the
//! application holds them in [`GuestLink`] / [`OpnApiLink`] slots that the
//! lifecycle area fills once the guest is reachable and clears when it is
//! stopped. Typed calls use [`vop_opnsense::guest_client::GuestClient`];
//! guest endpoints without a typed wrapper (files, kill-states, cache
//! admission) go through [`GuestLink::call_json`] over the same mTLS
//! `reqwest` client. Tests point both links at local `127.0.0.1` servers.

use parking_lot::RwLock;
use reqwest::{Method, Url};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_opnsense::api::OpnApiClient;
use vop_opnsense::guest_client::GuestClient;

/// Guest link failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuestError {
    /// No enrolled guest connection.
    #[error("the guest is not connected")]
    NotConnected,
    /// Transport or TLS failure.
    #[error("guest transport: {0}")]
    Transport(String),
    /// Non-success status.
    #[error("guest answered HTTP {status} for {path}")]
    Http {
        /// Status.
        status: u16,
        /// Path.
        path: String,
    },
    /// Undecodable response.
    #[error("guest response for {path} undecodable: {reason}")]
    Decode {
        /// Path.
        path: String,
        /// Reason.
        reason: String,
    },
}

impl From<GuestError> for ApiError {
    fn from(e: GuestError) -> Self {
        let code = match e {
            GuestError::NotConnected | GuestError::Transport(_) => ApiErrorCode::ServiceUnavailable,
            GuestError::Http { .. } | GuestError::Decode { .. } => ApiErrorCode::Internal,
        };
        ApiError::new(code, e.to_string())
    }
}

#[derive(Debug, Clone)]
struct Endpoint {
    base: Url,
    http: reqwest::Client,
    typed: Arc<GuestClient>,
}

/// Slot for the `vop-guestd` connection.
#[derive(Debug, Default)]
pub struct GuestLink {
    inner: RwLock<Option<Endpoint>>,
}

impl GuestLink {
    /// An empty (not connected) link.
    pub fn new() -> Self {
        Self::default()
    }

    /// Connects over mTLS to `https://<addr>:<port>/` (server verified
    /// against the management CA, controller client certificate).
    pub fn connect_mtls(
        &self,
        addr: std::net::IpAddr,
        port: u16,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<(), GuestError> {
        let tls = vop_opnsense::tls::mtls_client_config(ca_pem, cert_pem, key_pem)
            .map_err(|e| GuestError::Transport(e.to_string()))?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| GuestError::Transport(e.to_string()))?;
        let host = match addr {
            std::net::IpAddr::V4(a) => a.to_string(),
            std::net::IpAddr::V6(a) => format!("[{a}]"),
        };
        let base = Url::parse(&format!("https://{host}:{port}/"))
            .map_err(|e| GuestError::Transport(e.to_string()))?;
        self.set(base, http);
        Ok(())
    }

    /// Installs an endpoint over a caller-provided client (tests).
    pub fn set(&self, base: Url, http: reqwest::Client) {
        let typed = Arc::new(GuestClient::with_client(base.clone(), http.clone()));
        *self.inner.write() = Some(Endpoint { base, http, typed });
    }

    /// Drops the connection (guest stopped or re-enrolling).
    pub fn clear(&self) {
        *self.inner.write() = None;
    }

    /// True when an endpoint is installed.
    pub fn is_connected(&self) -> bool {
        self.inner.read().is_some()
    }

    /// The typed client.
    pub fn client(&self) -> Result<Arc<GuestClient>, GuestError> {
        self.inner
            .read()
            .as_ref()
            .map(|e| e.typed.clone())
            .ok_or(GuestError::NotConnected)
    }

    /// Calls a guest endpoint with an optional JSON body and returns the
    /// JSON answer (`null` for an empty body).
    pub async fn call_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, GuestError> {
        let ep = self.inner.read().clone().ok_or(GuestError::NotConnected)?;
        let url = ep
            .base
            .join(path)
            .map_err(|e| GuestError::Transport(e.to_string()))?;
        let mut req = ep
            .http
            .request(method, url)
            .timeout(Duration::from_secs(120));
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| GuestError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(GuestError::Http {
                status,
                path: path.to_owned(),
            });
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| GuestError::Transport(e.to_string()))?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&bytes).map_err(|e| GuestError::Decode {
            path: path.to_owned(),
            reason: e.to_string(),
        })
    }
}

/// Slot for the OPNsense REST API client.
#[derive(Debug, Default)]
pub struct OpnApiLink {
    inner: RwLock<Option<Arc<OpnApiClient>>>,
}

impl OpnApiLink {
    /// An empty link.
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs the client.
    pub fn set(&self, client: OpnApiClient) {
        *self.inner.write() = Some(Arc::new(client));
    }

    /// Drops the client.
    pub fn clear(&self) {
        *self.inner.write() = None;
    }

    /// The client.
    pub fn client(&self) -> Result<Arc<OpnApiClient>, GuestError> {
        self.inner.read().clone().ok_or(GuestError::NotConnected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn json_calls_and_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/kill-states"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"killed": 3})),
            )
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/empty"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/bad"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{not json"))
            .mount(&server)
            .await;
        let link = GuestLink::new();
        assert_eq!(
            link.call_json(Method::GET, "v1/x", None).await,
            Err(GuestError::NotConnected)
        );
        assert!(link.client().is_err());
        let base = Url::parse(&format!("{}/", server.uri())).expect("url");
        link.set(base, reqwest::Client::new());
        assert!(link.is_connected() && link.client().is_ok());
        let v = link
            .call_json(
                Method::POST,
                "v1/kill-states",
                Some(&serde_json::json!({"src": "10.0.0.1"})),
            )
            .await
            .expect("ok");
        assert_eq!(v["killed"], 3);
        assert_eq!(
            link.call_json(Method::DELETE, "v1/empty", None).await,
            Ok(Value::Null)
        );
        assert!(matches!(
            link.call_json(Method::GET, "v1/bad", None).await,
            Err(GuestError::Decode { .. })
        ));
        let e = link
            .call_json(Method::GET, "v1/missing", None)
            .await
            .expect_err("404");
        assert!(matches!(e, GuestError::Http { status: 404, .. }));
        assert_eq!(ApiError::from(e).code, ApiErrorCode::Internal);
        assert_eq!(
            ApiError::from(GuestError::NotConnected).code,
            ApiErrorCode::ServiceUnavailable
        );
        link.clear();
        assert!(!link.is_connected());
        // Unreachable endpoint.
        link.set(
            Url::parse("http://127.0.0.1:9/").expect("url"),
            reqwest::Client::new(),
        );
        assert!(matches!(
            link.call_json(Method::GET, "v1/x", None).await,
            Err(GuestError::Transport(_))
        ));
        assert!(
            link.connect_mtls("127.0.0.1".parse().expect("ip"), 8443, "bad", "bad", "bad")
                .is_err()
        );
    }

    #[test]
    fn opn_link_slot() {
        let link = OpnApiLink::new();
        assert!(link.client().is_err());
        let creds = vop_opnsense::api::ApiCredentials {
            key: "k".into(),
            secret: vop_domain::secret::Secret::new("s".into()),
        };
        link.set(OpnApiClient::with_client(
            Url::parse("https://192.0.2.1/").expect("url"),
            creds,
            reqwest::Client::new(),
        ));
        assert!(link.client().is_ok());
        link.clear();
        assert!(link.client().is_err());
    }
}
