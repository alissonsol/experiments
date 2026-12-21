//! Requirements: APP-003, PRE-003, LOG-003, PXY-001, AV-002, CERT-002, CERT-004, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4270ac1e-8c70-4229-8876-99cd7db7ccce
//!
//! The guest agent API (design 11.5): axum routes for every path of
//! `vop_contracts::guest::paths`, served over rustls with **mandatory**
//! client-certificate verification against the mgmt CA, bound only to the
//! configured management address.
//!
//! * [`router`] builds the routes (usable without TLS in tests);
//! * [`tls_config`] loads the CA, server chain and key (PEM) and requires a
//!   client certificate chaining to the CA (TLS 1.2/1.3, ring provider);
//! * [`serve_tls`] runs the accept loop with a handshake timeout and
//!   graceful shutdown.
//!
//! Errors are returned as `vop_contracts::errors::ErrorBody` JSON with the
//! status of their code. Request bodies are parsed by this module so that
//! malformed JSON yields the same error shape.

use crate::app::Guestd;
use crate::error::GuestdError;
use crate::stream;
use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use vop_contracts::guest::{
    AliasUpdate, CacheAdmission, CachePurgeRequest, CacheRemove, Checkpoint, ConfigApply,
    ConfigExportQuery, EnrollPageUpdate, GuestFileWriteRequest, InspectionTrustUpdate, Leases,
    PfKillStates, ProbeArm, paths,
};

/// TLS handshake timeout.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Grace period for in-flight requests at shutdown.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// TLS setup errors.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// File unreadable.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Path.
        path: String,
        /// Cause.
        source: std::io::Error,
    },
    /// No usable PEM item.
    #[error("{0}")]
    Pem(String),
    /// rustls rejected the material.
    #[error("TLS configuration: {0}")]
    Rustls(String),
}

/// An API error response.
#[derive(Debug)]
pub struct ApiFailure(pub GuestdError);

impl From<GuestdError> for ApiFailure {
    fn from(e: GuestdError) -> Self {
        ApiFailure(e)
    }
}

impl From<vop_contracts::guest::GuestContractError> for ApiFailure {
    fn from(e: vop_contracts::guest::GuestContractError) -> Self {
        ApiFailure(GuestdError::Contract(e))
    }
}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        let api = self.0.api_error();
        let status =
            StatusCode::from_u16(api.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if status.is_server_error() {
            tracing::warn!(error = %self.0, "request failed");
        }
        (status, Json(api.body(None))).into_response()
    }
}

type ApiResult<T> = Result<Json<T>, ApiFailure>;

fn parse_json<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiFailure> {
    serde_json::from_slice(body)
        .map_err(|e| ApiFailure(GuestdError::BadRequest(format!("invalid JSON body: {e}"))))
}

async fn health(State(g): State<Arc<Guestd>>) -> ApiResult<vop_contracts::guest::GuestHealth> {
    Ok(Json(g.health.collect().await))
}

async fn config_apply(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<vop_contracts::guest::ConfigApplyResult> {
    let req: ConfigApply = parse_json(&body)?;
    Ok(Json(g.applier.apply(&req).await?))
}

async fn alias_put(
    State(g): State<Arc<Guestd>>,
    Path(name): Path<String>,
    body: Bytes,
) -> ApiResult<crate::aliases::AliasApplied> {
    let req: AliasUpdate = parse_json(&body)?;
    if req.name != name {
        return Err(GuestdError::BadRequest("alias name in path and body differ".into()).into());
    }
    Ok(Json(g.tables.update(&req).await?))
}

async fn stream_get(
    State(g): State<Arc<Guestd>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let checkpoint = q
        .get("resume")
        .map(|r| Checkpoint::from_query(r))
        .unwrap_or_default();
    let rx = stream::ndjson_body(
        stream::sources(&g.cfg),
        checkpoint,
        Duration::from_millis(g.cfg.stream.poll_ms),
        Duration::from_secs(g.cfg.stream.heartbeat_secs),
    );
    let body = Body::from_stream(ReceiverStream::new(rx).map(Ok::<_, std::convert::Infallible>));
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn cache_inventory(
    State(g): State<Arc<Guestd>>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<vop_contracts::guest::CacheInventoryPage> {
    Ok(Json(
        g.cache.page(q.get("cursor").map(String::as_str)).await?,
    ))
}

async fn cache_purge(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<vop_contracts::guest::CachePurgeResult> {
    let req: CachePurgeRequest = parse_json(&body)?;
    Ok(Json(g.cache.purge(&req).await?))
}

async fn cache_admission(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<vop_contracts::guest::CacheAdmissionStatus> {
    let req: CacheAdmission = parse_json(&body)?;
    Ok(Json(g.admission.set(&req).await?))
}

async fn files_write(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<vop_contracts::guest::GuestFileWriteResult> {
    let req: GuestFileWriteRequest = parse_json(&body)?;
    Ok(Json(g.files.write(&req).await?))
}

async fn pf_kill_states(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<vop_contracts::guest::PfKillStatesResult> {
    let req: PfKillStates = parse_json(&body)?;
    Ok(Json(g.tables.kill_states_checked(&req).await?))
}

async fn link_layer_get(
    State(g): State<Arc<Guestd>>,
) -> ApiResult<crate::link_layer::LinkLayerStatus> {
    Ok(Json(g.link_layer.status().await))
}

async fn link_layer_put(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<crate::link_layer::LinkLayerStatus> {
    let req: crate::link_layer::LinkLayerPolicy = parse_json(&body)?;
    Ok(Json(g.link_layer.apply(&req).await?))
}

async fn cache_remove(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<crate::cache_inventory::RemoveResult> {
    let req: CacheRemove = parse_json(&body)?;
    Ok(Json(g.cache.remove(&req).await?))
}

async fn quarantine_list(
    State(g): State<Arc<Guestd>>,
) -> ApiResult<vop_contracts::guest::QuarantineList> {
    Ok(Json(g.icapd.quarantine().await?))
}

async fn quarantine_reinspect(
    State(g): State<Arc<Guestd>>,
    Path(id): Path<String>,
) -> ApiResult<vop_domain::cache::QuarantineItem> {
    Ok(Json(g.icapd.reinspect(&id).await?))
}

async fn quarantine_delete(
    State(g): State<Arc<Guestd>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiFailure> {
    g.icapd.delete(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn limits(State(g): State<Arc<Guestd>>) -> ApiResult<vop_contracts::guest::EffectiveLimits> {
    Ok(Json(g.icapd.limits().await?))
}

async fn pkg_audit(
    State(g): State<Arc<Guestd>>,
) -> ApiResult<vop_contracts::guest::PkgAuditReport> {
    Ok(Json(
        crate::pkg_audit::run_audit(&g.deps.runner, &g.cfg.bins.pkg, &g.deps.clock).await?,
    ))
}

async fn leases_get(State(g): State<Arc<Guestd>>) -> ApiResult<Leases> {
    let cfg = g.cfg.clone();
    let now = g.deps.clock.now();
    let r = tokio::task::spawn_blocking(move || crate::leases::read_leases(&cfg, now))
        .await
        .map_err(|e| ApiFailure(GuestdError::Unavailable(format!("lease task: {e}"))))?;
    Ok(Json(r?))
}

async fn leases_import(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<crate::leases::ImportResult> {
    let req: Leases = parse_json(&body)?;
    Ok(Json(
        crate::leases::import_leases(&g.cfg, &g.configctl, &req, g.deps.clock.now()).await?,
    ))
}

async fn probe_arm(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<crate::probe_arm::ProbeArmed> {
    let req: ProbeArm = parse_json(&body)?;
    Ok(Json(g.probe.arm(&req).await?))
}

async fn enroll_page_status(
    State(g): State<Arc<Guestd>>,
) -> ApiResult<crate::enroll_page::EnrollPageStatus> {
    Ok(Json(g.enroll.status().await))
}

async fn enroll_page(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<crate::enroll_page::EnrollPageStatus> {
    let req: EnrollPageUpdate = parse_json(&body)?;
    Ok(Json(g.enroll.update(&req).await?))
}

async fn trust_get(
    State(g): State<Arc<Guestd>>,
) -> ApiResult<vop_contracts::guest::InspectionTrustStatus> {
    Ok(Json(g.trust.status(&g.applier).await?))
}

async fn trust_put(
    State(g): State<Arc<Guestd>>,
    body: Bytes,
) -> ApiResult<vop_contracts::guest::InspectionTrustResult> {
    let req: InspectionTrustUpdate = parse_json(&body)?;
    Ok(Json(g.trust.update(&g.applier, &req).await?))
}

async fn ids_rules(State(g): State<Arc<Guestd>>) -> ApiResult<vop_contracts::guest::IdsRuleFiles> {
    let cfg = g.cfg.ids.clone();
    let now = g.deps.clock.now();
    let r = tokio::task::spawn_blocking(move || crate::content::read_rule_files(&cfg, now))
        .await
        .map_err(|e| ApiFailure(GuestdError::Unavailable(format!("rule file task: {e}"))))?;
    Ok(Json(r?))
}

async fn versions(
    State(g): State<Arc<Guestd>>,
) -> ApiResult<vop_contracts::guest::GuestContentVersions> {
    Ok(Json(
        crate::content::content_versions(
            g.deps.runner.as_ref(),
            &g.cfg.bins,
            &g.cfg.ids,
            &g.cfg.paths.config_xml,
            &g.cfg.clamav,
            g.deps.clock.as_ref(),
        )
        .await,
    ))
}

async fn config_export(
    State(g): State<Arc<Guestd>>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiFailure> {
    let query = ConfigExportQuery::from_value(q.get("include_ca_keys").map(String::as_str))?;
    let export = crate::content::export_config(&g.applier, g.deps.clock.as_ref(), query).await?;
    let mut resp = Json(export).into_response();
    // The document holds secrets: never cached.
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn not_found() -> ApiFailure {
    ApiFailure(GuestdError::NotFound("no such endpoint".into()))
}

/// Builds the API router.
pub fn router(g: Arc<Guestd>) -> Router {
    let limit = g.cfg.server.max_body_bytes;
    Router::new()
        .route(paths::HEALTH, get(health))
        .route(paths::CONFIG_APPLY, post(config_apply))
        .route(paths::ALIAS, put(alias_put))
        .route(paths::STREAM, get(stream_get))
        .route(paths::CACHE_INVENTORY, get(cache_inventory))
        .route(paths::CACHE_PURGE, post(cache_purge))
        .route(paths::CACHE_REMOVE, post(cache_remove))
        .route(paths::CACHE_ADMISSION, post(cache_admission))
        .route(paths::FILES, post(files_write))
        .route(paths::PF_KILL_STATES, post(pf_kill_states))
        .route(
            crate::link_layer::LINK_LAYER_PATH,
            get(link_layer_get).put(link_layer_put),
        )
        .route(paths::QUARANTINE, get(quarantine_list))
        .route(paths::QUARANTINE_REINSPECT, post(quarantine_reinspect))
        .route(
            paths::QUARANTINE_ITEM,
            axum::routing::delete(quarantine_delete),
        )
        .route(paths::LIMITS, get(limits))
        .route(paths::PKG_AUDIT, post(pkg_audit))
        .route(paths::LEASES, get(leases_get))
        .route(paths::LEASES_IMPORT, post(leases_import))
        .route(paths::PROBE_ARM, post(probe_arm))
        .route(paths::ENROLL_PAGE, get(enroll_page_status).put(enroll_page))
        .route(paths::INSPECTION_CA, get(trust_get).put(trust_put))
        .route(paths::IDS_RULES, get(ids_rules))
        .route(paths::VERSIONS, get(versions))
        .route(paths::CONFIG_EXPORT, get(config_export))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(limit))
        .with_state(g)
}

/// The rustls crypto provider. `ring` is the only provider in the
/// dependency set; rustls 0.23.48 deprecated its constructor only for the
/// missing post-quantum key exchange, which the isolated mgmt link does not
/// need.
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn read(path: &FsPath) -> Result<Vec<u8>, TlsError> {
    std::fs::read(path).map_err(|source| TlsError::Read {
        path: path.display().to_string(),
        source,
    })
}

/// Builds the rustls server configuration with mandatory client
/// certificates chaining to `ca_file`.
pub fn tls_config(
    ca_file: &FsPath,
    cert_file: &FsPath,
    key_file: &FsPath,
) -> Result<Arc<rustls::ServerConfig>, TlsError> {
    let provider = provider();
    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = read(ca_file)?;
    for c in rustls_pemfile::certs(&mut ca_pem.as_slice()) {
        let c = c.map_err(|e| TlsError::Pem(format!("{}: {e}", ca_file.display())))?;
        roots.add(c).map_err(|e| TlsError::Rustls(e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(TlsError::Pem(format!(
            "{}: no CA certificate",
            ca_file.display()
        )));
    }
    let chain_pem = read(cert_file)?;
    let chain = rustls_pemfile::certs(&mut chain_pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::Pem(format!("{}: {e}", cert_file.display())))?;
    if chain.is_empty() {
        return Err(TlsError::Pem(format!(
            "{}: no certificate",
            cert_file.display()
        )));
    }
    let key_pem = read(key_file)?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| TlsError::Pem(format!("{}: {e}", key_file.display())))?
        .ok_or_else(|| TlsError::Pem(format!("{}: no private key", key_file.display())))?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| TlsError::Rustls(e.to_string()))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|e| TlsError::Rustls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Serves `router` over mTLS on `listener` until `shutdown` becomes true.
pub async fn serve_tls(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
) {
    let acceptor = TlsAcceptor::from(tls);
    let graceful = GracefulShutdown::new();
    let builder = auto::Builder::new(TokioExecutor::new());
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = crate::app::stopped(&mut shutdown) => break,
        };
        let (tcp, peer) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let svc = TowerToHyperService::new(router.clone());
        let builder = builder.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::info!(%peer, error = %e, "mTLS handshake rejected");
                    return;
                }
                Err(_) => {
                    tracing::info!(%peer, "mTLS handshake timed out");
                    return;
                }
            };
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc);
            if let Err(e) = watcher.watch(conn.into_owned()).await {
                tracing::debug!(%peer, error = %e, "connection ended with an error");
            }
        });
    }
    if tokio::time::timeout(SHUTDOWN_GRACE, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!("connections still open after the shutdown grace period");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::env;
    use crate::sys::CmdOutput;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn start(g: Arc<Guestd>) -> std::net::SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let a = l.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(l, router(g)).await;
        });
        a
    }

    async fn call(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        body: &str,
    ) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.expect("write");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read");
        let text = String::from_utf8_lossy(&out).into_owned();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_owned())
            .unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn routes_cover_the_contract() {
        let e = env();
        e.runner.on(&["/bin/pgrep"], CmdOutput::ok("1"));
        e.runner
            .on(&["/sbin/pfctl"], CmdOutput::ok("Status: Enabled\n"));
        e.runner
            .on(&["/usr/local/sbin/configctl"], CmdOutput::ok("OK"));
        e.runner
            .on(&["/usr/sbin/pkg"], CmdOutput::ok("{\"packages\":{}}"));
        e.runner.on(&["/usr/local/bin/curl"], CmdOutput::ok(""));
        e.runner.on(
            &["/usr/local/bin/php"],
            CmdOutput::ok("OPNsense\\Unbound\\Unbound\n"),
        );
        let a = start(e.g.clone()).await;

        let (s, b) = call(a, "GET", "/v1/health", "").await;
        assert_eq!(s, 200, "{b}");
        assert!(b.contains("\"pf_enabled\":true"));

        let apply = r#"{"sections":[{"xpath":"unbound","xml":"<unbound><enable>1</enable></unbound>"}],"reloads":[{"service":"unbound","action":"restart","args":[]}]}"#;
        let (s, b) = call(a, "POST", "/v1/config/apply", apply).await;
        assert_eq!(s, 200, "{b}");
        assert!(b.contains("\"applied\":true"));
        let (s, b) = call(
            a,
            "POST",
            "/v1/config/apply",
            r#"{"sections":[],"reloads":[{"service":"ids","action":"restart","args":[]}]}"#,
        )
        .await;
        assert_eq!(s, 501, "{b}");
        assert!(b.contains("\"code\":\"unsupported\""));
        let (s, _) = call(a, "POST", "/v1/config/apply", "{not json").await;
        assert_eq!(s, 400);

        let (s, b) = call(a, "PUT", "/v1/aliases/vop_enrolled4", r#"{"name":"vop_enrolled4","entries":["192.168.1.10/32"],"persist":false,"kill_removed_states":false}"#).await;
        assert_eq!(s, 200, "{b}");
        let (s, _) = call(
            a,
            "PUT",
            "/v1/aliases/vop_other",
            r#"{"name":"vop_enrolled4","entries":[],"persist":false,"kill_removed_states":false}"#,
        )
        .await;
        assert_eq!(s, 400);

        let (s, b) = call(a, "GET", "/v1/cache/inventory", "").await;
        assert_eq!(s, 200, "{b}");
        assert!(b.contains("\"complete\":true"));
        let (s, _) = call(a, "POST", "/v1/cache/remove", r#"{"keys":["abc"]}"#).await;
        assert_eq!(s, 200);
        let (s, _) = call(a, "POST", "/v1/cache/purge", r#"{"confirm":false}"#).await;
        assert_eq!(s, 422, "legacy body, not confirmed");
        let (s, _) = call(a, "POST", "/v1/cache/purge", r#"{"kind":"bogus"}"#).await;
        assert_eq!(s, 400);
        e.runner.on(
            &[
                "/usr/local/bin/curl",
                "-sS",
                "-i",
                "--noproxy",
                "*",
                "--max-time",
                "30",
                "-X",
                "PURGE",
            ],
            CmdOutput::ok("HTTP/1.1 404 Not Found\r\n\r\n"),
        );
        let (s, b) = call(
            a,
            "POST",
            "/v1/cache/purge",
            r#"{"kind":"targets","targets":[{"method":"GET","url":"http://h.example/a"}]}"#,
        )
        .await;
        assert_eq!(s, 200, "{b}");
        assert!(
            b.contains("\"kind\":\"not_found\"") && b.contains("\"all\":false"),
            "{b}"
        );

        let (s, b) = call(
            a,
            "POST",
            "/v1/cache/admission",
            r#"{"state":"allow","since":5}"#,
        )
        .await;
        assert_eq!(s, 200, "{b}");
        assert!(b.contains("\"changed\":true"), "{b}");

        let file = vop_contracts::guest::GuestFileWrite::new(
            vop_contracts::guest::GuestFileTarget::UnboundOverrides,
            "server:\n",
        );
        let req = vop_contracts::guest::GuestFileWriteRequest {
            files: vec![file],
            reloads: vec![],
        };
        let (s, b) = call(
            a,
            "POST",
            "/v1/files",
            &serde_json::to_string(&req).expect("json"),
        )
        .await;
        assert_eq!(s, 200, "{b}");
        assert!(b.contains("\"applied\":true"), "{b}");
        let (s, _) = call(
            a,
            "POST",
            "/v1/files",
            r#"{"files":[{"target":"etc_passwd","content":"","mode":420,"sha256":""}]}"#,
        )
        .await;
        assert_eq!(s, 400);

        let (s, b) = call(
            a,
            "POST",
            "/v1/pf/kill-states",
            r#"{"addrs":["192.168.1.10/32"]}"#,
        )
        .await;
        assert_eq!(s, 200, "{b}");
        let (s, _) = call(
            a,
            "POST",
            "/v1/pf/kill-states",
            r#"{"addrs":["0.0.0.0/0"]}"#,
        )
        .await;
        assert_eq!(s, 422);

        let (s, _) = call(a, "GET", "/v1/quarantine", "").await;
        assert_eq!(s, 503);
        e.icapd.reply(
            "GET",
            "/v1/quarantine",
            200,
            r#"{"items":[],"used":0,"quota":10}"#,
        );
        let (s, _) = call(a, "GET", "/v1/quarantine", "").await;
        assert_eq!(s, 200);
        let id = vop_domain::QuarantineId::new();
        let (s, _) = call(a, "POST", &format!("/v1/quarantine/{id}/reinspect"), "").await;
        assert_eq!(s, 503);
        e.icapd
            .reply("DELETE", &format!("/v1/quarantine/{id}"), 204, "");
        let (s, _) = call(a, "DELETE", &format!("/v1/quarantine/{id}"), "").await;
        assert_eq!(s, 204);
        let (s, _) = call(a, "GET", "/v1/limits", "").await;
        assert_eq!(s, 503);

        let (s, b) = call(a, "POST", "/v1/pkg/audit", "").await;
        assert_eq!(s, 200, "{b}");
        let (s, b) = call(a, "GET", "/v1/leases", "").await;
        assert_eq!(s, 200, "{b}");
        assert!(b.contains("static_maps"));
        let (s, b) = call(a, "POST", "/v1/leases/import", r#"{"collected_at":0,"dhcp4":[],"dhcp6":[],"static_maps":[],"wan_client_id":null,"wan_duid":null}"#).await;
        assert_eq!(s, 200, "{b}");
        let (s, b) = call(a, "POST", "/v1/probe/arm", r#"{"client_addrs":["192.168.1.10"],"nonce":"0123456789abcdef0123456789abcdef","ttl_secs":60,"ca_generation":null}"#).await;
        assert_eq!(s, 200, "{b}");
        let (s, _) = call(
            a,
            "POST",
            "/v1/probe/arm",
            r#"{"client_addrs":[],"nonce":"x","ttl_secs":60,"ca_generation":null}"#,
        )
        .await;
        assert_eq!(s, 422);
        let (s, b) = call(
            a,
            "PUT",
            "/v1/enroll-page",
            r#"{"enabled":false,"networks":[],"port":8089,"files":[],"disable_at":null}"#,
        )
        .await;
        assert_eq!(s, 200, "{b}");
        let (s, current) = call(a, "GET", "/v1/enroll-page", "").await;
        assert_eq!(s, 200);
        assert_eq!(current, b);
        assert!(current.contains(r#""setup_ready":false"#));
        let (s, b) = call(a, "GET", "/v1/nope", "").await;
        assert_eq!(s, 404);
        assert!(b.contains("not_found"));
    }

    #[tokio::test]
    async fn trust_store_and_content_routes() {
        use vop_contracts::guest::{
            ConfigExport, GuestContentVersions, IdsRuleFiles, InspectionCaCert, InspectionCaKey,
            InspectionTrustResult, InspectionTrustStatus,
        };
        let e = env();
        e.runner
            .on(&["/usr/local/sbin/configctl"], CmdOutput::ok("OK"));
        e.runner.on(
            &["/usr/local/bin/clamdscan", "--version"],
            CmdOutput::ok("ClamAV 1.4.1/27500/Mon Dec  9 2024"),
        );
        let root = e.dir.path();
        std::fs::create_dir_all(root.join("suricata/rules")).expect("mk");
        std::fs::write(
            root.join("suricata/rules/emerging-dns.rules"),
            "alert dns any any -> any any (sid:9;)\n",
        )
        .expect("w");
        let a = start(e.g.clone()).await;

        let (s, b) = call(a, "GET", "/v1/trust/inspection-ca", "").await;
        assert_eq!(s, 200, "{b}");
        let st: InspectionTrustStatus = serde_json::from_str(&b).expect("status");
        assert!(st.entries.is_empty());
        let ca3 =
            rcgen::generate_simple_self_signed(vec!["vop-ca-3.test".to_owned()]).expect("rcgen");
        let key3 = ca3.signing_key.serialize_pem();
        let upd = InspectionTrustUpdate {
            trusted: vec![InspectionCaCert::new(3, ca3.cert.pem()).expect("cert")],
            signing: Some(InspectionCaKey {
                generation: 3,
                key_pem: key3.clone(),
            }),
            reloads: vec![vop_contracts::guest::ConfigctlAction::new(
                "proxy",
                "reconfigure",
                &[],
            )],
        };
        let (s, b) = call(
            a,
            "PUT",
            "/v1/trust/inspection-ca",
            &serde_json::to_string(&upd).expect("json"),
        )
        .await;
        assert_eq!(s, 200, "{b}");
        let r: InspectionTrustResult = serde_json::from_str(&b).expect("result");
        assert!(r.apply.applied && r.status.matches(&upd), "{r:?}");
        // A key that does not belong to the certificate: 422.
        let other =
            rcgen::generate_simple_self_signed(vec!["other.test".to_owned()]).expect("rcgen");
        let wrong = InspectionTrustUpdate {
            signing: Some(InspectionCaKey {
                generation: 3,
                key_pem: other.signing_key.serialize_pem(),
            }),
            ..upd.clone()
        };
        let (s, b) = call(
            a,
            "PUT",
            "/v1/trust/inspection-ca",
            &serde_json::to_string(&wrong).expect("json"),
        )
        .await;
        assert_eq!(s, 422, "{b}");
        assert!(b.contains("does not belong"), "{b}");
        let (s, _) = call(
            a,
            "PUT",
            "/v1/trust/inspection-ca",
            r#"{"trusted":[],"signing":{"generation":1,"key_pem":"x"}}"#,
        )
        .await;
        assert_eq!(s, 422);
        let (s, _) = call(a, "PUT", "/v1/trust/inspection-ca", "nope").await;
        assert_eq!(s, 400);

        let (s, b) = call(a, "GET", "/v1/ids/rules", "").await;
        assert_eq!(s, 200, "{b}");
        let rules: IdsRuleFiles = serde_json::from_str(&b).expect("rules");
        rules.validate().expect("valid");
        assert_eq!(rules.files[0].name, "emerging-dns.rules");

        let (s, b) = call(a, "GET", "/v1/versions", "").await;
        assert_eq!(s, 200, "{b}");
        let v: GuestContentVersions = serde_json::from_str(&b).expect("versions");
        assert_eq!(v.ids_rules.expect("ids").digest, rules.version.digest);
        assert_eq!(
            v.av_signatures.expect("av").signature_version.as_deref(),
            Some("27500")
        );

        let (s, b) = call(a, "GET", "/v1/config/export", "").await;
        assert_eq!(s, 200, "{b}");
        let x: ConfigExport = serde_json::from_str(b.trim()).expect("export");
        x.verify().expect("verify");
        assert!(!x.ca_keys_included && x.ca_keys_stripped >= 1);
        assert!(
            !x.xml
                .contains(&vop_contracts::guest::trust::encode_stored_pem(&key3))
        );
        let (s, b) = call(a, "GET", "/v1/config/export?include_ca_keys=true", "").await;
        assert_eq!(s, 200, "{b}");
        let x: ConfigExport = serde_json::from_str(b.trim()).expect("export");
        assert!(x.ca_keys_included && x.xml.contains("vop:inspection-ca:gen3"));
        let (s, _) = call(a, "GET", "/v1/config/export?include_ca_keys=maybe", "").await;
        assert_eq!(s, 422);

        std::fs::remove_dir_all(root.join("suricata/rules")).expect("rm");
        let (s, _) = call(a, "GET", "/v1/ids/rules", "").await;
        assert_eq!(s, 503);
    }

    #[tokio::test]
    async fn stream_endpoint_resumes() {
        let e = env();
        std::fs::write(e.dir.path().join("var/filter.log"), "f1\nf2\n").expect("w");
        let a = start(e.g.clone()).await;
        let mut s = tokio::net::TcpStream::connect(a).await.expect("connect");
        let ino = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(e.dir.path().join("var/filter.log"))
                .expect("m")
                .ino()
        };
        let req = format!("GET /v1/stream?resume=filterlog:{ino}:3 HTTP/1.1\r\nHost: x\r\n\r\n");
        s.write_all(req.as_bytes()).await.expect("w");
        let mut buf = vec![0u8; 8192];
        let mut text = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !text.contains("\"payload\":\"f2\"") && tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
                .await
                .expect("t")
                .expect("read");
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(text.contains("application/x-ndjson"));
        assert!(text.contains("\"payload\":\"f2\""));
        assert!(!text.contains("\"payload\":\"f1\""), "resumed after f1");
    }

    #[tokio::test]
    async fn link_layer_endpoint() {
        let e = env();
        e.runner.on(&["/sbin/pfctl"], CmdOutput::ok(""));
        let a = start(e.g.clone()).await;
        let path = crate::link_layer::LINK_LAYER_PATH;
        let (s, b) = call(a, "GET", path, "").await;
        assert_eq!(s, 200, "{b}");
        assert!(b.contains("\"effective\":true"), "{b}");
        let (s, b) = call(a, "PUT", path, r#"{"ether":[],"tagged":[]}"#).await;
        assert_eq!(s, 200, "{b}");
        let (s, _) = call(a, "PUT", path, "{nope").await;
        assert_eq!(s, 400);
        // an L3 rule without the catch-all re-tag of its device is refused
        let bad = r#"{"ether":[],"tagged":[{"descr":"vop:x","device":"vtnet1","action":"reject","family":"inet","proto":"tcp","source":{"kind":"any"},"destination":{"kind":"any"},"port":443,"tagged":"vop_enrolled_mac"}]}"#;
        let (s, b) = call(a, "PUT", path, bad).await;
        assert_eq!(s, 400, "{b}");
    }

    #[test]
    fn tls_config_errors() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = |n: &str| dir.path().join(n);
        assert!(matches!(
            tls_config(&p("ca"), &p("c"), &p("k")),
            Err(TlsError::Read { .. })
        ));
        std::fs::write(p("ca"), "nothing").expect("w");
        assert!(matches!(
            tls_config(&p("ca"), &p("c"), &p("k")),
            Err(TlsError::Pem(_))
        ));
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/certs");
        let ca = std::path::Path::new(fixtures).join("ca.pem");
        std::fs::write(p("c"), "nothing").expect("w");
        assert!(matches!(
            tls_config(&ca, &p("c"), &p("k")),
            Err(TlsError::Pem(_))
        ));
        let cert = std::path::Path::new(fixtures).join("server.pem");
        std::fs::write(p("k"), "nothing").expect("w");
        assert!(matches!(
            tls_config(&ca, &cert, &p("k")),
            Err(TlsError::Pem(_))
        ));
        let other_key = std::path::Path::new(fixtures).join("client.key");
        assert!(matches!(
            tls_config(&ca, &cert, &other_key),
            Err(TlsError::Rustls(_))
        ));
        tls_config(
            &ca,
            &cert,
            &std::path::Path::new(fixtures).join("server.key"),
        )
        .expect("valid");
    }
}
