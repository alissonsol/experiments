//! Requirements: SEC-003, SEC-005, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b6e259-0d89-465e-81e6-765f9d69e20a
//!
//! Reader of the payload Suricata eve stream (design 14.3 step 1 and 3):
//! Suricata's `eve-log` with `filetype: unix_stream` connects to the
//! socket icapd listens on and writes one JSON record per line. `alert`,
//! `flow` and `http` records are parsed into [`EveEvent`]s and correlated to
//! synthetic flows (and so to ICAP transactions) by the
//! [`FlowTable`](crate::replay::FlowTable). Rule sources come from the
//! `vop_source` rule metadata rendered by the controller, else from the
//! drop policy's sid → source map. The controller renders exactly one
//! `vop_action` and one `vop_source` per rule; an alert carrying more than
//! one value for either key was not produced by that renderer, so it is
//! marked untrusted ([`EveAlert::metadata_error`]): it never drops and the
//! engine records an error.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::UnixListener;

use crate::replay::{FlowKey, FlowTable};

/// Maximum accepted eve line length.
pub const MAX_EVE_LINE: usize = 1024 * 1024;

/// Errors parsing an eve line.
#[derive(Debug, thiserror::Error)]
pub enum EveError {
    /// Not JSON or wrong shape.
    #[error("invalid eve json: {0}")]
    Json(#[from] serde_json::Error),
    /// A required field is missing.
    #[error("eve record missing {0}")]
    Missing(&'static str),
}

#[derive(Debug, Deserialize)]
struct RawEve {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    flow_id: Option<u64>,
    event_type: String,
    #[serde(default)]
    src_ip: Option<IpAddr>,
    #[serde(default)]
    src_port: Option<u16>,
    #[serde(default)]
    dest_ip: Option<IpAddr>,
    #[serde(default)]
    dest_port: Option<u16>,
    #[serde(default)]
    proto: Option<String>,
    #[serde(default)]
    alert: Option<RawAlert>,
    #[serde(default)]
    flow: Option<RawFlow>,
}

#[derive(Debug, Deserialize)]
struct RawAlert {
    signature_id: u32,
    #[serde(default)]
    rev: Option<u32>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    severity: Option<u8>,
    #[serde(default)]
    metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RawFlow {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// A payload Suricata alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EveAlert {
    /// Suricata flow ID.
    pub flow_id: Option<u64>,
    /// Packet source.
    pub src: SocketAddr,
    /// Packet destination.
    pub dst: SocketAddr,
    /// Signature ID.
    pub sid: u32,
    /// Revision.
    pub rev: u32,
    /// Message.
    pub msg: Option<String>,
    /// Classtype / category.
    pub category: Option<String>,
    /// Priority (1 = highest).
    pub severity: u8,
    /// Rule source from `metadata: vop_source <name>`, if rendered (never
    /// set when the metadata is untrusted).
    pub source: Option<String>,
    /// Why the rule metadata is untrusted (more than one `vop_action` or
    /// `vop_source` value), if it is.
    pub metadata_error: Option<String>,
    /// Source timestamp text.
    pub timestamp: Option<String>,
}

/// End of a flow (`event_type: flow`): Suricata finished inspecting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEnd {
    /// Suricata flow ID.
    pub flow_id: Option<u64>,
    /// Flow initiator.
    pub src: SocketAddr,
    /// Flow responder.
    pub dst: SocketAddr,
    /// `flow.state` (`closed`, `established`, ...).
    pub state: Option<String>,
    /// `flow.reason` (`shutdown`, `timeout`, ...).
    pub reason: Option<String>,
}

/// An HTTP transaction log record (`event_type: http`): Suricata logs it
/// once the transaction (request and response) is complete, i.e. after the
/// app-layer inspection of the replayed exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpLogged {
    /// Suricata flow ID.
    pub flow_id: Option<u64>,
    /// Client side.
    pub src: SocketAddr,
    /// Server side.
    pub dst: SocketAddr,
}

/// A parsed eve record relevant to icapd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EveEvent {
    /// Signature alert.
    Alert(EveAlert),
    /// Flow end record.
    FlowEnd(FlowEnd),
    /// HTTP transaction record.
    Http(HttpLogged),
    /// Any other record type (ignored).
    Other,
}

impl EveEvent {
    /// The 5-tuple of the event (as reported).
    pub fn tuple(&self) -> Option<FlowKey> {
        match self {
            EveEvent::Alert(a) => Some(FlowKey {
                client: a.src,
                server: a.dst,
            }),
            EveEvent::FlowEnd(f) => Some(FlowKey {
                client: f.src,
                server: f.dst,
            }),
            EveEvent::Http(h) => Some(FlowKey {
                client: h.src,
                server: h.dst,
            }),
            EveEvent::Other => None,
        }
    }

    /// Suricata flow ID.
    pub fn flow_id(&self) -> Option<u64> {
        match self {
            EveEvent::Alert(a) => a.flow_id,
            EveEvent::FlowEnd(f) => f.flow_id,
            EveEvent::Http(h) => h.flow_id,
            EveEvent::Other => None,
        }
    }
}

/// Rule metadata keys of which the controller renders exactly one value.
pub const SINGLE_VALUED_METADATA: [&str; 2] = ["vop_action", "vop_source"];

/// Source and trust of the rule metadata: `(source, error)`.
fn metadata_source(meta: Option<&serde_json::Value>) -> (Option<String>, Option<String>) {
    let Some(meta) = meta else {
        return (None, None);
    };
    let errors: Vec<String> = SINGLE_VALUED_METADATA
        .iter()
        .filter_map(|k| match meta.get(*k) {
            Some(serde_json::Value::Array(a)) if a.len() > 1 => {
                Some(format!("{k} has {} values", a.len()))
            }
            _ => None,
        })
        .collect();
    if !errors.is_empty() {
        return (None, Some(errors.join(", ")));
    }
    let source = match meta.get("vop_source") {
        Some(serde_json::Value::Array(a)) => a.first().and_then(|v| v.as_str()).map(str::to_owned),
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        _ => None,
    };
    (source, None)
}

/// Parses one eve JSON line.
pub fn parse_eve_line(line: &str) -> Result<EveEvent, EveError> {
    let raw: RawEve = serde_json::from_str(line)?;
    let tcp = raw
        .proto
        .as_deref()
        .is_none_or(|p| p.eq_ignore_ascii_case("tcp") || p == "6");
    if !tcp || !matches!(raw.event_type.as_str(), "alert" | "flow" | "http") {
        return Ok(EveEvent::Other);
    }
    let src = SocketAddr::new(
        raw.src_ip.ok_or(EveError::Missing("src_ip"))?,
        raw.src_port.ok_or(EveError::Missing("src_port"))?,
    );
    let dst = SocketAddr::new(
        raw.dest_ip.ok_or(EveError::Missing("dest_ip"))?,
        raw.dest_port.ok_or(EveError::Missing("dest_port"))?,
    );
    if raw.event_type == "http" {
        return Ok(EveEvent::Http(HttpLogged {
            flow_id: raw.flow_id,
            src,
            dst,
        }));
    }
    if raw.event_type == "alert" {
        let a = raw.alert.ok_or(EveError::Missing("alert"))?;
        let (source, metadata_error) = metadata_source(a.metadata.as_ref());
        Ok(EveEvent::Alert(EveAlert {
            flow_id: raw.flow_id,
            src,
            dst,
            sid: a.signature_id,
            rev: a.rev.unwrap_or(0),
            msg: a.signature,
            category: a.category,
            severity: a.severity.unwrap_or(3),
            source,
            metadata_error,
            timestamp: raw.timestamp,
        }))
    } else {
        let f = raw.flow.unwrap_or(RawFlow {
            state: None,
            reason: None,
        });
        Ok(EveEvent::FlowEnd(FlowEnd {
            flow_id: raw.flow_id,
            src,
            dst,
            state: f.state,
            reason: f.reason,
        }))
    }
}

/// Feeds every line of one eve connection into `table`; alerts that match
/// no live flow are passed to `unmatched`.
pub async fn read_eve_stream<R, F>(
    reader: R,
    table: &FlowTable,
    unmatched: &F,
) -> std::io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    F: Fn(EveAlert) + Send + Sync,
{
    let mut r = BufReader::new(reader);
    let mut line = Vec::new();
    let mut n = 0u64;
    loop {
        line.clear();
        let read = (&mut r)
            .take(MAX_EVE_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
            .await?;
        if read == 0 {
            return Ok(n);
        }
        if line.len() > MAX_EVE_LINE {
            tracing::warn!("eve line over limit dropped");
            // Skip the rest of the oversized line.
            let mut skip = Vec::new();
            r.read_until(b'\n', &mut skip).await?;
            continue;
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            continue;
        };
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        match parse_eve_line(text) {
            Ok(ev) => {
                n += 1;
                if table.observe(&ev).is_none()
                    && let EveEvent::Alert(a) = ev
                {
                    unmatched(a);
                }
            }
            Err(e) => tracing::debug!(error = %e, "eve line ignored"),
        }
    }
}

/// Binds the eve socket at `path` (replacing a stale socket file).
pub fn bind_eve_socket(path: &Path) -> std::io::Result<UnixListener> {
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    UnixListener::bind(path)
}

/// Accepts Suricata connections forever, reading each one.
pub async fn serve_eve<F>(listener: UnixListener, table: Arc<FlowTable>, unmatched: Arc<F>)
where
    F: Fn(EveAlert) + Send + Sync + 'static,
{
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let t = table.clone();
                let u = unmatched.clone();
                tokio::spawn(async move {
                    if let Err(e) = read_eve_stream(stream, &t, u.as_ref()).await {
                        tracing::warn!(error = %e, "eve stream ended with error");
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "eve accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Test and tooling helpers producing eve lines.
pub mod fixtures {
    use super::FlowKey;

    /// An alert line for `key` (direction client → server).
    pub fn alert_line(
        flow_id: u64,
        key: FlowKey,
        sid: u32,
        rev: u32,
        source: Option<&str>,
    ) -> String {
        let meta = source.map_or(String::new(), |s| {
            format!(",\"metadata\":{{\"vop_source\":[\"{s}\"]}}")
        });
        format!(
            "{{\"timestamp\":\"2026-12-13T10:00:00.000000+0000\",\"flow_id\":{flow_id},\"event_type\":\"alert\",\"src_ip\":\"{}\",\"src_port\":{},\"dest_ip\":\"{}\",\"dest_port\":{},\"proto\":\"TCP\",\"alert\":{{\"action\":\"allowed\",\"gid\":1,\"signature_id\":{sid},\"rev\":{rev},\"signature\":\"VOP TEST {sid}\",\"category\":\"Test\",\"severity\":1{meta}}}}}",
            key.client.ip(),
            key.client.port(),
            key.server.ip(),
            key.server.port()
        )
    }

    /// An `http` transaction line for `key`.
    pub fn http_line(flow_id: u64, key: FlowKey) -> String {
        format!(
            "{{\"flow_id\":{flow_id},\"event_type\":\"http\",\"src_ip\":\"{}\",\"src_port\":{},\"dest_ip\":\"{}\",\"dest_port\":{},\"proto\":\"TCP\",\"http\":{{\"hostname\":\"x\",\"status\":200}}}}",
            key.client.ip(),
            key.client.port(),
            key.server.ip(),
            key.server.port()
        )
    }

    /// A flow end line for `key`.
    pub fn flow_line(flow_id: u64, key: FlowKey) -> String {
        format!(
            "{{\"flow_id\":{flow_id},\"event_type\":\"flow\",\"src_ip\":\"{}\",\"src_port\":{},\"dest_ip\":\"{}\",\"dest_port\":{},\"proto\":\"TCP\",\"flow\":{{\"state\":\"closed\",\"reason\":\"shutdown\"}}}}",
            key.client.ip(),
            key.client.port(),
            key.server.ip(),
            key.server.port()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    fn key() -> FlowKey {
        FlowKey {
            client: "192.168.1.10:50000".parse().unwrap(),
            server: "93.184.216.34:443".parse().unwrap(),
        }
    }

    #[test]
    fn parses_alerts_and_flows() {
        let a = parse_eve_line(&alert_line(7, key(), 2_000_001, 3, Some("et-open"))).unwrap();
        let EveEvent::Alert(al) = &a else {
            panic!("alert")
        };
        assert_eq!((al.sid, al.rev, al.severity), (2_000_001, 3, 1));
        assert_eq!(al.source.as_deref(), Some("et-open"));
        assert_eq!(a.flow_id(), Some(7));
        assert_eq!(a.tuple(), Some(key()));
        let f = parse_eve_line(&flow_line(7, key())).unwrap();
        let EveEvent::FlowEnd(fe) = &f else {
            panic!("flow")
        };
        assert_eq!(fe.state.as_deref(), Some("closed"));
        assert_eq!(f.flow_id(), Some(7));
        assert_eq!(f.tuple(), Some(key()));
        assert!(matches!(
            parse_eve_line(r#"{"event_type":"http"}"#),
            Err(EveError::Missing("src_ip"))
        ));
        let h = parse_eve_line(&http_line(7, key())).unwrap();
        assert_eq!(
            h,
            EveEvent::Http(HttpLogged {
                flow_id: Some(7),
                src: key().client,
                dst: key().server
            })
        );
        assert_eq!((h.flow_id(), h.tuple()), (Some(7), Some(key())));
        assert_eq!(
            parse_eve_line(r#"{"event_type":"dns"}"#).unwrap(),
            EveEvent::Other
        );
        assert_eq!(EveEvent::Other.tuple(), None);
        assert_eq!(EveEvent::Other.flow_id(), None);
        assert_eq!(
            parse_eve_line(r#"{"event_type":"alert","proto":"UDP"}"#).unwrap(),
            EveEvent::Other
        );
        assert!(matches!(
            parse_eve_line(r#"{"event_type":"alert"}"#),
            Err(EveError::Missing("src_ip"))
        ));
        assert!(matches!(
            parse_eve_line(
                r#"{"event_type":"alert","src_ip":"1.1.1.1","src_port":1,"dest_ip":"2.2.2.2","dest_port":2}"#
            ),
            Err(EveError::Missing("alert"))
        ));
        assert!(parse_eve_line("nope").is_err());
        let f2 = parse_eve_line(r#"{"event_type":"flow","src_ip":"2001:0db8:0000:0000:0000:0000:0000:0001","src_port":1,"dest_ip":"2.2.2.2","dest_port":2}"#).unwrap();
        assert!(matches!(f2, EveEvent::FlowEnd(FlowEnd { state: None, .. })));
        let meta_str = r#"{"event_type":"alert","src_ip":"1.1.1.1","src_port":1,"dest_ip":"2.2.2.2","dest_port":2,"alert":{"signature_id":5,"metadata":{"vop_source":"abuse.ch"}}}"#;
        let EveEvent::Alert(m) = parse_eve_line(meta_str).unwrap() else {
            panic!("alert")
        };
        assert_eq!(
            (m.source.as_deref(), m.rev, m.severity),
            (Some("abuse.ch"), 0, 3)
        );
        assert_eq!(
            metadata_source(Some(&serde_json::json!({"vop_source": 1}))),
            (None, None)
        );
        assert_eq!(metadata_source(None), (None, None));
    }

    #[test]
    fn multi_valued_vop_metadata_is_untrusted() {
        let line = |meta: &str| {
            format!(
                r#"{{"event_type":"alert","src_ip":"1.1.1.1","src_port":1,"dest_ip":"2.2.2.2","dest_port":2,"alert":{{"signature_id":5,"metadata":{meta}}}}}"#
            )
        };
        let parse = |meta: &str| match parse_eve_line(&line(meta)).unwrap() {
            EveEvent::Alert(a) => a,
            other => panic!("{other:?}"),
        };
        let ok = parse(r#"{"vop_action":["drop"],"vop_source":["et_open"],"other":["a","b"]}"#);
        assert_eq!(
            (ok.source.as_deref(), ok.metadata_error),
            (Some("et_open"), None)
        );
        let two_sources = parse(r#"{"vop_action":["drop"],"vop_source":["et_open","custom"]}"#);
        assert_eq!(two_sources.source, None);
        assert_eq!(
            two_sources.metadata_error.as_deref(),
            Some("vop_source has 2 values")
        );
        let two_actions = parse(r#"{"vop_action":["alert","drop"],"vop_source":["et_open"]}"#);
        assert_eq!(
            two_actions.source, None,
            "an untrusted rule has no trusted source"
        );
        assert_eq!(
            two_actions.metadata_error.as_deref(),
            Some("vop_action has 2 values")
        );
        let both = parse(r#"{"vop_action":["a","b","c"],"vop_source":["x","y"]}"#);
        assert_eq!(
            both.metadata_error.as_deref(),
            Some("vop_action has 3 values, vop_source has 2 values")
        );
    }

    #[tokio::test]
    async fn stream_reader_correlates_and_reports_unmatched() {
        let table = FlowTable::new();
        let (lease, _) = table
            .acquire(key(), "tx", std::time::Duration::from_secs(1))
            .await
            .unwrap();
        let other = FlowKey {
            client: "10.0.0.1:1".parse().unwrap(),
            server: "10.0.0.2:2".parse().unwrap(),
        };
        let mut input = String::new();
        input.push_str(&alert_line(1, key(), 10, 1, None));
        input.push_str("\n\nnot json\n");
        input.push_str(&alert_line(2, other, 11, 1, None));
        input.push('\n');
        input.push_str(&"x".repeat(MAX_EVE_LINE + 10));
        input.push('\n');
        input.push_str(&flow_line(1, key()));
        input.push('\n');
        let unmatched = std::sync::Mutex::new(Vec::new());
        let n = read_eve_stream(input.as_bytes(), &table, &|a: EveAlert| {
            unmatched.lock().unwrap().push(a.sid)
        })
        .await
        .unwrap();
        assert_eq!(n, 3);
        assert_eq!(*unmatched.lock().unwrap(), vec![11]);
        let obs = lease.observation();
        assert_eq!(obs.alerts.len(), 1);
        assert!(obs.ended.is_some());
    }

    #[tokio::test]
    async fn unix_socket_server() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eve.sock");
        std::fs::write(&path, b"stale").unwrap();
        let listener = bind_eve_socket(&path).unwrap();
        let table = Arc::new(FlowTable::new());
        let (lease, _) = table
            .acquire(key(), "tx", std::time::Duration::from_secs(1))
            .await
            .unwrap();
        tokio::spawn(serve_eve(
            listener,
            table.clone(),
            Arc::new(|_a: EveAlert| {}),
        ));
        let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
        use tokio::io::AsyncWriteExt;
        s.write_all(format!("{}\n", flow_line(3, key())).as_bytes())
            .await
            .unwrap();
        let mut rx = lease.watch();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            rx.wait_for(|o| o.ended.is_some()),
        )
        .await
        .unwrap()
        .unwrap();
    }
}
