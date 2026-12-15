//! Requirements: AV-002, AV-004, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ce496c-dcfb-4b9a-a9d8-fa1d7f50dbd8
//!
//! clamd `INSTREAM` client (design 17.2 limits probe and 17.3
//! reinspection): `zINSTREAM\0`, then chunks framed as a 4-byte big-endian
//! length followed by the data, terminated by a zero length; the reply is
//! one NUL-terminated line (`stream: OK`, `stream: <name> FOUND`,
//! `INSTREAM size limit exceeded. ERROR`, `<msg> ERROR`). The protocol code
//! is generic over the stream; `sys::clamd` connects the Unix socket.

use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vop_domain::security::InspectionOutcome;

/// Data chunk size sent to clamd.
pub const CHUNK: usize = 64 * 1024;
/// Maximum reply length.
pub const MAX_REPLY: usize = 4096;

/// clamd result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamdVerdict {
    /// No detection.
    Clean,
    /// Detection with signature name.
    Found(String),
    /// A scan limit was exceeded (stream size or `Heuristics.Limits.Exceeded`).
    LimitExceeded(String),
    /// clamd reported an error.
    Error(String),
}

impl ClamdVerdict {
    /// Maps to an inspection outcome.
    pub fn outcome(&self) -> InspectionOutcome {
        match self {
            ClamdVerdict::Clean => InspectionOutcome::Clean,
            ClamdVerdict::Found(n) => InspectionOutcome::MalwareDetected { name: n.clone() },
            ClamdVerdict::LimitExceeded(_) => InspectionOutcome::LimitExceededKnown,
            ClamdVerdict::Error(e) => InspectionOutcome::ScanError { detail: e.clone() },
        }
    }
}

/// Client errors.
#[derive(Debug, thiserror::Error)]
pub enum ClamdError {
    /// Socket error.
    #[error("clamd i/o: {0}")]
    Io(#[from] std::io::Error),
    /// No reply within the timeout.
    #[error("clamd timeout")]
    Timeout,
    /// Reply missing or malformed.
    #[error("clamd protocol: {0}")]
    Protocol(String),
}

/// Parses a clamd reply line.
pub fn parse_reply(raw: &[u8]) -> Result<ClamdVerdict, ClamdError> {
    let text = String::from_utf8_lossy(raw);
    let line = text.trim_end_matches(['\0', '\n', '\r']).trim();
    if line.is_empty() {
        return Err(ClamdError::Protocol("empty reply".into()));
    }
    let body = line.strip_prefix("stream:").map_or(line, str::trim);
    if body == "OK" {
        return Ok(ClamdVerdict::Clean);
    }
    if let Some(name) = body.strip_suffix(" FOUND") {
        let name = name.trim().to_owned();
        if name.starts_with("Heuristics.Limits.Exceeded") {
            return Ok(ClamdVerdict::LimitExceeded(name));
        }
        return Ok(ClamdVerdict::Found(name));
    }
    if let Some(msg) = body.strip_suffix("ERROR") {
        let msg = msg.trim().trim_end_matches('.').to_owned();
        if msg.to_ascii_lowercase().contains("size limit exceeded") {
            return Ok(ClamdVerdict::LimitExceeded(msg));
        }
        return Ok(ClamdVerdict::Error(msg));
    }
    Err(ClamdError::Protocol(format!(
        "unexpected reply ({} bytes)",
        line.len()
    )))
}

async fn read_reply<S: AsyncRead + Unpin>(s: &mut S) -> Result<Vec<u8>, ClamdError> {
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.contains(&0) || out.len() > MAX_REPLY {
            break;
        }
    }
    Ok(out)
}

/// Streams `data` through `INSTREAM` on an open clamd connection.
pub async fn instream<S, R>(
    stream: &mut S,
    data: &mut R,
    timeout: Duration,
) -> Result<ClamdVerdict, ClamdError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin + ?Sized,
{
    let fut = async {
        let sent: Result<(), std::io::Error> = async {
            stream.write_all(b"zINSTREAM\0").await?;
            let mut buf = vec![0u8; CHUNK];
            loop {
                let n = data.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                stream.write_all(&(n as u32).to_be_bytes()).await?;
                stream.write_all(&buf[..n]).await?;
            }
            stream.write_all(&0u32.to_be_bytes()).await?;
            stream.flush().await
        }
        .await;
        // clamd may answer early (size limit) and close; read its reply
        // even when the upload failed.
        let reply = read_reply(stream).await;
        match (sent, reply) {
            (_, Ok(r)) if !r.is_empty() => parse_reply(&r),
            (Err(e), _) => Err(ClamdError::Io(e)),
            (Ok(()), Err(e)) => Err(e),
            (Ok(()), Ok(_)) => Err(ClamdError::Protocol("no reply".into())),
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ClamdError::Timeout)?
}

/// Antivirus scanner used for reinspection and the limits probe.
#[async_trait]
pub trait AvScanner: Send + Sync {
    /// Scans a byte stream.
    async fn scan(
        &self,
        data: &mut (dyn AsyncRead + Send + Unpin),
    ) -> Result<ClamdVerdict, ClamdError>;
    /// Raw `VERSION` reply (`ClamAV <engine>/<signatures>/<date>`).
    async fn version(&self) -> Result<String, ClamdError>;
}

/// Sends `zVERSION` on an open clamd connection and returns the reply.
pub async fn version<S>(stream: &mut S, timeout: Duration) -> Result<String, ClamdError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let fut = async {
        stream.write_all(b"zVERSION\0").await?;
        stream.flush().await?;
        let raw = read_reply(stream).await?;
        let text = String::from_utf8_lossy(&raw)
            .trim_end_matches(['\0', '\n', '\r'])
            .trim()
            .to_owned();
        if text.is_empty() {
            return Err(ClamdError::Protocol("empty version reply".into()));
        }
        Ok(text)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ClamdError::Timeout)?
}

/// Splits a `VERSION` reply into `(engine version, signature version)`;
/// unknown parts are empty.
pub fn parse_version(raw: &str) -> (String, String) {
    let mut parts = raw.trim().splitn(3, '/');
    let engine = parts.next().unwrap_or("").trim();
    let engine = engine
        .strip_prefix("ClamAV")
        .map_or(engine, str::trim)
        .to_owned();
    let sigs = parts.next().unwrap_or("").trim().to_owned();
    (engine, sigs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn replies() {
        assert_eq!(parse_reply(b"stream: OK\0").unwrap(), ClamdVerdict::Clean);
        assert_eq!(
            parse_reply(b"stream: Eicar-Signature FOUND\0").unwrap(),
            ClamdVerdict::Found("Eicar-Signature".into())
        );
        assert!(matches!(
            parse_reply(b"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0").unwrap(),
            ClamdVerdict::LimitExceeded(_)
        ));
        assert!(matches!(
            parse_reply(b"INSTREAM size limit exceeded. ERROR\0").unwrap(),
            ClamdVerdict::LimitExceeded(_)
        ));
        assert_eq!(
            parse_reply(b"Can't allocate memory ERROR\n").unwrap(),
            ClamdVerdict::Error("Can't allocate memory".into())
        );
        assert!(parse_reply(b"\0").is_err());
        assert!(parse_reply(b"what").is_err());
        assert_eq!(ClamdVerdict::Clean.outcome(), InspectionOutcome::Clean);
        assert_eq!(
            ClamdVerdict::Found("x".into()).outcome().kind_name(),
            "malware_detected"
        );
        assert_eq!(
            ClamdVerdict::LimitExceeded("x".into()).outcome(),
            InspectionOutcome::LimitExceededKnown
        );
        assert_eq!(
            ClamdVerdict::Error("x".into()).outcome().kind_name(),
            "scan_error"
        );
    }

    async fn fake_clamd(mut s: tokio::io::DuplexStream, reply: &'static [u8]) -> Vec<u8> {
        let mut cmd = [0u8; 10];
        s.read_exact(&mut cmd).await.unwrap();
        assert_eq!(&cmd, b"zINSTREAM\0");
        let mut data = Vec::new();
        loop {
            let mut len = [0u8; 4];
            s.read_exact(&mut len).await.unwrap();
            let n = u32::from_be_bytes(len) as usize;
            if n == 0 {
                break;
            }
            let mut chunk = vec![0u8; n];
            s.read_exact(&mut chunk).await.unwrap();
            data.extend_from_slice(&chunk);
        }
        s.write_all(reply).await.unwrap();
        data
    }

    #[tokio::test]
    async fn instream_framing() {
        let (mut client, server) = duplex(1 << 20);
        let payload = vec![7u8; CHUNK * 2 + 5];
        let srv = tokio::spawn(fake_clamd(server, b"stream: OK\0"));
        let v = instream(&mut client, &mut payload.as_slice(), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(v, ClamdVerdict::Clean);
        assert_eq!(srv.await.unwrap(), payload);
    }

    #[tokio::test]
    async fn early_reply_and_errors() {
        // Server answers immediately and closes: the reply wins.
        let (mut client, mut server) = duplex(64);
        tokio::spawn(async move {
            server
                .write_all(b"INSTREAM size limit exceeded. ERROR\0")
                .await
                .unwrap();
        });
        let big = vec![0u8; 1 << 20];
        let v = instream(&mut client, &mut big.as_slice(), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(v, ClamdVerdict::LimitExceeded(_)));
        // Server closes without a reply.
        let (mut client, server) = duplex(1 << 16);
        tokio::spawn(async move {
            let mut s = server;
            let mut sink = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_millis(100), s.read_to_end(&mut sink)).await;
        });
        let r = instream(&mut client, &mut &b"abc"[..], Duration::from_millis(500)).await;
        assert!(matches!(
            r,
            Err(ClamdError::Protocol(_)) | Err(ClamdError::Timeout) | Err(ClamdError::Io(_))
        ));
        // Silent server: timeout.
        let (mut client, _server) = duplex(1 << 16);
        let r = instream(&mut client, &mut &b"abc"[..], Duration::from_millis(50)).await;
        assert!(matches!(r, Err(ClamdError::Timeout)));
    }

    #[tokio::test]
    async fn version_exchange_and_parse() {
        assert_eq!(
            parse_version("ClamAV 1.4.1/27500/Mon Dec  1 09:00:00 2026"),
            ("1.4.1".into(), "27500".into())
        );
        assert_eq!(
            parse_version("ClamAV 1.4.1"),
            ("1.4.1".into(), String::new())
        );
        let (mut a, mut b) = duplex(1024);
        let srv = tokio::spawn(async move {
            let mut cmd = [0u8; 9];
            b.read_exact(&mut cmd).await.unwrap();
            assert_eq!(&cmd, b"zVERSION\0");
            b.write_all(b"ClamAV 1.4.1/27500/x\0").await.unwrap();
        });
        assert_eq!(
            version(&mut a, Duration::from_secs(5)).await.unwrap(),
            "ClamAV 1.4.1/27500/x"
        );
        srv.await.unwrap();
        let (mut a, mut b) = duplex(1024);
        tokio::spawn(async move {
            let mut cmd = [0u8; 9];
            let _ = b.read_exact(&mut cmd).await;
            let _ = b.write_all(b"\0").await;
        });
        assert!(version(&mut a, Duration::from_secs(5)).await.is_err());
        let (mut a, _b) = duplex(1024);
        assert!(matches!(
            version(&mut a, Duration::from_millis(20)).await,
            Err(ClamdError::Timeout)
        ));
    }
}
