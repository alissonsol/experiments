//! Requirements: SEC-003, AV-003, AV-004, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42827d63-324a-4798-b9aa-9c6747b93996
//!
//! RFC 3507 server: connection loop with keep-alive, bounded heads and
//! encapsulated headers, read/idle timeouts, `Max-Connections` enforcement
//! (503 when exceeded), `OPTIONS` answered from the handler's
//! [`ServiceOptions`], and a [`Transaction`] object through which a handler
//! reads the (preview and remaining) chunked body and writes a `204`, a
//! complete encapsulated message or a streamed body that can be finished
//! with the final chunk or aborted (connection closed without it).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use super::chunked::{ChunkDecoder, ChunkError, ChunkEvent, LAST_CHUNK, encode_chunk};
use super::http::{HttpError, HttpRequestHead, HttpResponseHead};
use super::parser::{EncapPart, Encapsulated, IcapParseError, IcapRequestHead, Method};
use super::response::{IcapResponseHead, ServiceOptions, options_response};

/// Boxed read half of a connection.
pub type BoxRead = Box<dyn AsyncRead + Send + Unpin>;
/// Boxed write half of a connection.
pub type BoxWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// Errors of one ICAP exchange.
#[derive(Debug, thiserror::Error)]
pub enum IcapError {
    /// Socket error.
    #[error("i/o: {0}")]
    Io(#[from] io::Error),
    /// Read timeout.
    #[error("timeout")]
    Timeout,
    /// ICAP head error.
    #[error("icap: {0}")]
    Parse(#[from] IcapParseError),
    /// Encapsulated HTTP head error.
    #[error("http: {0}")]
    Http(#[from] HttpError),
    /// Chunked body error.
    #[error("chunked: {0}")]
    Chunk(#[from] ChunkError),
    /// A head exceeded its limit.
    #[error("head too large")]
    TooLarge,
    /// Peer closed mid-message.
    #[error("unexpected end of stream")]
    UnexpectedEof,
    /// Handler misuse of the transaction API or a protocol violation.
    #[error("protocol: {0}")]
    Protocol(&'static str),
}

impl IcapError {
    /// ICAP status to answer with when no response was started.
    pub fn status(&self) -> u16 {
        match self {
            IcapError::Parse(e) => e.status(),
            IcapError::Http(_) | IcapError::Chunk(_) => 400,
            IcapError::TooLarge => 413,
            IcapError::Timeout => 408,
            _ => 500,
        }
    }
}

/// Server limits.
#[derive(Debug, Clone)]
pub struct ServerLimits {
    /// Maximum ICAP request head size.
    pub max_head: usize,
    /// Maximum total encapsulated HTTP header bytes.
    pub max_encap_headers: usize,
    /// Timeout of each read inside a request.
    pub read_timeout: Duration,
    /// Idle keep-alive timeout between requests.
    pub idle_timeout: Duration,
    /// Concurrent connections (also advertised as `Max-Connections`).
    pub max_connections: usize,
}

impl Default for ServerLimits {
    fn default() -> Self {
        ServerLimits {
            max_head: 64 * 1024,
            max_encap_headers: 256 * 1024,
            read_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(120),
            max_connections: 128,
        }
    }
}

/// An ICAP service implementation.
#[async_trait]
pub trait IcapHandler: Send + Sync + 'static {
    /// Options of `service`, `None` if unknown (404).
    fn options(&self, service: &str) -> Option<ServiceOptions>;
    /// Current ISTag value (without quotes).
    fn istag(&self) -> String;
    /// Handles one REQMOD/RESPMOD transaction. The handler must answer
    /// through `tx` (respond, stream or abort).
    async fn handle(&self, tx: &mut Transaction<'_>) -> Result<(), IcapError>;
}

/// One connection's I/O.
pub struct Conn {
    reader: BufReader<BoxRead>,
    writer: BoxWrite,
}

impl Conn {
    /// Wraps read and write halves.
    pub fn new(reader: BoxRead, writer: BoxWrite) -> Self {
        Conn {
            reader: BufReader::with_capacity(64 * 1024, reader),
            writer,
        }
    }

    async fn write_flush(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writer.write_all(bytes).await?;
        self.writer.flush().await
    }
}

async fn with_timeout<T>(
    d: Duration,
    f: impl Future<Output = Result<T, IcapError>>,
) -> Result<T, IcapError> {
    tokio::time::timeout(d, f)
        .await
        .map_err(|_| IcapError::Timeout)?
}

/// Reads one line (including `\n`) into `out`, failing past `limit` total.
async fn read_line_limited(
    r: &mut BufReader<BoxRead>,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, IcapError> {
    let mut read = 0;
    loop {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Ok(read);
        }
        let (n, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if out.len() + n > limit {
            return Err(IcapError::TooLarge);
        }
        out.extend_from_slice(&buf[..n]);
        r.consume(n);
        read += n;
        if done {
            return Ok(read);
        }
    }
}

/// Reads an ICAP head up to and including the empty line. Leading empty
/// lines are skipped. `Ok(None)` on clean EOF before any byte.
async fn read_head(r: &mut BufReader<BoxRead>, limit: usize) -> Result<Option<Vec<u8>>, IcapError> {
    let mut head = Vec::new();
    loop {
        let start = head.len();
        let n = read_line_limited(r, &mut head, limit).await?;
        if n == 0 {
            return if head.iter().all(|b| *b == b'\r' || *b == b'\n') {
                Ok(None)
            } else {
                Err(IcapError::UnexpectedEof)
            };
        }
        let line = &head[start..];
        let blank = line == b"\r\n" || line == b"\n";
        if blank {
            if head[..start].iter().all(|b| *b == b'\r' || *b == b'\n') {
                head.clear();
                continue;
            }
            return Ok(Some(head));
        }
        if !line.ends_with(b"\n") {
            return Err(IcapError::UnexpectedEof);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyState {
    NoBody,
    Reading { preview: bool },
    PreviewEnded,
    Done,
    Broken,
}

/// State of the ICAP response of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespState {
    /// Nothing sent yet.
    NotStarted,
    /// A streamed response is prepared but its head is not sent yet
    /// ([`Transaction::defer_response_stream`]): it is sent with the first
    /// body byte or at [`Transaction::finish`]. Until then the
    /// transaction can still be answered with a complete replacement
    /// response (block page).
    Deferred,
    /// Head sent, body being streamed.
    Streaming,
    /// Complete response sent.
    Finished,
    /// Aborted: connection closed without the final chunk.
    Aborted,
}

/// One REQMOD/RESPMOD transaction.
pub struct Transaction<'c> {
    conn: &'c mut Conn,
    /// ICAP request head.
    pub head: IcapRequestHead,
    /// Encapsulated sections.
    pub encap: Encapsulated,
    /// Encapsulated HTTP request head.
    pub req_hdr: Option<HttpRequestHead>,
    /// Encapsulated HTTP response head.
    pub res_hdr: Option<HttpResponseHead>,
    istag: String,
    allow_204: bool,
    body: BodyState,
    decoder: ChunkDecoder,
    resp: RespState,
    body_bytes: u64,
    read_timeout: Duration,
    continued: bool,
    pending: std::collections::VecDeque<Bytes>,
    /// ICAP head plus encapsulated HTTP head of a deferred stream.
    deferred_head: Option<Vec<u8>>,
}

impl<'c> Transaction<'c> {
    /// True if a body follows the headers.
    pub fn has_body(&self) -> bool {
        self.encap.has_body()
    }

    /// Body bytes read so far.
    pub fn body_bytes_read(&self) -> u64 {
        self.body_bytes
    }

    /// True if a `204` may be sent now (`Allow: 204`, or still in preview).
    pub fn can_204(&self) -> bool {
        self.resp == RespState::NotStarted
            && (self.allow_204
                || (!self.continued
                    && matches!(
                        self.body,
                        BodyState::PreviewEnded | BodyState::Reading { preview: true }
                    )))
    }

    /// Response state.
    pub fn resp_state(&self) -> RespState {
        self.resp
    }

    /// True once the client has nothing more to send for this transaction.
    pub fn body_complete(&self) -> bool {
        match self.body {
            BodyState::NoBody | BodyState::Done => true,
            BodyState::PreviewEnded => self.resp == RespState::Finished,
            _ => false,
        }
    }

    /// Reads the next piece of body data; `None` at the end. Sends
    /// `100 Continue` automatically when a preview ended without `ieof`.
    pub async fn next_body_chunk(&mut self) -> Result<Option<Bytes>, IcapError> {
        if let Some(p) = self.pending.pop_front() {
            return Ok(Some(p));
        }
        self.read_chunk(false).await
    }

    /// Finishes the preview phase before a response is started: buffers
    /// the preview data (returned later by [`Self::next_body_chunk`]) and
    /// sends `100 Continue` when the client has more body to send.
    pub async fn ensure_continued(&mut self) -> Result<(), IcapError> {
        while matches!(self.body, BodyState::Reading { preview: true }) {
            if let Some(c) = self.read_chunk(true).await? {
                self.pending.push_back(c);
            }
        }
        if self.body == BodyState::PreviewEnded {
            self.send_continue().await?;
        }
        Ok(())
    }

    async fn send_continue(&mut self) -> Result<(), IcapError> {
        if self.resp != RespState::NotStarted {
            return Err(IcapError::Protocol("cannot continue after responding"));
        }
        let cont = IcapResponseHead::new(100).to_bytes(&self.istag);
        self.conn.write_flush(&cont).await?;
        self.continued = true;
        self.decoder.reset();
        self.body = BodyState::Reading { preview: false };
        Ok(())
    }

    async fn read_chunk(&mut self, stop_at_preview_end: bool) -> Result<Option<Bytes>, IcapError> {
        loop {
            match self.body {
                BodyState::NoBody | BodyState::Done => return Ok(None),
                BodyState::Broken => return Err(IcapError::Protocol("body stream broken")),
                BodyState::PreviewEnded => self.send_continue().await?,
                BodyState::Reading { preview } => {
                    let timeout = self.read_timeout;
                    let step = with_timeout(timeout, async {
                        let buf = self.conn.reader.fill_buf().await?;
                        if buf.is_empty() {
                            return Err(IcapError::UnexpectedEof);
                        }
                        let (n, ev) = self.decoder.feed(buf)?;
                        let out = match ev {
                            ChunkEvent::Data(d) => Some(Ok(Bytes::copy_from_slice(d))),
                            ChunkEvent::End { ieof } => Some(Err(ieof)),
                            ChunkEvent::None => None,
                        };
                        self.conn.reader.consume(n);
                        Ok(out)
                    })
                    .await;
                    match step {
                        Err(e) => {
                            self.body = BodyState::Broken;
                            return Err(e);
                        }
                        Ok(Some(Ok(data))) => {
                            self.body_bytes += data.len() as u64;
                            return Ok(Some(data));
                        }
                        Ok(Some(Err(ieof))) => {
                            if preview && !ieof {
                                self.body = BodyState::PreviewEnded;
                                if stop_at_preview_end {
                                    return Ok(None);
                                }
                            } else {
                                self.body = BodyState::Done;
                                return Ok(None);
                            }
                        }
                        Ok(None) => {}
                    }
                }
            }
        }
    }

    /// Reads and discards the rest of the body; returns bytes discarded.
    pub async fn drain_body(&mut self) -> Result<u64, IcapError> {
        let mut n = 0;
        while let Some(c) = self.next_body_chunk().await? {
            n += c.len() as u64;
        }
        Ok(n)
    }

    /// Reads the whole remaining body into memory, failing past `limit`.
    pub async fn read_body_to_vec(&mut self, limit: u64) -> Result<Vec<u8>, IcapError> {
        let mut out = Vec::new();
        while let Some(c) = self.next_body_chunk().await? {
            if out.len() as u64 + c.len() as u64 > limit {
                return Err(IcapError::TooLarge);
            }
            out.extend_from_slice(&c);
        }
        Ok(out)
    }

    fn ensure_not_started(&self) -> Result<(), IcapError> {
        if self.resp == RespState::NotStarted {
            Ok(())
        } else {
            Err(IcapError::Protocol("response already started"))
        }
    }

    /// True once anything of the ICAP response went to the client (or it
    /// was aborted): from then on only [`Self::send_body`],
    /// [`Self::finish`] or [`Self::abort`] remain. A deferred stream whose
    /// head was not sent yet is not committed.
    pub fn response_committed(&self) -> bool {
        !matches!(self.resp, RespState::NotStarted | RespState::Deferred)
    }

    /// Sends `204 No Content` (unmodified).
    pub async fn respond_204(&mut self) -> Result<(), IcapError> {
        self.ensure_not_started()?;
        if !self.can_204() {
            return Err(IcapError::Protocol("204 not allowed"));
        }
        let h = IcapResponseHead::new(204).to_bytes(&self.istag);
        self.conn.write_flush(&h).await?;
        self.resp = RespState::Finished;
        Ok(())
    }

    /// Sends a complete encapsulated HTTP response (REQMOD satisfaction or
    /// RESPMOD replacement) with an optional body.
    pub async fn respond_http(
        &mut self,
        head: &HttpResponseHead,
        body: Option<&[u8]>,
    ) -> Result<(), IcapError> {
        if self.resp == RespState::Deferred {
            // Replaces the prepared stream; nothing of it was sent.
            self.deferred_head = None;
            self.resp = RespState::NotStarted;
        }
        self.ensure_not_started()?;
        let hdr = head.to_bytes();
        let body_part = if body.is_some() {
            EncapPart::ResBody
        } else {
            EncapPart::NullBody
        };
        let r = IcapResponseHead::new(200)
            .with_sections(&[(EncapPart::ResHdr, hdr.len()), (body_part, 0)]);
        let mut out = r.to_bytes(&self.istag);
        out.extend_from_slice(&hdr);
        if let Some(b) = body {
            encode_chunk(b, &mut out);
            out.extend_from_slice(LAST_CHUNK);
        }
        self.conn.write_flush(&out).await?;
        self.resp = RespState::Finished;
        Ok(())
    }

    /// Echoes an (unmodified) HTTP request for REQMOD when 204 is not
    /// allowed.
    pub async fn respond_request(
        &mut self,
        head: &HttpRequestHead,
        body: Option<&[u8]>,
    ) -> Result<(), IcapError> {
        self.ensure_not_started()?;
        let hdr = head.to_bytes();
        let body_part = if body.is_some() {
            EncapPart::ReqBody
        } else {
            EncapPart::NullBody
        };
        let r = IcapResponseHead::new(200)
            .with_sections(&[(EncapPart::ReqHdr, hdr.len()), (body_part, 0)]);
        let mut out = r.to_bytes(&self.istag);
        out.extend_from_slice(&hdr);
        if let Some(b) = body {
            encode_chunk(b, &mut out);
            out.extend_from_slice(LAST_CHUNK);
        }
        self.conn.write_flush(&out).await?;
        self.resp = RespState::Finished;
        Ok(())
    }

    /// Starts a streamed RESPMOD response with `head`; follow with
    /// [`Self::send_body`] and [`Self::finish`] or [`Self::abort`].
    pub async fn begin_response_stream(
        &mut self,
        head: &HttpResponseHead,
    ) -> Result<(), IcapError> {
        self.ensure_not_started()?;
        let out = self.stream_head(head);
        self.conn.write_flush(&out).await?;
        self.resp = RespState::Streaming;
        Ok(())
    }

    fn stream_head(&self, head: &HttpResponseHead) -> Vec<u8> {
        let hdr = head.to_bytes();
        let r = IcapResponseHead::new(200)
            .with_sections(&[(EncapPart::ResHdr, hdr.len()), (EncapPart::ResBody, 0)]);
        let mut out = r.to_bytes(&self.istag);
        out.extend_from_slice(&hdr);
        out
    }

    /// Prepares a streamed RESPMOD response with `head` without sending
    /// anything: the head goes out together with the first non-empty
    /// [`Self::send_body`] or with [`Self::finish`]. Until then the
    /// transaction may still be answered with [`Self::respond_http`] (a
    /// block page instead of a truncated `200`, design 14.3 step 4).
    pub fn defer_response_stream(&mut self, head: &HttpResponseHead) -> Result<(), IcapError> {
        self.ensure_not_started()?;
        self.deferred_head = Some(self.stream_head(head));
        self.resp = RespState::Deferred;
        Ok(())
    }

    /// Sends one body chunk of a streamed response (and the deferred head
    /// first, if any).
    pub async fn send_body(&mut self, data: &[u8]) -> Result<(), IcapError> {
        if !matches!(self.resp, RespState::Streaming | RespState::Deferred) {
            return Err(IcapError::Protocol("not streaming"));
        }
        if data.is_empty() {
            return Ok(());
        }
        let mut out = self.deferred_head.take().unwrap_or_default();
        out.reserve(data.len() + 16);
        encode_chunk(data, &mut out);
        self.conn.write_flush(&out).await?;
        self.resp = RespState::Streaming;
        Ok(())
    }

    /// Sends the final chunk (after the deferred head, if any).
    pub async fn finish(&mut self) -> Result<(), IcapError> {
        if !matches!(self.resp, RespState::Streaming | RespState::Deferred) {
            return Err(IcapError::Protocol("not streaming"));
        }
        let mut out = self.deferred_head.take().unwrap_or_default();
        out.extend_from_slice(LAST_CHUNK);
        self.conn.write_flush(&out).await?;
        self.resp = RespState::Finished;
        Ok(())
    }

    /// Aborts the response: shuts the write side down without the final
    /// chunk so the ICAP client (Squid) aborts the HTTP transfer. Reading
    /// the remaining body stays possible (e.g. into quarantine).
    pub async fn abort(&mut self) {
        self.deferred_head = None;
        self.resp = RespState::Aborted;
        // Best effort: the peer may already be gone.
        let _ = self.conn.writer.shutdown().await;
    }
}

/// Writes an error response and returns.
async fn write_error(conn: &mut Conn, status: u16, istag: &str) {
    let mut h = IcapResponseHead::new(status);
    h.headers.push("Connection", "close");
    let _ = conn.write_flush(&h.to_bytes(istag)).await;
}

/// Serves one connection until close, error or idle timeout.
pub async fn serve_connection(
    handler: Arc<dyn IcapHandler>,
    reader: BoxRead,
    writer: BoxWrite,
    limits: ServerLimits,
) {
    let mut conn = Conn::new(reader, writer);
    loop {
        let istag = handler.istag();
        let head = match tokio::time::timeout(
            limits.idle_timeout,
            read_head(&mut conn.reader, limits.max_head),
        )
        .await
        {
            Err(_) | Ok(Ok(None)) => return,
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "icap head read failed");
                write_error(&mut conn, e.status(), &istag).await;
                return;
            }
            Ok(Ok(Some(h))) => h,
        };
        let head = match IcapRequestHead::parse(&head) {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!(error = %e, "icap head rejected");
                write_error(&mut conn, e.status(), &istag).await;
                return;
            }
        };
        let keep = match process(&handler, &mut conn, head, &limits, &istag).await {
            Ok(keep) => keep,
            Err(()) => return,
        };
        if !keep {
            let _ = conn.writer.shutdown().await;
            return;
        }
    }
}

/// Handles one request; `Ok(true)` to keep the connection.
async fn process(
    handler: &Arc<dyn IcapHandler>,
    conn: &mut Conn,
    head: IcapRequestHead,
    limits: &ServerLimits,
    istag: &str,
) -> Result<bool, ()> {
    let Some(opts) = handler.options(&head.service) else {
        write_error(conn, 404, istag).await;
        return Err(());
    };
    let encap = match head.headers.get("Encapsulated") {
        Some(v) => Encapsulated::parse(v).and_then(|e| e.validate_for(head.method).map(|()| e)),
        None if head.method == Method::Options => Ok(Encapsulated::null()),
        None => Err(IcapParseError::Encapsulated("missing")),
    };
    let encap = match encap {
        Ok(e) => e,
        Err(e) => {
            write_error(conn, e.status(), istag).await;
            return Err(());
        }
    };
    if head.method == Method::Options {
        if encap.has_body() {
            // opt-body is not used by icapd; refuse rather than guess.
            write_error(conn, 400, istag).await;
            return Err(());
        }
        let resp = options_response(&opts, limits.max_connections).to_bytes(istag);
        if conn.write_flush(&resp).await.is_err() {
            return Err(());
        }
        return Ok(!head.wants_close());
    }
    if head.method != opts.method {
        write_error(conn, 405, istag).await;
        return Err(());
    }
    let preview = match head.preview() {
        Ok(p) => p,
        Err(e) => {
            write_error(conn, e.status(), istag).await;
            return Err(());
        }
    };
    let hlen = encap.headers_len();
    if hlen > limits.max_encap_headers {
        write_error(conn, 413, istag).await;
        return Err(());
    }
    let mut hdrs = vec![0u8; hlen];
    let read = with_timeout(limits.read_timeout, async {
        conn.reader
            .read_exact(&mut hdrs)
            .await
            .map_err(IcapError::from)?;
        Ok(())
    })
    .await;
    if read.is_err() {
        write_error(conn, 400, istag).await;
        return Err(());
    }
    let parse_sections =
        || -> Result<(Option<HttpRequestHead>, Option<HttpResponseHead>), HttpError> {
            let req = encap
                .range(EncapPart::ReqHdr)
                .map(|r| HttpRequestHead::parse(&hdrs[r]))
                .transpose()?;
            let res = encap
                .range(EncapPart::ResHdr)
                .map(|r| HttpResponseHead::parse(&hdrs[r]))
                .transpose()?;
            Ok((req, res))
        };
    let (req_hdr, res_hdr) = match parse_sections() {
        Ok(v) => v,
        Err(_) => {
            write_error(conn, 400, istag).await;
            return Err(());
        }
    };
    let wants_close = head.wants_close();
    let allow_204 = head.allows_204();
    let body = if encap.has_body() {
        BodyState::Reading {
            preview: preview.is_some(),
        }
    } else {
        BodyState::NoBody
    };
    let mut tx = Transaction {
        conn,
        head,
        encap,
        req_hdr,
        res_hdr,
        istag: istag.to_owned(),
        allow_204,
        body,
        decoder: ChunkDecoder::default(),
        resp: RespState::NotStarted,
        body_bytes: 0,
        read_timeout: limits.read_timeout,
        continued: false,
        pending: std::collections::VecDeque::new(),
        deferred_head: None,
    };
    let result = handler.handle(&mut tx).await;
    if let Err(e) = &result {
        tracing::debug!(error = %e, "icap transaction failed");
        if !tx.response_committed() {
            write_error(tx.conn, e.status(), istag).await;
            return Err(());
        }
    }
    match tx.resp {
        RespState::Finished => Ok(result.is_ok() && tx.body_complete() && !wants_close),
        RespState::NotStarted | RespState::Deferred => {
            write_error(tx.conn, 500, istag).await;
            Err(())
        }
        RespState::Streaming | RespState::Aborted => Err(()),
    }
}

/// TCP ICAP server.
pub struct IcapServer {
    handler: Arc<dyn IcapHandler>,
    limits: ServerLimits,
}

impl IcapServer {
    /// New server.
    pub fn new(handler: Arc<dyn IcapHandler>, limits: ServerLimits) -> Self {
        IcapServer { handler, limits }
    }

    /// Accepts connections until `shutdown` becomes `true`.
    pub async fn serve(
        &self,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let sem = Arc::new(Semaphore::new(self.limits.max_connections.max(1)));
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let (stream, _) = match res {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::warn!(error = %e, "accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let (r, w) = stream.into_split();
                    match sem.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let h = self.handler.clone();
                            let limits = self.limits.clone();
                            tokio::spawn(async move {
                                serve_connection(h, Box::new(r), Box::new(w), limits).await;
                                drop(permit);
                            });
                        }
                        Err(_) => {
                            let istag = self.handler.istag();
                            tokio::spawn(async move {
                                let mut conn = Conn::new(Box::new(r), Box::new(w));
                                write_error(&mut conn, 503, &istag).await;
                            });
                        }
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icap::chunked::encode_body;
    use tokio::io::{AsyncReadExt, DuplexStream, duplex};

    /// Echo handler: RESPMOD streams the body back; REQMOD on `/blk` sends
    /// a 403; `/two` consumes the body and answers 204.
    struct Echo;

    #[async_trait]
    impl IcapHandler for Echo {
        fn options(&self, service: &str) -> Option<ServiceOptions> {
            let method = match service {
                "resp" | "dfr" => Method::Respmod,
                "req" | "blk" | "two" | "bad" | "none" => Method::Reqmod,
                _ => return None,
            };
            Some(ServiceOptions {
                method,
                service: "test".into(),
                preview: Some(0),
                transfer_preview_all: true,
                allow_204: true,
                ttl_secs: 60,
            })
        }
        fn istag(&self) -> String {
            "T".into()
        }
        async fn handle(&self, tx: &mut Transaction<'_>) -> Result<(), IcapError> {
            match tx.head.service.as_str() {
                "resp" => {
                    let head = tx.res_hdr.clone().ok_or(IcapError::Protocol("no res"))?;
                    if !tx.has_body() {
                        return tx.respond_204().await;
                    }
                    tx.ensure_continued().await?;
                    tx.begin_response_stream(&head).await?;
                    assert!(tx.begin_response_stream(&head).await.is_err());
                    while let Some(c) = tx.next_body_chunk().await? {
                        if c.contains(&b'!') {
                            tx.abort().await;
                            return Ok(());
                        }
                        tx.send_body(&c).await?;
                    }
                    tx.send_body(b"").await?;
                    tx.finish().await
                }
                "dfr" => {
                    // Holds everything; `!` => block page, `?` => handler
                    // error, `~` => abort, otherwise the body.
                    let head = tx.res_hdr.clone().ok_or(IcapError::Protocol("no res"))?;
                    tx.ensure_continued().await?;
                    tx.defer_response_stream(&head)?;
                    assert!(!tx.response_committed());
                    assert!(tx.defer_response_stream(&head).is_err());
                    let body = tx.read_body_to_vec(1 << 20).await?;
                    if body.contains(&b'!') {
                        let mut h = HttpResponseHead::new(403, "Forbidden");
                        h.headers.push("Content-Length", "5");
                        return tx.respond_http(&h, Some(b"block")).await;
                    }
                    if body.contains(&b'?') {
                        return Err(IcapError::Protocol("scan failed"));
                    }
                    if body.contains(&b'~') {
                        tx.abort().await;
                        return Ok(());
                    }
                    tx.send_body(b"").await?;
                    assert!(!tx.response_committed());
                    tx.send_body(&body).await?;
                    assert_eq!(tx.response_committed(), !body.is_empty());
                    tx.finish().await
                }
                "blk" => {
                    let mut h = HttpResponseHead::new(403, "Forbidden");
                    h.headers.push("Content-Length", "0");
                    tx.respond_http(&h, None).await
                }
                "two" => {
                    tx.drain_body().await?;
                    tx.respond_204().await
                }
                "bad" => Err(IcapError::Protocol("boom")),
                "none" => Ok(()),
                _ => {
                    let body = tx.read_body_to_vec(10).await?;
                    let req = tx.req_hdr.clone().ok_or(IcapError::Protocol("no req"))?;
                    tx.respond_request(&req, if tx.has_body() { Some(&body) } else { None })
                        .await
                }
            }
        }
    }

    fn start(limits: ServerLimits) -> DuplexStream {
        let (client, server) = duplex(1 << 20);
        let (r, w) = tokio::io::split(server);
        tokio::spawn(serve_connection(
            Arc::new(Echo),
            Box::new(r),
            Box::new(w),
            limits,
        ));
        client
    }

    async fn read_all(c: &mut DuplexStream) -> String {
        let mut s = Vec::new();
        let _ = c.read_to_end(&mut s).await;
        String::from_utf8_lossy(&s).into_owned()
    }

    fn respmod(body: Option<&[u8]>, extra: &str) -> Vec<u8> {
        let res = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        let (enc, b) = match body {
            Some(b) => (
                format!("res-hdr=0, res-body={}", res.len()),
                encode_body(b, 3),
            ),
            None => (format!("res-hdr=0, null-body={}", res.len()), Vec::new()),
        };
        let mut out = format!(
            "RESPMOD icap://x/resp ICAP/1.0\r\nHost: x\r\n{extra}Encapsulated: {enc}\r\n\r\n"
        )
        .into_bytes();
        out.extend_from_slice(res);
        out.extend_from_slice(&b);
        out
    }

    #[tokio::test]
    async fn options_and_keep_alive() {
        let mut c = start(ServerLimits::default());
        c.write_all(b"\r\nOPTIONS icap://x/resp ICAP/1.0\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        c.write_all(&respmod(Some(b"hello world"), "Allow: 204\r\n"))
            .await
            .unwrap();
        c.write_all(b"OPTIONS icap://x/req ICAP/1.0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let out = read_all(&mut c).await;
        assert!(out.starts_with("ICAP/1.0 200 OK\r\nISTag: \"T\"\r\nMethods: RESPMOD"));
        assert!(out.contains("Max-Connections: 128"));
        assert!(out.contains("Encapsulated: res-hdr=0, res-body=45"));
        let (data, _, _) = crate::icap::chunked::decode_all(
            out.split("text/plain\r\n\r\n").nth(1).unwrap().as_bytes(),
            100,
        )
        .unwrap();
        assert_eq!(data, b"hello world");
        assert!(out.contains("Methods: REQMOD"));
    }

    #[tokio::test]
    async fn preview_then_continue_and_204() {
        let mut c = start(ServerLimits::default());
        // Preview 0 without ieof: server must answer 100 Continue.
        let res = b"HTTP/1.1 200 OK\r\n\r\n";
        let mut req = format!("RESPMOD icap://x/resp ICAP/1.0\r\nPreview: 0\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n", res.len()).into_bytes();
        req.extend_from_slice(res);
        req.extend_from_slice(b"0\r\n\r\n");
        c.write_all(&req).await.unwrap();
        let mut buf = vec![0u8; 256];
        let n = c.read(&mut buf).await.unwrap();
        let first = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(first.starts_with("ICAP/1.0 100 Continue"), "{first}");
        c.write_all(b"3\r\nabc\r\n0\r\n\r\n").await.unwrap();
        // Preview with ieof: complete body inside preview.
        let mut req2 = format!("RESPMOD icap://x/resp ICAP/1.0\r\nPreview: 10\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n", res.len()).into_bytes();
        req2.extend_from_slice(res);
        req2.extend_from_slice(b"2\r\nhi\r\n0; ieof\r\n\r\n");
        c.write_all(&req2).await.unwrap();
        // Null body: 204.
        c.write_all(&respmod(None, "Allow: 204\r\nConnection: close\r\n"))
            .await
            .unwrap();
        let out = read_all(&mut c).await;
        assert!(out.contains("3\r\nabc\r\n0\r\n\r\n"));
        assert!(out.contains("2\r\nhi\r\n0\r\n\r\n"));
        assert!(
            !out.contains("100 Continue"),
            "ieof preview must not be continued"
        );
        assert!(out.ends_with(
            "ICAP/1.0 204 No Content\r\nISTag: \"T\"\r\nEncapsulated: null-body=0\r\n\r\n"
        ));
    }

    fn deferred(body: Option<&[u8]>) -> Vec<u8> {
        let m = respmod(body, "Connection: close\r\n");
        let s = String::from_utf8_lossy(&m).replacen("icap://x/resp", "icap://x/dfr", 1);
        s.into_bytes()
    }

    #[tokio::test]
    async fn deferred_stream_sends_head_with_the_first_body_byte() {
        let mut c = start(ServerLimits::default());
        c.write_all(&deferred(Some(b"hello"))).await.unwrap();
        let out = read_all(&mut c).await;
        assert!(out.starts_with("ICAP/1.0 200 OK"), "{out}");
        assert_eq!(out.matches("ICAP/1.0").count(), 1, "{out}");
        assert!(out.contains("HTTP/1.1 200 OK"), "{out}");
        assert!(out.ends_with("5\r\nhello\r\n0\r\n\r\n"), "{out}");
        // Empty body: the head goes out with the final chunk.
        let mut c = start(ServerLimits::default());
        c.write_all(&deferred(Some(b""))).await.unwrap();
        let out = read_all(&mut c).await;
        assert!(
            out.contains("HTTP/1.1 200 OK") && out.ends_with("0\r\n\r\n"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn deferred_stream_can_still_be_replaced_by_a_block_page() {
        let mut c = start(ServerLimits::default());
        c.write_all(&deferred(Some(b"evil!"))).await.unwrap();
        let out = read_all(&mut c).await;
        assert!(out.starts_with("ICAP/1.0 200 OK"), "{out}");
        assert!(out.contains("HTTP/1.1 403 Forbidden"), "{out}");
        assert!(!out.contains("HTTP/1.1 200 OK"), "{out}");
        assert!(out.ends_with("5\r\nblock\r\n0\r\n\r\n"), "{out}");
        // A handler error before anything was sent: an ICAP error status,
        // never a partial 200.
        let mut c = start(ServerLimits::default());
        c.write_all(&deferred(Some(b"what?"))).await.unwrap();
        let out = read_all(&mut c).await;
        assert!(out.starts_with("ICAP/1.0 500"), "{out}");
        assert!(!out.contains("HTTP/1.1 200 OK"), "{out}");
        // Abort of a deferred stream: nothing at all is sent.
        let mut c = start(ServerLimits::default());
        c.write_all(&deferred(Some(b"~"))).await.unwrap();
        assert_eq!(read_all(&mut c).await, "");
    }

    #[tokio::test]
    async fn abort_closes_without_final_chunk() {
        let mut c = start(ServerLimits::default());
        c.write_all(&respmod(Some(b"ok!"), "")).await.unwrap();
        let out = read_all(&mut c).await;
        assert!(out.starts_with("ICAP/1.0 200 OK"));
        assert!(!out.ends_with("0\r\n\r\n"));
    }

    #[tokio::test]
    async fn reqmod_variants() {
        let mut c = start(ServerLimits::default());
        let req = b"POST /x HTTP/1.1\r\nHost: h\r\n\r\n";
        let mut m = format!(
            "REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n",
            req.len()
        )
        .into_bytes();
        m.extend_from_slice(req);
        m.extend_from_slice(&encode_body(b"data", 2));
        let mut n = format!(
            "REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n",
            req.len()
        )
        .into_bytes();
        n.extend_from_slice(req);
        let mut b = format!(
            "REQMOD icap://x/blk ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n",
            req.len()
        )
        .into_bytes();
        b.extend_from_slice(req);
        let mut t = format!("REQMOD icap://x/two ICAP/1.0\r\nAllow: 204\r\nConnection: close\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n", req.len()).into_bytes();
        t.extend_from_slice(req);
        t.extend_from_slice(&encode_body(b"zz", 1));
        for x in [m, n, b, t] {
            c.write_all(&x).await.unwrap();
        }
        let out = read_all(&mut c).await;
        assert!(out.contains("Encapsulated: req-hdr=0, req-body=29"));
        assert!(out.contains("4\r\ndata\r\n0\r\n\r\n"));
        assert!(out.contains("Encapsulated: req-hdr=0, null-body=29"));
        assert!(out.contains("HTTP/1.1 403 Forbidden"));
        assert!(
            out.ends_with("204 No Content\r\nISTag: \"T\"\r\nEncapsulated: null-body=0\r\n\r\n")
        );
    }

    async fn expect_status(input: &[u8], limits: ServerLimits, status: &str) {
        let mut c = start(limits);
        c.write_all(input).await.unwrap();
        let out = read_all(&mut c).await;
        assert!(
            out.starts_with(&format!("ICAP/1.0 {status}")),
            "{status}: {out}"
        );
    }

    #[tokio::test]
    async fn error_statuses() {
        let d = ServerLimits::default;
        expect_status(b"OPTIONS icap://x/zzz ICAP/1.0\r\n\r\n", d(), "404").await;
        expect_status(b"FOO icap://x/req ICAP/1.0\r\n\r\n", d(), "501").await;
        expect_status(b"OPTIONS icap://x/req ICAP/9.9\r\n\r\n", d(), "505").await;
        expect_status(
            b"RESPMOD icap://x/req ICAP/1.0\r\nEncapsulated: null-body=0\r\n\r\n",
            d(),
            "405",
        )
        .await;
        expect_status(b"REQMOD icap://x/req ICAP/1.0\r\n\r\n", d(), "400").await;
        expect_status(
            b"REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: res-hdr=0, null-body=3\r\n\r\n",
            d(),
            "400",
        )
        .await;
        expect_status(
            b"OPTIONS icap://x/req ICAP/1.0\r\nEncapsulated: opt-body=0\r\n\r\n",
            d(),
            "400",
        )
        .await;
        expect_status(b"REQMOD icap://x/req ICAP/1.0\r\nPreview: q\r\nEncapsulated: req-hdr=0, null-body=3\r\n\r\n", d(), "400").await;
        expect_status(
            b"REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body=5\r\n\r\nGET /",
            d(),
            "400",
        )
        .await;
        expect_status(
            b"REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body=7\r\n\r\nGARBAGE",
            d(),
            "400",
        )
        .await;
        let small = ServerLimits {
            max_head: 16,
            ..ServerLimits::default()
        };
        expect_status(b"OPTIONS icap://x/req ICAP/1.0\r\n\r\n", small, "413").await;
        let small = ServerLimits {
            max_encap_headers: 4,
            ..ServerLimits::default()
        };
        expect_status(
            b"REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body=7\r\n\r\nGET / H",
            small,
            "413",
        )
        .await;
        let req = b"GET / HTTP/1.1\r\n\r\n";
        let mut bad = format!(
            "REQMOD icap://x/bad ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n",
            req.len()
        )
        .into_bytes();
        bad.extend_from_slice(req);
        expect_status(&bad, d(), "500").await;
        let mut none = format!(
            "REQMOD icap://x/none ICAP/1.0\r\nEncapsulated: req-hdr=0, null-body={}\r\n\r\n",
            req.len()
        )
        .into_bytes();
        none.extend_from_slice(req);
        expect_status(&none, d(), "500").await;
        let mut big = format!(
            "REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n",
            req.len()
        )
        .into_bytes();
        big.extend_from_slice(req);
        big.extend_from_slice(&encode_body(b"more than ten bytes", 50));
        expect_status(&big, d(), "413").await;
        let mut badchunk = format!(
            "REQMOD icap://x/req ICAP/1.0\r\nEncapsulated: req-hdr=0, req-body={}\r\n\r\n",
            req.len()
        )
        .into_bytes();
        badchunk.extend_from_slice(req);
        badchunk.extend_from_slice(b"zz\r\n");
        expect_status(&badchunk, d(), "400").await;
    }

    #[tokio::test]
    async fn timeouts_and_eof() {
        // Truncated head then EOF: nothing useful to answer but no panic.
        let mut c = start(ServerLimits::default());
        c.write_all(b"OPTIONS icap://x/req").await.unwrap();
        c.shutdown().await.unwrap();
        let out = read_all(&mut c).await;
        assert!(out.is_empty() || out.starts_with("ICAP/1.0 500"));
        // Body read timeout: 408 is impossible after the head was sent, so
        // the stream is closed.
        let limits = ServerLimits {
            read_timeout: Duration::from_millis(50),
            ..ServerLimits::default()
        };
        let mut c = start(limits);
        let res = b"HTTP/1.1 200 OK\r\n\r\n";
        let mut req = format!(
            "RESPMOD icap://x/resp ICAP/1.0\r\nEncapsulated: res-hdr=0, res-body={}\r\n\r\n",
            res.len()
        )
        .into_bytes();
        req.extend_from_slice(res);
        req.extend_from_slice(b"5\r\nab");
        c.write_all(&req).await.unwrap();
        let out = read_all(&mut c).await;
        assert!(out.starts_with("ICAP/1.0 200 OK"));
        assert!(!out.ends_with("0\r\n\r\n"));
        // Idle timeout closes quietly.
        let limits = ServerLimits {
            idle_timeout: Duration::from_millis(30),
            ..ServerLimits::default()
        };
        let mut c = start(limits);
        assert!(read_all(&mut c).await.is_empty());
        assert_eq!(IcapError::Timeout.status(), 408);
        assert_eq!(IcapError::UnexpectedEof.status(), 500);
        assert_eq!(IcapError::Chunk(ChunkError::SizeLine).status(), 400);
    }

    #[tokio::test]
    async fn tcp_server_and_overload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let srv = IcapServer::new(
            Arc::new(Echo),
            ServerLimits {
                max_connections: 1,
                ..ServerLimits::default()
            },
        );
        let task = tokio::spawn(async move { srv.serve(listener, rx).await });
        let mut a = tokio::net::TcpStream::connect(addr).await.unwrap();
        a.write_all(b"OPTIONS icap://x/resp ICAP/1.0\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 512];
        let n = a.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("ICAP/1.0 200"));
        let mut b = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut s = String::new();
        b.read_to_string(&mut s).await.unwrap();
        assert!(s.starts_with("ICAP/1.0 503 Service Overloaded"), "{s}");
        tx.send(true).unwrap();
        task.await.unwrap().unwrap();
    }
}
