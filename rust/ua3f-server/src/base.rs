//! Port of `internal/server/base`: one connection link's sniffing, HTTP
//! message handling, rule rewriting and forwarding.
//!
//! The Go implementation hands `*ConnLink` around and lets `net/http` parse
//! messages. This port splits the two directions into independent tasks
//! (client → server and server → client); each direction owns its read half
//! and writes through an ordered channel drained by a writer task. The
//! channel is also what `ConnLink::write_l`/`write_r` use, so rule actions
//! (for example the redirect actions) can inject bytes from the synchronous
//! action code.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use ua3f_core::common::http1::{
    read_request_head, read_response, read_response_head, serialize_request,
    serialize_request_head, serialize_response, serialize_response_head, should_send_continue,
    BodyPlan, Http1Error, Http1Reader, CONTINUE_RESPONSE,
};
use ua3f_core::common::{
    socket_cookie, ActionType, ConnLink, ConnStream, ConnWriter, Direction, HttpRequest,
    HttpResponse, Metadata, RewriteDecision, Rewriter,
};
use ua3f_core::config::{Config, RewriteMode};
use ua3f_core::sniff::{self, PeekEof, Protocol, SniffResult};
use ua3f_core::statistics::{ConnectionRecord, PassThroughRecord, Record, Recorder, RemoveRecord};
use ua3f_mitm::mitm::{MiddleMan, MitmError, MitmOutcome};
use ua3f_netfilter::bpf::Sockmap;

/// `base.SO_MARK`.
pub const SO_MARK: i32 = 0xc9;
/// `base.SO_INJECT_MARK`.
pub const SO_INJECT_MARK: i32 = 0xc91;

/// `SOL_SOCKET` option value used by TPROXY/REDIRECT to recover the original
/// destination (`SO_ORIGINAL_DST`).
const SO_ORIGINAL_DST: libc::c_int = 80;

/// Cache TTL used by the Go HTTP/SOCKS5/REDIRECT/TPROXY servers (30 minutes).
pub const CACHE_TTL: Duration = Duration::from_secs(30 * 60);
/// Cache capacity used by the Go servers.
pub const CACHE_CAPACITY: u64 = 512;

/// Capacity of each direction's ordered writer queue. Go writes directly to
/// the socket, so a bounded queue keeps a slow peer from growing memory
/// without bound.
const WRITE_QUEUE_CAPACITY: usize = 256;

/// A message queued for a connection writer task.
enum Msg {
    Data(Vec<u8>),
    /// Flush everything queued before this message; the result is sent back
    /// so the sockmap is only enabled after sniffed bytes reached the socket.
    Flush(oneshot::Sender<io::Result<()>>),
    Close,
}

/// A stream that replays bytes already consumed while sniffing (Go's
/// `bufio.Reader` equivalent for the MitM path).
struct ReplayedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: Box<dyn ConnStream>,
}

impl ReplayedStream {
    fn new(prefix: Vec<u8>, inner: Box<dyn ConnStream>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl AsyncRead for ReplayedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ReplayedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl ConnStream for ReplayedStream {
    fn shutdown_read(&self) -> io::Result<()> {
        self.inner.shutdown_read()
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.inner.shutdown_write()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }

    fn raw_fd(&self) -> Option<RawFd> {
        self.inner.raw_fd()
    }
}

/// A stream shared with a TLS handshake so it can be recovered when the
/// handshake fails before the connection is committed.
///
/// `tokio-rustls` consumes the I/O object passed to `accept`/`connect`; passing
/// this wrapper lets the caller keep an `Arc` to the real stream and take it
/// back (fail-open) when the handshake errors. Polling takes the lock only for
/// the duration of a single poll, so it is never held across an await point.
struct SharedStream {
    inner: Arc<Mutex<Box<dyn ConnStream>>>,
}

impl SharedStream {
    fn new(inner: Arc<Mutex<Box<dyn ConnStream>>>) -> Self {
        Self { inner }
    }
}

impl AsyncRead for SharedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        Pin::new(&mut **guard).poll_read(cx, buf)
    }
}

impl AsyncWrite for SharedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        Pin::new(&mut **guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        Pin::new(&mut **guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        Pin::new(&mut **guard).poll_shutdown(cx)
    }
}

impl ConnStream for SharedStream {
    fn shutdown_read(&self) -> io::Result<()> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .shutdown_read()
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .shutdown_write()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .peer_addr()
    }

    fn raw_fd(&self) -> Option<RawFd> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .raw_fd()
    }
}

fn recover_stream(inner: Arc<Mutex<Box<dyn ConnStream>>>) -> Box<dyn ConnStream> {
    Box::new(SharedStream::new(inner))
}

/// Outcome of the TLS-interception attempt.
enum Intercept {
    /// Not a TLS ClientHello (or no SNI / hostname filter): forward raw.
    NotTls {
        l_conn: Box<dyn ConnStream>,
        r_conn: Box<dyn ConnStream>,
    },
    /// TLS was terminated on both sides.
    Intercepted {
        l_conn: Box<dyn ConnStream>,
        r_conn: Box<dyn ConnStream>,
    },
    /// MitM failed before the upstream was consumed (certificate generation or
    /// client handshake). The original streams and the sniffed prelude are
    /// handed back so the caller can fall back to raw TLS forwarding.
    Failed {
        l_conn: Box<dyn ConnStream>,
        r_conn: Box<dyn ConnStream>,
        prelude: Vec<u8>,
        error: MitmError,
    },
    /// MitM failed after the client TLS stream was terminated (upstream
    /// handshake). The raw streams cannot be reconstructed; the link is closed.
    Fatal { error: MitmError },
}

/// First-byte race used by Global mode so a server-first protocol is not
/// blocked behind the ClientHello sniff.
enum PreludeRace {
    ClientTls {
        prelude: Vec<u8>,
        info: sniff::TlsInfo,
    },
    ClientOther {
        prelude: Vec<u8>,
    },
    ServerFirst {
        client_prelude: Vec<u8>,
        server_prelude: Vec<u8>,
    },
}

/// Classification of the bytes read while sniffing for a TLS ClientHello.
enum PreludeKind {
    NeedMore,
    Tls(sniff::TlsInfo),
    NotTls,
}

fn classify_prelude(prelude: &[u8]) -> PreludeKind {
    if prelude.len() >= 5 {
        match sniff::sniff_tls_client_hello(prelude) {
            Ok(Some(info)) => PreludeKind::Tls(info),
            Ok(None) => PreludeKind::NotTls,
            Err(_) => PreludeKind::NeedMore,
        }
    } else if prelude.len() >= 3 {
        match sniff::sniff_tls(prelude) {
            Ok(false) => PreludeKind::NotTls,
            Ok(true) | Err(_) => PreludeKind::NeedMore,
        }
    } else {
        PreludeKind::NeedMore
    }
}

fn classify_prelude_eof(prelude: &[u8]) -> PreludeKind {
    match sniff::sniff_tls_client_hello_partial(prelude) {
        Some(info) => PreludeKind::Tls(info),
        None => PreludeKind::NotTls,
    }
}

fn replay(stream: Box<dyn ConnStream>, prelude: Vec<u8>) -> Box<dyn ConnStream> {
    if prelude.is_empty() {
        stream
    } else {
        Box::new(ReplayedStream::new(prelude, stream))
    }
}

fn port_of(addr: &str) -> Option<String> {
    let port = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once("]:").map(|(_, port)| port)
    } else {
        addr.rsplit_once(':').map(|(_, port)| port)
    }?;
    if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
        Some(port.to_string())
    } else {
        None
    }
}

/// Reads from `stream` until the first bytes are classified as a TLS
/// ClientHello (returns the consumed prelude and its SNI info), as plain
/// non-TLS data, or as EOF.
///
/// A valid but incomplete TLS record is not classified: Go's
/// `bufio.Reader.Peek(5 + record_len)` waits for the complete record, so this
/// keeps reading until `sniff_tls_client_hello` can parse it. At EOF the
/// partial-parse fallback matches Go (`Peek(Buffered())` when len >= 44).
async fn read_tls_prelude(stream: &mut Box<dyn ConnStream>) -> (Vec<u8>, Option<sniff::TlsInfo>) {
    let mut prelude: Vec<u8> = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    loop {
        match classify_prelude(&prelude) {
            PreludeKind::Tls(info) => return (prelude, Some(info)),
            PreludeKind::NotTls => return (prelude, None),
            PreludeKind::NeedMore => {
                // Go's 16 KiB bufio.Reader cannot Peek records larger than
                // 16384 bytes; sniff already classifies those as non-ClientHello
                // (see MAX_TLS_PRELUDE_LEN). Keep the reader bounded even if a
                // future sniffer reports "need more" past the cap.
                if prelude.len() > sniff::MAX_TLS_PRELUDE_LEN {
                    log::warn!("TLS ClientHello exceeds the 16 KiB sniff buffer, forwarding raw");
                    return (prelude, None);
                }
            }
        }
        let read = match stream.read(&mut buf).await {
            Ok(read) => read,
            Err(error) => {
                log::debug!("TLS sniff read error error={error}");
                return (prelude, None);
            }
        };
        if read == 0 {
            return match classify_prelude_eof(&prelude) {
                PreludeKind::Tls(info) => (prelude, Some(info)),
                _ => (prelude, None),
            };
        }
        prelude.extend_from_slice(&buf[..read]);
    }
}

/// Reads the client prelude while simultaneously watching the upstream
/// direction. Global mode starts forwarding the server→client direction before
/// (and during) the ClientHello sniff in Go; if the server speaks first, the
/// sniff is abandoned and the link is forwarded raw in both directions.
async fn race_client_prelude(
    l_conn: &mut Box<dyn ConnStream>,
    r_conn: &mut Box<dyn ConnStream>,
) -> PreludeRace {
    let mut prelude: Vec<u8> = Vec::with_capacity(4096);
    let mut client_buf = [0u8; 4096];
    let mut server_buf = [0u8; 4096];
    loop {
        match classify_prelude(&prelude) {
            PreludeKind::Tls(info) => {
                return PreludeRace::ClientTls { prelude, info };
            }
            PreludeKind::NotTls => return PreludeRace::ClientOther { prelude },
            PreludeKind::NeedMore => {
                if prelude.len() > sniff::MAX_TLS_PRELUDE_LEN {
                    log::warn!("TLS ClientHello exceeds the 16 KiB sniff buffer, forwarding raw");
                    return PreludeRace::ClientOther { prelude };
                }
            }
        }

        tokio::select! {
            result = l_conn.read(&mut client_buf) => {
                match result {
                    Ok(0) => {
                        if let PreludeKind::Tls(info) = classify_prelude_eof(&prelude) {
                            return PreludeRace::ClientTls { prelude, info };
                        }
                        return PreludeRace::ClientOther { prelude };
                    }
                    Ok(read) => prelude.extend_from_slice(&client_buf[..read]),
                    Err(error) => {
                        log::debug!("TLS sniff read error error={error}");
                        return PreludeRace::ClientOther { prelude };
                    }
                }
            }
            result = r_conn.read(&mut server_buf) => {
                match result {
                    Ok(0) => {
                        return PreludeRace::ServerFirst {
                            client_prelude: prelude,
                            server_prelude: Vec::new(),
                        };
                    }
                    Ok(read) => {
                        return PreludeRace::ServerFirst {
                            client_prelude: prelude,
                            server_prelude: server_buf[..read].to_vec(),
                        };
                    }
                    Err(error) => {
                        log::debug!("server sniff read error error={error}");
                        return PreludeRace::ServerFirst {
                            client_prelude: prelude,
                            server_prelude: Vec::new(),
                        };
                    }
                }
            }
        }
    }
}

/// Maximum time a rule action waits for room in a full writer queue before
/// reporting `WouldBlock`. A slow client is normal; truncating the response is
/// not, so wait generously while the writer task drains the socket.
const WRITE_QUEUE_TIMEOUT: Duration = Duration::from_secs(30);

/// `ConnWriter` adapter that pushes bytes into the ordered writer channel.
struct ChannelWriter(mpsc::Sender<Msg>);

impl ConnWriter for ChannelWriter {
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + WRITE_QUEUE_TIMEOUT;
        let mut backoff = Duration::from_micros(100);
        let mut message = Msg::Data(bytes.to_vec());
        loop {
            match self.0.try_send(message) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "connection writer is full",
                        ));
                    }
                    // Retry with a short, capped backoff. `write` stays
                    // synchronous; on a multi-thread runtime the redirect
                    // action runs via `block_in_place`, leaving the writer
                    // task free to drain the queue.
                    std::thread::sleep(backoff.min(deadline - now));
                    backoff = (backoff * 2).min(Duration::from_millis(10));
                    message = returned;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "connection writer is closed",
                    ));
                }
            }
        }
    }
}

async fn run_writer<W: AsyncWrite + Unpin>(mut writer: W, mut receiver: mpsc::Receiver<Msg>) {
    while let Some(message) = receiver.recv().await {
        match message {
            Msg::Data(bytes) => {
                if let Err(error) = writer.write_all(&bytes).await {
                    log::debug!("connection writer error error={error}");
                    break;
                }
            }
            Msg::Flush(ack) => {
                let result = writer.flush().await;
                let failed = result.is_err();
                let _ = ack.send(result);
                if failed {
                    break;
                }
            }
            Msg::Close => break,
        }
    }
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
}

async fn send(tx: &mpsc::Sender<Msg>, bytes: Vec<u8>) -> io::Result<()> {
    tx.send(Msg::Data(bytes))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "connection writer closed"))
}

/// Waits until everything queued before this call has been flushed to the
/// destination socket. Used before activating the sockmap so bytes consumed
/// by sniffing are written first.
async fn flush(tx: &mpsc::Sender<Msg>) -> io::Result<()> {
    let (ack_tx, ack_rx) = oneshot::channel();
    tx.send(Msg::Flush(ack_tx))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "connection writer closed"))?;
    ack_rx
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "connection writer closed"))?
}

/// Reads `read` and forwards every chunk to the writer channel, then closes it.
async fn copy_reader(mut read: ReadHalf<Box<dyn ConnStream>>, tx: mpsc::Sender<Msg>) {
    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        match read.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => {
                if send(&tx, buffer[..read].to_vec()).await.is_err() {
                    break;
                }
            }
            Err(error) => {
                log::debug!("copy error error={error}");
                break;
            }
        }
    }
    let _ = tx.send(Msg::Close).await;
}

/// Forwards the reader's buffered bytes and then everything until EOF.
async fn forward_reader(
    reader: &mut Http1Reader<ReadHalf<Box<dyn ConnStream>>>,
    tx: &mpsc::Sender<Msg>,
) -> io::Result<()> {
    let buffered = reader.take_buffered();
    if !buffered.is_empty() {
        send(tx, buffered).await?;
    }
    loop {
        match reader.fill().await {
            Ok(0) => return Ok(()),
            Ok(_) => {
                let data = reader.take_buffered();
                if !data.is_empty() {
                    send(tx, data).await?;
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn http1_io(error: Http1Error) -> io::Error {
    io::Error::other(error)
}

/// Streams one body according to its plan, forwarding each slice through the
/// ordered writer channel (which provides backpressure when the peer is slow).
async fn stream_body<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    plan: BodyPlan,
    tx: &mpsc::Sender<Msg>,
) -> io::Result<()> {
    let mut body = plan.stream(reader);
    while let Some(chunk) = body.next_chunk().await.map_err(http1_io)? {
        send(tx, chunk).await?;
    }
    Ok(())
}

/// Consumes and discards a body (used by Drop/Redirect before parsing the
/// next message).
async fn discard_body<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    plan: BodyPlan,
) -> io::Result<()> {
    let mut body = plan.stream(reader);
    while body.next_chunk().await.map_err(http1_io)?.is_some() {}
    Ok(())
}

fn remove_expect(metadata: &Mutex<Metadata>) {
    if let Some(request) = metadata
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .request
        .as_mut()
    {
        request.headers.remove(http::header::EXPECT);
    }
}

fn install_request(metadata: &Mutex<Metadata>, request: HttpRequest) {
    metadata
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .update_request(request);
}

/// Runs the rewriter on a cloned metadata/request so a head-only decision can
/// be made before answering `Expect: 100-continue`. Body rules see `None` and
/// are re-run with the real body afterwards; only the preflight *decision* is
/// used here.
fn preflight_request_rewrite(
    rewriter: &Arc<dyn Rewriter>,
    metadata: &Mutex<Metadata>,
    request: &HttpRequest,
) -> (RewriteDecision, HttpRequest) {
    let conn_link = metadata
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .conn_link
        .clone();
    let mut temporary = Metadata::new();
    temporary.conn_link = conn_link;
    temporary.update_request(request.clone());
    let decision = rewriter.rewrite_request(&mut temporary);
    let request = temporary.request.take().unwrap_or_else(|| request.clone());
    (decision, request)
}

/// Reads a buffered body into an already parsed request head.
async fn finish_request_body<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    mut request: HttpRequest,
    plan: BodyPlan,
) -> Result<HttpRequest, Http1Error> {
    let body = plan.read_buffered(reader).await?;
    request.body = body.body;
    request.chunked = body.chunked;
    request.trailers = body.trailers;
    request.close = body.close;
    Ok(request)
}

fn request_is_head(metadata: &Mutex<Metadata>) -> bool {
    metadata
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .request
        .as_ref()
        .map(|request| request.method == http::Method::HEAD)
        .unwrap_or(false)
}

/// Sniffs on the buffered bytes, filling the buffer when more data is needed.
/// A `PeekEof` before any decision means "not enough bytes" and is reported as
/// `Ok(false)` (the Go callers ignore the error in that case).
async fn sniff_ignore_eof<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    sniff: impl Fn(&[u8]) -> SniffResult<bool>,
) -> io::Result<bool> {
    loop {
        match sniff(reader.buffered()) {
            Ok(value) => return Ok(value),
            Err(PeekEof) => {
                if reader.fill().await? == 0 {
                    return Ok(false);
                }
            }
        }
    }
}

/// Like [`sniff_ignore_eof`], but reports EOF as an error (used where Go
/// returns the sniffing error to the caller).
async fn sniff_required<S: AsyncRead + Unpin>(
    reader: &mut Http1Reader<S>,
    sniff: impl Fn(&[u8]) -> SniffResult<bool>,
) -> io::Result<bool> {
    loop {
        match sniff(reader.buffered()) {
            Ok(value) => return Ok(value),
            Err(PeekEof) => {
                if reader.fill().await? == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sniff: not enough bytes",
                    ));
                }
            }
        }
    }
}

/// `base.Server` (without the mode-specific listener fields).
#[derive(Clone)]
pub struct BaseServer {
    pub cfg: Arc<Config>,
    pub rewriter: Arc<dyn Rewriter>,
    pub recorder: Arc<Recorder>,
    pub cache: moka::sync::Cache<String, ()>,
    pub skip_ip_tx: Option<mpsc::Sender<IpAddr>>,
    pub middle_man: Option<Arc<MiddleMan>>,
    /// `base.Server.Sockmap`: the shared eBPF sockhash fast path.
    pub sockmap: Option<Arc<Sockmap>>,
}

/// Socket metadata needed for `Sockmap.Add`/`Delete`, captured while the
/// streams still own their file descriptors (`LFD`/`RFD`/`LSOCookie`/
/// `RSOCookie` in Go).
#[derive(Clone, Copy)]
struct OffloadContext {
    l_fd: RawFd,
    r_fd: RawFd,
    l_cookie: u64,
    r_cookie: u64,
}

impl OffloadContext {
    fn capture(l_fd: Option<RawFd>, r_fd: Option<RawFd>) -> Option<Self> {
        let Some(l_fd) = l_fd else {
            log::warn!("BPF offload: LFD error error=connection has no raw fd");
            return None;
        };
        let Some(r_fd) = r_fd else {
            log::warn!("BPF offload: RFD error error=connection has no raw fd");
            return None;
        };
        let l_cookie = match socket_cookie(l_fd) {
            Ok(cookie) => cookie,
            Err(error) => {
                log::warn!("BPF offload: LSOCookie error error={error}");
                return None;
            }
        };
        let r_cookie = match socket_cookie(r_fd) {
            Ok(cookie) => cookie,
            Err(error) => {
                log::warn!("BPF offload: RSOCookie error error={error}");
                return None;
            }
        };
        Some(Self {
            l_fd,
            r_fd,
            l_cookie,
            r_cookie,
        })
    }
}

impl BaseServer {
    pub fn new(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
    ) -> Self {
        Self {
            cfg,
            rewriter,
            recorder,
            cache: moka::sync::Cache::builder()
                .max_capacity(CACHE_CAPACITY)
                .time_to_live(CACHE_TTL)
                .build(),
            skip_ip_tx: None,
            middle_man,
            sockmap: None,
        }
    }

    /// Installs the shared sockmap (Go passes `sm` to every server
    /// constructor; the Rust constructors use this builder to avoid widening
    /// the test-facing signatures).
    pub fn with_sockmap(mut self, sockmap: Option<Arc<Sockmap>>) -> Self {
        self.sockmap = sockmap;
        self
    }

    /// Raw descriptors and `SO_COOKIE` values captured before the streams are
    /// split. The cookies survive the stream handles and are what `Delete`
    /// needs after the copy tasks have finished.
    fn try_offload(&self, context: Option<OffloadContext>, link: &ConnLink) -> bool {
        let (Some(sockmap), Some(context)) = (&self.sockmap, context) else {
            return false;
        };
        match sockmap.add(
            context.l_fd,
            context.r_fd,
            context.l_cookie,
            context.r_cookie,
        ) {
            Ok(()) => {
                link.set_offloaded(true);
                log::info!("BPF sockmap offload activated ConnLink={link:?}");
                true
            }
            Err(error) => {
                log::warn!("BPF offload: b.Sockmap.Add error error={error} ConnLink={link:?}");
                false
            }
        }
    }

    /// `Server.DeleteOffload`: best-effort removal when the link closes.
    fn delete_offload(&self, context: Option<OffloadContext>, link: &ConnLink) {
        if !link.is_offloaded() {
            return;
        }
        let (Some(sockmap), Some(context)) = (&self.sockmap, context) else {
            return;
        };
        if let Err(error) = sockmap.delete(context.l_cookie, context.r_cookie) {
            log::warn!("BPF delete offload error error={error} ConnLink={link:?}");
        }
    }

    /// `Server.GetRewriter`.
    pub fn get_rewriter(&self) -> &Arc<dyn Rewriter> {
        &self.rewriter
    }

    /// `Server.ServeConnLink`: serves one established connection link.
    pub async fn serve_conn_link(
        &self,
        mut l_conn: Box<dyn ConnStream>,
        mut r_conn: Box<dyn ConnStream>,
        l_addr: String,
        r_addr: String,
        mut protocol: Protocol,
    ) {
        // Capture socket metadata before the streams are split: ConnLink
        // exposes LIP/RIP/LPort/RPort to rule matchers and TrySkip.
        let l_remote = l_conn.peer_addr();
        let r_remote = r_conn.peer_addr();
        let l_fd = l_conn.raw_fd();
        let r_fd = r_conn.raw_fd();

        // Go adds the TCP connection record before mode dispatch, so even a
        // connection that dies during MitM is accounted for.
        let record = ConnectionRecord::new(Protocol::Tcp, l_addr.clone(), r_addr.clone());
        self.recorder.add_record(Record::Connection(record.clone()));
        log::info!("New connection link l_addr={l_addr} r_addr={r_addr}");

        let mode = self.cfg.rewrite_mode;
        // Go only consults the cache in Global mode (the check happens before
        // ProcessLR, hence before interception).
        let cache_hit = mode == RewriteMode::Global && self.cache.contains_key(&r_addr);

        let mut intercepted = false;
        let mut mitm_failed = false;
        // Global server-first fallback: bytes already read from the upstream.
        let mut server_prelude: Vec<u8> = Vec::new();
        let mut raw_forward = false;

        // TLS interception (Go `ProcessLR`): never in Direct mode; in Global
        // mode a cache hit skips the whole sniff; Rule mode always attempts it.
        if self.middle_man.is_some()
            && protocol == Protocol::Tcp
            && mode != RewriteMode::Direct
            && !cache_hit
        {
            let interception = if mode == RewriteMode::Global {
                match race_client_prelude(&mut l_conn, &mut r_conn).await {
                    PreludeRace::ClientTls { prelude, info } => {
                        self.intercept_with_prelude(
                            l_conn,
                            r_conn,
                            &l_addr,
                            &r_addr,
                            prelude,
                            Some(info),
                        )
                        .await
                    }
                    PreludeRace::ClientOther { prelude } => Intercept::NotTls {
                        l_conn: replay(l_conn, prelude),
                        r_conn,
                    },
                    PreludeRace::ServerFirst {
                        client_prelude,
                        server_prelude: upstream_bytes,
                    } => {
                        // The server spoke first: abandon interception and
                        // forward raw in both directions.
                        raw_forward = true;
                        server_prelude = upstream_bytes;
                        l_conn = replay(l_conn, client_prelude);
                        Intercept::NotTls { l_conn, r_conn }
                    }
                }
            } else {
                self.intercept_tls(l_conn, r_conn, &l_addr, &r_addr).await
            };

            match interception {
                Intercept::Intercepted {
                    l_conn: new_l,
                    r_conn: new_r,
                } => {
                    l_conn = new_l;
                    r_conn = new_r;
                    protocol = Protocol::Tls;
                    intercepted = true;
                }
                Intercept::NotTls {
                    l_conn: new_l,
                    r_conn: new_r,
                } => {
                    l_conn = new_l;
                    r_conn = new_r;
                }
                Intercept::Failed {
                    l_conn: new_l,
                    r_conn: new_r,
                    prelude,
                    error,
                } => {
                    // Certificate-generation and client-handshake failures
                    // happen before the upstream stream is consumed. Replay
                    // the ClientHello and continue as raw TLS passthrough,
                    // like Go's `mitmDone == false` path.
                    log::warn!("MitM fail-open: {error}");
                    l_conn = replay(new_l, prelude);
                    r_conn = new_r;
                    protocol = Protocol::Tls;
                    mitm_failed = true;
                }
                Intercept::Fatal { error } => {
                    // The client TLS stream was terminated and the upstream
                    // stream consumed by the server handshake; the raw streams
                    // cannot be reconstructed. Close deliberately.
                    log::warn!(
                        "MitM failed after client TLS termination, closing connection: {error}"
                    );
                    self.recorder
                        .remove_record(RemoveRecord::Connection(record.clone()));
                    return;
                }
            }
        }

        // Sockmap only sees raw sockets. A MitM-terminated TLS stream, or a
        // failed interception that has already consumed/replayed bytes, must be
        // handled in userspace.
        let offload = if self.sockmap.is_some() && !intercepted && !mitm_failed {
            OffloadContext::capture(l_fd, r_fd)
        } else {
            None
        };

        let (l_read, l_write) = tokio::io::split(l_conn);
        let (r_read, r_write) = tokio::io::split(r_conn);

        let (client_tx, client_rx) = mpsc::channel(WRITE_QUEUE_CAPACITY);
        let (server_tx, server_rx) = mpsc::channel(WRITE_QUEUE_CAPACITY);
        let client_writer = tokio::spawn(run_writer(l_write, client_rx));
        let server_writer = tokio::spawn(run_writer(r_write, server_rx));

        let mut link = ConnLink::with_sniff();
        link.l_addr = l_addr.clone();
        link.r_addr = r_addr.clone();
        link.l_remote = l_remote;
        link.r_remote = r_remote;
        link.l_fd = l_fd;
        link.r_fd = r_fd;
        link.set_protocol(protocol);
        link.l_writer = Some(Arc::new(ChannelWriter(client_tx.clone())));
        link.r_writer = Some(Arc::new(ChannelWriter(server_tx.clone())));
        let link = Arc::new(link);

        let mut metadata = Metadata::new();
        metadata.conn_link = Some(link.clone());
        let metadata = Arc::new(Mutex::new(metadata));

        let skipped = Arc::new(AtomicBool::new(false));

        let response_task: JoinHandle<()> = match mode {
            RewriteMode::Direct => {
                // Go `ServeConnLink` attempts the sockmap offload before
                // starting the userspace copies; they still run as a fallback.
                self.try_offload(offload, &link);
                let task = tokio::spawn(copy_reader(r_read, client_tx.clone()));
                copy_reader(l_read, server_tx.clone()).await;
                task
            }
            RewriteMode::Global => {
                if raw_forward {
                    // Server-first protocol: forward the bytes the upstream
                    // already sent, then relay both directions raw.
                    if !server_prelude.is_empty() {
                        if let Err(error) = send(&client_tx, server_prelude).await {
                            log::debug!("server-first prelude write error error={error}");
                        }
                    }
                    let task = tokio::spawn(copy_reader(r_read, client_tx.clone()));
                    copy_reader(l_read, server_tx.clone()).await;
                    task
                } else if cache_hit {
                    let task = tokio::spawn(copy_reader(r_read, client_tx.clone()));
                    copy_reader(l_read, server_tx.clone()).await;
                    task
                } else {
                    let task = tokio::spawn(copy_reader(r_read, client_tx.clone()));
                    self.process_lr(
                        Http1Reader::new(l_read),
                        server_tx.clone(),
                        client_tx.clone(),
                        metadata.clone(),
                        link.clone(),
                        skipped.clone(),
                        offload,
                    )
                    .await;
                    task
                }
            }
            RewriteMode::Rule => {
                let task = if self.rewriter.serve_response() {
                    tokio::spawn(process_rl_owned(
                        self.rewriter.clone(),
                        self.recorder.clone(),
                        Http1Reader::new(r_read),
                        client_tx.clone(),
                        metadata.clone(),
                        link.clone(),
                        skipped.clone(),
                    ))
                } else {
                    tokio::spawn(copy_reader(r_read, client_tx.clone()))
                };
                self.process_lr(
                    Http1Reader::new(l_read),
                    server_tx.clone(),
                    client_tx.clone(),
                    metadata.clone(),
                    link.clone(),
                    skipped.clone(),
                    offload,
                )
                .await;
                task
            }
        };

        // The request side is done; make sure the response side can finish.
        let _ = server_tx.send(Msg::Close).await;
        if skipped.load(Ordering::Relaxed) {
            // Reject/skip closes the link in Go (`CloseLR`): stop the response
            // copy instead of waiting for an upstream that will never answer.
            let _ = client_tx.send(Msg::Close).await;
            response_task.abort();
            let _ = response_task.await;
        } else {
            let _ = response_task.await;
            let _ = client_tx.send(Msg::Close).await;
        }
        let _ = client_writer.await;
        let _ = server_writer.await;

        // Remove the peer cookies (Go's deferred `DeleteOffload`). The streams
        // may already be closed at this point; the cookies are stable keys, so
        // no descriptor is dereferenced here.
        self.delete_offload(offload, &link);

        self.recorder
            .remove_record(RemoveRecord::Connection(record.clone()));
        log::info!("Connection link closed l_addr={l_addr} r_addr={r_addr}");
    }

    /// `MitM.HandleTLS` wiring: sniff the ClientHello and terminate TLS when
    /// the hostname filter allows it (Go `ProcessLR` lines 150-181).
    async fn intercept_tls(
        &self,
        mut l_conn: Box<dyn ConnStream>,
        r_conn: Box<dyn ConnStream>,
        l_addr: &str,
        r_addr: &str,
    ) -> Intercept {
        let (prelude, info) = read_tls_prelude(&mut l_conn).await;
        self.intercept_with_prelude(l_conn, r_conn, l_addr, r_addr, prelude, info)
            .await
    }

    /// Interception after the prelude has been read (the Global race path
    /// already has it). Records TLS as soon as the ClientHello is detected,
    /// before the MitM handshake, matching Go.
    async fn intercept_with_prelude(
        &self,
        l_conn: Box<dyn ConnStream>,
        r_conn: Box<dyn ConnStream>,
        l_addr: &str,
        r_addr: &str,
        prelude: Vec<u8>,
        info: Option<sniff::TlsInfo>,
    ) -> Intercept {
        let middle_man = self
            .middle_man
            .as_ref()
            .expect("intercept_tls is only called with a middle man");
        let Some(info) = info else {
            return Intercept::NotTls {
                l_conn: replay(l_conn, prelude),
                r_conn,
            };
        };

        // Go caches the destination and records TLS as soon as the ClientHello
        // is detected, regardless of the SNI/hostname-filter outcome.
        self.cache.insert(r_addr.to_string(), ());
        self.recorder
            .add_record(Record::Connection(ConnectionRecord::new(
                Protocol::Tls,
                l_addr.to_string(),
                r_addr.to_string(),
            )));
        log::info!("TLS client hello detected");

        if info.server_name.is_empty() {
            // No SNI: Go falls back to raw forwarding.
            return Intercept::NotTls {
                l_conn: replay(l_conn, prelude),
                r_conn,
            };
        }

        let dest_port = r_conn
            .peer_addr()
            .map(|addr| addr.port().to_string())
            .or_else(|| port_of(r_addr))
            .unwrap_or_default();

        // Keep recoverable handles on both raw streams: tokio-rustls consumes
        // the I/O objects, but fail-open needs them back.
        let l_stream = Arc::new(Mutex::new(l_conn));
        let r_stream = Arc::new(Mutex::new(r_conn));
        let outcome = middle_man
            .handle_tls(
                Box::new(SharedStream::new(l_stream.clone())),
                prelude.clone(),
                Box::new(SharedStream::new(r_stream.clone())),
                &info.server_name,
                &dest_port,
            )
            .await;

        match outcome {
            Ok(MitmOutcome::Intercepted { l_conn, r_conn }) => {
                Intercept::Intercepted { l_conn, r_conn }
            }
            Ok(MitmOutcome::Skipped { .. }) => Intercept::NotTls {
                l_conn: replay(recover_stream(l_stream), prelude),
                r_conn: recover_stream(r_stream),
            },
            Err(error) => match error {
                MitmError::Certificate { .. } | MitmError::ClientHandshake(_) => {
                    log::warn!(
                        "MitM fail-open for server_name={} error={error}",
                        info.server_name
                    );
                    Intercept::Failed {
                        l_conn: recover_stream(l_stream),
                        r_conn: recover_stream(r_stream),
                        prelude,
                        error,
                    }
                }
                _ => Intercept::Fatal { error },
            },
        }
    }

    /// `Server.ProcessLR`: sniffs and rewrites the client → server direction.
    #[allow(clippy::too_many_arguments)]
    async fn process_lr(
        &self,
        mut reader: Http1Reader<ReadHalf<Box<dyn ConnStream>>>,
        server_tx: mpsc::Sender<Msg>,
        client_tx: mpsc::Sender<Msg>,
        metadata: Arc<Mutex<Metadata>>,
        link: Arc<ConnLink>,
        skipped: Arc<AtomicBool>,
        offload: Option<OffloadContext>,
    ) {
        let result = self
            .process_lr_inner(
                &mut reader,
                &server_tx,
                &client_tx,
                &metadata,
                &link,
                &skipped,
            )
            .await;
        let offload_requested = match &result {
            Ok(requested) => *requested,
            Err(error) => {
                log::debug!("ProcessLR error error={error}");
                false
            }
        };
        link.done_sniff();

        if offload_requested && !skipped.load(Ordering::Relaxed) {
            // Go drains the bufio.Reader into RConn before enabling the
            // kernel redirect: sockmap cannot replay bytes already read into
            // userspace.
            let buffered = reader.take_buffered();
            let drained = if buffered.is_empty() {
                Ok(())
            } else {
                send(&server_tx, buffered).await
            };
            let flushed = match drained {
                Ok(()) => flush(&server_tx).await,
                Err(error) => Err(error),
            };
            match flushed {
                Ok(()) => {
                    self.try_offload(offload, &link);
                }
                Err(error) => {
                    log::warn!("BPF offload: drain write error error={error} ConnLink={link:?}");
                }
            }
        }

        if !skipped.load(Ordering::Relaxed) {
            if let Err(error) = forward_reader(&mut reader, &server_tx).await {
                log::debug!("ProcessLR forward error error={error}");
            }
        }
        let _ = server_tx.send(Msg::Close).await;
    }

    async fn process_lr_inner(
        &self,
        reader: &mut Http1Reader<ReadHalf<Box<dyn ConnStream>>>,
        server_tx: &mpsc::Sender<Msg>,
        client_tx: &mpsc::Sender<Msg>,
        metadata: &Arc<Mutex<Metadata>>,
        link: &Arc<ConnLink>,
        skipped: &Arc<AtomicBool>,
    ) -> io::Result<bool> {
        // TLS ClientHello detection.
        if sniff_ignore_eof(reader, sniff::sniff_tls).await? {
            self.cache.insert(link.r_addr.clone(), ());
            log::info!("TLS client hello detected");
            link.set_protocol(Protocol::Tls);
            self.record_connection(Protocol::Tls, link);
            // MitM interception happens in `serve_conn_link` before the
            // streams are split; a TLS ClientHello here means the host was
            // cached or the handshake was skipped, so forward it untouched.
        }

        let is_http = match sniff_required(reader, sniff::sniff_http_request).await {
            Ok(value) => value,
            Err(error) => {
                if reader.buffered_len() > 0 {
                    log::debug!("sniff.SniffHTTP error error={error}");
                }
                return Ok(false);
            }
        };
        if !is_http {
            self.cache.insert(link.r_addr.clone(), ());
            log::info!("Sniff first request is not http, switch to direct forward");
            // Go `ProcessLR` calls `TryOffload` here, after the sniff buffer
            // has been flushed to RConn by the caller.
            return Ok(true);
        }

        let protocol = if link.protocol() == Protocol::Tls {
            Protocol::Https
        } else {
            Protocol::Http
        };
        link.set_protocol(protocol);
        self.record_connection(protocol, link);
        link.done_sniff();

        // Streaming is only safe when no body rule can mutate this direction
        // and no `REDIRECT-HEADER` rule may consume the body: a cross-host
        // `REDIRECT-HEADER` forwards `metadata.request.body`, so the body has
        // to be materialised before the rewrite. `REDIRECT-302`/`307` only
        // need the request head and write their response immediately.
        let stream_bodies =
            !self.has_body_rules(Direction::Request) && !self.has_redirect_header_rules();

        loop {
            let fast = sniff_required(reader, sniff::sniff_http_fast).await;
            if !self.apply_http_fast_result(link, fast) {
                return Ok(false);
            }

            if stream_bodies {
                let (mut request, plan) = match read_request_head(reader).await {
                    Ok(Some(parts)) => parts,
                    Ok(None) => return Ok(false),
                    Err(error) => {
                        log::warn!("http.ReadRequest error={error}");
                        if matches!(error, Http1Error::BodyTooLarge) {
                            skipped.store(true, Ordering::Relaxed);
                        }
                        return Ok(false);
                    }
                };
                request.remote_addr = link.l_addr.clone();
                request.tls = link.protocol() == Protocol::Https;
                let expect_continue = should_send_continue(&request, &plan);
                let decision = rewrite_request_into(&self.rewriter, metadata, request);
                let terminal = decision.action.as_ref().map(|action| action.action_type());

                if decision.redirect || matches!(terminal, Some(ActionType::Drop)) {
                    // The terminating decision was made before any 100. A
                    // client waiting for `100 Continue` never receives one:
                    // close instead of reading a body it will not send.
                    if expect_continue {
                        skipped.store(true, Ordering::Relaxed);
                        return Ok(false);
                    }
                    discard_body(reader, plan).await?;
                    continue;
                }
                if matches!(terminal, Some(ActionType::Reject)) {
                    skipped.store(true, Ordering::Relaxed);
                    return Ok(false);
                }
                if decision.need_cache {
                    self.cache.insert(link.r_addr.clone(), ());
                }
                if decision.need_skip {
                    self.try_skip(link, skipped);
                }
                if expect_continue {
                    // Chosen interleaving: rules ran on the head, then the
                    // interim response is sent, `Expect` is removed, and the
                    // body is forwarded to the upstream.
                    send(client_tx, CONTINUE_RESPONSE.to_vec()).await?;
                    remove_expect(metadata);
                }

                let bytes = take_pass_through_head_bytes(metadata, &self.recorder, &plan)?;
                send(server_tx, bytes).await?;
                stream_body(reader, plan, server_tx).await?;

                let websocket = metadata_request_is_websocket(metadata);
                if websocket {
                    log::info!("WebSocket upgrade detected, switch to direct forward");
                    link.set_protocol(Protocol::WebSocket);
                    self.record_connection(Protocol::WebSocket, link);
                    return Ok(false);
                }
            } else {
                let (mut request, plan) = match read_request_head(reader).await {
                    Ok(Some(parts)) => parts,
                    Ok(None) => return Ok(false),
                    Err(error) => {
                        log::warn!("http.ReadRequest error={error}");
                        if matches!(error, Http1Error::BodyTooLarge) {
                            skipped.store(true, Ordering::Relaxed);
                        }
                        return Ok(false);
                    }
                };
                request.remote_addr = link.l_addr.clone();
                request.tls = link.protocol() == Protocol::Https;
                let expect_continue = should_send_continue(&request, &plan);

                if expect_continue {
                    // A `REDIRECT-HEADER` rule forwards the buffered request
                    // body, so its decision cannot be made from the head. Send
                    // the interim response, buffer the body, and let the real
                    // rewrite below run it with the body materialised.
                    if !self.has_redirect_header_rules() {
                        // Evaluate the head/URL rules before answering 100 so a
                        // Reject/Drop/Redirect does not get an interim response.
                        let (preflight, preflight_request) =
                            preflight_request_rewrite(&self.rewriter, metadata, &request);
                        let terminal = preflight.action.as_ref().map(|action| action.action_type());
                        if preflight.redirect || matches!(terminal, Some(ActionType::Drop)) {
                            // No 100 after a terminal redirect/drop: close the
                            // connection and leave the already-sent response (if
                            // any) intact.
                            skipped.store(true, Ordering::Relaxed);
                            return Ok(false);
                        }
                        if matches!(terminal, Some(ActionType::Reject)) {
                            install_request(metadata, preflight_request);
                            skipped.store(true, Ordering::Relaxed);
                            return Ok(false);
                        }
                    }
                    send(client_tx, CONTINUE_RESPONSE.to_vec()).await?;
                }

                let request = match finish_request_body(reader, request, plan).await {
                    Ok(request) => request,
                    Err(error) => {
                        log::warn!("http.ReadRequest body error={error}");
                        if matches!(error, Http1Error::BodyTooLarge) {
                            skipped.store(true, Ordering::Relaxed);
                        }
                        return Ok(false);
                    }
                };

                let decision = rewrite_request_into(&self.rewriter, metadata, request);
                // Rules see the original `Expect` (like the streaming path) but
                // the upstream request must not ask for a second interim
                // response after the client already received one.
                remove_expect(metadata);

                if decision.redirect {
                    continue;
                }
                if let Some(action) = decision.action.as_ref() {
                    match action.action_type() {
                        ActionType::Drop => continue,
                        ActionType::Reject => {
                            skipped.store(true, Ordering::Relaxed);
                            return Ok(false);
                        }
                        _ => {}
                    }
                }
                if decision.need_cache {
                    self.cache.insert(link.r_addr.clone(), ());
                }
                if decision.need_skip {
                    self.try_skip(link, skipped);
                }

                let bytes = take_pass_through_bytes(metadata, &self.recorder)?;
                send(server_tx, bytes).await?;

                let websocket = metadata_request_is_websocket(metadata);
                if websocket {
                    log::info!("WebSocket upgrade detected, switch to direct forward");
                    link.set_protocol(Protocol::WebSocket);
                    self.record_connection(Protocol::WebSocket, link);
                    return Ok(false);
                }
            }

            if skipped.load(Ordering::Relaxed) {
                return Ok(false);
            }
        }
    }

    /// Whether the rewriter has a body rule for `direction` (`Dual` counts).
    fn has_body_rules(&self, direction: Direction) -> bool {
        self.rewriter.body_rules().iter().any(|rule| {
            let rule_direction = rule.action().direction();
            rule_direction == Direction::Dual || rule_direction == direction
        })
    }

    /// Whether a URL redirect rule can consume the request body. Only
    /// `REDIRECT-HEADER` hands `metadata.request.body` to the cross-host
    /// client; 302/307 answer from the head alone.
    fn has_redirect_header_rules(&self) -> bool {
        self.rewriter
            .redirect_rules()
            .iter()
            .any(|rule| rule.action().action_type() == ActionType::RedirectHeader)
    }

    /// `Server.TrySkip`.
    fn try_skip(&self, link: &Arc<ConnLink>, skipped: &Arc<AtomicBool>) {
        if skipped.load(Ordering::Relaxed) {
            return;
        }
        let Some(tx) = &self.skip_ip_tx else {
            return;
        };
        let Some(ip) = link.r_ip_addr() else {
            return;
        };
        if tx.try_send(ip).is_ok() {
            skipped.store(true, Ordering::Relaxed);
        }
    }

    /// Applies the `SniffHTTPFast` result for a subsequent message.
    ///
    /// Go distinguishes a definitive `false` (log and stop parsing, protocol
    /// unchanged) from an error (downgrade HTTPS→TLS/HTTP→TCP and add a
    /// fallback connection record). `Ok(false)` must not mutate statistics.
    /// Returns `true` when the message may be parsed as HTTP.
    fn apply_http_fast_result(&self, link: &Arc<ConnLink>, result: io::Result<bool>) -> bool {
        match result {
            Ok(true) => true,
            Ok(false) => {
                log::warn!("sniff subsequent request is not http, switch to direct forward");
                false
            }
            Err(error) => {
                log::warn!("sniff.SniffHTTPFast error error={error}");
                let fallback = if link.protocol() == Protocol::Https {
                    Protocol::Tls
                } else {
                    Protocol::Tcp
                };
                link.set_protocol(fallback);
                self.record_connection(fallback, link);
                false
            }
        }
    }

    fn record_connection(&self, protocol: Protocol, link: &Arc<ConnLink>) {
        self.recorder
            .add_record(Record::Connection(ConnectionRecord::new(
                protocol,
                link.l_addr.clone(),
                link.r_addr.clone(),
            )));
    }
}

/// `Server.ProcessRL`: sniffs and rewrites the server → client direction.
#[allow(clippy::too_many_arguments)]
async fn process_rl_owned(
    rewriter: Arc<dyn Rewriter>,
    recorder: Arc<Recorder>,
    mut reader: Http1Reader<ReadHalf<Box<dyn ConnStream>>>,
    client_tx: mpsc::Sender<Msg>,
    metadata: Arc<Mutex<Metadata>>,
    link: Arc<ConnLink>,
    skipped: Arc<AtomicBool>,
) {
    let result = process_rl_inner(
        rewriter,
        recorder,
        &mut reader,
        &client_tx,
        &metadata,
        &link,
        &skipped,
    )
    .await;
    if let Err(error) = &result {
        log::debug!("ProcessRL error error={error}");
    }
    if !skipped.load(Ordering::Relaxed) {
        if let Err(error) = forward_reader(&mut reader, &client_tx).await {
            log::debug!("ProcessRL forward error error={error}");
        }
    }
    let _ = client_tx.send(Msg::Close).await;
}

async fn process_rl_inner(
    rewriter: Arc<dyn Rewriter>,
    _recorder: Arc<Recorder>,
    reader: &mut Http1Reader<ReadHalf<Box<dyn ConnStream>>>,
    client_tx: &mpsc::Sender<Msg>,
    metadata: &Arc<Mutex<Metadata>>,
    link: &Arc<ConnLink>,
    skipped: &Arc<AtomicBool>,
) -> io::Result<()> {
    link.wait_sniff_done().await;
    if link.protocol() != Protocol::Http && link.protocol() != Protocol::Https {
        return Ok(());
    }

    let stream_bodies = !rewriter_has_body_rules(&rewriter, Direction::Response);

    loop {
        match sniff_ignore_eof(reader, sniff::sniff_http_response).await {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                log::warn!("sniff subsequent response is not http, switch to direct forward");
                return Ok(());
            }
        }

        if link.protocol() != Protocol::Http && link.protocol() != Protocol::Https {
            return Ok(());
        }

        let is_head = request_is_head(metadata);

        if stream_bodies {
            let (response, plan) = match read_response_head(reader, is_head).await {
                Ok(parts) => parts,
                Err(error) => {
                    log::warn!("http.ReadResponse error={error}");
                    if matches!(error, Http1Error::BodyTooLarge) {
                        skipped.store(true, Ordering::Relaxed);
                    }
                    return Ok(());
                }
            };
            let decision = rewrite_response_into(&rewriter, metadata, response);

            if let Some(action) = decision.action.as_ref() {
                match action.action_type() {
                    ActionType::Drop => {
                        discard_body(reader, plan).await?;
                        continue;
                    }
                    ActionType::Reject => {
                        skipped.store(true, Ordering::Relaxed);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let bytes = take_response_head_bytes(metadata, &plan)?;
            let closes = plan.close || plan.close_delimited;
            send(client_tx, bytes).await?;
            stream_body(reader, plan, client_tx).await?;
            if closes {
                return Ok(());
            }
        } else {
            let response = match read_response(reader, is_head).await {
                Ok(response) => response,
                Err(error) => {
                    log::warn!("http.ReadResponse error={error}");
                    if matches!(error, Http1Error::BodyTooLarge) {
                        skipped.store(true, Ordering::Relaxed);
                    }
                    return Ok(());
                }
            };

            let decision = rewrite_response_into(&rewriter, metadata, response);

            if let Some(action) = decision.action.as_ref() {
                match action.action_type() {
                    ActionType::Drop => continue,
                    ActionType::Reject => {
                        skipped.store(true, Ordering::Relaxed);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let bytes = take_response_bytes(metadata)?;
            send(client_tx, bytes).await?;
        }
    }
}

/// Free-function form of the body-rule direction check used by the response
/// task (which only owns the rewriter).
fn rewriter_has_body_rules(rewriter: &Arc<dyn Rewriter>, direction: Direction) -> bool {
    rewriter.body_rules().iter().any(|rule| {
        let rule_direction = rule.action().direction();
        rule_direction == Direction::Dual || rule_direction == direction
    })
}

/// Applies the request rewrite. When redirect rules exist, the rewrite runs
/// on a scratch copy so the shared metadata mutex is not held across the
/// synchronous (blocking) cross-host redirect client.
///
/// The real metadata already carries the current request, so the concurrent
/// response task still sees the correct method (for HEAD handling) while the
/// rules run. Only the request is merged back; request-direction actions do
/// not mutate the response.
fn rewrite_request_into(
    rewriter: &Arc<dyn Rewriter>,
    metadata: &Mutex<Metadata>,
    request: HttpRequest,
) -> RewriteDecision {
    // Without redirect rules the rewrite cannot block, so keep the original
    // in-place path and avoid the scratch copy.
    if rewriter.redirect_rules().is_empty() {
        let mut metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
        metadata.update_request(request);
        return rewriter.rewrite_request(&mut metadata);
    }

    let mut scratch = Metadata::new();
    {
        let mut metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
        metadata.update_request(request);
        scratch.conn_link = metadata.conn_link.clone();
        scratch.request = metadata.request.clone();
    }
    let decision = rewriter.rewrite_request(&mut scratch);
    if let Some(request) = scratch.request {
        let mut metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
        metadata.update_request(request);
    }
    decision
}

/// Locks the shared metadata, applies the response rewrite and releases the
/// guard before returning.
fn rewrite_response_into(
    rewriter: &Arc<dyn Rewriter>,
    metadata: &Mutex<Metadata>,
    response: HttpResponse,
) -> RewriteDecision {
    let mut metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
    metadata.update_response(response);
    rewriter.rewrite_response(&mut metadata)
}

/// Records a pass-through request and serializes it.
fn take_pass_through_bytes(metadata: &Mutex<Metadata>, recorder: &Recorder) -> io::Result<Vec<u8>> {
    let mut metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
    let record = PassThroughRecord::new(
        metadata.src_addr(),
        metadata.dest_addr(),
        metadata.user_agent(),
    );
    recorder.add_record(Record::PassThrough(record));
    let request = metadata
        .request
        .as_ref()
        .ok_or_else(|| io::Error::other("request metadata is nil"))?;
    Ok(serialize_request(request))
}

/// Records a pass-through request and serializes only its head with the
/// incoming body framing preserved.
fn take_pass_through_head_bytes(
    metadata: &Mutex<Metadata>,
    recorder: &Recorder,
    plan: &BodyPlan,
) -> io::Result<Vec<u8>> {
    let mut metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
    let record = PassThroughRecord::new(
        metadata.src_addr(),
        metadata.dest_addr(),
        metadata.user_agent(),
    );
    recorder.add_record(Record::PassThrough(record));
    let request = metadata
        .request
        .as_ref()
        .ok_or_else(|| io::Error::other("request metadata is nil"))?;
    Ok(serialize_request_head(request, plan))
}

/// Serializes only the current response head with the incoming framing.
fn take_response_head_bytes(metadata: &Mutex<Metadata>, plan: &BodyPlan) -> io::Result<Vec<u8>> {
    let metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
    let response = metadata
        .response
        .as_ref()
        .ok_or_else(|| io::Error::other("response metadata is nil"))?;
    Ok(serialize_response_head(response, plan))
}

/// Serializes the current response.
fn take_response_bytes(metadata: &Mutex<Metadata>) -> io::Result<Vec<u8>> {
    let metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
    let response = metadata
        .response
        .as_ref()
        .ok_or_else(|| io::Error::other("response metadata is nil"))?;
    Ok(serialize_response(response))
}

/// Whether the current request asks for a WebSocket upgrade.
fn metadata_request_is_websocket(metadata: &Mutex<Metadata>) -> bool {
    let metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
    metadata
        .request
        .as_ref()
        .map(is_websocket_upgrade)
        .unwrap_or(false)
}

fn is_websocket_upgrade(request: &ua3f_core::common::HttpRequest) -> bool {
    let upgrade = request
        .headers
        .get(http::header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let connection = request
        .headers
        .get(http::header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false);
    upgrade && connection
}

/// `base.Connect`: dials `addr` with `SO_MARK` set.
pub fn connect(addr: &str, mark: i32) -> io::Result<TcpStream> {
    // Go `net.Dial` tries every resolved address in order.
    let mut last_error: Option<io::Error> = None;
    for socket_addr in addr.to_socket_addrs()? {
        let domain = if socket_addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let result = (|| -> io::Result<TcpStream> {
            let socket =
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
            // Go's tcp_linux.go ignores the setsockopt error; an unprivileged
            // process must still be able to dial unmarked (F15).
            if let Err(error) = socket.set_mark(mark as u32) {
                log::warn!("failed to set SO_MARK mark={mark} error={error}");
            }
            socket.connect(&socket_addr.into())?;
            socket.set_nonblocking(true)?;
            let std_stream: std::net::TcpStream = socket.into();
            TcpStream::from_std(std_stream)
        })();
        match result {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty address")))
}

/// Async wrapper around [`connect`] (the blocking dial runs on a worker).
pub async fn connect_async(addr: String, mark: i32) -> io::Result<TcpStream> {
    tokio::task::spawn_blocking(move || connect(&addr, mark))
        .await
        .map_err(io::Error::other)?
}

/// `base.GetOriginalDstAddr`: the pre-redirect destination of `stream`.
pub fn get_original_dst_addr(stream: &TcpStream) -> io::Result<String> {
    let fd = stream.as_raw_fd();
    let peer = stream.peer_addr()?;
    if peer.is_ipv6() {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IPV6,
                SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in6 as *mut libc::c_void,
                &mut length,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
        let port = u16::from_be(addr.sin6_port);
        Ok(format!("[{ip}]:{port}"))
    } else {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IP,
                SO_ORIGINAL_DST,
                &mut addr as *mut libc::sockaddr_in as *mut libc::c_void,
                &mut length,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let octets = addr.sin_addr.s_addr.to_ne_bytes();
        let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        let port = u16::from_be(addr.sin_port);
        Ok(format!("{ip}:{port}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    struct DuplexConn(DuplexStream);

    impl AsyncRead for DuplexConn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DuplexConn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl ConnStream for DuplexConn {}

    struct NoopRewriter;

    impl Rewriter for NoopRewriter {
        fn rewrite_request(&self, _metadata: &mut Metadata) -> RewriteDecision {
            RewriteDecision::default()
        }

        fn rewrite_response(&self, _metadata: &mut Metadata) -> RewriteDecision {
            RewriteDecision::default()
        }

        fn serve_request(&self) -> bool {
            false
        }

        fn serve_response(&self) -> bool {
            false
        }

        fn header_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
            Vec::new()
        }

        fn body_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
            Vec::new()
        }

        fn redirect_rules(&self) -> Vec<Arc<dyn ua3f_core::common::Rule>> {
            Vec::new()
        }
    }

    fn test_server() -> BaseServer {
        BaseServer::new(
            Arc::new(Config::default()),
            Arc::new(NoopRewriter),
            Arc::new(Recorder::new()),
            None,
        )
    }

    #[test]
    fn http_fast_false_keeps_protocol_but_error_downgrades() {
        let server = test_server();
        let link = Arc::new(ConnLink::with_sniff());

        link.set_protocol(Protocol::Https);
        assert!(!server.apply_http_fast_result(&link, Ok(false)));
        assert_eq!(
            link.protocol(),
            Protocol::Https,
            "a definitive non-HTTP message must not downgrade statistics"
        );

        assert!(!server.apply_http_fast_result(
            &link,
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"))
        ));
        assert_eq!(link.protocol(), Protocol::Tls);

        link.set_protocol(Protocol::Http);
        assert!(!server.apply_http_fast_result(&link, Ok(false)));
        assert_eq!(link.protocol(), Protocol::Http);

        assert!(!server.apply_http_fast_result(
            &link,
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"))
        ));
        assert_eq!(link.protocol(), Protocol::Tcp);
    }

    fn client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut entry = vec![0x00];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name);
        let mut list = Vec::new();
        list.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        list.extend_from_slice(&entry);
        let mut extension = vec![0x00, 0x00];
        extension.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extension.extend_from_slice(&list);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&extension);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x00; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        body.push(0x01);
        body.push(0x00);
        body.extend_from_slice(&extensions);

        let mut handshake = vec![0x01];
        let len = body.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        let len = handshake.len();
        record.extend_from_slice(&[(len >> 8) as u8, len as u8]);
        record.extend_from_slice(&handshake);
        record
    }

    fn mitm_test_server() -> BaseServer {
        use ua3f_mitm::mitm::Ca;

        let ca = Ca::generate().expect("ca");
        let p12 = ca.encode_p12("ua3f").expect("p12");
        let mut cfg = Config::default();
        cfg.mitm.enabled = true;
        cfg.mitm.ca_p12_base64 = p12;
        cfg.mitm.ca_passphrase = "ua3f".to_string();
        cfg.mitm.hostname = "example.com:0".to_string();
        cfg.mitm.insecure_skip_verify = true;
        let middle_man = MiddleMan::new(&cfg).expect("middle man").expect("enabled");
        BaseServer::new(
            Arc::new(cfg),
            Arc::new(NoopRewriter),
            Arc::new(Recorder::new()),
            Some(Arc::new(middle_man)),
        )
    }

    #[tokio::test]
    async fn client_handshake_failure_returns_recovered_streams() {
        let server = mitm_test_server();
        let hello = client_hello("example.com");
        let (_client_writer, client_reader) = tokio::io::duplex(4096);
        let (upstream_reader, _upstream_writer) = tokio::io::duplex(4096);
        let outcome = server
            .intercept_with_prelude(
                Box::new(DuplexConn(client_reader)),
                Box::new(DuplexConn(upstream_reader)),
                "127.0.0.1:1",
                "127.0.0.1:2",
                hello.clone(),
                Some(sniff::TlsInfo {
                    server_name: "example.com".to_string(),
                }),
            )
            .await;
        match outcome {
            Intercept::Failed { prelude, error, .. } => {
                assert!(matches!(error, MitmError::ClientHandshake(_)));
                assert_eq!(prelude, hello, "fail-open must keep the whole ClientHello");
            }
            Intercept::Intercepted { .. } => panic!("the minimal ClientHello must not handshake"),
            Intercept::NotTls { .. } => panic!("expected a failed handshake, not a filter skip"),
            Intercept::Fatal { error } => panic!("unexpected fatal MitM error: {error}"),
        }
    }

    #[tokio::test]
    async fn read_tls_prelude_rejects_records_above_the_16k_buffer() {
        // A valid TLS handshake header with record_len 16380 (total 16385);
        // Go's 16 KiB bufio.Peek returns ErrBufferFull and forwards raw.
        let (mut writer, reader) = tokio::io::duplex(4096);
        writer
            .write_all(&[0x16, 0x03, 0x01, 0x3f, 0xfc])
            .await
            .expect("write header");
        let mut stream: Box<dyn ConnStream> = Box::new(DuplexConn(reader));
        let (prelude, info) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            read_tls_prelude(&mut stream),
        )
        .await
        .expect("oversized record must not block waiting for the rest");
        assert!(
            info.is_none(),
            "oversized ClientHello must be forwarded raw"
        );
        assert_eq!(prelude, [0x16, 0x03, 0x01, 0x3f, 0xfc]);
    }

    #[tokio::test]
    async fn read_tls_prelude_waits_for_a_one_byte_at_a_time_client_hello() {
        let hello = client_hello("fragmented.example");
        let (mut writer, reader) = tokio::io::duplex(4096);
        let written = hello.clone();
        let writer_task = tokio::spawn(async move {
            for byte in written {
                writer.write_all(&[byte]).await.expect("write byte");
                writer.flush().await.expect("flush");
                tokio::task::yield_now().await;
            }
            // Keep the stream open; the sniffer must not need EOF.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        });

        let mut stream: Box<dyn ConnStream> = Box::new(DuplexConn(reader));
        let (prelude, info) = read_tls_prelude(&mut stream).await;
        let info = info.expect("fragmented ClientHello must still be detected");
        assert_eq!(info.server_name, "fragmented.example");
        assert!(prelude.len() >= hello.len());
        assert_eq!(&prelude[..hello.len()], hello.as_slice());
        writer_task.await.expect("writer");
    }
}
