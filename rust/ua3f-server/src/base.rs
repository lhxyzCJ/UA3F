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
use std::task::{Context, Poll};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use ua3f_core::common::http1::{
    read_request, read_response, serialize_request, serialize_response, Http1Reader,
};
use ua3f_core::common::{
    ActionType, ConnLink, ConnStream, ConnWriter, HttpRequest, HttpResponse, Metadata,
    RewriteDecision, Rewriter,
};
use ua3f_core::config::{Config, RewriteMode};
use ua3f_core::sniff::{self, PeekEof, Protocol, SniffResult};
use ua3f_core::statistics::{
    ConnectionRecord, PassThroughRecord, Record, Recorder, RemoveRecord,
};
use ua3f_mitm::mitm::{MiddleMan, MitmError, MitmOutcome};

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
        protocol: Protocol,
    },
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
async fn read_tls_prelude(
    stream: &mut Box<dyn ConnStream>,
) -> io::Result<(Vec<u8>, Option<sniff::TlsInfo>)> {
    let mut prelude: Vec<u8> = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    loop {
        if prelude.len() >= 5 {
            match sniff::sniff_tls_client_hello(&prelude) {
                Ok(Some(info)) => return Ok((prelude, Some(info))),
                Ok(None) => return Ok((prelude, None)),
                Err(_) => {}
            }
        } else if prelude.len() >= 3 {
            match sniff::sniff_tls(&prelude) {
                Ok(false) => return Ok((prelude, None)),
                Ok(true) => {}
                Err(_) => {}
            }
        }
        let read = stream.read(&mut buf).await?;
        if read == 0 {
            return Ok((prelude, None));
        }
        prelude.extend_from_slice(&buf[..read]);
        if prelude.len() > 16389 {
            return Ok((prelude, None));
        }
    }
}

/// `ConnWriter` adapter that pushes bytes into the ordered writer channel.
struct ChannelWriter(mpsc::Sender<Msg>);

impl ConnWriter for ChannelWriter {
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.0
            .try_send(Msg::Data(bytes.to_vec()))
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => {
                    io::Error::new(io::ErrorKind::WouldBlock, "connection writer is full")
                }
                mpsc::error::TrySendError::Closed(_) => {
                    io::Error::new(io::ErrorKind::BrokenPipe, "connection writer is closed")
                }
            })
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

        // TLS interception (Go `ProcessLR`): cached hosts skip MitM.
        if self.middle_man.is_some()
            && protocol == Protocol::Tcp
            && !self.cache.contains_key(&r_addr)
        {
            match self.intercept_tls(l_conn, r_conn, &r_addr).await {
                Ok(Intercept::Intercepted {
                    l_conn: new_l,
                    r_conn: new_r,
                    protocol: new_protocol,
                }) => {
                    l_conn = new_l;
                    r_conn = new_r;
                    protocol = new_protocol;
                }
                Ok(Intercept::NotTls {
                    l_conn: new_l,
                    r_conn: new_r,
                }) => {
                    l_conn = new_l;
                    r_conn = new_r;
                }
                Err(error) => {
                    log::warn!("MitM handle TLS error={error}");
                    return;
                }
            }
        }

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

        let record = ConnectionRecord::new(Protocol::Tcp, l_addr.clone(), r_addr.clone());
        self.recorder.add_record(Record::Connection(record.clone()));
        log::info!("New connection link l_addr={l_addr} r_addr={r_addr}");

        let skipped = Arc::new(AtomicBool::new(false));

        let response_task: JoinHandle<()> = match self.cfg.rewrite_mode {
            RewriteMode::Direct => {
                let task = tokio::spawn(copy_reader(r_read, client_tx.clone()));
                copy_reader(l_read, server_tx.clone()).await;
                task
            }
            RewriteMode::Global => {
                let task = tokio::spawn(copy_reader(r_read, client_tx.clone()));
                if self.cache.contains_key(&r_addr) {
                    copy_reader(l_read, server_tx.clone()).await;
                } else {
                    self.process_lr(
                        Http1Reader::new(l_read),
                        server_tx.clone(),
                        metadata.clone(),
                        link.clone(),
                        skipped.clone(),
                    )
                    .await;
                }
                task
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
                    metadata.clone(),
                    link.clone(),
                    skipped.clone(),
                )
                .await;
                task
            }
        };

        // The request side is done; make sure the response side can finish.
        let _ = server_tx.send(Msg::Close).await;
        let _ = response_task.await;
        let _ = client_tx.send(Msg::Close).await;
        let _ = client_writer.await;
        let _ = server_writer.await;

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
        r_addr: &str,
    ) -> Result<Intercept, MitmError> {
        let middle_man = self
            .middle_man
            .as_ref()
            .expect("intercept_tls is only called with a middle man");
        let (prelude, info) = match read_tls_prelude(&mut l_conn).await {
            Ok(value) => value,
            Err(error) => {
                log::debug!("TLS sniff error error={error}");
                return Ok(Intercept::NotTls { l_conn, r_conn });
            }
        };
        let Some(info) = info else {
            return Ok(Intercept::NotTls {
                l_conn: replay(l_conn, prelude),
                r_conn,
            });
        };
        if info.server_name.is_empty() {
            // No SNI: Go falls back to raw forwarding.
            return Ok(Intercept::NotTls {
                l_conn: replay(l_conn, prelude),
                r_conn,
            });
        }
        let dest_port = r_conn
            .peer_addr()
            .map(|addr| addr.port().to_string())
            .or_else(|| port_of(r_addr))
            .unwrap_or_default();
        let outcome = middle_man
            .handle_tls(
                l_conn,
                prelude.clone(),
                r_conn,
                &info.server_name,
                &dest_port,
            )
            .await?;
        Ok(match outcome {
            MitmOutcome::Intercepted { l_conn, r_conn } => Intercept::Intercepted {
                l_conn,
                r_conn,
                protocol: Protocol::Https,
            },
            MitmOutcome::Skipped { l_conn, r_conn } => Intercept::NotTls {
                l_conn: replay(l_conn, prelude),
                r_conn,
            },
        })
    }

    /// `Server.ProcessLR`: sniffs and rewrites the client → server direction.
    async fn process_lr(
        &self,
        mut reader: Http1Reader<ReadHalf<Box<dyn ConnStream>>>,
        server_tx: mpsc::Sender<Msg>,
        metadata: Arc<Mutex<Metadata>>,
        link: Arc<ConnLink>,
        skipped: Arc<AtomicBool>,
    ) {
        let result = self
            .process_lr_inner(&mut reader, &server_tx, &metadata, &link, &skipped)
            .await;
        if let Err(error) = &result {
            log::debug!("ProcessLR error error={error}");
        }
        link.done_sniff();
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
        metadata: &Arc<Mutex<Metadata>>,
        link: &Arc<ConnLink>,
        skipped: &Arc<AtomicBool>,
    ) -> io::Result<()> {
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
                return Ok(());
            }
        };
        if !is_http {
            self.cache.insert(link.r_addr.clone(), ());
            log::info!("Sniff first request is not http, switch to direct forward");
            return Ok(());
        }

        let protocol = if link.protocol() == Protocol::Tls {
            Protocol::Https
        } else {
            Protocol::Http
        };
        link.set_protocol(protocol);
        self.record_connection(protocol, link);
        link.done_sniff();

        loop {
            match sniff_ignore_eof(reader, sniff::sniff_http_fast).await {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    let fallback = if link.protocol() == Protocol::Https {
                        Protocol::Tls
                    } else {
                        Protocol::Tcp
                    };
                    link.set_protocol(fallback);
                    self.record_connection(fallback, link);
                    return Ok(());
                }
            }

            let request = match read_request(reader).await {
                Ok(Some(request)) => request,
                Ok(None) => return Ok(()),
                Err(error) => {
                    log::warn!("http.ReadRequest error={error}");
                    return Ok(());
                }
            };

            let mut request = request;
            request.remote_addr = link.l_addr.clone();
            request.tls = link.protocol() == Protocol::Https;

            let decision = rewrite_request_into(&self.rewriter, metadata, request);

            if decision.redirect {
                continue;
            }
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
                return Ok(());
            }

            if skipped.load(Ordering::Relaxed) {
                return Ok(());
            }
        }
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

    fn record_connection(&self, protocol: Protocol, link: &Arc<ConnLink>) {
        self.recorder.add_record(Record::Connection(ConnectionRecord::new(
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

        let response = match read_response(reader, false).await {
            Ok(response) => response,
            Err(error) => {
                log::warn!("http.ReadResponse error={error}");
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

/// Locks the shared metadata, applies the request rewrite and releases the
/// guard before returning (the guard must never cross an await point).
fn rewrite_request_into(
    rewriter: &Arc<dyn Rewriter>,
    metadata: &Mutex<Metadata>,
    request: HttpRequest,
) -> RewriteDecision {
    let mut metadata = metadata.lock().unwrap_or_else(|error| error.into_inner());
    metadata.update_request(request);
    rewriter.rewrite_request(&mut metadata)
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
            socket.set_mark(mark as u32)?;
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
    Err(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "empty address")
    }))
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
