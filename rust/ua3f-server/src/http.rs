//! `internal/server/http`: the HTTP proxy server mode.
//!
//! Go runs a `net/http.Server` whose handler either forwards a request through
//! `http.DefaultTransport` (plain HTTP proxying) or hijacks the connection for
//! `CONNECT` and hands both sides to the shared connection loop. The Rust port
//! accepts TCP connections itself, parses requests with
//! [`ua3f_core::common::http1`], forwards plain requests like
//! `http.DefaultTransport` (no `SO_MARK`) and feeds `CONNECT` links into
//! [`BaseServer::serve_conn_link`] (dials marked via `base.Connect`).

use std::io;
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http::{Method, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, Join, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::runtime::RuntimeFlavor;
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::TlsConnector;
use ua3f_core::common::http1::{
    read_request_head, read_response_head, response_body_allowed, serialize_request,
    serialize_request_head, serialize_response, serialize_response_head, should_send_continue,
    BodyFraming, BodyPlan, Http1Error, CONTINUE_RESPONSE, MAX_HEADER_BYTES,
};
use ua3f_core::common::ActionType;
use ua3f_core::common::{
    decode_body, ConnLink, ConnStream, ConnWriter, Direction, HttpRequest, HttpResponse, Metadata,
    Rewriter, Server, ServerError, TcpConn,
};
use ua3f_core::config::Config;
use ua3f_core::log::log_info_with_addr;
use ua3f_core::sniff::Protocol;
use ua3f_core::statistics::{ConnectionRecord, PassThroughRecord, Record, Recorder};
use ua3f_mitm::mitm::MiddleMan;
use ua3f_netfilter::bpf::Sockmap;
use ua3f_rewrite::rewrite::new_rewriter;

use crate::base::{self, BaseServer};
use crate::tproxy::listen_backlog;

/// `base.SO_MARK` (the socket mark the Go server uses for its own dials).
pub const SO_MARK: i32 = 0xc9;

/// `http.DefaultTransport` dials plain proxy requests without `SO_MARK`;
/// only `CONNECT` goes through `base.Connect` with [`SO_MARK`].
const PLAIN_HTTP_SO_MARK: i32 = 0;

/// Go's `maxPostHandlerReadBytes`: the maximum unread request body the server
/// drains before deciding to close instead of reusing the connection.
const MAX_POST_HANDLER_READ_BYTES: usize = 256 * 1024;

/// An unread request body still sitting on the client connection.
struct UnreadRequestBody<'a> {
    reader: &'a mut ua3f_core::common::Http1Reader<OwnedReadHalf>,
    plan: BodyPlan,
    /// The request carried `Expect: 100-continue` and received no final
    /// response before the body was consumed; Go forces a close in that case.
    expect_unread: bool,
}

/// Client connection state needed while writing an early response.
#[derive(Clone, Copy)]
struct ClientState {
    keep_alive: bool,
    version: Version,
    is_head: bool,
}

/// Captures bytes written by a redirect action during rule evaluation.
///
/// The Go redirect actions write their raw HTTP response through
/// `metadata.ConnLink`. The HTTP proxy has no long-lived `ConnLink`, so the
/// rewriter gets a small capture link and the bytes are forwarded to the real
/// client by the request handler.
struct RedirectCapture {
    bytes: std::sync::Mutex<Vec<u8>>,
}

impl ConnWriter for RedirectCapture {
    fn write(&self, bytes: &[u8]) -> io::Result<()> {
        self.bytes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .extend_from_slice(bytes);
        Ok(())
    }
}

/// A [`ConnStream`] replaying already-read bytes before `inner`.
///
/// Go hijacks the real `*net.TCPConn` for a CONNECT tunnel, so the `ConnLink`
/// keeps the client IP/port and socket descriptor. The Rust reader/writer are
/// already split when the request is parsed, so the peer address and raw
/// descriptor are captured from the socket before splitting and re-exposed by
/// the [`ConnStream`] impl (SRC-IP rules and BPF sockmap offload need them).
pub struct PrefixedJoin {
    prefix: Vec<u8>,
    offset: usize,
    inner: Join<OwnedReadHalf, OwnedWriteHalf>,
    peer: Option<SocketAddr>,
    fd: Option<RawFd>,
}

impl PrefixedJoin {
    fn new(
        prefix: Vec<u8>,
        inner: Join<OwnedReadHalf, OwnedWriteHalf>,
        peer: Option<SocketAddr>,
        fd: Option<RawFd>,
    ) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
            peer,
            fd,
        }
    }
}

impl AsyncRead for PrefixedJoin {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedJoin {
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

impl ConnStream for PrefixedJoin {
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    fn raw_fd(&self) -> Option<RawFd> {
        self.fd
    }
}

/// TLS client stream for absolute-form `https://` proxy requests
/// (`http.DefaultTransport` upgrades these itself in the Go server).
struct TlsClientStream {
    inner: ClientTlsStream<TcpStream>,
}

impl AsyncRead for TlsClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsClientStream {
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

impl ConnStream for TlsClientStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.get_ref().0.peer_addr().ok()
    }
}

fn tls_connector() -> io::Result<TlsConnector> {
    static CONNECTOR: std::sync::OnceLock<Result<TlsConnector, String>> =
        std::sync::OnceLock::new();
    match CONNECTOR.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        for certificate in rustls_native_certs::load_native_certs().certs {
            roots.add(certificate).map_err(|error| error.to_string())?;
        }
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        // F17 deferred parity: Go's `DefaultTransport` advertises h2 through
        // ALPN; this connector has no `alpn_protocols`, so plain-form
        // `https://` requests stay on HTTP/1.1.
        Ok(TlsConnector::from(std::sync::Arc::new(config)))
    }) {
        Ok(connector) => Ok(connector.clone()),
        Err(error) => Err(io::Error::other(error.clone())),
    }
}

struct HttpServerInner {
    base: BaseServer,
    so_mark: i32,
    shutdown: watch::Receiver<bool>,
}

/// `http.Server`.
pub struct HttpServer {
    base: BaseServer,
    listener: Option<TcpListener>,
    shutdown: Option<oneshot::Sender<()>>,
    connections: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    /// Completion notification from the accept/drain task (polled
    /// synchronously by [`Server::close`]).
    finished: Option<std::sync::mpsc::Receiver<()>>,
    so_mark: i32,
}

impl HttpServer {
    /// `http.New`.
    pub fn new(
        cfg: Arc<Config>,
        rewriter: Arc<dyn Rewriter>,
        recorder: Arc<Recorder>,
        middle_man: Option<Arc<MiddleMan>>,
    ) -> Self {
        Self {
            base: BaseServer::new(cfg, rewriter, recorder, middle_man),
            listener: None,
            shutdown: None,
            connections: None,
            task: None,
            finished: None,
            so_mark: SO_MARK,
        }
    }

    /// Installs the shared BPF sockmap (Go passes `sm` to `http.New`).
    pub fn with_sockmap(mut self, sockmap: Option<Arc<Sockmap>>) -> Self {
        self.base.sockmap = sockmap;
        self
    }

    fn bind(&mut self) -> Result<TcpListener, ServerError> {
        let addr = format!("{}:{}", self.base.cfg.bind_address, self.base.cfg.port);
        let bind = || -> io::Result<TcpListener> {
            // Go's `net.Listen` sets SO_REUSEADDR and uses the kernel-derived
            // `somaxconn` backlog; std's `TcpListener::bind` would hardcode 128.
            let mut addresses = addr.to_socket_addrs()?;
            let address = addresses.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("no socket address for {addr}"),
                )
            })?;
            let domain = if address.is_ipv4() {
                socket2::Domain::IPV4
            } else {
                socket2::Domain::IPV6
            };
            let socket = socket2::Socket::new(
                domain,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            socket.set_reuse_address(true)?;
            if address.is_ipv6() && address.ip().is_unspecified() {
                let _ = socket.set_only_v6(false);
            }
            socket.bind(&address.into())?;
            socket.listen(listen_backlog())?;
            socket.set_nonblocking(true)?;
            Ok(TcpListener::from(socket))
        };
        bind().map_err(|error| ServerError::Message(format!("lc.Listen: {error}")))
    }

    fn start_with_listener(&mut self, listener: TcpListener) -> Result<(), ServerError> {
        let (connections_tx, connections_rx) = watch::channel(false);
        let inner = Arc::new(HttpServerInner {
            base: BaseServer::new(
                self.base.cfg.clone(),
                self.base.rewriter.clone(),
                self.base.recorder.clone(),
                self.base.middle_man.clone(),
            )
            .with_sockmap(self.base.sockmap.clone()),
            so_mark: self.so_mark,
            shutdown: connections_rx,
        });
        self.connections = Some(connections_tx);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel::<()>();
        self.finished = Some(finished_rx);
        self.listener = Some(listener.try_clone()?);
        self.shutdown = Some(shutdown_tx);
        self.task = Some(tokio::spawn(async move {
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    log::error!("server.Serve error={error}");
                    let _ = finished_tx.send(());
                    return;
                }
            };
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    joined = connections.join_next(), if !connections.is_empty() => {
                        if let Some(Err(error)) = joined {
                            if !error.is_cancelled() {
                                log::debug!("connection task error={error}");
                            }
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let inner = inner.clone();
                                connections.spawn(async move {
                                    inner.handle_connection(stream).await;
                                });
                            }
                            Err(error) => {
                                log::error!("s.listener.Accept error={error}");
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
            // `http.Server.Shutdown`: the listener is already dropped (stop
            // accepting), idle keep-alive connections observe the watch signal
            // and active handlers finish. Wait up to five seconds, then abort.
            drop(listener);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !connections.is_empty() {
                match tokio::time::timeout_at(deadline, connections.join_next()).await {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => {
                        log::warn!(
                            "HTTP shutdown timed out; aborting {} connection task(s)",
                            connections.len()
                        );
                        connections.abort_all();
                        break;
                    }
                }
            }
            let _ = finished_tx.send(());
        }));
        Ok(())
    }
}

impl Server for HttpServer {
    fn start(&mut self) -> Result<(), ServerError> {
        let listener = match self.listener.take() {
            Some(listener) => listener,
            None => self.bind()?,
        };
        self.start_with_listener(listener)?;
        self.base.recorder.start();
        Ok(())
    }

    fn close(&mut self) -> Result<(), ServerError> {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        // Signal accepted (possibly idle keep-alive) connections to stop.
        if let Some(connections) = self.connections.take() {
            let _ = connections.send(true);
        }
        if let Some(task) = self.task.take() {
            wait_for_task(task, self.finished.take());
        }
        self.listener = None;
        Ok(())
    }

    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
        // Go `Restart` builds the new rewriter/MiddleMan *before* closing the
        // old server, so a construction failure leaves the running server
        // untouched. The bound listener is then handed to the replacement.
        let rewriter = new_rewriter(cfg, Some(self.base.recorder.clone()))
            .map_err(|error| ServerError::Message(format!("rewrite.New: {error}")))?;
        let middle_man = MiddleMan::new(cfg)
            .map_err(|error| ServerError::Message(format!("mitm.NewMiddleMan: {error}")))?
            .map(Arc::new);
        let inherited_listener = self.listener.take();
        self.close()?;
        let mut server = HttpServer::new(
            Arc::new(cfg.clone()),
            rewriter,
            self.base.recorder.clone(),
            middle_man,
        )
        .with_sockmap(self.base.sockmap.clone());
        server.listener = inherited_listener;
        server.start()?;
        Ok(Box::new(server))
    }

    fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
        Some(self.base.rewriter.clone())
    }
}

/// Waits for the accept/drain task from a synchronous [`Server::close`].
///
/// The task itself waits for in-flight connection handlers (bounded by five
/// seconds), then signals completion. A current-thread runtime cannot block on
/// its only thread; in that case the signalled task is detached and finishes as
/// soon as the caller yields.
fn wait_for_task(task: JoinHandle<()>, finished: Option<std::sync::mpsc::Receiver<()>>) {
    let wait = || {
        use std::sync::mpsc::RecvTimeoutError;
        match finished.as_ref() {
            None => true,
            Some(finished) => match finished.recv_timeout(Duration::from_secs(6)) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => true,
                Err(RecvTimeoutError::Timeout) => false,
            },
        }
    };
    let completed = match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        Ok(_) => {
            // Cannot block the runtime thread without deadlocking the task we
            // are waiting for; dropping the handle detaches it.
            drop(task);
            return;
        }
        Err(_) => wait(),
    };
    if completed {
        drop(task);
    } else {
        log::warn!("HTTP shutdown task did not finish; aborting");
        task.abort();
    }
}

impl HttpServerInner {
    async fn handle_connection(&self, stream: TcpStream) {
        let mut shutdown = self.shutdown.clone();
        let peer = stream.peer_addr().ok();
        let src_addr = peer.map(|peer| peer.to_string()).unwrap_or_default();
        // Capture the socket identity before splitting: the CONNECT tunnel's
        // `PrefixedJoin` must expose the same peer/fd as Go's hijacked
        // `*net.TCPConn` (SRC-IP rules and BPF sockmap offload).
        let raw_fd = Some(stream.as_raw_fd());
        let (read_half, write_half) = stream.into_split();
        // `net/http.Server` enforces `DefaultMaxHeaderBytes`; the base/NFQUEUE
        // reader keeps its unlimited default.
        let mut reader = Some(
            ua3f_core::common::Http1Reader::new(read_half).with_max_head_bytes(MAX_HEADER_BYTES),
        );
        let mut writer = Some(write_half);

        loop {
            if reader.is_none() {
                break;
            }
            let current_reader = reader.as_mut().expect("reader");
            let head = tokio::select! {
                changed = shutdown.changed() => {
                    let _ = changed;
                    break;
                }
                head = read_request_head(current_reader) => head,
            };
            let (request, plan) = match head {
                Ok(Some(head)) => head,
                Ok(None) => break,
                Err(error) => {
                    log::debug!("http.ReadRequest error={error}");
                    if let Some(writer) = writer.as_mut() {
                        write_read_error(writer, &error, Version::HTTP_11, false).await;
                    }
                    break;
                }
            };
            // `http1ServerSupportsRequest`: HTTP/1.x only (plus the PRI *
            // HTTP/2.0 upgrade probe); anything else is a 505.
            if !http1_server_supports_request(&request) {
                if let Some(writer) = writer.as_mut() {
                    write_error(
                        writer,
                        request.version,
                        request.method == Method::HEAD,
                        StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                        StatusCode::HTTP_VERSION_NOT_SUPPORTED
                            .canonical_reason()
                            .unwrap_or("HTTP Version Not Supported"),
                        true,
                    )
                    .await;
                }
                break;
            }
            if request.method == Method::CONNECT {
                let reader = reader.take().expect("reader");
                let writer = writer.take().expect("writer");
                self.handle_tunneling(request, reader, writer, &src_addr, peer, raw_fd)
                    .await;
                break;
            }
            let keep_alive = self
                .handle_http(
                    request,
                    plan,
                    reader.as_mut().expect("reader"),
                    writer.as_mut().expect("writer"),
                    &src_addr,
                )
                .await;
            if !keep_alive {
                break;
            }
        }

        if let Some(mut writer) = writer.take() {
            let _ = writer.shutdown().await;
        }
    }

    async fn handle_http(
        &self,
        mut request: HttpRequest,
        plan: BodyPlan,
        reader: &mut ua3f_core::common::Http1Reader<OwnedReadHalf>,
        writer: &mut OwnedWriteHalf,
        peer_addr: &str,
    ) -> bool {
        // Go's `net/http` server writes the response using the *client's*
        // request version, regardless of the upstream response version.
        let client_version = request.version;
        let keep_alive = !request_wants_close(&request);
        let is_head = request.method == http::Method::HEAD;
        let client = ClientState {
            keep_alive,
            version: client_version,
            is_head,
        };
        // `net/http` takes `Request.Host` from the absolute-form URI authority
        // (without userinfo) for proxy requests. Normalize before rules see the
        // metadata; origin-form requests keep their Host header.
        let target = proxy_target(&request);
        if let Some(target) = &target {
            request.host = target.host_header.clone();
        }
        let expect_continue = should_send_continue(&request, &plan);
        // A cross-host `REDIRECT-HEADER` forwards `metadata.request.body`, so
        // those redirect rules need the body materialised. `REDIRECT-302` and
        // `REDIRECT-307` answer from the request head and stay streaming.
        let request_body_rules = has_body_rules(&self.base.rewriter, Direction::Request)
            || self
                .base
                .rewriter
                .redirect_rules()
                .iter()
                .any(|rule| rule.action().action_type() == ActionType::RedirectHeader);
        let response_body_rules = has_body_rules(&self.base.rewriter, Direction::Response);

        let mut metadata = Metadata::new();
        // `net/http` fills `Request.RemoteAddr` before calling the handler;
        // SRC-IP rules and the connection record depend on it.
        request.remote_addr = peer_addr.to_string();
        metadata.update_request(request);
        let record =
            ConnectionRecord::new(Protocol::Http, metadata.src_addr(), metadata.dest_addr());
        self.base
            .recorder
            .add_record(Record::Connection(record.clone()));
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            "HTTP proxy request",
        );

        // Redirect actions write their raw response through `ConnLink`. The
        // HTTP proxy has no long-lived link, so capture those bytes during rule
        // evaluation and forward them to the real client below.
        let redirect_capture = Arc::new(RedirectCapture {
            bytes: std::sync::Mutex::new(Vec::new()),
        });

        // A body rule needs the buffered body before the final rewrite. When
        // the client waits for `100 Continue`, evaluate the head-only rules
        // first so a Reject/Drop/Redirect never receives an interim response.
        let mut decision = None;
        let mut redirect_bytes: Option<Vec<u8>>;
        let mut body_consumed = !plan.has_body();
        if request_body_rules {
            if expect_continue {
                let _ = take_redirect_bytes(&redirect_capture);
                let mut preflight = preflight_request_rewrite(&self.base.rewriter, &metadata);
                redirect_bytes = Some(capture_missing_redirect(
                    &mut preflight,
                    &mut metadata,
                    &redirect_capture,
                ));
                if let Some(result) = self
                    .finish_request_decision(
                        &preflight,
                        writer,
                        &record,
                        client,
                        Some(UnreadRequestBody {
                            reader,
                            plan: plan.clone(),
                            expect_unread: true,
                        }),
                        redirect_bytes.as_deref().unwrap_or(&[]),
                    )
                    .await
                {
                    return result;
                }
                if target.is_none() {
                    return self
                        .finish_empty_ok(
                            writer,
                            &record,
                            client,
                            Some(UnreadRequestBody {
                                reader,
                                plan: plan.clone(),
                                expect_unread: true,
                            }),
                        )
                        .await;
                }
            } else {
                if let Err(error) =
                    read_buffered_request_body(reader, &mut metadata, plan.clone()).await
                {
                    log::warn!("http request body error={error}");
                    write_read_error(writer, &error, client_version, is_head).await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return false;
                }
                body_consumed = true;
                let _ = take_redirect_bytes(&redirect_capture);
                decision = Some(self.base.rewriter.rewrite_request(&mut metadata));
                redirect_bytes = Some(capture_missing_redirect(
                    decision.as_mut().expect("decision"),
                    &mut metadata,
                    &redirect_capture,
                ));
            }
        } else {
            // No body rule can inspect the body: run the rules on the head and
            // stream the body to the upstream afterwards.
            let _ = take_redirect_bytes(&redirect_capture);
            decision = Some(self.base.rewriter.rewrite_request(&mut metadata));
            redirect_bytes = Some(capture_missing_redirect(
                decision.as_mut().expect("decision"),
                &mut metadata,
                &redirect_capture,
            ));
        }
        let decision_ready = decision.is_some();
        if let Some(decision) = &decision {
            let unread = if body_consumed {
                None
            } else {
                Some(UnreadRequestBody {
                    reader,
                    plan: plan.clone(),
                    expect_unread: expect_continue,
                })
            };
            if let Some(result) = self
                .finish_request_decision(
                    decision,
                    writer,
                    &record,
                    client,
                    unread,
                    redirect_bytes.as_deref().unwrap_or(&[]),
                )
                .await
            {
                return result;
            }
            // Go's `rewriteRequest` records the destination and pass-through
            // before `RoundTrip`, so a dial failure does not undo them.
            if decision.need_cache {
                self.base.cache.insert(metadata.dest_addr(), ());
            }
            self.base
                .recorder
                .add_record(Record::PassThrough(PassThroughRecord::new(
                    metadata.src_addr(),
                    metadata.dest_addr(),
                    metadata.user_agent(),
                )));
        }

        // Go's `http.DefaultTransport` only accepts absolute-form `http://`
        // and `https://` request targets. Everything else is an implicit empty
        // 200 without dialing (the handler returns before RoundTrip).
        let Some(target) = target else {
            let unread = if body_consumed {
                None
            } else {
                Some(UnreadRequestBody {
                    reader,
                    plan: plan.clone(),
                    expect_unread: expect_continue,
                })
            };
            return self.finish_empty_ok(writer, &record, client, unread).await;
        };

        let dest = match base::connect_async(target.dest.clone(), PLAIN_HTTP_SO_MARK).await {
            // F17 deferred parity: Go's `DefaultTransport` also consults
            // `ProxyFromEnvironment` and reuses idle pooled connections; this
            // path always dials the target directly with a fresh connection.
            Ok(dest) => dest,
            Err(error) => {
                log::warn!("base.Connect error={error} dest={}", target.dest);
                let unread = if body_consumed {
                    None
                } else {
                    Some(UnreadRequestBody {
                        reader,
                        plan: plan.clone(),
                        expect_unread: expect_continue,
                    })
                };
                return self.finish_empty_ok(writer, &record, client, unread).await;
            }
        };

        // `http.DefaultTransport` upgrades absolute-form `https://` requests
        // itself; the proxy is not a CONNECT tunnel in that case.
        let dest: Box<dyn ConnStream> = if target.https {
            let host = target.tls_host.clone();
            let connector = match tls_connector() {
                Ok(connector) => connector,
                Err(error) => {
                    log::warn!("tls connector error={error}");
                    let unread = if body_consumed {
                        None
                    } else {
                        Some(UnreadRequestBody {
                            reader,
                            plan: plan.clone(),
                            expect_unread: expect_continue,
                        })
                    };
                    return self.finish_empty_ok(writer, &record, client, unread).await;
                }
            };
            let server_name = match ServerName::try_from(host.clone()) {
                Ok(server_name) => server_name,
                Err(error) => {
                    log::warn!("invalid TLS server name host={host} error={error}");
                    let unread = if body_consumed {
                        None
                    } else {
                        Some(UnreadRequestBody {
                            reader,
                            plan: plan.clone(),
                            expect_unread: expect_continue,
                        })
                    };
                    return self.finish_empty_ok(writer, &record, client, unread).await;
                }
            };
            match connector.connect(server_name, dest).await {
                Ok(stream) => Box::new(TlsClientStream { inner: stream }),
                Err(error) => {
                    log::warn!("tls handshake error={error} host={host}");
                    let unread = if body_consumed {
                        None
                    } else {
                        Some(UnreadRequestBody {
                            reader,
                            plan: plan.clone(),
                            expect_unread: expect_continue,
                        })
                    };
                    return self.finish_empty_ok(writer, &record, client, unread).await;
                }
            }
        } else {
            match TcpConn::new(dest) {
                Ok(conn) => Box::new(conn),
                Err(error) => {
                    log::warn!("TcpConn error={error}");
                    let unread = if body_consumed {
                        None
                    } else {
                        Some(UnreadRequestBody {
                            reader,
                            plan: plan.clone(),
                            expect_unread: expect_continue,
                        })
                    };
                    return self.finish_empty_ok(writer, &record, client, unread).await;
                }
            }
        };

        // The request passed the rules, has a valid target and a live upstream
        // connection: only now answer `Expect: 100-continue` (once).
        if expect_continue {
            if let Err(error) = writer.write_all(CONTINUE_RESPONSE).await {
                log::warn!("write 100-continue error={error}");
                self.base
                    .recorder
                    .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                return false;
            }
            let _ = writer.flush().await;
            remove_expect(&mut metadata);
        }
        if request_body_rules && expect_continue {
            if let Err(error) =
                read_buffered_request_body(reader, &mut metadata, plan.clone()).await
            {
                log::warn!("http request body error={error}");
                write_read_error(writer, &error, client_version, is_head).await;
                self.base
                    .recorder
                    .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                return false;
            }
            body_consumed = true;
            let _ = take_redirect_bytes(&redirect_capture);
            decision = Some(self.base.rewriter.rewrite_request(&mut metadata));
            redirect_bytes = Some(capture_missing_redirect(
                decision.as_mut().expect("decision"),
                &mut metadata,
                &redirect_capture,
            ));
        }
        let decision = decision.unwrap_or_default();
        if !decision_ready {
            // The deferred (`Expect` + body-rule) path only learned the final
            // decision after reading the body.
            if let Some(result) = self
                .finish_request_decision(
                    &decision,
                    writer,
                    &record,
                    client,
                    None,
                    redirect_bytes.as_deref().unwrap_or(&[]),
                )
                .await
            {
                return result;
            }
            if decision.need_cache {
                self.base.cache.insert(metadata.dest_addr(), ());
            }
            self.base
                .recorder
                .add_record(Record::PassThrough(PassThroughRecord::new(
                    metadata.src_addr(),
                    metadata.dest_addr(),
                    metadata.user_agent(),
                )));
        }

        let (request_bytes, auto_gzip) = {
            let Some(request) = metadata.request.as_mut() else {
                return keep_alive;
            };
            // `http.DefaultTransport` strips hop-by-hop headers from the
            // outgoing request (after the handler/rewriter ran) and adds
            // `Accept-Encoding: gzip` as an extra header when appropriate.
            let auto_gzip = prepare_upstream_request(request);
            if request_body_rules {
                (serialize_request(request), auto_gzip)
            } else {
                (serialize_request_head(request, &plan), auto_gzip)
            }
        };
        // Split the upstream connection so request bytes can be written while
        // the response head is read concurrently: an origin may answer early
        // (401/413/302) before consuming the whole request body.
        let (dest_read, mut dest_write) = tokio::io::split(dest);
        let mut dest_reader = ua3f_core::common::Http1Reader::new(dest_read);
        let mut early_response = None;
        let mut body_read_error = None;
        let mut upstream_write_error = None;
        let mut streamed_response_error = None;
        let mut force_close = false;

        match write_part_racing_response(&mut dest_write, &mut dest_reader, is_head, &request_bytes)
            .await
        {
            RequestWriteOutcome::Written => {
                if let Err(error) = dest_write.flush().await {
                    log::warn!("flush request error={error}");
                    upstream_write_error = Some(error);
                }
            }
            RequestWriteOutcome::Early(response, plan) => {
                early_response = Some((response, plan));
                force_close = true;
            }
            RequestWriteOutcome::Io(error) => {
                log::warn!("write request error={error}");
                upstream_write_error = Some(error);
            }
            RequestWriteOutcome::Response(error) => {
                log::warn!("http.ReadResponse error={error}");
                streamed_response_error = Some(error);
            }
        }

        if early_response.is_none()
            && upstream_write_error.is_none()
            && streamed_response_error.is_none()
            && !request_body_rules
            && plan.has_body()
        {
            let mut body = plan.stream(reader);
            'stream: loop {
                // Keep the body-read future pinned across interim 1xx
                // responses: `read_exact_bytes` may have consumed bytes into a
                // local buffer before awaiting more from the client.
                let mut body_future = Box::pin(body.next_chunk());
                let chunk = loop {
                    tokio::select! {
                        biased;
                        result = &mut body_future => break result,
                        response = read_response_head(&mut dest_reader, is_head) => {
                            match response {
                                Ok((response, _))
                                    if response.status.is_informational()
                                        && response.status != StatusCode::SWITCHING_PROTOCOLS =>
                                {
                                    continue;
                                }
                                Ok(response) => {
                                    early_response = Some(response);
                                    break 'stream;
                                }
                                Err(error) => {
                                    streamed_response_error = Some(error);
                                    break 'stream;
                                }
                            }
                        }
                    }
                };
                drop(body_future);
                match chunk {
                    Ok(Some(chunk)) => {
                        match write_part_racing_response(
                            &mut dest_write,
                            &mut dest_reader,
                            is_head,
                            &chunk,
                        )
                        .await
                        {
                            RequestWriteOutcome::Written => {}
                            RequestWriteOutcome::Early(response, plan) => {
                                early_response = Some((response, plan));
                                break 'stream;
                            }
                            RequestWriteOutcome::Io(error) => {
                                log::warn!("write request body error={error}");
                                upstream_write_error = Some(error);
                                break 'stream;
                            }
                            RequestWriteOutcome::Response(error) => {
                                log::warn!("http.ReadResponse error={error}");
                                streamed_response_error = Some(error);
                                break 'stream;
                            }
                        }
                    }
                    Ok(None) => {
                        if let Err(error) = dest_write.flush().await {
                            log::warn!("flush request body error={error}");
                            upstream_write_error = Some(error);
                        }
                        break 'stream;
                    }
                    Err(error) => {
                        body_read_error = Some(error);
                        break 'stream;
                    }
                }
            }
        }
        if early_response.is_some() {
            // Stop sending the body and close the client after forwarding the
            // early response: the unread body state is discarded.
            let _ = dest_write.shutdown().await;
            force_close = true;
        }
        drop(dest_write);

        if let Some(error) = body_read_error {
            log::warn!("read request body error={error}");
            write_read_error(writer, &error, client_version, is_head).await;
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
            return false;
        }
        let response_result = if let Some(response) = early_response {
            Ok(response)
        } else if let Some(error) = upstream_write_error {
            log::warn!("write request body error={error}");
            // The origin may have sent a final response before it stopped
            // reading the request body; forward it instead of a synthetic 200.
            match read_final_response_head(&mut dest_reader, is_head).await {
                Ok(response) => {
                    force_close = true;
                    Ok(response)
                }
                Err(error) => {
                    log::warn!("http.ReadResponse error={error}");
                    let keep_alive = keep_alive && body_consumed;
                    write_empty_ok(writer, client_version, !keep_alive).await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return keep_alive;
                }
            }
        } else if let Some(error) = streamed_response_error {
            // The origin failed while the request body was still being sent;
            // the client body is not consumed, so the connection must close.
            log::warn!("http.ReadResponse error={error}");
            write_empty_ok(writer, client_version, true).await;
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
            return false;
        } else {
            read_final_response_head(&mut dest_reader, is_head).await
        };

        let (mut response, mut response_plan) = match response_result {
            Ok(response) => response,
            Err(error) => {
                log::warn!("http.ReadResponse error={error}");
                write_empty_ok(writer, client_version, !keep_alive).await;
                self.base
                    .recorder
                    .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                return keep_alive;
            }
        };
        let keep_alive = keep_alive && !force_close;

        // `http.DefaultTransport` decodes a gzip body it requested itself;
        // that transformation needs the body materialised. Body rules need it
        // too. An HTTP/1.0 client cannot decode chunked framing, so a chunked
        // upstream body is dechunked within the existing 64 MiB cap.
        let auto_gzip_response = auto_gzip && response_is_gzip(&response);
        let buffer_response = auto_gzip_response
            || response_body_rules
            || (client_version == Version::HTTP_10 && response_plan.chunked());
        if buffer_response {
            let body = match response_plan.read_buffered(&mut dest_reader).await {
                Ok(body) => body,
                Err(error) => {
                    // The upstream response head was accepted but its body
                    // cannot be forwarded (malformed framing or the 64 MiB
                    // cap); report a gateway failure and close.
                    log::warn!("http.ReadResponse body error={error}");
                    write_error(
                        writer,
                        client_version,
                        is_head,
                        StatusCode::BAD_GATEWAY,
                        "Bad Gateway",
                        true,
                    )
                    .await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return false;
                }
            };
            response.body = body.body;
            response.chunked = body.chunked;
            response.trailers = body.trailers;
            response.close = body.close;
            response.close_delimited = body.close_delimited;
            if let Err(error) = prepare_upstream_response(&mut response, auto_gzip, client_version)
            {
                // Preparing the buffered body failed (e.g. corrupt gzip):
                // the upstream response cannot be delivered as success.
                log::warn!("http.DefaultTransport response error={error}");
                write_error(
                    writer,
                    client_version,
                    is_head,
                    StatusCode::BAD_GATEWAY,
                    "Bad Gateway",
                    true,
                )
                .await;
                self.base
                    .recorder
                    .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                return false;
            }
            normalize_proxy_response(&mut response, client_version);
            metadata.update_response(response);
            let decision = self.base.rewriter.rewrite_response(&mut metadata);
            if let Some(result) = self
                .finish_response_decision(
                    &decision,
                    writer,
                    &record,
                    ClientState {
                        keep_alive: keep_alive && !force_close,
                        ..client
                    },
                )
                .await
            {
                return result;
            }
            let keep_alive = keep_alive && !response_requires_close(&metadata);
            set_client_connection_header(&mut metadata, client_version, keep_alive);
            let response_bytes = {
                let Some(response) = metadata.response.as_ref() else {
                    return keep_alive;
                };
                serialize_response(response)
            };
            let _ = writer.write_all(&response_bytes).await;
            let _ = writer.flush().await;
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
            return keep_alive;
        }

        // Streaming response: hop-by-hop headers are stripped, then the head
        // and body are forwarded incrementally (SSE/long-poll reach the client
        // as bytes arrive).
        prepare_upstream_response_headers(&mut response);
        // `net/http`'s ResponseWriter suppresses body framing for 204/304
        // (and other bodyless statuses); the base server's `Response.Write`
        // compatible serializer keeps it, so normalize here in the proxy.
        if !response_body_allowed(response.status) {
            response_plan.framing = BodyFraming::None;
            response_plan.body_allowed = false;
            response_plan.trailers.clear();
            response.chunked = false;
            response.trailers.clear();
        }
        // An upstream `Connection: close` is hop-by-hop: it must not close the
        // client connection when the body is self-delimited (Content-Length or
        // chunked). Only a close-delimited body requires closing the client.
        if !response_plan.close_delimited {
            response.close = false;
            response_plan.close = false;
        }
        response.version = client_version;
        metadata.update_response(response);
        let decision = self.base.rewriter.rewrite_response(&mut metadata);
        if let Some(result) = self
            .finish_response_decision(
                &decision,
                writer,
                &record,
                ClientState {
                    keep_alive: keep_alive && !force_close,
                    ..client
                },
            )
            .await
        {
            return result;
        }
        let keep_alive = keep_alive && !response_requires_close(&metadata);
        set_client_connection_header(&mut metadata, client_version, keep_alive);
        let closes = response_plan.close_delimited;
        let response_bytes = {
            let Some(response) = metadata.response.as_ref() else {
                return keep_alive;
            };
            serialize_response_head(response, &response_plan)
        };
        if let Err(error) = writer.write_all(&response_bytes).await {
            log::debug!("write response head error={error}");
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
            return false;
        }
        let _ = writer.flush().await;
        let mut body = response_plan.stream(&mut dest_reader);
        loop {
            match body.next_chunk().await {
                Ok(Some(chunk)) => {
                    if let Err(error) = writer.write_all(&chunk).await {
                        log::debug!("write response body error={error}");
                        self.base
                            .recorder
                            .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                        return false;
                    }
                    let _ = writer.flush().await;
                }
                Ok(None) => break,
                Err(error) => {
                    log::warn!("read response body error={error}");
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return false;
                }
            }
        }
        self.base
            .recorder
            .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
        keep_alive && !closes
    }

    /// Writes an implicit empty 200 after a failure before the request body was
    /// consumed. The unread body is drained up to Go's
    /// `maxPostHandlerReadBytes`; the connection is kept only when that drain
    /// reached EOF, otherwise the response carries `Connection: close`.
    async fn finish_empty_ok(
        &self,
        writer: &mut OwnedWriteHalf,
        record: &ConnectionRecord,
        client: ClientState,
        unread: Option<UnreadRequestBody<'_>>,
    ) -> bool {
        let keep_alive = match unread {
            Some(unread) => settle_unread_body(unread, client.keep_alive).await,
            None => client.keep_alive,
        };
        write_empty_ok(writer, client.version, !keep_alive).await;
        self.base
            .recorder
            .remove_record(ua3f_core::statistics::RemoveRecord::Connection(
                record.clone(),
            ));
        keep_alive
    }

    /// Handles a terminal request rule decision. Returns `Some(keep_alive)`
    /// when the request was terminated (the response has been written) and the
    /// caller must stop processing it.
    async fn finish_request_decision(
        &self,
        decision: &ua3f_core::common::RewriteDecision,
        writer: &mut OwnedWriteHalf,
        record: &ConnectionRecord,
        client: ClientState,
        unread: Option<UnreadRequestBody<'_>>,
        redirect_bytes: &[u8],
    ) -> Option<bool> {
        if decision.redirect {
            let mut keep_alive = match unread {
                Some(unread) => settle_unread_body(unread, client.keep_alive).await,
                None => client.keep_alive,
            };
            // A relayed redirect response can itself be close-delimited or
            // explicitly close (`REDIRECT-HEADER`). Honour that on the client
            // side instead of reusing a connection the response closed.
            if redirect_bytes_have_connection_close(redirect_bytes) {
                keep_alive = false;
            }
            if redirect_bytes.is_empty() {
                write_empty_ok(writer, client.version, !keep_alive).await;
            } else {
                write_redirect_bytes(writer, redirect_bytes, client.version, !keep_alive).await;
            }
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(
                    record.clone(),
                ));
            return Some(keep_alive);
        }
        let action = decision.action.as_ref()?;
        let (status, message) = match action.action_type() {
            ActionType::Reject => (StatusCode::SERVICE_UNAVAILABLE, "request rejected by rule"),
            ActionType::Drop => (StatusCode::SERVICE_UNAVAILABLE, "request dropped by rule"),
            _ => return None,
        };
        let keep_alive = match unread {
            Some(unread) => settle_unread_body(unread, client.keep_alive).await,
            None => client.keep_alive,
        };
        write_error(
            writer,
            client.version,
            client.is_head,
            status,
            message,
            !keep_alive,
        )
        .await;
        self.base
            .recorder
            .remove_record(ua3f_core::statistics::RemoveRecord::Connection(
                record.clone(),
            ));
        Some(keep_alive)
    }

    /// Handles a terminal response rule decision (response already received,
    /// nothing written to the client yet).
    async fn finish_response_decision(
        &self,
        decision: &ua3f_core::common::RewriteDecision,
        writer: &mut OwnedWriteHalf,
        record: &ConnectionRecord,
        client: ClientState,
    ) -> Option<bool> {
        let action = decision.action.as_ref()?;
        let message = match action.action_type() {
            ActionType::Reject => "response rejected by rule",
            ActionType::Drop => "response dropped by rule",
            _ => return None,
        };
        write_error(
            writer,
            client.version,
            client.is_head,
            StatusCode::SERVICE_UNAVAILABLE,
            message,
            !client.keep_alive,
        )
        .await;
        self.base
            .recorder
            .remove_record(ua3f_core::statistics::RemoveRecord::Connection(
                record.clone(),
            ));
        Some(client.keep_alive)
    }

    async fn handle_tunneling(
        &self,
        request: HttpRequest,
        mut reader: ua3f_core::common::Http1Reader<OwnedReadHalf>,
        mut writer: OwnedWriteHalf,
        src_addr: &str,
        peer: Option<SocketAddr>,
        raw_fd: Option<RawFd>,
    ) {
        log_info_with_addr(src_addr, &request.host, "HTTP CONNECT request");
        let dest_addr = request.host.clone();
        let dest = match base::connect_async(dest_addr.clone(), self.so_mark).await {
            Ok(dest) => dest,
            Err(error) => {
                let _ = write_error(
                    &mut writer,
                    request.version,
                    false,
                    StatusCode::SERVICE_UNAVAILABLE,
                    &format!("{error}"),
                    true,
                )
                .await;
                return;
            }
        };
        if let Err(error) = writer
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
        {
            log::warn!("failed to write CONNECT response to client error={error}");
            return;
        }
        let _ = writer.flush().await;

        let buffered = reader.take_buffered();
        let read_half = reader.into_inner();
        let joined = tokio::io::join(read_half, writer);
        // Preserve Go's hijacked `*net.TCPConn` identity for SRC-IP rules and
        // sockmap offload (`l_remote`/`l_fd` in `serve_conn_link`).
        let client_stream: Box<dyn ConnStream> =
            Box::new(PrefixedJoin::new(buffered, joined, peer, raw_fd));
        let server_stream: Box<dyn ConnStream> = match TcpConn::new(dest) {
            Ok(conn) => Box::new(conn),
            Err(error) => {
                log::warn!("TcpConn error={error}");
                return;
            }
        };
        self.base
            .serve_conn_link(
                client_stream,
                server_stream,
                src_addr.to_string(),
                dest_addr,
                Protocol::Tcp,
            )
            .await;
    }
}

fn has_body_rules(rewriter: &Arc<dyn Rewriter>, direction: Direction) -> bool {
    rewriter.body_rules().iter().any(|rule| {
        let rule_direction = rule.action().direction();
        rule_direction == Direction::Dual || rule_direction == direction
    })
}

fn take_redirect_bytes(capture: &Arc<RedirectCapture>) -> Vec<u8> {
    std::mem::take(
        &mut *capture
            .bytes
            .lock()
            .unwrap_or_else(|error| error.into_inner()),
    )
}

/// Retries a terminal `REDIRECT-302`/`REDIRECT-307` action with a capture
/// `ConnLink`. The first pass through the rewriter has no client connection,
/// so those actions fail before writing their response.
fn capture_missing_redirect(
    decision: &mut ua3f_core::common::RewriteDecision,
    metadata: &mut Metadata,
    capture: &Arc<RedirectCapture>,
) -> Vec<u8> {
    let Some(action) = decision.action.as_ref().cloned() else {
        return Vec::new();
    };
    if decision.redirect
        || !matches!(
            action.action_type(),
            ActionType::Redirect302 | ActionType::Redirect307
        )
    {
        return Vec::new();
    }
    let mut link = ConnLink::new();
    link.l_writer = Some(capture.clone());
    let previous = metadata.conn_link.replace(Arc::new(link));
    let executed = action.execute(metadata);
    metadata.conn_link = previous;
    let bytes = take_redirect_bytes(capture);
    if matches!(executed, Ok(false)) && !bytes.is_empty() {
        decision.redirect = true;
    }
    bytes
}

/// Drains an unread request body up to Go's `maxPostHandlerReadBytes`.
/// Returns whether the connection can be reused (the body reached EOF).
async fn settle_unread_body(unread: UnreadRequestBody<'_>, keep_alive: bool) -> bool {
    if !keep_alive {
        return false;
    }
    // Go sets `closeAfterReply` for an `Expect: 100-continue` body that was
    // never fully consumed, even if the interim response was already sent.
    if unread.expect_unread && unread.plan.has_body() {
        return false;
    }
    if !unread.plan.has_body() {
        return true;
    }
    if matches!(unread.plan.framing, BodyFraming::CloseDelimited) {
        return false;
    }
    if let BodyFraming::ContentLength(length) = unread.plan.framing {
        if length > MAX_POST_HANDLER_READ_BYTES as u64 {
            return false;
        }
    }
    let mut body = unread.plan.stream(unread.reader);
    let mut drained = 0usize;
    loop {
        match body.next_chunk().await {
            Ok(Some(chunk)) => {
                drained = drained.saturating_add(chunk.len());
                if drained > MAX_POST_HANDLER_READ_BYTES {
                    return false;
                }
            }
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

/// Reads a final (non-1xx) response head, skipping interim responses.
async fn read_final_response_head<S: AsyncRead + Unpin>(
    reader: &mut ua3f_core::common::Http1Reader<S>,
    is_head: bool,
) -> Result<(HttpResponse, BodyPlan), Http1Error> {
    loop {
        let (response, plan) = read_response_head(reader, is_head).await?;
        if response.status.is_informational() && response.status != StatusCode::SWITCHING_PROTOCOLS
        {
            continue;
        }
        return Ok((response, plan));
    }
}

/// Outcome of writing request bytes while watching for an early response.
enum RequestWriteOutcome {
    Written,
    Early(HttpResponse, BodyPlan),
    Io(io::Error),
    Response(Http1Error),
}

/// Writes `bytes` with `AsyncWriteExt::write`, tracking the written offset so a
/// dropped `write` future can never repeat an already accepted prefix. A final
/// response may arrive at any point; informational responses are ignored while
/// the same write continues.
async fn write_part_racing_response<W, R>(
    writer: &mut W,
    reader: &mut ua3f_core::common::Http1Reader<R>,
    is_head: bool,
    bytes: &[u8],
) -> RequestWriteOutcome
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut written = 0;
    while written < bytes.len() {
        tokio::select! {
            biased;
            result = writer.write(&bytes[written..]) => {
                match result {
                    Ok(0) => {
                        return RequestWriteOutcome::Io(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write request bytes",
                        ));
                    }
                    Ok(count) => written += count,
                    Err(error) => return RequestWriteOutcome::Io(error),
                }
            }
            response = read_response_head(reader, is_head) => {
                match response {
                    Ok((response, _))
                        if response.status.is_informational()
                            && response.status != StatusCode::SWITCHING_PROTOCOLS =>
                    {
                        continue;
                    }
                    Ok((response, plan)) => {
                        return RequestWriteOutcome::Early(response, plan);
                    }
                    Err(error) => return RequestWriteOutcome::Response(error),
                }
            }
        }
    }
    RequestWriteOutcome::Written
}

/// Normalizes a buffered proxy response for the client's HTTP version.
fn normalize_proxy_response(response: &mut HttpResponse, client_version: Version) {
    response.version = client_version;
    // `net/http`'s ResponseWriter never frames a body for 204/304 (and other
    // bodyless statuses), even when the upstream advertised chunked framing.
    if !response_body_allowed(response.status) {
        response.chunked = false;
        response.trailers.clear();
    }
    // HTTP/1.0 clients cannot decode chunked framing. Buffered bodies have a
    // known length, so serialize them with `Content-Length`.
    if client_version == Version::HTTP_10 {
        response.chunked = false;
        response.trailers.clear();
    }
    // Upstream `Connection: close` is hop-by-hop and only matters for a body
    // that is delimited by connection close.
    if !response.close_delimited {
        response.close = false;
    }
}

fn response_requires_close(metadata: &Metadata) -> bool {
    metadata
        .response
        .as_ref()
        .map(|response| response.close || response.close_delimited)
        .unwrap_or(false)
}

/// Sets the proxy-level `Connection` header for the final response. Go's
/// ResponseWriter confirms HTTP/1.0 keep-alive with `Connection: keep-alive`.
fn set_client_connection_header(
    metadata: &mut Metadata,
    client_version: Version,
    keep_alive: bool,
) {
    if let Some(response) = metadata.response.as_mut() {
        if !keep_alive {
            response.headers.insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
        } else if client_version == Version::HTTP_10 {
            response.headers.insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("keep-alive"),
            );
        }
    }
}

async fn write_redirect_bytes(
    writer: &mut OwnedWriteHalf,
    bytes: &[u8],
    version: Version,
    close: bool,
) {
    let bytes = redirect_bytes_for_client(bytes, version, close);
    let _ = writer.write_all(&bytes).await;
    let _ = writer.flush().await;
}

fn redirect_bytes_for_client(bytes: &[u8], version: Version, close: bool) -> Vec<u8> {
    let Some(head_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
        return bytes.to_vec();
    };
    let mut head = bytes[..head_end].to_vec();
    if version == Version::HTTP_10 && head.starts_with(b"HTTP/1.1 ") {
        head[..8].copy_from_slice(b"HTTP/1.0 ");
    }
    if close && !redirect_head_has_connection_close(&head) {
        head.extend_from_slice(b"\r\nConnection: close");
    }
    head.extend_from_slice(b"\r\n\r\n");
    head.extend_from_slice(&bytes[head_end + 4..]);
    head
}

fn redirect_head_has_connection_close(head: &[u8]) -> bool {
    head.split(|&byte| byte == b'\n').any(|line| {
        let line = String::from_utf8_lossy(line);
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("close"))
    })
}

fn redirect_bytes_have_connection_close(bytes: &[u8]) -> bool {
    let head_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(bytes.len());
    redirect_head_has_connection_close(&bytes[..head_end])
}

fn remove_expect(metadata: &mut Metadata) {
    if let Some(request) = metadata.request.as_mut() {
        request.headers.remove(http::header::EXPECT);
    }
}

/// Reads a buffered request body into the metadata's request (used when a body
/// rule must inspect or replace it).
async fn read_buffered_request_body(
    reader: &mut ua3f_core::common::Http1Reader<OwnedReadHalf>,
    metadata: &mut Metadata,
    plan: BodyPlan,
) -> Result<(), Http1Error> {
    let Some(mut request) = metadata.request.take() else {
        return Ok(());
    };
    let body = plan.read_buffered(reader).await?;
    request.body = body.body;
    request.chunked = body.chunked;
    request.trailers = body.trailers;
    request.close = body.close;
    metadata.update_request(request);
    Ok(())
}

/// Head-only preflight used before answering `Expect: 100-continue`.
fn preflight_request_rewrite(
    rewriter: &Arc<dyn Rewriter>,
    metadata: &Metadata,
) -> ua3f_core::common::RewriteDecision {
    let Some(request) = metadata.request.as_ref() else {
        return ua3f_core::common::RewriteDecision::default();
    };
    let mut temporary = Metadata::new();
    temporary.conn_link = metadata.conn_link.clone();
    temporary.update_request(request.clone());
    rewriter.rewrite_request(&mut temporary)
}

fn response_is_gzip(response: &HttpResponse) -> bool {
    response
        .headers
        .get(http::header::CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().eq_ignore_ascii_case("gzip"))
        .unwrap_or(false)
}

/// Removes RFC 7230 hop-by-hop headers, including every header named by a
/// `Connection` token. Go's `Transport` does not actually strip this whole
/// list (e.g. `TE`, `Trailer` and `Proxy-Authorization` reach the origin), so
/// this is a deliberate RFC-correct deviation documented in `DECISIONS.md`.
fn remove_hop_by_hop_headers(headers: &mut http::HeaderMap) {
    let mut connection_tokens = Vec::new();
    for value in headers.get_all(http::header::CONNECTION) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if let Ok(name) = http::header::HeaderName::from_bytes(token.as_bytes()) {
                connection_tokens.push(name);
            }
        }
    }
    for name in connection_tokens {
        headers.remove(name);
    }
    headers.remove(http::header::CONNECTION);
    headers.remove(http::header::HeaderName::from_static("proxy-connection"));
    headers.remove(http::header::HeaderName::from_static("keep-alive"));
    // RFC 2616 hop-by-hop list. Go's Transport leaves several of these in
    // place; stripping them here is the deliberate RFC-correct behavior.
    headers.remove(http::header::PROXY_AUTHENTICATE);
    headers.remove(http::header::PROXY_AUTHORIZATION);
    headers.remove(http::header::TE);
    headers.remove(http::header::TRAILER);
    headers.remove(http::header::TRANSFER_ENCODING);
    // The buffered plain path cannot relay a successful upgrade.
    headers.remove(http::header::UPGRADE);
}

fn header_value_is_empty(request: &HttpRequest, name: http::header::HeaderName) -> bool {
    request
        .headers
        .get(name)
        .map(|value| value.as_bytes().is_empty())
        .unwrap_or(true)
}

/// Applies `http.DefaultTransport`'s request-side processing and returns
/// whether the transport added `Accept-Encoding: gzip` (so a gzip response must
/// be decoded). `disableCompression` is not configurable in the Rust port.
fn prepare_upstream_request(request: &mut HttpRequest) -> bool {
    remove_hop_by_hop_headers(&mut request.headers);
    // Go: no auto-gzip for HEAD or Range requests, or when the caller already
    // chose an Accept-Encoding (an empty value counts as unset).
    let auto_gzip = request.method != Method::HEAD
        && header_value_is_empty(request, http::header::ACCEPT_ENCODING)
        && header_value_is_empty(request, http::header::RANGE);
    if auto_gzip {
        request.headers.insert(
            http::header::ACCEPT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
    }
    auto_gzip
}

/// Applies the response-side half of `http.DefaultTransport` before the
/// rewriter sees the response: strip hop-by-hop headers and, when the transport
/// requested gzip itself, decode the body and drop its framing headers.
fn prepare_upstream_response_headers(response: &mut HttpResponse) {
    remove_hop_by_hop_headers(&mut response.headers);
    // Go's proxy handler copies only `resp.Header`; trailers stay in
    // `resp.Trailer` and are never forwarded.
    response.trailers.clear();
}

fn prepare_upstream_response(
    response: &mut HttpResponse,
    auto_gzip: bool,
    client_version: Version,
) -> io::Result<()> {
    prepare_upstream_response_headers(response);
    if !auto_gzip {
        return Ok(());
    }
    let gzip = response_is_gzip(response);
    if !gzip {
        return Ok(());
    }
    let Some(body) = response.body.as_deref() else {
        return Ok(());
    };
    let decoded = decode_body(body, "gzip")?;
    response.body = Some(decoded);
    response.headers.remove(http::header::CONTENT_ENCODING);
    response.headers.remove(http::header::CONTENT_LENGTH);
    if client_version == Version::HTTP_10 {
        // Chunked framing is not valid on HTTP/1.0; the buffered decoded body
        // is sent with a `Content-Length` instead.
        response.chunked = false;
        response.close_delimited = false;
    } else {
        response.chunked = true;
        response.close_delimited = false;
    }
    Ok(())
}

fn request_wants_close(request: &HttpRequest) -> bool {
    if request.close {
        return true;
    }
    if request.version == Version::HTTP_10 {
        return !header_has_token(request, http::header::CONNECTION, "keep-alive");
    }
    header_has_token(request, http::header::CONNECTION, "close")
}

fn header_has_token(request: &HttpRequest, name: http::header::HeaderName, token: &str) -> bool {
    request
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
        .unwrap_or(false)
}

/// An absolute-form `http://`/`https://` proxy target (`req.URL` in Go).
struct ProxyTarget {
    /// `host:port` for the upstream dial (bracketed IPv6 host).
    dest: String,
    /// `Request.Host` / `Host` header value (userinfo removed).
    host_header: String,
    /// TLS server name (IPv6 brackets removed).
    tls_host: String,
    https: bool,
}

/// Parses the request target the way `http.DefaultTransport.RoundTrip` does:
/// only absolute-form `http`/`https` URLs with an authority are proxied.
fn proxy_target(request: &HttpRequest) -> Option<ProxyTarget> {
    let scheme = request.uri.scheme_str()?;
    let https = match scheme {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    let authority = request.uri.authority()?;
    // `Authority::host()` strips any `user:pass@` userinfo and keeps IPv6
    // brackets; `port_u16()` is the explicit port (or `None`).
    let host = authority.host();
    if host.is_empty() {
        return None;
    }
    let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
    let host_header = match authority.port_u16() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let tls_host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    Some(ProxyTarget {
        dest: format!("{host}:{port}"),
        host_header,
        tls_host,
        https,
    })
}

/// Go's `http1ServerSupportsRequest`: HTTP/1.x, plus the `PRI * HTTP/2.0`
/// upgrade probe so handlers can take over HTTP/2.
fn http1_server_supports_request(request: &HttpRequest) -> bool {
    if request.version == Version::HTTP_10 || request.version == Version::HTTP_11 {
        return true;
    }
    request.version == Version::HTTP_2
        && request.method.as_str() == "PRI"
        && request.uri.path() == "*"
}

/// Writes the `net/http.Server` response for a request parse error: 400 for
/// malformed messages, 431 for an exceeded head limit, 501 for an unsupported
/// transfer coding. Clean EOF/IO errors get no response, like
/// `isCommonNetReadError` in Go. The connection is always closed afterwards.
async fn write_read_error(
    writer: &mut OwnedWriteHalf,
    error: &Http1Error,
    version: Version,
    is_head: bool,
) {
    let status = match error {
        Http1Error::HeadersTooLarge(_) => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        Http1Error::UnsupportedTransferEncoding(_) => StatusCode::NOT_IMPLEMENTED,
        Http1Error::Parse(_) | Http1Error::InvalidChunked(_) | Http1Error::BodyTooLarge => {
            StatusCode::BAD_REQUEST
        }
        // Go does not answer a client that closed mid-message.
        Http1Error::Eof | Http1Error::Io(_) => return,
    };
    let reason = status.canonical_reason().unwrap_or("Bad Request");
    write_error(writer, version, is_head, status, reason, true).await;
}

fn response_version_str(version: Version) -> &'static str {
    if version == Version::HTTP_10 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    }
}

async fn write_empty_ok(writer: &mut OwnedWriteHalf, version: Version, close: bool) {
    let connection = if close {
        "Connection: close\r\n"
    } else if version == Version::HTTP_10 {
        "Connection: keep-alive\r\n"
    } else {
        ""
    };
    let response = format!(
        "{} 200 OK\r\nContent-Length: 0\r\n{connection}\r\n",
        response_version_str(version),
    );
    let _ = writer.write_all(response.as_bytes()).await;
    let _ = writer.flush().await;
}

/// Writes an `http.Error`-compatible response: `text/plain; charset=utf-8`,
/// `X-Content-Type-Options: nosniff`, the canonical reason phrase in the status
/// line, and `message + "\n"` as the body.
async fn write_error(
    writer: &mut OwnedWriteHalf,
    version: Version,
    is_head: bool,
    status: StatusCode,
    message: &str,
    close: bool,
) {
    let body = format!("{message}\n");
    let mut response = format!(
        "{} {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n",
        response_version_str(version),
        status.as_u16(),
        status.canonical_reason().unwrap_or(""),
        body.len(),
    );
    if close {
        response.push_str("Connection: close\r\n");
    } else if version == Version::HTTP_10 {
        response.push_str("Connection: keep-alive\r\n");
    }
    response.push_str("\r\n");
    if !is_head {
        response.push_str(&body);
    }
    let _ = writer.write_all(response.as_bytes()).await;
    let _ = writer.flush().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_dials_with_no_socket_mark() {
        // `handle_http` passes this to `base::connect_async`; only CONNECT
        // uses the configured `SO_MARK`.
        assert_eq!(PLAIN_HTTP_SO_MARK, 0);
    }

    #[tokio::test]
    async fn prefixed_join_exposes_the_client_peer_and_fd() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let addr = listener.local_addr().expect("addr");
        let connector =
            tokio::spawn(async move { TcpStream::connect(addr).await.expect("client") });
        let (stream, _) = listener.accept().await.expect("accept");
        let client = connector.await.expect("join");

        let peer = stream.peer_addr().expect("peer");
        let fd = stream.as_raw_fd();
        let (read_half, write_half) = stream.into_split();
        let joined = tokio::io::join(read_half, write_half);
        let stream = PrefixedJoin::new(b"prefix".to_vec(), joined, Some(peer), Some(fd));
        assert_eq!(ConnStream::peer_addr(&stream), Some(peer));
        assert_eq!(ConnStream::raw_fd(&stream), Some(fd));
        drop(client);
    }
}
