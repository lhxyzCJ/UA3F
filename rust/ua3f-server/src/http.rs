//! `internal/server/http`: the HTTP proxy server mode.
//!
//! Go runs a `net/http.Server` whose handler either forwards a request through
//! `http.DefaultTransport` (plain HTTP proxying) or hijacks the connection for
//! `CONNECT` and hands both sides to the shared connection loop. The Rust port
//! accepts TCP connections itself, parses requests with
//! [`ua3f_core::common::http1`], forwards them over a `SO_MARK`ed connection and
//! feeds `CONNECT` links into [`BaseServer::serve_conn_link`].

use std::io;
use std::net::TcpListener;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{Method, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, Join, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use ua3f_core::common::http1::{
    read_request_with_continue, serialize_request, serialize_response,
};
use ua3f_core::common::{
    read_response, ConnLink, ConnStream, HttpRequest, Metadata, Rewriter, Server, ServerError,
    TcpConn,
};
use ua3f_core::config::Config;
use ua3f_core::log::log_info_with_addr;
use ua3f_core::sniff::Protocol;
use ua3f_core::statistics::{ConnectionRecord, PassThroughRecord, Record, Recorder};
use ua3f_core::common::ActionType;
use ua3f_mitm::mitm::MiddleMan;
use ua3f_rewrite::rewrite::new_rewriter;

use crate::base::{self, BaseServer};

/// `base.SO_MARK` (the socket mark the Go server uses for its own dials).
pub const SO_MARK: i32 = 0xc9;

/// A [`ConnStream`] replaying already-read bytes before `inner`.
pub struct PrefixedJoin {
    prefix: Vec<u8>,
    offset: usize,
    inner: Join<OwnedReadHalf, OwnedWriteHalf>,
}

impl PrefixedJoin {
    fn new(prefix: Vec<u8>, inner: Join<OwnedReadHalf, OwnedWriteHalf>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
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

impl ConnStream for PrefixedJoin {}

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
            so_mark: SO_MARK,
        }
    }

    fn bind(&mut self) -> Result<TcpListener, ServerError> {
        let addr = format!("{}:{}", self.base.cfg.bind_address, self.base.cfg.port);
        let listener = TcpListener::bind(&addr)
            .map_err(|error| ServerError::Message(format!("lc.Listen: {error}")))?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    fn start_with_listener(&mut self, listener: TcpListener) -> Result<(), ServerError> {
        let (connections_tx, connections_rx) = watch::channel(false);
        let inner = Arc::new(HttpServerInner {
            base: BaseServer::new(
                self.base.cfg.clone(),
                self.base.rewriter.clone(),
                self.base.recorder.clone(),
                self.base.middle_man.clone(),
            ),
            so_mark: self.so_mark,
            shutdown: connections_rx,
        });
        self.connections = Some(connections_tx);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        self.listener = Some(listener.try_clone()?);
        self.shutdown = Some(shutdown_tx);
        self.task = Some(tokio::spawn(async move {
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    log::error!("server.Serve error={error}");
                    return;
                }
            };
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let inner = inner.clone();
                                tokio::spawn(async move {
                                    inner.handle_connection(stream).await;
                                });
                            }
                            Err(error) => {
                                log::error!("s.listener.Accept error={error}");
                                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            }
                        }
                    }
                }
            }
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
            task.abort();
        }
        self.listener = None;
        Ok(())
    }

    fn restart(&mut self, cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
        // Go `Restart` hands the bound listener to the replacement, then
        // closes the old server and starts the new one.
        let inherited_listener = self.listener.take();
        self.close()?;
        let rewriter = new_rewriter(cfg, Some(self.base.recorder.clone()))
            .map_err(|error| ServerError::Message(format!("rewrite.New: {error}")))?;
        let middle_man = MiddleMan::new(cfg)
            .map_err(|error| ServerError::Message(format!("mitm.NewMiddleMan: {error}")))?
            .map(Arc::new);
        let mut server = HttpServer::new(
            Arc::new(cfg.clone()),
            rewriter,
            self.base.recorder.clone(),
            middle_man,
        );
        server.listener = inherited_listener;
        server.start()?;
        Ok(Box::new(server))
    }

    fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
        Some(self.base.rewriter.clone())
    }
}

impl HttpServerInner {
    async fn handle_connection(&self, stream: TcpStream) {
        let mut shutdown = self.shutdown.clone();
        let peer = stream.peer_addr().ok();
        let src_addr = peer.map(|peer| peer.to_string()).unwrap_or_default();
        let (read_half, write_half) = stream.into_split();
        let mut reader = Some(ua3f_core::common::Http1Reader::new(read_half));
        let mut writer = Some(write_half);

        loop {
            if reader.is_none() {
                break;
            }
            let current_reader = reader.as_mut().expect("reader");
            let request = tokio::select! {
                changed = shutdown.changed() => {
                    let _ = changed;
                    break;
                }
                request = read_request_with_continue(current_reader, writer.as_mut().expect("writer")) => request,
            };
            let request = match request {
                Ok(Some(request)) => request,
                Ok(None) => break,
                Err(error) => {
                    log::debug!("http.ReadRequest error={error}");
                    break;
                }
            };
            if request.method == Method::CONNECT {
                let reader = reader.take().expect("reader");
                let writer = writer.take().expect("writer");
                self.handle_tunneling(request, reader, writer, &src_addr).await;
                break;
            }
            let keep_alive = self
                .handle_http(
                    request,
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
        _reader: &mut ua3f_core::common::Http1Reader<OwnedReadHalf>,
        writer: &mut OwnedWriteHalf,
        peer_addr: &str,
    ) -> bool {
        let keep_alive = !request_wants_close(&request);
        let mut metadata = Metadata::new();
        let is_head = request.method == http::Method::HEAD;
        // `net/http` fills `Request.RemoteAddr` before calling the handler;
        // SRC-IP rules and the connection record depend on it.
        request.remote_addr = peer_addr.to_string();
        metadata.update_request(request);
        let record = ConnectionRecord::new(
            Protocol::Http,
            metadata.src_addr(),
            metadata.dest_addr(),
        );
        self.base.recorder.add_record(Record::Connection(record.clone()));
        log_info_with_addr(
            &metadata.src_addr(),
            &metadata.dest_addr(),
            "HTTP proxy request",
        );

        let decision = self.base.rewriter.rewrite_request(&mut metadata);
        if let Some(action) = decision.action.as_ref() {
            match action.action_type() {
                ActionType::Reject => {
                    write_error(writer, StatusCode::SERVICE_UNAVAILABLE, "request rejected by rule").await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return keep_alive;
                }
                ActionType::Drop => {
                    write_error(writer, StatusCode::SERVICE_UNAVAILABLE, "request dropped by rule").await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return keep_alive;
                }
                _ => {}
            }
        }
        if decision.redirect {
            write_empty_ok(writer).await;
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
            return keep_alive;
        }
        if decision.need_cache {
            self.base.cache.insert(metadata.dest_addr(), ());
        }
        self.base.recorder.add_record(Record::PassThrough(PassThroughRecord::new(
            metadata.src_addr(),
            metadata.dest_addr(),
            metadata.user_agent(),
        )));

        let Some(dest_addr) = connect_addr(&metadata) else {
            // Go's handler returns without writing; net/http then emits an
            // implicit empty 200.
            write_empty_ok(writer).await;
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
            return keep_alive;
        };

        let mut dest = match base::connect_async(dest_addr.clone(), self.so_mark).await {
            Ok(dest) => dest,
            Err(error) => {
                log::warn!("base.Connect error={error} dest={dest_addr}");
                write_empty_ok(writer).await;
                self.base
                    .recorder
                    .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                return keep_alive;
            }
        };

        let request_bytes = {
            let Some(request) = metadata.request.as_ref() else {
                return keep_alive;
            };
            serialize_request(request)
        };
        if let Err(error) = dest.write_all(&request_bytes).await {
            log::warn!("write request error={error}");
            write_empty_ok(writer).await;
            self.base
                .recorder
                .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
            return keep_alive;
        }
        let _ = dest.flush().await;

        let mut dest_reader = ua3f_core::common::Http1Reader::new(dest);
        let mut response = match read_response(&mut dest_reader, is_head).await {
            Ok(response) => response,
            Err(error) => {
                log::warn!("http.ReadResponse error={error}");
                write_empty_ok(writer).await;
                self.base
                    .recorder
                    .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                return keep_alive;
            }
        };
        // Skip interim 1xx responses (the proxy already answered 100-continue
        // itself); 101 Switching Protocols is passed through.
        while response.status.is_informational()
            && response.status != StatusCode::SWITCHING_PROTOCOLS
        {
            response = match read_response(&mut dest_reader, is_head).await {
                Ok(response) => response,
                Err(error) => {
                    log::warn!("http.ReadResponse interim error={error}");
                    write_empty_ok(writer).await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return keep_alive;
                }
            };
        }
        metadata.update_response(response);
        let decision = self.base.rewriter.rewrite_response(&mut metadata);
        if let Some(action) = decision.action.as_ref() {
            match action.action_type() {
                ActionType::Reject => {
                    write_error(writer, StatusCode::SERVICE_UNAVAILABLE, "response rejected by rule").await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return keep_alive;
                }
                ActionType::Drop => {
                    write_error(writer, StatusCode::SERVICE_UNAVAILABLE, "response dropped by rule").await;
                    self.base
                        .recorder
                        .remove_record(ua3f_core::statistics::RemoveRecord::Connection(record));
                    return keep_alive;
                }
                _ => {}
            }
        }
        let keep_alive = keep_alive && !response_wants_close(&metadata);
        if !keep_alive {
            if let Some(response) = metadata.response.as_mut() {
                response
                    .headers
                    .insert(http::header::CONNECTION, http::HeaderValue::from_static("close"));
            }
        }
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
        keep_alive
    }

    async fn handle_tunneling(
        &self,
        request: HttpRequest,
        mut reader: ua3f_core::common::Http1Reader<OwnedReadHalf>,
        mut writer: OwnedWriteHalf,
        src_addr: &str,
    ) {
        log_info_with_addr(src_addr, &request.host, "HTTP CONNECT request");
        let dest_addr = request.host.clone();
        let dest = match base::connect_async(dest_addr.clone(), self.so_mark).await {
            Ok(dest) => dest,
            Err(error) => {
                let _ = write_error(&mut writer, StatusCode::SERVICE_UNAVAILABLE, &format!("{error}")).await;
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
        let client_stream: Box<dyn ConnStream> = Box::new(PrefixedJoin::new(buffered, joined));
        let server_stream: Box<dyn ConnStream> = match TcpConn::new(dest) {
            Ok(conn) => Box::new(conn),
            Err(error) => {
                log::warn!("TcpConn error={error}");
                return;
            }
        };
        let link = {
            let mut link = ConnLink::with_sniff();
            link.l_addr = src_addr.to_string();
            link.r_addr = dest_addr.clone();
            link.set_protocol(Protocol::Tcp);
            link
        };
        // `serve_conn_link` builds its own link state from the streams; the
        // Go code passes a pre-filled ConnLink. Keep the same public shape by
        // going through the base helper.
        let _ = link;
        self.base
            .serve_conn_link(client_stream, server_stream, src_addr.to_string(), dest_addr, Protocol::Tcp)
            .await;
    }
}

fn request_wants_close(request: &HttpRequest) -> bool {
    if request.version == Version::HTTP_10 {
        return !header_has_token(request, http::header::CONNECTION, "keep-alive");
    }
    header_has_token(request, http::header::CONNECTION, "close")
}

/// Whether the upstream response requires the client connection to close.
fn response_wants_close(metadata: &Metadata) -> bool {
    let Some(response) = metadata.response.as_ref() else {
        return false;
    };
    let connection_close = response
        .headers
        .get(http::header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("close"))
        })
        .unwrap_or(false);
    if connection_close {
        return true;
    }
    if response.version == Version::HTTP_10 {
        let keep_alive = response
            .headers
            .get(http::header::CONNECTION)
            .and_then(|value| value.to_str().ok())
            .map(|value| {
                value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("keep-alive"))
            })
            .unwrap_or(false);
        return !keep_alive;
    }
    false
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

fn connect_addr(metadata: &Metadata) -> Option<String> {
    let request = metadata.request.as_ref()?;
    // Go's `http.DefaultTransport` routes by the request-target authority
    // (`req.URL.Host` for absolute-form); the Host header only supplies the
    // Host header. Fall back to the Host header for origin-form requests.
    let target = request
        .uri
        .authority()
        .map(|authority| authority.as_str().to_string())
        .filter(|authority| !authority.is_empty());
    let dest = target.unwrap_or_else(|| metadata.dest_addr());
    if dest.is_empty() {
        return None;
    }
    if has_port(&dest) {
        return Some(dest);
    }
    let scheme = request.uri.scheme_str().unwrap_or("http");
    if scheme == "https" {
        return None;
    }
    Some(format!("{dest}:80"))
}

fn has_port(addr: &str) -> bool {
    if addr.starts_with('[') {
        return addr.contains("]:");
    }
    addr.rfind(':').is_some_and(|index| addr[index + 1..].chars().all(|c| c.is_ascii_digit()))
}

async fn write_empty_ok(writer: &mut OwnedWriteHalf) {
    let _ = writer
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await;
    let _ = writer.flush().await;
}

async fn write_error(writer: &mut OwnedWriteHalf, status: StatusCode, message: &str) {
    let body = format!("{message}\n");
    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        status.as_u16(),
        status.canonical_reason().unwrap_or(""),
        body.len(),
        body
    );
    let _ = writer.write_all(response.as_bytes()).await;
    let _ = writer.flush().await;
}
