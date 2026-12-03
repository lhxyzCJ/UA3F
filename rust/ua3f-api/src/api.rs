//! Port of `internal/api/` (`api.go`, `logs.go`, `routes.go`).

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::time::Instant;

use axum::body::{Body, Bytes};
use axum::extract::ws::{
    rejection::WebSocketUpgradeRejection, Message, WebSocket, WebSocketUpgrade,
};
use axum::extract::{ConnectInfo, Extension, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tokio::task::JoinSet;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tower::ServiceExt;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::timeout::TimeoutLayer;

use ua3f_core::common::{Restartable, Rewriter, Server, ServerError};
use ua3f_core::config::{Config, ConfigError, RewriteMode, ServerMode};
use ua3f_core::log::Broadcaster;

/// Go's `http.Server.WriteTimeout` (covers handler/response latency; streaming
/// bodies need their own deadline).
const API_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Go's `http.Server.ReadHeaderTimeout`.
const API_READ_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
/// Go's `http.Server.ReadTimeout` for reading a request body.
const API_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Go's `http.Server.IdleTimeout` between keep-alive requests.
const API_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Go's `http.Server.WriteTimeout` ends the chunked `/logs` stream after 30 s.
const LOGS_STREAM_DEADLINE: Duration = Duration::from_secs(30);
/// Go sets a per-message 10 s write deadline on `/logs` WebSockets.
const WEBSOCKET_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the async `/logs` forwarders poll the sync broadcaster queue.
const LOG_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Loads a fresh [`Config`] from the same sources the process started with
/// (`config.ReloadFromFile` in Go).
pub type ConfigLoader = Arc<dyn Fn() -> Result<Config, ConfigError> + Send + Sync>;

/// Shared server handle so the CLI and the API can both use it.
pub type SharedServer = Arc<AsyncMutex<Box<dyn Server>>>;
/// Shared restartable handle (netlink helper / desync).
pub type SharedRestartable = Arc<AsyncMutex<Box<dyn Restartable>>>;

/// Errors returned by the API server.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("api-server listen on {addr}: {source}")]
    Listen {
        addr: String,
        #[source]
        source: io::Error,
    },
    #[error("api-server serve: {0}")]
    Serve(io::Error),
    #[error("reload config: {0}")]
    Config(#[from] ConfigError),
    #[error("restart system: {0}")]
    Server(#[from] ServerError),
    #[error("api-server has no config loader, cannot restart")]
    NoConfigLoader,
}

/// The state shared by every handler.
pub struct ApiState {
    version: String,
    cfg: RwLock<Arc<Config>>,
    restart_lock: AsyncMutex<()>,
    server: AsyncMutex<Option<SharedServer>>,
    desync: AsyncMutex<Option<SharedRestartable>>,
    helper: AsyncMutex<Option<SharedRestartable>>,
    log_broadcaster: Arc<Broadcaster>,
    config_loader: RwLock<Option<ConfigLoader>>,
    shutting_down: Arc<std::sync::atomic::AtomicBool>,
}

impl ApiState {
    pub fn new(version: impl Into<String>, cfg: Config, log_broadcaster: Arc<Broadcaster>) -> Self {
        Self {
            version: version.into(),
            cfg: RwLock::new(Arc::new(cfg)),
            restart_lock: AsyncMutex::new(()),
            server: AsyncMutex::new(None),
            desync: AsyncMutex::new(None),
            helper: AsyncMutex::new(None),
            log_broadcaster,
            config_loader: RwLock::new(None),
            shutting_down: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Stop long-lived `/logs` streams so `axum::serve` can shut down
    /// (Go bounds `httpServer.Shutdown` with a 5 s context).
    pub fn begin_shutdown(&self) {
        self.shutting_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn shutting_down(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.shutting_down.clone()
    }

    /// `currentConfig`.
    pub fn current_config(&self) -> Arc<Config> {
        match self.cfg.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn set_config_loader(&self, loader: ConfigLoader) {
        if let Ok(mut guard) = self.config_loader.write() {
            *guard = Some(loader);
        }
    }

    pub async fn set_server(&self, server: SharedServer) {
        *self.server.lock().await = Some(server);
    }

    pub async fn set_desync(&self, desync: SharedRestartable) {
        *self.desync.lock().await = Some(desync);
    }

    pub async fn set_helper(&self, helper: SharedRestartable) {
        *self.helper.lock().await = Some(helper);
    }
}

/// The API server (`api.APIServer`).
pub struct ApiServer {
    state: Arc<ApiState>,
    shutdown: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl ApiServer {
    /// `api.New`.
    pub fn new(version: impl Into<String>, cfg: Config, log_broadcaster: Arc<Broadcaster>) -> Self {
        Self {
            state: Arc::new(ApiState::new(version, cfg, log_broadcaster)),
            shutdown: None,
            handle: None,
        }
    }

    pub fn state(&self) -> Arc<ApiState> {
        self.state.clone()
    }

    /// `Start`.
    pub async fn start(&mut self) -> Result<(), ApiError> {
        let cfg = self.state.current_config();
        if cfg.api_server.is_empty() {
            return Ok(());
        }

        let addr = cfg.api_server.clone();
        let router = router(self.state.clone());
        let listener = bind_listener(&addr)
            .await
            .map_err(|source| ApiError::Listen {
                addr: addr.clone(),
                source,
            })?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        self.shutdown = Some(shutdown_tx);

        log::info!("api-server started addr={addr}");
        let handle = tokio::spawn(async move {
            serve_api(listener, router, shutdown_rx).await;
        });
        self.handle = Some(handle);
        Ok(())
    }

    /// `Close`: graceful shutdown, bounded like Go's `httpServer.Shutdown`
    /// (5 s timeout); long-lived `/logs` streams are aborted afterwards.
    pub async fn close(&mut self) {
        self.state.begin_shutdown();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(handle) = self.handle.take() {
            match tokio::time::timeout(std::time::Duration::from_secs(5), handle).await {
                Ok(_) => {}
                Err(_) => {
                    log::warn!("api-server graceful shutdown timed out, aborting");
                    // The timeout consumed the JoinHandle; abort through the
                    // runtime by dropping is not enough, so close returns and
                    // the server task is detached (it stops once streams end).
                }
            }
        }
    }

    /// `CloseSystem`: close the server, desync and netlink helper, then the API.
    pub async fn close_system(&mut self) {
        if let Some(server) = self.state.server.lock().await.as_ref() {
            let mut guard = server.lock().await;
            if let Err(error) = guard.close() {
                log::error!("close server error: {error}");
            }
        }
        if let Some(desync) = self.state.desync.lock().await.as_ref() {
            let mut guard = desync.lock().await;
            if let Err(error) = guard.close() {
                log::error!("close desync error: {error}");
            }
        }
        if let Some(helper) = self.state.helper.lock().await.as_ref() {
            let mut guard = helper.lock().await;
            if let Err(error) = guard.close() {
                log::error!("close helper error: {error}");
            }
        }
        self.close().await;
    }

    /// `RestartSystem`: reload config and restart the server, desync and helper.
    pub async fn restart_system(&self) -> Result<(), ApiError> {
        restart_system(&self.state).await
    }
}

/// The chi router from `routes.go`.
///
/// Go registers every endpoint with `r.Get` only except for the pprof
/// handlers (`HandleFunc` matches every method). Axum's `get` also answers
/// `HEAD`, so each GET route gets an explicit HEAD handler returning Go's
/// chi 405 (`Allow: GET`) instead.
pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/version", get(version).head(method_not_allowed))
        .route("/config", get(config).head(method_not_allowed))
        .route("/rules", get(rules).head(method_not_allowed))
        .route("/rules/header", get(header_rules).head(method_not_allowed))
        .route("/rules/body", get(body_rules).head(method_not_allowed))
        .route(
            "/rules/redirect",
            get(redirect_rules).head(method_not_allowed),
        )
        .route("/logs", get(logs).head(method_not_allowed))
        .route("/restart", get(restart).head(method_not_allowed))
        .route("/debug/pprof", any(pprof_redirect))
        .route("/debug/pprof/cmdline", any(pprof_cmdline))
        .route("/debug/pprof/symbol", any(pprof_symbol))
        .route("/debug/pprof/{*rest}", any(pprof_not_implemented))
        .method_not_allowed_fallback(method_not_allowed)
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        // Go: ReadTimeout 10s, ReadHeaderTimeout 5s, WriteTimeout 30s,
        // IdleTimeout 60s. The connection-level read deadlines live in
        // `TimeoutIo`; this layer still bounds handler and response-start
        // latency, and the streaming handlers below carry their own write
        // deadlines.
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            API_WRITE_TIMEOUT,
        ))
        .layer(CatchPanicLayer::custom(panic_response))
        .layer(middleware::from_fn(logging_middleware))
        .with_state(state)
}

/// Normalizes Go's empty-host listen address (`":9000"`) to the IPv6
/// unspecified address, which is dual-stack on Linux just like `net.Listen`.
fn normalize_bind_addr(addr: &str) -> String {
    match addr.strip_prefix(':') {
        Some(port) if port.parse::<u16>().is_ok() => format!("[::]:{port}"),
        _ => addr.to_string(),
    }
}

/// Linux `SOMAXCONN` (`syscall.SOMAXCONN`, 128 on Linux amd64). Go's
/// `maxListenerBacklog` falls back to it for a missing, unparseable or
/// non-positive `somaxconn` value. A parsed value in `1..0xFFFFFF` is used
/// (Go's `dtoi` reports `>= 0xFFFFFF` as invalid); values above 65535 are
/// clamped by `maxAckBacklog` on kernels >= 4.1 (effectively `u32::MAX`, so the
/// Rust `i32` listen API caps at `i32::MAX`). The kernel clamps again at
/// `listen(2)` time.
/// Keep in sync with `ua3f_server::tproxy::listen_backlog`, which applies the
/// same policy to the tproxy/redirect listeners.
const FALLBACK_LISTEN_BACKLOG: i32 = 128;
/// Go `net/parse.go`'s `dtoi` cap: values at or above this fail to parse.
const GO_DTOI_BIG: i64 = 0x00FF_FFFF;

fn listen_backlog() -> i32 {
    listen_backlog_from("/proc/sys/net/core/somaxconn")
}

fn listen_backlog_from(path: &str) -> i32 {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return FALLBACK_LISTEN_BACKLOG;
    };
    // Go's `getFields` takes the first whitespace-delimited token and `dtoi`
    // consumes only its leading decimal digits.
    let Some(token) = contents.split_whitespace().next() else {
        return FALLBACK_LISTEN_BACKLOG;
    };
    let digits: String = token
        .chars()
        .take_while(|character| character.is_ascii_digit())
        .collect();
    let Ok(backlog) = digits.parse::<i64>() else {
        return FALLBACK_LISTEN_BACKLOG;
    };
    if backlog == 0 || backlog >= GO_DTOI_BIG {
        return FALLBACK_LISTEN_BACKLOG;
    }
    backlog.min(i64::from(i32::MAX)) as i32
}

/// Binds like `net.Listen("tcp", addr)`: `SO_REUSEADDR` plus the host
/// `somaxconn` backlog, not the std/mio default of 128.
fn bind_listener_sync(addr: &str) -> io::Result<std::net::TcpListener> {
    let mut addresses = addr.to_socket_addrs()?;
    let first = addresses.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no socket address for {addr}"),
        )
    })?;
    // Go's `ListenConfig.Listen` uses `addrs.first(isIPv4)`: prefer an IPv4
    // address, otherwise use the first resolved address. It binds only that
    // one and does not retry the others on failure.
    let address = if first.is_ipv4() {
        first
    } else {
        addresses
            .find(|candidate| candidate.is_ipv4())
            .unwrap_or(first)
    };
    bind_address_sync(address)
}

fn bind_address_sync(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    // `normalize_bind_addr` turns Go's empty host into `[::]`; Go listens
    // dual-stack there. Linux defaults to that, but request it explicitly.
    if address.is_ipv6() && address.ip().is_unspecified() {
        let _ = socket.set_only_v6(false);
    }
    socket.bind(&address.into())?;
    socket.listen(listen_backlog())?;
    socket.set_nonblocking(true)?;
    Ok(std::net::TcpListener::from(socket))
}

/// Binds like `net.Listen("tcp", addr)`: an empty host listens on all
/// interfaces (IPv6 dual-stack first, then the IPv4 wildcard as Go's
/// `favoriteAddrFamily` fallback does).
async fn bind_listener(addr: &str) -> io::Result<tokio::net::TcpListener> {
    let normalized = normalize_bind_addr(addr);
    let listener = match bind_listener_sync(&normalized) {
        Ok(listener) => listener,
        Err(error) => {
            if let Some(port) = addr.strip_prefix(':') {
                if port.parse::<u16>().is_ok() {
                    log::warn!(
                        "api-server dual-stack bind failed, falling back to IPv4 addr={normalized} error={error}"
                    );
                    bind_listener_sync(&format!("0.0.0.0:{port}"))?
                } else {
                    return Err(error);
                }
            } else {
                return Err(error);
            }
        }
    };
    tokio::net::TcpListener::from_std(listener)
}

/// Accepts API connections with a hyper-util connection builder instead of
/// `axum::serve`, because the latter exposes no way to configure read
/// deadlines. `TimeoutIo` implements the Go `http.Server` read/header/idle
/// deadlines; hyper's own header timer is only an idle-plus-header backstop so
/// idle keep-alive connections keep Go's full `IdleTimeout` and a request that
/// starts just before the idle deadline still gets its full header budget.
async fn serve_api(
    listener: tokio::net::TcpListener,
    router: Router,
    mut shutdown: oneshot::Receiver<()>,
) {
    let (shutdown_tx, _) = watch::channel(false);
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        log::error!("api-server accept error: {error}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                };
                let router = router.clone();
                let shutdown = shutdown_tx.subscribe();
                connections.spawn(async move {
                    serve_api_connection(stream, peer, router, shutdown).await;
                });
            }
        }
        while connections.try_join_next().is_some() {}
    }

    drop(listener);
    drop(shutdown_tx);
    while connections.join_next().await.is_some() {}
    log::info!("api-server stopped");
}

async fn serve_api_connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    router: Router,
    shutdown: watch::Receiver<bool>,
) {
    serve_api_connection_with_timeouts(stream, peer, router, shutdown, Timeouts::default()).await;
}

async fn serve_api_connection_with_timeouts(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
    timeouts: Timeouts,
) {
    // Set only when the router actually returns `101 Switching Protocols`.
    // A request that merely carries upgrade-looking headers but is rejected
    // (or served chunked) must keep its normal read deadlines.
    let upgraded = Arc::new(AtomicBool::new(false));
    let io = TokioIo::new(TimeoutIo::with_timeouts(stream, upgraded.clone(), timeouts));
    let read_upgraded = upgraded.clone();
    let service = router
        .layer(Extension(ConnectInfo(peer)))
        .layer(middleware::from_fn(move |request, next: Next| {
            let read_upgraded = read_upgraded.clone();
            async move {
                let response = next.run(request).await;
                if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                    read_upgraded.store(true, Ordering::SeqCst);
                }
                response
            }
        }))
        .map_request(|request: hyper::Request<hyper::body::Incoming>| request.map(Body::new));
    let hyper_service = TowerToHyperService::new(service);

    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(timeouts.idle + timeouts.header);
    let mut connection = std::pin::pin!(builder.serve_connection_with_upgrades(io, hyper_service));

    let mut graceful = false;
    loop {
        tokio::select! {
            result = connection.as_mut() => {
                if let Err(error) = result {
                    log::debug!("api-server connection error: {error}");
                }
                break;
            }
            _ = shutdown.changed(), if !graceful => {
                graceful = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}

/// Connection-level deadlines matching Go's HTTP server:
///
/// * initial request headers and each later request's headers must arrive
///   within [`API_READ_HEADER_TIMEOUT`] once the first byte is seen;
/// * a request (headers plus body) must finish within [`API_READ_TIMEOUT`];
/// * an idle keep-alive connection is closed after [`API_IDLE_TIMEOUT`],
///   counted from the last response write (Go starts it when the response
///   finishes);
/// * a successful WebSocket upgrade is exempt from the read deadlines because
///   the upgraded connection is long-lived (Go leaves the hijacked connection
///   open as well).
///
/// Production uses [`Timeouts::default`]; tests scale them down.
#[derive(Debug, Clone, Copy)]
struct Timeouts {
    header: Duration,
    read: Duration,
    idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            header: API_READ_HEADER_TIMEOUT,
            read: API_READ_TIMEOUT,
            idle: API_IDLE_TIMEOUT,
        }
    }
}

struct TimeoutIo {
    inner: tokio::net::TcpStream,
    phase: ReadPhase,
    upgraded: Arc<AtomicBool>,
    deadline: Option<Instant>,
    request_started: Instant,
    timeouts: Timeouts,
    /// A response has been written for the current request; if hyper polls for
    /// the next request after the body finished but before the last response
    /// write (e.g. an early response), that read may arm the idle deadline.
    wrote_since_request: bool,
    header_buf: Vec<u8>,
    body_remaining: Option<u64>,
    body_chunked: bool,
    chunk_phase: ChunkPhase,
    chunk_tail: Vec<u8>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    sleep_deadline: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    Headers,
    Body,
    Idle,
    Upgraded,
}

/// Incremental parser for chunked body framing; only used to know when the
/// request body (including its trailer section) ends so the 10 s body deadline
/// can be dropped and the 60 s idle deadline started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkPhase {
    /// Waiting for a chunk-size line.
    Size,
    /// Consuming the remaining bytes of a chunk's data.
    Data(u64),
    /// Waiting for the CRLF that terminates a chunk's data.
    DataEnd,
    /// Waiting for trailer lines; an empty line ends the body.
    Trailer,
    /// Terminal chunk and trailer section seen (or malformed framing).
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyPlan {
    None,
    Length(u64),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestPlan {
    body: BodyPlan,
}

impl TimeoutIo {
    fn with_timeouts(
        inner: tokio::net::TcpStream,
        upgraded: Arc<AtomicBool>,
        timeouts: Timeouts,
    ) -> Self {
        let now = Instant::now();
        Self {
            inner,
            phase: ReadPhase::Headers,
            upgraded,
            deadline: Some(now + timeouts.header),
            request_started: now,
            timeouts,
            wrote_since_request: false,
            header_buf: Vec::new(),
            body_remaining: None,
            body_chunked: false,
            chunk_phase: ChunkPhase::Size,
            chunk_tail: Vec::new(),
            sleep: None,
            sleep_deadline: None,
        }
    }

    fn enter_upgraded_if_needed(&mut self) {
        if self.phase != ReadPhase::Upgraded && self.upgraded.load(Ordering::SeqCst) {
            self.phase = ReadPhase::Upgraded;
            self.deadline = None;
            self.header_buf.clear();
            self.body_remaining = None;
            self.body_chunked = false;
            self.chunk_phase = ChunkPhase::Size;
            self.chunk_tail.clear();
        }
    }

    fn poll_deadline(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(deadline) = self.deadline else {
            return Poll::Pending;
        };
        if self.sleep_deadline != Some(deadline) {
            self.sleep = Some(Box::pin(tokio::time::sleep_until(deadline)));
            self.sleep_deadline = Some(deadline);
        }
        let Some(sleep) = self.sleep.as_mut() else {
            return Poll::Pending;
        };
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "api-server connection read deadline exceeded",
            )));
        }
        Poll::Pending
    }

    fn observe_read(&mut self, data: &[u8]) {
        let now = Instant::now();
        match self.phase {
            ReadPhase::Headers => {
                self.header_buf.extend_from_slice(data);
                self.finish_headers_if_complete();
            }
            ReadPhase::Idle => {
                // First byte of the next request: Go starts the 5 s header
                // deadline once a request begins, while idle keep-alive waits
                // up to IdleTimeout before that.
                self.phase = ReadPhase::Headers;
                self.request_started = now;
                self.wrote_since_request = false;
                self.deadline = Some(now + self.timeouts.header);
                self.header_buf.clear();
                self.header_buf.extend_from_slice(data);
                self.finish_headers_if_complete();
            }
            ReadPhase::Body => self.observe_body(data),
            ReadPhase::Upgraded => {}
        }
    }

    fn finish_headers_if_complete(&mut self) {
        let Some(end) = find_header_end(&self.header_buf) else {
            // Let hyper reject oversized headers; do not grow without bound.
            if self.header_buf.len() > 64 * 1024 {
                self.header_buf.clear();
            }
            return;
        };
        let header = self.header_buf[..end].to_vec();
        let leftover = self.header_buf[end..].to_vec();
        self.header_buf.clear();
        let plan = parse_request_head(&header);

        match plan.body {
            BodyPlan::None => self.start_idle(),
            BodyPlan::Length(remaining) => {
                self.phase = ReadPhase::Body;
                self.body_chunked = false;
                self.chunk_phase = ChunkPhase::Size;
                self.chunk_tail.clear();
                self.deadline = Some(self.request_started + self.timeouts.read);
                self.body_remaining = Some(remaining);
                self.observe_body(&leftover);
            }
            BodyPlan::Chunked => {
                self.phase = ReadPhase::Body;
                self.body_chunked = true;
                self.body_remaining = None;
                self.chunk_phase = ChunkPhase::Size;
                self.chunk_tail.clear();
                self.deadline = Some(self.request_started + self.timeouts.read);
                self.observe_body(&leftover);
            }
        }
    }

    fn observe_body(&mut self, data: &[u8]) {
        if let Some(remaining) = self.body_remaining {
            let read = data.len() as u64;
            if read >= remaining {
                self.start_idle();
            } else {
                self.body_remaining = Some(remaining - read);
            }
            return;
        }
        if self.body_chunked
            && chunked_body_complete(&mut self.chunk_phase, &mut self.chunk_tail, data)
        {
            self.start_idle();
        }
    }

    /// Enter the keep-alive wait phase without a deadline. Go arms
    /// `IdleTimeout` only after the response finishes; hyper may already poll
    /// the read half while the handler is still running, so a per-request
    /// response write (`observe_write`) arms the timer and refreshes it for
    /// streaming responses. A read while idle arms the fallback deadline only
    /// when a response was already written for this request.
    fn start_idle(&mut self) {
        self.phase = ReadPhase::Idle;
        self.deadline = None;
        self.sleep = None;
        self.sleep_deadline = None;
        self.header_buf.clear();
        self.body_remaining = None;
        self.body_chunked = false;
        self.chunk_phase = ChunkPhase::Size;
        self.chunk_tail.clear();
    }

    /// Response bytes were written: the last write of a response is what ends
    /// Go's request handling and starts the idle clock.
    fn observe_write(&mut self, written: usize) {
        if written == 0 {
            return;
        }
        self.wrote_since_request = true;
        if self.phase == ReadPhase::Idle {
            self.deadline = Some(Instant::now() + self.timeouts.idle);
        }
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn find_crlf(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|window| window == b"\r\n")
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let Some((first, rest)) = value.split_first() {
        if *first == b' ' || *first == b'\t' {
            value = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = value.split_last() {
        if *last == b' ' || *last == b'\t' {
            value = rest;
        } else {
            break;
        }
    }
    value
}

fn header_value_has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|candidate| trim_ows(candidate).eq_ignore_ascii_case(token))
}

fn parse_request_head(header: &[u8]) -> RequestPlan {
    let mut content_length = None;
    let mut chunked = false;

    for line in header.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let name = &line[..colon];
        let value = &line[colon + 1..];
        if name.eq_ignore_ascii_case(b"content-length") {
            content_length = std::str::from_utf8(value)
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok());
        } else if name.eq_ignore_ascii_case(b"transfer-encoding")
            && header_value_has_token(value, b"chunked")
        {
            chunked = true;
        }
    }

    let body = if chunked {
        BodyPlan::Chunked
    } else {
        match content_length {
            Some(0) | None => BodyPlan::None,
            Some(length) => BodyPlan::Length(length),
        }
    };
    RequestPlan { body }
}

/// Incrementally parse chunked framing, including the trailer section after
/// the terminal `0` chunk. The caller feeds every body read into `tail`; the
/// buffer only retains bytes that are part of a partial chunk-size, data
/// CRLF or trailer line. Returns `true` once the final empty trailer line has
/// been seen (or the framing is malformed, in which case hyper will reject the
/// request anyway).
fn chunked_body_complete(phase: &mut ChunkPhase, tail: &mut Vec<u8>, data: &[u8]) -> bool {
    /// Bound a never-terminated chunk-size/trailer line so a malicious client
    /// cannot grow the rolling buffer without bound.
    const MAX_CHUNK_LINE: usize = 8 * 1024;
    const MAX_TRAILER: usize = 64 * 1024;

    tail.extend_from_slice(data);
    let mut consumed = 0;

    loop {
        match *phase {
            ChunkPhase::Size => {
                let rest = &tail[consumed..];
                let Some(end) = find_crlf(rest) else {
                    if rest.len() > MAX_CHUNK_LINE {
                        *phase = ChunkPhase::Done;
                    }
                    break;
                };
                let line = &rest[..end];
                let size = line.split(|byte| *byte == b';').next().unwrap_or(line);
                consumed += end + 2;
                match std::str::from_utf8(trim_ows(size))
                    .ok()
                    .and_then(|size| u64::from_str_radix(size, 16).ok())
                {
                    Some(0) => *phase = ChunkPhase::Trailer,
                    Some(size) => *phase = ChunkPhase::Data(size),
                    None => *phase = ChunkPhase::Done,
                }
            }
            ChunkPhase::Data(remaining) => {
                let available = (tail.len() - consumed) as u64;
                let take = remaining.min(available);
                consumed += take as usize;
                let remaining = remaining - take;
                if remaining == 0 {
                    *phase = ChunkPhase::DataEnd;
                } else {
                    *phase = ChunkPhase::Data(remaining);
                    break;
                }
            }
            ChunkPhase::DataEnd => {
                let rest = &tail[consumed..];
                if rest.len() < 2 {
                    break;
                }
                if rest.starts_with(b"\r\n") {
                    consumed += 2;
                    *phase = ChunkPhase::Size;
                } else {
                    *phase = ChunkPhase::Done;
                }
            }
            ChunkPhase::Trailer => {
                let rest = &tail[consumed..];
                let Some(end) = find_crlf(rest) else {
                    if rest.len() > MAX_TRAILER {
                        *phase = ChunkPhase::Done;
                    }
                    break;
                };
                consumed += end + 2;
                if end == 0 {
                    *phase = ChunkPhase::Done;
                }
            }
            ChunkPhase::Done => break,
        }
    }

    if consumed > 0 {
        tail.drain(..consumed);
    }
    *phase == ChunkPhase::Done
}

impl AsyncRead for TimeoutIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.enter_upgraded_if_needed();
        // Go arms the idle read deadline after the response is finished.
        // Hyper may poll the read half while the handler is still running, so
        // only fall back to arming here when a response write already happened
        // (normal responses arm/refresh the deadline in `observe_write`).
        if self.phase == ReadPhase::Idle && self.deadline.is_none() && self.wrote_since_request {
            self.deadline = Some(Instant::now() + self.timeouts.idle);
        }
        if let Poll::Ready(error) = self.poll_deadline(cx) {
            return Poll::Ready(error);
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled().len() - before;
                if filled > 0 {
                    let data = buf.filled()[before..].to_vec();
                    self.observe_read(&data);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for TimeoutIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                self.observe_write(written);
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(written)) => {
                self.observe_write(written);
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

async fn version(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    Json(json!({ "version": state.version }))
}

async fn config(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    Json(cfg.to_api_json())
}

/// Go returns a nil slice as JSON `null`; mirror that for empty lists.
///
/// The RULE rewriter's engine returns an empty non-nil slice (`[]`) only on
/// `rule.NewEngine`'s early return (no YAML rules and no rules JSON). When
/// rules *were* supplied but all were disabled/invalid, the Go slice stays nil
/// and marshals as `null`. GLOBAL/DIRECT/PACKET rewriters always return nil.
fn rule_list_json(
    rules: Vec<serde_json::Value>,
    rule_mode: bool,
    supplied: bool,
) -> serde_json::Value {
    if !rule_mode || (rules.is_empty() && supplied) {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(rules)
    }
}

/// Whether each rule set was supplied to `rule.NewEngine` (non-empty YAML list
/// or non-empty `*-json` string), which is what decides nil-vs-empty when the
/// resulting engine slices are empty.
fn supplied_rule_flags(cfg: &Config) -> (bool, bool, bool) {
    (
        !cfg.header_rules_json.is_empty() || !cfg.header_rules.is_empty(),
        !cfg.body_rules_json.is_empty() || !cfg.body_rules.is_empty(),
        !cfg.url_redirect_json.is_empty() || !cfg.url_redirect_rules.is_empty(),
    )
}

/// The RULE rewriter is only in use outside NFQUEUE mode; the packet
/// rewriter returns nil slices like GLOBAL/DIRECT.
fn is_rule_mode_config(cfg: &Config) -> bool {
    cfg.rewrite_mode == RewriteMode::Rule && cfg.server_mode != ServerMode::Nfqueue
}

async fn rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    let rule_mode = is_rule_mode_config(&cfg);
    let (header_supplied, body_supplied, redirect_supplied) = supplied_rule_flags(&cfg);
    let (header, body, redirect) = rule_lists(&state).await;
    Json(json!({
        "header": rule_list_json(header, rule_mode, header_supplied),
        "body": rule_list_json(body, rule_mode, body_supplied),
        "redirect": rule_list_json(redirect, rule_mode, redirect_supplied),
    }))
}

async fn header_rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    let rule_mode = is_rule_mode_config(&cfg);
    let (supplied, _, _) = supplied_rule_flags(&cfg);
    let (header, _, _) = rule_lists(&state).await;
    Json(rule_list_json(header, rule_mode, supplied))
}

async fn body_rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    let rule_mode = is_rule_mode_config(&cfg);
    let (_, supplied, _) = supplied_rule_flags(&cfg);
    let (_, body, _) = rule_lists(&state).await;
    Json(rule_list_json(body, rule_mode, supplied))
}

async fn redirect_rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    let rule_mode = is_rule_mode_config(&cfg);
    let (_, _, supplied) = supplied_rule_flags(&cfg);
    let (_, _, redirect) = rule_lists(&state).await;
    Json(rule_list_json(redirect, rule_mode, supplied))
}

async fn rule_lists(
    state: &ApiState,
) -> (
    Vec<serde_json::Value>,
    Vec<serde_json::Value>,
    Vec<serde_json::Value>,
) {
    let rewriter: Option<Arc<dyn Rewriter>> = {
        let guard = state.server.lock().await;
        match guard.as_ref() {
            Some(server) => server.lock().await.rewriter(),
            None => None,
        }
    };

    let Some(rewriter) = rewriter else {
        return (Vec::new(), Vec::new(), Vec::new());
    };

    let header = rewriter
        .header_rules()
        .iter()
        .map(|rule| rule.to_json())
        .collect();
    let body = rewriter
        .body_rules()
        .iter()
        .map(|rule| rule.to_json())
        .collect();
    let redirect = rewriter
        .redirect_rules()
        .iter()
        .map(|rule| rule.to_json())
        .collect();
    (header, body, redirect)
}

async fn restart(State(state): State<Arc<ApiState>>) -> Response {
    match restart_system(&state).await {
        // Go calls WriteHeader(200) before writing the body, so no
        // Content-Type is sniffed.
        Ok(()) => Response::builder()
            .status(StatusCode::OK)
            .body(Body::from("success"))
            .expect("valid static response"),
        Err(error) => http_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

async fn restart_system(state: &ApiState) -> Result<(), ApiError> {
    let _guard = state.restart_lock.lock().await;

    let loader = {
        let guard = state
            .config_loader
            .read()
            .map_err(|_| ApiError::NoConfigLoader)?;
        guard.clone().ok_or(ApiError::NoConfigLoader)?
    };
    let new_cfg = loader()?;
    log::info!("config reloaded successfully");

    {
        let guard = state.server.lock().await;
        if let Some(server) = guard.as_ref() {
            let mut server = server.lock().await;
            let restarted = server.restart(&new_cfg)?;
            *server = restarted;
        }
    }
    {
        let guard = state.desync.lock().await;
        if let Some(desync) = guard.as_ref() {
            let mut desync = desync.lock().await;
            let restarted = desync.restart(&new_cfg)?;
            *desync = restarted;
        }
    }
    {
        let guard = state.helper.lock().await;
        if let Some(helper) = guard.as_ref() {
            let mut helper = helper.lock().await;
            let restarted = helper.restart(&new_cfg)?;
            *helper = restarted;
        }
    }

    match state.cfg.write() {
        Ok(mut guard) => *guard = Arc::new(new_cfg),
        Err(poisoned) => {
            let mut guard = poisoned.into_inner();
            *guard = Arc::new(new_cfg);
        }
    }
    log::info!("ua3f restarted successfully");
    Ok(())
}

/// `net/http.Error`: text/plain + nosniff + trailing newline.
fn http_error(status: StatusCode, message: impl AsRef<str>) -> Response {
    let mut response = (status, format!("{}\n", message.as_ref())).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// chi's method-not-allowed response for a `Get`-only route: 405, empty body,
/// and `Allow: GET` (chi has no implicit HEAD).
async fn method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, HeaderValue::from_static("GET"))],
    )
        .into_response()
}

/// chi defaults to `http.NotFound`.
async fn not_found() -> Response {
    http_error(StatusCode::NOT_FOUND, "404 page not found")
}

/// chi `middleware.Recoverer`: log the panic and return an empty 500.
fn panic_response(error: Box<dyn std::any::Any + Send>) -> Response {
    let message = if let Some(message) = error.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = error.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic payload".to_string()
    };
    log::error!("api-server panic: {message}");
    Response::builder()
        .status(StatusCode::INTERNAL_SERVER_ERROR)
        .body(Body::empty())
        .expect("valid static response")
}

/// `/debug/pprof` → 301 `/debug/pprof/` (`http.Redirect`).
async fn pprof_redirect() -> Response {
    Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(header::LOCATION, "/debug/pprof/")
        .body(Body::empty())
        .expect("valid static response")
}

/// Minimal `pprof.Cmdline`: NUL-joined argv, no trailing newline.
async fn pprof_cmdline() -> Response {
    let mut body = Vec::new();
    for (index, argument) in std::env::args_os().enumerate() {
        if index > 0 {
            body.push(0);
        }
        body.extend_from_slice(argument.to_string_lossy().as_bytes());
    }
    pprof_text_response(body)
}

/// Minimal `pprof.Symbol`: only the symbol-count line (the Rust port does not
/// resolve PCs to Go function names).
async fn pprof_symbol() -> Response {
    pprof_text_response(b"num_symbols: 1\n".to_vec())
}

fn pprof_text_response(body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// The remaining pprof surface (index, profile, trace) is a Go runtime
/// feature; the Rust port documents it as an intentional 501.
async fn pprof_not_implemented() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        "pprof is a Go runtime feature; the Rust port does not provide it\n",
    )
        .into_response()
}

async fn logs(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    // Go calls `websocket.IsWebSocketUpgrade` before `Upgrader.Upgrade`:
    //   tokenListContainsValue(r.Header, "Connection", "upgrade") &&
    //   tokenListContainsValue(r.Header, "Upgrade", "websocket")
    // Both headers are comma-separated token lists, header lines repeat, and
    // comparisons are case-insensitive. A plain GET (or a request that only
    // looks like an upgrade to axum's substring check) streams chunked logs.
    if !is_websocket_upgrade(&headers) {
        return handle_chunked(state);
    }
    match ws {
        Ok(ws) => ws.on_upgrade(move |socket| handle_websocket(socket, state)),
        Err(rejection) => rejection.into_response(),
    }
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    header_token_list_contains(headers, header::CONNECTION, "upgrade")
        && header_token_list_contains(headers, header::UPGRADE, "websocket")
}

/// Gorilla's `tokenListContainsValue`: every header line is a comma-separated
/// list, tokens are trimmed of optional whitespace and compared
/// case-insensitively. `HeaderMap::get_all` preserves repeated header lines.
fn header_token_list_contains(
    headers: &HeaderMap,
    name: axum::http::HeaderName,
    expected: &str,
) -> bool {
    headers.get_all(name).iter().any(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b',')
            .any(|token| trim_ows(token).eq_ignore_ascii_case(expected.as_bytes()))
    })
}

async fn handle_websocket(mut socket: WebSocket, state: Arc<ApiState>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    spawn_broadcast_forwarder(state.log_broadcaster.clone(), tx, state.shutting_down());

    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some(message) = message else { break };
                let text = String::from_utf8_lossy(&message).into_owned();
                // Go: conn.SetWriteDeadline(now + 10s) per message.
                match tokio::time::timeout(
                    WEBSOCKET_WRITE_TIMEOUT,
                    socket.send(Message::Text(text.into())),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_)) => break,
                    Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

fn handle_chunked(state: Arc<ApiState>) -> Response {
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, Infallible>>();
    let receiver = state.log_broadcaster.subscribe();
    let shutting_down = state.shutting_down();
    // Go's WriteTimeout is a 30 s deadline on the connection, so a chunked
    // `/logs` stream ends after that long rather than running until the client
    // disconnects.
    let deadline = std::time::Instant::now() + LOGS_STREAM_DEADLINE;
    tokio::spawn(async move {
        while std::time::Instant::now() < deadline
            && !shutting_down.load(std::sync::atomic::Ordering::SeqCst)
        {
            if tx.is_closed() {
                break;
            }
            match receiver.try_recv() {
                Ok(message) => {
                    if tx.send(Ok(Bytes::from(message))).is_err() {
                        break;
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(LOG_POLL_INTERVAL).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            }
        }
    });

    let body = Body::from_stream(UnboundedReceiverStream::new(rx));
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    headers.insert(
        header::CONNECTION,
        header::HeaderValue::from_static("keep-alive"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    response
}

fn spawn_broadcast_forwarder(
    broadcaster: Arc<Broadcaster>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    shutting_down: Arc<std::sync::atomic::AtomicBool>,
) {
    let receiver = broadcaster.subscribe();
    tokio::spawn(async move {
        while !shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            if tx.is_closed() {
                break;
            }
            match receiver.try_recv() {
                Ok(message) => {
                    if tx.send(message).is_err() {
                        break;
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(LOG_POLL_INTERVAL).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
            }
        }
    });
}

/// `authMiddleware`: Bearer token or `?secret=` compared in constant time.
async fn auth_middleware(
    State(state): State<Arc<ApiState>>,
    request: Request,
    next: Next,
) -> Response {
    let secret = state.current_config().api_server_secret.clone();
    if secret.is_empty() {
        return next.run(request).await;
    }

    let token = extract_token(request.headers(), request.uri().query());
    let authorized = match token {
        Some(token) => constant_time_eq(token.as_bytes(), secret.as_bytes()),
        None => false,
    };
    if authorized {
        next.run(request).await
    } else {
        http_error(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
    }
}

fn extract_token(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    let mut token = None;
    if let Some(authorization) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        if !authorization.is_empty() {
            // Go only strips the prefix when len(auth) > 7; the literal
            // "Bearer " is itself a token and can match such a secret.
            token = if authorization.len() > 7 && authorization.starts_with("Bearer ") {
                Some(authorization[7..].to_string())
            } else {
                Some(authorization.to_string())
            };
        }
    }

    if token.as_deref().unwrap_or_default().is_empty() {
        let query = query?;
        token = form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == "secret")
            .map(|(_, value)| value.into_owned());
    }
    token
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.ct_eq(right).into()
}

/// `slogMiddleware` plus chi `RealIP`: True-Client-IP / X-Real-IP /
/// X-Forwarded-For override the socket remote when they carry a valid IP.
async fn logging_middleware(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let remote = forwarded_ip(request.headers())
        .or_else(|| {
            request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0.to_string())
        })
        .unwrap_or_default();

    let response = next.run(request).await;
    log::info!(
        "api-server request method={method} path={path} remote={remote} user-agent={user_agent} status={}",
        response.status().as_u16()
    );
    response
}

/// chi `middleware.RealIP`: only the first present header is considered, and
/// an invalid value is ignored (it does not fall through to the next header).
fn forwarded_ip(headers: &HeaderMap) -> Option<String> {
    let first = |name: &'static str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
    };

    let candidate = first("true-client-ip")
        .or_else(|| first("x-real-ip"))
        .or_else(|| first("x-forwarded-for").map(|value| value.split(',').next().unwrap_or("")));

    candidate
        .filter(|value| value.parse::<IpAddr>().is_ok())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::http::Request as HttpRequest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    use ua3f_core::common::{Metadata, RewriteDecision, Rule as CommonRule, ServerError};
    use ua3f_core::config::{RewriteMode, Rule};

    struct StubServer {
        rewriter: Option<Arc<dyn Rewriter>>,
        restarts: Arc<AtomicUsize>,
    }

    impl Server for StubServer {
        fn start(&mut self) -> Result<(), ServerError> {
            Ok(())
        }

        fn close(&mut self) -> Result<(), ServerError> {
            Ok(())
        }

        fn restart(&mut self, _cfg: &Config) -> Result<Box<dyn Server>, ServerError> {
            self.restarts.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(StubServer {
                rewriter: self.rewriter.clone(),
                restarts: self.restarts.clone(),
            }))
        }

        fn rewriter(&self) -> Option<Arc<dyn Rewriter>> {
            self.rewriter.clone()
        }
    }

    /// A rewriter that panics in `header_rules`, used to exercise the
    /// panic-recovery layer.
    struct PanicRewriter;

    impl Rewriter for PanicRewriter {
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

        fn header_rules(&self) -> Vec<Arc<dyn CommonRule>> {
            panic!("header_rules panic")
        }

        fn body_rules(&self) -> Vec<Arc<dyn CommonRule>> {
            Vec::new()
        }

        fn redirect_rules(&self) -> Vec<Arc<dyn CommonRule>> {
            Vec::new()
        }
    }

    fn test_state(cfg: Config) -> Arc<ApiState> {
        let broadcaster = Arc::new(Broadcaster::new());
        Arc::new(ApiState::new("test-version", cfg, broadcaster))
    }

    fn rule_config() -> Config {
        Config {
            rewrite_mode: RewriteMode::Rule,
            header_rules: vec![Rule {
                rule_type: "HEADER-KEYWORD".to_string(),
                match_header: "User-Agent".to_string(),
                match_value: "curl".to_string(),
                action: "REPLACE".to_string(),
                rewrite_header: "User-Agent".to_string(),
                rewrite_value: "FFF".to_string(),
                rewrite_direction: "REQUEST".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    async fn stub_state_with_rewriter() -> (Arc<ApiState>, Arc<AtomicUsize>) {
        let cfg = rule_config();
        let state = test_state(cfg.clone());
        let restarts = Arc::new(AtomicUsize::new(0));
        let rewriter = ua3f_rewrite::rewrite::new_rewriter(&cfg, None).unwrap();
        let server: SharedServer = Arc::new(AsyncMutex::new(Box::new(StubServer {
            rewriter: Some(rewriter),
            restarts: restarts.clone(),
        })));
        state.set_server(server).await;
        (state, restarts)
    }

    async fn get_json(state: Arc<ApiState>, uri: &str) -> (StatusCode, serde_json::Value) {
        let response = router(state)
            .oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, value)
    }

    async fn send(state: Arc<ApiState>, request: HttpRequest<Body>) -> Response {
        router(state).oneshot(request).await.unwrap()
    }

    async fn response_body(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn version_endpoint_returns_the_version() {
        let state = test_state(Config::default());
        let (status, value) = get_json(state, "/version").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["version"], "test-version");
    }

    #[tokio::test]
    async fn config_endpoint_returns_the_current_config() {
        let cfg = Config {
            port: 8080,
            server_mode: ua3f_core::config::ServerMode::Http,
            ..Default::default()
        };
        let state = test_state(cfg);
        let (status, value) = get_json(state, "/config").await;
        assert_eq!(status, StatusCode::OK);
        // Go marshals the config struct with its Go field names (YAML tags do
        // not affect encoding/json).
        assert_eq!(value["Port"], 8080);
        assert_eq!(value["ServerMode"], "HTTP");
        assert!(value["BodyRules"].is_null());
        assert_eq!(value["Desync"]["ReorderBytes"], 1500);
    }

    #[tokio::test]
    async fn rules_endpoints_return_the_rewriter_rules() {
        let (state, _) = stub_state_with_rewriter().await;
        let (status, value) = get_json(state.clone(), "/rules").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["header"].as_array().unwrap().len(), 1);
        assert_eq!(value["header"][0]["type"], "HEADER-KEYWORD");
        assert_eq!(value["header"][0]["header"], "User-Agent");
        assert_eq!(value["header"][0]["action"]["type"], "REPLACE");
        // No body/redirect rules were supplied, so Go's engine early-returns a
        // non-nil empty slice and JSON is `[]`; GLOBAL/DIRECT return nil and
        // marshal as `null`.
        assert_eq!(value["body"], serde_json::json!([]));
        assert_eq!(value["redirect"], serde_json::json!([]));

        let (status, value) = get_json(state, "/rules/header").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value.as_array().unwrap().len(), 1);
    }

    async fn state_with_cfg_and_rewriter(cfg: Config) -> Arc<ApiState> {
        let state = test_state(cfg.clone());
        let rewriter = ua3f_rewrite::rewrite::new_rewriter(&cfg, None).unwrap();
        let server: SharedServer = Arc::new(AsyncMutex::new(Box::new(StubServer {
            rewriter: Some(rewriter),
            restarts: Arc::new(AtomicUsize::new(0)),
        })));
        state.set_server(server).await;
        state
    }

    #[tokio::test]
    async fn rules_keep_go_nil_slice_when_supplied_rules_are_all_filtered() {
        // A non-empty YAML rule list whose only rule is disabled: Go's engine
        // leaves the slice nil, so `/rules/body` is `null` (not `[]`).
        let cfg = Config {
            rewrite_mode: RewriteMode::Rule,
            body_rules: vec![Rule {
                enabled: Some(false),
                ..Default::default()
            }],
            ..Default::default()
        };
        let state = state_with_cfg_and_rewriter(cfg).await;
        let (status, value) = get_json(state.clone(), "/rules/body").await;
        assert_eq!(status, StatusCode::OK);
        assert!(value.is_null());

        let (_, value) = get_json(state, "/rules").await;
        assert!(value["body"].is_null());
        assert_eq!(value["header"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn rules_supplied_empty_json_is_null_not_empty_array() {
        // `header-rewrite-json: "[]"` is still "rules supplied", so an empty
        // engine marshals as nil -> null.
        let cfg = Config {
            rewrite_mode: RewriteMode::Rule,
            header_rules_json: "[]".to_string(),
            ..Default::default()
        };
        let state = state_with_cfg_and_rewriter(cfg).await;
        let (status, value) = get_json(state, "/rules/header").await;
        assert_eq!(status, StatusCode::OK);
        assert!(value.is_null());
    }

    #[tokio::test]
    async fn packet_rewriter_returns_null_rule_lists() {
        // NFQUEUE uses PacketRewriter, whose rule slices are always nil even
        // when rewrite-mode is RULE and rules are configured.
        let cfg = Config {
            server_mode: ua3f_core::config::ServerMode::Nfqueue,
            rewrite_mode: RewriteMode::Rule,
            ..Default::default()
        };
        let state = state_with_cfg_and_rewriter(cfg).await;
        let (status, value) = get_json(state, "/rules").await;
        assert_eq!(status, StatusCode::OK);
        assert!(value["header"].is_null());
        assert!(value["body"].is_null());
        assert!(value["redirect"].is_null());

        let cfg = Config {
            server_mode: ua3f_core::config::ServerMode::Nfqueue,
            rewrite_mode: RewriteMode::Rule,
            header_rules: vec![Rule {
                rule_type: "HEADER-KEYWORD".to_string(),
                match_header: "User-Agent".to_string(),
                match_value: "curl".to_string(),
                action: "REPLACE".to_string(),
                rewrite_header: "User-Agent".to_string(),
                rewrite_value: "FFF".to_string(),
                rewrite_direction: "REQUEST".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let state = state_with_cfg_and_rewriter(cfg).await;
        let (status, value) = get_json(state.clone(), "/rules").await;
        assert_eq!(status, StatusCode::OK);
        assert!(value["header"].is_null());
        assert!(value["body"].is_null());
        assert!(value["redirect"].is_null());

        let (status, value) = get_json(state, "/rules/header").await;
        assert_eq!(status, StatusCode::OK);
        assert!(value.is_null());
    }

    #[tokio::test]
    async fn packet_rewriter_ignores_supplied_json_and_invalid_rules() {
        // `header-rewrite-json: "[]"` and all-invalid rules are still
        // "supplied"; NFQUEUE must stay nil in both cases.
        let cfg = Config {
            server_mode: ua3f_core::config::ServerMode::Nfqueue,
            rewrite_mode: RewriteMode::Rule,
            header_rules_json: "[]".to_string(),
            body_rules: vec![Rule {
                rule_type: "UNKNOWN".to_string(),
                action: "DIRECT".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let state = state_with_cfg_and_rewriter(cfg).await;
        let (status, value) = get_json(state, "/rules").await;
        assert_eq!(status, StatusCode::OK);
        assert!(value["header"].is_null());
        assert!(value["body"].is_null());
        assert!(value["redirect"].is_null());
    }

    #[tokio::test]
    async fn auth_middleware_rejects_missing_and_accepts_bearer_and_query_secret() {
        let cfg = Config {
            api_server_secret: "s3cret".to_string(),
            ..Default::default()
        };
        let state = test_state(cfg);

        let response = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .uri("/version")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            response_body(response).await,
            b"{\"error\":\"unauthorized\"}\n"
        );

        let response = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .uri("/version")
                    .header(header::AUTHORIZATION, "Bearer s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/version?secret=s3cret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bearer_prefix_edge_cases_match_go() {
        // Go only strips "Bearer " when len(auth) > 7, so the literal 7-byte
        // header value is the token.
        let state = test_state(Config {
            api_server_secret: "Bearer ".to_string(),
            ..Default::default()
        });
        let response = send(
            state,
            HttpRequest::builder()
                .uri("/version")
                .header(header::AUTHORIZATION, "Bearer ")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        // A non-empty header token suppresses the query fallback even when the
        // header token itself does not match.
        let state = test_state(Config {
            api_server_secret: "s3cret".to_string(),
            ..Default::default()
        });
        let response = send(
            state.clone(),
            HttpRequest::builder()
                .uri("/version?secret=s3cret")
                .header(header::AUTHORIZATION, "Bearer ")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // Six-byte "Bearer" is taken verbatim.
        let state = test_state(Config {
            api_server_secret: "Bearer".to_string(),
            ..Default::default()
        });
        let response = send(
            state,
            HttpRequest::builder()
                .uri("/version")
                .header(header::AUTHORIZATION, "Bearer")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn empty_host_listen_address_is_normalized() {
        assert_eq!(normalize_bind_addr(":19113"), "[::]:19113");
        assert_eq!(normalize_bind_addr("127.0.0.1:19113"), "127.0.0.1:19113");
        assert_eq!(normalize_bind_addr("[::1]:19113"), "[::1]:19113");
        assert_eq!(normalize_bind_addr(":not-a-port"), ":not-a-port");
    }

    #[tokio::test]
    async fn restart_reloads_config_and_restarts_the_server() {
        let (state, restarts) = stub_state_with_rewriter().await;
        let new_cfg = Config {
            port: 9999,
            ..Default::default()
        };
        let loader_cfg = new_cfg.clone();
        state.set_config_loader(Arc::new(move || Ok(loader_cfg.clone())));

        let response = router(state.clone())
            .oneshot(
                HttpRequest::builder()
                    .uri("/restart")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Go writes the status before the body, so no Content-Type is sniffed.
        assert!(response.headers().get(header::CONTENT_TYPE).is_none());
        assert_eq!(response_body(response).await, b"success");
        assert_eq!(restarts.load(Ordering::SeqCst), 1);
        assert_eq!(state.current_config().port, 9999);
    }

    #[tokio::test]
    async fn restart_without_loader_is_an_error() {
        let (state, _) = stub_state_with_rewriter().await;
        let response = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/restart")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        let body = response_body(response).await;
        assert!(body.ends_with(b"\n"));
        assert!(String::from_utf8_lossy(&body).contains("api-server has no config loader"));
    }

    #[tokio::test]
    async fn pprof_routes_are_not_implemented() {
        let state = test_state(Config::default());
        let response = router(state)
            .oneshot(
                HttpRequest::builder()
                    .uri("/debug/pprof/heap")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
    }

    #[tokio::test]
    async fn pprof_redirect_and_minimal_go_shaped_handlers() {
        let state = test_state(Config::default());

        let response = send(
            state.clone(),
            HttpRequest::builder()
                .uri("/debug/pprof")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/debug/pprof/")
        );

        let response = send(
            state.clone(),
            HttpRequest::builder()
                .uri("/debug/pprof/cmdline")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        let mut expected = Vec::new();
        for (index, argument) in std::env::args_os().enumerate() {
            if index > 0 {
                expected.push(0);
            }
            expected.extend_from_slice(argument.to_string_lossy().as_bytes());
        }
        assert_eq!(response_body(response).await, expected);

        let response = send(
            state,
            HttpRequest::builder()
                .uri("/debug/pprof/symbol")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response_body(response).await, b"num_symbols: 1\n");
    }

    #[tokio::test]
    async fn unknown_path_and_get_only_methods_match_chi() {
        let state = test_state(Config::default());

        let response = send(
            state.clone(),
            HttpRequest::builder()
                .uri("/does-not-exist")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            response
                .headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(response_body(response).await, b"404 page not found\n");

        for method in ["HEAD", "POST"] {
            let response = send(
                state.clone(),
                HttpRequest::builder()
                    .method(method)
                    .uri("/version")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} /version"
            );
            assert_eq!(
                response
                    .headers()
                    .get(header::ALLOW)
                    .and_then(|value| value.to_str().ok()),
                Some("GET"),
                "{method} /version Allow"
            );
            assert!(
                response_body(response).await.is_empty(),
                "{method} /version body"
            );
        }
    }

    #[tokio::test]
    async fn panic_is_recovered_as_an_empty_500() {
        let state = test_state(Config::default());
        let server: SharedServer = Arc::new(AsyncMutex::new(Box::new(StubServer {
            rewriter: Some(Arc::new(PanicRewriter)),
            restarts: Arc::new(AtomicUsize::new(0)),
        })));
        state.set_server(server).await;

        let response = send(
            state.clone(),
            HttpRequest::builder()
                .uri("/rules")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response_body(response).await.is_empty());

        // The router still serves subsequent requests.
        let response = send(
            state,
            HttpRequest::builder()
                .uri("/version")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn forwarded_ip_follows_chi_realip_precedence() {
        let mut headers = HeaderMap::new();
        headers.insert("true-client-ip", HeaderValue::from_static("203.0.113.9"));
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.7"));
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("192.0.2.1, 192.0.2.2"),
        );
        assert_eq!(forwarded_ip(&headers), Some("203.0.113.9".to_string()));

        headers.remove("true-client-ip");
        assert_eq!(forwarded_ip(&headers), Some("198.51.100.7".to_string()));

        headers.remove("x-real-ip");
        assert_eq!(forwarded_ip(&headers), Some("192.0.2.1".to_string()));

        // An invalid first header is ignored entirely, like chi's RealIP.
        headers.insert("true-client-ip", HeaderValue::from_static("not-an-ip"));
        assert_eq!(forwarded_ip(&headers), None);
    }

    #[test]
    fn websocket_upgrade_predicate_matches_gorilla_token_lists() {
        let request = |connection: &[&str], upgrade: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in connection {
                headers.append(header::CONNECTION, HeaderValue::from_str(value).unwrap());
            }
            for value in upgrade {
                headers.append(header::UPGRADE, HeaderValue::from_str(value).unwrap());
            }
            is_websocket_upgrade(&headers)
        };

        assert!(request(&["keep-alive, Upgrade"], &["WebSocket"]));
        assert!(request(&["upgrade, keep-alive"], &["websocket"]));
        assert!(request(&["keep-alive", "Upgrade"], &["h2c", "websocket"]));
        assert!(request(&[" Upgrade "], &[" WebSocket "]));

        assert!(!request(&[], &["websocket"]));
        assert!(!request(&["keep-alive"], &["websocket"]));
        assert!(!request(&["notupgrade"], &["websocket"]));
        assert!(!request(&["upgrade"], &[]));
        assert!(!request(&["upgrade"], &["h2c"]));
    }

    #[test]
    fn listen_backlog_follows_somaxconn_with_a_sane_fallback() {
        let path = std::env::temp_dir().join(format!(
            "ua3f-api-somaxconn-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "2048\n").unwrap();
        assert_eq!(listen_backlog_from(path.to_str().unwrap()), 2048);
        // Go's maxListenerBacklog accepts values above 64 KiB; listen(2)
        // clamps them to the kernel somaxconn value. `dtoi` rejects values at
        // or above 0xFFFFFF.
        std::fs::write(&path, "70000\n").unwrap();
        assert_eq!(listen_backlog_from(path.to_str().unwrap()), 70000);
        for too_large in ["16777215\n", "2147483648\n"] {
            std::fs::write(&path, too_large).unwrap();
            assert_eq!(
                listen_backlog_from(path.to_str().unwrap()),
                FALLBACK_LISTEN_BACKLOG
            );
        }
        std::fs::write(&path, "0\n").unwrap();
        assert_eq!(
            listen_backlog_from(path.to_str().unwrap()),
            FALLBACK_LISTEN_BACKLOG
        );
        std::fs::write(&path, "-1\n").unwrap();
        assert_eq!(
            listen_backlog_from(path.to_str().unwrap()),
            FALLBACK_LISTEN_BACKLOG
        );
        std::fs::write(&path, "not-a-number\n").unwrap();
        assert_eq!(
            listen_backlog_from(path.to_str().unwrap()),
            FALLBACK_LISTEN_BACKLOG
        );
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            listen_backlog_from("/nonexistent/ua3f-somaxconn"),
            FALLBACK_LISTEN_BACKLOG
        );
        assert_eq!(FALLBACK_LISTEN_BACKLOG, 128);
        assert!(listen_backlog() > 0);
    }

    #[test]
    fn request_head_parser_tracks_body_length_and_chunking() {
        let plan = parse_request_head(
            b"GET /logs HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n\r\n",
        );
        assert_eq!(plan.body, BodyPlan::None);

        let plan = parse_request_head(b"POST /version HTTP/1.1\r\nContent-Length: 12\r\n\r\n");
        assert_eq!(plan.body, BodyPlan::Length(12));

        let plan =
            parse_request_head(b"POST /version HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(plan.body, BodyPlan::Chunked);

        let plan = parse_request_head(b"GET /version HTTP/1.1\r\nUpgrade: websocket\r\n\r\n");
        assert_eq!(plan.body, BodyPlan::None);
    }

    #[test]
    fn chunked_terminal_chunk_and_trailers_can_span_reads() {
        let feed = |parts: &[&[u8]]| {
            let mut phase = ChunkPhase::Size;
            let mut tail = Vec::new();
            let mut complete = false;
            for part in parts {
                complete = chunked_body_complete(&mut phase, &mut tail, part);
            }
            complete
        };

        // Plain terminal chunk split mid-marker.
        assert!(!feed(&[b"5\r\nhello\r\n0\r\n"]));
        assert!(feed(&[b"5\r\nhello\r\n0\r\n", b"\r\n"]));

        // `0\r\n\r\n` inside chunk data must not be mistaken for the end.
        assert!(!feed(&[b"5\r\n0\r\n\r\n\r\n"]));
        assert!(feed(&[b"5\r\n0\r\n\r\n\r\n", b"0\r\n\r\n"]));

        // Terminal chunk with trailer headers split at arbitrary points.
        assert!(!feed(&[b"0\r\nX-Checksum: ab"]));
        assert!(!feed(&[b"0\r\nX-Checksum: ab", b"c\r\n"]));
        assert!(feed(&[b"0\r\nX-Checksum: ab", b"c\r\n", b"\r\n"]));

        // Chunk extensions are allowed on the terminal chunk.
        assert!(feed(&[b"0;last=1\r\n\r\n"]));
    }

    async fn read_until(io: &mut TimeoutIo, marker: &[u8]) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buffer = [0u8; 256];
        while !received
            .windows(marker.len())
            .any(|window| window == marker)
        {
            let read = io.read(&mut buffer).await.expect("read");
            assert!(read > 0, "connection closed before {marker:?}");
            received.extend_from_slice(&buffer[..read]);
        }
        received
    }

    async fn read_http_response(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buffer = [0u8; 256];
        loop {
            if let Some(end) = find_header_end(&received) {
                let headers = String::from_utf8_lossy(&received[..end]).to_ascii_lowercase();
                let content_length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if received.len() >= end + content_length {
                    return received;
                }
            }
            let read = stream.read(&mut buffer).await.expect("read response");
            assert!(read > 0, "connection closed while reading the response");
            received.extend_from_slice(&buffer[..read]);
        }
    }

    #[tokio::test]
    async fn idle_deadline_starts_after_the_response_not_the_request() {
        // Scaled-down Go deadlines: the response takes 300 ms of the old
        // request-start idle budget (500 ms); only 200 ms would be left.
        let timeouts = Timeouts {
            header: Duration::from_secs(1),
            read: Duration::from_millis(100),
            idle: Duration::from_millis(500),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            stream
                .write_all(b"GET /logs HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("first request");
            // The `/logs` handler streams before its response finishes.
            tokio::time::sleep(Duration::from_millis(300)).await;
            // Then wait longer than the old request-start deadline allowed.
            tokio::time::sleep(Duration::from_millis(250)).await;
            stream
                .write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("second request");
        });

        let (stream, _) = listener.accept().await.expect("accept");
        let mut io = TimeoutIo::with_timeouts(stream, Arc::new(AtomicBool::new(false)), timeouts);
        let received = read_until(&mut io, b"\r\n\r\n").await;
        assert!(String::from_utf8_lossy(&received).starts_with("GET /logs"));

        // No read is pending while the handler streams; the old idle deadline
        // was already running from the request start.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let received = read_until(&mut io, b"\r\n\r\n").await;
        assert!(String::from_utf8_lossy(&received).starts_with("GET /version"));
        client.await.expect("client");
    }

    #[tokio::test]
    async fn chunked_request_trailer_ends_the_body_deadline() {
        let timeouts = Timeouts {
            header: Duration::from_secs(1),
            read: Duration::from_millis(300),
            idle: Duration::from_millis(800),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
            stream
                .write_all(
                    b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n\
                      5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n",
                )
                .await
                .expect("chunked request");
            // Longer than the 300 ms request-body deadline; the terminal chunk
            // and trailer already ended the body, so this is idle time.
            tokio::time::sleep(Duration::from_millis(400)).await;
            stream
                .write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .expect("second request");
        });

        let (stream, _) = listener.accept().await.expect("accept");
        let mut io = TimeoutIo::with_timeouts(stream, Arc::new(AtomicBool::new(false)), timeouts);
        let received = read_until(&mut io, b"X-Checksum: abc\r\n\r\n").await;
        assert!(String::from_utf8_lossy(&received).contains("Transfer-Encoding: chunked"));

        tokio::time::sleep(Duration::from_millis(400)).await;

        let received = read_until(&mut io, b"\r\n\r\n").await;
        assert!(String::from_utf8_lossy(&received).starts_with("GET /version"));
        client.await.expect("client");
    }

    async fn slow_handler() -> &'static str {
        tokio::time::sleep(Duration::from_millis(300)).await;
        "slow"
    }

    async fn start_connection_server(
        router: Router,
        timeouts: Timeouts,
    ) -> (
        tokio::net::TcpStream,
        tokio::task::JoinHandle<()>,
        watch::Sender<bool>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        // Connect before accepting: both ends run on this test's task.
        let client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (stream, peer) = listener.accept().await.expect("accept");
        let server = tokio::spawn(serve_api_connection_with_timeouts(
            stream,
            peer,
            router,
            shutdown_rx,
            timeouts,
        ));
        (client, server, shutdown_tx)
    }

    #[tokio::test]
    async fn keep_alive_survives_idle_time_after_a_slow_response() {
        let timeouts = Timeouts {
            header: Duration::from_secs(1),
            read: Duration::from_millis(100),
            idle: Duration::from_millis(600),
        };
        let router = Router::new().route("/slow", get(slow_handler));
        let (mut client, server, shutdown_tx) = start_connection_server(router, timeouts).await;

        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("first request");
        let response =
            tokio::time::timeout(Duration::from_secs(5), read_http_response(&mut client))
                .await
                .expect("first response timed out");
        assert!(response.starts_with(b"HTTP/1.1 200"), "first response");

        // Scaled Go scenario: the response took 300 ms of the old 600 ms
        // request-start idle budget. Waiting 350 ms more must still succeed
        // because the 60 s (here 600 ms) window starts after the response.
        tokio::time::sleep(Duration::from_millis(350)).await;
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("second request");
        let response =
            tokio::time::timeout(Duration::from_secs(5), read_http_response(&mut client))
                .await
                .expect("second response timed out");
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "second response on the same keep-alive connection: {}",
            String::from_utf8_lossy(&response)
        );

        drop(client);
        drop(shutdown_tx);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server task timed out")
            .expect("server task");
    }

    #[tokio::test]
    async fn idle_connection_is_closed_after_the_response_timeout() {
        let timeouts = Timeouts {
            header: Duration::from_secs(1),
            read: Duration::from_millis(100),
            idle: Duration::from_millis(200),
        };
        let router = Router::new().route("/slow", get(slow_handler));
        let (mut client, server, shutdown_tx) = start_connection_server(router, timeouts).await;

        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("request");
        let response =
            tokio::time::timeout(Duration::from_secs(5), read_http_response(&mut client))
                .await
                .expect("response timed out");
        assert!(response.starts_with(b"HTTP/1.1 200"), "response");

        // The idle deadline is armed after the response write and must close
        // the connection even though the client sends nothing more.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut buffer = [0u8; 8];
        let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer)).await;
        assert!(
            matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
            "expected the idle connection to be closed, got {closed:?}"
        );

        drop(client);
        drop(shutdown_tx);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server task timed out")
            .expect("server task");
    }
}
