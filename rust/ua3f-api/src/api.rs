//! Port of `internal/api/` (`api.go`, `logs.go`, `routes.go`).

use std::convert::Infallible;
use std::io;
use std::sync::{Arc, RwLock};

use axum::body::{Body, Bytes};
use axum::extract::ws::{rejection::WebSocketUpgradeRejection, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio_stream::wrappers::UnboundedReceiverStream;

use ua3f_core::common::{Restartable, Rewriter, Server, ServerError};
use ua3f_core::config::{Config, ConfigError};
use ua3f_core::log::Broadcaster;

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

    pub fn set_server(&self, server: SharedServer) {
        *self.server.try_lock().expect("server handle not set during startup") = Some(server);
    }

    pub fn set_desync(&self, desync: SharedRestartable) {
        *self.desync.try_lock().expect("desync handle not set during startup") = Some(desync);
    }

    pub fn set_helper(&self, helper: SharedRestartable) {
        *self.helper.try_lock().expect("helper handle not set during startup") = Some(helper);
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
    pub fn new(
        version: impl Into<String>,
        cfg: Config,
        log_broadcaster: Arc<Broadcaster>,
    ) -> Self {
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
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .map_err(|source| ApiError::Listen {
                addr: addr.clone(),
                source,
            })?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        self.shutdown = Some(shutdown_tx);

        log::info!("api-server started addr={addr}");
        let handle = tokio::spawn(async move {
            let result = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
            if let Err(error) = result {
                log::error!("api-server serve error: {error}");
            }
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
pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/version", get(version))
        .route("/config", get(config))
        .route("/rules", get(rules))
        .route("/rules/header", get(header_rules))
        .route("/rules/body", get(body_rules))
        .route("/rules/redirect", get(redirect_rules))
        .route("/logs", get(logs))
        .route("/restart", get(restart))
        .route("/debug/pprof", get(pprof_not_implemented))
        .route("/debug/pprof/{*rest}", get(pprof_not_implemented))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(middleware::from_fn(logging_middleware))
        .with_state(state)
}

async fn version(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    Json(json!({ "version": state.version }))
}

async fn config(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let cfg = state.current_config();
    Json(cfg.to_api_json())
}

/// Go returns a nil slice as JSON `null`; mirror that for empty lists. The
/// RULE rewriter always owns non-nil rule-engine slices, so its empty engines
/// marshal as `[]` instead.
fn rule_list_json(rules: Vec<serde_json::Value>, rule_mode: bool) -> serde_json::Value {
    if rules.is_empty() && !rule_mode {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(rules)
    }
}

async fn rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rule_mode = is_rule_mode(&state);
    let (header, body, redirect) = rule_lists(&state).await;
    Json(json!({
        "header": rule_list_json(header, rule_mode),
        "body": rule_list_json(body, rule_mode),
        "redirect": rule_list_json(redirect, rule_mode),
    }))
}

fn is_rule_mode(state: &ApiState) -> bool {
    state.current_config().rewrite_mode == ua3f_core::config::RewriteMode::Rule
}

async fn header_rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rule_mode = is_rule_mode(&state);
    let (header, _, _) = rule_lists(&state).await;
    Json(rule_list_json(header, rule_mode))
}

async fn body_rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rule_mode = is_rule_mode(&state);
    let (_, body, _) = rule_lists(&state).await;
    Json(rule_list_json(body, rule_mode))
}

async fn redirect_rules(State(state): State<Arc<ApiState>>) -> Json<serde_json::Value> {
    let rule_mode = is_rule_mode(&state);
    let (_, _, redirect) = rule_lists(&state).await;
    Json(rule_list_json(redirect, rule_mode))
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
        Ok(()) => (StatusCode::OK, "success").into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()).into_response(),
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

async fn pprof_not_implemented() -> Response {
    (
        StatusCode::NOT_IMPLEMENTED,
        "pprof is a Go runtime feature; the Rust port does not provide it\n",
    )
        .into_response()
}

async fn logs(
    State(state): State<Arc<ApiState>>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    match ws {
        Ok(ws) => ws.on_upgrade(move |socket| handle_websocket(socket, state)),
        Err(_) => handle_chunked(state),
    }
}

async fn handle_websocket(mut socket: WebSocket, state: Arc<ApiState>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    spawn_broadcast_forwarder(
        state.log_broadcaster.clone(),
        tx,
        state.shutting_down(),
    );

    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some(message) = message else { break };
                let text = String::from_utf8_lossy(&message).into_owned();
                if socket.send(Message::Text(text.into())).await.is_err() {
                    break;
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
    tokio::task::spawn_blocking(move || {
        while !shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(message) => {
                    if tx.send(Ok(Bytes::from(message))).is_err() {
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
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
    tokio::task::spawn_blocking(move || {
        while !shutting_down.load(std::sync::atomic::Ordering::SeqCst) {
            match receiver.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(message) => {
                    if tx.send(message).is_err() {
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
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
        (
            StatusCode::UNAUTHORIZED,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"unauthorized"}"#,
        )
            .into_response()
    }
}

fn extract_token(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    if let Some(authorization) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        if let Some(token) = authorization.strip_prefix("Bearer ") {
            return Some(token.to_string());
        }
        if !authorization.is_empty() {
            return Some(authorization.to_string());
        }
    }

    let query = query?;
    form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "secret")
        .map(|(_, value)| value.into_owned())
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.ct_eq(right).into()
}

/// `slogMiddleware`.
async fn logging_middleware(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let user_agent = request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();

    let response = next.run(request).await;
    log::info!(
        "api-server request method={method} path={path} user-agent={user_agent} status={}",
        response.status().as_u16()
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    use ua3f_core::common::ServerError;
    use ua3f_core::config::{Rule, RewriteMode};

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

    fn stub_state_with_rewriter() -> (Arc<ApiState>, Arc<AtomicUsize>) {
        let cfg = rule_config();
        let state = test_state(cfg.clone());
        let restarts = Arc::new(AtomicUsize::new(0));
        let rewriter = ua3f_rewrite::rewrite::new_rewriter(&cfg, None).unwrap();
        let server: SharedServer = Arc::new(AsyncMutex::new(Box::new(StubServer {
            rewriter: Some(rewriter),
            restarts: restarts.clone(),
        })));
        state.set_server(server);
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
        let (state, _) = stub_state_with_rewriter();
        let (status, value) = get_json(state.clone(), "/rules").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["header"].as_array().unwrap().len(), 1);
        assert_eq!(value["header"][0]["type"], "HEADER-KEYWORD");
        assert_eq!(value["header"][0]["header"], "User-Agent");
        assert_eq!(value["header"][0]["action"]["type"], "REPLACE");
        // The RULE rewriter owns non-nil empty engines, so empty lists are
        // `[]`; GLOBAL/DIRECT return nil and marshal as `null`.
        assert_eq!(value["body"], serde_json::json!([]));
        assert_eq!(value["redirect"], serde_json::json!([]));

        let (status, value) = get_json(state, "/rules/header").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value.as_array().unwrap().len(), 1);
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
    async fn restart_reloads_config_and_restarts_the_server() {
        let (state, restarts) = stub_state_with_rewriter();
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
        assert_eq!(restarts.load(Ordering::SeqCst), 1);
        assert_eq!(state.current_config().port, 9999);
    }

    #[tokio::test]
    async fn restart_without_loader_is_an_error() {
        let (state, _) = stub_state_with_rewriter();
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
}
