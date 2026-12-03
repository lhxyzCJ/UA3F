//! `/logs` WebSocket upgrade rejection parity (Go `internal/api/logs.go`).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use ua3f_api::api::ApiServer;
use ua3f_core::config::Config;
use ua3f_core::log::Broadcaster;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    port
}

async fn start() -> (u16, ApiServer) {
    let port = free_port();
    let cfg = Config {
        api_server: format!("127.0.0.1:{port}"),
        ..Default::default()
    };
    let mut server = ApiServer::new("test", cfg, Arc::new(Broadcaster::new()));
    server.start().await.expect("start");
    (port, server)
}

async fn status_line(port: u16, request: &[u8]) -> String {
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client.write_all(request).await.expect("write");
    let mut buffer = [0u8; 1024];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buffer))
        .await
        .expect("timeout")
        .expect("read");
    let text = String::from_utf8_lossy(&buffer[..read]).into_owned();
    text.lines().next().unwrap_or_default().to_string()
}

#[tokio::test]
async fn malformed_websocket_upgrade_is_rejected() {
    // Both upgrade token lists are present, so Go calls `Upgrader.Upgrade`,
    // which answers 400 because the handshake key is missing.
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await;
    assert!(
        status.starts_with("HTTP/1.1 400") || status.starts_with("HTTP/1.1 426"),
        "expected a WebSocket handshake rejection, got {status:?}"
    );
    server.close().await;
}

#[tokio::test]
async fn plain_logs_request_still_streams_chunked() {
    let (port, mut server) = start().await;
    let status = status_line(port, b"GET /logs HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    server.close().await;
}

#[tokio::test]
async fn malformed_upgrade_with_comma_token_lists_is_rejected() {
    // Gorilla checks both token lists; `keep-alive, Upgrade` contains the
    // `upgrade` token, so this reaches `Upgrader.Upgrade` and fails the
    // handshake because there is no `Sec-WebSocket-Key`.
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\n\r\n",
    )
    .await;
    assert!(
        status.starts_with("HTTP/1.1 400") || status.starts_with("HTTP/1.1 426"),
        "expected a WebSocket handshake rejection, got {status:?}"
    );
    server.close().await;
}

#[tokio::test]
async fn upgrade_header_without_connection_token_streams_chunked() {
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    server.close().await;
}

#[tokio::test]
async fn connection_token_without_upgrade_header_streams_chunked() {
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\n\r\n",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    server.close().await;
}

#[tokio::test]
async fn repeated_connection_header_lines_are_tokenized() {
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await;
    assert!(
        status.starts_with("HTTP/1.1 400") || status.starts_with("HTTP/1.1 426"),
        "expected a WebSocket handshake rejection, got {status:?}"
    );
    server.close().await;
}

#[tokio::test]
async fn repeated_upgrade_header_lines_are_tokenized() {
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nUpgrade: websocket\r\n\r\n",
    )
    .await;
    assert!(
        status.starts_with("HTTP/1.1 400") || status.starts_with("HTTP/1.1 426"),
        "expected a WebSocket handshake rejection, got {status:?}"
    );
    server.close().await;
}

#[tokio::test]
async fn token_list_upgrade_with_valid_key_uses_the_extractor_rejection() {
    // Go's token predicate accepts `Upgrade: h2c, websocket`, but axum's
    // extractor requires the whole header to equal `websocket`. Predicate true
    // plus an extractor error therefore returns the handshake rejection.
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: h2c, websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await;
    assert!(
        status.starts_with("HTTP/1.1 400") || status.starts_with("HTTP/1.1 426"),
        "expected a WebSocket handshake rejection, got {status:?}"
    );
    server.close().await;
}

#[tokio::test]
async fn connection_notupgrade_with_valid_key_is_not_upgraded() {
    // Axum's extractor does a substring check for `upgrade` and accepts
    // `notupgrade`, but gorilla's token-list predicate does not. Go streams
    // chunked logs, so the extractor must not decide the branch.
    let (port, mut server) = start().await;
    let status = status_line(
        port,
        b"GET /logs HTTP/1.1\r\nHost: localhost\r\nConnection: notupgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    server.close().await;
}

#[tokio::test]
async fn failed_headers_are_closed_after_the_header_read_timeout() {
    let (port, mut server) = start().await;
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let started = std::time::Instant::now();
    let mut buffer = [0u8; 64];
    let _ = tokio::time::timeout(Duration::from_secs(8), client.read(&mut buffer))
        .await
        .expect("connection without headers must be closed");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(4_000),
        "closed too early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(7),
        "header read timeout was not enforced: {elapsed:?}"
    );
    server.close().await;
}

#[tokio::test]
async fn logs_stream_remains_open_past_the_header_read_timeout() {
    let (port, mut server) = start().await;
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client
        .write_all(b"GET /logs HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write");
    let mut buffer = [0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buffer))
        .await
        .expect("response headers")
        .expect("read");
    assert!(
        String::from_utf8_lossy(&buffer[..read]).starts_with("HTTP/1.1 200"),
        "unexpected response: {:?}",
        String::from_utf8_lossy(&buffer[..read])
    );

    tokio::time::sleep(Duration::from_secs(6)).await;
    match tokio::time::timeout(Duration::from_secs(1), client.read(&mut buffer)).await {
        // Still streaming (a log line arrived) or still connected (no data in
        // the one-second probe).
        Ok(Ok(read)) if read > 0 => {}
        Err(_) => {}
        Ok(other) => panic!("logs stream closed after headers: {other:?}"),
    }
    server.close().await;
}
