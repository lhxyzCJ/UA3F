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
    // Go's `IsWebSocketUpgrade` only checks `Upgrade: websocket`; a request
    // missing the handshake key reaches `Upgrader.Upgrade`, which answers 400.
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
