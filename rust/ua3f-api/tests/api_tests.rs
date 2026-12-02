//! Lifecycle tests for the API server (Go `internal/api`).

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

#[tokio::test]
async fn empty_host_api_server_binds_wildcard() {
    // Go's `net.Listen("tcp", ":port")` treats an empty host as unspecified
    // (dual-stack `[::]` on Linux). Port 0 lets the OS pick a free port.
    let cfg = Config {
        api_server: ":0".to_string(),
        ..Default::default()
    };
    let broadcaster = Arc::new(Broadcaster::new());
    let mut server = ApiServer::new("test", cfg, broadcaster);
    server.start().await.expect("empty-host bind");
    server.close().await;
}

#[tokio::test]
async fn close_terminates_long_lived_log_streams() {
    let port = free_port();
    let cfg = Config {
        api_server: format!("127.0.0.1:{port}"),
        ..Default::default()
    };
    let broadcaster = Arc::new(Broadcaster::new());
    let mut server = ApiServer::new("test", cfg, broadcaster);
    server.start().await.expect("start");

    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client
        .write_all(b"GET /logs HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write request");
    let mut buffer = [0u8; 1024];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buffer))
        .await
        .expect("timeout")
        .expect("read");
    assert!(read > 0, "expected response headers");

    // Go bounds `httpServer.Shutdown` with a 5 s timeout; the Rust port must
    // not block forever on the endless `/logs` stream.
    tokio::time::timeout(Duration::from_secs(3), server.close())
        .await
        .expect("close must not hang");
}
