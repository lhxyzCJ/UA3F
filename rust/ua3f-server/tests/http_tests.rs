//! Tests for the HTTP proxy server mode.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use ua3f_core::common::Server;
use ua3f_core::config::{Config, RewriteMode, Rule};
use ua3f_core::statistics::Recorder;
use ua3f_rewrite::rewrite::new_rewriter;

use ua3f_server::http::HttpServer;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    port
}

fn base_config(port: u16) -> Config {
    Config {
        bind_address: "127.0.0.1".to_string(),
        port: i32::from(port),
        ..Default::default()
    }
}

fn start_server(cfg: Config) -> HttpServer {
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let mut server = HttpServer::new(Arc::new(cfg), rewriter, recorder, None);
    server.start().expect("start");
    server
}

async fn read_until(stream: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if received.windows(needle.len()).any(|window| window == needle) {
            return received;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return received;
        }
        match tokio::time::timeout(remaining, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => return received,
            Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
            Ok(Err(_)) => return received,
            Err(_) => return received,
        }
    }
}

#[tokio::test]
async fn http_proxy_forwards_request_and_response() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let read = stream.read(&mut buffer).await.expect("read request");
        let request = String::from_utf8_lossy(&buffer[..read]).to_string();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .expect("write response");
        request
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let response = read_until(&mut client, b"hello").await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK"), "response: {text}");
    assert!(text.ends_with("hello"), "response: {text}");

    let upstream_request = upstream_task.await.expect("upstream task");
    assert!(upstream_request.contains("GET /hello HTTP/1.1"), "request: {upstream_request}");
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_rewrites_user_agent() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let read = stream.read(&mut buffer).await.expect("read request");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        String::from_utf8_lossy(&buffer[..read]).to_string()
    });

    let port = free_port();
    let mut cfg = base_config(port);
    cfg.rewrite_mode = RewriteMode::Rule;
    cfg.header_rules = vec![Rule {
        rule_type: "HEADER-KEYWORD".to_string(),
        match_header: "User-Agent".to_string(),
        match_value: "curl".to_string(),
        action: "REPLACE".to_string(),
        rewrite_header: "User-Agent".to_string(),
        rewrite_value: "FFF".to_string(),
        rewrite_direction: "REQUEST".to_string(),
        ..Default::default()
    }];
    let mut server = start_server(cfg);
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nUser-Agent: curl/8.0\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let response = read_until(&mut client, b"ok").await;
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));

    let upstream_request = upstream_task.await.expect("upstream task");
    let text = upstream_request.to_lowercase();
    assert!(text.contains("user-agent: fff"), "request: {upstream_request}");
    assert!(!text.contains("curl/8.0"), "request: {upstream_request}");
    server.close().expect("close");
}

#[tokio::test]
async fn connect_request_is_tunneled() {
    let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
    let echo_port = echo.local_addr().expect("addr").port();
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.expect("accept");
        let mut buffer = [0u8; 1024];
        let read = stream.read(&mut buffer).await.expect("read");
        stream.write_all(&buffer[..read]).await.expect("write");
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
    let connect = format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
    client.write_all(connect.as_bytes()).await.expect("write connect");
    let established = read_until(&mut client, b"\r\n\r\n").await;
    assert!(
        String::from_utf8_lossy(&established).starts_with("HTTP/1.1 200"),
        "response: {}",
        String::from_utf8_lossy(&established)
    );
    client.write_all(b"ping").await.expect("write payload");
    let echoed = read_until(&mut client, b"ping").await;
    assert!(echoed.ends_with(b"ping"), "echoed: {echoed:?}");
    let _ = echo_task.await;
    server.close().expect("close");
}

#[tokio::test]
async fn head_response_is_forwarded_without_waiting_for_a_body() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await.expect("read request");
        // A HEAD response carries Content-Length but no body, and the origin
        // may keep the connection open.
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
            .await
            .expect("write response");
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.expect("connect");
    let request = format!(
        "HEAD http://127.0.0.1:{upstream_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write request");
    let response = read_until(&mut client, b"\r\n\r\n").await;
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"),
        "response: {:?}",
        String::from_utf8_lossy(&response)
    );
    drop(client);
    server.close().expect("close");
    let _ = upstream_task.await;
}
