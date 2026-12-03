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

async fn read_until<R: tokio::io::AsyncRead + Unpin>(stream: &mut R, needle: &[u8]) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if received
            .windows(needle.len())
            .any(|window| window == needle)
        {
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
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let response = read_until(&mut client, b"hello").await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK"), "response: {text}");
    assert!(text.ends_with("hello"), "response: {text}");

    let upstream_request = upstream_task.await.expect("upstream task");
    assert!(
        upstream_request.contains("GET /hello HTTP/1.1"),
        "request: {upstream_request}"
    );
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
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nUser-Agent: curl/8.0\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let response = read_until(&mut client, b"ok").await;
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));

    let upstream_request = upstream_task.await.expect("upstream task");
    let text = upstream_request.to_lowercase();
    assert!(
        text.contains("user-agent: fff"),
        "request: {upstream_request}"
    );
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
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let connect =
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
    client
        .write_all(connect.as_bytes())
        .await
        .expect("write connect");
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
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "HEAD http://127.0.0.1:{upstream_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write request");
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

async fn read_to_eof<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(read)) => received.extend_from_slice(&buffer[..read]),
        }
    }
    received
}

fn decode_chunked_body(mut body: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("chunk size line");
        let size = usize::from_str_radix(
            std::str::from_utf8(&body[..line_end])
                .expect("chunk size utf8")
                .trim(),
            16,
        )
        .expect("chunk size hex");
        body = &body[line_end + 2..];
        if size == 0 {
            return decoded;
        }
        decoded.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

async fn request_on_new_connection(port: u16, request: &str) -> Vec<u8> {
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let response = read_until(&mut client, b"\r\n\r\n").await;
    drop(client);
    response
}

#[tokio::test]
async fn http_proxy_only_accepts_absolute_http_targets() {
    // Go's http.DefaultTransport rejects these forms; the handler returns and
    // net/http writes an implicit empty 200 without dialing. The Host header
    // points at a live listener so a fallback dial would be observable.
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();

    let port = free_port();
    let mut server = start_server(base_config(port));

    let cases = [
        format!("GET /origin HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"),
        format!("OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"),
        format!("GET example.com:80 HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"),
        format!("GET ftp://127.0.0.1:{upstream_port}/file HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"),
    ];
    for request in cases {
        let response = request_on_new_connection(port, &request).await;
        let text = String::from_utf8_lossy(&response).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            "request: {request:?} response: {text:?}"
        );
    }

    let accepted = tokio::time::timeout(Duration::from_millis(300), upstream.accept()).await;
    assert!(
        accepted.is_err(),
        "non-absolute proxy target must not dial the origin"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_strips_userinfo_from_target() {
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
    let mut server = start_server(base_config(port));
    let request = format!(
        "GET http://user:pass@127.0.0.1:{upstream_port}/secret HTTP/1.1\r\nHost: ignored.example\r\n\r\n"
    );
    let response = request_on_new_connection(port, &request).await;
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));

    let upstream_request = upstream_task.await.expect("upstream task");
    assert!(
        upstream_request.starts_with("GET /secret HTTP/1.1\r\n"),
        "request: {upstream_request:?}"
    );
    let lower = upstream_request.to_lowercase();
    assert!(
        lower.contains(&format!("host: 127.0.0.1:{upstream_port}")),
        "request: {upstream_request:?}"
    );
    assert!(
        !lower.contains("user:pass"),
        "request: {upstream_request:?}"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_malformed_request_gets_http_error_400() {
    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client
        .write_all(b"BOGUS\r\n\r\n")
        .await
        .expect("write malformed request");
    let response = read_to_eof(&mut client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text:?}");
    assert!(
        text.to_lowercase()
            .contains("content-type: text/plain; charset=utf-8"),
        "{text:?}"
    );
    assert!(
        text.to_lowercase()
            .contains("x-content-type-options: nosniff"),
        "{text:?}"
    );
    assert!(text.ends_with("Bad Request\n"), "{text:?}");
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_oversized_headers_get_431() {
    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let mut request = b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: example\r\nX-Big: ".to_vec();
    let payload_start = request.len();
    request.resize(payload_start + 1024 * 1024 + 1024, b'a');
    request.extend_from_slice(b"\r\n\r\n");
    let _ = client.write_all(&request).await;
    let response = read_to_eof(&mut client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        "{text:?}"
    );
    assert!(
        text.to_lowercase()
            .contains("x-content-type-options: nosniff"),
        "{text:?}"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_unsupported_version_gets_505() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let port = free_port();
    let mut server = start_server(base_config(port));
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/ HTTP/2.0\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    let response = request_on_new_connection(port, &request).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 505 HTTP Version Not Supported\r\n"),
        "{text:?}"
    );
    let accepted = tokio::time::timeout(Duration::from_millis(300), upstream.accept()).await;
    assert!(accepted.is_err(), "unsupported version must not dial");
    server.close().expect("close");
}

#[tokio::test]
async fn connect_dial_failure_uses_http_error_shape() {
    let unused_port = free_port();
    let port = free_port();
    let mut server = start_server(base_config(port));
    let request = format!(
        "CONNECT 127.0.0.1:{unused_port} HTTP/1.1\r\nHost: 127.0.0.1:{unused_port}\r\n\r\n"
    );
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    client
        .write_all(request.as_bytes())
        .await
        .expect("write connect");
    let response = read_to_eof(&mut client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "{text:?}"
    );
    let lower = text.to_lowercase();
    assert!(
        lower.contains("content-type: text/plain; charset=utf-8"),
        "{text:?}"
    );
    assert!(
        lower.contains("x-content-type-options: nosniff"),
        "{text:?}"
    );
    assert!(text.ends_with('\n'), "{text:?}");
    server.close().expect("close");
}

#[tokio::test]
async fn close_delimited_response_closes_the_client_connection() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await.expect("read request");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nclose-delimited")
            .await
            .expect("write response");
        stream.shutdown().await.expect("shutdown");
        tokio::time::sleep(Duration::from_millis(500)).await;
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/stream HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let response = read_until(&mut client, b"close-delimited").await;
    let text = String::from_utf8_lossy(&response).to_lowercase();
    assert!(text.contains("connection: close"), "{text:?}");
    assert!(!text.contains("content-length:"), "{text:?}");
    let mut byte = [0u8; 1];
    let eof = tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte)).await;
    assert!(
        matches!(eof, Ok(Ok(0))),
        "client connection stayed open: {eof:?}"
    );
    server.close().expect("close");
    let _ = upstream_task.await;
}

#[tokio::test]
async fn connect_tunnel_exposes_client_address_to_src_ip_rules() {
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
        rule_type: "SRC-IP".to_string(),
        match_value: "127.0.0.1/32".to_string(),
        action: "REPLACE".to_string(),
        rewrite_header: "X-Client".to_string(),
        rewrite_value: "matched".to_string(),
        rewrite_direction: "REQUEST".to_string(),
        ..Default::default()
    }];
    let mut server = start_server(cfg);

    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let connect = format!(
        "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client
        .write_all(connect.as_bytes())
        .await
        .expect("write connect");
    let established = read_until(&mut client, b"\r\n\r\n").await;
    assert!(
        String::from_utf8_lossy(&established).starts_with("HTTP/1.1 200"),
        "response: {}",
        String::from_utf8_lossy(&established)
    );
    client
        .write_all(b"GET /tunnel HTTP/1.1\r\nHost: tunnel.example\r\n\r\n")
        .await
        .expect("write tunneled request");

    let upstream_request = upstream_task.await.expect("upstream task");
    let lower = upstream_request.to_lowercase();
    assert!(
        lower.contains("x-client: matched"),
        "SRC-IP rule did not see the CONNECT peer: {upstream_request:?}"
    );
    drop(client);
    server.close().expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_waits_for_in_flight_http_handler() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await.expect("read request");
        let _ = started_tx.send(());
        tokio::time::sleep(Duration::from_millis(400)).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/slow HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    started_rx.await.expect("upstream started");

    let began = std::time::Instant::now();
    server.close().expect("close");
    let elapsed = began.elapsed();
    assert!(
        elapsed >= Duration::from_millis(200),
        "close did not wait for the in-flight handler: {elapsed:?}"
    );

    let response = read_until(&mut client, b"ok").await;
    assert!(
        String::from_utf8_lossy(&response).contains("200 OK"),
        "response: {:?}",
        String::from_utf8_lossy(&response)
    );
    let _ = upstream_task.await;
}

#[tokio::test]
async fn restart_construction_failure_keeps_old_server_serving() {
    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut bad = base_config(port);
    bad.rewrite_mode = RewriteMode::Rule;
    bad.header_rules_json = "{not valid json".to_string();

    let result = server.restart(&bad);
    assert!(result.is_err(), "restart should fail on invalid rules JSON");

    // The old listener must still be bound and serving.
    let response =
        request_on_new_connection(port, "GET /still-alive HTTP/1.1\r\nHost: example\r\n\r\n").await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        "old server stopped serving: {text:?}"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_strips_hop_by_hop_headers_in_both_directions() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 8192];
        let read = stream.read(&mut buffer).await.expect("read request");
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Connection: X-Resp-Hop, keep-alive\r\n\
                  X-Resp-Hop: secret\r\n\
                  Proxy-Connection: keep-alive\r\n\
                  Keep-Alive: timeout=5\r\n\
                  Proxy-Authenticate: Basic realm=\"upstream\"\r\n\
                  TE: trailers\r\n\
                  Trailer: X-Trailer\r\n\
                  Upgrade: websocket\r\n\
                  X-Resp-End: kept\r\n\
                  Content-Length: 2\r\n\r\nok",
            )
            .await
            .expect("write response");
        String::from_utf8_lossy(&buffer[..read]).to_string()
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/ HTTP/1.1\r\n\
         Host: 127.0.0.1:{upstream_port}\r\n\
         Connection: X-Hop, keep-alive\r\n\
         X-Hop: secret\r\n\
         Proxy-Connection: keep-alive\r\n\
         Keep-Alive: timeout=5\r\n\
         Proxy-Authorization: Basic c2VjcmV0\r\n\
         TE: trailers\r\n\
         Trailer: X-Trailer\r\n\
         Upgrade: websocket\r\n\
         X-End-To-End: kept\r\n\r\n"
    );
    let response = request_on_new_connection(port, &request).await;
    let response_text = String::from_utf8_lossy(&response).to_lowercase();
    for name in [
        "connection:",
        "x-hop:",
        "proxy-connection:",
        "keep-alive:",
        "proxy-authenticate:",
        "te:",
        "trailer:",
        "upgrade:",
    ] {
        assert!(
            !response_text.contains(&format!("\r\n{name}")),
            "response still carries {name}: {response_text:?}"
        );
    }
    assert!(
        response_text.contains("\r\nx-resp-end: kept\r\n"),
        "end-to-end response header was dropped: {response_text:?}"
    );
    assert!(
        !response_text.contains("x-resp-hop"),
        "Connection-named response header was not removed: {response_text:?}"
    );

    let upstream_request = upstream_task.await.expect("upstream task");
    let upstream_text = upstream_request.to_lowercase();
    for name in [
        "connection:",
        "x-hop:",
        "proxy-connection:",
        "keep-alive:",
        "proxy-authorization:",
        "te:",
        "trailer:",
        "upgrade:",
    ] {
        assert!(
            !upstream_text.contains(&format!("\r\n{name}")),
            "upstream request still carries {name}: {upstream_request:?}"
        );
    }
    assert!(
        upstream_text.contains("\r\nx-end-to-end: kept\r\n"),
        "end-to-end request header was dropped: {upstream_request:?}"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_auto_gzip_decompresses_the_upstream_body() {
    let compressed = ua3f_core::common::encode_body(b"hello gzip", "gzip").expect("gzip");
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 8192];
        let read = stream.read(&mut buffer).await.expect("read request");
        let request = String::from_utf8_lossy(&buffer[..read]).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write head");
        stream.write_all(&compressed).await.expect("write body");
        request
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/gzip HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let response = read_to_eof(&mut client).await;
    let head_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head");
    let response_text = String::from_utf8_lossy(&response[..head_end]).to_lowercase();
    assert!(
        !response_text.contains("content-encoding:"),
        "auto-gzip response kept Content-Encoding: {response_text:?}"
    );
    assert!(
        response_text.contains("transfer-encoding: chunked"),
        "auto-gzip response was not re-framed: {response_text:?}"
    );
    let body = decode_chunked_body(&response[head_end + 4..]);
    assert_eq!(body, b"hello gzip");

    let upstream_request = upstream_task.await.expect("upstream task");
    let upstream_text = upstream_request.to_lowercase();
    assert!(
        upstream_text.contains("\r\naccept-encoding: gzip\r\n"),
        "transport did not request gzip: {upstream_request:?}"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn buffered_response_body_failure_returns_bad_gateway() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await.expect("read request");
        // One byte over the 64 MiB buffered-body cap; the cap is checked from
        // the head, so no such body needs to be sent or allocated.
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 67108865\r\n\r\n",
            )
            .await
            .expect("write response head");
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/gzip HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let response = read_to_eof(&mut client).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "response: {text:?}"
    );
    assert!(
        text.to_lowercase().contains("\r\nconnection: close\r\n"),
        "response: {text:?}"
    );
    assert!(text.ends_with("Bad Gateway\n"), "response: {text:?}");
    server.close().expect("close");
    let _ = upstream_task.await;
}

#[tokio::test]
async fn http_proxy_expect_continue_waits_for_acceptance_then_forwards_body() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        while !received.windows(5).any(|window| window == b"hello") {
            let read = stream.read(&mut buffer).await.expect("read request");
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        String::from_utf8_lossy(&received).to_string()
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write headers");
    let interim = read_until(&mut client, b"\r\n\r\n").await;
    assert_eq!(
        interim, b"HTTP/1.1 100 Continue\r\n\r\n",
        "proxy must answer 100 only after the rules accept the request"
    );
    client.write_all(b"hello").await.expect("write body");

    let response = read_until(&mut client, b"ok").await;
    assert!(
        String::from_utf8_lossy(&response).contains("200 OK"),
        "response: {:?}",
        String::from_utf8_lossy(&response)
    );
    let upstream_request = upstream_task.await.expect("upstream task");
    let lower = upstream_request.to_lowercase();
    assert!(lower.contains("content-length: 5"), "{upstream_request:?}");
    assert!(
        !lower.contains("expect:"),
        "proxy removed Expect before forwarding: {upstream_request:?}"
    );
    assert!(upstream_request.contains("hello"), "{upstream_request:?}");
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_expect_continue_reject_gets_no_interim_response() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();

    let port = free_port();
    let mut cfg = base_config(port);
    cfg.rewrite_mode = RewriteMode::Rule;
    cfg.header_rules = vec![Rule {
        rule_type: "HEADER-KEYWORD".to_string(),
        match_header: "User-Agent".to_string(),
        match_value: "curl".to_string(),
        action: "REJECT".to_string(),
        rewrite_direction: "REQUEST".to_string(),
        ..Default::default()
    }];
    let mut server = start_server(cfg);
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nUser-Agent: curl/8.0\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write headers");
    let response = read_until(&mut client, b"\r\n\r\n").await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 503 Service Unavailable"),
        "Reject must answer without a 100: {text:?}"
    );
    assert!(!text.contains("100 Continue"), "{text:?}");
    assert!(
        text.to_lowercase().contains("connection: close"),
        "an unread Expect body must force Connection: close: {text:?}"
    );
    // The body was never requested from the client; the proxy must close
    // rather than interpret it as another request.
    let rest = read_to_eof(&mut client).await;
    assert!(
        !String::from_utf8_lossy(&rest).contains("100 Continue"),
        "{:?}",
        String::from_utf8_lossy(&rest)
    );
    let accepted = tokio::time::timeout(Duration::from_millis(300), upstream.accept()).await;
    assert!(
        accepted.is_err(),
        "rejected request must not dial the origin"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn streaming_response_reaches_the_client_before_upstream_eof() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let (first_tx, first_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await.expect("read request");
        // A close-delimited SSE response: no Content-Length/Transfer-Encoding.
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await
            .expect("write head");
        stream
            .write_all(b"data: one\n\n")
            .await
            .expect("write first event");
        stream.flush().await.expect("flush");
        let _ = first_tx.send(());
        // The client must see the first event while this delay is running.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        stream
            .write_all(b"data: two\n\n")
            .await
            .expect("write second event");
        stream.shutdown().await.expect("shutdown");
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/events HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    first_rx.await.expect("upstream wrote first chunk");

    let first = tokio::time::timeout(Duration::from_millis(500), async {
        read_until(&mut client, b"data: one").await
    })
    .await
    .expect("SSE chunk must be forwarded before upstream EOF");
    let first_text = String::from_utf8_lossy(&first).to_lowercase();
    assert!(
        first_text.contains("data: one"),
        "first chunk: {first_text:?}"
    );
    assert!(
        first_text.contains("connection: close"),
        "close-delimited stream must be marked Connection: close: {first_text:?}"
    );
    let _ = upstream_task.await;
    server.close().expect("close");
}

#[tokio::test]
async fn large_content_length_response_streams_without_buffering() {
    const BODY_LEN: usize = 65 * 1024 * 1024;
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await.expect("read request");
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY_LEN}\r\n\r\n");
        stream.write_all(head.as_bytes()).await.expect("write head");
        let chunk = vec![b'z'; 64 * 1024];
        let mut written = 0usize;
        while written < BODY_LEN {
            let take = (BODY_LEN - written).min(chunk.len());
            stream.write_all(&chunk[..take]).await.expect("write body");
            written += take;
        }
        stream.shutdown().await.expect("shutdown");
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/large HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");

    let mut head = Vec::new();
    let mut body_len = 0usize;
    let mut buffer = [0u8; 64 * 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while body_len < BODY_LEN {
        let read = tokio::time::timeout_at(deadline, client.read(&mut buffer))
            .await
            .expect("large response timed out")
            .expect("read response");
        assert!(read > 0, "client connection closed early");
        if head.len() < 4 || !head.windows(4).any(|window| window == b"\r\n\r\n") {
            head.extend_from_slice(&buffer[..read]);
            if let Some(index) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                let body_start = index + 4;
                body_len += head.len() - body_start;
                head.truncate(body_start);
            }
        } else {
            body_len += read;
        }
    }
    let head_text = String::from_utf8_lossy(&head).to_string();
    assert!(
        head_text.contains(&format!("Content-Length: {BODY_LEN}")),
        "head: {head_text:?}"
    );
    assert_eq!(body_len, BODY_LEN);
    let _ = upstream_task.await;
    server.close().expect("close");
}

#[tokio::test]
async fn http_proxy_relays_client_accept_encoding_untouched() {
    let compressed = ua3f_core::common::encode_body(b"already encoded", "gzip").expect("gzip");
    let upstream_body = compressed.clone();
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 8192];
        let read = stream.read(&mut buffer).await.expect("read request");
        let request = String::from_utf8_lossy(&buffer[..read]).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            upstream_body.len()
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write head");
        stream.write_all(&upstream_body).await.expect("write body");
        request
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/encoded HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    let response = read_to_eof(&mut client).await;
    let head_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head");
    let response_text = String::from_utf8_lossy(&response[..head_end]).to_lowercase();
    assert!(
        response_text.contains("content-encoding: gzip"),
        "client-supplied encoding was modified: {response_text:?}"
    );
    assert_eq!(
        &response[head_end + 4..],
        compressed.as_slice(),
        "client-supplied encoding body was modified"
    );

    let upstream_request = upstream_task.await.expect("upstream task");
    let upstream_text = upstream_request.to_lowercase();
    assert!(
        upstream_text.contains("\r\naccept-encoding: br\r\n"),
        "client Accept-Encoding was not forwarded: {upstream_request:?}"
    );
    assert!(
        !upstream_text.contains("accept-encoding: gzip"),
        "transport overrode the client Accept-Encoding: {upstream_request:?}"
    );
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Request-body / keep-alive desync (F1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejected_or_dropped_post_body_is_drained_before_keep_alive() {
    for (action, message) in [
        ("REJECT", "request rejected by rule"),
        ("DROP", "request dropped by rule"),
    ] {
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();

        let port = free_port();
        let mut cfg = base_config(port);
        cfg.rewrite_mode = RewriteMode::Rule;
        cfg.header_rules = vec![Rule {
            rule_type: "HEADER-KEYWORD".to_string(),
            match_header: "User-Agent".to_string(),
            match_value: "curl".to_string(),
            action: action.to_string(),
            rewrite_direction: "REQUEST".to_string(),
            ..Default::default()
        }];
        let mut server = start_server(cfg);
        let mut client = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");

        let smuggled = format!(
            "GET http://127.0.0.1:{upstream_port}/smuggled HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        let request = format!(
            "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nUser-Agent: curl/8.0\r\nContent-Length: {}\r\n\r\n{smuggled}",
            smuggled.len()
        );
        client.write_all(request.as_bytes()).await.expect("write");

        let needle = format!("{message}\n");
        let first = read_until(&mut client, needle.as_bytes()).await;
        let text = String::from_utf8_lossy(&first).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{action}: {text:?}"
        );
        assert_eq!(
            text.matches("HTTP/1.1 503").count(),
            1,
            "{action}: the request body must not produce another response: {text:?}"
        );

        // The body was below Go's 256 KiB drain cap, so the connection stays
        // alive and the real next request is parsed normally.
        client
            .write_all(b"GET /after HTTP/1.1\r\nHost: example\r\n\r\n")
            .await
            .expect("write second request");
        let second = read_until(&mut client, b"\r\n\r\n").await;
        assert!(
            second.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            "{action}: {second:?}"
        );
        let mut byte = [0u8; 1];
        let extra = tokio::time::timeout(Duration::from_millis(200), client.read(&mut byte)).await;
        assert!(
            extra.is_err(),
            "{action}: unexpected extra response or connection close: {extra:?}"
        );

        let accepted = tokio::time::timeout(Duration::from_millis(300), upstream.accept()).await;
        assert!(
            accepted.is_err(),
            "{action}: the rejected body must not be forwarded"
        );
        server.close().expect("close");
    }
}

#[tokio::test]
async fn non_absolute_post_body_is_drained_before_keep_alive() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let smuggled = format!(
        "GET http://127.0.0.1:{upstream_port}/smuggled HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    let request = format!(
        "POST /origin HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: {}\r\n\r\n{smuggled}",
        smuggled.len()
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let first = read_until(&mut client, b"\r\n\r\n").await;
    assert!(
        first.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        "{first:?}"
    );

    client
        .write_all(b"GET /after HTTP/1.1\r\nHost: example\r\n\r\n")
        .await
        .expect("write second request");
    let second = read_until(&mut client, b"\r\n\r\n").await;
    assert!(
        second.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        "{second:?}"
    );
    let mut byte = [0u8; 1];
    let extra = tokio::time::timeout(Duration::from_millis(200), client.read(&mut byte)).await;
    assert!(
        extra.is_err(),
        "unexpected extra response or connection close: {extra:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), upstream.accept())
            .await
            .is_err(),
        "non-absolute target must not dial the origin"
    );
    server.close().expect("close");
}

#[tokio::test]
async fn dial_failure_post_body_is_drained_before_keep_alive() {
    let unused_port = free_port();
    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let smuggled = "GET http://127.0.0.1:9/smuggled HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n";
    let request = format!(
        "POST http://127.0.0.1:{unused_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{unused_port}\r\nContent-Length: {}\r\n\r\n{smuggled}",
        smuggled.len()
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let first = read_until(&mut client, b"\r\n\r\n").await;
    assert!(
        first.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        "{first:?}"
    );

    client
        .write_all(b"GET /after HTTP/1.1\r\nHost: example\r\n\r\n")
        .await
        .expect("write second request");
    let second = read_until(&mut client, b"\r\n\r\n").await;
    assert!(
        second.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        "{second:?}"
    );
    let mut byte = [0u8; 1];
    let extra = tokio::time::timeout(Duration::from_millis(200), client.read(&mut byte)).await;
    assert!(
        extra.is_err(),
        "unexpected extra response or connection close: {extra:?}"
    );
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Early upstream response while the request body is still being written (F2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn early_413_is_forwarded_before_a_large_request_body_finishes() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let head = read_until(&mut stream, b"\r\n\r\n").await;
        let text = String::from_utf8_lossy(&head).to_string();
        assert!(text.contains("POST /upload HTTP/1.1"), "{text:?}");
        // Answer early and stop reading the body. Keep the connection open:
        // the proxy must read this response concurrently with a blocked body
        // write instead of waiting for the write to fail.
        stream
            .write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write early response");
        tokio::time::sleep(Duration::from_millis(800)).await;
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let (mut reader, mut writer) = client.into_split();
    let request = format!(
        "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: {}\r\n\r\n",
        8 * 1024 * 1024
    );
    writer
        .write_all(request.as_bytes())
        .await
        .expect("write head");
    let body_task = tokio::spawn(async move {
        let body = vec![b'x'; 8 * 1024 * 1024];
        let _ = writer.write_all(&body).await;
        let _ = writer.flush().await;
    });

    let response = tokio::time::timeout(Duration::from_secs(5), read_until(&mut reader, b"413"))
        .await
        .expect("early response timed out");
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 413 Payload Too Large"),
        "{text:?}"
    );
    assert!(
        text.to_lowercase().contains("connection: close"),
        "{text:?}"
    );
    body_task.abort();
    let _ = upstream_task.await;
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Downstream framing follows the client version (F3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_1_0_client_gets_dechunked_http_1_0_response() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        for index in 0..2 {
            let (mut stream, _) = upstream.accept().await.expect("accept");
            let _ = read_until(&mut stream, b"\r\n\r\n").await;
            if index == 0 {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    )
                    .await
                    .expect("write chunked response");
            } else {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .expect("write second response");
            }
            let _ = stream.shutdown().await;
        }
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let first = format!(
        "GET http://127.0.0.1:{upstream_port}/one HTTP/1.0\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: keep-alive\r\n\r\n"
    );
    client.write_all(first.as_bytes()).await.expect("write");
    let response = read_until(&mut client, b"hello").await;
    let head_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response head");
    let head = String::from_utf8_lossy(&response[..head_end]).to_lowercase();
    assert!(head.starts_with("http/1.0 200 ok"), "{head:?}");
    assert!(
        !head.contains("transfer-encoding"),
        "HTTP/1.0 client got chunked framing: {head:?}"
    );
    assert!(head.contains("content-length: 5"), "{head:?}");
    assert!(
        head.contains("connection: keep-alive"),
        "HTTP/1.0 keep-alive was not confirmed: {head:?}"
    );
    assert!(response.ends_with(b"hello"), "{response:?}");

    let second = format!(
        "GET http://127.0.0.1:{upstream_port}/two HTTP/1.0\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: keep-alive\r\n\r\n"
    );
    client
        .write_all(second.as_bytes())
        .await
        .expect("write second request");
    let response = read_until(&mut client, b"ok").await;
    let head_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("second response head");
    let head = String::from_utf8_lossy(&response[..head_end]).to_lowercase();
    assert!(head.starts_with("http/1.0 200 ok"), "{head:?}");
    assert!(
        head.contains("connection: keep-alive"),
        "HTTP/1.0 keep-alive was not confirmed: {head:?}"
    );
    assert!(response.ends_with(b"ok"), "{response:?}");
    let _ = upstream_task.await;
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Bodyless statuses never carry proxy chunked framing (F4)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn proxy_204_with_chunked_upstream_has_no_terminator_and_reuses_the_client() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        for index in 0..2 {
            let (mut stream, _) = upstream.accept().await.expect("accept");
            let _ = read_until(&mut stream, b"\r\n\r\n").await;
            if index == 0 {
                stream
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                    )
                    .await
                    .expect("write 204");
            } else {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .expect("write second response");
            }
        }
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let first = format!(
        "GET http://127.0.0.1:{upstream_port}/one HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(first.as_bytes()).await.expect("write");
    let head = read_until(&mut client, b"\r\n\r\n").await;
    let text = String::from_utf8_lossy(&head).to_lowercase();
    assert!(text.starts_with("http/1.1 204 no content"), "{text:?}");
    assert!(
        !text.contains("transfer-encoding"),
        "204 must not carry chunked framing: {text:?}"
    );
    let mut byte = [0u8; 1];
    let extra = tokio::time::timeout(Duration::from_millis(200), client.read(&mut byte)).await;
    assert!(
        extra.is_err(),
        "204 was followed by a chunk terminator: {extra:?}"
    );

    let second = format!(
        "GET http://127.0.0.1:{upstream_port}/two HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client
        .write_all(second.as_bytes())
        .await
        .expect("write second request");
    let response = read_until(&mut client, b"ok").await;
    assert!(
        String::from_utf8_lossy(&response).contains("200 OK"),
        "client connection was not reusable: {:?}",
        String::from_utf8_lossy(&response)
    );
    let _ = upstream_task.await;
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Upstream Connection: close is hop-by-hop for self-delimited bodies (F5)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upstream_connection_close_does_not_close_self_delimited_client_connections() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        for index in 0..3 {
            let (mut stream, _) = upstream.accept().await.expect("accept");
            let _ = read_until(&mut stream, b"\r\n\r\n").await;
            match index {
                0 => {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await
                        .expect("write CL response");
                }
                1 => {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                        )
                        .await
                        .expect("write chunked response");
                }
                _ => {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .expect("write final response");
                }
            }
            let _ = stream.shutdown().await;
        }
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/cl HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let first = read_until(&mut client, b"ok").await;
    let head_end = first
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("head");
    let head = String::from_utf8_lossy(&first[..head_end]).to_lowercase();
    assert!(
        !head.contains("connection: close"),
        "upstream close leaked to the client: {head:?}"
    );

    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/chunked HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let second = read_until(&mut client, b"0\r\n\r\n").await;
    let head_end = second
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("head");
    let head = String::from_utf8_lossy(&second[..head_end]).to_lowercase();
    assert!(
        head.contains("transfer-encoding: chunked"),
        "chunked framing was lost: {head:?}"
    );
    assert!(
        !head.contains("connection: close"),
        "upstream close leaked to the client: {head:?}"
    );

    let request = format!(
        "GET http://127.0.0.1:{upstream_port}/after HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let third = read_until(&mut client, b"ok").await;
    assert!(
        String::from_utf8_lossy(&third).contains("200 OK"),
        "client connection was not reusable: {:?}",
        String::from_utf8_lossy(&third)
    );
    let _ = upstream_task.await;
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Redirect-body buffering predicate
// ---------------------------------------------------------------------------

fn redirect_rule_for(action: &str, match_value: &str, target: &str) -> Rule {
    Rule {
        rule_type: "URL-REGEX".to_string(),
        match_value: match_value.to_string(),
        action: action.to_string(),
        rewrite_regex: match_value.to_string(),
        rewrite_value: target.to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn redirect_302_and_307_answer_without_waiting_for_the_request_body() {
    for action in ["REDIRECT-302", "REDIRECT-307"] {
        let target_port = free_port();
        let port = free_port();
        let mut cfg = base_config(port);
        cfg.rewrite_mode = RewriteMode::Rule;
        cfg.url_redirect_rules = vec![redirect_rule_for(
            action,
            &format!(r"^http://127\.0\.0\.1:{target_port}/original$"),
            &format!("http://127.0.0.1:{target_port}/blocked"),
        )];
        let mut server = start_server(cfg);
        let mut client = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");

        // Withhold the body entirely: a head-only redirect must not wait for
        // the declared (large) Content-Length.
        let request = format!(
            "POST http://127.0.0.1:{target_port}/original HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nContent-Length: 1000000\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.expect("write");
        let response =
            tokio::time::timeout(Duration::from_secs(2), read_until(&mut client, b"\r\n\r\n"))
                .await
                .unwrap_or_else(|_| panic!("{action} waited for the request body"));
        let text = String::from_utf8_lossy(&response).to_string();
        assert!(
            text.starts_with(if action == "REDIRECT-302" {
                "HTTP/1.1 302 Found"
            } else {
                "HTTP/1.1 307 Temporary Redirect"
            }),
            "{action}: {text:?}"
        );
        assert!(
            text.to_lowercase().contains("connection: close"),
            "{action}: {text:?}"
        );
        assert!(text.contains("Location: "), "{action}: {text:?}");
        server.close().expect("close");
    }
}

#[tokio::test]
async fn redirect_header_still_buffers_the_request_body() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let (accepted_tx, mut accepted_rx) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let _ = accepted_tx.send(());
        let request = read_until(&mut stream, b"hello").await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        String::from_utf8_lossy(&request).to_string()
    });

    let port = free_port();
    let mut cfg = base_config(port);
    cfg.rewrite_mode = RewriteMode::Rule;
    cfg.url_redirect_rules = vec![redirect_rule_for(
        "REDIRECT-HEADER",
        &format!(r"^http://127\.0\.0\.1:{upstream_port}/original$"),
        &format!("http://127.0.0.1:{upstream_port}/rewritten"),
    )];
    let mut server = start_server(cfg);
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let request = format!(
        "POST http://127.0.0.1:{upstream_port}/original HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: 5\r\n\r\n"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write head");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut accepted_rx)
            .await
            .is_err(),
        "REDIRECT-HEADER must buffer the request body before forwarding"
    );

    client.write_all(b"hello").await.expect("write body");
    let response = read_until(&mut client, b"ok").await;
    assert!(
        String::from_utf8_lossy(&response).contains("200 OK"),
        "{:?}",
        String::from_utf8_lossy(&response)
    );
    let upstream_request = upstream_task.await.expect("upstream task");
    assert!(
        upstream_request.starts_with("POST /rewritten HTTP/1.1\r\n"),
        "{upstream_request:?}"
    );
    assert!(upstream_request.contains("hello"), "{upstream_request:?}");
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Interim responses during a streamed request body must not corrupt it (H1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn interim_1xx_does_not_corrupt_a_slow_streamed_request_body() {
    const BODY_LEN: usize = 8192;
    let body: Vec<u8> = (0..BODY_LEN).map(|index| (index % 251) as u8).collect();
    let expected = body.clone();

    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let head = read_until(&mut stream, b"\r\n\r\n").await;
        let head_end = head
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("request head")
            + 4;
        let head_text = String::from_utf8_lossy(&head[..head_end]).to_string();
        assert!(head_text.contains("POST /upload HTTP/1.1"), "{head_text:?}");
        let mut received = head[head_end..].to_vec();
        let mut sent_103 = false;
        let mut sent_102 = false;
        while received.len() < BODY_LEN {
            let mut buffer = [0u8; 4096];
            let read = stream.read(&mut buffer).await.expect("read body");
            assert!(read > 0, "origin saw EOF during the request body");
            received.extend_from_slice(&buffer[..read]);
            if !sent_103 && received.len() >= 1536 {
                stream
                    .write_all(
                        b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n",
                    )
                    .await
                    .expect("write 103");
                stream.flush().await.expect("flush 103");
                sent_103 = true;
                tokio::time::sleep(Duration::from_millis(30)).await;
            } else if !sent_102 && received.len() >= 3072 {
                stream
                    .write_all(b"HTTP/1.1 102 Processing\r\n\r\n")
                    .await
                    .expect("write 102");
                stream.flush().await.expect("flush 102");
                sent_102 = true;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }
        received.truncate(BODY_LEN);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        stream.flush().await.expect("flush response");
        received
    });

    let port = free_port();
    let mut server = start_server(base_config(port));
    let client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let (mut reader, mut writer) = client.into_split();
    let request = format!(
        "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: {BODY_LEN}\r\n\r\n"
    );
    writer
        .write_all(request.as_bytes())
        .await
        .expect("write head");
    for chunk in body.chunks(512) {
        writer.write_all(chunk).await.expect("write body chunk");
        writer.flush().await.expect("flush body chunk");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    // Pipeline a real request behind the body: the body reader must stop at
    // exactly Content-Length and leave these bytes untouched.
    writer
        .write_all(b"GET /after HTTP/1.1\r\nHost: example\r\n\r\n")
        .await
        .expect("write pipelined request");
    writer.flush().await.expect("flush pipelined request");

    let first = tokio::time::timeout(Duration::from_secs(10), read_until(&mut reader, b"ok"))
        .await
        .expect("first response timeout");
    let first_text = String::from_utf8_lossy(&first).to_string();
    assert!(
        first_text.starts_with("HTTP/1.1 200 OK"),
        "interim response leaked or body corrupted: {first_text:?}"
    );
    assert!(!first_text.contains("103"), "{first_text:?}");
    assert!(!first_text.contains("102"), "{first_text:?}");

    let empty_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let second = if let Some(position) = first
        .windows(empty_ok.len())
        .position(|window| window == empty_ok)
    {
        first[position..].to_vec()
    } else {
        tokio::time::timeout(Duration::from_secs(5), read_until(&mut reader, b"\r\n\r\n"))
            .await
            .expect("pipelined response timeout")
    };
    assert!(
        second.starts_with(empty_ok),
        "pipelined request was consumed as body bytes: first={first_text:?} second={second:?}"
    );

    let received = upstream_task.await.expect("upstream task");
    assert_eq!(received.len(), BODY_LEN, "request body was truncated");
    assert_eq!(received, expected, "request body bytes were corrupted");
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Expect + body rule + early dial failure (M1)
// ---------------------------------------------------------------------------

fn request_body_rule(match_value: &str) -> Rule {
    Rule {
        rule_type: "URL-REGEX".to_string(),
        match_value: match_value.to_string(),
        action: "REPLACE-REGEX".to_string(),
        rewrite_direction: "REQUEST".to_string(),
        rewrite_regex: "this-pattern-never-matches".to_string(),
        rewrite_value: "replacement".to_string(),
        ..Default::default()
    }
}

#[tokio::test]
async fn expect_body_rule_dial_failure_closes_without_parsing_the_body() {
    let unused_port = free_port();
    let port = free_port();
    let mut cfg = base_config(port);
    cfg.rewrite_mode = RewriteMode::Rule;
    cfg.body_rules = vec![request_body_rule(&format!(
        r"^http://127\.0\.0\.1:{unused_port}/upload$"
    ))];
    let mut server = start_server(cfg);
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let request = format!(
        "POST http://127.0.0.1:{unused_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{unused_port}\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let response = read_until(&mut client, b"\r\n\r\n").await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "unexpected response: {text:?}"
    );
    assert!(!text.contains("100 Continue"), "{text:?}");
    assert!(
        text.to_lowercase().contains("connection: close"),
        "unread Expect body must force close: {text:?}"
    );
    let rest = read_to_eof(&mut client).await;
    let rest = String::from_utf8_lossy(&rest).to_string();
    assert!(
        !rest.contains("HTTP/1.1 400") && !rest.contains("HTTP/1.1 200"),
        "body was parsed as another request: {text:?}{rest:?}"
    );
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// Buffered body-rule request race with an early response (M2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn body_rule_early_413_is_forwarded_without_a_trailing_empty_200() {
    const BODY_LEN: usize = 8 * 1024 * 1024;
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_port = upstream.local_addr().expect("addr").port();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let head = read_until(&mut stream, b"\r\n\r\n").await;
        let text = String::from_utf8_lossy(&head).to_string();
        assert!(text.contains("POST /upload HTTP/1.1"), "{text:?}");
        stream
            .write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write early response");
        stream.flush().await.expect("flush early response");
        // Stop reading the body but keep the socket open.
        tokio::time::sleep(Duration::from_millis(800)).await;
    });

    let port = free_port();
    let mut cfg = base_config(port);
    cfg.rewrite_mode = RewriteMode::Rule;
    cfg.body_rules = vec![request_body_rule(&format!(
        r"^http://127\.0\.0\.1:{upstream_port}/upload$"
    ))];
    let mut server = start_server(cfg);
    let mut client = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let head = format!(
        "POST http://127.0.0.1:{upstream_port}/upload HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nContent-Length: {BODY_LEN}\r\n\r\n"
    );
    client.write_all(head.as_bytes()).await.expect("write head");
    let body = vec![b'x'; BODY_LEN];
    client.write_all(&body).await.expect("write buffered body");

    let response = tokio::time::timeout(Duration::from_secs(10), read_until(&mut client, b"413"))
        .await
        .expect("early body-rule response timed out");
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 413 Payload Too Large"),
        "{text:?}"
    );
    // The 413 may be followed by either EOF (write-error fallback) or a
    // reusable connection (the whole buffered request was written). It must
    // never be followed by a synthetic empty 200.
    let mut trailing = [0u8; 32];
    match tokio::time::timeout(Duration::from_millis(300), client.read(&mut trailing)).await {
        Ok(Ok(0)) | Err(_) => {}
        Ok(Ok(read)) => panic!(
            "origin response was followed by extra bytes: {:?}",
            String::from_utf8_lossy(&trailing[..read])
        ),
        Ok(Err(error)) => panic!("client read error: {error:?}"),
    }
    let _ = upstream_task.await;
    server.close().expect("close");
}

// ---------------------------------------------------------------------------
// HEAD error responses have no body (M3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn head_reject_and_drop_write_headers_only() {
    for (action, message) in [
        ("REJECT", "request rejected by rule"),
        ("DROP", "request dropped by rule"),
    ] {
        let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let port = free_port();
        let mut cfg = base_config(port);
        cfg.rewrite_mode = RewriteMode::Rule;
        cfg.header_rules = vec![Rule {
            rule_type: "HEADER-KEYWORD".to_string(),
            match_header: "User-Agent".to_string(),
            match_value: "curl".to_string(),
            action: action.to_string(),
            rewrite_direction: "REQUEST".to_string(),
            ..Default::default()
        }];
        let mut server = start_server(cfg);
        let mut client = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        let request = format!(
            "HEAD http://127.0.0.1:{upstream_port}/head HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nUser-Agent: curl/8.0\r\n\r\n"
        );
        client
            .write_all(request.as_bytes())
            .await
            .expect("write HEAD");
        let response = read_until(&mut client, b"\r\n\r\n").await;
        let text = String::from_utf8_lossy(&response).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{action}: {text:?}"
        );
        assert!(
            text.to_lowercase()
                .contains(&format!("content-length: {}", message.len() + 1)),
            "{action}: {text:?}"
        );
        let mut byte = [0u8; 1];
        let body = tokio::time::timeout(Duration::from_millis(200), client.read(&mut byte)).await;
        assert!(
            body.is_err(),
            "{action}: HEAD error response sent a body: {body:?}"
        );

        client
            .write_all(b"GET /after HTTP/1.1\r\nHost: example\r\n\r\n")
            .await
            .expect("write second request");
        let second = read_until(&mut client, b"\r\n\r\n").await;
        assert!(
            second.starts_with(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            "{action}: next response desynced: {second:?}"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), upstream.accept())
                .await
                .is_err(),
            "{action}: rejected HEAD must not dial the origin"
        );
        server.close().expect("close");
    }
}
