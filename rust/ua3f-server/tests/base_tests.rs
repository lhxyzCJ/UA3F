//! Tests for the base server connection loop (port of `internal/server/base`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use ua3f_core::common::{ConnStream, TcpConn};
use ua3f_core::config::{Config, RewriteMode, Rule};
use ua3f_core::sniff::Protocol;
use ua3f_core::statistics::Recorder;
use ua3f_mitm::mitm::{Ca, CertManager, MiddleMan};
use ua3f_server::base::BaseServer;
use ua3f_rewrite::rewrite::new_rewriter;

struct TestStream(DuplexStream);

impl AsyncRead for TestStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TestStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl ConnStream for TestStream {}

fn rule(rule_type: &str, match_header: &str, match_value: &str, action: &str) -> Rule {
    Rule {
        rule_type: rule_type.to_string(),
        match_header: match_header.to_string(),
        match_value: match_value.to_string(),
        action: action.to_string(),
        ..Default::default()
    }
}

fn replace_rule(
    rule_type: &str,
    match_header: &str,
    match_value: &str,
    rewrite_header: &str,
    rewrite_value: &str,
    direction: &str,
) -> Rule {
    Rule {
        rule_type: rule_type.to_string(),
        match_header: match_header.to_string(),
        match_value: match_value.to_string(),
        action: "REPLACE".to_string(),
        rewrite_header: rewrite_header.to_string(),
        rewrite_value: rewrite_value.to_string(),
        rewrite_direction: direction.to_string(),
        ..Default::default()
    }
}

async fn build_server(cfg: Config) -> Arc<BaseServer> {
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    Arc::new(BaseServer::new(Arc::new(cfg), rewriter, recorder, None))
}

/// Drives one client/upstream pair through a `BaseServer` and returns the raw
/// bytes seen by each side.
async fn run_link(
    server: Arc<BaseServer>,
    client_request: Vec<u8>,
    upstream_response: Vec<u8>,
) -> (Vec<u8>, Vec<u8>) {
    let http_mode = client_request.windows(4).any(|window| window == b"\r\n\r\n");
    let expected_upstream_len = client_request.len();
    let (mut client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let (middle_server, mut upstream_side) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        server
            .serve_conn_link(
                Box::new(TestStream(middle_client)),
                Box::new(TestStream(middle_server)),
                "127.0.0.1:1111".to_string(),
                "127.0.0.1:2222".to_string(),
                Protocol::Tcp,
            )
            .await;
    });

    let upstream = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match upstream_side.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => {
                    received.extend_from_slice(&buffer[..read]);
                    let headers_done =
                        received.windows(4).any(|window| window == b"\r\n\r\n");
                    if (http_mode && headers_done)
                        || (!http_mode && received.len() >= expected_upstream_len)
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        upstream_side
            .write_all(&upstream_response)
            .await
            .expect("write response");
        upstream_side.shutdown().await.ok();
        received
    });

    let client = tokio::spawn(async move {
        client_side
            .write_all(&client_request)
            .await
            .expect("write request");
        // Keep the write half open: an HTTP/1.1 client keeps its connection
        // alive, and closing it immediately would make the server switch the
        // link back to raw TCP forwarding before the response is rewritten.
        let mut response = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match client_side.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => response.extend_from_slice(&buffer[..read]),
                Err(_) => break,
            }
        }
        client_side.shutdown().await.ok();
        response
    });

    let (upstream_request, response) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(10), upstream),
        tokio::time::timeout(Duration::from_secs(10), client),
    );
    let upstream_request = upstream_request.expect("upstream timeout").expect("upstream");
    let response = response.expect("client timeout").expect("client");
    let _ = tokio::time::timeout(Duration::from_secs(10), server_task).await;
    (upstream_request, response)
}

#[tokio::test]
async fn direct_mode_forwards_both_directions() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Direct,
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (upstream_request, response) = run_link(
        server,
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;

    assert_eq!(
        upstream_request,
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    );
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"));
    assert!(response.ends_with(b"ok"));
}

#[tokio::test]
async fn rule_mode_rewrites_request_user_agent() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        header_rules: vec![replace_rule(
            "HEADER-KEYWORD",
            "User-Agent",
            "curl",
            "User-Agent",
            "FFF",
            "REQUEST",
        )],
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (upstream_request, response) = run_link(
        server,
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;

    let request_text = String::from_utf8_lossy(&upstream_request).to_lowercase();
    assert!(request_text.contains("user-agent: fff"), "request: {request_text}");
    assert!(!request_text.contains("curl/8.0"), "request: {request_text}");
    assert!(String::from_utf8_lossy(&response).contains("200 OK"));
}

#[tokio::test]
async fn rule_mode_rewrites_response_header() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        header_rules: vec![replace_rule(
            "HEADER-KEYWORD",
            "User-Agent",
            "curl",
            "Server",
            "UA3F",
            "RESPONSE",
        )],
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (upstream_request, response) = run_link(
        server,
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;

    assert!(String::from_utf8_lossy(&upstream_request).contains("GET / HTTP/1.1"));
    let response_text = String::from_utf8_lossy(&response).to_lowercase();
    assert!(response_text.contains("server: ua3f"), "response: {response_text}");
    assert!(!response_text.contains("nginx"), "response: {response_text}");
}

#[tokio::test]
async fn rule_mode_rejects_matching_request() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        header_rules: vec![Rule {
            rewrite_direction: "REQUEST".to_string(),
            ..rule("HEADER-KEYWORD", "User-Agent", "curl", "REJECT")
        }],
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (mut client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let (middle_server, mut upstream_side) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        server
            .serve_conn_link(
                Box::new(TestStream(middle_client)),
                Box::new(TestStream(middle_server)),
                "127.0.0.1:1111".to_string(),
                "127.0.0.1:2222".to_string(),
                Protocol::Tcp,
            )
            .await;
    });

    client_side
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n")
        .await
        .expect("write");
    client_side.shutdown().await.ok();

    let mut client_buffer = Vec::new();
    let mut buffer = [0u8; 1024];
    let client_read = tokio::time::timeout(Duration::from_secs(5), client_side.read(&mut buffer)).await;
    if let Ok(Ok(read)) = client_read {
        client_buffer.extend_from_slice(&buffer[..read]);
    }
    assert!(client_buffer.is_empty(), "client should see no response");

    let mut upstream_buffer = Vec::new();
    let upstream_read = tokio::time::timeout(Duration::from_secs(5), upstream_side.read(&mut buffer)).await;
    if let Ok(Ok(read)) = upstream_read {
        upstream_buffer.extend_from_slice(&buffer[..read]);
    }
    assert!(upstream_buffer.is_empty(), "upstream should receive nothing");
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}

#[tokio::test]
async fn non_http_first_request_is_forwarded_raw() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (upstream_request, response) = run_link(
        server,
        b"SSH-2.0-OpenSSH_9.0\r\n".to_vec(),
        b"SSH-2.0-OpenSSH_9.0\r\n".to_vec(),
    )
    .await;

    assert_eq!(upstream_request, b"SSH-2.0-OpenSSH_9.0\r\n");
    assert_eq!(response, b"SSH-2.0-OpenSSH_9.0\r\n");
}

#[tokio::test]
async fn tls_client_hello_without_mitm_is_forwarded_raw() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Rule,
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let client_hello = vec![
        0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03, 0xaa, 0xbb, 0xcc, 0xdd,
    ];
    let (upstream_request, response) = run_link(server, client_hello.clone(), client_hello.clone()).await;
    assert_eq!(upstream_request, client_hello);
    assert_eq!(response, client_hello);
}

#[tokio::test]
async fn global_mode_rewrites_user_agent() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Global,
        user_agent: "UA3F/1.0".to_string(),
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let (upstream_request, _response) = run_link(
        server,
        b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: something\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )
    .await;

    let request_text = String::from_utf8_lossy(&upstream_request).to_lowercase();
    assert!(request_text.contains("user-agent: ua3f/1.0"), "request: {request_text}");
}

#[tokio::test]
async fn chunked_request_body_is_forwarded() {
    let cfg = Config {
        rewrite_mode: RewriteMode::Direct,
        ..Default::default()
    };
    let server = build_server(cfg).await;
    let request = b"POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let (upstream_request, _response) = run_link(
        server,
        request.to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )
    .await;
    assert!(String::from_utf8_lossy(&upstream_request).contains("hello"));
}

#[tokio::test]
async fn global_mode_need_skip_reports_the_destination_ip() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
    let upstream_addr = upstream.local_addr().expect("addr");
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await.expect("read request");
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    let cfg = Config {
        rewrite_mode: RewriteMode::Global,
        ..Default::default()
    };
    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let (skip_tx, mut skip_rx) = tokio::sync::mpsc::channel(4);
    let mut server = BaseServer::new(Arc::new(cfg), rewriter, recorder, None);
    server.skip_ip_tx = Some(skip_tx);
    let server = Arc::new(server);

    let (mut client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let upstream_conn = TcpStream::connect(upstream_addr).await.expect("connect");
    let server_task = tokio::spawn(async move {
        server
            .serve_conn_link(
                Box::new(TestStream(middle_client)),
                Box::new(TcpConn::new(upstream_conn).expect("tcp")),
                "127.0.0.1:1111".to_string(),
                upstream_addr.to_string(),
                Protocol::Tcp,
            )
            .await;
    });

    client_side
        .write_all(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Valve/Steam HTTP Client 1.0\r\n\r\n",
        )
        .await
        .expect("write request");
    let ip = tokio::time::timeout(Duration::from_secs(5), skip_rx.recv())
        .await
        .expect("skip timeout")
        .expect("skip ip");
    assert_eq!(
        ip,
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        "NEED-SKIP must report the upstream IP (ConnLink must be attached)"
    );
    drop(client_side);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    let _ = upstream_task.await;
}

#[tokio::test]
async fn mitm_intercepts_tls_and_forwards_plaintext_http() {
    let ca = Arc::new(Ca::generate().expect("ca"));
    let p12 = ca.encode_p12("ua3f").expect("p12");
    let mut cfg = Config {
        rewrite_mode: RewriteMode::Direct,
        ..Default::default()
    };
    cfg.mitm.enabled = true;
    cfg.mitm.ca_p12_base64 = p12;
    cfg.mitm.ca_passphrase = "ua3f".to_string();
    cfg.mitm.hostname = "example.com".to_string();
    cfg.mitm.insecure_skip_verify = true;
    let middle_man = MiddleMan::new(&cfg).expect("middle man").expect("enabled");

    let recorder = Arc::new(Recorder::new());
    let rewriter = new_rewriter(&cfg, Some(recorder.clone())).expect("rewriter");
    let server = Arc::new(BaseServer::new(
        Arc::new(cfg),
        rewriter,
        recorder,
        Some(Arc::new(middle_man)),
    ));

    // Upstream TLS server presenting a certificate minted from the same CA.
    let cert_manager = CertManager::new(ca.clone());
    let upstream_config = cert_manager
        .get_certificate_for_host("example.com")
        .expect("certificate");
    let acceptor = tokio_rustls::TlsAcceptor::from(upstream_config);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().expect("addr");
    let upstream = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(stream).await.expect("tls accept");
        let mut buffer = [0u8; 4096];
        let read = tls.read(&mut buffer).await.expect("read request");
        let request = String::from_utf8_lossy(&buffer[..read]).to_string();
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write response");
        request
    });

    // Client trusts the generated CA.
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            ca.cert_der().expect("ca der"),
        ))
        .expect("trust root");
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));

    let (client_side, middle_client) = tokio::io::duplex(64 * 1024);
    let upstream_conn = TcpStream::connect(upstream_addr).await.expect("connect");
    let server_task = tokio::spawn(async move {
        server
            .serve_conn_link(
                Box::new(TestStream(middle_client)),
                Box::new(TcpConn::new(upstream_conn).expect("tcp")),
                "127.0.0.1:1111".to_string(),
                upstream_addr.to_string(),
                Protocol::Tcp,
            )
            .await;
    });

    let domain = rustls::pki_types::ServerName::try_from("example.com").expect("server name");
    let mut tls_client = connector
        .connect(domain, client_side)
        .await
        .expect("client tls");
    tls_client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .expect("write request");
    let mut response = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(10), tls_client.read(&mut buffer))
            .await
            .expect("response timeout")
            .expect("read response");
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buffer[..read]);
        if response.windows(2).any(|window| window == b"ok") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"),
        "response: {:?}",
        String::from_utf8_lossy(&response)
    );
    let upstream_request = upstream.await.expect("upstream");
    assert!(
        upstream_request.starts_with("GET / HTTP/1.1"),
        "MitM must forward decrypted HTTP, got {upstream_request:?}"
    );
    drop(tls_client);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_task).await;
}
